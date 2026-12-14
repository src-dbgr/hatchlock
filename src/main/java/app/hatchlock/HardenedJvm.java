package app.hatchlock;

import app.hatchlock.web.JdkServerLimits;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * Makes sure the program runs in a JVM configured for handling secrets.
 * <p>
 * The flags close the gaps that code alone cannot close:
 * <ul>
 *   <li><b>Epsilon GC</b> never collects and therefore never moves an object. A moving
 *       collector copies live arrays (keys, passphrases, Argon2 blocks) to new places and
 *       leaves the old copies behind, where no code can wipe them. With Epsilon every
 *       secret exists exactly once and is wiped in place. The program runs one short
 *       operation and exits, so it never needs to collect garbage (peak ~1.1 GiB).</li>
 *   <li><b>No attach mechanism:</b> other processes of the same user cannot attach with
 *       jcmd/jmap and take a heap dump.</li>
 *   <li><b>No core dump</b> on a JVM crash, no fatal-error report ({@code hs_err_pid*.log} with registers and
 *       stack contents, written to the working folder or the temporary folder, and its banner on standard
 *       output), and no shared performance-data file.</li>
 *   <li><b>Native access</b> is enabled explicitly for the class path (the shaded jar),
 *       because the SQLite driver loads its native library and, on Windows, the instance file
 *       check calls the Windows API ({@code web.WindowsSecurity}); Java 24+ would warn otherwise.</li>
 *   <li><b>Exclusive port binding</b> on Windows ({@code sun.net.useExclusiveBind=true}, the JDK's
 *       default): no other process can bind the web server's loopback port as well. On the command
 *       line it overrides a {@code false} from {@code JAVA_TOOL_OPTIONS} or {@code JDK_JAVA_OPTIONS};
 *       {@code _JAVA_OPTIONS} is applied after the command line, so {@code Main} still refuses the
 *       browser app if the property ends up off.</li>
 *   <li><b>Limits of the web server</b> ({@link JdkServerLimits}): the JDK reads them once, so
 *       they are set before anything runs.</li>
 * </ul>
 */
final class HardenedJvm {

    static final List<String> FLAGS = Stream.concat(Stream.of(
            "-XX:+UnlockExperimentalVMOptions",
            "-XX:+UseEpsilonGC",
            "-Xmx3g",
            "-XX:+DisableAttachMechanism",
            "-XX:-CreateCoredumpOnCrash",
            "-XX:+SuppressFatalErrorMessage",
            "-XX:-UsePerfData",
            // the SQLite driver loads a native library, WindowsSecurity calls the Windows API
            // (class path is one unnamed module)
            "--enable-native-access=ALL-UNNAMED",
            // Windows: the web server's port stays exclusive (SO_EXCLUSIVEADDRUSE); wins over
            // JAVA_TOOL_OPTIONS and JDK_JAVA_OPTIONS, not over _JAVA_OPTIONS (Main refuses then)
            "-Dsun.net.useExclusiveBind=true"),
            // limits of the web server's JDK HTTP server, in effect from the start of the JVM
            JdkServerLimits.jvmOptions().stream()).toList();

    /** How long a stopped launcher waits for the hardened process to end before it kills it. */
    static final int STOP_SECONDS = 5;

    private HardenedJvm() {
    }

    static boolean isActive() {
        List<String> arguments = ManagementFactory.getRuntimeMXBean().getInputArguments();
        return arguments.contains("-XX:+UseEpsilonGC") && arguments.contains("-XX:+DisableAttachMechanism");
    }

    /**
     * Starts this program again in a hardened JVM, sharing stdin/stdout/stderr (so the
     * console stays a console), and waits for it (see {@link #run}).
     *
     * @return the exit code of the hardened process
     */
    static int relaunch(String[] args) throws Exception {
        boolean windows = System.getProperty("os.name").toLowerCase(Locale.ROOT).startsWith("windows");
        String java = Path.of(System.getProperty("java.home"), "bin", windows ? "java.exe" : "java").toString();
        List<String> command = new ArrayList<>();
        command.add(java);
        command.addAll(FLAGS);
        command.add("-cp");
        command.add(System.getProperty("java.class.path"));
        command.add(Main.class.getName());
        command.addAll(List.of(args));
        return run(new ProcessBuilder(command).inheritIO());
    }

    /**
     * Starts the hardened process, waits for it and returns its exit code. If this launcher is
     * stopped meanwhile (SIGTERM, Ctrl+C, logout), the child is stopped as well: it would
     * otherwise keep running without anyone to stop it, holding the vault lock and the instance
     * file. The launcher then exits with the child's exit code.
     */
    static int run(ProcessBuilder builder) throws IOException, InterruptedException {
        Process[] child = new Process[1];
        // The hook is in place before the child exists, and waits until start() has returned:
        // no moment in which a stopped launcher would leave the child behind.
        Thread hook = new Thread(() -> {
            synchronized (child) {
                if (child[0] != null) {
                    Runtime.getRuntime().halt(stop(child[0])); // no other shutdown hook runs in the launcher
                }
            }
        }, "stop-hardened-jvm");
        Runtime.getRuntime().addShutdownHook(hook);
        Process started;
        synchronized (child) {
            started = builder.start();
            child[0] = started;
        }
        int exitCode = started.waitFor();
        try {
            Runtime.getRuntime().removeShutdownHook(hook);
        } catch (IllegalStateException e) {
            // the launcher is shutting down already: the hook ends it with this exit code
        }
        return exitCode;
    }

    /**
     * Asks the child to stop (SIGTERM, so its own shutdown hooks lock the vault and delete
     * the instance file), and kills it if it has not ended after a few seconds.
     *
     * @return its exit code
     */
    private static int stop(Process child) {
        child.destroy();
        try {
            if (!child.waitFor(STOP_SECONDS, TimeUnit.SECONDS)) {
                child.destroyForcibly();
            }
            return child.waitFor();
        } catch (InterruptedException e) {
            child.destroyForcibly();
            return 1;
        }
    }
}
