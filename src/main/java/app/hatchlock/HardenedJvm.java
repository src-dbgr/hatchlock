package app.hatchlock;

import app.hatchlock.web.JdkServerLimits;

import java.io.IOException;
import java.io.PrintStream;
import java.lang.management.ManagementFactory;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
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
 *       jcmd/jmap and take a heap dump, and no agent can be loaded into the running JVM.</li>
 *   <li><b>No core dump</b> on a JVM crash, no fatal-error report ({@code hs_err_pid*.log} with registers and
 *       stack contents, written to the working folder or the temporary folder, and its banner on standard
 *       output), and no shared performance-data file.</li>
 *   <li><b>Native access</b> is enabled explicitly for the class path (the shaded jar),
 *       because the SQLite driver loads its native library and, on Windows, the instance file
 *       check calls the Windows API ({@code web.WindowsSecurity}); Java 24+ would warn otherwise.</li>
 *   <li><b>Exclusive port binding</b> on Windows ({@code sun.net.useExclusiveBind=true}, the JDK's
 *       default): no other process can bind the web server's loopback port as well. On the command
 *       line it overrides a {@code false} from {@code JAVA_TOOL_OPTIONS} or {@code JDK_JAVA_OPTIONS};
 *       {@code _JAVA_OPTIONS} is applied after the command line: the hardened process then refuses every
 *       start ({@link #weakenings}).</li>
 *   <li><b>Both IP versions</b> ({@code java.net.preferIPv4Stack=false}, the JDK's default): the browser
 *       app holds {@code 127.0.0.1} and {@code ::1}; see {@link #IPV4_STACK_PIN}.</li>
 *   <li><b>Limits of the web server</b> ({@link JdkServerLimits}): the JDK reads them once, so
 *       they are set before anything runs.</li>
 * </ul>
 * The JVM also takes options from the environment ({@link JvmOptions#VARIABLES}), which could add
 * an agent or a heap dump, or (with {@code _JAVA_OPTIONS}, applied last) undo any of these
 * flags. The relaunch leaves them out of the hardened process's environment, and the hardened
 * process checks the options in effect ({@link #weakenings}) rather than its command line: a
 * packaged launcher starts the JVM directly, with the variables applied.
 */
final class HardenedJvm {

    /**
     * The browser app holds {@code 127.0.0.1} and {@code ::1} (docs/concepts/unlock-and-recovery.md,
     * section 6.2), which an IPv4-only Java cannot. Pinned on the command line, it wins over a
     * {@code true} from {@code JAVA_TOOL_OPTIONS} or {@code JDK_JAVA_OPTIONS}; {@code _JAVA_OPTIONS} is
     * applied after it, and then the browser app refuses to start ({@code web.LoopbackListeners}) while
     * the commands still work. So it is no {@link #weakenings weakening}: nothing else depends on it.
     */
    static final String IPV4_STACK_PIN = "-Djava.net.preferIPv4Stack=false";

    static final List<String> FLAGS = Stream.concat(Stream.of(
            "-XX:+UnlockExperimentalVMOptions",
            "-XX:+UseEpsilonGC",
            "-Xmx3g",
            "-XX:+DisableAttachMechanism",
            // no agent loaded into the running JVM (the JDK's default still allows it, with a warning)
            "-XX:-EnableDynamicAgentLoading",
            "-XX:-CreateCoredumpOnCrash",
            "-XX:+SuppressFatalErrorMessage",
            "-XX:-UsePerfData",
            // the SQLite driver loads a native library, WindowsSecurity calls the Windows API
            // (class path is one unnamed module)
            "--enable-native-access=ALL-UNNAMED",
            // Windows: the web server's port stays exclusive (SO_EXCLUSIVEADDRUSE); wins over
            // JAVA_TOOL_OPTIONS and JDK_JAVA_OPTIONS, not over _JAVA_OPTIONS (every start is refused then)
            "-Dsun.net.useExclusiveBind=true",
            // the browser app holds 127.0.0.1 and ::1: no IPv4-only Java from an option variable
            IPV4_STACK_PIN),
            // limits of the web server's JDK HTTP server, in effect from the start of the JVM
            JdkServerLimits.jvmOptions().stream()).toList();

    /** How long a stopped launcher waits for the hardened process to end before it kills it. */
    static final int STOP_SECONDS = 5;

    private HardenedJvm() {
    }

    /**
     * Whether this JVM runs hardened: started with the flags, and none of them undone (see
     * {@link #weakenings}).
     */
    static boolean isActive() {
        return isRequested() && weakenings().isEmpty();
    }

    /**
     * Whether this JVM was started with the hardening flags (by the relaunch, a packaged launcher or
     * by hand). If not, {@code Main} relaunches; if so but {@link #weakenings} finds one undone, it
     * refuses to start: relaunching again would end the same way.
     */
    static boolean isRequested() {
        List<String> arguments = ManagementFactory.getRuntimeMXBean().getInputArguments();
        return arguments.contains("-XX:+UseEpsilonGC") && arguments.contains("-XX:+DisableAttachMechanism");
    }

    /**
     * What in this JVM is weaker than {@link #FLAGS} asks for, read from the options in effect (not
     * from the command line, which a later option can override); see {@link JvmOptions#weakenings}.
     */
    static List<String> weakenings() {
        return JvmOptions.weakenings(checkedFlags());
    }

    /** {@link #FLAGS} whose undoing refuses the start: all but {@link #IPV4_STACK_PIN}, which only the browser app needs. */
    static List<String> checkedFlags() {
        return FLAGS.stream().filter(flag -> !flag.equals(IPV4_STACK_PIN)).toList();
    }

    /**
     * Checks the hardened JVM at start, before any input is read: if a flag was undone, prints
     * why on {@code err} and returns {@code false} (the program must not start). Otherwise, if an
     * {@link JvmOptions#appliedVariables option variable} that applies to it is set (only
     * possible when a packaged launcher or a hand-made command started the JVM; the relaunch
     * removes them), prints one note that the hardening is intact and that Hatchlock does not
     * need them.
     */
    static boolean verify(Map<String, String> environment, PrintStream err) {
        List<String> weaker = weakenings();
        List<String> set = JvmOptions.appliedVariables(environment);
        if (!weaker.isEmpty()) {
            err.println("Hatchlock does not start: the hardening of its JVM was undone ("
                    + String.join(", ", weaker) + ")."
                    + (set.isEmpty() ? "" : " Java option variables are set in the environment ("
                    + String.join(", ", set) + "): unset them and start again."));
            return false;
        }
        if (!set.isEmpty()) {
            err.println("Note: Java option variables are set in the environment (" + String.join(", ", set)
                    + "). Hatchlock does not need them; the hardening of its JVM is intact.");
        }
        return true;
    }

    /**
     * Starts this program again in a hardened JVM, sharing stdin/stdout/stderr (so the
     * console stays a console), and waits for it (see {@link #run}).
     *
     * @return the exit code of the hardened process
     */
    static int relaunch(String[] args) throws Exception {
        return run(hardenedProcess(Main.class.getName(), List.of(args), System.err));
    }

    /**
     * The hardened process of {@code mainClass}: this JVM's {@code java} with {@link #FLAGS} and
     * class path, standard streams inherited, and the environment without the
     * {@link JvmOptions#VARIABLES}, which could otherwise add to or undo the flags. If one was set,
     * one note on {@code err} says so (names only: a value can hold a secret, such as a trust
     * store password).
     */
    static ProcessBuilder hardenedProcess(String mainClass, List<String> args, PrintStream err) {
        boolean windows = JvmOptions.windows();
        String java = Path.of(System.getProperty("java.home"), "bin", windows ? "java.exe" : "java").toString();
        List<String> command = new ArrayList<>();
        command.add(java);
        command.addAll(FLAGS);
        command.add("-cp");
        command.add(System.getProperty("java.class.path"));
        command.add(mainClass);
        command.addAll(args);
        ProcessBuilder builder = new ProcessBuilder(command).inheritIO();
        List<String> removed = JvmOptions.setVariables(builder.environment(), windows);
        JvmOptions.removeVariables(builder.environment(), windows);
        if (!removed.isEmpty()) {
            err.println("Note: Java option variables are set in the environment (" + String.join(", ", removed)
                    + "). Hatchlock ignores them and starts its JVM without them.");
        }
        return builder;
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
