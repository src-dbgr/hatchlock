package app.hatchlock;

import app.hatchlock.web.JdkServerLimits;

import com.sun.management.HotSpotDiagnosticMXBean;

import java.io.IOException;
import java.io.PrintStream;
import java.lang.management.ManagementFactory;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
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
 *       jcmd/jmap and take a heap dump.</li>
 *   <li><b>No core dump</b> on a JVM crash, no fatal-error report ({@code hs_err_pid*.log} with registers and
 *       stack contents, written to the working folder or the temporary folder, and its banner on standard
 *       output), and no shared performance-data file.</li>
 *   <li><b>Native access</b> is enabled explicitly for the class path (the shaded jar),
 *       because the SQLite driver loads its native library and, on Windows, the instance file
 *       check calls the Windows API ({@code web.WindowsSecurity}); Java 24+ would warn otherwise.</li>
 *   <li><b>Limits of the web server</b> ({@link JdkServerLimits}): the JDK reads them once, so
 *       they are set before anything runs.</li>
 * </ul>
 * The JVM also takes options from the environment ({@link #OPTION_VARIABLES}), which could add
 * an agent or a heap dump, or (with {@code _JAVA_OPTIONS}, applied last) undo any of these
 * flags. The relaunch leaves them out of the hardened process's environment, and the hardened
 * process checks the options in effect ({@link #weakenings}) rather than its command line: a
 * packaged launcher starts the JVM directly, with the variables applied.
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
            "--enable-native-access=ALL-UNNAMED"),
            // limits of the web server's JDK HTTP server, in effect from the start of the JVM
            JdkServerLimits.jvmOptions().stream()).toList();

    /**
     * The environment variables from which a JVM takes options. The JVM itself reads
     * {@code JAVA_TOOL_OPTIONS} (before the command line: it can add options, such as an agent or
     * a heap dump, but a flag on the command line wins) and {@code _JAVA_OPTIONS} (after it: it
     * can also undo any flag); the {@code java} launcher, but not a jpackage launcher, reads
     * {@code JDK_JAVA_OPTIONS} (inserted before its own options, so it can add options as well).
     */
    static final List<String> OPTION_VARIABLES = List.of("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS");

    /** Options of the hardened JVM that its own flags do not set, with the value they must have. */
    private static final Map<String, String> MORE_VM_OPTIONS = Map.of(
            "HeapDumpOnOutOfMemoryError", "false",
            "HeapDumpBeforeFullGC", "false",
            "HeapDumpAfterFullGC", "false",
            "OnError", "",
            "OnOutOfMemoryError", "");

    /** Command-line options that load code into the JVM before {@code main}. */
    private static final List<String> AGENT_OPTIONS = List.of("-javaagent:", "-agentlib:", "-agentpath:", "-Xrun");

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
     * from the command line, which a later option can override): every {@code -XX} flag and
     * {@code -D} property of {@code FLAGS}, no heap dump and no command on an error or an
     * {@code OutOfMemoryError}, no agent, and exclusive binds ({@code sun.net.useExclusiveBind},
     * Windows). Empty if nothing is. Values are never part of the result: they may hold secrets.
     */
    static List<String> weakenings() {
        List<String> weaker = new ArrayList<>();
        HotSpotDiagnosticMXBean vm;
        try {
            vm = ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class);
        } catch (RuntimeException | LinkageError e) {
            return List.of("the JVM's options cannot be read (" + e.getClass().getSimpleName() + ")");
        }
        for (String flag : FLAGS) {
            if (flag.startsWith("-XX:+") || flag.startsWith("-XX:-")) {
                checkVmOption(vm, flag.substring(5), flag.charAt(4) == '+' ? "true" : "false", weaker);
            } else if (flag.startsWith("-D")) {
                int eq = flag.indexOf('=');
                String property = flag.substring(2, eq);
                if (!flag.substring(eq + 1).equals(System.getProperty(property))) {
                    weaker.add(property);
                }
            }
        }
        MORE_VM_OPTIONS.entrySet().stream().sorted(Map.Entry.comparingByKey())
                .forEach(option -> checkVmOption(vm, option.getKey(), option.getValue(), weaker));
        for (String argument : ManagementFactory.getRuntimeMXBean().getInputArguments()) {
            for (String agent : AGENT_OPTIONS) {
                if (argument.startsWith(agent) && !weaker.contains(agent + "...")) {
                    weaker.add(agent + "...");
                }
            }
        }
        String exclusiveBind = System.getProperty("sun.net.useExclusiveBind");
        // the JDK's rule: unset or empty means exclusive, else the boolean value
        if (exclusiveBind != null && !exclusiveBind.isEmpty() && !Boolean.parseBoolean(exclusiveBind)) {
            weaker.add("sun.net.useExclusiveBind");
        }
        return List.copyOf(weaker);
    }

    private static void checkVmOption(HotSpotDiagnosticMXBean vm, String name, String expected, List<String> weaker) {
        try {
            if (!expected.equals(vm.getVMOption(name).getValue())) {
                weaker.add(name);
            }
        } catch (IllegalArgumentException e) {
            weaker.add(name + " (unknown to this JVM)");
        }
    }

    /**
     * Checks the hardened JVM at start, before any input is read: if a flag was undone, prints
     * why on {@code err} and returns {@code false} (the program must not start). Otherwise, if an
     * {@link #OPTION_VARIABLES option variable} is set (only possible when a packaged launcher or a
     * hand-made command started the JVM; the relaunch removes them), prints one note that the
     * hardening is intact and that Hatchlock does not need them.
     */
    static boolean verify(Map<String, String> environment, PrintStream err) {
        List<String> weaker = weakenings();
        List<String> set = setOptionVariables(environment);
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

    /** The {@link #OPTION_VARIABLES} present in {@code environment}, in that order (names only). */
    static List<String> setOptionVariables(Map<String, String> environment) {
        return OPTION_VARIABLES.stream().filter(environment::containsKey).toList();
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
     * {@link #OPTION_VARIABLES}, which could otherwise add to or undo the flags. If one was set,
     * one note on {@code err} says so (names only: a value can hold a secret, such as a trust
     * store password).
     */
    static ProcessBuilder hardenedProcess(String mainClass, List<String> args, PrintStream err) {
        boolean windows = System.getProperty("os.name").toLowerCase(Locale.ROOT).startsWith("windows");
        String java = Path.of(System.getProperty("java.home"), "bin", windows ? "java.exe" : "java").toString();
        List<String> command = new ArrayList<>();
        command.add(java);
        command.addAll(FLAGS);
        command.add("-cp");
        command.add(System.getProperty("java.class.path"));
        command.add(mainClass);
        command.addAll(args);
        ProcessBuilder builder = new ProcessBuilder(command).inheritIO();
        List<String> removed = setOptionVariables(builder.environment());
        builder.environment().keySet().removeAll(OPTION_VARIABLES);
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
