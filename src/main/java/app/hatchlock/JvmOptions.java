package app.hatchlock;

import com.sun.management.HotSpotDiagnosticMXBean;

import java.io.File;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.net.URISyntaxException;
import java.nio.file.Path;
import java.security.CodeSource;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * The JVM options in effect, compared with the flags a launcher asked for: for the hardened app
 * ({@link HardenedJvm#FLAGS}) and for the relay of the browser bridge ({@code Relay.JVM_FLAGS}).
 * <p>
 * A JVM also takes options from the environment ({@link #VARIABLES}). The command line alone
 * therefore says nothing: {@code _JAVA_OPTIONS} comes after it and can undo any flag, and every
 * variable can add an agent, a heap dump or another way to load code. So the check reads the
 * options in effect ({@code HotSpotDiagnosticMXBean}, module {@code jdk.management}) and the
 * complete list of input arguments, which includes those of the variables.
 */
public final class JvmOptions {

    /**
     * The environment variables from which a JVM takes options. The JVM itself reads
     * {@code JAVA_TOOL_OPTIONS} (before the command line: it can add options, such as an agent or
     * a heap dump, but a flag on the command line wins) and {@code _JAVA_OPTIONS} (after it: it
     * can also undo any flag); the {@code java} launcher, but not a jpackage launcher, reads
     * {@code JDK_JAVA_OPTIONS} (inserted before its own options, so it can add options as well).
     */
    public static final List<String> VARIABLES = List.of("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS");

    /** Options that no flag list sets, with the value they must have: no heap dump, no command on an error. */
    private static final Map<String, String> MORE_VM_OPTIONS = Map.of(
            "HeapDumpOnOutOfMemoryError", "false",
            "HeapDumpBeforeFullGC", "false",
            "HeapDumpAfterFullGC", "false",
            "OnError", "",
            "OnOutOfMemoryError", "");

    /**
     * Input arguments that load code into the JVM or open it to others, by prefix: agents, the boot class path,
     * patched or added modules, a system class loader, security properties, the SQLite driver's settings (its
     * {@code org.sqlite.lib.path} loads a native library of one's choosing), JMX remote access, logging
     * configuration (which names classes) and flight recordings.
     */
    static final List<String> CODE_LOADING_OPTIONS = List.of(
            "-javaagent:", "-agentlib:", "-agentpath:", "-Xrun",
            "-Xbootclasspath", "--patch-module", "-Djdk.module.", "--module-path", "--upgrade-module-path",
            "-Djava.system.class.loader", "-Djava.security.properties",
            "-Dorg.sqlite.", "-Dcom.sun.management.", "-Djava.util.logging.config.",
            "-XX:StartFlightRecording", "-XX:FlightRecorderOptions");

    private JvmOptions() {
    }

    /**
     * What in this JVM is weaker than {@code flags} ask for, read from the options in effect: every
     * {@code -XX:+Name}/{@code -XX:-Name} and {@code -Dname=value} of {@code flags}, no heap dump, no
     * command on an error or an {@code OutOfMemoryError}, none of the
     * {@link #CODE_LOADING_OPTIONS}, in a packaged JVM only the app's jar on the class path, and
     * exclusive binds ({@code sun.net.useExclusiveBind}, Windows).
     * Empty if nothing is. Names only, never values: they may hold secrets.
     */
    public static List<String> weakenings(List<String> flags) {
        return weakenings(flags, ManagementFactory.getRuntimeMXBean().getInputArguments());
    }

    static List<String> weakenings(List<String> flags, List<String> inputArguments) {
        List<String> weaker = new ArrayList<>();
        HotSpotDiagnosticMXBean vm;
        try {
            vm = ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class);
        } catch (RuntimeException | LinkageError e) {
            return List.of("the JVM's options cannot be read (" + e.getClass().getSimpleName() + ")");
        }
        for (String flag : flags) {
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
        for (String argument : inputArguments) {
            for (String option : CODE_LOADING_OPTIONS) {
                if (argument.startsWith(option) && !weaker.contains(option + "...")) {
                    weaker.add(option + "...");
                }
            }
        }
        if (System.getProperty("jpackage.app-version") != null
                && !packagedClassPathIntact(System.getProperty("java.class.path"), codeSource())) {
            weaker.add("java.class.path");
        }
        String exclusiveBind = System.getProperty("sun.net.useExclusiveBind");
        // the JDK's rule: unset or empty means exclusive, else the boolean value
        if (exclusiveBind != null && !exclusiveBind.isEmpty() && !Boolean.parseBoolean(exclusiveBind)
                && !weaker.contains("sun.net.useExclusiveBind")) { // reported already if the flags pin it
            weaker.add("sun.net.useExclusiveBind");
        }
        return List.copyOf(weaker);
    }

    /**
     * In a packaged JVM (a jpackage launcher sets {@code jpackage.app-version}) the class path is the app's jar and
     * nothing else: a jar put ahead of it ({@code -Djava.class.path} in an option variable) could shadow classes
     * that are not the JDK's, such as the SQLite driver's. The relaunch needs no such check: it starts the hardened
     * JVM without the variables.
     *
     * @param codeSource where this class was loaded from, empty if unknown
     */
    static boolean packagedClassPathIntact(String classPath, Optional<Path> codeSource) {
        if (classPath == null || classPath.isEmpty() || codeSource.isEmpty()
                || classPath.contains(File.pathSeparator)) {
            return false;
        }
        return normalised(Path.of(classPath)).equals(normalised(codeSource.get()));
    }

    private static Optional<Path> codeSource() {
        try {
            CodeSource source = JvmOptions.class.getProtectionDomain().getCodeSource();
            return source == null ? Optional.empty() : Optional.of(Path.of(source.getLocation().toURI()));
        } catch (URISyntaxException | RuntimeException e) {
            return Optional.empty();
        }
    }

    private static Path normalised(Path path) {
        Path absolute = path.toAbsolutePath().normalize();
        try {
            return absolute.toRealPath();
        } catch (IOException | RuntimeException e) {
            return absolute;
        }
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

    /** Whether this JVM runs on Windows, where the names of environment variables ignore case. */
    static boolean windows() {
        return System.getProperty("os.name").toLowerCase(Locale.ROOT).startsWith("windows");
    }

    /** The {@link #VARIABLES} set in {@code environment}, in that order (names only). */
    public static List<String> setVariables(Map<String, String> environment) {
        return setVariables(environment, windows());
    }

    /**
     * The {@link #VARIABLES} set in {@code environment} that apply to this JVM, in that order (names only): all but
     * {@code JDK_JAVA_OPTIONS} if a jpackage launcher started it, which does not read that one. The message on
     * standard error and the page about a refused start both name these.
     */
    public static List<String> appliedVariables(Map<String, String> environment) {
        boolean packaged = System.getProperty("jpackage.app-path") != null
                || System.getProperty("jpackage.app-version") != null;
        return setVariables(environment).stream()
                .filter(name -> !packaged || !name.equals("JDK_JAVA_OPTIONS")).toList();
    }

    /**
     * The {@link #VARIABLES} set in {@code environment}, in that order; on Windows also when spelt in another
     * case ({@code ProcessBuilder.environment()} is case-sensitive there, the JVM and the launcher are not).
     */
    static List<String> setVariables(Map<String, String> environment, boolean windows) {
        return VARIABLES.stream()
                .filter(variable -> environment.keySet().stream().anyMatch(name -> matches(name, variable, windows)))
                .toList();
    }

    /** Removes every {@link #VARIABLES variable} from {@code environment} (on Windows in any case). */
    static void removeVariables(Map<String, String> environment, boolean windows) {
        environment.keySet().removeIf(name -> VARIABLES.stream().anyMatch(variable -> matches(name, variable, windows)));
    }

    private static boolean matches(String name, String variable, boolean windows) {
        return windows ? name.equalsIgnoreCase(variable) : name.equals(variable);
    }
}
