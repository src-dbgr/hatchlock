package com.sam.key;

import java.lang.management.ManagementFactory;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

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
 *   <li><b>No core dump</b> on a JVM crash, and no shared performance-data file.</li>
 *   <li><b>Native access</b> is enabled explicitly for the class path (the shaded jar),
 *       because the SQLite driver loads its native library; Java 24+ would warn otherwise.</li>
 * </ul>
 */
final class HardenedJvm {

    static final List<String> FLAGS = List.of(
            "-XX:+UnlockExperimentalVMOptions",
            "-XX:+UseEpsilonGC",
            "-Xmx3g",
            "-XX:+DisableAttachMechanism",
            "-XX:-CreateCoredumpOnCrash",
            "-XX:-UsePerfData",
            // the SQLite driver loads a native library (class path is one unnamed module)
            "--enable-native-access=ALL-UNNAMED");

    private HardenedJvm() {
    }

    static boolean isActive() {
        List<String> arguments = ManagementFactory.getRuntimeMXBean().getInputArguments();
        return arguments.contains("-XX:+UseEpsilonGC") && arguments.contains("-XX:+DisableAttachMechanism");
    }

    /**
     * Starts this program again in a hardened JVM, sharing stdin/stdout/stderr (so the
     * console stays a console), and waits for it.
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
        return new ProcessBuilder(command).inheritIO().start().waitFor();
    }
}
