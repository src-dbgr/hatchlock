package app.hatchlock.bridge.relay;

import app.hatchlock.bridge.host.Installation;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

/**
 * Starts the installed app on the user's click in the extension (docs/concepts/browser-extension.md 3.3, review
 * findings R10 and N6), so that it outlives the relay and the browser and holds none of their pipes:
 * <ul>
 *   <li><b>macOS:</b> {@code /usr/bin/open} with the absolute path of the installed bundle (never an application
 *       name that LaunchServices could resolve to another copy); the app runs outside the browser's process
 *       tree.</li>
 *   <li><b>Linux:</b> {@code setsid} (a new session) with the absolute path of the installation's launcher.</li>
 *   <li><b>Windows:</b> {@code CreateProcessW} with {@code CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS |
 *       CREATE_NEW_PROCESS_GROUP}; if the browser's Job object refuses the breakaway, {@code ShellExecuteExW}
 *       ({@link WindowsStart}).</li>
 *   <li><b>Everywhere:</b> standard input, output and error on the null device, the home folder as working folder,
 *       no arguments, and a cleaned environment ({@link #environment}).</li>
 * </ul>
 * The relay allows it only when no instance is live, and at most once per {@link #INTERVAL_SECONDS} seconds.
 */
public final class DetachedStart {

    static final long INTERVAL_SECONDS = 10;

    /** The variables passed on everywhere; {@code LC_*} as a prefix. */
    static final Set<String> COMMON = Set.of("HOME", "USER", "LOGNAME", "PATH", "LANG", "TMPDIR");
    /** Linux: what a desktop app needs to open the browser. */
    static final Set<String> LINUX_DESKTOP = Set.of("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS");
    /**
     * Windows: the user's standard variables. Beyond {@code USERPROFILE}, {@code PATH} and {@code TEMP} of the
     * concept, the JVM and the app need {@code SystemRoot} (networking, the loopback server), {@code LOCALAPPDATA}
     * (the instance folder) and the other variables Windows sets for every session.
     */
    static final Set<String> WINDOWS = Set.of("USERPROFILE", "PATH", "TEMP", "TMP", "SYSTEMROOT", "SYSTEMDRIVE",
            "WINDIR", "LOCALAPPDATA", "APPDATA", "USERNAME", "USERDOMAIN", "COMPUTERNAME", "HOMEDRIVE", "HOMEPATH",
            "COMSPEC", "PATHEXT", "PROGRAMDATA", "PROGRAMFILES", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE");

    /** What to run: the command (without a shell), its environment and its working folder. */
    record Plan(List<String> command, Map<String, String> environment, Path directory) {
    }

    private DetachedStart() {
    }

    /**
     * The environment of the started app: only the user's standard variables (and on Linux the desktop session's),
     * never anything else the browser had ({@code LD_*}, {@code DYLD_*}, {@code JAVA_TOOL_OPTIONS},
     * {@code _JAVA_OPTIONS}, {@code JDK_JAVA_OPTIONS}, ...).
     */
    static Map<String, String> environment(Installation.Os os, Map<String, String> from) {
        Map<String, String> kept = new TreeMap<>();
        for (Map.Entry<String, String> entry : from.entrySet()) {
            String name = entry.getKey();
            String upper = name.toUpperCase(Locale.ROOT);
            boolean keep = switch (os) {
                case WINDOWS -> WINDOWS.contains(upper);
                case LINUX -> COMMON.contains(name) || name.startsWith("LC_") || LINUX_DESKTOP.contains(name);
                case MAC -> COMMON.contains(name) || name.startsWith("LC_");
            };
            if (keep && entry.getValue() != null) {
                kept.put(name, entry.getValue());
            }
        }
        return kept;
    }

    /**
     * The command for Linux and macOS (Windows: {@link WindowsStart}); empty if a tool it needs is missing.
     *
     * @param tools where to look for {@code setsid} (Linux)
     */
    static Optional<Plan> plan(Installation installation, Map<String, String> environment, Path home,
                               List<Path> tools) {
        Map<String, String> clean = environment(installation.os(), environment);
        return switch (installation.os()) {
            case MAC -> Optional.of(new Plan(List.of("/usr/bin/open", installation.top().toString()), clean, home));
            case LINUX -> tools.stream().filter(Files::isExecutable).findFirst()
                    .map(setsid -> new Plan(List.of(setsid.toString(), installation.app().toString()), clean, home));
            case WINDOWS -> Optional.empty();
        };
    }

    /** Where {@code setsid} is on Linux (util-linux). */
    static final List<Path> SETSID = List.of(Path.of("/usr/bin/setsid"), Path.of("/bin/setsid"));

    /** Starts a plan detached from this process's pipes; the relay does not wait for it. */
    static void run(Plan plan) throws IOException {
        ProcessBuilder builder = new ProcessBuilder(plan.command()).directory(plan.directory().toFile())
                .redirectInput(ProcessBuilder.Redirect.from(nullDevice()))
                .redirectOutput(ProcessBuilder.Redirect.to(nullDevice()))
                .redirectError(ProcessBuilder.Redirect.to(nullDevice()));
        builder.environment().clear();
        builder.environment().putAll(plan.environment());
        builder.start(); // open and setsid return at once; the app is not this process's child for long
    }

    static File nullDevice() {
        return new File(File.separatorChar == '\\' ? "NUL" : "/dev/null");
    }

    /** The outcome for the extension. */
    public enum Outcome { STARTED, FAILED, NOT_INSTALLED }

    /** Starts the installed app of this relay. */
    static Outcome start(Installation installation, Map<String, String> environment, Path home) {
        try {
            if (installation.os() == Installation.Os.WINDOWS) {
                return WindowsStart.start(installation.app(), environment(installation.os(), environment), home)
                        ? Outcome.STARTED : Outcome.FAILED;
            }
            Optional<Plan> plan = plan(installation, environment, home, SETSID);
            if (plan.isEmpty()) {
                return Outcome.FAILED;
            }
            run(plan.get());
            return Outcome.STARTED;
        } catch (IOException | RuntimeException e) {
            return Outcome.FAILED;
        }
    }
}
