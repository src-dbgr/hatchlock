package app.hatchlock.bridge.relay;

import app.hatchlock.bridge.host.Installation;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The detached start of the app (concept 3.3, review N6): the command per system, the cleaned environment, the
 * Windows command line and environment block; a real start where it is safe (a shell script on Linux and macOS, a
 * harmless system program on Windows).
 */
class DetachedStartTest {

    private static final Map<String, String> BROWSER_ENVIRONMENT = Map.ofEntries(
            Map.entry("HOME", "/home/me"), Map.entry("USER", "me"), Map.entry("PATH", "/usr/bin:/bin"),
            Map.entry("LANG", "de_CH.UTF-8"), Map.entry("LC_TIME", "de_CH.UTF-8"), Map.entry("TMPDIR", "/tmp/me"),
            Map.entry("DISPLAY", ":0"), Map.entry("WAYLAND_DISPLAY", "wayland-0"),
            Map.entry("XDG_RUNTIME_DIR", "/run/user/1000"), Map.entry("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
            Map.entry("LD_PRELOAD", "/tmp/evil.so"), Map.entry("LD_LIBRARY_PATH", "/tmp"),
            Map.entry("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib"), Map.entry("JAVA_TOOL_OPTIONS", "-javaagent:/tmp/a.jar"),
            Map.entry("_JAVA_OPTIONS", "-Xmx1m"), Map.entry("JDK_JAVA_OPTIONS", "-Xmx1m"),
            Map.entry("CHROME_DESKTOP", "google-chrome.desktop"), Map.entry("MOZ_CRASHREPORTER_EVENTS_DIRECTORY", "/x"));

    /** A made-up absolute path below the root of the file system the test runs on (a drive on Windows). */
    static Path p(String path) {
        return Path.of("/").toAbsolutePath().resolve(path.substring(1));
    }

    @Test
    void linuxKeepsTheUsersAndTheDesktopsVariablesOnly() {
        assertEquals(Map.ofEntries(Map.entry("HOME", "/home/me"), Map.entry("USER", "me"),
                        Map.entry("PATH", "/usr/bin:/bin"), Map.entry("LANG", "de_CH.UTF-8"),
                        Map.entry("LC_TIME", "de_CH.UTF-8"), Map.entry("TMPDIR", "/tmp/me"), Map.entry("DISPLAY", ":0"),
                        Map.entry("WAYLAND_DISPLAY", "wayland-0"), Map.entry("XDG_RUNTIME_DIR", "/run/user/1000"),
                        Map.entry("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")),
                DetachedStart.environment(Installation.Os.LINUX, BROWSER_ENVIRONMENT));
    }

    @Test
    void macOsKeepsNoDesktopVariablesAndNoLoaderVariables() {
        Map<String, String> kept = DetachedStart.environment(Installation.Os.MAC, BROWSER_ENVIRONMENT);
        assertEquals(java.util.Set.of("HOME", "USER", "PATH", "LANG", "LC_TIME", "TMPDIR"), kept.keySet());
    }

    @Test
    void windowsKeepsTheSessionsStandardVariablesWhateverTheirCase() {
        Map<String, String> kept = DetachedStart.environment(Installation.Os.WINDOWS, Map.of(
                "Path", "C:\\Windows", "SystemRoot", "C:\\Windows", "USERPROFILE", "C:\\Users\\me",
                "LOCALAPPDATA", "C:\\Users\\me\\AppData\\Local", "TEMP", "C:\\t", "JAVA_TOOL_OPTIONS", "-x",
                "_JAVA_OPTIONS", "-x", "CHROME_CRASHPAD_PIPE_NAME", "\\\\.\\pipe\\x"));
        assertEquals(java.util.Set.of("Path", "SystemRoot", "USERPROFILE", "LOCALAPPDATA", "TEMP"), kept.keySet());
    }

    @Test
    void macOsOpensTheBundleByItsAbsolutePath() {
        Installation mac = Installation.ofLauncher(Installation.Os.MAC,
                p("/Applications/Hatchlock.app/Contents/MacOS/hatchlock-bridge")).orElseThrow();
        DetachedStart.Plan plan = DetachedStart.plan(mac, BROWSER_ENVIRONMENT, p("/Users/me"), List.of())
                .orElseThrow();
        assertEquals(List.of("/usr/bin/open", p("/Applications/Hatchlock.app").toString()), plan.command());
        assertEquals(p("/Users/me"), plan.directory());
        assertFalse(plan.environment().containsKey("DYLD_INSERT_LIBRARIES"));
    }

    @Test
    void linuxStartsTheLauncherInANewSession(@TempDir Path tools) throws Exception {
        Installation linux = Installation.ofLauncher(Installation.Os.LINUX,
                p("/opt/hatchlock/bin/hatchlock-bridge")).orElseThrow();
        assertEquals(Optional.empty(), DetachedStart.plan(linux, BROWSER_ENVIRONMENT, p("/home/me"),
                List.of(tools.resolve("setsid"))), "no setsid: no start (the extension says how to start it)");
        Path setsid = Files.createFile(tools.resolve("setsid"));
        assertTrue(setsid.toFile().setExecutable(true));
        DetachedStart.Plan plan = DetachedStart.plan(linux, BROWSER_ENVIRONMENT, p("/home/me"),
                List.of(tools.resolve("missing"), setsid)).orElseThrow();
        assertEquals(List.of(setsid.toString(), p("/opt/hatchlock/bin/Hatchlock").toString()), plan.command());
        assertEquals(":0", plan.environment().get("DISPLAY"));
        assertFalse(plan.environment().containsKey("LD_PRELOAD"));
    }

    @Test
    void quotesTheWindowsCommandLineForCommandLineToArgvW() {
        assertEquals("\"C:\\Program Files\\Hatchlock\\Hatchlock.exe\"",
                WindowsStart.quote("C:\\Program Files\\Hatchlock\\Hatchlock.exe"));
        assertEquals("\"C:\\a b\\\\\"", WindowsStart.quote("C:\\a b\\"), "a trailing backslash is doubled");
        assertEquals("\"a\\\\\\\"b\"", WindowsStart.quote("a\\\"b"), "backslashes before a quote");
        assertEquals("\"\"", WindowsStart.quote(""));
    }

    @Test
    void buildsTheWindowsEnvironmentBlockSortedWithoutRegardToCase() {
        assertEquals("a=1\0B=2\0c=3\0\0", WindowsStart.environmentBlock(Map.of("c", "3", "B", "2", "a", "1")));
        assertEquals("\0\0", WindowsStart.environmentBlock(Map.of()));
        assertEquals("OK=1\0\0", WindowsStart.environmentBlock(Map.of("OK", "1", "=C:", "x", "N\0", "y")));
        assertEquals(WindowsStart.CREATE_BREAKAWAY_FROM_JOB | WindowsStart.DETACHED_PROCESS
                | WindowsStart.CREATE_NEW_PROCESS_GROUP | WindowsStart.CREATE_UNICODE_ENVIRONMENT, WindowsStart.FLAGS);
        assertEquals(0x0100_0608, WindowsStart.FLAGS);
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void aRealStartGetsTheHomeFolderTheCleanEnvironmentAndNoPipes(@TempDir Path home) throws Exception {
        Path out = home.resolve("out.txt");
        // the script reads its standard input (the null device: it ends at once) and records where it runs
        DetachedStart.Plan plan = new DetachedStart.Plan(List.of("/bin/sh", "-c",
                "cat > \"$HOME/in.txt\"; pwd > \"$HOME/pwd.txt\"; env | sort > \"$HOME/env.tmp\"; mv \"$HOME/env.tmp\" \""
                        + out + "\""),
                DetachedStart.environment(Installation.Os.LINUX, Map.of("HOME", home.toString(), "PATH", "/usr/bin:/bin",
                        "LD_PRELOAD", "/nonexistent.so", "JAVA_TOOL_OPTIONS", "-x")), home);
        DetachedStart.run(plan);
        for (int i = 0; i < 100 && !Files.exists(out); i++) {
            Thread.sleep(50);
        }
        String environment = Files.readString(out, UTF_8);
        assertFalse(environment.contains("LD_PRELOAD"));
        assertFalse(environment.contains("JAVA_TOOL_OPTIONS"));
        assertTrue(environment.contains("HOME=" + home));
        assertEquals(home.toRealPath().toString(), Path.of(Files.readString(home.resolve("pwd.txt"), UTF_8).strip())
                .toRealPath().toString());
        assertEquals(0, Files.size(home.resolve("in.txt")), "standard input is the null device");
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void aRealWindowsStartBreaksAwayFromTheJob() throws Throwable {
        // a harmless system program that prints one line (to no handle) and exits; its working folder is the
        // system's temporary folder, not a test folder that JUnit deletes while the process may still run in it
        Path whoami = Path.of(System.getenv("SystemRoot"), "System32", "whoami.exe");
        int error = WindowsStart.createProcess(whoami, DetachedStart.environment(Installation.Os.WINDOWS,
                System.getenv()), Path.of(System.getProperty("java.io.tmpdir")));
        // only "access denied" (a Job of the test runner without breakaway) may stop it; then start() reports it
        org.junit.jupiter.api.Assumptions.assumeTrue(error != WindowsStart.ERROR_ACCESS_DENIED,
                "the test runner's Job object does not allow breakaway");
        assertEquals(0, error, "CreateProcessW failed with " + error);
    }
}
