package app.hatchlock;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class HardenedJvmTest {

    /** A value that must never be printed by the app: option variables can carry passwords. */
    private static final String SECRET = "-Djavax.net.ssl.trustStorePassword=s3cret-value";

    @Test
    void testJvmIsNotHardenedSoMainWouldRelaunch() {
        assertFalse(HardenedJvm.isRequested());
        assertFalse(HardenedJvm.isActive());
    }

    /** The output of a fresh JVM: its {@code key=value} lines (stdout) and its standard error. */
    private record Run(Map<String, String> values, String stdout, String errors, int exitCode) {
    }

    private static Run run(List<String> options, String mainClass, Map<String, String> environment, String... args)
            throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        List<String> command = new ArrayList<>();
        command.add(java);
        command.addAll(options);
        command.add("-cp");
        command.add(System.getProperty("java.class.path"));
        command.add(mainClass);
        command.addAll(List.of(args));
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.environment().keySet().removeAll(JvmOptions.VARIABLES);
        builder.environment().putAll(environment);
        Process process = builder.start();
        process.getOutputStream().close();
        String err;
        String out;
        try (var errors = process.getErrorStream()) {
            out = new String(process.getInputStream().readAllBytes(), UTF_8);
            err = new String(errors.readAllBytes(), UTF_8);
        }
        assertTrue(process.waitFor(60, TimeUnit.SECONDS));
        Map<String, String> values = new HashMap<>();
        for (String line : out.split("\\R")) {
            int eq = line.indexOf('=');
            if (eq > 0) {
                values.put(line.substring(0, eq), line.substring(eq + 1));
            }
        }
        return new Run(values, out, err, process.exitValue());
    }

    private static Run probe(Map<String, String> environment) throws Exception {
        return run(HardenedJvm.FLAGS, HardenedJvmProbe.class.getName(), environment);
    }

    /**
     * The relaunch starts the hardened JVM without the three option variables (applied after the command line,
     * they could undo any flag), says so in one note without their values, and the hardened JVM is intact.
     */
    @Test
    void theRelaunchLeavesTheOptionVariablesOut() throws Exception {
        Run run = run(List.of(), RelaunchFixture.class.getName(), Map.of(
                "JAVA_TOOL_OPTIONS", SECRET,
                "_JAVA_OPTIONS", "-XX:-DisableAttachMechanism",
                "JDK_JAVA_OPTIONS", "-Dhatchlock.test=1"));
        assertEquals(0, run.exitCode(), run.toString());
        assertEquals("", run.values().get("variables"), "none reaches the hardened JVM: " + run);
        assertEquals("true", run.values().get("requested"), run.toString());
        assertEquals("", run.values().get("weakenings"), run.toString());
        assertEquals("true", run.values().get("active"), run.toString());
        assertEquals("true", run.values().get("verify"), run.toString());
        assertEquals("", run.values().get("message"), "no note in the hardened JVM: " + run);
        List<String> notes = run.errors().lines().filter(line -> line.startsWith("Note:")).toList();
        assertEquals(List.of("Note: Java option variables are set in the environment (JAVA_TOOL_OPTIONS,"
                + " _JAVA_OPTIONS, JDK_JAVA_OPTIONS). Hatchlock ignores them and starts its JVM without them."),
                notes, run.errors());
        // the launcher's own JVM ("Picked up ...") applied them; the hardened JVM did not
        assertEquals(1, run.errors().lines().filter(line -> line.startsWith("Picked up _JAVA_OPTIONS")).count(),
                run.errors());
    }

    /** Without any option variable the relaunch adds no note. */
    @Test
    void theRelaunchIsSilentWithoutOptionVariables() throws Exception {
        Run run = run(List.of(), RelaunchFixture.class.getName(), Map.of());
        assertEquals(0, run.exitCode(), run.toString());
        assertEquals("true", run.values().get("active"), run.toString());
        assertEquals("", run.values().get("message"), run.toString());
        assertTrue(run.errors().lines().noneMatch(line -> line.startsWith("Note:")), run.toString());
    }

    /** Main itself, started hardened but with a flag undone: exit code 1 before it does anything. */
    @Test
    void mainExitsWithOneWhenTheHardeningWasUndone() throws Exception {
        Run run = run(HardenedJvm.FLAGS, Main.class.getName(), Map.of("_JAVA_OPTIONS", "-XX:-DisableAttachMechanism"),
                "passphrase");
        assertEquals(1, run.exitCode(), run.toString());
        assertTrue(run.errors().contains("Hatchlock does not start: the hardening of its JVM was undone"
                + " (DisableAttachMechanism)."), run.errors());
        assertTrue(run.values().isEmpty(), "nothing on standard output: " + run);
    }

    /**
     * The browser app started by the packaged app's own launcher (as from the Finder, the Dock, the Start menu or a
     * desktop entry, where nobody sees standard error) with a flag undone: besides the line on standard error it
     * opens a page in the browser. Here {@code open} and {@code xdg-open} are stubs that keep a copy of what they
     * were asked to open. The page names the setting and the variable but holds no value, and the private file is
     * gone afterwards. The same start through {@code hatch} opens nothing.
     */
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void theAppLauncherShowsTheRefusalInTheBrowser(@TempDir Path dir) throws Exception {
        Path bin = Files.createDirectories(dir.resolve("bin"));
        Path opened = dir.resolve("opened.txt");
        Path copy = dir.resolve("page.html");
        for (String opener : List.of("open", "xdg-open")) {
            Path stub = bin.resolve(opener);
            Files.writeString(stub, "#!/bin/sh\nprintf '%s\\n' \"$1\" > '" + opened + "'\ncp \"$1\" '" + copy + "'\n");
            assertTrue(stub.toFile().setExecutable(true));
        }
        Map<String, String> environment = Map.of(
                "_JAVA_OPTIONS", "-XX:-DisableAttachMechanism " + SECRET,
                "PATH", bin + java.io.File.pathSeparator + System.getenv("PATH"));

        Run hatch = run(launcher(dir.resolve("hatch")), Main.class.getName(), environment);
        assertEquals(1, hatch.exitCode(), hatch.toString());
        assertFalse(Files.exists(opened), "hatch prints the reason only");

        Run app = run(launcher(dir.resolve(Main.APP_LAUNCHER)), Main.class.getName(), environment);
        assertEquals(1, app.exitCode(), app.toString());
        assertTrue(app.errors().contains("Hatchlock does not start: the hardening of its JVM was undone"
                + " (DisableAttachMechanism). Java option variables are set in the environment (_JAVA_OPTIONS)"), app.errors());
        Path page = Path.of(Files.readString(opened).strip());
        assertTrue(page.getFileName().toString().startsWith("hatchlock-"), page.toString());
        assertFalse(Files.exists(page), "the private file is deleted once the browser has read it");
        String html = Files.readString(copy);
        assertTrue(html.contains("<li><code>DisableAttachMechanism</code></li>"), html);
        assertTrue(html.contains("<code>_JAVA_OPTIONS</code>"), html);
        assertFalse(html.contains("s3cret") || html.contains("trustStorePassword"), "no value: " + html);
        assertFalse(app.stdout().contains("s3cret"), app.stdout());
    }

    /**
     * The page is only a help: an opener that fails, that outlives the time limit with its output open, or a
     * temporary folder that cannot be used does not change the refusal. {@code JDK_JAVA_OPTIONS}, which the
     * packaged launcher does not read, is not named as a cause.
     */
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void theRefusalStandsWhateverHappensToThePage(@TempDir Path dir) throws Exception {
        Path copy = dir.resolve("page.html");
        Run failing = refusedWithOpener(dir, "cp \"$1\" '" + copy + "'\nexit 1\n", "-XX:-DisableAttachMechanism");
        assertEquals(1, failing.exitCode(), failing.toString());
        assertFalse(Files.readString(copy).contains("JDK_JAVA_OPTIONS"), Files.readString(copy));
        assertTrue(failing.errors().contains("are set in the environment (_JAVA_OPTIONS): unset them"),
                "standard error names the same variables as the page: " + failing.errors());

        long start = System.nanoTime();
        Run hanging = refusedWithOpener(dir, "(sleep 15; cp \"$1\" '" + dir.resolve("late.html") + "') &\nexec sleep 90\n",
                "-XX:-DisableAttachMechanism");
        assertEquals(1, hanging.exitCode(), hanging.toString());
        assertTrue(System.nanoTime() - start < 60_000_000_000L, "does not wait for the opener to end");
        assertTrue(Files.exists(dir.resolve("late.html")), "a slow browser still finds the page");

        Run noFolder = refusedWithOpener(dir, "exit 0\n",
                "-XX:-DisableAttachMechanism -Djava.io.tmpdir=" + dir.resolve("missing"));
        assertEquals(1, noFolder.exitCode(), noFolder.toString());
    }

    private static Run refusedWithOpener(Path dir, String script, String options) throws Exception {
        Path bin = Files.createDirectories(dir.resolve("bin"));
        for (String opener : List.of("open", "xdg-open")) {
            Path stub = bin.resolve(opener);
            Files.writeString(stub, "#!/bin/sh\n" + script);
            assertTrue(stub.toFile().setExecutable(true));
        }
        return run(launcher(dir.resolve(Main.APP_LAUNCHER)), Main.class.getName(), Map.of("_JAVA_OPTIONS", options,
                "JDK_JAVA_OPTIONS", "-Dnote=1", "PATH", bin + java.io.File.pathSeparator + System.getenv("PATH")));
    }

    /** The hardening flags as a packaged launcher at {@code launcher} passes them. */
    private static List<String> launcher(Path launcher) {
        List<String> options = new ArrayList<>(HardenedJvm.FLAGS);
        options.add("-Djpackage.app-path=" + launcher);
        return options;
    }


    /**
     * Options that load code or open the JVM, each set through a variable as a packaged launcher would apply it:
     * the boot class path, patched modules, a system class loader, security properties, the SQLite driver's
     * library path, JMX, and dynamically loaded agents.
     */
    @Test
    void codeLoadingOptionsAreDetected() throws Exception {
        Run run = probe(Map.of(
                "JAVA_TOOL_OPTIONS", "-Xbootclasspath/a:/nonexistent --patch-module=java.sql=/nonexistent"
                        + " -Djava.system.class.loader=" + PassThroughClassLoader.class.getName()
                        + " -Djava.security.properties=/nonexistent -Dorg.sqlite.lib.path=/nonexistent",
                "_JAVA_OPTIONS", "-Dcom.sun.management.jmxremote -XX:+EnableDynamicAgentLoading"));
        assertEquals(List.of("EnableDynamicAgentLoading", "-Xbootclasspath...", "--patch-module...",
                        "-Djava.system.class.loader...", "-Djava.security.properties...", "-Dorg.sqlite....",
                        "-Dcom.sun.management...."),
                List.of(run.values().get("weakenings").split(";")), run.toString());
        assertEquals("false", run.values().get("verify"), run.toString());
    }

    /**
     * A packaged JVM ({@code jpackage.app-version} set, as a jpackage launcher does) whose class path is more than
     * the app's own code (here the test class path, as {@code -Djava.class.path} in {@code _JAVA_OPTIONS} could put
     * a jar ahead of the app's) is refused; the same JVM unpackaged is not.
     */
    @Test
    void aPackagedJvmWithAnotherClassPathIsRefused() throws Exception {
        List<String> packaged = new ArrayList<>(List.of("-Djpackage.app-version=1.0"));
        packaged.addAll(HardenedJvm.FLAGS);
        Run run = run(packaged, HardenedJvmProbe.class.getName(), Map.of());
        assertEquals("java.class.path", run.values().get("weakenings"), run.toString());
        assertEquals("false", run.values().get("verify"), run.toString());
        assertEquals("", probe(Map.of()).values().get("weakenings"), "unpackaged, the class path is not checked");
    }

    /**
     * The relay of the browser bridge with its own flags: a flag undone through {@code _JAVA_OPTIONS} ends it with
     * its own exit code and one line on standard error, and nothing on standard output (the browser's pipe).
     */
    @Test
    void theRelayRefusesAWeakenedJvm() throws Exception {
        Run run = run(app.hatchlock.bridge.relay.Relay.JVM_FLAGS, "app.hatchlock.bridge.relay.Relay",
                Map.of("_JAVA_OPTIONS", "-XX:-DisableAttachMechanism " + SECRET), "chrome-extension://abc/");
        assertEquals(4, run.exitCode(), run.toString());
        assertEquals("", run.stdout(), "nothing on the browser's pipe");
        List<String> lines = run.errors().lines().filter(line -> line.startsWith("hatchlock-bridge:")).toList();
        assertEquals(List.of("hatchlock-bridge: does not start, the hardening of its JVM was undone"
                + " (DisableAttachMechanism); Java option variables are set in the browser's environment"
                + " (_JAVA_OPTIONS): unset them and restart the browser."), lines, run.errors());
        assertFalse(run.errors().lines().filter(line -> !line.startsWith("Picked up")).anyMatch(
                line -> line.contains("s3cret")), run.errors());
    }

    /**
     * A flag undone by {@code _JAVA_OPTIONS} (applied after the command line) is still on the command line, but not
     * in effect: the hardened JVM sees it and refuses to start, naming the setting and the variable, not the value.
     */
    @Test
    void aFlagUndoneThroughJavaOptionsIsDetected() throws Exception {
        Run run = probe(Map.of("_JAVA_OPTIONS", "-XX:-DisableAttachMechanism " + SECRET));
        assertEquals("true", run.values().get("requested"), "the command line still has the flag: " + run);
        assertEquals("false", run.values().get("active"), run.toString());
        assertEquals("DisableAttachMechanism", run.values().get("weakenings"), run.toString());
        assertEquals("false", run.values().get("verify"), run.toString());
        String message = run.values().get("message");
        assertTrue(message.startsWith("Hatchlock does not start: the hardening of its JVM was undone"
                + " (DisableAttachMechanism)."), message);
        assertTrue(message.endsWith("Java option variables are set in the environment (_JAVA_OPTIONS):"
                + " unset them and start again."), message);
        assertFalse(message.contains("s3cret"), message);
    }

    /**
     * Each kind of weakening. {@code JAVA_TOOL_OPTIONS} comes before the command line, so it can only add options
     * the flags leave alone (a heap dump, an error command, shared binds); {@code _JAVA_OPTIONS} comes after it
     * and overrides them.
     */
    @Test
    void otherWeakeningsAreDetected() throws Exception {
        Run run = probe(Map.of(
                "JAVA_TOOL_OPTIONS", "-XX:+HeapDumpOnOutOfMemoryError -XX:OnError=true -Dsun.net.useExclusiveBind=false"
                        + " -XX:+UsePerfData -Dsun.net.httpserver.maxReqTime=1000",
                "_JAVA_OPTIONS", "-Dsun.net.httpserver.maxReqTime=1000 -XX:+CreateCoredumpOnCrash"
                        + " -XX:-SuppressFatalErrorMessage -Dsun.net.useExclusiveBind=false"));
        // UsePerfData and useExclusiveBind from JAVA_TOOL_OPTIONS are overridden by the command line; those of
        // _JAVA_OPTIONS are not (each reported once)
        assertEquals(List.of("CreateCoredumpOnCrash", "SuppressFatalErrorMessage", "sun.net.useExclusiveBind",
                        "sun.net.httpserver.maxReqTime", "HeapDumpOnOutOfMemoryError", "OnError"),
                List.of(run.values().get("weakenings").split(";")), run.toString());
        assertEquals("false", run.values().get("verify"), run.toString());
    }

    /** An agent loaded through an option variable (here the JDK's debugger agent) is a weakening. */
    @Test
    void anAgentIsDetected() throws Exception {
        Run run = probe(Map.of("JAVA_TOOL_OPTIONS",
                "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:0"));
        assertEquals("-agentlib:...", run.values().get("weakenings"), run.toString());
        assertEquals("false", run.values().get("verify"), run.toString());
    }

    /**
     * An option variable that leaves the hardening intact (as a packaged launcher would apply it) only gets a
     * note, without its value.
     */
    @Test
    void aHarmlessOptionVariableOnlyGetsANote() throws Exception {
        Run run = probe(Map.of("JAVA_TOOL_OPTIONS", SECRET));
        assertEquals("true", run.values().get("active"), run.toString());
        assertEquals("true", run.values().get("verify"), run.toString());
        assertEquals("Note: Java option variables are set in the environment (JAVA_TOOL_OPTIONS)."
                + " Hatchlock does not need them; the hardening of its JVM is intact.", run.values().get("message"));
    }

    /**
     * {@code JDK_JAVA_OPTIONS} is read by the {@code java} command, not by a packaged launcher: there it neither
     * gets a note nor is named as a cause, as on the page. Started with {@code java} it applies and is named.
     */
    @Test
    void theJavaCommandsVariableIsNamedOnlyWhereItApplies() throws Exception {
        Map<String, String> environment = Map.of("JDK_JAVA_OPTIONS", SECRET);
        List<String> packaged = new ArrayList<>(launcher(Path.of("/opt/hatchlock/bin/hatch")));
        assertEquals("", run(packaged, HardenedJvmProbe.class.getName(), environment).values().get("message"));
        packaged.add("-XX:+UsePerfData");
        assertEquals("Hatchlock does not start: the hardening of its JVM was undone (UsePerfData).",
                run(packaged, HardenedJvmProbe.class.getName(), environment).values().get("message"));
        assertEquals("Note: Java option variables are set in the environment (JDK_JAVA_OPTIONS)."
                + " Hatchlock does not need them; the hardening of its JVM is intact.",
                probe(environment).values().get("message"));
    }

    /**
     * The check needs jdk.management: it works with the modules of the runtime image (Package.MODULES), and
     * without that module it cannot read the options and refuses instead of passing.
     */
    @Test
    void theCheckRunsWithTheModulesOfTheRuntimeImage() throws Exception {
        Matcher m = Pattern.compile("MODULES = List\\.of\\(([^)]*)\\)")
                .matcher(Files.readString(Path.of("packaging/Package.java")));
        assertTrue(m.find(), "Package.MODULES not found");
        String modules = m.group(1).replace("\"", "").replace(" ", "");
        List<String> options = new ArrayList<>(List.of("--limit-modules", modules));
        options.addAll(HardenedJvm.FLAGS);
        Run run = run(options, HardenedJvmProbe.class.getName(), Map.of());
        assertEquals("true", run.values().get("active"), run.toString());

        options.set(1, modules.replace(",jdk.management", ""));
        Run without = run(options, HardenedJvmProbe.class.getName(), Map.of());
        assertEquals("false", without.values().get("verify"), without.toString());
        assertTrue(without.values().get("weakenings").startsWith("the JVM's options cannot be read"), without.toString());
    }

    @Test
    void flagsSelectANonMovingCollectorAndBlockDumps() {
        assertTrue(HardenedJvm.FLAGS.contains("-XX:+UseEpsilonGC"));
        assertTrue(HardenedJvm.FLAGS.contains("-XX:+DisableAttachMechanism"));
        assertTrue(HardenedJvm.FLAGS.contains("-XX:-CreateCoredumpOnCrash"));
        assertTrue(HardenedJvm.FLAGS.contains("-XX:+SuppressFatalErrorMessage"), "no hs_err file with memory contents");
        // the unlock flag must precede the experimental option
        assertTrue(HardenedJvm.FLAGS.indexOf("-XX:+UnlockExperimentalVMOptions") < HardenedJvm.FLAGS.indexOf("-XX:+UseEpsilonGC"));
    }

    /** Windows: a false from JAVA_TOOL_OPTIONS or JDK_JAVA_OPTIONS loses against the command line. */
    @Test
    void flagsKeepThePortExclusive() {
        assertTrue(HardenedJvm.FLAGS.contains("-D" + Main.USE_EXCLUSIVE_BIND + "=true"));
        assertTrue(Main.exclusiveBindRefusal("Windows 11", "true").isEmpty(), "the pinned value passes the start check");
    }

    /**
     * The JDK reads the limits of its HTTP server once, with the first server of the JVM: on the
     * command line they hold no matter which class is loaded first.
     */
    @Test
    void flagsCarryTheLimitsOfTheWebServer() {
        assertTrue(HardenedJvm.FLAGS.contains("-Dsun.net.httpserver.drainAmount=0"), "a slow body never pins a thread");
        assertTrue(HardenedJvm.FLAGS.contains("-Dsun.net.httpserver.maxReqTime=10"));
        assertTrue(HardenedJvm.FLAGS.contains("-Djdk.httpserver.maxConnections=32"));
        assertTrue(HardenedJvm.FLAGS.containsAll(app.hatchlock.web.JdkServerLimits.jvmOptions()));
    }

    /**
     * The browser app holds both loopback addresses: the command line pins Java to both IP versions
     * (it wins over the option variables but _JAVA_OPTIONS), and an IPv4-only Java is no weakening
     * that refuses the start, since the browser app refuses on its own and the commands work.
     */
    @Test
    void flagsPinBothIpVersionsWithoutRefusingTheCommands() {
        assertTrue(HardenedJvm.FLAGS.contains("-Djava.net.preferIPv4Stack=false"));
        assertEquals(HardenedJvm.IPV4_STACK_PIN, "-Djava.net.preferIPv4Stack=false");
        assertFalse(HardenedJvm.checkedFlags().contains(HardenedJvm.IPV4_STACK_PIN));
        assertEquals(HardenedJvm.FLAGS.size() - 1, HardenedJvm.checkedFlags().size());
    }

    /**
     * A launcher stopped with SIGTERM stops its hardened child as well (which would otherwise
     * keep the vault lock and the instance file) and exits with the child's exit code.
     */
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void stoppingTheLauncherStopsTheHardenedProcess() throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        Process launcher = new ProcessBuilder(java, "-cp", System.getProperty("java.class.path"),
                LauncherFixture.class.getName()).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try {
            long childPid;
            try (BufferedReader out = new BufferedReader(new InputStreamReader(launcher.getInputStream(), US_ASCII))) {
                childPid = Long.parseLong(out.readLine().strip());
                ProcessHandle child = ProcessHandle.of(childPid).orElseThrow();
                assertTrue(child.isAlive());

                launcher.destroy(); // SIGTERM
                assertTrue(launcher.waitFor(HardenedJvm.STOP_SECONDS + 10, TimeUnit.SECONDS), "the launcher ends");
                assertEquals(128 + 15, launcher.exitValue(), "with the exit code of the child (ended by SIGTERM)");
                assertDoesNotThrow(() -> child.onExit().get(5, TimeUnit.SECONDS), "the child is gone");
            }
        } finally {
            launcher.destroyForcibly();
        }
    }
}
