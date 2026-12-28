package app.hatchlock;

import app.hatchlock.bridge.relay.Relay;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Core dumps are off in a process that called {@link CoreDumps#prevent()}: each case runs {@link CoreDumpsProbe}
 * in a fresh JVM with the JVM options of the shipped launchers (so the native-access flag is the one that ships),
 * since the change cannot be undone in the test JVM.
 */
class CoreDumpsTest {

    private static Map<String, String> probe(List<String> flags, StringBuilder errors, String... args)
            throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        List<String> command = new ArrayList<>();
        command.add(java);
        command.addAll(flags);
        command.add("-cp");
        command.add(System.getProperty("java.class.path"));
        command.add(CoreDumpsProbe.class.getName());
        command.addAll(List.of(args));
        Process process = new ProcessBuilder(command).start();
        process.getOutputStream().close();
        byte[] err = process.getErrorStream().readAllBytes();
        String out = new String(process.getInputStream().readAllBytes(), UTF_8);
        assertTrue(process.waitFor(60, TimeUnit.SECONDS));
        errors.append(new String(err, UTF_8));
        assertEquals(0, process.exitValue(), out + errors);
        Map<String, String> values = new HashMap<>();
        for (String line : out.split("\\R")) {
            int eq = line.indexOf('=');
            if (eq > 0) {
                values.put(line.substring(0, eq), line.substring(eq + 1));
            }
        }
        return values;
    }

    /** Linux: not dumpable ({@code PR_GET_DUMPABLE} is 0) and {@code RLIMIT_CORE} 0, soft and hard. */
    @Test
    @EnabledOnOs(OS.LINUX)
    void onLinuxTheAppProcessIsNotDumpableAndHasNoCoreLimit() throws Exception {
        for (List<String> flags : List.of(HardenedJvm.FLAGS, Relay.JVM_FLAGS)) {
            StringBuilder errors = new StringBuilder();
            Map<String, String> state = probe(flags, errors);
            assertEquals("1", state.get("before.dumpable"), "a fresh JVM is dumpable: " + state);
            assertEquals("true", state.get("ok"), state.toString());
            assertEquals("0", state.get("after.dumpable"), state.toString());
            assertEquals("0,0", state.get("after.core"), state.toString());
            assertEquals(state.get("before.ifInet6"), state.get("after.ifInet6"),
                    "/proc/net/if_inet6 (InstanceFile) seen alike: " + state);
            assertFalse(errors.toString().contains("WARNING"), "no restricted-method warning: " + errors);
        }
    }

    /** macOS: {@code RLIMIT_CORE} 0, soft and hard (the hard limit is unlimited by default). */
    @Test
    @EnabledOnOs(OS.MAC)
    void onMacOsTheAppProcessHasNoCoreLimit() throws Exception {
        for (List<String> flags : List.of(HardenedJvm.FLAGS, Relay.JVM_FLAGS)) {
            StringBuilder errors = new StringBuilder();
            Map<String, String> state = probe(flags, errors);
            assertNotEquals("0,0", state.get("before.core"), "the hard limit starts above 0: " + state);
            assertEquals("true", state.get("ok"), state.toString());
            assertEquals("0,0", state.get("after.core"), state.toString());
            assertEquals("-1", state.get("after.dumpable"), "no prctl on macOS: " + state);
            assertFalse(errors.toString().contains("WARNING"), "no restricted-method warning: " + errors);
        }
    }

    /** Windows: nothing to do (see CoreDumps#prevent), and nothing reported. */
    @Test
    @EnabledOnOs(OS.WINDOWS)
    void onWindowsNothingIsDoneAndNothingFails() {
        CoreDumps.Result result = CoreDumps.prevent();
        assertTrue(result.ok(), result.toString());
        assertEquals("", result.warning());
    }

    @Test
    void aFailureIsShownAsOneWarningLine() {
        CoreDumps.Result failed = new CoreDumps.Result("Linux",
                List.of("prctl(PR_SET_DUMPABLE): errno 22", "setrlimit(RLIMIT_CORE): IllegalCallerException"));
        assertFalse(failed.ok());
        assertTrue(failed.warning().startsWith("Warning: core dumps could not be turned off on Linux ("));
        assertTrue(failed.warning().contains("errno 22; setrlimit(RLIMIT_CORE): IllegalCallerException"));
        assertFalse(failed.warning().contains("\n"));
        assertEquals("", new CoreDumps.Result("macOS", List.of()).warning());
    }

    /** Without native access allowed ({@code --illegal-native-access=deny}) the probe still runs and reports it. */
    @Test
    @EnabledOnOs({OS.LINUX, OS.MAC})
    void withoutNativeAccessItFailsVisiblyButDoesNotStop() throws Exception {
        StringBuilder errors = new StringBuilder();
        Map<String, String> state = probe(List.of("--illegal-native-access=deny"), errors, "first");
        assertEquals("false", state.get("ok"), state.toString());
        assertTrue(state.get("failures").contains("IllegalCallerException"), state.toString());
    }
}
