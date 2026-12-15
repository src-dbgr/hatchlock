package app.hatchlock;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

class HardenedJvmTest {

    @Test
    void testJvmIsNotHardenedSoMainWouldRelaunch() {
        assertFalse(HardenedJvm.isActive());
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
        assertTrue(HardenedJvm.FLAGS.contains("-Djdk.httpserver.maxConnections=16"));
        assertTrue(HardenedJvm.FLAGS.containsAll(app.hatchlock.web.JdkServerLimits.jvmOptions()));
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
