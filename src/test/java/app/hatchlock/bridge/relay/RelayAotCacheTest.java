package app.hatchlock.bridge.relay;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The packaged relay names an AOT cache ({@code -XX:AOTCache}, packaging/RelayCache.java). If that cache cannot be
 * used (missing, damaged, from another JVM build or jar), the JVM starts without it and says so; with the relay's
 * JVM options it says so on standard error only, since standard output is the browser's pipe.
 */
class RelayAotCacheTest {

    @TempDir
    Path home;

    @Test
    void aMissingCacheIsReportedOnStandardErrorAndTheRelayAnswers() throws Exception {
        assertAnswersWithCache(home.resolve("missing.aot"));
    }

    @Test
    void aDamagedCacheIsReportedOnStandardErrorAndTheRelayAnswers() throws Exception {
        Path cache = home.resolve("damaged.aot");
        Files.write(cache, "not an AOT cache, just bytes".repeat(1000).getBytes(UTF_8));
        assertAnswersWithCache(cache);
    }

    /** The relay with its JVM options and the cache option, as the launcher starts it; one status exchange. */
    private void assertAnswersWithCache(Path cache) throws Exception {
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        command.addAll(Relay.JVM_FLAGS);
        command.add("-XX:AOTCache=" + cache);
        command.add("-Duser.home=" + home); // no instances folder: NOT_RUNNING, and never the user's own
        command.addAll(List.of("-cp", System.getProperty("java.class.path"), Relay.class.getName(),
                "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"));
        Path stderr = home.resolve("stderr.txt");
        Process relay = new ProcessBuilder(command).redirectError(stderr.toFile()).start();
        try {
            OutputStream in = relay.getOutputStream();
            InputStream out = relay.getInputStream();
            byte[] request = "{\"type\":\"status\",\"proto\":2}".getBytes(UTF_8);
            in.write(ByteBuffer.allocate(4).order(ByteOrder.nativeOrder()).putInt(request.length).array());
            in.write(request);
            in.flush();
            int length = ByteBuffer.wrap(out.readNBytes(4)).order(ByteOrder.nativeOrder()).getInt();
            assertEquals("{\"type\":\"status\",\"proto\":2,\"state\":\"NOT_RUNNING\"}",
                    new String(out.readNBytes(length), UTF_8), "the first bytes on standard output are the answer");
            in.close();
            assertArrayEquals(new byte[0], out.readAllBytes(), "nothing else on standard output");
            assertTrue(relay.waitFor(30, TimeUnit.SECONDS));
            assertEquals(0, relay.exitValue());
            String errors = Files.readString(stderr);
            assertTrue(errors.contains("[aot]") && errors.contains("Unable to map shared spaces"), errors);
        } finally {
            relay.destroyForcibly();
        }
    }
}
