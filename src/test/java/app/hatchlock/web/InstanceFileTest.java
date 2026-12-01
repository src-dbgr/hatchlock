package app.hatchlock.web;

import app.hatchlock.vault.VaultLock;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

class InstanceFileTest {

    private static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");

    @Test
    void aSecondStartFindsTheRunningInstance(@TempDir Path dir) throws Exception {
        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test")) {
            assertTrue(InstanceFile.running(dir).isEmpty(), "no file yet");
            try (InstanceFile instance = InstanceFile.publish(dir, server)) {
                assertNotNull(instance);
                Path file = dir.resolve(InstanceFile.NAME);
                assertEquals("port=" + server.port() + "\ntoken=" + server.sessionToken() + "\n", Files.readString(file, US_ASCII));
                if (POSIX) {
                    assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
                }
                assertTrue(VaultLock.isHeld(file), "the instance lock is held while it runs");
                assertEquals(Optional.of(new InstanceFile.Running(server.launchUrl(), "vault")), InstanceFile.running(dir));
                try (var files = Files.list(dir)) {
                    assertEquals(List.of(".instance", ".instance.lock"),
                            files.map(path -> path.getFileName().toString()).sorted().toList(), "no temporary file left behind");
                }
                assertThrows(InstanceFile.AlreadyRunningException.class, () -> InstanceFile.publish(dir, 1234, "B".repeat(43)),
                        "a second instance for the same folder");
            }
            assertFalse(Files.exists(dir.resolve(InstanceFile.NAME)), "deleted when the server stops");
            assertFalse(VaultLock.isHeld(dir.resolve(InstanceFile.NAME)));
        }
    }

    @Test
    void aFileWithoutItsLockIsStaleEvenIfTheServerAnswers(@TempDir Path dir) throws Exception {
        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test")) {
            // left behind by a crash: the right port and token, but nobody holds the lock
            writePrivate(dir.resolve(InstanceFile.NAME), "port=" + server.port() + "\ntoken=" + server.sessionToken() + "\n");
            assertTrue(InstanceFile.running(dir).isEmpty());

            try (InstanceFile instance = InstanceFile.publish(dir, server)) {
                assertNotNull(instance);
                assertEquals(server.launchUrl(), InstanceFile.running(dir).orElseThrow().url(), "replaced");
            }
        }
    }

    /** After a crash another local user may bind the old port: it must never receive the token. */
    @Test
    void anImpostorOnThePortNeverReceivesTheToken(@TempDir Path dir) throws Exception {
        List<String> authorizations = new CopyOnWriteArrayList<>();
        HttpServer impostor = plainServer();
        impostor.createContext("/", exchange -> {
            authorizations.add(String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
            byte[] body = "{\"vault\":{\"name\":\"vault\"}}".getBytes(US_ASCII);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        impostor.start();
        try (InstanceFile instance = InstanceFile.publish(dir, impostor.getAddress().getPort(), "A".repeat(43))) {
            assertNotNull(instance); // even with the lock held (e.g. a hung instance)
            assertTrue(InstanceFile.running(dir).isEmpty(), "it cannot answer the challenge");
            assertEquals(List.of("null"), authorizations, "one challenge, never the token");
        } finally {
            impostor.stop(0);
        }

        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test");
             InstanceFile instance = InstanceFile.publish(dir, server.port(), "A".repeat(43))) {
            assertNotNull(instance);
            assertTrue(InstanceFile.running(dir).isEmpty(), "a server with another token is not this one");
        }
    }

    /** The hand-off is one request, the challenge; its answer names the vault, the token is never sent. */
    @Test
    void theHandOffNeverSendsTheToken(@TempDir Path dir) throws Exception {
        String token = "T".repeat(43);
        List<String> requests = new CopyOnWriteArrayList<>();
        String[] vaultName = {"\"work\""};
        HttpServer instance = plainServer();
        instance.createContext("/", exchange -> {
            requests.add(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " "
                    + exchange.getRequestHeaders().getFirst("Authorization"));
            String proof = SessionToken.proof(token, exchange.getRequestHeaders().getFirst(WebServer.NONCE_HEADER));
            byte[] body = ("{\"proof\":\"" + proof + "\",\"vault\":" + vaultName[0] + "}").getBytes(US_ASCII);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        instance.start();
        try (InstanceFile file = InstanceFile.publish(dir, instance.getAddress().getPort(), token)) {
            assertNotNull(file);
            String url = "http://127.0.0.1:" + instance.getAddress().getPort() + "/#token=" + token;
            assertEquals(Optional.of(new InstanceFile.Running(url, "work")), InstanceFile.running(dir));
            assertEquals(List.of("POST /api/instance null"), requests);

            vaultName[0] = "\"../evil\"";
            assertEquals(Optional.of(new InstanceFile.Running(url, null)), InstanceFile.running(dir),
                    "an invalid vault name is never printed");
        } finally {
            instance.stop(0);
        }
    }

    @Test
    void untrustworthyFilesAreIgnored(@TempDir Path dir) throws Exception {
        Path file = dir.resolve(InstanceFile.NAME);
        String content = "port=80\ntoken=" + "A".repeat(43) + "\n";
        writePrivate(file, content);
        assertTrue(InstanceFile.read(file).isPresent());
        if (POSIX) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
            assertTrue(InstanceFile.read(file).isEmpty(), "readable by others");

            Path target = dir.resolve("elsewhere");
            writePrivate(target, content);
            Files.delete(file);
            Files.createSymbolicLink(file, target);
            assertTrue(InstanceFile.read(file).isEmpty(), "a symbolic link");
        }
    }

    @Test
    void malformedFilesAreIgnored(@TempDir Path dir) throws Exception {
        Path file = dir.resolve(InstanceFile.NAME);
        for (String content : new String[]{"", "port=80\n", "port=x\ntoken=" + "A".repeat(43) + "\n",
                "port=0\ntoken=" + "A".repeat(43) + "\n", "port=99999\ntoken=" + "A".repeat(43) + "\n",
                "port=80\ntoken=short\n", "port=80\ntoken=" + "A".repeat(43) + "\nmore\n", "x".repeat(1000)}) {
            writePrivate(file, content);
            assertTrue(InstanceFile.read(file).isEmpty(), content);
        }
        writePrivate(file, "port=80\ntoken=" + "A".repeat(43) + "\n");
        assertEquals(Optional.of(new InstanceFile.Address(80, "A".repeat(43))), InstanceFile.read(file));
    }

    @Test
    void closeKeepsAFileItDidNotWrite(@TempDir Path dir) throws Exception {
        InstanceFile first = InstanceFile.publish(dir, 1234, "A".repeat(43));
        writePrivate(dir.resolve(InstanceFile.NAME), "port=5678\ntoken=" + "B".repeat(43) + "\n");
        first.close();
        assertEquals(Optional.of(new InstanceFile.Address(5678, "B".repeat(43))), InstanceFile.read(dir.resolve(InstanceFile.NAME)));
        assertFalse(VaultLock.isHeld(dir.resolve(InstanceFile.NAME)), "the lock is released");

        InstanceFile second = InstanceFile.publish(dir, 5678, "B".repeat(43));
        second.close();
        second.close();
        assertFalse(Files.exists(dir.resolve(InstanceFile.NAME)));
    }

    /**
     * A plain JDK server on a free port. The JDK reads its limits once, with the first server of
     * the JVM: without them first, every WebServer of later tests ran without its limits (and a
     * rejected request with a slow body pinned a worker thread).
     */
    private static HttpServer plainServer() throws IOException {
        JdkServerLimits.apply();
        return HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
    }

    private static void writePrivate(Path file, String content) throws IOException {
        Files.writeString(file, content, US_ASCII);
        if (POSIX) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        }
    }
}
