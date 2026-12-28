package app.hatchlock.web;

import app.hatchlock.vault.VaultLock;
import app.hatchlock.web.InstanceFile.Lookup;
import app.hatchlock.web.InstanceFile.Network;
import app.hatchlock.web.InstanceFile.Running;
import app.hatchlock.web.InstanceFile.Status;
import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The server side of the move to {@code http://localhost} (docs/concepts/unlock-and-recovery.md,
 * section 6, phase L), end to end over real sockets: both listeners, the guard table, challenge
 * v2 bound to the accepting listener, the {@code hosts=} line and the hand-off of a starter to a
 * real instance.
 */
class LocalhostServerTest {

    private static final String VERSION = app.hatchlock.Version.current().orElseThrow();
    private static final String NONCE = "n".repeat(43);

    @TempDir
    Path temp;

    private final List<AutoCloseable> closing = new ArrayList<>();

    @AfterEach
    void stop() throws Exception {
        for (AutoCloseable closeable : closing.reversed()) {
            closeable.close();
        }
    }

    /** A real server on both loopback addresses; skipped on a system without an IPv6 loopback. */
    private WebServer dualServer() throws IOException {
        WebServer server;
        try {
            server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false);
        } catch (WebModeRefusedException e) {
            assumeTrue(false, "no IPv6 loopback here: " + e.getMessage());
            throw e;
        }
        closing.add(server);
        return server;
    }

    private static String token(WebServer server) {
        return server.launchUrl().substring(server.launchUrl().indexOf("#token=") + "#token=".length());
    }

    /** Sends a raw request to one listener and returns the whole response. */
    private static String raw(String address, int port, String request) throws IOException {
        try (Socket socket = new Socket(InetAddress.getByName(address), port)) {
            socket.setSoTimeout(5_000);
            OutputStream out = socket.getOutputStream();
            out.write(request.getBytes(US_ASCII));
            out.flush();
            InputStream in = socket.getInputStream();
            return new String(in.readAllBytes(), US_ASCII);
        }
    }

    private static String challenge(String address, int port, String host) throws IOException {
        return raw(address, port, "POST /api/instance HTTP/1.1\r\nHost: " + host + "\r\nX-Spm-Nonce: " + NONCE
                + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }

    private static String proofOf(String response) throws IOException {
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
        JsonNode body = Http.JSON.readTree(response.substring(response.indexOf("\r\n\r\n") + 4));
        return body.get("proof").asText();
    }

    @Test
    void theAppListensOnBothLoopbackAddressesAndOpensLocalhost() throws Exception {
        WebServer server = dualServer();
        int port = server.port();
        assertEquals(List.of("127.0.0.1:" + port, "[::1]:" + port), server.listenerAddresses(), "the constant A strings");
        assertEquals(InstanceFile.HOSTS_DUAL, server.hosts());
        assertEquals("http://localhost:" + port, server.origin());
        assertTrue(server.launchUrl().startsWith("http://localhost:" + port + "/#token="), server.launchUrl());
        for (String address : List.of("127.0.0.1", "::1")) {
            assertTrue(raw(address, port, "GET / HTTP/1.1\r\nHost: localhost:" + port + "\r\nConnection: close\r\n\r\n")
                    .startsWith("HTTP/1.1 200"), "the page on " + address);
            assertTrue(raw(address, port, "GET / HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n")
                    .startsWith("HTTP/1.1 403"), "an IP literal typed by hand: 403 on " + address);
        }
        try (HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build()) {
            HttpResponse<String> state = client.send(HttpRequest.newBuilder(URI.create(server.origin() + "/api/state"))
                    .header("Authorization", "Bearer " + token(server)).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, state.statusCode(), "through the name localhost, as a browser");
        }
    }

    /**
     * The proof is computed from the listener that accepted the connection, never from {@code Host}:
     * a request to the IPv4 listener that claims {@code Host: [::1]:P} gets no IPv6 proof (the guard
     * refuses it), and each listener's proof names its own address.
     */
    @Test
    void theChallengeIsBoundToTheAcceptingListener() throws Exception {
        WebServer server = dualServer();
        int port = server.port();
        String token = token(server);
        String ipv4 = proofOf(challenge("127.0.0.1", port, "127.0.0.1:" + port));
        String ipv6 = proofOf(challenge("::1", port, "[::1]:" + port));
        assertEquals(SessionToken.proofV2(token, NONCE, "127.0.0.1:" + port), ipv4);
        assertEquals(SessionToken.proofV2(token, NONCE, "[::1]:" + port), ipv6);
        assertNotEquals(ipv4, ipv6);

        assertTrue(challenge("127.0.0.1", port, "[::1]:" + port).startsWith("HTTP/1.1 403"),
                "the IPv4 listener never answers for [::1]");
        assertTrue(challenge("::1", port, "127.0.0.1:" + port).startsWith("HTTP/1.1 403"),
                "the IPv6 listener never answers for 127.0.0.1");
        assertTrue(challenge("127.0.0.1", port, "localhost:" + port).startsWith("HTTP/1.1 403"),
                "never on the name");
        assertTrue(raw("127.0.0.1", port, "POST /api/instance HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nOrigin: http://localhost:"
                + port + "\r\nX-Spm-Nonce: " + NONCE + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .startsWith("HTTP/1.1 403"), "never from a web page");

        JsonNode answer = Http.JSON.readTree(challengeBody(challenge("::1", port, "[::1]:" + port)));
        assertEquals("vault", answer.get("vault").asText());
        assertEquals(VERSION, answer.get("version").asText());
        assertFalse(answer.toString().contains(token));
    }

    private static String challengeBody(String response) {
        return response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    /** What a starter does: java.net.http to http://[::1]:P/ sends exactly that literal as Host, and the guard accepts it. */
    @Test
    void javaNetHttpSendsTheIpv6LiteralAndTheGuardAcceptsIt() throws Exception {
        List<String> hosts = new CopyOnWriteArrayList<>();
        JdkServerLimits.apply();
        HttpServer recorder;
        try {
            recorder = HttpServer.create(new InetSocketAddress(InetAddress.getByName("::1"), 0), 0);
        } catch (IOException e) {
            assumeTrue(false, "no IPv6 loopback here: " + e);
            throw e;
        }
        recorder.createContext("/", exchange -> {
            hosts.add(exchange.getRequestHeaders().getFirst("Host"));
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        recorder.start();
        closing.add(() -> recorder.stop(0));
        int recorderPort = recorder.getAddress().getPort();
        try (HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build()) {
            client.send(HttpRequest.newBuilder(URI.create("http://[::1]:" + recorderPort + "/api/instance"))
                    .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.discarding());

            WebServer server = dualServer();
            HttpResponse<String> response = client.send(HttpRequest.newBuilder(
                            URI.create("http://[::1]:" + server.port() + "/api/instance"))
                    .header(WebServer.NONCE_HEADER, NONCE).POST(HttpRequest.BodyPublishers.noBody()).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, response.statusCode(), "accepted end to end");
            assertEquals(SessionToken.proofV2(token(server), NONCE, "[::1]:" + server.port()),
                    Http.JSON.readTree(response.body()).get("proof").asText());
        }
        assertEquals(List.of("[::1]:" + recorderPort), hosts);
    }

    // ---- hand-off from a starter of this version (the 1.5 starter's code) to a real instance ----

    private InstanceDirectory local() throws IOException {
        return new InstanceDirectory(Files.createDirectories(temp.resolve("home")),
                List.of(".local", "state", "hatchlock", "instances"), PrivateFiles.forCurrentUser());
    }

    private static Network network(boolean ipv6AbsentForGood) {
        return new Network() {
            @Override
            public InetAddress[] resolve(String name) throws UnknownHostException {
                return new InetAddress[] {InetAddress.getByName("127.0.0.1"), InetAddress.getByName("::1")};
            }

            @Override
            public boolean ipv6LoopbackAbsentForGood() {
                return ipv6AbsentForGood;
            }
        };
    }

    @Test
    void aStarterHandsOffToARealInstanceThroughItsProto2File() throws Exception {
        WebServer server = dualServer();
        Path folder = Files.createDirectories(temp.resolve("vaults"));
        InstanceDirectory local = local();
        try (InstanceFile instance = InstanceFile.publish(local, folder, server.port(), server.sessionToken(), server.hosts())) {
            String content = Files.readString(local.path().resolve(InstanceFile.id(folder) + ".instance"), US_ASCII);
            assertTrue(content.startsWith("proto=2\nport=" + server.port() + "\ntoken=" + server.sessionToken()
                    + "\nhosts=127.0.0.1,::1\nfolder="), content);
            assertNotNull(instance);
            assertEquals(new Lookup(Status.RUNNING, new Running(server.launchUrl(), "vault", VERSION)),
                    InstanceFile.find(local, folder, network(false)));
        }
    }

    /**
     * Linux without any IPv6 stack: the instance holds 127.0.0.1 only and says so in its file; a
     * starter hands off only on a system where ::1 cannot appear.
     */
    @Test
    void anIpv4OnlyInstanceWritesItsHostsLine() throws Exception {
        WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false,
                System::nanoTime, System::currentTimeMillis,
                LoopbackListeners.bind(LoopbackListeners.Plan.IPV4_ONLY, LoopbackListeners.Binder.SYSTEM));
        closing.add(server);
        assertEquals(InstanceFile.HOSTS_IPV4, server.hosts());
        assertEquals(List.of("127.0.0.1:" + server.port()), server.listenerAddresses());
        Path folder = Files.createDirectories(temp.resolve("vaults"));
        InstanceDirectory local = local();
        try (InstanceFile instance = InstanceFile.publish(local, folder, server.port(), server.sessionToken(), server.hosts())) {
            assertNotNull(instance);
            assertTrue(Files.readString(local.path().resolve(InstanceFile.id(folder) + ".instance"), US_ASCII)
                    .contains("\nhosts=127.0.0.1\n"));
            assertEquals(Lookup.of(Status.RESTART), InstanceFile.find(local, folder, network(false)));
            assertEquals(new Lookup(Status.RUNNING, new Running(server.launchUrl(), "vault", VERSION)),
                    InstanceFile.find(local, folder, network(true)));
        }
        assertThrows(IllegalArgumentException.class,
                () -> InstanceFile.publish(local, folder, 1, "A".repeat(43), "::1"), "only the two hosts lines");
    }

    /**
     * A squatter on [::1]:P relays the starter's nonce to the real instance's IPv4 listener and
     * passes the answer off as its own: the proof names 127.0.0.1, so the starter opens nothing.
     */
    @Test
    void aRelayingSquatterFailsChallengeV2AgainstARealInstance() throws Exception {
        WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false,
                System::nanoTime, System::currentTimeMillis,
                LoopbackListeners.bind(LoopbackListeners.Plan.IPV4_ONLY, LoopbackListeners.Binder.SYSTEM));
        closing.add(server);
        int port = server.port();
        List<String> relayed = new CopyOnWriteArrayList<>();
        HttpServer squatter;
        try {
            squatter = HttpServer.create(new InetSocketAddress(InetAddress.getByName("::1"), port), 0);
        } catch (IOException e) {
            assumeTrue(false, "no IPv6 loopback here, or the port is taken: " + e);
            throw e;
        }
        squatter.createContext("/", exchange -> {
            String nonce = exchange.getRequestHeaders().getFirst(WebServer.NONCE_HEADER);
            relayed.add(nonce);
            String answer = challengeBody(raw("127.0.0.1", port, "POST /api/instance HTTP/1.1\r\nHost: 127.0.0.1:" + port
                    + "\r\nX-Spm-Nonce: " + nonce + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
            byte[] body = answer.getBytes(US_ASCII);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        squatter.start();
        closing.add(() -> squatter.stop(0));

        Path folder = Files.createDirectories(temp.resolve("vaults"));
        InstanceDirectory local = local();
        Path directory = local.create();
        try (VaultLock lock = VaultLock.acquireFile(directory.resolve(InstanceFile.id(folder) + ".lock"))) {
            assertNotNull(lock);
            Path file = directory.resolve(InstanceFile.id(folder) + ".instance");
            Files.writeString(file, "proto=2\nport=" + port + "\ntoken=" + server.sessionToken() + "\nhosts=127.0.0.1,::1\n",
                    US_ASCII);
            if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                Files.setPosixFilePermissions(file, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
            }
            assertEquals(Lookup.of(Status.ALARM), InstanceFile.find(local, folder, network(false)));
            assertEquals(1, relayed.size(), "the squatter was asked and relayed");
        }
    }

    private static String pageProofRequest(int port, String method, String nonceLine) {
        return method + " /api/proof HTTP/1.1\r\nHost: localhost:" + port + "\r\nOrigin: http://localhost:" + port + "\r\n"
                + nonceLine + "Content-Length: 0\r\nConnection: close\r\n\r\n";
    }

    /**
     * The page proof on both listeners: without the token, bound to the origin, never the token
     * itself; a wrong method or nonce gets no proof, and asking is no activity (it carries no token).
     */
    @Test
    void thePageProofAnswersWithoutTheToken() throws Exception {
        WebServer server = dualServer();
        int port = server.port();
        String token = token(server);
        String nonceLine = WebServer.PROOF_NONCE_HEADER + ": " + NONCE + "\r\n";
        for (String address : List.of("127.0.0.1", "::1")) {
            String response = raw(address, port, pageProofRequest(port, "GET", nonceLine));
            assertEquals(SessionToken.pageProof(token, NONCE, "http://localhost:" + port), proofOf(response), address);
            assertFalse(response.contains(token), "the token is never in the answer");
            assertTrue(response.toLowerCase(java.util.Locale.ROOT).contains("cache-control: no-store"), response);
        }
        assertTrue(raw("127.0.0.1", port, pageProofRequest(port, "POST", nonceLine)).startsWith("HTTP/1.1 405"));
        assertTrue(raw("127.0.0.1", port, pageProofRequest(port, "GET", "")).startsWith("HTTP/1.1 400"), "no nonce");
        assertTrue(raw("127.0.0.1", port, pageProofRequest(port, "GET", WebServer.PROOF_NONCE_HEADER + ": short\r\n"))
                .startsWith("HTTP/1.1 400"), "a nonce of the wrong form");
        assertTrue(raw("127.0.0.1", port, "GET /api/proof HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n" + nonceLine
                + "Connection: close\r\n\r\n").startsWith("HTTP/1.1 403"), "only on the name localhost");
    }

    /**
     * What any website can send without a preflight (a GET without the nonce header, a POST) must not use
     * up the page proof's budget, which every request of an open tab depends on, Lock and Quit included:
     * it counts as a rejected request. Well-formed proof requests still have their own limit.
     */
    @Test
    void malformedProofRequestsDoNotUseUpTheProofBudget() throws Exception {
        AtomicLong clock = new AtomicLong(); // frozen: no bucket refills
        WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false, clock::get);
        closing.add(server);
        int port = server.port();
        String nonceLine = WebServer.PROOF_NONCE_HEADER + ": " + NONCE + "\r\n";
        String[] malformed = {
            pageProofRequest(port, "GET", ""),
            pageProofRequest(port, "GET", WebServer.PROOF_NONCE_HEADER + ": short\r\n"),
            pageProofRequest(port, "POST", nonceLine),
        };
        int limited = 0;
        int requests = 2 * Math.max(WebServer.PROOF_BURST, WebServer.UNAUTHENTICATED_BURST);
        for (int i = 0; i < requests; i++) {
            String status = raw("127.0.0.1", port, malformed[i % malformed.length]).substring("HTTP/1.1 ".length(), "HTTP/1.1 ".length() + 3);
            if (status.equals("429")) {
                limited++;
            } else {
                assertEquals(i % malformed.length == 2 ? "405" : "400", status);
            }
        }
        assertEquals(requests - WebServer.UNAUTHENTICATED_BURST, limited, "they share the budget of the rejected requests");

        for (int i = 0; i < WebServer.PROOF_BURST; i++) {
            String response = raw("127.0.0.1", port, pageProofRequest(port, "GET", nonceLine));
            assertTrue(response.startsWith("HTTP/1.1 200"), "proof " + i + ": " + response);
        }
        assertTrue(raw("127.0.0.1", port, pageProofRequest(port, "GET", nonceLine)).startsWith("HTTP/1.1 429"),
                "well-formed ones have a limit of their own");
        assertTrue(raw("127.0.0.1", port, "GET / HTTP/1.1\r\nHost: localhost:" + port + "\r\nConnection: close\r\n\r\n")
                .startsWith("HTTP/1.1 200"), "a page load is not affected");
    }

    /** The safety net of section 6.3 on this system: localhost resolves to the loopback addresses only. */
    @Test
    void localhostResolvesToLoopbackOnlyOnThisSystem() {
        assertTrue(WebServer.localhostAsExpected(), "the default setup of every supported system");
    }
}
