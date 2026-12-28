package app.hatchlock.web;

import app.hatchlock.bridge.BridgeService;
import app.hatchlock.bridge.PairingStore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The bridge socket (docs/concepts/browser-extension.md 3.2): where it is bound, owner-only, stale sockets and
 * re-binding, the bridge file for the relay, the peer check, framing and the connection limit.
 */
class BridgeEndpointTest {

    private static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String CONNECT = "{\"type\":\"connect\",\"proto\":1,\"caller\":\"chromium:abcdefghijklmnopabcdefghijklmnop\"}";

    @TempDir
    Path vaultFolder;

    private Path base;
    private InstanceDirectory local;
    private InMemoryVault vault;
    private BridgeService service;
    private BridgeEndpoint endpoint;
    private final List<SocketChannel> clients = new ArrayList<>();

    @BeforeEach
    void setUp() throws Exception {
        assumeTrue(POSIX, "Unix domain sockets and modes; Windows relies on the DACL of the instances folder");
        // a short base: a socket path must fit sun_path (the test home of the build is too deep for it)
        base = Files.createTempDirectory(Path.of("/tmp"), "hb");
        local = new InstanceDirectory(base, List.of("i"), PrivateFiles.forCurrentUser());
        vault = new InMemoryVault();
        try (app.hatchlock.crypto.Secret master = app.hatchlock.crypto.Secret.fromPassphrase(
                "a long master passphrase".toCharArray())) {
            app.hatchlock.vault.TestVaults.create(vault, master);
        }
        service = new BridgeService(vault, new PairingStore(new app.hatchlock.bridge.BridgeFixture.MemoryStore()), new SecureRandom(),
                Clock.systemUTC(), System::nanoTime, new BridgeService.Hooks() {
        });
    }

    @AfterEach
    void tearDown() throws IOException {
        for (SocketChannel client : clients) {
            client.close();
        }
        if (endpoint != null) {
            endpoint.close();
        }
        if (base != null) {
            try (var walk = Files.walk(base)) {
                walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    private BridgeEndpoint start(UserPrincipal user) {
        return BridgeEndpoint.start(local, vaultFolder, service, System.getProperty("os.name"), Map.of(),
                System.getProperty("java.io.tmpdir"), user);
    }

    private SocketChannel client() throws IOException {
        SocketChannel client = SocketChannel.open(UnixDomainSocketAddress.of(endpoint.socket()));
        clients.add(client);
        return client;
    }

    private static void send(SocketChannel client, String message) throws IOException {
        byte[] bytes = message.getBytes(UTF_8);
        ByteBuffer buffer = ByteBuffer.allocate(4 + bytes.length).putInt(bytes.length).put(bytes).flip();
        while (buffer.hasRemaining()) {
            client.write(buffer);
        }
    }

    /**
     * Whether the server answers a status request on this connection: false if it closed the connection, which
     * shows either as a refused write ("Broken pipe": the server closed it before the client wrote) or as the end
     * of the stream.
     */
    private static boolean answers(SocketChannel client) {
        try {
            send(client, CONNECT);
            send(client, "{\"type\":\"status\"}");
        } catch (IOException e) {
            return false;
        }
        try {
            return receive(client) != null;
        } catch (Exception e) { // Linux answers the closed connection with a reset when reading
            if (e instanceof IOException) {
                return false;
            }
            throw e;
        }
    }

    /** One frame; null at the end of the stream. */
    private static String receive(SocketChannel client) {
        return assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
            ByteBuffer header = ByteBuffer.allocate(4);
            while (header.hasRemaining()) {
                if (client.read(header) < 0) {
                    return null;
                }
            }
            ByteBuffer body = ByteBuffer.allocate(header.getInt(0));
            while (body.hasRemaining()) {
                if (client.read(body) < 0) {
                    return null;
                }
            }
            return new String(body.array(), UTF_8);
        });
    }

    private static JsonNode json(String text) throws IOException {
        return JSON.readTree(text);
    }

    private String id() throws IOException {
        return InstanceFile.id(vaultFolder);
    }

    @Test
    void theSocketIsOwnerOnlyInThePrivateFolderAndTheBridgeFileNamesIt() throws Exception {
        endpoint = start(BridgeEndpoint.currentUser());
        assertNotNull(endpoint, () -> service.uiState().unavailable());
        Path instances = base.resolve("i");
        assertEquals(instances.resolve("b" + id().substring(0, 16) + ".s"), endpoint.socket());
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(instances)));
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(endpoint.socket(),
                LinkOption.NOFOLLOW_LINKS)));
        Path bridgeFile = instances.resolve(id() + BridgeEndpoint.BRIDGE_SUFFIX);
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(bridgeFile)));
        String content = Files.readString(bridgeFile, US_ASCII);
        assertEquals("proto=1\nsocket=" + Base64.getUrlEncoder().withoutPadding().encodeToString(
                endpoint.socket().toString().getBytes(UTF_8)) + "\n", content);
        assertFalse(content.contains("token"), "nothing of the web UI's session");
        assertTrue(service.uiState().available());
        assertEquals(id().substring(0, 16), service.instance());

        SocketChannel client = client();
        send(client, CONNECT);
        send(client, "{\"type\":\"status\"}");
        JsonNode status = json(receive(client));
        assertEquals("UNLOCKED", status.path("state").asText());
        assertEquals(id().substring(0, 16), status.path("instance").asText());

        endpoint.close();
        assertFalse(Files.exists(endpoint.socket(), LinkOption.NOFOLLOW_LINKS), "deleted at stop");
        assertFalse(Files.exists(bridgeFile), "deleted at stop");
        assertFalse(service.uiState().available());
        endpoint = null;
    }

    @Test
    void aStaleSocketIsReplacedByTheNextInstance() throws Exception {
        Path instances = local.create();
        Path socket = instances.resolve("b" + id().substring(0, 16) + ".s");
        try (ServerSocketChannel crashed = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            crashed.bind(UnixDomainSocketAddress.of(socket)); // closed without deleting its file, as after a crash
        }
        assertTrue(Files.exists(socket, LinkOption.NOFOLLOW_LINKS));
        endpoint = start(BridgeEndpoint.currentUser());
        assertNotNull(endpoint);
        SocketChannel client = client();
        send(client, CONNECT);
        send(client, "{\"type\":\"status\"}");
        assertEquals("status", json(receive(client)).path("type").asText());
    }

    @Test
    void aDeletedSocketIsBoundAgainByTheCheck() throws Exception {
        endpoint = start(BridgeEndpoint.currentUser());
        Files.delete(endpoint.socket()); // a cleaner of temporary files
        assertThrows(IOException.class, this::client);
        endpoint.checkSocket();
        SocketChannel client = client();
        send(client, CONNECT);
        send(client, "{\"type\":\"status\"}");
        assertEquals("status", json(receive(client)).path("type").asText());
        endpoint.checkSocket(); // still its own: nothing happens
        send(client, "{\"type\":\"status\"}");
        assertEquals("status", json(receive(client)).path("type").asText(), "an open connection is not cut");
    }

    @Test
    void aPeerOfAnotherUserIsDropped() throws Exception {
        UserPrincipal root = FileSystems.getDefault().getUserPrincipalLookupService().lookupPrincipalByName("root");
        assumeTrue(!root.equals(BridgeEndpoint.currentUser()), "the tests run as another user than root");
        try (SocketChannel probe = SocketChannel.open(StandardProtocolFamily.UNIX)) {
            assumeTrue(probe.supportedOptions().contains(jdk.net.ExtendedSocketOptions.SO_PEERCRED),
                    "peer credentials (Linux, macOS)");
        }
        endpoint = start(root); // as if the app ran as root: this test's process is "another user"
        assertFalse(answers(client()), "closed without an answer");
    }

    @Test
    void atMostFourConnections() throws Exception {
        endpoint = start(BridgeEndpoint.currentUser());
        for (int i = 0; i < BridgeService.MAX_CONNECTIONS; i++) {
            SocketChannel client = client();
            send(client, CONNECT);
            send(client, "{\"type\":\"status\"}");
            assertNotNull(receive(client));
        }
        assertFalse(answers(client()), "a fifth connection is closed at once");
        clients.getFirst().close();
        SocketChannel again = assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
            while (true) {
                SocketChannel client = client();
                if (answers(client)) {
                    return client;
                }
                Thread.sleep(20);
            }
        });
        assertNotNull(again, "a slot is free again once a connection ends");
    }

    @Test
    void aFailedRebindRecoversAtTheNextCheck() throws Exception {
        endpoint = start(BridgeEndpoint.currentUser());
        Path socket = endpoint.socket();
        Files.delete(socket);
        Files.createDirectory(socket); // a folder where the socket was: binding fails
        Files.writeString(socket.resolve("x"), "x");
        endpoint.checkSocket();
        assertFalse(service.uiState().available(), "says that the bridge stopped");
        Files.delete(socket.resolve("x"));
        Files.delete(socket);
        endpoint.checkSocket();
        assertTrue(service.uiState().available(), "available again once the socket is bound");
        assertNotNull(service.instance());
        assertTrue(answers(client()));
    }

    @Test
    void idleConnectionsWithoutASessionAreClosed() throws Exception {
        endpoint = start(BridgeEndpoint.currentUser());
        SocketChannel quiet = client(); // never even names its caller
        SocketChannel talking = client();
        assertTrue(answers(talking));
        endpoint.closeIdle();
        send(talking, "{\"type\":\"status\"}");
        assertNotNull(receive(talking), "not idle yet");
        endpoint.ageConnectionsForTest(BridgeService.IDLE_NANOS + 1);
        endpoint.closeIdle();
        assertNull(receive(quiet), "closed");
        assertNull(receive(talking), "no session: closed as well");
        assertTrue(answers(client()), "the slots are free again");
    }

    @Test
    void stoppingClosesTheOpenConnections() throws Exception {
        endpoint = start(BridgeEndpoint.currentUser());
        SocketChannel client = client();
        send(client, CONNECT);
        send(client, "{\"type\":\"status\"}");
        assertNotNull(receive(client));
        endpoint.close();
        endpoint = null;
        assertNull(receive(client), "the connection ends with the instance");
    }

    @Test
    void aFrameBeyond64KiBEndsTheConnection() throws Exception {
        endpoint = start(BridgeEndpoint.currentUser());
        SocketChannel client = client();
        send(client, CONNECT);
        ByteBuffer header = ByteBuffer.allocate(4).putInt(BridgeService.MAX_MESSAGE + 1).flip();
        client.write(header);
        assertEquals("TOO_LARGE", json(receive(client)).path("error").asText());
        assertNull(receive(client));
    }

    @Test
    void theFirstFrameMustNameACanonicalCaller() throws Exception {
        endpoint = start(BridgeEndpoint.currentUser());
        SocketChannel client = client();
        send(client, "{\"type\":\"connect\",\"proto\":1,\"caller\":\"chrome-extension://x/\"}");
        try {
            send(client, "{\"type\":\"status\"}");
            assertNull(receive(client));
        } catch (IOException closed) {
            // closed before the second frame: as expected
        }
        assertNull(BridgeEndpoint.connectFrame("{\"type\":\"status\"}".getBytes(UTF_8)));
        assertNull(BridgeEndpoint.connectFrame("{\"type\":\"connect\",\"proto\":2,\"caller\":\"gecko:a@b\"}".getBytes(UTF_8)));
        assertNotNull(BridgeEndpoint.connectFrame("{\"type\":\"connect\",\"proto\":1,\"caller\":\"gecko:a@b\"}".getBytes(UTF_8)));
    }

    @Test
    void aSocketPathTooLongForSunPathMovesToThePrivateRuntimeFolder() throws Exception {
        PrivateFiles files = PrivateFiles.forCurrentUser();
        Path instances = local.create();
        Path deep = Files.createDirectories(instances.resolve("x".repeat(100)));
        Path runtime = Files.createTempDirectory(Path.of("/tmp"), "hr");
        try {
            Files.setPosixFilePermissions(runtime, PosixFilePermissions.fromString("rwx------"));
            BridgeEndpoint.Placement placement = BridgeEndpoint.place(deep, "0123456789abcdef", "Linux",
                    Map.of("XDG_RUNTIME_DIR", runtime.toString()), null, files);
            assertEquals(runtime.resolve("hatchlock").resolve("b0123456789abcdef.s"), placement.socket());
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(
                    runtime.resolve("hatchlock"))));

            Files.setPosixFilePermissions(runtime, PosixFilePermissions.fromString("rwxrwxrwx"));
            assertNull(BridgeEndpoint.place(deep, "0123456789abcdef", "Linux",
                    Map.of("XDG_RUNTIME_DIR", runtime.toString()), null, files).socket(), "a folder others may write");
            assertNull(BridgeEndpoint.place(deep, "0123456789abcdef", "Linux", Map.of(), null, files).socket(),
                    "no runtime folder: no bridge");
        } finally {
            try (var walk = Files.walk(runtime)) {
                walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
        assertEquals(BridgeEndpoint.SUN_PATH_MAC - 1, BridgeEndpoint.maxPathBytes("Mac OS X"));
        assertEquals(BridgeEndpoint.SUN_PATH_OTHER - 1, BridgeEndpoint.maxPathBytes("Linux"));
    }

    @Test
    void theRuntimeFolderIsNeverTheSharedTmp() {
        assertTrue(BridgeEndpoint.runtimeFolder("Linux", Map.of("XDG_RUNTIME_DIR", "/tmp"), null).isEmpty());
        assertTrue(BridgeEndpoint.runtimeFolder("Linux", Map.of("XDG_RUNTIME_DIR", "relative"), null).isEmpty());
        assertEquals(Path.of("/run/user/1000"),
                BridgeEndpoint.runtimeFolder("Linux", Map.of("XDG_RUNTIME_DIR", "/run/user/1000"), null).orElseThrow());
        assertTrue(BridgeEndpoint.runtimeFolder("Mac OS X", Map.of(), "/private/tmp/").isEmpty());
        assertEquals(Path.of("/var/folders/ab/cd/T"),
                BridgeEndpoint.runtimeFolder("Mac OS X", Map.of(), "/var/folders/ab/cd/T/").orElseThrow());
    }

    @Test
    void anUnusableFolderLeavesTheAppWithoutTheBridgeAndSaysWhy() throws Exception {
        Path instances = local.create();
        Files.setPosixFilePermissions(instances.getParent(), PosixFilePermissions.fromString("rwxrwxrwx"));
        try {
            assertNull(start(BridgeEndpoint.currentUser()));
            assertFalse(service.uiState().available());
            assertTrue(service.uiState().unavailable().contains("not private"), service.uiState().unavailable());
            assertEquals(app.hatchlock.message.Code.BRIDGE_INSTANCE_FOLDER_NOT_PRIVATE, service.unavailableReason().code(),
                    "the same with its code");
            assertTrue(service.unavailableReason().data().containsKey("folder"));
        } finally {
            Files.setPosixFilePermissions(instances.getParent(), PosixFilePermissions.fromString("rwx------"));
        }
    }
}
