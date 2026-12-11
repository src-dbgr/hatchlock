package app.hatchlock.web;

import app.hatchlock.bridge.BridgeService;
import app.hatchlock.bridge.Caller;
import app.hatchlock.bridge.PairingStore;
import app.hatchlock.bridge.relay.DetachedStart;
import app.hatchlock.bridge.relay.Relay;
import app.hatchlock.vault.VaultLock;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.Channels;
import java.nio.channels.Pipe;
import java.nio.channels.SocketChannel;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The relay against the real bridge socket of the app (concept 3.2, 3.3): it finds the live instance through its
 * {@code <id>.bridge} file, checks the folder and the peer, asks for the state, attaches and forwards; and it
 * refuses bridge files that are stale, not private or malformed.
 */
class RelayEndToEndTest {

    private static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    private static final ByteOrder ORDER = ByteOrder.nativeOrder();

    @TempDir
    Path vaultFolder;

    private Path base;
    private InstanceDirectory local;
    private BridgeService service;
    private BridgeEndpoint endpoint;
    private VaultLock lock;

    @BeforeEach
    void setUp() throws Exception {
        assumeTrue(POSIX, "Unix domain sockets with modes and peer credentials");
        base = Files.createTempDirectory(Path.of("/tmp"), "hr"); // short: a socket path must fit sun_path
        local = new InstanceDirectory(base, List.of("i"), PrivateFiles.forCurrentUser());
        InMemoryVault vault = new InMemoryVault();
        try (app.hatchlock.crypto.Secret master = app.hatchlock.crypto.Secret.fromPassphrase(
                "a long master passphrase".toCharArray())) {
            app.hatchlock.vault.TestVaults.create(vault, master);
        }
        service = new BridgeService(vault, new PairingStore(new app.hatchlock.bridge.BridgeFixture.MemoryStore()),
                new SecureRandom(), Clock.systemUTC(), System::nanoTime, new BridgeService.Hooks() {
        });
    }

    @AfterEach
    void tearDown() throws IOException {
        if (endpoint != null) {
            endpoint.close();
        }
        if (lock != null) {
            lock.close();
        }
        if (base != null) {
            try (var walk = Files.walk(base)) {
                walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    private String handle() throws IOException {
        return InstanceFile.id(vaultFolder).substring(0, 16);
    }

    /** Starts the bridge as the app does: with the folder's instance lock held. */
    private void startApp() throws IOException {
        Path instances = local.create();
        lock = VaultLock.acquireFile(instances.resolve(InstanceFile.id(vaultFolder) + InstanceFile.LOCK_SUFFIX));
        endpoint = BridgeEndpoint.start(local, vaultFolder, service, System.getProperty("os.name"), Map.of(),
                System.getProperty("java.io.tmpdir"), BridgeEndpoint.currentUser());
        assertNotNull(endpoint, () -> service.uiState().unavailable());
    }

    private BridgeDirectory directory() {
        return new BridgeDirectory(local, BridgeEndpoint.currentUser());
    }

    /** The relay of a browser port on pipes, with the real directory. */
    private final class Browser {
        final OutputStream toRelay;
        final InputStream fromRelay;
        final Thread thread;
        final AtomicInteger exit = new AtomicInteger(-1);

        Browser(BridgeDirectory directory) throws IOException {
            Pipe up = Pipe.open();
            Pipe down = Pipe.open();
            toRelay = Channels.newOutputStream(up.sink());
            InputStream in = Channels.newInputStream(up.source());
            fromRelay = Channels.newInputStream(down.source());
            OutputStream out = Channels.newOutputStream(down.sink());
            Relay.Instances instances = new Relay.Instances() {
                @Override
                public List<BridgeDirectory.Live> live() {
                    return directory.live();
                }

                @Override
                public Optional<SocketChannel> connect(BridgeDirectory.Live live) {
                    return directory.connect(live);
                }
            };
            Relay relay = new Relay(in, out, ORDER, new Caller("chromium:abcdefghijklmnopabcdefghijklmnop"), instances,
                    () -> DetachedStart.Outcome.STARTED, new Relay.StartStamp() {
                        @Override
                        public boolean recent() {
                            return false;
                        }

                        @Override
                        public void record() {
                        }
                    }, System::nanoTime);
            thread = Thread.ofPlatform().daemon().start(() -> exit.set(relay.run()));
        }

        String ask(String message) throws IOException {
            byte[] bytes = message.getBytes(UTF_8);
            toRelay.write(ByteBuffer.allocate(4).order(ORDER).putInt(bytes.length).array());
            toRelay.write(bytes);
            toRelay.flush();
            byte[] header = fromRelay.readNBytes(4);
            byte[] answer = fromRelay.readNBytes(ByteBuffer.wrap(header).order(ORDER).getInt());
            return new String(answer, UTF_8);
        }

        int close() throws InterruptedException, IOException {
            toRelay.close();
            thread.join(5000);
            return exit.get();
        }
    }

    @Test
    void findsTheInstanceAsksItsStateAttachesAndForwards() throws Exception {
        Browser browser = new Browser(directory());
        String p = ",\"proto\":2";
        assertEquals("{\"type\":\"status\"" + p + ",\"state\":\"NOT_RUNNING\"}", browser.ask("{\"type\":\"status\"" + p + "}"));

        startApp();
        String state = "UNLOCKED"; // the vault was just created and is open, as in BridgeEndpointTest
        assertEquals("{\"type\":\"status\"" + p + ",\"state\":\"RUNNING\",\"instances\":[{\"instance\":\"" + handle()
                + "\",\"state\":\"" + state + "\"}]}", browser.ask("{\"type\":\"status\"" + p + "}"));
        assertEquals("{\"type\":\"attached\"" + p + ",\"instance\":\"" + handle() + "\"}",
                browser.ask("{\"type\":\"attach\"" + p + ",\"instance\":\"" + handle() + "\"}"));
        // in the envelope of the instance, the app answers: its own status, and its errors for what it does not understand
        String to = "{\"instance\":\"" + handle() + "\",\"message\":";
        String status = browser.ask(to + "{\"type\":\"status\"}}");
        assertTrue(status.startsWith(to + "{\"type\":\"status\",\"instance\":\"" + handle() + "\""), status);
        assertTrue(browser.ask(to + "{\"s\":1,\"c\":\"AAAA\"}}").contains("NO_SESSION"));
        assertEquals("{\"type\":\"error\",\"error\":\"PROTO_MISMATCH\"" + p + "}", browser.ask("{\"type\":\"status\"}"),
                "an extension of the first protocol hears so");

        endpoint.close(); // the app quits: the relay says so and is ready for the next one
        endpoint = null;
        byte[] header = browser.fromRelay.readNBytes(4);
        String detached = new String(browser.fromRelay.readNBytes(ByteBuffer.wrap(header).order(ORDER).getInt()), UTF_8);
        assertEquals("{\"type\":\"detached\"" + p + ",\"instance\":\"" + handle() + "\"}", detached);
        assertEquals(0, browser.close());
    }

    @Test
    void aBridgeFileWhoseLockIsFreeIsStale() throws Exception {
        startApp();
        lock.close(); // as after a crash: the file is left, nobody holds the lock
        lock = null;
        assertEquals(List.of(), directory().live());
    }

    @Test
    void aBridgeFileOthersCouldWriteIsIgnored() throws Exception {
        startApp();
        Path bridgeFile = base.resolve("i").resolve(InstanceFile.id(vaultFolder) + BridgeEndpoint.BRIDGE_SUFFIX);
        assertEquals(1, directory().live().size());
        Files.setPosixFilePermissions(bridgeFile, PosixFilePermissions.fromString("rw-rw-rw-"));
        assertEquals(List.of(), directory().live());
    }

    @Test
    void anInstancesFolderThatIsNotPrivateHasNoInstances() throws Exception {
        startApp();
        Files.setPosixFilePermissions(base.resolve("i"), PosixFilePermissions.fromString("rwxr-xr-x"));
        assertEquals(List.of(), directory().live());
    }

    @Test
    void theSocketMustBelongToTheUserAndItsPeerToo() throws Exception {
        startApp();
        BridgeDirectory.Live live = directory().live().getFirst();
        assertTrue(directory().connect(live).isPresent());
        // a socket path the relay must not trust: a regular file in its place
        Path fake = base.resolve("i").resolve("b" + handle() + ".x");
        Files.writeString(fake, "x");
        assertTrue(directory().connect(new BridgeDirectory.Live(handle(), fake)).isEmpty());
        // a socket whose peer is another user cannot be made here; a different user's principal stands for it
        BridgeDirectory stranger = new BridgeDirectory(local, null);
        assertTrue(stranger.connect(live).isEmpty());
    }

    @Test
    void parsesOnlyWellFormedBridgeFiles() {
        Path instances = Path.of("/home/me/.local/state/hatchlock/instances");
        String handle = "0123456789abcdef";
        String good = instances.resolve("b" + handle + ".s").toString();
        String fallback = "/run/user/1000/hatchlock/b" + handle + ".s";
        assertEquals(Path.of(good), BridgeDirectory.socketOf(content("1", good), handle, instances).orElseThrow());
        assertEquals(Path.of(fallback), BridgeDirectory.socketOf(content("1", fallback), handle, instances).orElseThrow());
        assertEquals(Path.of(good), BridgeDirectory.socketOf("token=x\n" + content("1", good), handle, instances)
                .orElseThrow(), "other lines are not read");
        for (String bad : new String[] {
                content("2", good),
                content("1", instances.resolve("b0000000000000000.s").toString()),   // another instance's name
                content("1", "/tmp/b" + handle + ".s"),                              // another folder
                content("1", "relative/b" + handle + ".s"),
                content("1", instances.resolve("../instances/b" + handle + ".s").toString()),
                content("1", good) + content("1", good),                             // twice
                "proto=1\nsocket=!!!\n",
                "proto=1\n",
                "",
        }) {
            assertTrue(BridgeDirectory.socketOf(bad, handle, instances).isEmpty(), bad);
        }
    }

    private static String content(String proto, String socket) {
        return "proto=" + proto + "\nsocket=" + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(socket.getBytes(UTF_8)) + "\n";
    }

    @Test
    void theStartStampLimitsStartsAcrossRelays() throws Exception {
        BridgeDirectory directory = directory();
        long now = System.currentTimeMillis();
        assertFalse(directory.startedRecently(10, now), "no instances folder yet");
        assertFalse(Files.exists(base.resolve("i")), "asking creates nothing");
        directory.recordStart(now); // the app has never run: the folder is made as the app would make it
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(base.resolve("i"))));
        Path stamp = base.resolve("i").resolve(BridgeDirectory.START_STAMP);
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(stamp)));
        assertEquals(0, Files.size(stamp), "nothing in it");
        assertTrue(directory().startedRecently(10, now + 9_000), "another relay process sees the stamp");
        assertFalse(directory.startedRecently(10, now + 10_000));
        assertTrue(directory.startedRecently(10, now + 9_000), "asking does not move the stamp");
        directory.recordStart(now + 20_000);
        assertTrue(directory.startedRecently(10, now + 25_000));
        Files.setPosixFilePermissions(stamp, PosixFilePermissions.fromString("rw-rw-rw-"));
        assertFalse(directory.startedRecently(10, now + 25_000), "a stamp others could set is not trusted");
    }

    @Test
    void aConnectThatNeverCompletesEndsAfterTheTimeout() throws Exception {
        // a process of the user binds the socket name and never accepts; once its backlog is full, a connect blocks
        Path instances = local.create();
        Path socket = instances.resolve("b0123456789abcde.s");
        try (java.nio.channels.ServerSocketChannel squatter = java.nio.channels.ServerSocketChannel.open(
                java.net.StandardProtocolFamily.UNIX)) {
            squatter.bind(java.net.UnixDomainSocketAddress.of(socket), 1);
            List<SocketChannel> fillers = new java.util.concurrent.CopyOnWriteArrayList<>();
            for (int i = 0; i < 8; i++) {
                Thread.ofPlatform().daemon().start(() -> {
                    try {
                        SocketChannel c = SocketChannel.open(java.net.StandardProtocolFamily.UNIX);
                        fillers.add(c);
                        c.connect(java.net.UnixDomainSocketAddress.of(socket));
                    } catch (IOException e) {
                        // refused (macOS) or closed below
                    }
                });
            }
            Thread.sleep(300);
            long start = System.nanoTime();
            Optional<SocketChannel> connected = directory().connect(new BridgeDirectory.Live("0123456789abcde", socket), 500);
            long millis = (System.nanoTime() - start) / 1_000_000;
            connected.ifPresent(c -> {
                try {
                    c.close();
                } catch (IOException ignored) {
                    // closed
                }
            });
            assertTrue(connected.isEmpty() || millis < 500, "either refused at once or connected: never hangs");
            assertTrue(millis < 3000, "took " + millis + " ms");
            for (SocketChannel c : fillers) {
                c.close();
            }
        }
    }
}
