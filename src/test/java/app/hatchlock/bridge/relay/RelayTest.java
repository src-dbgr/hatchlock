package app.hatchlock.bridge.relay;

import app.hatchlock.bridge.Caller;
import app.hatchlock.web.BridgeDirectory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.Channels;
import java.nio.channels.Pipe;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The relay: the caller from the browser's arguments, its own requests before an attach (status, attach, open with
 * its rate limit), unchanged forwarding after it, and the limits of the input.
 */
class RelayTest {

    private static final String CHROME_ID = "abcdefghijklmnopabcdefghijklmnop";
    private static final Caller CALLER = new Caller("chromium:" + CHROME_ID);
    private static final ByteOrder ORDER = ByteOrder.nativeOrder();

    @TempDir
    Path folder;

    private final List<AutoCloseable> closing = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing) {
            c.close();
        }
    }

    // ---- caller ----

    @Test
    void derivesTheCallerFromChromeAndFirefoxArguments() {
        assertEquals("chromium:" + CHROME_ID, Relay.callerOf(new String[] {"chrome-extension://" + CHROME_ID + "/"})
                .orElseThrow().value());
        assertEquals("chromium:" + CHROME_ID, Relay.callerOf(new String[] {"chrome-extension://" + CHROME_ID + "/",
                "--parent-window=6820"}).orElseThrow().value(), "Chrome on Windows adds the parent window");
        assertEquals("gecko:browser@hatchlock.invalid", Relay.callerOf(new String[] {
                "/home/me/.mozilla/native-messaging-hosts/app.hatchlock.bridge.json", "browser@hatchlock.invalid"})
                .orElseThrow().value());
        assertEquals("gecko:{12345678-1234-1234-1234-123456789abc}", Relay.callerOf(new String[] {
                "C:\\Users\\me\\AppData\\Local\\Hatchlock\\NativeMessagingHosts\\app.hatchlock.bridge.firefox.json",
                "{12345678-1234-1234-1234-123456789abc}"}).orElseThrow().value());
    }

    @Test
    void refusesEveryOtherForm() {
        String[][] forms = {
                {},
                {"chrome-extension://" + CHROME_ID},                       // no slash
                {"chrome-extension://" + CHROME_ID + "/x"},
                {"chrome-extension://ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP/"},   // upper case
                {"chrome-extension://abcdefghijklmnopabcdefghijklmnoq/"},  // q is not a letter of an id
                {"chrome-extension://abc/"},
                {"moz-extension://" + CHROME_ID + "/"},
                {"/path/manifest.json"},                                   // Firefox without the id
                {"/path/manifest.json", "not an id"},
                {"/path/manifest.json", "a\"b@c.d"},
                {"/path/manifest.txt", "browser@hatchlock.invalid"},
                {"/path/manifest.json", "browser@hatchlock.invalid", "extra"},
        };
        for (String[] form : forms) {
            assertTrue(Relay.callerOf(form).isEmpty(), String.join(" ", form));
        }
    }

    // ---- the relay's own requests ----

    /** A relay on pipes: the test writes the browser's messages and reads the answers. */
    private final class Running {
        // channel pipes, not piped streams: those fail once a thread that wrote has ended (the relay's pump does)
        final OutputStream browserOut;
        final InputStream relayIn;
        final InputStream browserIn;
        final Thread thread;
        final AtomicInteger exit = new AtomicInteger(-1);

        Running(Relay.Instances instances, java.util.function.Supplier<DetachedStart.Outcome> starter,
                java.util.function.BooleanSupplier elsewhere, AtomicLong clock) throws IOException {
            Pipe toRelay = Pipe.open();
            Pipe fromRelay = Pipe.open();
            browserOut = Channels.newOutputStream(toRelay.sink());
            relayIn = Channels.newInputStream(toRelay.source());
            browserIn = Channels.newInputStream(fromRelay.source());
            OutputStream relayOut = Channels.newOutputStream(fromRelay.sink());
            Relay relay = new Relay(relayIn, relayOut, ORDER, CALLER, instances, starter, elsewhere, clock::get);
            thread = Thread.ofPlatform().daemon().start(() -> {
                exit.set(relay.run());
                try {
                    relayOut.close();
                } catch (IOException ignored) {
                    // closed
                }
            });
        }

        void send(String message) throws IOException {
            sendBytes(message.getBytes(UTF_8));
        }

        void sendBytes(byte[] message) throws IOException {
            browserOut.write(NativeMessagingTest.framed(ORDER, message));
            browserOut.flush();
        }

        String receive() throws IOException {
            byte[] answer = NativeMessaging.read(browserIn, ORDER);
            return answer == null ? null : new String(answer, UTF_8);
        }

        int close() throws Exception {
            browserOut.close();
            thread.join(5000);
            return exit.get();
        }
    }

    private static Relay.Instances none() {
        return new Relay.Instances() {
            @Override
            public List<BridgeDirectory.Live> live() {
                return List.of();
            }

            @Override
            public Optional<SocketChannel> connect(BridgeDirectory.Live live) {
                return Optional.empty();
            }
        };
    }

    private Running relay(Relay.Instances instances) throws IOException {
        return new Running(instances, () -> DetachedStart.Outcome.STARTED, () -> false, new AtomicLong());
    }

    @Test
    void answersNotRunningAndTheErrorsOfItsOwnProtocol() throws Exception {
        Running relay = relay(none());
        relay.send("{\"type\":\"status\"}");
        assertEquals("{\"type\":\"status\",\"state\":\"NOT_RUNNING\"}", relay.receive());
        relay.send("{\"type\":\"hello\",\"pairingId\":\"x\"}");
        assertEquals("{\"type\":\"error\",\"error\":\"NOT_ATTACHED\"}", relay.receive());
        relay.send("not json");
        assertEquals("{\"type\":\"error\",\"error\":\"BAD_REQUEST\"}", relay.receive());
        relay.send("{\"type\":\"attach\",\"instance\":\"0123456789abcdef\"}");
        assertEquals("{\"type\":\"error\",\"error\":\"NOT_RUNNING\"}", relay.receive());
        relay.send("{\"type\":\"attach\",\"instance\":\"../../etc\"}");
        assertEquals("{\"type\":\"error\",\"error\":\"BAD_REQUEST\"}", relay.receive());
        relay.sendBytes(new byte[NativeMessaging.MAX_FRAME + 1]);
        assertEquals("{\"type\":\"error\",\"error\":\"TOO_LARGE\"}", relay.receive());
        relay.send("{\"type\":\"status\"}");
        assertEquals("{\"type\":\"status\",\"state\":\"NOT_RUNNING\"}", relay.receive(), "still in step after it");
        assertEquals(Relay.EXIT_OK, relay.close());
    }

    @Test
    void aMalformedLengthEndsTheRelay() throws Exception {
        Running relay = relay(none());
        relay.browserOut.write(NativeMessagingTest.length(ORDER, -5));
        relay.browserOut.flush();
        relay.thread.join(5000);
        assertEquals(Relay.EXIT_MALFORMED, relay.exit.get());
    }

    @Test
    void startsTheAppOncePerTenSecondsAndOnlyWhenNoneRuns() throws Exception {
        AtomicInteger starts = new AtomicInteger();
        AtomicLong clock = new AtomicLong(1_000_000_000L);
        boolean[] elsewhere = {false};
        Running relay = new Running(none(), () -> {
            starts.incrementAndGet();
            return DetachedStart.Outcome.STARTED;
        }, () -> elsewhere[0], clock);
        relay.send("{\"type\":\"open\"}");
        assertEquals("{\"type\":\"ok\"}", relay.receive());
        clock.addAndGet(9_999_000_000L);
        relay.send("{\"type\":\"open\"}");
        assertEquals("{\"type\":\"error\",\"error\":\"RATE_LIMITED\"}", relay.receive());
        clock.addAndGet(2_000_000L);
        elsewhere[0] = true; // another relay (another browser port) started it a moment ago
        relay.send("{\"type\":\"open\"}");
        assertEquals("{\"type\":\"error\",\"error\":\"RATE_LIMITED\"}", relay.receive());
        elsewhere[0] = false;
        relay.send("{\"type\":\"open\"}");
        assertEquals("{\"type\":\"ok\"}", relay.receive());
        assertEquals(2, starts.get());
        relay.close();
    }

    @Test
    void saysWhyTheAppCouldNotBeStarted() throws Exception {
        for (DetachedStart.Outcome outcome : new DetachedStart.Outcome[] {DetachedStart.Outcome.NOT_INSTALLED,
                DetachedStart.Outcome.FAILED}) {
            Running relay = new Running(none(), () -> outcome, () -> false, new AtomicLong());
            relay.send("{\"type\":\"open\"}");
            assertEquals("{\"type\":\"error\",\"error\":\"" + (outcome == DetachedStart.Outcome.FAILED ? "START_FAILED"
                    : "NOT_INSTALLED") + "\"}", relay.receive());
            relay.close();
        }
    }

    // ---- with an instance ----

    /** A stand-in for the app's bridge socket: it records the connect frames, answers status, echoes the rest. */
    private final class FakeApp implements AutoCloseable {
        final Path socket;
        final ServerSocketChannel server;
        final List<String> connects = new CopyOnWriteArrayList<>();
        final List<SocketChannel> connections = new CopyOnWriteArrayList<>();

        FakeApp(String state) throws IOException {
            socket = Files.createTempDirectory("hr").resolve("b.s");
            server = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
            server.bind(UnixDomainSocketAddress.of(socket));
            Thread.ofPlatform().daemon().start(() -> {
                while (server.isOpen()) {
                    try {
                        SocketChannel c = server.accept();
                        connections.add(c);
                        Thread.ofPlatform().daemon().start(() -> serve(c, state));
                    } catch (IOException e) {
                        return;
                    }
                }
            });
        }

        private void serve(SocketChannel c, String state) {
            try (c) {
                connects.add(new String(Relay.readFrame(c), UTF_8));
                while (true) {
                    byte[] frame = Relay.readFrame(c);
                    if (frame == null) {
                        return;
                    }
                    String text = new String(frame, UTF_8);
                    if (text.equals("{\"type\":\"status\"}")) {
                        Relay.writeFrame(c, ("{\"type\":\"status\",\"instance\":\"0123456789abcdef\",\"state\":\""
                                + state + "\"}").getBytes(UTF_8));
                    } else if (text.equals("{\"type\":\"bye\"}")) {
                        return;
                    } else {
                        Relay.writeFrame(c, frame);
                    }
                }
            } catch (IOException e) {
                // closed
            }
        }

        Relay.Instances instances() {
            BridgeDirectory.Live live = new BridgeDirectory.Live("0123456789abcdef", socket);
            return new Relay.Instances() {
                @Override
                public List<BridgeDirectory.Live> live() {
                    return List.of(live);
                }

                @Override
                public Optional<SocketChannel> connect(BridgeDirectory.Live which) {
                    try {
                        return Optional.of(SocketChannel.open(UnixDomainSocketAddress.of(which.socket())));
                    } catch (IOException e) {
                        return Optional.empty();
                    }
                }
            };
        }

        @Override
        public void close() throws IOException {
            server.close();
            for (SocketChannel c : connections) {
                c.close();
            }
            Files.deleteIfExists(socket);
            Files.deleteIfExists(socket.getParent());
        }
    }

    @Test
    void reportsEachLiveInstanceWithItsState() throws Exception {
        FakeApp app = new FakeApp("LOCKED");
        closing.add(app);
        Running relay = relay(app.instances());
        relay.send("{\"type\":\"status\"}");
        assertEquals("{\"type\":\"status\",\"state\":\"RUNNING\",\"instances\":[{\"instance\":\"0123456789abcdef\","
                + "\"state\":\"LOCKED\"}]}", relay.receive());
        assertEquals("{\"type\":\"connect\",\"proto\":1,\"caller\":\"chromium:" + CHROME_ID + "\"}", app.connects.getFirst());
        relay.send("{\"type\":\"open\"}");
        assertEquals("{\"type\":\"error\",\"error\":\"RUNNING\"}", relay.receive(), "never a second start");
        relay.close();
    }

    @Test
    void forwardsEveryFrameUnchangedAfterAnAttachAndSaysWhenTheInstanceLeaves() throws Exception {
        FakeApp app = new FakeApp("UNLOCKED");
        closing.add(app);
        Running relay = relay(app.instances());
        relay.send("{\"type\":\"attach\",\"instance\":\"0123456789abcdef\"}");
        assertEquals("{\"type\":\"attached\",\"instance\":\"0123456789abcdef\"}", relay.receive());

        // after the attach the relay reads nothing: its own requests go to the instance as they are
        relay.send("{\"type\":\"status\"}");
        assertEquals("{\"type\":\"status\",\"instance\":\"0123456789abcdef\",\"state\":\"UNLOCKED\"}", relay.receive());
        assertEquals("{\"type\":\"connect\",\"proto\":1,\"caller\":\"chromium:" + CHROME_ID + "\"}", app.connects.getFirst());
        String sealed = "{\"s\":1,\"c\":\"q83vEjRWeJCrze8SNFZ4kA==\"}";
        relay.send(sealed);
        assertEquals(sealed, relay.receive());
        relay.send("{\"type\":\"open\"}");
        assertEquals("{\"type\":\"open\"}", relay.receive(), "the app's open, not the relay's start");
        String spaced = " {  \"type\" : \"x\" }  ";
        relay.send(spaced);
        assertEquals(spaced, relay.receive(), "byte for byte");

        relay.send("{\"type\":\"bye\"}"); // the stand-in closes the connection
        assertEquals("{\"type\":\"detached\",\"instance\":\"0123456789abcdef\"}", relay.receive());
        relay.send("{\"type\":\"status\"}");
        assertTrue(relay.receive().contains("\"RUNNING\""), "back to the relay's own requests");
        assertEquals(Relay.EXIT_OK, relay.close());
    }
}
