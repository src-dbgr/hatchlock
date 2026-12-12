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
 * The relay: the caller from the browser's arguments, its own requests (status, open with its rate limit, attach,
 * detach) and their protocol version, several instances over one port with unchanged forwarding in envelopes, and
 * the limits of the input, of the attaches and of each instance's queue.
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
                Relay.StartStamp stamp, AtomicLong clock) throws IOException {
            Pipe toRelay = Pipe.open();
            Pipe fromRelay = Pipe.open();
            browserOut = Channels.newOutputStream(toRelay.sink());
            relayIn = Channels.newInputStream(toRelay.source());
            browserIn = Channels.newInputStream(fromRelay.source());
            OutputStream relayOut = Channels.newOutputStream(fromRelay.sink());
            Relay relay = new Relay(relayIn, relayOut, ORDER, CALLER, instances, starter, stamp, clock::get);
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

    /** The cross-relay stamp in memory: {@code recent} as set, the starts it recorded counted. */
    static final class Stamp implements Relay.StartStamp {
        boolean recent;
        int recorded;

        @Override
        public boolean recent() {
            return recent;
        }

        @Override
        public void record() {
            recorded++;
        }
    }

    private Running relay(Relay.Instances instances) throws IOException {
        return new Running(instances, () -> DetachedStart.Outcome.STARTED, new Stamp(), new AtomicLong());
    }

    static final String P = ",\"proto\":2";

    static String own(String type) {
        return "{\"type\":\"" + type + "\"" + P + "}";
    }

    static String error(String code) {
        return "{\"type\":\"error\",\"error\":\"" + code + "\"" + P + "}";
    }

    @Test
    void answersNotRunningAndTheErrorsOfItsOwnProtocol() throws Exception {
        Running relay = relay(none());
        relay.send(own("status"));
        assertEquals("{\"type\":\"status\"" + P + ",\"state\":\"NOT_RUNNING\"}", relay.receive());
        relay.send("{\"type\":\"hello\",\"pairingId\":\"x\"" + P + "}");
        assertEquals(error("BAD_REQUEST"), relay.receive());
        relay.send("not json");
        assertEquals(error("BAD_REQUEST"), relay.receive());
        relay.send("{\"type\":\"attach\"" + P + ",\"instance\":\"0123456789abcdef\"}");
        assertEquals(error("NOT_RUNNING"), relay.receive());
        relay.send("{\"type\":\"attach\"" + P + ",\"instance\":\"../../etc\"}");
        assertEquals(error("BAD_REQUEST"), relay.receive());
        relay.send("{\"type\":\"detach\"" + P + ",\"instance\":\"0123456789abcdef\"}");
        assertEquals(own("ok"), relay.receive(), "detaching what is not attached is harmless");
        relay.sendBytes(new byte[NativeMessaging.MAX_FRAME + 1]);
        assertEquals(error("TOO_LARGE"), relay.receive());
        relay.send(own("status"));
        assertEquals("{\"type\":\"status\"" + P + ",\"state\":\"NOT_RUNNING\"}", relay.receive(), "still in step after it");
        assertEquals(Relay.EXIT_OK, relay.close());
    }

    /** An extension of the first protocol (no proto, one port per instance) or of a later one gets a clear error. */
    @Test
    void refusesEveryOtherProtocolVersionClearly() throws Exception {
        Running relay = relay(none());
        for (String request : new String[] {"{\"type\":\"status\"}", "{\"type\":\"attach\",\"instance\":\"0123456789abcdef\"}",
                "{\"type\":\"open\"}", "{\"type\":\"status\",\"proto\":1}", "{\"type\":\"status\",\"proto\":3}",
"{\"s\":1,\"c\":\"AAAA\"}"}) {
            relay.send(request);
            assertEquals(error("PROTO_MISMATCH"), relay.receive(), request);
        }
        assertEquals(Relay.EXIT_OK, relay.close());
    }

    @Test
    void aMessageToAnInstanceThatIsNotAttachedIsRefusedInItsEnvelope() throws Exception {
        Running relay = relay(none());
        relay.send("{\"instance\":\"0123456789abcdef\",\"message\":{\"type\":\"status\"}}");
        assertEquals("{\"instance\":\"0123456789abcdef\",\"message\":{\"type\":\"error\",\"error\":\"NOT_ATTACHED\"}}",
                relay.receive());
        byte[] large = new byte[NativeMessaging.MAX_FRAME + 1];
        byte[] address = "{\"instance\":\"fedcba9876543210\",\"message\":".getBytes(UTF_8);
        System.arraycopy(address, 0, large, 0, address.length);
        relay.sendBytes(large);
        assertEquals("{\"instance\":\"fedcba9876543210\",\"message\":{\"type\":\"error\",\"error\":\"TOO_LARGE\"}}",
                relay.receive(), "a message over 64 KiB is refused on the channel it was addressed to");
        String noAddress = "{\"instance\":null,\"message\":{\"type\":\"error\",\"error\":\"BAD_REQUEST\"}}";
        relay.send("{\"instance\":\"0123456789ABCDEF\",\"message\":{}}");
        assertEquals(noAddress, relay.receive(), "begins like an envelope: never answered as a request of the relay's own");
        relay.send("{\"instance\":\"short\"}");
        assertEquals(noAddress, relay.receive());
        relay.send("{\"instance\":\"0123456789abcdef\",\"message\":{},\"x\":1}");
        assertEquals("{\"instance\":\"0123456789abcdef\",\"message\":{\"type\":\"error\",\"error\":\"BAD_REQUEST\"}}",
                relay.receive(), "a member after message is not an envelope");
        relay.send(own("status"));
        assertTrue(relay.receive().startsWith("{\"type\":\"status\""), "the relay's own answers keep their order");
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
        Stamp stamp = new Stamp();
        Running relay = new Running(none(), () -> {
            starts.incrementAndGet();
            return DetachedStart.Outcome.STARTED;
        }, stamp, clock);
        relay.send(own("open"));
        assertEquals(own("ok"), relay.receive());
        clock.addAndGet(9_999_000_000L);
        relay.send(own("open"));
        assertEquals(error("RATE_LIMITED"), relay.receive());
        clock.addAndGet(2_000_000L);
        assertEquals(1, stamp.recorded, "the start is recorded for the other relays");
        stamp.recent = true; // another relay (another browser port) started it a moment ago
        relay.send(own("open"));
        assertEquals(error("RATE_LIMITED"), relay.receive());
        stamp.recent = false;
        relay.send(own("open"));
        assertEquals(own("ok"), relay.receive());
        assertEquals(2, starts.get());
        assertEquals(2, stamp.recorded);
        relay.close();
    }

    @Test
    void saysWhyTheAppCouldNotBeStarted() throws Exception {
        for (DetachedStart.Outcome outcome : new DetachedStart.Outcome[] {DetachedStart.Outcome.NOT_INSTALLED,
                DetachedStart.Outcome.FAILED}) {
            Stamp stamp = new Stamp();
            Running relay = new Running(none(), () -> outcome, stamp, new AtomicLong());
            String expected = error(outcome == DetachedStart.Outcome.FAILED ? "START_FAILED" : "NOT_INSTALLED");
            relay.send(own("open"));
            assertEquals(expected, relay.receive());
            relay.send(own("open"));
            assertEquals(expected, relay.receive(), "a start that did not happen does not count against the limit");
            assertEquals(0, stamp.recorded, "nor is it recorded for the other relays");
            relay.close();
        }
    }

    @Test
    void theJvmNeverWritesToTheBrowsersPipeNorLeavesACrashReport() {
        assertTrue(Relay.JVM_FLAGS.contains("-XX:+SuppressFatalErrorMessage"), "no hs_err file, no banner on stdout");
        assertTrue(Relay.JVM_FLAGS.contains("-XX:+DisplayVMOutputToStderr"));
        assertTrue(Relay.JVM_FLAGS.contains("-Xlog:all=warning:stderr"));
        assertTrue(Relay.JVM_FLAGS.indexOf("-Xlog:disable") < Relay.JVM_FLAGS.indexOf("-Xlog:all=warning:stderr"));
        assertTrue(Relay.JVM_FLAGS.contains("-XX:-CreateCoredumpOnCrash"));
        assertTrue(Relay.JVM_FLAGS.contains("-XX:+DisableAttachMechanism"));
    }

    // ---- with instances ----

    static final String A = "0123456789abcdef";
    static final String B = "fedcba9876543210";

    /**
     * A stand-in for one instance's bridge socket: it records the connect frames and every frame it gets, answers
     * status, echoes the rest; {@code bye} closes the connection, {@code garble} answers bytes that are not JSON.
     * A deaf one reads nothing after the connect frame.
     */
    private final class FakeApp implements AutoCloseable {
        final String handle;
        final Path socket;
        final ServerSocketChannel server;
        final boolean deaf;
        final List<String> connects = new CopyOnWriteArrayList<>();
        final List<String> received = new CopyOnWriteArrayList<>();
        final List<SocketChannel> connections = new CopyOnWriteArrayList<>();

        FakeApp(String state) throws IOException {
            this(A, state, false);
        }

        /** Answers nothing at all after the connect frame (but reads, so the socket does not fill). */
        boolean hanging;

        FakeApp(String handle, String state, boolean deaf) throws IOException {
            this.handle = handle;
            this.deaf = deaf;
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
                if (deaf) {
                    Thread.sleep(60_000);
                    return;
                }
                while (true) {
                    byte[] frame = Relay.readFrame(c);
                    if (frame == null) {
                        return;
                    }
                    if (hanging) {
                        continue;
                    }
                    String text = new String(frame, UTF_8);
                    if (text.equals("{\"type\":\"status\"}")) {
                        Relay.writeFrame(c, ("{\"type\":\"status\",\"instance\":\"" + handle + "\",\"state\":\""
                                + state + "\"}").getBytes(UTF_8));
                        continue;
                    }
                    received.add(text);
                    if (text.equals("{\"type\":\"bye\"}")) {
                        return;
                    } else if (text.equals("{\"type\":\"garble\"}")) {
                        Relay.writeFrame(c, new byte[] {'{', '"', 'a', '"', ':', (byte) 0xc0, (byte) 0x80, '}'});
                    } else {
                        Relay.writeFrame(c, frame);
                    }
                }
            } catch (IOException | InterruptedException e) {
                // closed
            }
        }

        BridgeDirectory.Live live() {
            return new BridgeDirectory.Live(handle, socket);
        }

        /** The connections that are still open (not counting status probes, which close at once). */
        long open() {
            return connections.stream().filter(SocketChannel::isOpen).count();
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

    private static Relay.Instances of(FakeApp... apps) {
        return of(java.util.Arrays.stream(apps).map(FakeApp::live).toList());
    }

    private static Relay.Instances of(List<BridgeDirectory.Live> live) {
        return new Relay.Instances() {
            @Override
            public List<BridgeDirectory.Live> live() {
                return live;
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

    private FakeApp app(String handle, String state) throws IOException {
        FakeApp app = new FakeApp(handle, state, false);
        closing.add(app);
        return app;
    }

    static String to(String handle, String message) {
        return "{\"instance\":\"" + handle + "\",\"message\":" + message + "}";
    }

    static String attach(String handle) {
        return "{\"type\":\"attach\"" + P + ",\"instance\":\"" + handle + "\"}";
    }

    static String attached(String handle) {
        return "{\"type\":\"attached\"" + P + ",\"instance\":\"" + handle + "\"}";
    }

    static String detach(String handle) {
        return "{\"type\":\"detach\"" + P + ",\"instance\":\"" + handle + "\"}";
    }

    static String detached(String handle) {
        return "{\"type\":\"detached\"" + P + ",\"instance\":\"" + handle + "\"}";
    }

    @Test
    void reportsEachLiveInstanceWithItsState() throws Exception {
        FakeApp a = app(A, "LOCKED");
        FakeApp b = app(B, "UNLOCKED");
        Running relay = relay(of(a, b));
        relay.send(own("status"));
        assertEquals("{\"type\":\"status\"" + P + ",\"state\":\"RUNNING\",\"instances\":[{\"instance\":\"" + A
                + "\",\"state\":\"LOCKED\"},{\"instance\":\"" + B + "\",\"state\":\"UNLOCKED\"}]}", relay.receive());
        assertEquals("{\"type\":\"connect\",\"proto\":1,\"caller\":\"chromium:" + CHROME_ID + "\"}", a.connects.getFirst(),
                "the instance's socket keeps its own protocol");
        relay.send(own("open"));
        assertEquals(error("RUNNING"), relay.receive(), "never a second start");
        relay.close();
    }

    @Test
    void forwardsEveryFrameUnchangedInTheEnvelopeOfItsInstanceAndSaysWhenTheInstanceLeaves() throws Exception {
        FakeApp app = app(A, "UNLOCKED");
        Running relay = relay(of(app));
        relay.send(attach(A));
        assertEquals(attached(A), relay.receive());

        relay.send(to(A, "{\"type\":\"status\"}"));
        assertEquals(to(A, "{\"type\":\"status\",\"instance\":\"" + A + "\",\"state\":\"UNLOCKED\"}"), relay.receive());
        assertEquals("{\"type\":\"connect\",\"proto\":1,\"caller\":\"chromium:" + CHROME_ID + "\"}", app.connects.getFirst());
        String sealed = "{\"s\":1,\"c\":\"q83vEjRWeJCrze8SNFZ4kA==\"}";
        relay.send(to(A, sealed));
        assertEquals(to(A, sealed), relay.receive());
        relay.send(to(A, "{\"type\":\"open\"}"));
        assertEquals(to(A, "{\"type\":\"open\"}"), relay.receive(), "the app's open, not the relay's start");
        String spaced = "{  \"type\" : \"x\", \"v\": [1, 2.5e3, true, null, \"\\u00e9\u00e9\"] }";
        relay.send(to(A, spaced));
        assertEquals(to(A, spaced), relay.receive(), "byte for byte");
        assertEquals(List.of(sealed, "{\"type\":\"open\"}", spaced), app.received, "the instance gets m alone");

        relay.send(to(A, "{\"type\":\"bye\"}")); // the stand-in closes the connection
        assertEquals(detached(A), relay.receive());
        relay.send(to(A, "{\"type\":\"x\"}"));
        assertEquals(to(A, "{\"type\":\"error\",\"error\":\"NOT_ATTACHED\"}"), relay.receive());
        relay.send(own("status"));
        assertTrue(relay.receive().contains("\"RUNNING\""));
        relay.send(attach(A));
        assertEquals(attached(A), relay.receive(), "attached again after it left");
        assertEquals(Relay.EXIT_OK, relay.close());
    }

    /** Two instances over one port: each gets only its own messages, each answer names the instance it came from. */
    @Test
    void keepsTwoInstancesApartOverOnePort() throws Exception {
        FakeApp a = app(A, "UNLOCKED");
        FakeApp b = app(B, "UNLOCKED");
        Running relay = relay(of(a, b));
        relay.send(attach(A));
        assertEquals(attached(A), relay.receive());
        relay.send(attach(B));
        assertEquals(attached(B), relay.receive());
        // a frame that names the other instance inside is still labelled with the socket it came from
        String forB = to(B, "{\"s\":1,\"c\":\"AAAA\"}");
        relay.send(to(A, forB));
        assertEquals(to(A, forB), relay.receive());
        assertEquals(List.of(forB), a.received);
        assertEquals(List.of(), b.received, "nothing of A's reached B");

        // many messages, interleaved: per instance every answer comes in order, under its own name
        int n = 200;
        for (int i = 0; i < n; i++) {
            relay.send(to(i % 2 == 0 ? A : B, "{\"n\":" + i + "}"));
        }
        List<Integer> fromA = new ArrayList<>();
        List<Integer> fromB = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            String answer = relay.receive();
            String handle = Relay.addressOf(answer.getBytes(UTF_8), answer.length());
            int value = Integer.parseInt(answer.replaceAll(".*\"n\":(\\d+).*", "$1"));
            (handle.equals(A) ? fromA : fromB).add(value);
            assertEquals(handle.equals(A) ? 0 : 1, value % 2, "answer " + value + " under the name of its instance");
        }
        assertEquals(java.util.stream.IntStream.range(0, n).filter(i -> i % 2 == 0).boxed().toList(), fromA);
        assertEquals(java.util.stream.IntStream.range(0, n).filter(i -> i % 2 == 1).boxed().toList(), fromB);
        assertEquals(n / 2 + 1, a.received.size());
        assertEquals(n / 2, b.received.size());
        relay.close();
    }

    /** Detaching one instance, or one instance leaving, leaves the other's connection alone. */
    @Test
    void detachingOneInstanceDoesNotDisturbTheOther() throws Exception {
        FakeApp a = app(A, "UNLOCKED");
        FakeApp b = app(B, "UNLOCKED");
        Running relay = relay(of(a, b));
        relay.send(attach(A));
        relay.receive();
        relay.send(attach(B));
        relay.receive();

        relay.send(detach(A));
        assertEquals(own("ok"), relay.receive());
        relay.send(to(B, "{\"k\":1}"));
        assertEquals(to(B, "{\"k\":1}"), relay.receive());
        relay.send(to(A, "{\"k\":2}"));
        assertEquals(to(A, "{\"type\":\"error\",\"error\":\"NOT_ATTACHED\"}"), relay.receive());
        waitFor(() -> a.open() == 0, "A's connection is closed");
        assertEquals(1, b.open());

        relay.send(attach(A));
        assertEquals(attached(A), relay.receive(), "the same handle again, on a new connection");
        relay.send(to(B, "{\"type\":\"bye\"}"));
        assertEquals(detached(B), relay.receive());
        relay.send(to(A, "{\"k\":3}"));
        assertEquals(to(A, "{\"k\":3}"), relay.receive(), "B leaving does not touch A");
        relay.close();
    }

    /** After the answer to detach nothing more of that connection reaches the extension, even an answer in flight. */
    @Test
    void nothingOfADetachedConnectionFollowsTheAnswer() throws Exception {
        FakeApp a = app(A, "UNLOCKED");
        Running relay = relay(of(a));
        for (int round = 0; round < 20; round++) {
            relay.send(attach(A));
            assertEquals(attached(A), relay.receive());
            for (int i = 0; i < 5; i++) {
                relay.send(to(A, "{\"round\":" + round + "}"));
            }
            relay.send(detach(A));
            String answer;
            int echoes = 0;
            while (!(answer = relay.receive()).equals(own("ok"))) {
                assertEquals(to(A, "{\"round\":" + round + "}"), answer);
                echoes++;
            }
            assertTrue(echoes <= 5);
        }
        relay.send(attach(A));
        assertEquals(attached(A), relay.receive(), "no echo of an earlier round in between");
        relay.close();
    }

    @Test
    void refusesASecondAttachOfOneInstanceAndMoreThanItsLimit() throws Exception {
        FakeApp shared = app(A, "UNLOCKED");
        List<BridgeDirectory.Live> live = new ArrayList<>();
        for (int i = 0; i <= Relay.MAX_ATTACHED; i++) {
            live.add(new BridgeDirectory.Live(String.format("%016x", i + 1), shared.socket));
        }
        Running relay = relay(of(live));
        relay.send(attach(live.getFirst().handle()));
        relay.receive();
        relay.send(attach(live.getFirst().handle()));
        assertEquals(error("ATTACHED"), relay.receive(), "one connection per instance and port");
        for (int i = 1; i < Relay.MAX_ATTACHED; i++) {
            relay.send(attach(live.get(i).handle()));
            assertEquals(attached(live.get(i).handle()), relay.receive());
        }
        relay.send(attach(live.get(Relay.MAX_ATTACHED).handle()));
        assertEquals(error("TOO_MANY"), relay.receive());
        // the fake app accepts on its own thread: wait for the attached ones, then make sure no further one arrives
        waitFor(() -> shared.open() == Relay.MAX_ATTACHED, "the attached connections are accepted");
        Thread.sleep(200);
        assertEquals(Relay.MAX_ATTACHED, shared.open(), "no connection for the refused attach");
        relay.send(detach(live.getFirst().handle()));
        relay.receive();
        relay.send(attach(live.get(Relay.MAX_ATTACHED).handle()));
        assertEquals(attached(live.get(Relay.MAX_ATTACHED).handle()), relay.receive(), "a detach frees a place");
        relay.close();
    }

    /** A frame of an instance that is not JSON would make the browser end the port: it ends that attach alone. */
    @Test
    void aFrameThatIsNotJsonEndsTheAttachOfItsInstanceOnly() throws Exception {
        FakeApp a = app(A, "UNLOCKED");
        FakeApp b = app(B, "UNLOCKED");
        Running relay = relay(of(a, b));
        relay.send(attach(A));
        relay.receive();
        relay.send(attach(B));
        relay.receive();
        relay.send(to(A, "{\"type\":\"garble\"}"));
        assertEquals(detached(A), relay.receive());
        relay.send(to(B, "{\"k\":1}"));
        assertEquals(to(B, "{\"k\":1}"), relay.receive());
        relay.close();
    }

    /** A message over 64 KiB or a broken envelope for an attached instance ends that attach alone. */
    @Test
    void aBrokenOrOversizedMessageForAnAttachedInstanceEndsItsAttach() throws Exception {
        FakeApp a = app(A, "UNLOCKED");
        FakeApp b = app(B, "UNLOCKED");
        Running relay = relay(of(a, b));
        relay.send(attach(A));
        relay.receive();
        relay.send(attach(B));
        relay.receive();
        byte[] large = new byte[NativeMessaging.MAX_FRAME + 1];
        byte[] address = ("{\"instance\":\"" + A + "\",\"message\":").getBytes(UTF_8);
        System.arraycopy(address, 0, large, 0, address.length);
        relay.sendBytes(large);
        assertEquals(detached(A), relay.receive());
        relay.send("{\"instance\":\"" + B + "\",\"message\":\"text\"}");
        assertEquals(detached(B), relay.receive(), "m must be an object");
        relay.send(attach(B));
        assertEquals(attached(B), relay.receive());
        relay.send("{\"instance\":\"" + B + "\",\"message\":{\"a\":1},\"b\":{\"c\":2}}");
        assertEquals(detached(B), relay.receive(), "m must end where the envelope ends");
        assertEquals(List.of(), a.received);
        assertEquals(List.of(), b.received);
        relay.send(own("status"));
        assertTrue(relay.receive().contains("RUNNING"), "the port itself goes on");
        relay.close();
    }

    /** An instance that does not take its frames fills its queue; that ends its attach, not the others'. */
    @Test
    void anInstanceThatDoesNotReadLosesItsAttachAndHoldsUpNoOther() throws Exception {
        FakeApp deaf = new FakeApp(A, "UNLOCKED", true);
        closing.add(deaf);
        FakeApp b = app(B, "UNLOCKED");
        Running relay = relay(of(deaf, b));
        relay.send(attach(A));
        relay.receive();
        relay.send(attach(B));
        relay.receive();
        String filler = "{\"f\":\"" + "x".repeat(60_000) + "\"}";
        boolean detached = false;
        for (int i = 0; i < 400 && !detached; i++) {
            relay.send(to(A, filler));
            while (!detached && relay.browserIn.available() > 0) {
                detached = relay.receive().equals(detached(A));
            }
        }
        while (!detached) {
            detached = relay.receive().equals(detached(A));
        }
        relay.send(to(B, "{\"k\":1}"));
        String answer;
        while ((answer = relay.receive()).equals(to(A, "{\"type\":\"error\",\"error\":\"NOT_ATTACHED\"}"))) {
            // the fillers sent after the end
        }
        assertEquals(to(B, "{\"k\":1}"), answer);
        relay.close();
    }

    /**
     * Four instances that accept and never answer: status still answers within its deadline, marks them
     * UNAVAILABLE, and a session with a healthy instance goes on meanwhile.
     */
    @Test
    void hangingInstancesNeitherDelayStatusPastItsDeadlineNorHoldUpASession() throws Exception {
        List<FakeApp> apps = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            FakeApp hung = app(String.format("%016x", 0x100 + i), "UNLOCKED");
            hung.hanging = true;
            apps.add(hung);
        }
        FakeApp healthy = app(A, "UNLOCKED");
        apps.add(healthy);
        Running relay = relay(of(apps.toArray(FakeApp[]::new)));
        relay.send(attach(A));
        assertEquals(attached(A), relay.receive());
        long start = System.nanoTime();
        relay.send(own("status"));
        relay.send(to(A, "{\"k\":1}"));
        assertEquals(to(A, "{\"k\":1}"), relay.receive(), "the session's answer does not wait for status");
        assertTrue((System.nanoTime() - start) / 1_000_000 < 1000);
        String status = relay.receive();
        long millis = (System.nanoTime() - start) / 1_000_000;
        assertTrue(millis < Relay.STATUS_DEADLINE_MILLIS + 1000, "took " + millis + " ms");
        assertTrue(millis < 2 * Relay.STATUS_TIMEOUT_MILLIS, "all four asked at once, took " + millis + " ms");
        for (int i = 0; i < 4; i++) {
            assertTrue(status.contains("{\"instance\":\"" + String.format("%016x", 0x100 + i) + "\",\"state\":\"UNAVAILABLE\"}"),
                    status);
        }
        assertTrue(status.contains("{\"instance\":\"" + A + "\",\"state\":\"UNLOCKED\"}"), status);
        relay.send(to(A, "{\"k\":2}"));
        assertEquals(to(A, "{\"k\":2}"), relay.receive());
        relay.close();
    }

    /** Instances whose connect never completes: status answers at its deadline all the same. */
    @Test
    void statusAnswersAtItsDeadlineWhenConnectsHang() throws Exception {
        FakeApp healthy = app(A, "UNLOCKED");
        List<BridgeDirectory.Live> live = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            live.add(new BridgeDirectory.Live(String.format("%016x", 0x200 + i), healthy.socket));
        }
        live.add(healthy.live());
        Relay.Instances base = of(live);
        Relay.Instances slow = new Relay.Instances() {
            @Override
            public List<BridgeDirectory.Live> live() {
                return live;
            }

            @Override
            public Optional<SocketChannel> connect(BridgeDirectory.Live which) {
                if (!which.handle().equals(A)) {
                    try {
                        Thread.sleep(20_000);
                    } catch (InterruptedException e) {
                        return Optional.empty();
                    }
                }
                return base.connect(which);
            }
        };
        Running relay = relay(slow);
        relay.send(attach(A));
        assertEquals(attached(A), relay.receive());
        long start = System.nanoTime();
        relay.send(own("status"));
        String status = relay.receive();
        long millis = (System.nanoTime() - start) / 1_000_000;
        assertTrue(millis >= Relay.STATUS_DEADLINE_MILLIS - 100 && millis < Relay.STATUS_DEADLINE_MILLIS + 1000,
                "took " + millis + " ms");
        assertTrue(status.contains("{\"instance\":\"0000000000000200\",\"state\":\"UNAVAILABLE\"}"), status);
        assertTrue(status.contains("{\"instance\":\"" + A + "\",\"state\":\"UNLOCKED\"}"), status);
        relay.send(to(A, "{\"k\":1}"));
        assertEquals(to(A, "{\"k\":1}"), relay.receive());
        relay.close();
    }

    /** An instance whose probe fails with an exception is UNAVAILABLE at once, not at the deadline. */
    @Test
    void aProbeThatFailsIsUnavailableAtOnce() throws Exception {
        List<BridgeDirectory.Live> live = List.of(new BridgeDirectory.Live(A, folder.resolve("none.s")));
        Running relay = relay(new Relay.Instances() {
            @Override
            public List<BridgeDirectory.Live> live() {
                return live;
            }

            @Override
            public Optional<SocketChannel> connect(BridgeDirectory.Live which) {
                throw new IllegalStateException("broken");
            }
        });
        long start = System.nanoTime();
        relay.send(own("status"));
        String status = relay.receive();
        assertTrue((System.nanoTime() - start) / 1_000_000 < 1000);
        assertTrue(status.contains("\"state\":\"UNAVAILABLE\""), status);
        relay.close();
    }

    /** More requests of the relay's own than its queue takes: the reader never waits, the rest get BUSY in turn. */
    @Test
    void answersBusyInItsTurnWhenItsOwnRequestsPileUp() throws Exception {
        FakeApp hung = app(B, "UNLOCKED");
        hung.hanging = true;
        FakeApp healthy = app(A, "UNLOCKED");
        Running relay = relay(of(hung, healthy));
        relay.send(attach(A));
        relay.receive();
        relay.send(own("status")); // keeps the worker busy until the deadline
        Thread.sleep(200);
        int extra = 5;
        for (int i = 0; i < Relay.QUEUED_REQUESTS + extra; i++) {
            relay.send(detach("2222222222222222"));
        }
        relay.send(to(A, "{\"k\":1}"));
        assertEquals(to(A, "{\"k\":1}"), relay.receive(), "the reader went on at once");
        assertTrue(relay.receive().contains("\"status\""));
        for (int i = 0; i < Relay.QUEUED_REQUESTS; i++) {
            assertEquals(own("ok"), relay.receive());
        }
        for (int i = 0; i < extra; i++) {
            assertEquals(error("BUSY"), relay.receive());
        }
        relay.send(own("status"));
        assertTrue(relay.receive().contains("\"status\""), "in step afterwards");
        relay.close();
    }

    /** An attach's own direct buffers hold nothing of a frame once it was written or read, nor of a partial one. */
    @Test
    void theAttachBuffersAreWipedAfterEachFrame() throws Exception {
        Path socket = Files.createTempDirectory("hw").resolve("w.s");
        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(UnixDomainSocketAddress.of(socket));
            try (SocketChannel a = SocketChannel.open(UnixDomainSocketAddress.of(socket));
                 SocketChannel b = server.accept()) {
                ByteBuffer out = ByteBuffer.allocateDirect(4 + NativeMessaging.MAX_FRAME);
                ByteBuffer in = ByteBuffer.allocateDirect(4 + NativeMessaging.MAX_FRAME);
                byte[] secret = "{\"key\":\"c2VjcmV0LXBhaXJpbmcta2V5\"}".getBytes(UTF_8);
                Relay.writeFrame(a, secret, out);
                assertArrayEquals(secret, Relay.readFrame(b, in));
                assertTrue(zero(out) && zero(in));
                a.write(ByteBuffer.wrap(new byte[] {0, 0, 0, 20, 'p', 'a', 'r', 't'}));
                a.shutdownOutput();
                assertNull(Relay.readFrame(b, in), "the connection ended inside the frame");
                assertTrue(zero(in), "the partial frame is wiped too");
            }
        } finally {
            Files.deleteIfExists(socket);
            Files.deleteIfExists(socket.getParent());
        }
    }

    private static boolean zero(ByteBuffer buffer) {
        for (int i = 0; i < buffer.capacity(); i++) {
            if (buffer.get(i) != 0) {
                return false;
            }
        }
        return true;
    }

    private static void waitFor(java.util.function.BooleanSupplier condition, String what) throws InterruptedException {
        for (int i = 0; i < 200 && !condition.getAsBoolean(); i++) {
            Thread.sleep(10);
        }
        assertTrue(condition.getAsBoolean(), what);
    }
}
