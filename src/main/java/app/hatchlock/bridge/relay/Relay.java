package app.hatchlock.bridge.relay;

import app.hatchlock.bridge.Caller;
import app.hatchlock.bridge.host.Installation;
import app.hatchlock.bridge.host.InstallationCheck;
import app.hatchlock.web.BridgeDirectory;

import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.SocketChannel;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The relay {@code hatchlock-bridge} (docs/concepts/browser-extension.md 3, docs/API.md "Browser bridge"): the native
 * messaging host that the browser starts for the Hatchlock extension. It holds no key and no vault; it connects the
 * extension's port to one running instance and then forwards the frames of both sides unchanged.
 * <ul>
 *   <li><b>Caller:</b> from the browser's arguments ({@link #callerOf}); any other form ends the relay at once.</li>
 *   <li><b>Self-check:</b> started from an installation, it checks that installation first
 *       ({@link InstallationCheck}) and exits, writing nothing, if others could change it.</li>
 *   <li><b>Before an attach</b> it answers three requests of its own, in clear: {@code status} (the live instances
 *       and whether each is locked, or {@code NOT_RUNNING}), {@code attach} (connect to one instance) and
 *       {@code open} (start the installed app when none runs, once per 10 seconds). These are the only messages it
 *       reads; anything else is {@code NOT_ATTACHED}.</li>
 *   <li><b>After an attach</b> every message of the extension goes to the instance as one frame and every frame of
 *       the instance goes back as one message, unread: the sealed messages, and once the answer with the pairing
 *       key {@code K_p}, pass through unparsed and unlogged, and the relay's own arrays are wiped after each
 *       message. When the instance closes the connection the relay says {@code detached} and is ready for another
 *       attach.</li>
 *   <li><b>Limits:</b> a message over 64 KiB is answered with {@code TOO_LARGE} and dropped (its bytes skipped);
 *       a length over 1 MiB or below 0, or an input that ends inside a message, ends the relay. Frames of the
 *       instance over 64 KiB end the attach.</li>
 * </ul>
 * The relay writes nothing to a log; its standard output is the browser's pipe and nothing else writes to it.
 */
public final class Relay {

    /** Exit codes. */
    static final int EXIT_OK = 0;
    static final int EXIT_NOT_PRIVATE = 1;
    static final int EXIT_BAD_CALLER = 2;
    static final int EXIT_MALFORMED = 3;

    /**
     * The JVM options of the {@code hatchlock-bridge} launcher (packaging/Package.java reads them from the jar): a
     * small heap with the serial collector and the client compiler only, for a short start; no attach, no core dump,
     * no fatal-error report (its banner would go to standard output and its {@code hs_err_pid*.log}, with registers
     * and stack of a process that may just hold {@code K_p}, to the browser's working or temporary folder),
     * no performance-data file; native access for the Windows start and the installation check; and the JVM's own
     * log on standard error, never on standard output, which is the browser's pipe.
     */
    public static final List<String> JVM_FLAGS = List.of(
            "-XX:+UseSerialGC",
            "-XX:TieredStopAtLevel=1",
            "-Xmx64m",
            "-Xss512k",
            "-XX:+DisableAttachMechanism",
            "-XX:-CreateCoredumpOnCrash",
            "-XX:+SuppressFatalErrorMessage",
            "-XX:+DisplayVMOutputToStderr",
            "-XX:-UsePerfData",
            "-Xlog:disable",
            "-Xlog:all=warning:stderr",
            "--enable-native-access=ALL-UNNAMED");

    static final long STATUS_TIMEOUT_MILLIS = 2000;
    private static final Pattern HANDLE = Pattern.compile("[0-9a-f]{16}");

    /**
     * The last start of the app by any relay of the user ({@link BridgeDirectory#startedRecently},
     * {@link BridgeDirectory#recordStart}; a fake in tests).
     */
    public interface StartStamp {
        /** Whether a relay started the app less than {@link DetachedStart#INTERVAL_SECONDS} ago. */
        boolean recent();

        /** Records a start that happened. */
        void record();
    }

    /** The live instances and connections to them ({@link BridgeDirectory}; a fake in tests). */
    public interface Instances {
        List<BridgeDirectory.Live> live();

        Optional<SocketChannel> connect(BridgeDirectory.Live live);
    }

    private final InputStream in;
    private final OutputStream out;
    private final ByteOrder order;
    private final Caller caller;
    private final Instances instances;
    private final Supplier<DetachedStart.Outcome> starter;
    private final StartStamp stamp;
    private final LongSupplier nanos;
    private final Object writeLock = new Object();
    private volatile Attached attached;
    private long lastStartNanos;
    private boolean started;

    public Relay(InputStream in, OutputStream out, ByteOrder order, Caller caller, Instances instances,
          Supplier<DetachedStart.Outcome> starter, StartStamp stamp, LongSupplier nanos) {
        this.in = in;
        this.out = out;
        this.order = order;
        this.caller = caller;
        this.instances = instances;
        this.starter = starter;
        this.stamp = stamp;
        this.nanos = nanos;
    }

    /**
     * The canonical caller from the browser's arguments: Chrome, Edge and other Chromium browsers pass the origin
     * {@code chrome-extension://<id>/} first (on Windows followed by {@code --parent-window=<n>}); Firefox passes the
     * path of the host manifest and then the add-on id. Empty for anything else.
     */
    static Optional<Caller> callerOf(String[] args) {
        if (args.length >= 1 && args[0].startsWith("chrome-extension://")) {
            String rest = args[0].substring("chrome-extension://".length());
            if (!rest.endsWith("/") || rest.length() != 33) {
                return Optional.empty();
            }
            return Caller.parse("chromium:" + rest.substring(0, 32));
        }
        if (args.length == 2 && args[0].endsWith(".json")) {
            return Caller.parse("gecko:" + args[1]);
        }
        return Optional.empty();
    }

    public static void main(String[] args) {
        // the browser's pipe is the raw standard output; nothing else may ever write to it
        OutputStream browser = new FileOutputStream(FileDescriptor.out);
        System.setOut(System.err);
        Optional<Caller> caller = callerOf(args);
        if (caller.isEmpty()) {
            System.exit(EXIT_BAD_CALLER);
            return;
        }
        Optional<Installation> installation = Installation.current();
        if (installation.isPresent()) {
            Optional<InstallationCheck.Refusal> refusal;
            try {
                refusal = InstallationCheck.forCurrentUser().check(installation.get());
            } catch (IOException | RuntimeException e) {
                refusal = Optional.of(new InstallationCheck.Refusal(installation.get().top(), "cannot be checked"));
            }
            if (refusal.isPresent()) {
                System.err.println("hatchlock-bridge: " + refusal.get().message()
                        + " The browser connection is off until Hatchlock is in a private location and set up again.");
                System.exit(EXIT_NOT_PRIVATE);
                return;
            }
        }
        BridgeDirectory directory;
        try {
            directory = BridgeDirectory.forCurrentUser();
        } catch (IOException | RuntimeException e) {
            directory = null;
        }
        BridgeDirectory found = directory;
        Instances instances = new Instances() {
            @Override
            public List<BridgeDirectory.Live> live() {
                return found == null ? List.of() : found.live();
            }

            @Override
            public Optional<SocketChannel> connect(BridgeDirectory.Live live) {
                return found == null ? Optional.empty() : found.connect(live);
            }
        };
        Path home = Path.of(System.getProperty("user.home"));
        Supplier<DetachedStart.Outcome> starter = () -> installation
                .map(i -> DetachedStart.start(i, System.getenv(), home))
                .orElse(DetachedStart.Outcome.NOT_INSTALLED);
        StartStamp stamp = new StartStamp() {
            @Override
            public boolean recent() {
                return found != null && found.startedRecently(DetachedStart.INTERVAL_SECONDS, System.currentTimeMillis());
            }

            @Override
            public void record() {
                if (found != null) {
                    found.recordStart(System.currentTimeMillis());
                }
            }
        };
        Relay relay = new Relay(new FileInputStream(FileDescriptor.in), browser, ByteOrder.nativeOrder(), caller.get(),
                instances, starter, stamp, System::nanoTime);
        System.exit(relay.run());
    }

    /** Runs until the browser closes the port; returns the exit code. */
    public int run() {
        try {
            while (true) {
                byte[] message;
                try {
                    message = NativeMessaging.read(in, order);
                } catch (NativeMessaging.MalformedException e) {
                    return EXIT_MALFORMED;
                }
                if (message == null) {
                    return EXIT_OK;
                }
                if (message == NativeMessaging.TOO_LARGE) {
                    send(error("TOO_LARGE"));
                    continue;
                }
                try {
                    Attached current = attached;
                    if (current != null) {
                        try {
                            current.forward(message);
                        } catch (IOException e) {
                            current.end();
                        }
                    } else {
                        handle(message);
                    }
                } finally {
                    Arrays.fill(message, (byte) 0);
                }
            }
        } catch (IOException e) {
            return EXIT_OK; // the browser closed its end
        } finally {
            Attached current = attached;
            if (current != null) {
                current.close();
            }
        }
    }

    /** A message of the relay's own protocol (before an attach). */
    private void handle(byte[] message) throws IOException {
        Optional<Map<String, String>> parsed = FlatJson.parse(message);
        if (parsed.isEmpty()) {
            send(error("BAD_REQUEST"));
            return;
        }
        Map<String, String> fields = parsed.get();
        switch (String.valueOf(fields.get("type"))) {
            case "status" -> send(status());
            case "attach" -> attach(fields.get("instance"));
            case "open" -> open();
            default -> send(error("NOT_ATTACHED"));
        }
    }

    /** {@code status}: the live instances, each with the state it reports, or NOT_RUNNING. */
    private byte[] status() {
        List<BridgeDirectory.Live> live = instances.live();
        if (live.isEmpty()) {
            return ascii("{\"type\":\"status\",\"state\":\"NOT_RUNNING\"}");
        }
        List<String> entries = new ArrayList<>();
        for (BridgeDirectory.Live instance : live) {
            entries.add("{\"instance\":\"" + instance.handle() + "\",\"state\":\"" + stateOf(instance) + "\"}");
        }
        return ascii("{\"type\":\"status\",\"state\":\"RUNNING\",\"instances\":[" + String.join(",", entries) + "]}");
    }

    /**
     * Asks one instance for its state on a connection of its own: LOCKED, UNLOCKED or UNAVAILABLE. The connect is
     * bounded by {@link BridgeDirectory#connect}; the exchange after it by {@link #STATUS_TIMEOUT_MILLIS}.
     */
    private String stateOf(BridgeDirectory.Live instance) {
        Optional<SocketChannel> connection = instances.connect(instance);
        if (connection.isEmpty()) {
            return "UNAVAILABLE";
        }
        SocketChannel channel = connection.get();
        Thread timeout = Thread.ofPlatform().daemon().start(() -> {
            try {
                Thread.sleep(STATUS_TIMEOUT_MILLIS);
                channel.close();
            } catch (InterruptedException | IOException e) {
                // answered in time, or closed already
            }
        });
        try (channel) {
            writeFrame(channel, connectFrame());
            writeFrame(channel, ascii("{\"type\":\"status\"}"));
            byte[] answer = readFrame(channel);
            if (answer == null) {
                return "UNAVAILABLE";
            }
            Map<String, String> fields = FlatJson.parse(answer).orElse(Map.of());
            String state = fields.get("type") != null && fields.get("type").equals("status") ? fields.get("state") : null;
            return "LOCKED".equals(state) || "UNLOCKED".equals(state) ? state : "UNAVAILABLE";
        } catch (IOException e) {
            return "UNAVAILABLE";
        } finally {
            timeout.interrupt();
        }
    }

    private void attach(String handle) throws IOException {
        if (handle == null || !HANDLE.matcher(handle).matches()) {
            send(error("BAD_REQUEST"));
            return;
        }
        Optional<BridgeDirectory.Live> instance = instances.live().stream()
                .filter(live -> live.handle().equals(handle)).findFirst();
        Optional<SocketChannel> connection = instance.flatMap(instances::connect);
        if (connection.isEmpty()) {
            send(error("NOT_RUNNING"));
            return;
        }
        SocketChannel channel = connection.get();
        try {
            writeFrame(channel, connectFrame());
        } catch (IOException e) {
            channel.close();
            send(error("NOT_RUNNING"));
            return;
        }
        Attached next = new Attached(channel, handle);
        attached = next;
        send(ascii("{\"type\":\"attached\",\"instance\":\"" + handle + "\"}"));
        next.pump.start();
    }

    /** {@code open} without a live instance: starts the installed app, at most once per 10 seconds. */
    private void open() throws IOException {
        if (!instances.live().isEmpty()) {
            send(error("RUNNING"));
            return;
        }
        long now = nanos.getAsLong();
        if (started && now - lastStartNanos < DetachedStart.INTERVAL_SECONDS * 1_000_000_000L
                || stamp.recent()) {
            send(error("RATE_LIMITED"));
            return;
        }
        DetachedStart.Outcome outcome = starter.get();
        if (outcome == DetachedStart.Outcome.STARTED) { // only a start that happened counts against the limit
            started = true;
            lastStartNanos = now;
            stamp.record();
        }
        send(switch (outcome) {
            case STARTED -> ascii("{\"type\":\"ok\"}");
            case NOT_INSTALLED -> error("NOT_INSTALLED");
            case FAILED -> error("START_FAILED");
        });
    }

    private byte[] connectFrame() {
        return ascii("{\"type\":\"connect\",\"proto\":1,\"caller\":\"" + caller.value() + "\"}");
    }

    private static byte[] error(String code) {
        return ascii("{\"type\":\"error\",\"error\":\"" + code + "\"}");
    }

    private static byte[] ascii(String text) {
        return text.getBytes(US_ASCII);
    }

    /** One message to the browser; the pump of an attach and the main loop both write. */
    private void send(byte[] message) throws IOException {
        synchronized (writeLock) {
            NativeMessaging.write(out, order, message);
        }
    }

    /** A frame to the instance: 4-byte big-endian length and the bytes, through one array that is wiped. */
    static void writeFrame(SocketChannel channel, byte[] frame) throws IOException {
        if (frame.length > NativeMessaging.MAX_FRAME) {
            throw new IOException("frame too large");
        }
        ByteBuffer buffer = ByteBuffer.allocate(4 + frame.length);
        buffer.putInt(frame.length).put(frame).flip();
        try {
            while (buffer.hasRemaining()) {
                channel.write(buffer);
            }
        } finally {
            Arrays.fill(buffer.array(), (byte) 0);
        }
    }

    /** A frame of the instance; null at its end or for a length over the limit. */
    static byte[] readFrame(SocketChannel channel) throws IOException {
        ByteBuffer header = ByteBuffer.allocate(4);
        if (!readFully(channel, header)) {
            return null;
        }
        int length = header.getInt(0);
        if (length < 0 || length > NativeMessaging.MAX_FRAME) {
            return null;
        }
        ByteBuffer body = ByteBuffer.allocate(length);
        if (!readFully(channel, body)) {
            Arrays.fill(body.array(), (byte) 0);
            return null;
        }
        return body.array();
    }

    private static boolean readFully(SocketChannel channel, ByteBuffer buffer) throws IOException {
        while (buffer.hasRemaining()) {
            if (channel.read(buffer) < 0) {
                return false;
            }
        }
        return true;
    }

    /** The connection to one instance after an attach, with the thread that forwards its frames. */
    private final class Attached {
        final SocketChannel channel;
        final String handle;
        final Thread pump;
        private boolean ended;

        Attached(SocketChannel channel, String handle) {
            this.channel = channel;
            this.handle = handle;
            this.pump = Thread.ofPlatform().daemon().name("relay-pump").unstarted(this::pump);
        }

        void forward(byte[] message) throws IOException {
            writeFrame(channel, message);
        }

        private void pump() {
            try {
                while (true) {
                    byte[] frame = readFrame(channel);
                    if (frame == null) {
                        break;
                    }
                    try {
                        send(frame);
                    } finally {
                        Arrays.fill(frame, (byte) 0);
                    }
                }
            } catch (IOException e) {
                // the instance or the browser went away
            }
            end();
        }

        /** Ends the attach once: closes the connection and tells the extension. */
        void end() {
            synchronized (this) {
                if (ended) {
                    return;
                }
                ended = true;
            }
            close();
            if (attached == this) {
                attached = null;
            }
            try {
                send(ascii("{\"type\":\"detached\",\"instance\":\"" + handle + "\"}"));
            } catch (IOException e) {
                // the browser went away as well
            }
        }

        void close() {
            try {
                channel.close();
            } catch (IOException ignored) {
                // closed anyway
            }
        }
    }
}
