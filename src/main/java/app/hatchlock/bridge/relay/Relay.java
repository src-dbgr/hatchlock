package app.hatchlock.bridge.relay;

import app.hatchlock.CoreDumps;
import app.hatchlock.JvmOptions;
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
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The relay {@code hatchlock-bridge} (docs/concepts/browser-extension.md 3, docs/API.md "Browser bridge"): the native
 * messaging host that the browser starts for the Hatchlock extension. It holds no key and no vault. One relay serves
 * one browser profile over one native port: its own requests, and every instance the extension attaches to, each
 * on a socket of its own, multiplexed by the instance handle.
 * <ul>
 *   <li><b>Caller:</b> from the browser's arguments ({@link #callerOf}); any other form ends the relay at once.</li>
 *   <li><b>Self-check:</b> started from an installation, it checks that installation first
 *       ({@link InstallationCheck}) and exits, writing nothing, if others could change it.</li>
 *   <li><b>Its own requests</b>, in clear and each with {@code "proto":2} ({@link #PROTO}): {@code status} (the live
 *       instances and whether each is locked, or {@code NOT_RUNNING}; all asked at once and answered within
 *       {@link #STATUS_DEADLINE_MILLIS}), {@code open} (start the installed app when none runs, once per 10 seconds),
 *       {@code attach} and {@code detach} (one instance). They are answered in order, one by one, on a thread of
 *       their own: a slow one delays the later requests of the relay's own, never an instance message, which the
 *       reading thread forwards at once. Past {@link #QUEUED_REQUESTS} waiting, a further one is answered
 *       {@code BUSY} in its turn. A request without {@code "proto":2} gets {@code PROTO_MISMATCH}.</li>
 *   <li><b>Instance messages</b> are {@code {"instance":"<I>","message":<m>}} in both directions. The relay checks
 *       the envelope's bytes (that exact prefix, a handle, {@code m} one JSON object ending right before the final
 *       brace) and forwards {@code m} to the socket of {@code I} without decoding a value; every frame of that socket
 *       goes back in an envelope that names the instance of the socket it came from, never one the frame names. Of
 *       a frame of the app it checks only that it is well-formed JSON ({@link JsonShape}), so that no instance can
 *       make the browser end the port of the others. A message that begins like an envelope without a valid address
 *       is answered with an envelope of no instance, which the extension drops.</li>
 *   <li><b>Wiping:</b> the relay's arrays are wiped after each message; frames to and from an instance pass through
 *       direct buffers of the attach's own and messages to the browser through one of the relay's own (when standard
 *       output is a file descriptor), each wiped after use. Not covered: the JDK's and the C library's copies of
 *       what is read from standard input, and the status probes' buffers (which carry no secret).</li>
 *   <li><b>Detach:</b> when an instance closes its connection, sends a frame that is too large or not JSON, or
 *       does not take its frames in time, the relay closes that socket alone and says {@code detached}; after the
 *       answer to the extension's {@code detach} nothing more of that socket reaches the extension.</li>
 *   <li><b>Limits:</b> at most {@link #MAX_ATTACHED} instances attached; at most {@link #QUEUED_BYTES} waiting
 *       for one instance (more ends its attach); a message over 64 KiB is answered with {@code TOO_LARGE}
 *       (or ends the attach it was addressed to) and dropped; a length over 1 MiB or below 0, an input that ends
 *       inside a message, or a flood past {@link #QUEUED_BUSY} unanswered requests ends the relay. Frames of an
 *       instance over 64 KiB end its attach.</li>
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
     * The JVM options in effect are weaker than {@link #JVM_FLAGS} (attach, heap or core dumps, an agent or other
     * code loaded, typically through {@code _JAVA_OPTIONS} or {@code JAVA_TOOL_OPTIONS} in the browser's
     * environment): the relay may carry {@code K_p} in clear, so it ends before it reads anything.
     */
    static final int EXIT_WEAKENED = 4;

    /**
     * The JVM options of the {@code hatchlock-bridge} launcher (packaging/Package.java reads them from the jar): a
     * small heap with the serial collector and the client compiler only, for a short start; no attach and no agent
     * loaded later, no core dump,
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
            "-XX:-EnableDynamicAgentLoading",
            "-XX:-CreateCoredumpOnCrash",
            "-XX:+SuppressFatalErrorMessage",
            "-XX:+DisplayVMOutputToStderr",
            "-XX:-UsePerfData",
            "-Xlog:disable",
            "-Xlog:all=warning:stderr",
            "--enable-native-access=ALL-UNNAMED");

    static final long STATUS_TIMEOUT_MILLIS = 2000;
    /**
     * {@code status} asks every live instance at once and answers by this deadline at the latest; an instance that
     * has not answered by then is {@code UNAVAILABLE}. Well within the extension's 15 seconds for an answer.
     */
    static final long STATUS_DEADLINE_MILLIS = 4000;
    /**
     * The version of the protocol between the extension and the relay. Version 1 (one port per instance, attached
     * to it) carried no number; the connect frame's {@code proto} is that of the instance's socket and stays 1.
     */
    static final int PROTO = 2;
    /** At most this many instances attached at a time. */
    static final int MAX_ATTACHED = 8;
    /**
     * At most this many bytes (16 frames of the largest size) waiting to be written to one instance; more ends its
     * attach, so an instance that does not read holds up no other. The extension has one request of a session in
     * flight at a time, far below it.
     */
    static final int QUEUED_BYTES = 16 * NativeMessaging.MAX_FRAME;
    /** At most this many messages waiting for one instance, whatever their size. */
    static final int QUEUED_FRAMES = 1024;
    /** At most this many requests of the relay's own waiting; a further one is answered {@code BUSY}, in its turn. */
    static final int QUEUED_REQUESTS = 16;
    /** At most this many {@code BUSY} answers waiting besides them; past that the input is a flood and ends the relay. */
    static final int QUEUED_BUSY = 256;
    private static final Pattern HANDLE = Pattern.compile("[0-9a-f]{16}");
    private static final byte[] ADDRESS_HEAD = ascii("{\"instance\":\"");
    private static final byte[] ADDRESS_TAIL = ascii("\",\"message\":");
    /** The length of an envelope's address, {@code {"instance":"<I>","message":}. */
    static final int ADDRESS = ADDRESS_HEAD.length + 16 + ADDRESS_TAIL.length;
    /** The request of the relay's own for a message over 64 KiB that was not addressed to an instance. */
    private static final byte[] TOO_LARGE_REQUEST = new byte[0];
    /** The place of a request of the relay's own that found the queue full: answered {@code BUSY}. */
    private static final byte[] BUSY_REQUEST = new byte[0];
    /** The answer to a message that begins like an envelope but has no valid address: dropped by the extension. */
    private static final byte[] NO_ADDRESS = ascii("{\"instance\":null,\"message\":{\"type\":\"error\",\"error\":"
            + "\"BAD_REQUEST\"}}");
    private static final byte[] ZEROS = new byte[4 + NativeMessaging.MAX_TO_BROWSER];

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
    /** Held for every message to the browser, and while an attach ends, so nothing of it follows the end. */
    private final Object writeLock = new Object();
    /** The attached instances by handle; guarded by itself. */
    private final Map<String, Attached> attached = new HashMap<>();
    /** The relay's own requests and the markers for theirs answered by the relay alone, in order; guarded by itself. */
    private final ArrayDeque<byte[]> requests = new ArrayDeque<>();
    private int queuedRequests;
    private int queuedMarkers;
    private boolean stopping;
    /**
     * The browser's pipe as a channel, written through {@link #browserBuffer}, a direct buffer of the relay's own that
     * is wiped after each message, so no copy is left in a buffer of the JDK or the C library (only when standard
     * output is a {@link FileOutputStream}, as in the launcher; tests write to a stream).
     */
    private final java.nio.channels.WritableByteChannel browserChannel;
    private final ByteBuffer browserBuffer;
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
        if (out instanceof FileOutputStream file) {
            this.browserChannel = file.getChannel();
            this.browserBuffer = ByteBuffer.allocateDirect(4 + NativeMessaging.MAX_TO_BROWSER).order(order);
        } else {
            this.browserChannel = null;
            this.browserBuffer = null;
        }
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
        // it may carry K_p in clear: not in a JVM whose options were weakened (one line on standard error, the
        // browser's log; never on the pipe)
        List<String> weaker = JvmOptions.weakenings(JVM_FLAGS);
        if (!weaker.isEmpty()) {
            List<String> set = JvmOptions.appliedVariables(System.getenv());
            System.err.println("hatchlock-bridge: does not start, the hardening of its JVM was undone ("
                    + String.join(", ", weaker) + ")"
                    + (set.isEmpty() ? "." : "; Java option variables are set in the browser's environment ("
                    + String.join(", ", set) + "): unset them and restart the browser."));
            System.exit(EXIT_WEAKENED);
            return;
        }
        // it may carry K_p in clear: no core dump of this process; a failure goes to standard error (the browser's
        // log), never to the pipe, and stops nothing
        CoreDumps.Result coreDumps = CoreDumps.prevent();
        if (!coreDumps.ok()) {
            System.err.println("hatchlock-bridge: " + coreDumps.warning());
        }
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
                refusal = Optional.of(new InstallationCheck.Refusal(installation.get().top(),
                        new InstallationCheck.Why("cannotCheck", "cannot be checked", Map.of())));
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
        Thread worker = Thread.ofPlatform().daemon().name("relay-requests").start(this::answerRequests);
        byte[] head = new byte[ADDRESS];
        try {
            while (true) {
                byte[] message;
                try {
                    message = NativeMessaging.read(in, order, head);
                } catch (NativeMessaging.MalformedException e) {
                    return EXIT_MALFORMED;
                }
                if (message == null) {
                    return EXIT_OK;
                }
                if (message == NativeMessaging.TOO_LARGE) {
                    String handle = addressOf(head, ADDRESS);
                    boolean envelope = startsLikeEnvelope(head, ADDRESS);
                    Arrays.fill(head, (byte) 0);
                    if (handle != null) {
                        refuse(handle, "TOO_LARGE");
                    } else if (envelope) {
                        send(NO_ADDRESS);
                    } else if (!queue(TOO_LARGE_REQUEST)) {
                        return EXIT_MALFORMED;
                    }
                    continue;
                }
                String handle = addressOf(message, message.length);
                if (handle != null) {
                    forward(handle, message);
                } else if (startsLikeEnvelope(message, message.length)) {
                    Arrays.fill(message, (byte) 0);
                    send(NO_ADDRESS); // not one of the relay's own: never mistaken for the answer to one
                } else if (!queue(message)) { // the worker wipes it
                    return EXIT_MALFORMED;
                }
            }
        } catch (IOException e) {
            return EXIT_OK; // the browser closed its end
        } finally {
            synchronized (requests) {
                stopping = true;
                requests.notifyAll();
            }
            worker.interrupt();
            try {
                worker.join(STATUS_DEADLINE_MILLIS + 1000); // no answer of the worker after the ends below
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            for (Attached each : attachedNow()) {
                each.end(false);
            }
            synchronized (requests) {
                for (byte[] left : requests) {
                    Arrays.fill(left, (byte) 0);
                }
                requests.clear();
            }
        }
    }

    /**
     * Queues a request of the relay's own without waiting: past {@link #QUEUED_REQUESTS} it takes the place of a
     * {@code BUSY} answer instead (and is wiped); false past {@link #QUEUED_BUSY} of those as well.
     */
    private boolean queue(byte[] request) {
        synchronized (requests) {
            if (queuedRequests < QUEUED_REQUESTS) {
                queuedRequests++;
                requests.addLast(request);
            } else if (queuedMarkers < QUEUED_BUSY) {
                Arrays.fill(request, (byte) 0);
                queuedMarkers++;
                requests.addLast(BUSY_REQUEST);
            } else {
                Arrays.fill(request, (byte) 0);
                return false;
            }
            requests.notifyAll();
            return true;
        }
    }

    private static boolean startsLikeEnvelope(byte[] message, int length) {
        if (length < ADDRESS_HEAD.length) {
            return false;
        }
        for (int i = 0; i < ADDRESS_HEAD.length; i++) {
            if (message[i] != ADDRESS_HEAD[i]) {
                return false;
            }
        }
        return true;
    }

    /**
     * The instance handle of a message that begins with {@code {"instance":"<I>","message":}, else null; only
     * those bytes are looked at.
     */
    static String addressOf(byte[] message, int length) {
        if (length < ADDRESS) {
            return null;
        }
        for (int i = 0; i < ADDRESS_HEAD.length; i++) {
            if (message[i] != ADDRESS_HEAD[i]) {
                return null;
            }
        }
        for (int i = 0; i < ADDRESS_TAIL.length; i++) {
            if (message[ADDRESS_HEAD.length + 16 + i] != ADDRESS_TAIL[i]) {
                return null;
            }
        }
        char[] handle = new char[16];
        for (int i = 0; i < 16; i++) {
            int c = message[ADDRESS_HEAD.length + i];
            if (!(c >= '0' && c <= '9' || c >= 'a' && c <= 'f')) {
                return null;
            }
            handle[i] = (char) c;
        }
        return new String(handle);
    }

    /**
     * An instance message: its {@code m} goes to that instance's queue, unread. An envelope that does not end in
     * a brace, or whose {@code m} is not an object, ends the attach (an answer of the relay's own could not keep
     * its place among the instance's answers); to an instance that is not attached it is {@code NOT_ATTACHED}.
     */
    private void forward(String handle, byte[] message) throws IOException {
        try {
            // exactly one object, ending right before the envelope's final brace: no member after "message"
            boolean wellFramed = message.length >= ADDRESS + 3 && message[message.length - 1] == '}'
                    && JsonShape.isObject(message, ADDRESS, message.length - 1);
            Attached target;
            synchronized (attached) {
                target = attached.get(handle);
            }
            if (target == null) {
                refuse(handle, wellFramed ? "NOT_ATTACHED" : "BAD_REQUEST");
                return;
            }
            if (!wellFramed) {
                target.end(true);
                return;
            }
            target.offer(Arrays.copyOfRange(message, ADDRESS, message.length - 1));
        } finally {
            Arrays.fill(message, (byte) 0);
        }
    }

    /**
     * An error of the relay's own for an instance message that no attach takes (or whose attach just ended):
     * {@code TOO_LARGE} or {@code NOT_ATTACHED} in the envelope of that instance. With an attach, a message over
     * 64 KiB ends it instead.
     */
    private void refuse(String handle, String code) throws IOException {
        Attached target;
        synchronized (attached) {
            target = attached.get(handle);
        }
        if (target != null) {
            target.end(true);
            return;
        }
        send(envelope(handle, error(code, false)));
    }

    /** The worker: the relay's own requests, one by one and in order. */
    private void answerRequests() {
        try {
            while (true) {
                byte[] request;
                synchronized (requests) {
                    while (requests.isEmpty() && !stopping) {
                        requests.wait();
                    }
                    if (stopping) {
                        return;
                    }
                    request = requests.removeFirst();
                    if (request == BUSY_REQUEST) {
                        queuedMarkers--;
                    } else {
                        queuedRequests--;
                    }
                }
                try {
                    if (request == TOO_LARGE_REQUEST) {
                        send(error("TOO_LARGE"));
                    } else if (request == BUSY_REQUEST) {
                        send(error("BUSY"));
                    } else {
                        handle(request);
                    }
                } finally {
                    Arrays.fill(request, (byte) 0);
                }
            }
        } catch (InterruptedException | IOException e) {
            // the relay ends
        }
    }

    /** A request of the relay's own. */
    private void handle(byte[] message) throws IOException, InterruptedException {
        Optional<Map<String, String>> parsed = FlatJson.parse(message);
        if (parsed.isEmpty()) {
            send(error("BAD_REQUEST"));
            return;
        }
        Map<String, String> fields = parsed.get();
        if (!String.valueOf(PROTO).equals(fields.get("proto"))) {
            send(error("PROTO_MISMATCH"));
            return;
        }
        switch (String.valueOf(fields.get("type"))) {
            case "status" -> send(status());
            case "attach" -> attach(fields.get("instance"));
            case "detach" -> detach(fields.get("instance"));
            case "open" -> open();
            default -> send(error("BAD_REQUEST"));
        }
    }

    /**
     * {@code status}: the live instances, each with the state it reports, or NOT_RUNNING. Every instance is asked at
     * once, each on a virtual thread; one that has not answered within {@link #STATUS_DEADLINE_MILLIS} is
     * {@code UNAVAILABLE}, so hanging instances cannot make the answer late.
     */
    private byte[] status() throws InterruptedException {
        List<BridgeDirectory.Live> live = instances.live();
        if (live.isEmpty()) {
            return ascii("{\"type\":\"status\",\"proto\":" + PROTO + ",\"state\":\"NOT_RUNNING\"}");
        }
        List<java.util.concurrent.CompletableFuture<String>> states = new ArrayList<>();
        for (BridgeDirectory.Live instance : live) {
            java.util.concurrent.CompletableFuture<String> state = new java.util.concurrent.CompletableFuture<>();
            Thread.ofVirtual().start(() -> {
                try {
                    state.complete(stateOf(instance));
                } catch (RuntimeException | Error e) {
                    state.completeExceptionally(e); // UNAVAILABLE at once, not at the deadline
                }
            });
            states.add(state);
        }
        long deadline = System.nanoTime() + STATUS_DEADLINE_MILLIS * 1_000_000L;
        List<String> entries = new ArrayList<>();
        for (int i = 0; i < live.size(); i++) {
            String state;
            try {
                long left = Math.max(0, deadline - System.nanoTime());
                state = states.get(i).get(left, java.util.concurrent.TimeUnit.NANOSECONDS);
            } catch (java.util.concurrent.TimeoutException | java.util.concurrent.ExecutionException e) {
                state = "UNAVAILABLE";
            }
            entries.add("{\"instance\":\"" + live.get(i).handle() + "\",\"state\":\"" + state + "\"}");
        }
        return ascii("{\"type\":\"status\",\"proto\":" + PROTO + ",\"state\":\"RUNNING\",\"instances\":["
                + String.join(",", entries) + "]}");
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
        Thread timeout = Thread.ofVirtual().start(() -> {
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

    /**
     * {@code attach}: a connection of its own to one live instance. {@code ATTACHED} if that instance is attached
     * already, {@code TOO_MANY} at {@link #MAX_ATTACHED}. The answer {@code attached} is written before the first
     * frame of the instance can be.
     */
    private void attach(String handle) throws IOException {
        if (handle == null || !HANDLE.matcher(handle).matches()) {
            send(error("BAD_REQUEST"));
            return;
        }
        String refused;
        synchronized (attached) {
            refused = attached.containsKey(handle) ? "ATTACHED" : attached.size() >= MAX_ATTACHED ? "TOO_MANY" : null;
        }
        if (refused != null) { // sent outside the lock: the order of the locks is writeLock, then attached
            send(error(refused));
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
        synchronized (writeLock) {
            synchronized (attached) {
                attached.put(handle, next); // only this thread adds, so the checks above still hold
            }
            writeBrowser(ascii("{\"type\":\"attached\",\"proto\":" + PROTO + ",\"instance\":\""
                    + handle + "\"}"));
        }
        next.start();
    }

    /**
     * {@code detach}: ends the attach of one instance, if there is one, without a {@code detached}; answered with
     * {@code ok} after it ended, so nothing of that connection follows the answer.
     */
    private void detach(String handle) throws IOException {
        if (handle == null || !HANDLE.matcher(handle).matches()) {
            send(error("BAD_REQUEST"));
            return;
        }
        Attached target;
        synchronized (attached) {
            target = attached.get(handle);
        }
        if (target != null) {
            target.end(false);
        }
        send(ok());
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
            case STARTED -> ok();
            case NOT_INSTALLED -> error("NOT_INSTALLED");
            case FAILED -> error("START_FAILED");
        });
    }

    private List<Attached> attachedNow() {
        synchronized (attached) {
            return new ArrayList<>(attached.values());
        }
    }

    private byte[] connectFrame() {
        return ascii("{\"type\":\"connect\",\"proto\":1,\"caller\":\"" + caller.value() + "\"}");
    }

    private static byte[] ok() {
        return ascii("{\"type\":\"ok\",\"proto\":" + PROTO + "}");
    }

    private static byte[] error(String code) {
        return error(code, true);
    }

    /** An error; one of the relay's own requests carries {@code proto}, one inside an envelope does not. */
    private static byte[] error(String code, boolean own) {
        return ascii("{\"type\":\"error\",\"error\":\"" + code + "\"" + (own ? ",\"proto\":" + PROTO : "") + "}");
    }

    /** {@code {"instance":"<I>","message":<frame>}}: the frame's bytes copied in, not read. */
    static byte[] envelope(String handle, byte[] frame) {
        byte[] head = ascii("{\"instance\":\"" + handle + "\",\"message\":");
        byte[] message = new byte[head.length + frame.length + 1];
        System.arraycopy(head, 0, message, 0, head.length);
        System.arraycopy(frame, 0, message, head.length, frame.length);
        message[message.length - 1] = '}';
        return message;
    }

    private static byte[] ascii(String text) {
        return text.getBytes(US_ASCII);
    }

    /** One message to the browser; the pumps of the attaches and the worker all write. */
    private void send(byte[] message) throws IOException {
        synchronized (writeLock) {
            writeBrowser(message);
        }
    }

    /** One message to the browser; the caller holds {@link #writeLock}. */
    private void writeBrowser(byte[] message) throws IOException {
        if (browserChannel == null) {
            NativeMessaging.write(out, order, message);
            return;
        }
        if (message.length > NativeMessaging.MAX_TO_BROWSER) {
            throw new IOException("message too large");
        }
        browserBuffer.clear();
        browserBuffer.putInt(message.length).put(message).flip();
        try {
            while (browserBuffer.hasRemaining()) {
                browserChannel.write(browserBuffer);
            }
        } finally {
            wipe(browserBuffer, 4 + message.length);
        }
    }

    /** Zeroes the first {@code length} bytes of a buffer of the relay's own. */
    private static void wipe(ByteBuffer buffer, int length) {
        buffer.clear();
        buffer.put(ZEROS, 0, Math.min(length, buffer.capacity()));
        buffer.clear();
    }

    /**
     * A frame to the instance through {@code buffer}, a direct buffer of the attach's own, wiped afterwards (a heap
     * buffer would be copied into a temporary direct buffer of the JDK that is never wiped).
     */
    static void writeFrame(SocketChannel channel, byte[] frame, ByteBuffer buffer) throws IOException {
        if (frame.length > NativeMessaging.MAX_FRAME) {
            throw new IOException("frame too large");
        }
        buffer.clear();
        buffer.putInt(frame.length).put(frame).flip();
        try {
            while (buffer.hasRemaining()) {
                channel.write(buffer);
            }
        } finally {
            wipe(buffer, 4 + frame.length);
        }
    }

    /**
     * A frame of the instance read through {@code buffer} (direct, the attach's own, wiped afterwards, also after a
     * failure); null at its end or for a length over the limit.
     */
    static byte[] readFrame(SocketChannel channel, ByteBuffer buffer) throws IOException {
        int used = 4;
        try {
            buffer.clear().limit(4);
            if (!readFully(channel, buffer)) {
                return null;
            }
            int length = buffer.getInt(0);
            if (length < 0 || length > NativeMessaging.MAX_FRAME) {
                return null;
            }
            used = 4 + length;
            buffer.limit(used);
            if (!readFully(channel, buffer)) {
                return null;
            }
            byte[] frame = new byte[length];
            buffer.get(4, frame);
            return frame;
        } finally {
            wipe(buffer, used);
        }
    }

    /**
     * A frame to the instance: 4-byte big-endian length and the bytes, through one array that is wiped (the status
     * probes and tests; an attach writes through {@link #writeFrame(SocketChannel, byte[], ByteBuffer)}).
     */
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

    /** A frame of the instance; null at its end or for a length over the limit; a partial frame is wiped. */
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
        boolean complete = false;
        try {
            complete = readFully(channel, body);
            return complete ? body.array() : null;
        } finally {
            if (!complete) {
                Arrays.fill(body.array(), (byte) 0);
            }
        }
    }

    private static boolean readFully(SocketChannel channel, ByteBuffer buffer) throws IOException {
        while (buffer.hasRemaining()) {
            if (channel.read(buffer) < 0) {
                return false;
            }
        }
        return true;
    }

    /**
     * The connection to one attached instance: a queue and a thread that writes the extension's messages to it, and
     * a thread that wraps its frames for the extension. Ends once, for any reason, closing only this connection.
     */
    private final class Attached {
        final SocketChannel channel;
        final String handle;
        private final ArrayDeque<byte[]> queue = new ArrayDeque<>();
        private int queuedBytes;
        /** The attach's own direct buffers, one per direction, wiped after each frame. */
        private final ByteBuffer toInstance = ByteBuffer.allocateDirect(4 + NativeMessaging.MAX_FRAME);
        private final ByteBuffer fromInstance = ByteBuffer.allocateDirect(4 + NativeMessaging.MAX_FRAME);
        private final Thread writer;
        private final Thread pump;
        private volatile boolean ended;

        Attached(SocketChannel channel, String handle) {
            this.channel = channel;
            this.handle = handle;
            this.writer = Thread.ofPlatform().daemon().name("relay-to-" + handle).unstarted(this::write);
            this.pump = Thread.ofPlatform().daemon().name("relay-from-" + handle).unstarted(this::pump);
        }

        void start() {
            writer.start();
            pump.start();
        }

        /** Queues one message for the instance; a full queue (the instance does not read) ends the attach. */
        void offer(byte[] frame) {
            synchronized (this) {
                if (!ended && queue.size() < QUEUED_FRAMES && queuedBytes + frame.length <= QUEUED_BYTES) {
                    queue.addLast(frame);
                    queuedBytes += frame.length;
                    notifyAll();
                    return;
                }
            }
            Arrays.fill(frame, (byte) 0);
            end(true);
        }

        private void write() {
            try {
                while (true) {
                    byte[] frame;
                    synchronized (this) {
                        while (queue.isEmpty() && !ended) {
                            wait();
                        }
                        if (ended) {
                            return;
                        }
                        frame = queue.removeFirst();
                        queuedBytes -= frame.length;
                    }
                    try {
                        writeFrame(channel, frame, toInstance);
                    } finally {
                        Arrays.fill(frame, (byte) 0);
                    }
                }
            } catch (IOException e) {
                end(true);
            } catch (InterruptedException e) {
                // ended
            }
        }

        private void pump() {
            try {
                while (true) {
                    byte[] frame = readFrame(channel, fromInstance);
                    if (frame == null || !JsonShape.isObject(frame)) {
                        if (frame != null) {
                            Arrays.fill(frame, (byte) 0);
                        }
                        break;
                    }
                    byte[] message = envelope(handle, frame);
                    Arrays.fill(frame, (byte) 0);
                    try {
                        synchronized (writeLock) {
                            if (ended) {
                                return; // detached: nothing of this connection after that
                            }
                            writeBrowser(message);
                        }
                    } finally {
                        Arrays.fill(message, (byte) 0);
                    }
                }
            } catch (IOException e) {
                // the instance or the browser went away
            }
            end(true);
        }

        /**
         * Ends the attach once: no longer attached, nothing more of it to the extension, the connection closed and
         * the queue wiped; with {@code tell}, the extension hears {@code detached}.
         */
        void end(boolean tell) {
            synchronized (writeLock) {
                synchronized (this) {
                    if (ended) {
                        return;
                    }
                    ended = true;
                    for (byte[] frame : queue) {
                        Arrays.fill(frame, (byte) 0);
                    }
                    queue.clear();
                    queuedBytes = 0;
                    notifyAll();
                }
                synchronized (attached) {
                    attached.remove(handle, this);
                }
                if (tell) {
                    try {
                        writeBrowser(ascii("{\"type\":\"detached\",\"proto\":" + PROTO
                                + ",\"instance\":\"" + handle + "\"}"));
                    } catch (IOException e) {
                        // the browser went away as well
                    }
                }
            }
            try {
                channel.close();
            } catch (IOException ignored) {
                // closed anyway
            }
        }
    }
}
