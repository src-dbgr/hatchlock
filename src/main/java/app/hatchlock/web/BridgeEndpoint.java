package app.hatchlock.web;

import app.hatchlock.bridge.BridgeService;
import app.hatchlock.bridge.Caller;
import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * The bridge socket (docs/concepts/browser-extension.md 3.2): a Unix domain socket in the private instance folder
 * through which the relay {@code hatchlock-bridge} forwards the browser extension's messages to this instance.
 * It frames bytes and hands them to the {@link BridgeService}; it decides nothing about their content.
 * <ul>
 *   <li><b>Where:</b> {@code b<first 16 hex characters of the instance id>.s} in the {@code instances} folder. If
 *       that path does not fit {@code sun_path} (104 bytes with the terminating zero on macOS, 108 elsewhere), a
 *       private folder {@code hatchlock} in a per-user runtime folder: {@code $XDG_RUNTIME_DIR} on Linux, the
 *       per-user temporary folder ({@code java.io.tmpdir}, which the JDK takes from
 *       {@code confstr(_CS_DARWIN_USER_TEMP_DIR)}) on macOS, {@code %LOCALAPPDATA%\Temp} on Windows; never the
 *       shared {@code /tmp}. That folder must pass the rules of DESIGN.md 9.4 (owned by the user or root,
 *       writable by nobody else, no link), and {@code hatchlock} is created owner-only. Otherwise the app runs
 *       without the bridge and its UI says why.</li>
 *   <li><b>Stale sockets:</b> a socket file left by a crash is deleted only by an instance that holds
 *       {@code <id>.lock} (the caller has published its {@link InstanceFile}), then bound again. Once a minute the
 *       socket path is checked to still be this instance's socket (temporary-file cleaners may delete it) and is
 *       bound again if not.</li>
 *   <li><b>Access:</b> the folder is owner-only; the socket file is made {@code 600} as well (Windows: it inherits
 *       the protected DACL of {@code instances}). Where the JDK offers peer credentials ({@code SO_PEERCRED}, Linux
 *       and macOS), a connection whose peer is another user is closed at once.</li>
 *   <li><b>{@code <id>.bridge}</b> beside {@code <id>.instance}, owner-only and written atomically:
 *       {@code proto=1} and {@code socket=<base64url of the socket path's UTF-8>}. The relay reads only this file,
 *       never the instance file with the web UI's session token. Deleted at stop.</li>
 *   <li><b>Frames:</b> each message in either direction is a 4-byte big-endian length and that many bytes, at
 *       most {@link BridgeService#MAX_MESSAGE}; a longer one closes the connection. The relay's first frame on a
 *       connection is {@code {"type":"connect","proto":1,"caller":"<O>"}}; then it forwards the extension's
 *       messages unchanged and the app's answers back.</li>
 *   <li><b>Limits:</b> at most {@link BridgeService#MAX_CONNECTIONS} connections at a time (a further one is
 *       closed at once). Frames go through direct buffers of this endpoint that are wiped after every message, so
 *       the one answer that carries {@code K_p} (pairing) leaves no copy in a buffer of the JDK.</li>
 * </ul>
 */
public final class BridgeEndpoint implements AutoCloseable {

    static final String BRIDGE_SUFFIX = ".bridge";
    static final String PROTO = "1";
    static final int SUN_PATH_MAC = 104;
    static final int SUN_PATH_OTHER = 108;
    static final long CHECK_SECONDS = 60;
    static final long IDLE_CHECK_SECONDS = 5;
    private static final ObjectMapper JSON = new ObjectMapper();

    /** Where the socket can be bound, or why not. */
    record Placement(Path socket, Notice refusal) {
        static Placement refused(Code code, String why, Map<String, Object> data) {
            return new Placement(null, Notice.of(code, why, data));
        }
    }

    /** Why the bridge does not run, without values. */
    private static Notice off(Code code, String message) {
        return Notice.of(code, message, Map.of());
    }

    /** Where to place the socket again ({@link #checkSocket}). */
    private record Where(Path instances, String handle, String osName, Map<String, String> environment,
                         String tmpdir, PrivateFiles files) {
    }

    private volatile Path socket;
    private final Path bridgeFile;
    private byte[] bridgeContent;
    private final Where where;
    private final BridgeService service;
    private final UserPrincipal user;
    private final Semaphore slots = new Semaphore(BridgeService.MAX_CONNECTIONS);
    /** The open connections, closed at stop. */
    private final Map<SocketChannel, Tracked> connections = new java.util.concurrent.ConcurrentHashMap<>();

    /** A connection: its bridge connection once the relay named the caller, and when it last sent a frame. */
    private static final class Tracked {
        volatile BridgeService.Connection connection;
        volatile long lastNanos = System.nanoTime();
    }
    private final ScheduledExecutorService checker;
    private ServerSocketChannel server;
    private Object socketKey;
    private volatile boolean closed;

    private BridgeEndpoint(Where where, Path socket, Path bridgeFile, byte[] bridgeContent, BridgeService service,
                           UserPrincipal user) {
        this.where = where;
        this.socket = socket;
        this.bridgeFile = bridgeFile;
        this.bridgeContent = bridgeContent;
        this.service = service;
        this.user = user;
        this.checker = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "bridge-check");
            thread.setDaemon(true);
            return thread;
        });
    }

    /**
     * Starts the bridge of the instance of {@code vaultFolder}. Call it only while this instance holds the folder's
     * instance lock (after {@link InstanceFile#publish}). If the bridge cannot run, the service is told why and
     * null is returned; the app runs without it.
     */
    public static BridgeEndpoint start(Path vaultFolder, BridgeService service) {
        try {
            InstanceDirectory local = InstanceDirectory.forCurrentUser();
            return start(local, vaultFolder, service, System.getProperty("os.name", ""), System.getenv(),
                    macTemporaryFolder(), currentUser());
        } catch (IOException e) {
            service.unavailable(off(Code.BRIDGE_START_INSTANCE_FOLDER,
                    "The browser connection could not start: the instance folder cannot be used."));
            return null;
        }
    }

    /**
     * The per-user temporary folder of macOS ({@code java.io.tmpdir}, from {@code confstr}), the only system where
     * it is a fallback for the socket; {@link #place} still checks that it is private. Null elsewhere.
     */
    private static String macTemporaryFolder() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("mac")
                ? System.getProperty("java.io.tmpdir") : null;
    }

    static UserPrincipal currentUser() {
        try {
            return FileSystems.getDefault().getUserPrincipalLookupService()
                    .lookupPrincipalByName(System.getProperty("user.name"));
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    static BridgeEndpoint start(InstanceDirectory local, Path vaultFolder, BridgeService service, String osName,
                                Map<String, String> environment, String tmpdir, UserPrincipal user) {
        try {
            Path instances = local.create();
            String id = InstanceFile.id(vaultFolder);
            String handle = id.substring(0, 16);
            Placement placement = place(instances, handle, osName, environment, tmpdir, local.files());
            if (placement.socket() == null) {
                service.unavailable(placement.refusal());
                return null;
            }
            byte[] content = bridgeContent(placement.socket());
            Where where = new Where(instances, handle, osName, Map.copyOf(environment), tmpdir, local.files());
            BridgeEndpoint endpoint = new BridgeEndpoint(where, placement.socket(), instances.resolve(id + BRIDGE_SUFFIX),
                    content, service, user);
            endpoint.bind();
            try {
                writeAtomically(local.files(), endpoint.bridgeFile, content);
            } catch (IOException e) {
                endpoint.close();
                service.unavailable(off(Code.BRIDGE_FILE_NOT_WRITTEN,
                        "The browser connection could not start: its file could not be written."));
                return null;
            }
            service.attach(handle);
            endpoint.checker.scheduleAtFixedRate(endpoint::checkSocket, CHECK_SECONDS, CHECK_SECONDS, TimeUnit.SECONDS);
            endpoint.checker.scheduleAtFixedRate(endpoint::closeIdle, IDLE_CHECK_SECONDS, IDLE_CHECK_SECONDS,
                    TimeUnit.SECONDS);
            return endpoint;
        } catch (InstanceDirectory.NotPrivateException e) {
            service.unavailable(Notice.of(Code.BRIDGE_INSTANCE_FOLDER_NOT_PRIVATE,
                    "The browser connection is off: " + e.getMessage(),
                    Map.of("folder", e.folder().toString())));
            return null;
        } catch (IOException | RuntimeException e) {
            service.unavailable(Notice.of(Code.BRIDGE_START_FAILED,
                    "The browser connection could not start (" + e.getClass().getSimpleName() + ").",
                    Map.of("exception", e.getClass().getSimpleName())));
            return null;
        }
    }

    static byte[] bridgeContent(Path socket) {
        return ("proto=" + PROTO + "\nsocket=" + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(socket.toString().getBytes(UTF_8)) + "\n").getBytes(US_ASCII);
    }

    /** The longest socket path (in UTF-8 bytes, without the terminating zero) of a system. */
    static int maxPathBytes(String osName) {
        return (osName.toLowerCase(Locale.ROOT).startsWith("mac") ? SUN_PATH_MAC : SUN_PATH_OTHER) - 1;
    }

    static boolean fits(Path path, String osName) {
        return path.toString().getBytes(UTF_8).length <= maxPathBytes(osName);
    }

    /**
     * Where the socket goes: in the instances folder if the path fits, else in a private folder {@code hatchlock}
     * of the per-user runtime folder.
     */
    static Placement place(Path instances, String handle, String osName, Map<String, String> environment,
                           String tmpdir, PrivateFiles files) throws IOException {
        String name = "b" + handle + ".s";
        Path primary = instances.resolve(name);
        if (fits(primary, osName)) {
            return new Placement(primary, null);
        }
        Optional<Path> runtime = runtimeFolder(osName, environment, tmpdir);
        if (runtime.isEmpty()) {
            return Placement.refused(Code.BRIDGE_NO_RUNTIME_FOLDER, "The browser connection is off: the path of the"
                    + " instance folder is too long for a socket, and there is no private runtime folder.", Map.of());
        }
        Path base = runtime.get();
        if (!Files.isDirectory(base, LinkOption.NOFOLLOW_LINKS) || !files.isPrivateFolder(base, false)) {
            return Placement.refused(Code.BRIDGE_FOLDER_NOT_PRIVATE,
                    "The browser connection is off: the folder " + base + " is not private.",
                    Map.of("folder", base.toString()));
        }
        Path own = base.resolve("hatchlock");
        if (!Files.exists(own, LinkOption.NOFOLLOW_LINKS)) {
            try {
                files.createPrivateFolder(own);
            } catch (java.nio.file.FileAlreadyExistsException e) {
                // created at the same moment by another instance: checked below
            }
        }
        if (!files.isPrivateFolder(own, true)) {
            return Placement.refused(Code.BRIDGE_FOLDER_NOT_PRIVATE,
                    "The browser connection is off: the folder " + own + " is not private.",
                    Map.of("folder", own.toString()));
        }
        files.restrict(own);
        Path fallback = own.resolve(name);
        if (!fits(fallback, osName)) {
            return Placement.refused(Code.BRIDGE_PATH_TOO_LONG,
                    "The browser connection is off: no folder with a short enough path for its socket.", Map.of());
        }
        return new Placement(fallback, null);
    }

    /** The per-user runtime folder of a system; never the shared {@code /tmp}. */
    static Optional<Path> runtimeFolder(String osName, Map<String, String> environment, String tmpdir) {
        String os = osName.toLowerCase(Locale.ROOT);
        String candidate;
        if (os.startsWith("windows")) {
            String local = environment.get("LOCALAPPDATA");
            candidate = local == null || local.isBlank() ? null : Path.of(local, "Temp").toString();
        } else if (os.startsWith("mac")) {
            candidate = tmpdir;
        } else {
            candidate = environment.get("XDG_RUNTIME_DIR");
        }
        if (candidate == null || candidate.isBlank()) {
            return Optional.empty();
        }
        Path path = Path.of(candidate).normalize();
        if (!path.isAbsolute() || path.equals(Path.of("/tmp")) || path.equals(Path.of("/var/tmp"))
                || path.equals(Path.of("/private/tmp"))) {
            return Optional.empty();
        }
        return Optional.of(path);
    }

    private static void writeAtomically(PrivateFiles files, Path target, byte[] content) throws IOException {
        Path temporary = target.resolveSibling(target.getFileName() + "-" + UUID.randomUUID() + ".tmp");
        try {
            files.createPrivateFile(temporary);
            Files.write(temporary, content, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
            Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    /** Binds the socket; a stale file of that name is deleted first (the caller holds the instance lock). */
    private synchronized void bind() throws IOException {
        Files.deleteIfExists(socket); // a link is deleted, never followed
        ServerSocketChannel channel = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        try {
            channel.bind(UnixDomainSocketAddress.of(socket), BridgeService.MAX_CONNECTIONS);
            if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
                Files.setPosixFilePermissions(socket, PosixFilePermissions.fromString("rw-------"));
            }
            socketKey = Files.readAttributes(socket, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).fileKey();
        } catch (IOException | RuntimeException e) {
            channel.close();
            throw e;
        }
        server = channel;
        Thread acceptor = new Thread(() -> accept(channel), "bridge-accept");
        acceptor.setDaemon(true);
        acceptor.start();
    }

    /** The socket path, for tests and the bridge file. */
    Path socket() {
        return socket;
    }

    /**
     * Whether the socket path is still this instance's socket; binds it again if not (deleted by a cleaner of
     * temporary files, or replaced). Runs once a minute.
     */
    synchronized void checkSocket() {
        if (closed) {
            return;
        }
        boolean healthy = false;
        try {
            BasicFileAttributes attributes = Files.readAttributes(socket, BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS);
            healthy = attributes.isOther() && Objects.equals(attributes.fileKey(), socketKey) && server.isOpen();
        } catch (IOException e) {
            // gone: bound again below
        }
        if (healthy) {
            return;
        }
        try {
            server.close();
        } catch (IOException ignored) {
            // replaced below
        }
        try {
            // placed again: the fallback folder may have gone with a cleaner of temporary files
            Placement placement = place(where.instances(), where.handle(), where.osName(), where.environment(),
                    where.tmpdir(), where.files());
            if (placement.socket() == null) {
                service.unavailable(placement.refusal());
                return;
            }
            if (!placement.socket().equals(socket)) {
                socket = placement.socket();
                bridgeContent = bridgeContent(socket);
                writeAtomically(where.files(), bridgeFile, bridgeContent);
            }
            bind();
            service.attach(where.handle()); // available again after an earlier failure
        } catch (IOException | RuntimeException e) {
            service.unavailable(off(Code.BRIDGE_SOCKET_LOST,
                    "The browser connection stopped: its socket could not be bound again."));
        }
    }

    /**
     * Closes connections that sent nothing for {@link BridgeService#IDLE_NANOS} and have no session or pending
     * pairing (or never named their caller), so that idle connections cannot hold the four slots.
     */
    void closeIdle() {
        long now = System.nanoTime();
        for (Map.Entry<SocketChannel, Tracked> entry : connections.entrySet()) {
            Tracked tracked = entry.getValue();
            if (now - tracked.lastNanos < BridgeService.IDLE_NANOS) {
                continue;
            }
            BridgeService.Connection connection = tracked.connection;
            if (connection == null || service.idle(connection)) {
                closeQuietly(entry.getKey()); // its thread ends and frees the slot
            }
        }
    }

    /** Tests: every connection counts as idle for that long. */
    void ageConnectionsForTest(long nanos) {
        for (Tracked tracked : connections.values()) {
            tracked.lastNanos -= nanos;
        }
    }

    private void accept(ServerSocketChannel channel) {
        while (!closed && channel.isOpen()) {
            SocketChannel connection;
            try {
                connection = channel.accept();
            } catch (ClosedChannelException e) {
                return;
            } catch (IOException e) {
                continue;
            }
            if (!peerIsUser(connection) || !slots.tryAcquire()) {
                closeQuietly(connection);
                continue;
            }
            Tracked tracked = new Tracked();
            connections.put(connection, tracked);
            if (closed) { // closed between the check above and the add: close() may have missed it
                connections.remove(connection);
                closeQuietly(connection);
                slots.release();
                return;
            }
            Thread thread = new Thread(() -> {
                try {
                    serve(connection, tracked);
                } finally {
                    connections.remove(connection);
                    closeQuietly(connection);
                    slots.release();
                }
            }, "bridge-connection");
            thread.setDaemon(true);
            thread.start();
        }
    }

    /** Where the JDK offers peer credentials, the peer must be this user (defence in depth to the folder). */
    private boolean peerIsUser(SocketChannel connection) {
        try {
            if (!connection.supportedOptions().contains(jdk.net.ExtendedSocketOptions.SO_PEERCRED)) {
                return true; // Windows: the protected DACL of the folder is the check
            }
            jdk.net.UnixDomainPrincipal peer = connection.getOption(jdk.net.ExtendedSocketOptions.SO_PEERCRED);
            return user != null && peer != null && peer.user().equals(user);
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    private void serve(SocketChannel connection, Tracked tracked) {
        ByteBuffer in = ByteBuffer.allocateDirect(4 + BridgeService.MAX_MESSAGE);
        ByteBuffer out = ByteBuffer.allocateDirect(4 + BridgeService.MAX_MESSAGE);
        BridgeService.Connection session = null;
        try {
            byte[] first = readFrame(connection, in);
            if (first == null || first == OVERSIZED) {
                return;
            }
            Caller caller = connectFrame(first);
            if (caller == null) {
                return;
            }
            session = service.connect(caller);
            tracked.connection = session;
            while (!closed) {
                byte[] message = readFrame(connection, in);
                tracked.lastNanos = System.nanoTime();
                if (message == OVERSIZED) {
                    writeFrame(connection, out, BridgeService.error(app.hatchlock.bridge.BridgeError.TOO_LARGE));
                    return;
                }
                if (message == null) {
                    return;
                }
                byte[] answer = service.handle(session, message);
                Arrays.fill(message, (byte) 0);
                try {
                    writeFrame(connection, out, answer);
                } finally {
                    Arrays.fill(answer, (byte) 0);
                }
            }
        } catch (IOException | RuntimeException e) {
            // the connection ends; the extension opens a new one
        } finally {
            wipe(in);
            wipe(out);
            if (session != null) {
                service.disconnect(session);
            }
        }
    }

    /** The relay's first frame: {@code {"type":"connect","proto":1,"caller":"<O>"}}; null if it is anything else. */
    static Caller connectFrame(byte[] frame) {
        try {
            JsonNode node = JSON.readTree(frame);
            if (node == null || !node.isObject() || !"connect".equals(node.path("type").asText())
                    || !node.path("proto").isInt() || node.path("proto").asInt() != 1
                    || !node.path("caller").isTextual()) {
                return null;
            }
            return Caller.parse(node.path("caller").asText()).orElse(null);
        } catch (IOException e) {
            return null;
        }
    }

    /** What {@link #readFrame} returns for a frame longer than the limit (which is not read). */
    private static final byte[] OVERSIZED = new byte[0];

    /**
     * One frame into an owned array; null at the end of the stream, {@link #OVERSIZED} for a frame longer than the
     * limit (the connection is then closed without reading it).
     */
    private static byte[] readFrame(SocketChannel connection, ByteBuffer in) throws IOException {
        in.clear().limit(4);
        if (!readFully(connection, in)) {
            return null;
        }
        int length = in.getInt(0);
        if (length < 0 || length > BridgeService.MAX_MESSAGE) {
            return OVERSIZED;
        }
        in.clear().limit(length);
        if (!readFully(connection, in)) {
            return null;
        }
        byte[] message = new byte[length];
        in.flip().get(message);
        wipe(in);
        return message;
    }

    private static boolean readFully(SocketChannel connection, ByteBuffer buffer) throws IOException {
        while (buffer.hasRemaining()) {
            if (connection.read(buffer) < 0) {
                return false;
            }
        }
        return true;
    }

    private static void writeFrame(SocketChannel connection, ByteBuffer out, byte[] answer) throws IOException {
        if (answer.length > BridgeService.MAX_MESSAGE) {
            throw new IOException("answer too large");
        }
        out.clear();
        out.putInt(answer.length).put(answer).flip();
        try {
            while (out.hasRemaining()) {
                connection.write(out);
            }
        } finally {
            wipe(out);
        }
    }

    private static void wipe(ByteBuffer buffer) {
        buffer.clear();
        while (buffer.remaining() >= 8) {
            buffer.putLong(0);
        }
        while (buffer.hasRemaining()) {
            buffer.put((byte) 0);
        }
        buffer.clear();
    }

    private static void closeQuietly(SocketChannel connection) {
        try {
            connection.close();
        } catch (IOException ignored) {
            // closed anyway
        }
    }

    /**
     * Stops the bridge: no new connections, the socket file and the bridge file deleted (the bridge file only if
     * it is still this instance's). Call it while the instance lock is still held. Idempotent.
     */
    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        checker.shutdownNow();
        for (SocketChannel connection : connections.keySet()) {
            closeQuietly(connection); // their sessions end; a relay connects to the next instance
        }
        try {
            if (server != null) {
                server.close();
            }
        } catch (IOException ignored) {
            // deleted below
        }
        try {
            BasicFileAttributes attributes = Files.readAttributes(socket, BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS);
            if (Objects.equals(attributes.fileKey(), socketKey)) {
                Files.delete(socket);
            }
        } catch (IOException ignored) {
            // gone already, or a stale file the next instance replaces under its lock
        }
        try {
            if (Files.isRegularFile(bridgeFile, LinkOption.NOFOLLOW_LINKS) && Files.size(bridgeFile) == bridgeContent.length
                    && Arrays.equals(Files.readAllBytes(bridgeFile), bridgeContent)) {
                Files.delete(bridgeFile);
            }
        } catch (IOException ignored) {
            // a leftover file names a socket that is gone: the relay finds no live instance (its lock is free)
        }
        service.unavailable(off(Code.BRIDGE_STOPPED, "The browser connection has stopped."));
    }
}
