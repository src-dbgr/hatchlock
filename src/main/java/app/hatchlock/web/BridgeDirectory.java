package app.hatchlock.web;

import app.hatchlock.vault.VaultLock;

import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.SocketChannel;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * The relay's view of the instances folder (docs/concepts/browser-extension.md 3.2, 3.3): the live instances that
 * offer the bridge, and a checked connection to one of them. It reads only {@code <id>.bridge} files, never an
 * {@code <id>.instance} file with the web UI's session token, and it never creates or repairs anything in the
 * folder (the app does; the one exception is the start stamp, {@link #recordStart}): a folder that is not private
 * is no instance at all.
 * <ul>
 *   <li><b>Live:</b> {@code <id>.bridge} whose {@code <id>.lock} is held ({@link VaultLock#isFileHeld}), as the app's
 *       own scan decides it.</li>
 *   <li><b>The bridge file</b> must be trustworthy ({@link PrivateFiles#read}: a regular file owned by the user,
 *       owner-only), {@code proto=1}, and name a socket {@code b<first 16 hex characters of the id>.s} that lies
 *       either in the instances folder or in a folder {@code hatchlock} (the runtime-folder fallback of the app).
 *       Only the lines {@code proto=} and {@code socket=} are read.</li>
 *   <li><b>Before anything is sent:</b> the socket's folder passes the rules of DESIGN.md 9.4 again (the instances
 *       folder through {@link InstanceDirectory#existing}, the fallback folder as owner-only and owned by the user,
 *       in a folder that nobody else may change); on Linux and macOS the socket file belongs to the user; after the
 *       connect, where the JDK reports the peer ({@code SO_PEERCRED}), the listening process runs as the user.
 *       Windows relies on the protected DACL of the folder, as the app does.</li>
 * </ul>
 */
public final class BridgeDirectory {

    /** A live instance: its handle {@code I} and the socket named by its bridge file. */
    public record Live(String handle, Path socket) {
    }

    private static final Pattern ID = Pattern.compile("[0-9a-f]{64}");
    /** The cross-process stamp of the last start of the app by a relay ({@link #startedRecently}). */
    static final String START_STAMP = "relay-start";

    private final InstanceDirectory local;
    private final UserPrincipal user;

    BridgeDirectory(InstanceDirectory local, UserPrincipal user) {
        this.local = local;
        this.user = user;
    }

    /** The instances folder of the current user. */
    public static BridgeDirectory forCurrentUser() throws IOException {
        return new BridgeDirectory(InstanceDirectory.forCurrentUser(), BridgeEndpoint.currentUser());
    }

    /**
     * The live instances that offer the bridge, in a stable order (by handle). Empty if the folder does not exist or
     * is not private.
     */
    public List<Live> live() {
        Optional<Path> folder;
        try {
            folder = local.existing();
        } catch (IOException e) {
            return List.of(); // not private: the relay talks to nothing in it
        }
        if (folder.isEmpty()) {
            return List.of();
        }
        List<Live> found = new ArrayList<>();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(folder.get(), "*" + BridgeEndpoint.BRIDGE_SUFFIX)) {
            for (Path file : files) {
                String name = file.getFileName().toString();
                String id = name.substring(0, name.length() - BridgeEndpoint.BRIDGE_SUFFIX.length());
                if (!ID.matcher(id).matches()) {
                    continue;
                }
                Path lock = folder.get().resolve(id + InstanceFile.LOCK_SUFFIX);
                if (!Files.isRegularFile(lock, LinkOption.NOFOLLOW_LINKS) || !VaultLock.isFileHeld(lock)) {
                    continue; // stale: left by a crash
                }
                socketOf(local.files(), file, id.substring(0, 16), folder.get())
                        .ifPresent(socket -> found.add(new Live(id.substring(0, 16), socket)));
            }
        } catch (IOException | RuntimeException e) {
            return List.of();
        }
        found.sort(Comparator.comparing(Live::handle));
        return List.copyOf(found);
    }

    /**
     * The socket named by a bridge file, if the file is trustworthy and well-formed and the socket has the expected
     * name and place.
     */
    static Optional<Path> socketOf(PrivateFiles files, Path bridgeFile, String handle, Path instances) {
        PrivateFiles.Contents contents = files.read(bridgeFile);
        if (contents.untrusted() || contents.text().isEmpty()) {
            return Optional.empty();
        }
        return socketOf(contents.text().get(), handle, instances);
    }

    /** Parses the content of a bridge file: only {@code proto=1} and {@code socket=} count. */
    static Optional<Path> socketOf(String content, String handle, Path instances) {
        String proto = null;
        String socket = null;
        for (String line : content.split("\n", -1)) {
            if (line.startsWith("proto=")) {
                if (proto != null) {
                    return Optional.empty();
                }
                proto = line.substring("proto=".length());
            } else if (line.startsWith("socket=")) {
                if (socket != null) {
                    return Optional.empty();
                }
                socket = line.substring("socket=".length());
            }
        }
        if (!BridgeEndpoint.PROTO.equals(proto) || socket == null || socket.isEmpty()) {
            return Optional.empty();
        }
        Path path;
        try {
            path = Path.of(new String(Base64.getUrlDecoder().decode(socket), UTF_8));
        } catch (IllegalArgumentException e) {
            return Optional.empty(); // also an invalid path
        }
        if (!path.isAbsolute() || !path.normalize().equals(path) || path.getParent() == null
                || !path.getFileName().toString().equals("b" + handle + ".s")) {
            return Optional.empty();
        }
        Path parent = path.getParent();
        if (!parent.equals(instances) && !parent.getFileName().toString().equals("hatchlock")) {
            return Optional.empty();
        }
        return Optional.of(path);
    }

    /** How long a connect may take (a process that binds the socket and never accepts fills its backlog). */
    static final long CONNECT_TIMEOUT_MILLIS = 2000;

    /**
     * Connects to a live instance after the checks of the class comment; empty if a check fails, nobody listens or
     * the connect does not complete within {@link #CONNECT_TIMEOUT_MILLIS}. The caller sends the connect frame.
     */
    public Optional<SocketChannel> connect(Live live) {
        return connect(live, CONNECT_TIMEOUT_MILLIS);
    }

    Optional<SocketChannel> connect(Live live, long timeoutMillis) {
        try {
            if (!socketFolderIsPrivate(live.socket().getParent()) || !socketBelongsToUser(live.socket())) {
                return Optional.empty();
            }
        } catch (IOException | RuntimeException e) {
            return Optional.empty();
        }
        SocketChannel channel = null;
        Thread watchdog = null;
        try {
            channel = SocketChannel.open(StandardProtocolFamily.UNIX);
            SocketChannel connecting = channel;
            // started before the connect: closing the channel ends a connect that blocks (a full backlog)
            watchdog = Thread.ofPlatform().daemon().name("bridge-connect").start(() -> {
                try {
                    Thread.sleep(timeoutMillis);
                    connecting.close();
                } catch (InterruptedException | IOException e) {
                    // connected in time
                }
            });
            channel.connect(UnixDomainSocketAddress.of(live.socket()));
            watchdog.interrupt();
            watchdog.join();
            if (!channel.isOpen()) {
                return Optional.empty(); // the watchdog closed it just as the connect completed
            }
            if (!peerIsUser(channel)) {
                channel.close();
                return Optional.empty();
            }
            return Optional.of(channel);
        } catch (IOException | RuntimeException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            if (watchdog != null) {
                watchdog.interrupt();
            }
            if (channel != null) {
                try {
                    channel.close();
                } catch (IOException ignored) {
                    // not connected
                }
            }
            return Optional.empty();
        }
    }

    private boolean socketFolderIsPrivate(Path folder) throws IOException {
        Optional<Path> instances = local.existing();
        if (instances.isPresent() && folder.equals(instances.get())) {
            return true; // checked by existing(): owner-only, owned by the user, no link on the way
        }
        // the fallback folder "hatchlock" of a runtime folder: owned by the user and owner-only, in a folder that
        // nobody else may change (the rules BridgeEndpoint.place applied when it created it)
        PrivateFiles files = local.files();
        Path base = folder.getParent();
        return base != null && Files.isDirectory(base, LinkOption.NOFOLLOW_LINKS) && files.isPrivateFolder(base, false)
                && files.isPrivateFolder(folder, true) && files.isRestricted(folder);
    }

    private boolean socketBelongsToUser(Path socket) throws IOException {
        BasicFileAttributes basic = Files.readAttributes(socket, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (basic.isSymbolicLink() || basic.isDirectory() || basic.isRegularFile()) {
            return false;
        }
        if (!FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return true; // Windows: the protected DACL of the folder is the check
        }
        PosixFileAttributes posix = Files.readAttributes(socket, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        return user != null && posix.owner().equals(user);
    }

    private boolean peerIsUser(SocketChannel channel) {
        try {
            if (!channel.supportedOptions().contains(jdk.net.ExtendedSocketOptions.SO_PEERCRED)) {
                return true; // Windows
            }
            jdk.net.UnixDomainPrincipal peer = channel.getOption(jdk.net.ExtendedSocketOptions.SO_PEERCRED);
            return user != null && peer != null && peer.user().equals(user);
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    /**
     * Whether a relay of this user started the app less than {@code seconds} ago, across relay processes (each
     * browser port has its own relay): the stamp {@link #START_STAMP} in the instances folder, written only by
     * {@link #recordStart}. If there is no instances folder yet or the stamp cannot be trusted, the answer is "not
     * recently" and the relay's own limit still applies.
     */
    public boolean startedRecently(long seconds, long nowMillis) {
        try {
            Optional<Path> folder = local.existing();
            if (folder.isEmpty()) {
                return false;
            }
            Path stamp = folder.get().resolve(START_STAMP);
            if (!Files.exists(stamp, LinkOption.NOFOLLOW_LINKS) || !local.files().isPrivateRegularFile(stamp)) {
                return false;
            }
            long last = Files.getLastModifiedTime(stamp, LinkOption.NOFOLLOW_LINKS).toMillis();
            return nowMillis - last >= 0 && nowMillis - last < seconds * 1000;
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    /**
     * Records a start of the app that happened: the stamp's time is set to {@code nowMillis}. The instances folder
     * is created by the rules of DESIGN.md 9.4 if the app has never run (it creates the same folder when it starts),
     * so that the limit also holds for the very first start. This is the only thing a relay ever writes.
     */
    public void recordStart(long nowMillis) {
        try {
            Path folder = local.create();
            Path stamp = folder.resolve(START_STAMP);
            if (!Files.exists(stamp, LinkOption.NOFOLLOW_LINKS)) {
                local.files().createPrivateFile(stamp);
            } else if (!local.files().isPrivateRegularFile(stamp)) {
                return;
            }
            Files.setLastModifiedTime(stamp, FileTime.fromMillis(nowMillis));
        } catch (IOException | RuntimeException e) {
            // the relay's own limit still applies
        }
    }
}
