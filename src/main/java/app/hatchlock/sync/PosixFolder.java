package app.hatchlock.sync;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.charset.Charset;
import java.nio.file.Path;
import java.util.Locale;
import java.util.function.Predicate;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;
import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * {@link FolderAccess} on Linux and macOS: one descriptor of the folder ({@code O_DIRECTORY | O_NOFOLLOW}) and the
 * {@code *at} functions relative to it.
 * <p>
 * The flags differ between Linux on x86_64, Linux on aarch64 and macOS ({@link Abi}); any other system is refused, not
 * guessed. {@code struct stat} differs as well, so Linux is asked with {@code statx}, whose structure is the same on
 * every architecture; macOS has one {@code struct stat} (with 64-bit inode numbers) on both of its architectures.
 */
final class PosixFolder implements FolderAccess {

    /** The constants of {@code fcntl.h} that differ. */
    private record Abi(int directory, int noFollow, int nonBlock, int create, int exclusive, int closeOnExec,
                       int currentFolder, int atNoFollow) {

        static final Abi LINUX_X86_64 = new Abi(0x1_0000, 0x2_0000, 0x800, 0x40, 0x80, 0x8_0000, -100, 0x100);
        static final Abi LINUX_AARCH64 = new Abi(0x4000, 0x8000, 0x800, 0x40, 0x80, 0x8_0000, -100, 0x100);
        static final Abi MACOS = new Abi(0x10_0000, 0x100, 0x4, 0x200, 0x800, 0x100_0000, -2, 0x20);

        static Abi current() {
            String arch = System.getProperty("os.arch", "");
            if (MAC) {
                return MACOS;
            }
            if (System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("linux")) {
                switch (arch) {
                    case "amd64", "x86_64" -> {
                        return LINUX_X86_64;
                    }
                    case "aarch64" -> {
                        return LINUX_AARCH64;
                    }
                    default -> {
                        // refused below
                    }
                }
            }
            throw new UnsupportedOperationException(System.getProperty("os.name") + " on " + arch);
        }
    }

    private static final boolean MAC = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("mac");

    private static final int O_RDONLY = 0;
    private static final int O_WRONLY = 1;
    private static final int OWNER_ONLY = 0600;
    private static final int S_IFMT = 0xf000;
    private static final int S_IFREG = 0x8000;
    private static final int F_FULLFSYNC = 51;

    private static final int ENOENT = 2;
    private static final int EINTR = 4;
    private static final int ENXIO = 6;
    private static final int EEXIST = 17;
    private static final int ENOTDIR = 20;
    private static final int EINVAL = 22;
    private static final int ENOTTY = 25;
    /** macOS only: there {@code ENOTSUP} and {@code EOPNOTSUPP} are two numbers. */
    private static final int MAC_ENOTSUP = 45;
    private static final int MAC_EOPNOTSUPP = 102;
    private static final int ELOOP = MAC ? 62 : 40;
    /** What macOS answers to an open of a socket (Linux: {@code ENXIO}). */
    private static final int EOPNOTSUPP = MAC ? MAC_EOPNOTSUPP : 95;

    private static final int BUFFER = 64 * 1024;
    /** With the end; most systems allow 255 bytes, macOS 255 UTF-16 units (765 bytes). */
    private static final int MAX_NAME = 1024;
    /** All memory, to read what the system points to without an object for each pointer. */
    private static final MemorySegment MEMORY = MemorySegment.NULL.reinterpret(Long.MAX_VALUE);

    private final Arena arena = Arena.ofConfined();
    private final MemorySegment state = arena.allocate(Native.CAPTURED);
    private final MemorySegment name = arena.allocate(MAX_NAME);
    private final MemorySegment stat = arena.allocate(256, 8);
    private final MemorySegment buffer = arena.allocate(BUFFER);
    private final byte[] listed = new byte[MAX_NAME];
    private final Abi abi;
    private int folder = -1;

    private PosixFolder(Abi abi) {
        this.abi = abi;
    }

    static PosixFolder open(Path path) throws IOException {
        PosixFolder opened = null;
        try {
            opened = new PosixFolder(Abi.current());
            // the encoding java.nio uses for the same path
            Charset encoding = Charset.forName(System.getProperty("sun.jnu.encoding", "UTF-8"));
            MemorySegment text = opened.arena.allocateFrom(path.toAbsolutePath().toString(), encoding);
            opened.folder = opened.openAt(opened.abi.currentFolder(), text,
                    O_RDONLY | opened.abi.directory() | opened.abi.noFollow() | opened.abi.closeOnExec());
            return opened;
        } catch (Throwable e) {
            if (opened != null) {
                opened.arena.close();
            }
            throw FolderAccess.asIoException(e);
        }
    }

    @Override
    public void close() {
        if (folder >= 0) {
            try {
                close(folder);
            } catch (IOException e) {
                // nothing was written through the folder's own descriptor
            }
            folder = -1;
            arena.close();
        }
    }

    @Override
    public void list(Predicate<String> goOn) throws IOException {
        try {
            // a descriptor of its own: the stream takes it over, and its position is not shared
            int own = openAt(folder, text("."), O_RDONLY | abi.directory() | abi.closeOnExec());
            MemorySegment stream = (MemorySegment) Native.FDOPENDIR.invokeExact(state, own);
            if (stream.address() == 0) {
                Failure failure = failure("fdopendir");
                close(own);
                throw failure;
            }
            try {
                String found;
                do {
                    long entry = nextEntry(stream);
                    if (entry == 0) {
                        return;
                    }
                    found = entryName(entry);
                } while (".".equals(found) || "..".equals(found) || goOn.test(found));
            } finally {
                int ignored = (int) Native.CLOSEDIR.invokeExact(stream);
            }
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    /**
     * The address of the next {@code struct dirent}, 0 at the end. {@code readdir} returns null for an error as well
     * and tells the two apart only by {@code errno}, which it leaves alone at the end; so that is cleared before. The
     * JVM may use {@code errno} between the two calls, so an error counts only if it comes twice.
     */
    private long nextEntry(MemorySegment stream) throws Throwable {
        for (int attempt = 0; ; attempt++) {
            MEMORY.set(JAVA_INT, (long) Native.ERRNO_LOCATION.invokeExact(), 0);
            long entry = (long) Native.READDIR.invokeExact(state, stream);
            if (entry != 0 || errno() == 0) {
                return entry;
            }
            if (attempt == 1) {
                throw failure("readdir");
            }
        }
    }

    /**
     * The name in a {@code struct dirent}; null if it is not UTF-8 or too long. The record's length is at 16 on both
     * systems; the name starts at 19 on Linux and, after its length and the type, at 21 on macOS.
     */
    private String entryName(long entry) {
        int most = Short.toUnsignedInt(MEMORY.get(JAVA_SHORT, entry + 16)) - (MAC ? 21 : 19);
        long start = entry + (MAC ? 21 : 19);
        int length = 0;
        for (byte b; length < most && (b = MEMORY.get(JAVA_BYTE, start + length)) != 0; length++) {
            if (length == MAX_NAME - 1) {
                return null;
            }
            listed[length] = b;
        }
        String text = new String(listed, 0, length, UTF_8);
        return text.indexOf('\ufffd') >= 0 ? null : text; // what stands for bytes that are no UTF-8
    }

    @Override
    public Stat stat(String file) throws IOException {
        try {
            MemorySegment text = text(file);
            int result = MAC
                    ? (int) Native.Mac.FSTATAT.invokeExact(state, folder, text, stat, abi.atNoFollow())
                    : (int) Native.Linux.STATX.invokeExact(state, folder, text, abi.atNoFollow(),
                            Native.Linux.STATX_BASIC_STATS, stat);
            if (result != 0) {
                if (errno() == ENOENT) {
                    return null;
                }
                throw failure("stat");
            }
            return stat();
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    @Override
    public Stat stat(long file) throws IOException {
        try {
            int result = MAC
                    ? (int) Native.Mac.FSTAT.invokeExact(state, (int) file, stat)
                    : (int) Native.Linux.STATX.invokeExact(state, (int) file, text(""), Native.Linux.AT_EMPTY_PATH,
                            Native.Linux.STATX_BASIC_STATS, stat);
            if (result != 0) {
                throw failure("fstat");
            }
            return stat();
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    /** Reads {@link #stat} as the last call filled it. */
    private Stat stat() {
        if (MAC) {
            // struct stat with 64-bit inodes: st_dev 0, st_mode 4, st_ino 8, st_mtimespec 48, st_size 96, st_flags 116
            int mode = Short.toUnsignedInt(stat.get(JAVA_SHORT, 4));
            boolean local = (stat.get(JAVA_INT, 116) & Native.Mac.SF_DATALESS) == 0;
            return new Stat((mode & S_IFMT) == S_IFREG, local, false, new Stamp(stat.get(JAVA_INT, 0),
                    stat.get(JAVA_LONG, 8), stat.get(JAVA_LONG, 96), stat.get(JAVA_LONG, 48), stat.get(JAVA_LONG, 56)));
        }
        // struct statx: stx_mode 28, stx_ino 32, stx_size 40, stx_mtime 112, stx_dev_major 136, stx_dev_minor 140
        int mode = Short.toUnsignedInt(stat.get(JAVA_SHORT, 28));
        long device = Integer.toUnsignedLong(stat.get(JAVA_INT, 136)) << 32
                | Integer.toUnsignedLong(stat.get(JAVA_INT, 140));
        return new Stat((mode & S_IFMT) == S_IFREG, true, false, new Stamp(device, stat.get(JAVA_LONG, 32),
                stat.get(JAVA_LONG, 40), stat.get(JAVA_LONG, 112), stat.get(JAVA_INT, 120)));
    }

    @Override
    public long open(String file) throws IOException {
        try {
            return openAt(folder, text(file), O_RDONLY | abi.noFollow() | abi.nonBlock() | abi.closeOnExec());
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    @Override
    public long create(String file) throws IOException {
        try {
            return openAt(folder, text(file),
                    O_WRONLY | abi.create() | abi.exclusive() | abi.noFollow() | abi.closeOnExec());
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    /** {@code openat}; the mode counts only for a file it creates. */
    private int openAt(int from, MemorySegment path, int flags) throws Throwable {
        while (true) {
            int opened = (int) Native.OPENAT.invokeExact(state, from, path, flags, OWNER_ONLY);
            if (opened >= 0) {
                return opened;
            }
            if (errno() != EINTR) {
                throw failure("open");
            }
        }
    }

    @Override
    public int read(long file, byte[] into, int offset, int length) throws IOException {
        try {
            while (true) {
                long count = (long) Native.READ.invokeExact(state, (int) file, buffer, (long) Math.min(length, BUFFER));
                if (count >= 0) {
                    MemorySegment.copy(buffer, JAVA_BYTE, 0, into, offset, (int) count);
                    return (int) count;
                }
                if (errno() != EINTR) {
                    throw failure("read");
                }
            }
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    @Override
    public void write(long file, byte[] from, int length) throws IOException {
        try {
            int done = 0;
            while (done < length) {
                int part = Math.min(length - done, BUFFER);
                MemorySegment.copy(from, done, buffer, JAVA_BYTE, 0, part);
                long count = (long) Native.WRITE.invokeExact(state, (int) file, buffer, (long) part);
                if (count > 0) {
                    done += (int) count;
                } else if (count == 0 || errno() != EINTR) {
                    throw failure("write");
                }
            }
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    @Override
    public void sync(long file) throws IOException {
        try {
            // macOS: fsync leaves the bytes in the drive's cache
            while (MAC) {
                if ((int) Native.Mac.FCNTL.invokeExact(state, (int) file, F_FULLFSYNC, 0) != -1) {
                    return;
                }
                if (fullSyncUnsupported(errno())) {
                    break;
                }
                if (errno() != EINTR) {
                    throw failure("F_FULLFSYNC");
                }
            }
            while ((int) Native.FSYNC.invokeExact(state, (int) file) != 0) {
                if (errno() != EINTR) {
                    throw failure("fsync");
                }
            }
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    /**
     * Whether macOS says that a file system (a network share, for one) has no {@code F_FULLFSYNC}, so that
     * {@code fsync} is the best there is. After any other error, {@code EIO} above all, a following {@code fsync}
     * could succeed although the bytes are lost.
     */
    static boolean fullSyncUnsupported(int errno) {
        return errno == MAC_ENOTSUP || errno == MAC_EOPNOTSUPP || errno == EINVAL || errno == ENOTTY;
    }

    @Override
    public void close(long file) throws IOException {
        try {
            // never repeated: the descriptor is gone even after EINTR
            if ((int) Native.CLOSE.invokeExact(state, (int) file) != 0 && errno() != EINTR) {
                throw failure("close");
            }
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    @Override
    public void rename(String from, String to) throws IOException {
        try (Arena names = Arena.ofConfined()) {
            MemorySegment target = names.allocateFrom(to);
            if ((int) Native.RENAMEAT.invokeExact(state, folder, text(from), folder, target) != 0) {
                throw failure("rename");
            }
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    /**
     * POSIX has no "unlink this open file", so a moment remains between the check and {@code unlinkat}, in which
     * whoever may write the folder could put another file under the name (and could as well delete it itself).
     */
    @Override
    public boolean delete(String file, Stamp expected) throws IOException {
        Stat now = stat(file);
        if (now == null || !now.stamp().equals(expected)) {
            return false;
        }
        try {
            if ((int) Native.UNLINKAT.invokeExact(state, folder, text(file), 0) == 0) {
                return true;
            }
            Failure failure = failure("unlink");
            if (failure.why() == Cause.GONE) {
                return false;
            }
            throw failure;
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    @Override
    public void syncFolder() {
        try {
            sync(folder);
        } catch (IOException e) {
            // best effort: not every file system can
        }
    }

    /** One name within the folder as a C string, valid until the next call. */
    private MemorySegment text(String file) {
        byte[] bytes = file.getBytes(UTF_8);
        if (file.indexOf('/') >= 0 || file.indexOf('\0') >= 0 || file.equals("..") || bytes.length >= MAX_NAME) {
            throw new IllegalArgumentException("not a name within the folder");
        }
        MemorySegment.copy(bytes, 0, name, JAVA_BYTE, 0, bytes.length);
        name.set(JAVA_BYTE, bytes.length, (byte) 0);
        return name;
    }

    private int errno() {
        return (int) Native.ERRNO.get(state, 0L);
    }

    private Failure failure(String call) {
        int errno = errno();
        Cause cause = errno == ENOENT ? Cause.GONE
                : errno == EEXIST ? Cause.EXISTS
                : errno == ELOOP || errno == ENXIO || errno == EOPNOTSUPP || errno == ENOTDIR ? Cause.NOT_REGULAR
                : Cause.OTHER;
        return new Failure(cause, "Exchange folder: " + call + " failed (errno " + errno + ")");
    }

    /** Programming errors stay what they are; everything else becomes an IOException. */
    private static IOException unchecked(Throwable e) {
        if (e instanceof IllegalArgumentException || e instanceof IllegalStateException) {
            throw (RuntimeException) e;
        }
        return FolderAccess.asIoException(e);
    }

    /** The native calls, linked on first use (only on Linux and macOS). */
    private static final class Native {
        private static final Linker LINKER = Linker.nativeLinker();
        private static final StructLayout CAPTURED = Linker.Option.captureStateLayout();
        private static final VarHandle ERRNO = CAPTURED.varHandle(MemoryLayout.PathElement.groupElement("errno"));
        /** On Intel Macs the functions with 64-bit inode numbers have a name of their own. */
        private static final String INODE64 = MAC && !"aarch64".equals(System.getProperty("os.arch")) ? "$INODE64" : "";

        /**
         * {@code int openat(int, const char *, int, ...)}: the mode is variadic, which macOS on Apple silicon passes
         * on the stack.
         */
        static final MethodHandle OPENAT = function("openat",
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT), Linker.Option.firstVariadicArg(3));
        static final MethodHandle READ = function("read", FunctionDescriptor.of(JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG));
        static final MethodHandle WRITE = function("write", FunctionDescriptor.of(JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG));
        static final MethodHandle FSYNC = function("fsync", FunctionDescriptor.of(JAVA_INT, JAVA_INT));
        static final MethodHandle CLOSE = function("close", FunctionDescriptor.of(JAVA_INT, JAVA_INT));
        static final MethodHandle RENAMEAT = function("renameat",
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
        static final MethodHandle UNLINKAT = function("unlinkat", FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT));
        static final MethodHandle FDOPENDIR = function("fdopendir" + INODE64, FunctionDescriptor.of(ADDRESS, JAVA_INT));
        static final MethodHandle READDIR = function("readdir" + INODE64, FunctionDescriptor.of(JAVA_LONG, ADDRESS));
        /** {@code int *__errno_location(void)}, on macOS {@code __error}: where this thread's {@code errno} lies. */
        static final MethodHandle ERRNO_LOCATION = LINKER.downcallHandle(
                LINKER.defaultLookup().findOrThrow(MAC ? "__error" : "__errno_location"), FunctionDescriptor.of(JAVA_LONG));
        static final MethodHandle CLOSEDIR = LINKER.downcallHandle(
                LINKER.defaultLookup().findOrThrow("closedir"), FunctionDescriptor.of(JAVA_INT, ADDRESS));

        /** A function whose {@code errno} is kept. */
        private static MethodHandle function(String name, FunctionDescriptor descriptor, Linker.Option... more) {
            Linker.Option[] options = java.util.Arrays.copyOf(more, more.length + 1);
            options[more.length] = Linker.Option.captureCallState("errno");
            return LINKER.downcallHandle(LINKER.defaultLookup().findOrThrow(name), descriptor, options);
        }

        private static final class Linux {
            static final int AT_EMPTY_PATH = 0x1000;
            static final int STATX_BASIC_STATS = 0x7ff;
            static final MethodHandle STATX = function("statx",
                    FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS));
        }

        private static final class Mac {
            /** The content is not on this disk; a read would make iCloud or another provider fetch it. */
            static final int SF_DATALESS = 0x4000_0000;
            static final MethodHandle FSTAT = function("fstat" + INODE64, FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS));
            static final MethodHandle FSTATAT = function("fstatat" + INODE64,
                    FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, JAVA_INT));
            /** {@code int fcntl(int, int, ...)}. */
            static final MethodHandle FCNTL = function("fcntl",
                    FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT), Linker.Option.firstVariadicArg(2));
        }
    }
}
