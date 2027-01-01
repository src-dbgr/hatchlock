package app.hatchlock.sync;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.Predicate;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_CHAR;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * {@link FolderAccess} on Windows, whose {@code CreateFileW} knows no open relative to a folder. The same promise is
 * kept in another way:
 * <ul>
 *   <li>the folder is held open <b>without sharing deletion</b>, so nobody can rename it, delete it or put another
 *       one in its place while it is used. A program on this computer can still turn the folder itself, while it is
 *       empty, into a mount point that leads elsewhere; the last rule is what contains that;</li>
 *   <li>every file is opened with {@code FILE_FLAG_OPEN_REPARSE_POINT}, which opens a link itself and never its
 *       target, and is judged by {@code GetFileInformationByHandle} on the open handle;</li>
 *   <li>of every open handle the system is asked where it really lies ({@code GetFinalPathNameByHandleW}): anywhere
 *       but directly in the folder that is held is a refusal, whatever turned the path away. (A rename needs no such
 *       question: with the transient file in it, the folder is not empty.)</li>
 * </ul>
 * Files get the access rights the folder hands down: there is no mode, and a sync client may run as another account.
 */
final class WindowsFolder implements FolderAccess {

    private static final int FILE_LIST_DIRECTORY = 0x1;
    private static final int FILE_READ_ATTRIBUTES = 0x80;
    private static final int DELETE = 0x1_0000;
    private static final int SYNCHRONIZE = 0x10_0000;
    private static final int GENERIC_READ = 0x8000_0000;
    private static final int GENERIC_WRITE = 0x4000_0000;
    private static final int SHARE_NOTHING = 0;
    private static final int SHARE_READ_WRITE = 0x1 | 0x2;
    private static final int SHARE_ALL = SHARE_READ_WRITE | 0x4;
    private static final int CREATE_NEW = 1;
    private static final int OPEN_EXISTING = 3;
    private static final int FILE_FLAG_OPEN_REPARSE_POINT = 0x0020_0000;
    /** Without it a folder cannot be opened, and so not be told from a file that is refused. */
    private static final int FILE_FLAG_BACKUP_SEMANTICS = 0x0200_0000;
    private static final int OPEN_ITSELF = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;

    private static final int ATTRIBUTE_HIDDEN = 0x2;
    private static final int ATTRIBUTE_DIRECTORY = 0x10;
    private static final int ATTRIBUTE_DEVICE = 0x40;
    private static final int ATTRIBUTE_REPARSE_POINT = 0x400;
    /** {@code OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS}: a read would make the sync client fetch the content. */
    private static final int ATTRIBUTES_NOT_LOCAL = 0x1000 | 0x4_0000 | 0x40_0000;
    /** {@code IO_REPARSE_TAG_CLOUD} to {@code _CLOUD_F}: what OneDrive and others mark their files and folders with. */
    private static final int REPARSE_TAG_CLOUD = 0x9000_001A;
    private static final int REPARSE_TAG_CLOUD_MASK = 0xffff_0fff;

    private static final int FILE_DISPOSITION_INFO = 4;
    private static final int FILE_ATTRIBUTE_TAG_INFO = 9;
    private static final int VOLUME_NAME_NT = 0x2;
    private static final int MOVEFILE_REPLACE_EXISTING = 0x1;
    private static final int MOVEFILE_WRITE_THROUGH = 0x8;

    private static final int ERROR_FILE_NOT_FOUND = 2;
    private static final int ERROR_PATH_NOT_FOUND = 3;
    private static final int ERROR_SHARING_VIOLATION = 32;
    private static final int ERROR_LOCK_VIOLATION = 33;
    private static final int ERROR_FILE_EXISTS = 80;
    private static final int ERROR_ALREADY_EXISTS = 183;

    /** A {@code FILETIME} counts from 1601. */
    private static final long SECONDS_1601_TO_1970 = 11_644_473_600L;
    private static final long INVALID_HANDLE = -1;
    private static final int BUFFER = 64 * 1024;

    private final Arena arena = Arena.ofConfined();
    private final MemorySegment state = arena.allocate(Native.CAPTURED);
    private final MemorySegment info = arena.allocate(64, 8);
    private final MemorySegment count = arena.allocate(JAVA_INT);
    private final MemorySegment buffer = arena.allocate(BUFFER, 8);
    private final Path path;
    private final String prefix;
    private long folder = INVALID_HANDLE;
    /** Where the folder really lies, as the system names it, with a backslash at the end. */
    private String location;

    private WindowsFolder(Path path) {
        this.path = path;
        this.prefix = extended(path.toString());
    }

    /** The form that Windows takes literally: any length, no device names, no trailing dots cut off. */
    static String extended(String absolute) {
        String s = absolute.startsWith("\\\\?\\") ? absolute
                : absolute.startsWith("\\\\") ? "\\\\?\\UNC\\" + absolute.substring(2) : "\\\\?\\" + absolute;
        return s.endsWith("\\") ? s : s + "\\";
    }

    static WindowsFolder open(Path path) throws IOException {
        WindowsFolder opened = null;
        try {
            opened = new WindowsFolder(path.toAbsolutePath().normalize());
            String text = opened.prefix.substring(0, opened.prefix.length() - 1);
            if (text.endsWith(":")) {
                text += "\\"; // the root of a drive
            }
            opened.folder = opened.createFile(text, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    SHARE_READ_WRITE, OPEN_EXISTING, OPEN_ITSELF);
            int attributes = opened.attributes(opened.folder);
            if ((attributes & ATTRIBUTE_DIRECTORY) == 0 || opened.leadsElsewhere(opened.folder, attributes)) {
                throw new Failure(Cause.NOT_REGULAR, "Exchange folder: not a folder, or a link");
            }
            opened.location = opened.location();
            return opened;
        } catch (Throwable e) {
            if (opened != null) {
                opened.close();
            }
            throw FolderAccess.asIoException(e);
        }
    }

    @Override
    public void close() {
        if (!arena.scope().isAlive()) {
            return;
        }
        if (folder != INVALID_HANDLE) {
            closeQuietly(folder);
            folder = INVALID_HANDLE;
        }
        arena.close();
    }

    /** By path: names are only hints, and every file is opened and judged as described above. */
    @Override
    public void list(Predicate<String> goOn) throws IOException {
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(path)) {
            for (Path entry : entries) {
                String name = entry.getFileName().toString();
                if (!goOn.test(isName(name) && isText(name) ? name : null)) {
                    return;
                }
            }
        } catch (DirectoryIteratorException e) {
            throw e.getCause();
        }
    }

    @Override
    public Stat stat(String name) throws IOException {
        long file;
        try {
            file = openInFolder(name, FILE_READ_ATTRIBUTES, SHARE_ALL, OPEN_EXISTING, OPEN_ITSELF);
        } catch (Failure e) {
            if (e.why() == Cause.GONE) {
                return null;
            }
            throw e;
        }
        try {
            return stat(file);
        } finally {
            closeQuietly(file);
        }
    }

    @Override
    public Stat stat(long file) throws IOException {
        try {
            int attributes = attributes(file);
            boolean regular = (attributes & (ATTRIBUTE_DIRECTORY | ATTRIBUTE_DEVICE)) == 0
                    && !leadsElsewhere(file, attributes);
            readInformation(file); // leadsElsewhere used the same memory
            // ftLastWriteTime 20 (100 ns units), dwVolumeSerialNumber 28, nFileSize 32 (high, low), nFileIndex 44
            long time = Integer.toUnsignedLong(info.get(JAVA_INT, 24)) << 32 | Integer.toUnsignedLong(info.get(JAVA_INT, 20));
            Stamp stamp = new Stamp(info.get(JAVA_INT, 28), highLow(44), highLow(32),
                    time / 10_000_000 - SECONDS_1601_TO_1970, time % 10_000_000 * 100);
            return new Stat(regular, (attributes & ATTRIBUTES_NOT_LOCAL) == 0, (attributes & ATTRIBUTE_HIDDEN) != 0, stamp);
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    private long highLow(int offset) {
        return Integer.toUnsignedLong(info.get(JAVA_INT, offset)) << 32
                | Integer.toUnsignedLong(info.get(JAVA_INT, offset + 4));
    }

    /** {@code dwFileAttributes} of an open file. */
    private int attributes(long file) throws Throwable {
        readInformation(file);
        return info.get(JAVA_INT, 0);
    }

    /** {@code GetFileInformationByHandle} into {@link #info}. */
    private void readInformation(long file) throws Throwable {
        if ((int) Native.GET_FILE_INFORMATION.invokeExact(state, file, info) == 0) {
            throw failure("GetFileInformationByHandle");
        }
    }

    /** Whether a file or folder is a link of any kind: every reparse point but a sync client's own mark. */
    private boolean leadsElsewhere(long file, int attributes) throws Throwable {
        if ((attributes & ATTRIBUTE_REPARSE_POINT) == 0) {
            return false;
        }
        if ((int) Native.GET_FILE_INFORMATION_EX.invokeExact(state, file, FILE_ATTRIBUTE_TAG_INFO, info, 8) == 0) {
            throw failure("GetFileInformationByHandleEx");
        }
        return (info.get(JAVA_INT, 4) & REPARSE_TAG_CLOUD_MASK) != REPARSE_TAG_CLOUD;
    }

    @Override
    public long open(String name) throws IOException {
        return openInFolder(name, GENERIC_READ, SHARE_ALL, OPEN_EXISTING, OPEN_ITSELF);
    }

    @Override
    public long create(String name) throws IOException {
        try {
            return openInFolder(name, GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES, SHARE_NOTHING, CREATE_NEW,
                    FILE_FLAG_OPEN_REPARSE_POINT);
        } catch (Failure e) {
            // a folder or junction of that name is answered with "access denied", not with "exists"
            if (e.why() == Cause.OTHER && exists(name)) {
                throw new Failure(Cause.EXISTS, e.getMessage());
            }
            throw e;
        }
    }

    private boolean exists(String name) {
        try {
            return stat(name) != null;
        } catch (IOException e) {
            return false; // the first failure tells more
        }
    }

    /** Opens or creates a file and refuses it if it does not lie in the folder that is held. */
    private long openInFolder(String name, int access, int share, int disposition, int flags) throws IOException {
        String full = prefix + checked(name);
        try {
            long file = createFile(full, access, share, disposition, flags);
            boolean inside = false;
            try {
                inside = liesInFolder(file);
                if (!inside) {
                    throw new Failure(Cause.NOT_REGULAR, "Exchange folder: the path leads elsewhere");
                }
                return file;
            } finally {
                if (!inside) {
                    if (disposition == CREATE_NEW) {
                        deleteOpen(file);
                    }
                    closeQuietly(file);
                }
            }
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    /** Whether a name stands for a file in the folder: not a path, a stream of a file ({@code a:b}) or the like. */
    private static boolean isName(String name) {
        return !name.isEmpty() && !name.equals(".") && !name.equals("..") && name.indexOf('\\') < 0
                && name.indexOf('/') < 0 && name.indexOf(':') < 0 && name.indexOf('\0') < 0;
    }

    /** NTFS takes half a surrogate pair in a name; no text holds one. */
    static boolean isText(String name) {
        return name.codePoints().noneMatch(c -> c >= Character.MIN_SURROGATE && c <= Character.MAX_SURROGATE);
    }

    private static String checked(String name) {
        if (!isName(name)) {
            throw new IllegalArgumentException("not a name within the folder");
        }
        return name;
    }

    private long createFile(String full, int access, int share, int disposition, int flags) throws Throwable {
        try (Arena names = Arena.ofConfined()) {
            long file = (long) Native.CREATE_FILE.invokeExact(state, wide(names, full), access, share,
                    MemorySegment.NULL, disposition, flags, MemorySegment.NULL);
            if (file == INVALID_HANDLE) {
                throw failure("CreateFile");
            }
            return file;
        }
    }

    private String location() throws Throwable {
        char[] text = new char[locate(folder)];
        MemorySegment.copy(buffer, JAVA_CHAR, 0, text, 0, text.length);
        String real = new String(text);
        return real.endsWith("\\") ? real : real + "\\";
    }

    /** Whether an open file lies directly in the folder; compared in place, without an object per file. */
    private boolean liesInFolder(long file) throws Throwable {
        int length = locate(file);
        int start = location.length();
        if (length <= start) {
            return false;
        }
        for (int i = 0; i < length; i++) {
            char c = buffer.getAtIndex(JAVA_CHAR, i);
            if (i < start ? c != location.charAt(i) : c == '\\') {
                return false;
            }
        }
        return true;
    }

    /**
     * Puts the path of an open file, as the system knows it (a link's own, since links are opened themselves), into
     * {@link #buffer} and returns its length.
     */
    private int locate(long file) throws Throwable {
        int length = (int) Native.GET_FINAL_PATH.invokeExact(state, file, buffer, BUFFER / 2, VOLUME_NAME_NT);
        if (length <= 0 || length >= BUFFER / 2) {
            throw failure("GetFinalPathNameByHandle");
        }
        return length;
    }

    @Override
    public int read(long file, byte[] into, int offset, int length) throws IOException {
        try {
            if ((int) Native.READ_FILE.invokeExact(state, file, buffer, Math.min(length, BUFFER), count,
                    MemorySegment.NULL) == 0) {
                throw failure("ReadFile");
            }
            int read = count.get(JAVA_INT, 0);
            MemorySegment.copy(buffer, JAVA_BYTE, 0, into, offset, read);
            return read;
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
                if ((int) Native.WRITE_FILE.invokeExact(state, file, buffer, part, count, MemorySegment.NULL) == 0
                        || count.get(JAVA_INT, 0) <= 0) {
                    throw failure("WriteFile");
                }
                done += count.get(JAVA_INT, 0);
            }
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    @Override
    public void sync(long file) throws IOException {
        try {
            if ((int) Native.FLUSH_FILE_BUFFERS.invokeExact(state, file) == 0) {
                throw failure("FlushFileBuffers");
            }
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    @Override
    public void close(long file) throws IOException {
        try {
            if ((int) Native.CLOSE_HANDLE.invokeExact(state, file) == 0) {
                throw failure("CloseHandle");
            }
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    private void closeQuietly(long file) {
        try {
            close(file);
        } catch (IOException e) {
            // nothing was written through it
        }
    }

    /** {@code MoveFileExW} moves a link itself and replaces a link itself; it refuses to replace a folder or junction. */
    @Override
    public void rename(String from, String to) throws IOException {
        try (Arena names = Arena.ofConfined()) {
            if ((int) Native.MOVE_FILE.invokeExact(state, wide(names, prefix + checked(from)),
                    wide(names, prefix + checked(to)), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == 0) {
                throw failure("MoveFileEx");
            }
        } catch (Throwable e) {
            throw unchecked(e);
        }
    }

    /** Deletes through the handle that was checked: here no moment remains in which another file could be hit. */
    @Override
    public boolean delete(String name, Stamp expected) throws IOException {
        long file;
        try {
            file = openInFolder(name, DELETE | FILE_READ_ATTRIBUTES, SHARE_ALL, OPEN_EXISTING, OPEN_ITSELF);
        } catch (Failure e) {
            if (e.why() == Cause.GONE) {
                return false;
            }
            throw e;
        }
        try {
            if (!stat(file).stamp().equals(expected)) {
                return false;
            }
            if (!deleteOpen(file)) {
                throw failure("SetFileInformationByHandle");
            }
            return true;
        } catch (Throwable e) {
            throw unchecked(e);
        } finally {
            closeQuietly(file);
        }
    }

    /** Marks an open file for deletion when its last handle closes. */
    private boolean deleteOpen(long file) throws Throwable {
        info.set(JAVA_BYTE, 0, (byte) 1);
        return (int) Native.SET_FILE_INFORMATION.invokeExact(state, file, FILE_DISPOSITION_INFO, info, 1) != 0;
    }

    @Override
    public void syncFolder() {
        // a folder cannot be flushed; MOVEFILE_WRITE_THROUGH returns after the rename is on the disk
    }

    private static MemorySegment wide(Arena arena, String text) {
        MemorySegment out = arena.allocate(2L * (text.length() + 1), 2); // zeroed: ends with a NUL
        MemorySegment.copy(text.toCharArray(), 0, out, JAVA_CHAR, 0, text.length());
        return out;
    }

    private Failure failure(String call) {
        int error = (int) Native.LAST_ERROR.get(state, 0L);
        Cause cause = switch (error) {
            case ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND -> Cause.GONE;
            case ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS -> Cause.EXISTS;
            case ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION -> Cause.BUSY;
            default -> Cause.OTHER;
        };
        return new Failure(cause, "Exchange folder: " + call + " failed (error " + error + ")");
    }

    /** Programming errors stay what they are; everything else becomes an IOException. */
    private static IOException unchecked(Throwable e) {
        if (e instanceof IllegalArgumentException || e instanceof IllegalStateException) {
            throw (RuntimeException) e;
        }
        return FolderAccess.asIoException(e);
    }

    /** Loaded on first use, so other systems never touch the Windows libraries. A {@code HANDLE} is passed as a long. */
    private static final class Native {
        private static final Linker LINKER = Linker.nativeLinker();
        private static final SymbolLookup KERNEL = SymbolLookup.libraryLookup("kernel32", Arena.global());
        private static final StructLayout CAPTURED = Linker.Option.captureStateLayout();
        private static final VarHandle LAST_ERROR = CAPTURED.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));

        static final MethodHandle CREATE_FILE = function("CreateFileW", FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_INT,
                JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS));
        static final MethodHandle GET_FILE_INFORMATION = function("GetFileInformationByHandle",
                FunctionDescriptor.of(JAVA_INT, JAVA_LONG, ADDRESS));
        static final MethodHandle GET_FILE_INFORMATION_EX = function("GetFileInformationByHandleEx",
                FunctionDescriptor.of(JAVA_INT, JAVA_LONG, JAVA_INT, ADDRESS, JAVA_INT));
        static final MethodHandle SET_FILE_INFORMATION = function("SetFileInformationByHandle",
                FunctionDescriptor.of(JAVA_INT, JAVA_LONG, JAVA_INT, ADDRESS, JAVA_INT));
        static final MethodHandle GET_FINAL_PATH = function("GetFinalPathNameByHandleW",
                FunctionDescriptor.of(JAVA_INT, JAVA_LONG, ADDRESS, JAVA_INT, JAVA_INT));
        static final MethodHandle READ_FILE = function("ReadFile",
                FunctionDescriptor.of(JAVA_INT, JAVA_LONG, ADDRESS, JAVA_INT, ADDRESS, ADDRESS));
        static final MethodHandle WRITE_FILE = function("WriteFile",
                FunctionDescriptor.of(JAVA_INT, JAVA_LONG, ADDRESS, JAVA_INT, ADDRESS, ADDRESS));
        static final MethodHandle FLUSH_FILE_BUFFERS = function("FlushFileBuffers", FunctionDescriptor.of(JAVA_INT, JAVA_LONG));
        static final MethodHandle CLOSE_HANDLE = function("CloseHandle", FunctionDescriptor.of(JAVA_INT, JAVA_LONG));
        static final MethodHandle MOVE_FILE = function("MoveFileExW", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT));

        /** A function whose {@code GetLastError} is kept. */
        private static MethodHandle function(String name, FunctionDescriptor descriptor) {
            return LINKER.downcallHandle(KERNEL.findOrThrow(name), descriptor, Linker.Option.captureCallState("GetLastError"));
        }
    }
}
