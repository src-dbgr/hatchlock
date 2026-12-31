package app.hatchlock.health;

import java.io.Closeable;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;

import org.bouncycastle.crypto.digests.SHA1Digest;

/**
 * A downloaded copy of Have I Been Pwned's Pwned Passwords, SHA-1 version, ordered by hash (DESIGN.md 9.16):
 * one line per leaked password, {@code <40 hex digits of SHA-1>:<count>}, ending in LF or CRLF. Nothing is
 * loaded: each lookup is a binary search with a few small reads at positions in the file, so the memory used
 * is the same for a file of a kilobyte or of 40 gigabytes, and no online service is asked. On a
 * mounted network drive the reads go to its server, which learns part of the hash from their positions; this
 * class cannot tell such a drive from a local one (only a path that names a host is refused, {@link #localPath}).
 *
 * <p>The SHA-1 of a password is as sensitive as the password (it is what the list is searched by): it is
 * computed into byte arrays that are wiped before {@link #count} returns.
 */
public final class BreachList implements Closeable {

    /** A line is 40 hex digits, a colon, a count of at most 20 digits and CRLF: far below this. */
    private static final int WINDOW = 160;

    private static final int HASH = 40;

    /** Hash, colon, a count of 20 digits, CRLF: no line is longer, so a file has at least size / this many. */
    private static final int MAX_LINE = 63;

    /** How many times the average distance of two hashes may be missing at the ends of the file. */
    private static final int MAX_GAP = 50;

    /** Lines compared with each other when the file is opened. */
    private static final int ORDER_SAMPLES = 64;

    private final FileChannel file;
    private final long size;
    private final ByteBuffer buffer = ByteBuffer.allocate(WINDOW);

    private BreachList(FileChannel file, long size) {
        this.file = file;
        this.size = size;
    }

    /**
     * The path of a Pwned Passwords file as the user typed it. A network path (Windows UNC
     * {@code \\host\share\...} or {@code //host/...}) is refused: opening it would contact that host (on
     * Windows with the user's NTLM credentials) and can hang on an unreachable share.
     *
     * @throws app.hatchlock.message.InvalidInputException {@code BREACH_FILE_INVALID} with problem {@code path}
     */
    public static Path localPath(String typed) {
        String text = typed.strip();
        boolean network = isNetworkPath(text);
        if (!network && !text.isEmpty()) {
            try {
                return Path.of(text);
            } catch (java.nio.file.InvalidPathException e) {
                // below
            }
        }
        throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.BREACH_FILE_INVALID,
                (network ? "Not a path on this computer: " : "Not a valid path: ") + text,
                java.util.Map.of("problem", "path", "file", text));
    }

    /** Whether a typed path names another host: {@code \\\\host\\share} of Windows, with either slash. */
    public static boolean isNetworkPath(String text) {
        return text.startsWith("\\\\") || text.startsWith("//") || text.startsWith("\\/") || text.startsWith("/\\");
    }

    /**
     * Opens the file and checks that its first line looks like the SHA-1 version, that it is ordered by hash
     * and that neither its beginning nor its end is missing ({@link #checkOrder}, {@link #checkComplete}).
     *
     * @throws IllegalArgumentException if it is not a regular file, not in that format (the NTLM version
     *                                  is named as such) or incomplete
     * @throws UncheckedIOException     if it cannot be read
     */
    public static BreachList open(Path path) {
        if (!Files.isRegularFile(path)) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.BREACH_FILE_INVALID, "Not a file: " + path,
                    java.util.Map.of("problem", "notAFile", "file", path.toString()));
        }
        FileChannel channel;
        try {
            channel = FileChannel.open(path, StandardOpenOption.READ);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read " + path, e);
        }
        try {
            BreachList list = new BreachList(channel, channel.size());
            list.checkFormat(path);
            list.checkOrder(path);
            list.checkComplete(path);
            return list;
        } catch (IOException e) {
            close(channel);
            throw new UncheckedIOException("Cannot read " + path, e);
        } catch (RuntimeException e) {
            close(channel);
            throw e;
        }
    }

    private void checkFormat(Path path) throws IOException {
        int length = read(0);
        int end = 0;
        while (end < length && buffer.get(end) != ':' && buffer.get(end) != '\r' && buffer.get(end) != '\n') {
            end++;
        }
        boolean hex = end > 0;
        for (int i = 0; i < end; i++) {
            hex &= Character.digit(buffer.get(i), 16) >= 0;
        }
        if (hex && end == 32) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.BREACH_FILE_INVALID, path.getFileName()
                    + " is the NTLM version of Pwned Passwords; download the SHA-1 version",
                    java.util.Map.of("problem", "ntlm", "file", String.valueOf(path.getFileName())));
        }
        if (!hex || end != HASH) {
            throw wrongFormat(path);
        }
    }

    private static RuntimeException wrongFormat(Path path) {
        return new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.BREACH_FILE_INVALID, path.getFileName()
                + " is not a Pwned Passwords file (SHA-1, ordered by hash)",
                java.util.Map.of("problem", "format", "file", String.valueOf(path.getFileName())));
    }

    private static RuntimeException incomplete(Path path) {
        return new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.BREACH_FILE_INVALID, path.getFileName()
                + " is incomplete: a part of the hashes is missing. Download it again",
                java.util.Map.of("problem", "incomplete", "file", String.valueOf(path.getFileName())));
    }

    /** Lines spread over the file must ascend: in the version ordered by count the search would find almost nothing. */
    private void checkOrder(Path path) throws IOException {
        long previous = 0;
        long lastStart = -1;
        for (int i = 0; i < ORDER_SAMPLES; i++) {
            long position = size / ORDER_SAMPLES * i;
            int newline = i == 0 ? -1 : indexOf((byte) '\n', 0, read(position));
            if (i > 0 && newline < 0) {
                continue; // the last line, or a gap that checkComplete or the search reports
            }
            long start = position + newline + 1;
            if (start >= size || start == lastStart) {
                continue;
            }
            int length = read(start);
            if (!hashAt(0, length)) {
                if (blank(length)) {
                    continue;
                }
                // zeros: room that a download reserved and did not fill
                throw indexOf((byte) 0, 0, length) >= 0 ? incomplete(path) : wrongFormat(path);
            }
            long prefix = prefixAt(0);
            if (Long.compareUnsigned(prefix, previous) < 0) {
                throw wrongFormat(path);
            }
            previous = prefix;
            lastStart = start;
        }
    }

    /**
     * SHA-1 values are spread evenly, so in a file of {@code n} lines the first and the last hash lie about
     * {@code 1/n} of the whole range from its ends. A gap {@value #MAX_GAP} times as wide (by chance: about e^-50) means
     * that lines are missing there, as after an interrupted download: their passwords would count as not leaked.
     */
    private void checkComplete(Path path) throws IOException {
        double lines = (double) size / MAX_LINE; // at least so many
        if (lines <= MAX_GAP) {
            return; // too short to tell
        }
        double gap = MAX_GAP / lines;
        read(0);
        if (fraction(prefixAt(0)) > gap) {
            throw incomplete(path);
        }
        int length = read(size - WINDOW);
        int last = -1;
        for (int i = 0; i < length; i++) {
            if (buffer.get(i) == '\n' && hashAt(i + 1, length)) {
                last = i + 1; // the last whole hash; a line cut off after it does not count
            }
        }
        if (last < 0 || 1 - fraction(prefixAt(last)) > gap) {
            throw incomplete(path);
        }
    }

    /** Whether a whole hash stands at this place of the buffer. */
    private boolean hashAt(int from, int length) {
        if (from + HASH > length) {
            return false;
        }
        for (int i = from; i < from + HASH; i++) {
            if (Character.digit(buffer.get(i), 16) < 0) {
                return false;
            }
        }
        return true;
    }

    private boolean blank(int length) {
        for (int i = 0; i < length; i++) {
            if (buffer.get(i) != '\r' && buffer.get(i) != '\n') {
                return false;
            }
        }
        return true;
    }

    /** The first 64 bits of the hash at this place of the buffer. */
    private long prefixAt(int from) {
        long prefix = 0;
        for (int i = from; i < from + 16; i++) {
            prefix = prefix << 4 | Character.digit(buffer.get(i), 16);
        }
        return prefix;
    }

    /** Where in the range of all hashes this one lies, from 0 to 1. */
    private static double fraction(long prefix) {
        return (prefix >>> 11) * 0x1.0p-53;
    }

    /**
     * How often the password appears in the leaks the file was made from, or 0 if it does not.
     *
     * @throws UncheckedIOException if the file cannot be read
     */
    public synchronized long count(byte[] utf8) {
        SHA1Digest sha1 = new SHA1Digest();
        byte[] digest = new byte[sha1.getDigestSize()];
        byte[] hex = new byte[HASH];
        try {
            sha1.update(utf8, 0, utf8.length);
            sha1.doFinal(digest, 0);
            for (int i = 0; i < digest.length; i++) {
                hex[2 * i] = (byte) Character.toUpperCase(Character.forDigit((digest[i] >> 4) & 0xF, 16));
                hex[2 * i + 1] = (byte) Character.toUpperCase(Character.forDigit(digest[i] & 0xF, 16));
            }
            return search(hex);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read the Pwned Passwords file", e);
        } finally {
            sha1.reset(); // its state held the password
            Arrays.fill(digest, (byte) 0);
            Arrays.fill(hex, (byte) 0);
            Arrays.fill(buffer.array(), (byte) 0);
        }
    }

    /**
     * Binary search over byte positions: {@code low} is always the start of a line and {@code high} the start
     * of a line or the end of the file; the line after the middle decides which half is kept.
     */
    private long search(byte[] hex) throws IOException {
        long low = 0;
        long high = size;
        while (high - low > WINDOW) {
            long middle = (low + high) >>> 1;
            int length = read(middle);
            int newline = indexOf((byte) '\n', 0, length);
            if (newline < 0) {
                throw new IOException("The Pwned Passwords file has a line that is too long");
            }
            long start = middle + newline + 1;
            if (start >= high) {
                break; // no line starts between the middle and high: search the rest from low
            }
            int line = read(start);
            int compared = compare(hex, line);
            if (compared == 0) {
                return countAt(line);
            }
            if (compared > 0) {
                low = start;
            } else {
                high = start;
            }
        }
        // a few lines are left: read them one by one
        long position = low;
        while (position < high) {
            int length = read(position);
            int compared = compare(hex, length);
            if (compared == 0) {
                return countAt(length);
            }
            if (compared < 0) {
                return 0;
            }
            int newline = indexOf((byte) '\n', 0, length);
            if (newline < 0) {
                return 0; // the last line, without a newline
            }
            position += newline + 1;
        }
        return 0;
    }

    /** Reads up to {@link #WINDOW} bytes from the position into the buffer; returns how many. */
    private int read(long position) throws IOException {
        buffer.clear();
        int total = 0;
        while (buffer.hasRemaining()) {
            int n = file.read(buffer, position + total);
            if (n < 0) {
                break;
            }
            total += n;
        }
        return total;
    }

    /** The searched hash compared with the line at the start of the buffer (case ignored). */
    private int compare(byte[] hex, int length) {
        for (int i = 0; i < HASH; i++) {
            if (i >= length) {
                return 1;
            }
            int b = Character.toUpperCase(buffer.get(i));
            if (hex[i] != b) {
                return hex[i] - b;
            }
        }
        return 0;
    }

    /** The count after the hash; 1 if the line has none. */
    private long countAt(int length) {
        if (length <= HASH || buffer.get(HASH) != ':') {
            return 1;
        }
        long count = 0;
        for (int i = HASH + 1; i < length; i++) {
            int digit = buffer.get(i) - '0';
            if (digit < 0 || digit > 9) {
                break;
            }
            count = count > Long.MAX_VALUE / 10 ? Long.MAX_VALUE : count * 10 + digit;
        }
        return Math.max(count, 1);
    }

    private int indexOf(byte b, int from, int length) {
        for (int i = from; i < length; i++) {
            if (buffer.get(i) == b) {
                return i;
            }
        }
        return -1;
    }

    @Override
    public void close() {
        close(file);
    }

    private static void close(FileChannel channel) {
        try {
            channel.close();
        } catch (IOException ignored) {
            // read only: nothing is lost
        }
    }
}
