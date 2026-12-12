package app.hatchlock.importer;

import java.util.Map;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.message.Code;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * Reads one file out of a ZIP archive held in memory (a Proton Pass export), from the archive's central directory,
 * without {@link java.util.zip.ZipInputStream}: that class cannot read a stored entry with a data descriptor, which
 * is how Proton Pass writes its exports (client-zip, uncompressed, sizes after the data).
 * <p>
 * <b>Limits</b>, so that a crafted archive (a zip bomb above all) costs little: the end record must be within
 * the last 64 KiB plus 22 bytes, at most {@link #MAX_ENTRIES} entries, every offset and size inside the archive,
 * the data of an entry before the central directory, and its local header naming the same file and method (and,
 * without a data descriptor, the same sizes and CRC) as the central directory; ZIP64, split archives and encrypted
 * entries are refused.
 * An entry is read only if its declared size fits the caller's limit, and it is inflated into a buffer of exactly
 * that size: more output than declared, less, or another CRC-32 is an error, so a bomb never costs more than the
 * limit. Only the methods stored (0) and deflate (8) are read.
 */
final class ZipArchive {

    /** Most entries in an archive (a Proton Pass export has its data file and one entry per attachment). */
    static final int MAX_ENTRIES = 10_000;

    private static final int LOCAL_HEADER = 0x04034b50;
    private static final int CENTRAL_HEADER = 0x02014b50;
    private static final int END_RECORD = 0x06054b50;
    private static final int END_RECORD_LENGTH = 22;
    private static final int MAX_COMMENT = 0xffff;

    private ZipArchive() {
    }

    /**
     * One entry of the central directory.
     *
     * @param dataEnd where the central directory starts: the entry's data must end before it
     */
    record Entry(String name, int flags, int method, long crc, long compressedSize, long size, long localOffset,
                 long dataEnd) {
    }

    /** Whether the bytes begin like a ZIP archive (a local file header, or the end record of an empty one). */
    static boolean looksLikeZip(byte[] file) {
        return file.length >= 4 && (u32(file, 0) == LOCAL_HEADER || u32(file, 0) == END_RECORD);
    }

    /**
     * The entries of the archive, in the order of its central directory.
     *
     * @throws IllegalArgumentException if the archive is damaged, out of bounds, or uses a feature this reader refuses
     */
    static List<Entry> entries(byte[] zip) {
        int end = endRecord(zip);
        if (u16(zip, end + 4) != 0 || u16(zip, end + 6) != 0) {
            throw invalid("split", "The ZIP archive is split into several files");
        }
        int onDisk = u16(zip, end + 8);
        int total = u16(zip, end + 10);
        long directorySize = u32(zip, end + 12) & 0xffffffffL;
        long directoryOffset = u32(zip, end + 16) & 0xffffffffL;
        if (total == 0xffff || directorySize == 0xffffffffL || directoryOffset == 0xffffffffL) {
            throw invalid("zip64", "ZIP64 archives are not supported");
        }
        if (onDisk != total) {
            throw invalid("split", "The ZIP archive is split into several files");
        }
        if (total > MAX_ENTRIES) {
            throw tooManyFiles("The ZIP archive has more than " + MAX_ENTRIES + " files");
        }
        if (directoryOffset + directorySize > end) {
            throw invalid("damaged", "The ZIP archive is damaged (central directory)");
        }
        List<Entry> entries = new ArrayList<>(total);
        int at = (int) directoryOffset;
        int directoryEnd = (int) (directoryOffset + directorySize);
        for (int i = 0; i < total; i++) {
            if (at + 46 > directoryEnd || u32(zip, at) != CENTRAL_HEADER) {
                throw invalid("damaged", "The ZIP archive is damaged (central directory)");
            }
            int flags = u16(zip, at + 8);
            int method = u16(zip, at + 10);
            long crc = u32(zip, at + 16) & 0xffffffffL;
            long compressed = u32(zip, at + 20) & 0xffffffffL;
            long size = u32(zip, at + 24) & 0xffffffffL;
            int nameLength = u16(zip, at + 28);
            int extraLength = u16(zip, at + 30);
            int commentLength = u16(zip, at + 32);
            long local = u32(zip, at + 42) & 0xffffffffL;
            int next = at + 46 + nameLength + extraLength + commentLength;
            if (next > directoryEnd) {
                throw invalid("damaged", "The ZIP archive is damaged (central directory)");
            }
            if (compressed == 0xffffffffL || size == 0xffffffffL || local == 0xffffffffL) {
                throw invalid("zip64", "ZIP64 archives are not supported");
            }
            // a name is compared, never shown: invalid UTF-8 becomes replacement characters and matches nothing
            String name = new String(zip, at + 46, nameLength, StandardCharsets.UTF_8);
            entries.add(new Entry(name, flags, method, crc, compressed, size, local, directoryOffset));
            at = next;
        }
        if (at != directoryEnd) {
            throw invalid("damaged", "The ZIP archive is damaged (central directory)");
        }
        return entries;
    }

    /** The one entry named {@code name}; null if there is none. */
    static Entry find(List<Entry> entries, String name) {
        Entry found = null;
        for (Entry entry : entries) {
            if (entry.name().equals(name)) {
                if (found != null) {
                    throw invalid("twice", "The ZIP archive has the file " + name + " twice");
                }
                found = entry;
            }
        }
        return found;
    }

    /**
     * The content of {@code entry}.
     *
     * @param max largest content accepted, in bytes
     * @return the content; the caller wipes it
     * @throws IllegalArgumentException if it is larger than {@code max}, damaged, encrypted or compressed with a
     *                                  method other than deflate; nothing is left unwiped
     */
    static byte[] read(byte[] zip, Entry entry, int max) {
        if ((entry.flags() & 1) != 0) {
            throw invalid("encrypted", "The file in the ZIP archive is encrypted with a ZIP password");
        }
        if (entry.size() > max) {
            throw tooLarge(max, "The file in the ZIP archive is larger than " + max / (1024 * 1024) + " MiB");
        }
        long local = entry.localOffset();
        if (local + 30 > zip.length || u32(zip, (int) local) != LOCAL_HEADER) {
            throw invalid("damaged", "The ZIP archive is damaged (file header)");
        }
        int localNameLength = u16(zip, (int) local + 26);
        long start = local + 30 + localNameLength + u16(zip, (int) local + 28);
        if (start + entry.compressedSize() > entry.dataEnd()) {
            throw invalid("damaged", "The ZIP archive is damaged (file data)");
        }
        // the local header must describe the same file as the central directory: name, method and (without a data
        // descriptor) sizes and CRC
        byte[] name = entry.name().getBytes(java.nio.charset.StandardCharsets.UTF_8);
        boolean same = localNameLength == name.length && u16(zip, (int) local + 8) == entry.method()
                && Arrays.equals(zip, (int) local + 30, (int) local + 30 + localNameLength, name, 0, name.length);
        if (same && (u16(zip, (int) local + 6) & 8) == 0) {
            same = (u32(zip, (int) local + 14) & 0xffffffffL) == entry.crc()
                    && (u32(zip, (int) local + 18) & 0xffffffffL) == entry.compressedSize()
                    && (u32(zip, (int) local + 22) & 0xffffffffL) == entry.size();
        }
        if (!same) {
            throw invalid("damaged", "The ZIP archive is damaged (file header and central directory differ)");
        }
        int from = (int) start;
        int length = (int) entry.compressedSize();
        int size = (int) entry.size();
        byte[] out = switch (entry.method()) {
            case 0 -> {
                if (length != size) {
                    throw invalid("damaged", "The ZIP archive is damaged (sizes of a stored file)");
                }
                yield Arrays.copyOfRange(zip, from, from + length);
            }
            case 8 -> inflate(zip, from, length, size);
            default -> throw invalid("method", "The file in the ZIP archive is compressed with a method"
                    + " other than deflate");
        };
        CRC32 crc = new CRC32();
        crc.update(out);
        if (crc.getValue() != entry.crc()) {
            Arrays.fill(out, (byte) 0);
            throw invalid("damaged", "The ZIP archive is damaged (checksum)");
        }
        return out;
    }

    /** Inflates exactly {@code size} bytes; more or fewer is an error (the output never grows beyond {@code size}). */
    private static byte[] inflate(byte[] zip, int from, int length, int size) {
        byte[] out = new byte[size];
        Inflater inflater = new Inflater(true);
        boolean done = false;
        try {
            inflater.setInput(zip, from, length);
            int at = 0;
            while (at < size) {
                int n = inflater.inflate(out, at, size - at);
                if (n == 0 && (inflater.finished() || inflater.needsInput() || inflater.needsDictionary())) {
                    break;
                }
                at += n;
            }
            if (at == size && !inflater.finished()) {
                byte[] probe = new byte[1];
                int more = inflater.inflate(probe);
                probe[0] = 0;
                if (more > 0) {
                    throw invalid("damaged", "The file in the ZIP archive is larger than its declared size");
                }
            }
            if (at != size || !inflater.finished()) {
                throw invalid("damaged", "The ZIP archive is damaged (compressed data)");
            }
            done = true;
            return out;
        } catch (DataFormatException e) {
            throw invalid("damaged", "The ZIP archive is damaged (compressed data)", e);
        } finally {
            inflater.end();
            if (!done) {
                Arrays.fill(out, (byte) 0);
            }
        }
    }

    private static int endRecord(byte[] zip) {
        int last = zip.length - END_RECORD_LENGTH;
        int first = Math.max(0, last - MAX_COMMENT);
        for (int i = last; i >= first; i--) {
            if (u32(zip, i) == END_RECORD && i + END_RECORD_LENGTH + u16(zip, i + 20) == zip.length) {
                return i;
            }
        }
        throw invalid("damaged", "The ZIP archive is damaged or incomplete (no end record)");
    }

    private static int u16(byte[] b, int at) {
        if (at < 0 || at + 2 > b.length) {
            throw invalid("damaged", "The ZIP archive is damaged (truncated)");
        }
        return (b[at] & 0xff) | (b[at + 1] & 0xff) << 8;
    }

    private static int u32(byte[] b, int at) {
        if (at < 0 || at + 4 > b.length) {
            throw invalid("damaged", "The ZIP archive is damaged (truncated)");
        }
        return (b[at] & 0xff) | (b[at + 1] & 0xff) << 8 | (b[at + 2] & 0xff) << 16 | (b[at + 3] & 0xff) << 24;
    }

    /** {@code ZIP_INVALID} with its {@code problem}. */
    private static InvalidInputException invalid(String problem, String message) {
        return invalid(problem, message, null);
    }

    private static InvalidInputException invalid(String problem, String message, Throwable cause) {
        return new InvalidInputException(Code.ZIP_INVALID, message, Map.of("problem", problem), cause);
    }

    private static InvalidInputException tooManyFiles(String message) {
        return new InvalidInputException(Code.ZIP_INVALID, message, Map.of("problem", "tooManyFiles", "max", MAX_ENTRIES));
    }

    private static InvalidInputException tooLarge(int max, String message) {
        return new InvalidInputException(Code.IMPORT_FILE_TOO_LARGE, message, Map.of("max", max / (1024 * 1024)));
    }
}
