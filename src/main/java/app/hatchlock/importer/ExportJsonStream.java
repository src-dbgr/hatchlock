package app.hatchlock.importer;

import app.hatchlock.vault.HeapCheck;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * This app's complete export read as a stream of bytes, never whole: the two passes of an import of an encrypted
 * export ({@link ImportFile.Opened}, {@link ExportAttachments}).
 * <ol>
 *   <li>{@link #withoutAttachments}: the content with the array {@value BitwardenJsonExport#ATTACHMENTS_KEY} replaced by
 *   {@code []}: the entries, which the import parses as a tree (at most 16 MiB), without the base64 of the files;</li>
 *   <li>{@link #attachments}: the attachments one by one, each {@code data} decoded straight from the stream into the
 *   array the {@link Visitor} gives for it (or skipped without decoding).</li>
 * </ol>
 * The structure is followed byte by byte (strings, escapes, nesting) with one reused buffer of 64 KiB; nothing else
 * of the file is kept. The JSON outside the member is validated by the tree parse of pass 1 ({@link SecretJson});
 * this reader only has to find the member and read its objects, and refuses what it cannot read there.
 */
final class ExportJsonStream {

    private static final String KEY = BitwardenJsonExport.ATTACHMENTS_KEY;
    private static final int BUFFER = 64 * 1024;

    private ExportJsonStream() {
    }

    /** What the file says of one attachment before its data. */
    static final class Meta {
        String item;
        String name;
        long size = -1;
        byte[] sha512;
        boolean dataSeen;
        boolean malformed;
        private final Set<String> keys = new HashSet<>();

        /** Whether everything the data needs came before it: item, name, size and digest. */
        boolean complete() {
            return item != null && name != null && size >= 0 && sha512 != null;
        }
    }

    /** Receives the attachments of pass 2. */
    interface Visitor {
        /**
         * The array to decode the data of {@code meta} into (at least {@code meta.size} bytes), or null to skip it
         * without decoding. Called only for a complete attachment ({@link Meta#complete()}).
         */
        byte[] target(Meta meta);

        /**
         * One attachment, after its object: {@code decoded} is true if its data went into {@code target} as canonical
         * base64 of exactly {@code meta.size} bytes ({@code target} is null if none was asked for or given).
         */
        void attachment(Meta meta, byte[] target, boolean decoded);
    }

    // ------------------------------------------------------------------ pass 1

    /**
     * The content of {@code stream} with the array {@value BitwardenJsonExport#ATTACHMENTS_KEY} of the root object
     * replaced by {@code []}; any other content (CSV, other JSON) as it is. The caller wipes the result.
     *
     * @param maxRest    the most bytes kept
     * @param maxSection the most bytes of the array
     * @throws IllegalArgumentException {@code IMPORT_FILE_TOO_LARGE} beyond either
     * @throws IOException              if the stream fails (an age stream: the file is damaged)
     */
    static byte[] withoutAttachments(InputStream stream, int maxRest, long maxSection) throws IOException {
        Recorder rest = new Recorder(maxRest);
        try (In in = new In(stream)) {
            in.record = rest;
            in.bom();
            in.whitespace();
            if (in.peek() == '{') {
                in.next();
                while (true) {
                    in.whitespace();
                    int c = in.peek();
                    if (c == '}' || c < 0) {
                        break;
                    }
                    if (c == ',') {
                        in.next();
                        continue;
                    }
                    if (c != '"') {
                        break; // not what this reader follows: the rest is copied, the tree parse refuses it
                    }
                    String key = in.key();
                    in.whitespace();
                    if (in.peek() != ':') {
                        break;
                    }
                    in.next();
                    in.whitespace();
                    if (KEY.equals(key) && in.peek() == '[') {
                        in.next();
                        in.record = null;
                        long start = in.count;
                        in.skipNested(1);
                        if (in.count - start + 1 > maxSection) {
                            throw BitwardenJson.fileTooLarge(BitwardenJson.MAX_OWN_EXPORT_FILE_BYTES >> 20);
                        }
                        in.record = rest;
                        rest.put((byte) ']');
                    } else {
                        in.skipValue();
                    }
                }
            }
            while (in.next() >= 0) {
                // the rest as it is
            }
            return rest.toArray();
        } finally {
            rest.wipe(); // the result is a copy of exactly the bytes kept
        }
    }

    /** The bytes kept by pass 1: a growing array that wipes what it discards, after a heap check for each growth. */
    private static final class Recorder {
        private final int max;
        private byte[] bytes = new byte[8192];
        private int length;

        Recorder(int max) {
            this.max = max;
        }

        void put(byte b) {
            if (length == bytes.length) {
                if (length >= max) {
                    throw BitwardenJson.fileTooLarge(max >> 20);
                }
                int larger = (int) Math.min((long) length * 2, max);
                HeapCheck.require(larger);
                byte[] grown = Arrays.copyOf(bytes, larger);
                Arrays.fill(bytes, (byte) 0);
                bytes = grown;
            }
            bytes[length++] = b;
        }

        byte[] toArray() {
            HeapCheck.require(length / HeapCheck.COST_FACTOR + 1); // the copy handed out
            return Arrays.copyOf(bytes, length);
        }

        void wipe() {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    // ------------------------------------------------------------------ pass 2

    /**
     * Reads the attachments of {@code stream} and hands each to {@code visitor}, in file order.
     *
     * @throws IOException if the stream fails or the array ends before it is closed
     */
    static void attachments(InputStream stream, Visitor visitor) throws IOException {
        try (In in = new In(stream)) {
            in.bom();
            in.whitespace();
            if (in.peek() != '{') {
                return;
            }
            in.next();
            while (true) {
                in.whitespace();
                int c = in.peek();
                if (c == '}' || c < 0) {
                    return;
                }
                if (c == ',') {
                    in.next();
                    continue;
                }
                if (c != '"') {
                    return;
                }
                String key = in.key();
                in.whitespace();
                if (in.next() != ':') {
                    return;
                }
                in.whitespace();
                if (KEY.equals(key) && in.peek() == '[') {
                    in.next();
                    array(in, visitor);
                    return;
                }
                in.skipValue();
            }
        }
    }

    private static void array(In in, Visitor visitor) throws IOException {
        while (true) {
            in.whitespace();
            int c = in.peek();
            if (c < 0) {
                throw new IOException("The attachments end before their list is closed");
            }
            if (c == ']') {
                in.next();
                return;
            }
            if (c == ',') {
                in.next();
                continue;
            }
            if (c == '{') {
                object(in, visitor);
            } else {
                in.skipValue();
                Meta meta = new Meta();
                meta.malformed = true;
                visitor.attachment(meta, null, false);
            }
        }
    }

    private static void object(In in, Visitor visitor) throws IOException {
        in.next(); // {
        Meta meta = new Meta();
        byte[] target = null;
        boolean decoded = false;
        while (true) {
            in.whitespace();
            int c = in.peek();
            if (c < 0) {
                if (target != null) {
                    Arrays.fill(target, (byte) 0);
                }
                throw new IOException("The attachments end inside an attachment");
            }
            if (c == '}') {
                in.next();
                break;
            }
            if (c == ',') {
                in.next();
                continue;
            }
            if (c != '"') {
                in.skipValue();
                meta.malformed = true;
                continue;
            }
            String key = in.key();
            in.whitespace();
            if (in.peek() != ':') {
                meta.malformed = true;
                continue;
            }
            in.next();
            in.whitespace();
            if (key == null || !meta.keys.add(key)) {
                meta.malformed = true;
                in.skipValue();
                continue;
            }
            switch (key) {
                case "item" -> meta.item = in.string(200);
                case "name" -> meta.name = in.string(1024);
                case "sha512" -> {
                    String hex = in.string(128);
                    meta.sha512 = hex != null && hex.length() == 128 && hex.matches("[0-9a-f]+")
                            ? java.util.HexFormat.of().parseHex(hex) : null;
                }
                case "size" -> meta.size = in.integer();
                case "data" -> {
                    meta.dataSeen = true;
                    if (in.peek() != '"' || !meta.complete() || target != null) {
                        meta.malformed = true; // data must come after what it needs
                        in.skipValue();
                    } else {
                        target = visitor.target(meta);
                        if (target == null) {
                            in.skipValue();
                        } else {
                            decoded = in.base64(target, meta.size);
                        }
                    }
                }
                default -> in.skipValue();
            }
        }
        if (!meta.dataSeen) {
            meta.malformed = true;
        }
        visitor.attachment(meta, target, decoded && !meta.malformed);
    }

    // ------------------------------------------------------------------ the bytes

    /** One byte of look-ahead over a stream, through one reused buffer; optionally recording what it consumes. */
    private static final class In implements AutoCloseable {
        private final InputStream stream;
        private final byte[] buffer = new byte[BUFFER];
        private int position;
        private int length;
        long count;
        Recorder record;

        In(InputStream stream) {
            this.stream = stream;
        }

        int peek() throws IOException {
            if (position == length) {
                length = stream.read(buffer, 0, buffer.length);
                position = 0;
                if (length <= 0) {
                    length = 0;
                    return -1;
                }
            }
            return buffer[position] & 0xff;
        }

        int next() throws IOException {
            int b = peek();
            if (b >= 0) {
                position++;
                count++;
                if (record != null) {
                    record.put((byte) b);
                }
            }
            return b;
        }

        void bom() throws IOException {
            if (peek() == 0xef) {
                next();
                if (peek() == 0xbb) {
                    next();
                    if (peek() == 0xbf) {
                        next();
                    }
                }
            }
        }

        void whitespace() throws IOException {
            for (int c = peek(); c == ' ' || c == '\t' || c == '\r' || c == '\n'; c = peek()) {
                next();
            }
        }

        /** A key: the string as written if it is short and plain, else null (consumed either way). */
        String key() throws IOException {
            next(); // "
            StringBuilder key = new StringBuilder();
            boolean plain = true;
            while (true) {
                int b = next();
                if (b < 0 || b == '"') {
                    return plain ? key.toString() : null;
                }
                if (b == '\\') {
                    next();
                    plain = false;
                } else if (key.length() < 64) {
                    key.append((char) b);
                } else {
                    plain = false;
                }
            }
        }

        /** Skips one value of any kind. */
        void skipValue() throws IOException {
            whitespace();
            int c = peek();
            if (c == '"') {
                skipString();
            } else if (c == '{' || c == '[') {
                next();
                skipNested(1);
            } else {
                for (c = peek(); c >= 0 && c != ',' && c != '}' && c != ']' && c != ' ' && c != '\t' && c != '\r'
                        && c != '\n'; c = peek()) {
                    next();
                }
            }
        }

        void skipString() throws IOException {
            next(); // "
            while (true) {
                int b = next();
                if (b < 0 || b == '"') {
                    return;
                }
                if (b == '\\') {
                    next();
                }
            }
        }

        /** Consumes up to and including the bracket that closes {@code depth} open ones. */
        void skipNested(int depth) throws IOException {
            while (depth > 0) {
                int c = peek();
                if (c < 0) {
                    return;
                }
                if (c == '"') {
                    skipString();
                    continue;
                }
                next();
                if (c == '{' || c == '[') {
                    depth++;
                } else if (c == '}' || c == ']') {
                    depth--;
                }
            }
        }

        /** A string value decoded (escapes included), or null if it is none or longer than {@code maxBytes} as written. */
        String string(int maxBytes) throws IOException {
            if (peek() != '"') {
                skipValue();
                return null;
            }
            next();
            StringBuilder text = new StringBuilder();
            byte[] raw = new byte[maxBytes + 4];
            int rawLength = 0;
            int written = 0;
            boolean valid = true;
            while (true) {
                int b = next();
                if (b < 0) {
                    return null;
                }
                if (b == '"') {
                    break;
                }
                if (++written > maxBytes) {
                    valid = false;
                }
                if (!valid) {
                    if (b == '\\') {
                        next();
                    }
                    continue;
                }
                if (b != '\\') {
                    raw[rawLength++] = (byte) b;
                    continue;
                }
                text.append(new String(raw, 0, rawLength, StandardCharsets.UTF_8));
                rawLength = 0;
                int e = next();
                switch (e) {
                    case '"', '\\', '/' -> text.append((char) e);
                    case 'b' -> text.append('\b');
                    case 'f' -> text.append('\f');
                    case 'n' -> text.append('\n');
                    case 'r' -> text.append('\r');
                    case 't' -> text.append('\t');
                    case 'u' -> {
                        int code = 0;
                        for (int i = 0; i < 4; i++) {
                            int d = Character.digit(next(), 16);
                            if (d < 0) {
                                valid = false;
                            }
                            code = code << 4 | Math.max(d, 0);
                        }
                        written += 4;
                        text.append((char) code);
                    }
                    default -> valid = false;
                }
            }
            if (!valid) {
                return null;
            }
            text.append(new String(raw, 0, rawLength, StandardCharsets.UTF_8));
            return text.toString();
        }

        /** A non-negative integer of at most 10 digits, or -1 if the value is none (consumed either way). */
        long integer() throws IOException {
            int c = peek();
            if (c < '0' || c > '9') {
                skipValue();
                return -1;
            }
            long value = 0;
            int digits = 0;
            for (c = peek(); c >= '0' && c <= '9'; c = peek()) {
                next();
                value = value * 10 + (c - '0');
                if (++digits > 10) {
                    skipValue();
                    return -1;
                }
            }
            c = peek();
            if (c >= 0 && c != ',' && c != '}' && c != ']' && c != ' ' && c != '\t' && c != '\r' && c != '\n') {
                skipValue(); // a fraction or exponent: not a size
                return -1;
            }
            return value;
        }

        /**
         * Decodes a string of base64 straight into {@code target}: canonical (RFC 4648, section 4: padding only in the
         * last group, unused bits zero), exactly {@code size} bytes, no white space; the only escape allowed is
         * {@code \/} (JSON writers may escape a slash). The whole string is consumed in any case. False (and the bytes
         * written wiped) if it is not so.
         */
        boolean base64(byte[] target, long size) throws IOException {
            next(); // "
            int[] group = new int[4];
            int filled = 0;
            int out = 0;
            boolean ok = true;
            boolean ended = false;
            while (true) {
                int b = next();
                if (b < 0) {
                    Arrays.fill(target, 0, Math.min(out, target.length), (byte) 0);
                    throw new IOException("The file ends inside the data of an attachment");
                }
                if (b == '"') {
                    break;
                }
                if (b == '\\') {
                    int e = next();
                    if (e == '/') {
                        b = '/';
                    } else {
                        ok = false;
                        if (e == 'u') {
                            for (int i = 0; i < 4; i++) {
                                next();
                            }
                        }
                        continue;
                    }
                }
                if (!ok) {
                    continue;
                }
                if (ended) {
                    ok = false;
                    continue;
                }
                group[filled++] = b;
                if (filled < 4) {
                    continue;
                }
                filled = 0;
                int a = value(group[0]);
                int bb = value(group[1]);
                boolean pad2 = group[2] == '=';
                boolean pad3 = group[3] == '=';
                int c = pad2 ? 0 : value(group[2]);
                int d = pad3 ? 0 : value(group[3]);
                if (a < 0 || bb < 0 || c < 0 || d < 0 || (pad2 && !pad3)) {
                    ok = false;
                    continue;
                }
                int produced = pad2 ? 1 : pad3 ? 2 : 3;
                if (pad2 && (bb & 0xf) != 0 || !pad2 && pad3 && (c & 0x3) != 0) {
                    ok = false; // unused bits not zero
                    continue;
                }
                ended = produced < 3;
                if (out + produced > size) {
                    ok = false;
                    continue;
                }
                int n = a << 18 | bb << 12 | c << 6 | d;
                target[out++] = (byte) (n >>> 16);
                if (produced > 1) {
                    target[out++] = (byte) (n >>> 8);
                }
                if (produced > 2) {
                    target[out++] = (byte) n;
                }
            }
            Arrays.fill(group, 0);
            if (!ok || filled != 0 || out != size) {
                Arrays.fill(target, 0, Math.min(out, target.length), (byte) 0);
                return false;
            }
            return true;
        }

        private static int value(int b) {
            if (b >= 'A' && b <= 'Z') {
                return b - 'A';
            }
            if (b >= 'a' && b <= 'z') {
                return b - 'a' + 26;
            }
            if (b >= '0' && b <= '9') {
                return b - '0' + 52;
            }
            return b == '+' ? 62 : b == '/' ? 63 : -1;
        }

        @Override
        public void close() throws IOException {
            Arrays.fill(buffer, (byte) 0);
            stream.close();
        }
    }
}
