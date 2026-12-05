package app.hatchlock.age;

import app.hatchlock.crypto.Hkdf;
import app.hatchlock.crypto.Hmac;
import org.bouncycastle.crypto.digests.SHA256Digest;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The textual header of an age v1 file (age-encryption.org/v1, C2SP "age", section "Header"):
 * <pre>
 * age-encryption.org/v1
 * -> type arg ...
 * body, base64 without padding, 64 columns per line, ended by a shorter (possibly empty) line
 * --- base64(HMAC-SHA-256(HKDF-SHA-256(file key, salt = empty, info = "header"), header up to "---"))
 * </pre>
 * Parsing follows the ABNF of the specification strictly: LF line ends only, arguments of
 * printable ASCII separated by single spaces, canonical base64 without padding (non-canonical
 * encodings are rejected), body lines of exactly 64 columns except the last.
 *
 * @param stanzas  the recipient stanzas, at least one
 * @param macInput the header bytes up to and including {@code ---}, which the MAC covers
 * @param mac      the 32-byte MAC
 * @param end      offset of the payload (just after the MAC line)
 */
record AgeHeader(List<Stanza> stanzas, byte[] macInput, byte[] mac, int end) {

    static final String MAGIC = "age-encryption.org/";
    static final String VERSION_LINE = "age-encryption.org/v1";
    static final String ARMOR_BEGIN = "-----BEGIN AGE ENCRYPTED FILE-----";
    private static final int COLUMNS = 64;
    /** Generous for any real header; bounds the work on a hostile file. */
    private static final int MAX_HEADER_BYTES = 64 * 1024;

    /** One recipient stanza: its arguments (the first is the type) and the decoded body. */
    record Stanza(List<String> arguments, byte[] body) {
        String type() {
            return arguments.getFirst();
        }
    }

    /**
     * Parses the header at the start of {@code file}.
     *
     * @throws AgeException NOT_AN_AGE_FILE, AGE_UNSUPPORTED (armor, other version) or AGE_DAMAGED
     */
    static AgeHeader parse(byte[] file) throws AgeException {
        if (!startsWith(file, 0, MAGIC)) {
            if (startsWith(file, skipWhitespace(file), ARMOR_BEGIN)) {
                throw new AgeException(AgeException.Reason.AGE_UNSUPPORTED, "ASCII-armored age files are not supported:"
                        + " decrypt it with age -d and import the CSV file, or encrypt it again without --armor.");
            }
            throw new AgeException(AgeException.Reason.NOT_AN_AGE_FILE, "This is not an age file.");
        }
        Lines lines = new Lines(file);
        String version = lines.next();
        if (!version.equals(VERSION_LINE)) {
            throw new AgeException(AgeException.Reason.AGE_UNSUPPORTED,
                    "This age file uses a format version other than v1, which this app cannot read.");
        }
        List<Stanza> stanzas = new ArrayList<>();
        while (true) {
            int lineStart = lines.position;
            String line = lines.next();
            if (line.startsWith("-> ")) {
                List<String> arguments = arguments(line.substring(3));
                stanzas.add(new Stanza(arguments, body(lines)));
            } else if (line.startsWith("---")) {
                if (stanzas.isEmpty()) {
                    throw AgeException.damaged("the header has no recipient stanza");
                }
                if (!line.startsWith("--- ") || line.length() != 4 + 43) {
                    throw AgeException.damaged("malformed header MAC");
                }
                byte[] mac = decodeCanonical(line.substring(4));
                if (mac.length != 32) {
                    throw AgeException.damaged("malformed header MAC");
                }
                byte[] macInput = Arrays.copyOfRange(file, 0, lineStart + 3);
                return new AgeHeader(List.copyOf(stanzas), macInput, mac, lines.position);
            } else {
                throw AgeException.damaged("malformed header line");
            }
        }
    }

    /** Arguments of a stanza: one or more non-empty runs of printable ASCII, separated by single spaces. */
    private static List<String> arguments(String text) throws AgeException {
        String[] parts = text.split(" ", -1);
        for (String part : parts) {
            if (part.isEmpty()) {
                throw AgeException.damaged("empty stanza argument");
            }
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                if (c < 0x21 || c > 0x7E) {
                    throw AgeException.damaged("invalid character in a stanza argument");
                }
            }
        }
        return List.of(parts);
    }

    /** Body lines of 64 columns, ended by the first shorter one (which may be empty). */
    private static byte[] body(Lines lines) throws AgeException {
        StringBuilder base64 = new StringBuilder();
        while (true) {
            String line = lines.next();
            if (line.length() > COLUMNS) {
                throw AgeException.damaged("a stanza body line is longer than 64 columns");
            }
            base64.append(line);
            if (line.length() < COLUMNS) {
                return decodeCanonical(base64.toString());
            }
        }
    }

    /**
     * Decodes base64 of RFC 4648, section 4, without padding, and rejects anything that does not
     * encode back to the same text (padding, other characters, non-zero trailing bits).
     */
    static byte[] decodeCanonical(String text) throws AgeException {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            boolean valid = c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/';
            if (!valid) {
                throw AgeException.damaged("invalid base64 in the header");
            }
        }
        if (text.length() % 4 == 1) {
            throw AgeException.damaged("invalid base64 in the header");
        }
        byte[] decoded = Base64.getDecoder().decode(text);
        if (!encode(decoded).equals(text)) {
            throw AgeException.damaged("non-canonical base64 in the header");
        }
        return decoded;
    }

    static String encode(byte[] bytes) {
        return Base64.getEncoder().withoutPadding().encodeToString(bytes);
    }

    /** True if the MAC matches, under the header key derived from {@code fileKey}; constant time. */
    boolean macMatches(byte[] fileKey) {
        byte[] expected = mac(fileKey, macInput);
        try {
            return MessageDigest.isEqual(expected, mac);
        } finally {
            Arrays.fill(expected, (byte) 0);
        }
    }

    /** HMAC-SHA-256 under HKDF-SHA-256(ikm = file key, salt = empty, info = "header"). */
    static byte[] mac(byte[] fileKey, byte[] macInput) {
        Hkdf hkdf = Hkdf.sha256();
        byte[] prk = hkdf.extract(new byte[0], fileKey);
        byte[] key = hkdf.expand(prk, "header".getBytes(US_ASCII), 32);
        try (Hmac hmac = new Hmac(new SHA256Digest(), key)) {
            hmac.update(macInput);
            return hmac.doFinal();
        } finally {
            Arrays.fill(prk, (byte) 0);
            Arrays.fill(key, (byte) 0);
        }
    }

    /**
     * Writes a header with the given stanzas and its MAC; bodies are wrapped at 64 columns.
     */
    static byte[] write(List<Stanza> stanzas, byte[] fileKey) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        StringBuilder text = new StringBuilder(VERSION_LINE).append('\n');
        for (Stanza stanza : stanzas) {
            text.append("->");
            stanza.arguments().forEach(argument -> text.append(' ').append(argument));
            text.append('\n');
            String body = encode(stanza.body());
            for (int i = 0; i <= body.length(); i += COLUMNS) { // always ends with a line shorter than 64
                text.append(body, i, Math.min(body.length(), i + COLUMNS)).append('\n');
            }
        }
        text.append("---");
        byte[] macInput = text.toString().getBytes(US_ASCII);
        byte[] mac = mac(fileKey, macInput);
        out.writeBytes(macInput);
        out.writeBytes((" " + encode(mac) + "\n").getBytes(US_ASCII));
        return out.toByteArray();
    }

    private static boolean startsWith(byte[] data, int offset, String prefix) {
        if (data.length - offset < prefix.length()) {
            return false;
        }
        for (int i = 0; i < prefix.length(); i++) {
            if (data[offset + i] != prefix.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    private static int skipWhitespace(byte[] data) {
        int i = 0;
        while (i < data.length && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n')) {
            i++;
        }
        return i;
    }

    /** LF-terminated lines of printable ASCII (space included); anything else is damage. */
    private static final class Lines {
        private final byte[] data;
        private int position = 0;

        Lines(byte[] data) {
            this.data = data;
        }

        String next() throws AgeException {
            int start = position;
            int limit = Math.min(data.length, MAX_HEADER_BYTES);
            while (position < limit && data[position] != '\n') {
                byte b = data[position];
                if (b < 0x20 || b > 0x7E) {
                    throw AgeException.damaged(b == '\r' ? "the header has CR LF line ends" : "invalid character in the header");
                }
                position++;
            }
            if (position >= limit) {
                throw AgeException.damaged("the header is incomplete");
            }
            String line = new String(data, start, position - start, US_ASCII);
            position++; // the LF
            return line;
        }
    }
}
