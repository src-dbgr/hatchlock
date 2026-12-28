package app.hatchlock.importer;

import app.hatchlock.message.Code;
import app.hatchlock.message.InvalidInputException;
import org.bouncycastle.crypto.digests.SHA256Digest;

import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import java.io.ByteArrayInputStream;
import java.util.Arrays;
import java.util.Map;

/**
 * The composite key of a KeePass database (KDBX 4) from its password, its key file, or both, as KeePass and KeePassXC
 * compute it: {@code SHA-256(SHA-256(UTF-8 of the password) ‖ key-file key)}, either part left out when it is not
 * used (docs/concepts/kdbx-import.md, section 3). The password is not normalised (KeePass and KeePassXC take its UTF-8
 * as typed); an empty password counts as no password, as KeePassXC does.
 * <p>
 * The key-file key: an XML key file of version 1.0 ({@code <Data>} holds Base64 of 32 bytes) or 2.0 ({@code <Data
 * Hash="…">} holds hex, and the hash is the first 4 bytes of the key's SHA-256; a mismatch is refused as a damaged key
 * file), read with the hardened StAX of {@link KdbxXml} and only if the file is under 64 KiB and starts with
 * {@code <?xml} or {@code <KeyFile}; otherwise any file of exactly 32 bytes is the key, a file of exactly 64 hex
 * characters is the hex of it, and any other file is hashed (SHA-256). A key file is read up to 1 MiB.
 * <p>
 * Everything is a {@code byte[]} and is wiped; the key data of an XML key file passes through the parser's buffers
 * like any text of it (DESIGN.md 7.3).
 */
final class KeePassKey {

    /** Largest key file read. */
    static final int MAX_KEY_FILE_BYTES = 1024 * 1024;
    /** Largest key file read as XML. */
    static final int MAX_XML_KEY_FILE_BYTES = 64 * 1024;

    private KeePassKey() {
    }

    /**
     * The composite key.
     *
     * @param password the UTF-8 of the password, or null or empty for none; not modified, the caller wipes it
     * @param keyFile  the bytes of the key file, or null or empty for none; not modified, the caller wipes it
     * @return 32 bytes; the caller wipes them
     * @throws InvalidInputException {@code VALUE_REQUIRED} without either, {@code KEY_FILE_INVALID} for a key file
     *                               that is too large or damaged
     */
    static byte[] composite(byte[] password, byte[] keyFile) {
        boolean hasPassword = password != null && password.length > 0;
        boolean hasKeyFile = keyFile != null && keyFile.length > 0;
        if (!hasPassword && !hasKeyFile) {
            throw new InvalidInputException(Code.VALUE_REQUIRED, "The password of the KeePass database is required",
                    Map.of("what", "keepassKey"));
        }
        byte[] passwordKey = hasPassword ? sha256(password, 0, password.length) : null;
        byte[] fileKey = hasKeyFile ? keyFileKey(keyFile) : null;
        SHA256Digest digest = new SHA256Digest();
        try {
            if (passwordKey != null) {
                digest.update(passwordKey, 0, 32);
            }
            if (fileKey != null) {
                digest.update(fileKey, 0, 32);
            }
            byte[] out = new byte[32];
            digest.doFinal(out, 0);
            return out;
        } finally {
            digest.reset();
            wipe(passwordKey);
            wipe(fileKey);
        }
    }

    /** The 32-byte key of a key file (see the class comment); the caller wipes it. */
    static byte[] keyFileKey(byte[] file) {
        if (file.length > MAX_KEY_FILE_BYTES) {
            throw new InvalidInputException(Code.KEY_FILE_INVALID, "A KeePass key file is read up to 1 MiB; this file is"
                    + " larger. Choose the key file of the database.", Map.of("problem", "tooLarge", "max", 1));
        }
        if (file.length < MAX_XML_KEY_FILE_BYTES && looksLikeXml(file)) {
            byte[] key = xmlKey(file);
            if (key != null) {
                return key;
            }
        }
        if (file.length == 32) {
            return file.clone();
        }
        if (file.length == 64) {
            byte[] key = hex(file, 0, 64);
            if (key != null) {
                return key;
            }
        }
        return sha256(file, 0, file.length);
    }

    private static boolean looksLikeXml(byte[] file) {
        int start = file.length >= 3 && (file[0] & 0xFF) == 0xEF && (file[1] & 0xFF) == 0xBB && (file[2] & 0xFF) == 0xBF
                ? 3 : 0;
        while (start < file.length && (file[start] == ' ' || file[start] == '\n' || file[start] == '\r'
                || file[start] == '\t')) {
            start++;
        }
        return startsWith(file, start, "<?xml") || startsWith(file, start, "<KeyFile");
    }

    private static boolean startsWith(byte[] file, int at, String prefix) {
        if (file.length - at < prefix.length()) {
            return false;
        }
        for (int i = 0; i < prefix.length(); i++) {
            if (file[at + i] != prefix.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    /**
     * The key of an XML key file of version 1.0 or 2.0; null if the file is no such key file (it then counts as any
     * other file, as KeePassXC does). A DTD or an entity reference makes it no key file: nothing is expanded.
     *
     * @throws InvalidInputException {@code KEY_FILE_INVALID} for a version 2.0 key whose hash does not match, or a
     *                               key of the wrong length
     */
    private static byte[] xmlKey(byte[] file) {
        char[] data = null;
        String version = null;
        String hash = null;
        int depth = 0;
        boolean inKey = false;
        boolean inMeta = false;
        boolean inVersion = false;
        boolean inData = false;
        int dataLength = 0;
        StringBuilder versionText = new StringBuilder();
        XMLStreamReader xml = null;
        try {
            xml = KdbxXml.factory().createXMLStreamReader(new ByteArrayInputStream(file));
            while (xml.hasNext()) {
                int event = xml.next();
                switch (event) {
                    case XMLStreamConstants.DTD, XMLStreamConstants.ENTITY_REFERENCE -> {
                        return null;
                    }
                    case XMLStreamConstants.START_ELEMENT -> {
                        depth++;
                        String name = xml.getLocalName();
                        if (depth == 1 && !name.equals("KeyFile")) {
                            return null;
                        }
                        if (depth == 2) {
                            inMeta = name.equals("Meta");
                            inKey = name.equals("Key");
                        } else if (depth == 3 && inMeta && name.equals("Version")) {
                            inVersion = true;
                        } else if (depth == 3 && inKey && name.equals("Data")) {
                            if (data != null) {
                                return null;
                            }
                            inData = true;
                            hash = xml.getAttributeValue(null, "Hash");
                            data = new char[256];
                        }
                        if (depth > 8) {
                            return null;
                        }
                    }
                    case XMLStreamConstants.END_ELEMENT -> {
                        if (depth == 3) {
                            inVersion = false;
                            inData = false;
                        }
                        depth--;
                    }
                    case XMLStreamConstants.CHARACTERS, XMLStreamConstants.CDATA, XMLStreamConstants.SPACE -> {
                        if (inVersion) {
                            if (versionText.length() + xml.getTextLength() > 16) {
                                return null;
                            }
                            versionText.append(xml.getTextCharacters(), xml.getTextStart(), xml.getTextLength());
                        } else if (inData) {
                            int length = xml.getTextLength();
                            for (int i = 0; i < length; i++) {
                                char c = xml.getTextCharacters()[xml.getTextStart() + i];
                                if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
                                    continue;
                                }
                                if (dataLength == data.length) {
                                    return null; // longer than any key file's data
                                }
                                data[dataLength++] = c;
                            }
                        }
                    }
                    default -> {
                    }
                }
            }
            version = versionText.toString().strip();
            if (data == null) {
                return null;
            }
            if (version.equals("1.0") || version.equals("1.00")) {
                byte[] key = base64(data, dataLength);
                if (key == null || key.length != 32) {
                    wipe(key);
                    throw invalidXml();
                }
                return key;
            }
            if (version.equals("2.0") || version.equals("2.00")) {
                byte[] key = hexChars(data, dataLength);
                if (key == null || key.length != 32) {
                    wipe(key);
                    throw invalidXml();
                }
                if (hash != null) {
                    byte[] check = sha256(key, 0, 32);
                    byte[] expected = hex(hash.strip().getBytes(java.nio.charset.StandardCharsets.US_ASCII), 0,
                            hash.strip().length());
                    boolean match = expected != null && expected.length == 4
                            && java.security.MessageDigest.isEqual(Arrays.copyOf(check, 4), expected);
                    wipe(check);
                    if (!match) {
                        wipe(key);
                        throw new InvalidInputException(Code.KEY_FILE_INVALID, "The key file is damaged (its hash does"
                                + " not match its key)", Map.of("problem", "checksum"));
                    }
                }
                return key;
            }
            return null;
        } catch (XMLStreamException | RuntimeException e) {
            if (e instanceof InvalidInputException invalid) {
                throw invalid;
            }
            return null; // no XML key file: the file counts as any other file
        } finally {
            if (data != null) {
                Arrays.fill(data, '\0');
            }
            if (xml != null) {
                try {
                    xml.close();
                } catch (XMLStreamException ignored) {
                    // nothing to release
                }
            }
        }
    }

    private static InvalidInputException invalidXml() {
        return new InvalidInputException(Code.KEY_FILE_INVALID, "The KeePass XML key file has no valid key",
                Map.of("problem", "keepassXml"));
    }

    /** Base64 of {@code length} characters into bytes; null if it is no Base64. */
    private static byte[] base64(char[] chars, int length) {
        byte[] ascii = new byte[length];
        try {
            for (int i = 0; i < length; i++) {
                if (chars[i] > 0x7F) {
                    return null;
                }
                ascii[i] = (byte) chars[i];
            }
            return java.util.Base64.getDecoder().decode(ascii);
        } catch (IllegalArgumentException e) {
            return null;
        } finally {
            Arrays.fill(ascii, (byte) 0);
        }
    }

    private static byte[] hexChars(char[] chars, int length) {
        byte[] ascii = new byte[length];
        try {
            for (int i = 0; i < length; i++) {
                if (chars[i] > 0x7F) {
                    return null;
                }
                ascii[i] = (byte) chars[i];
            }
            return hex(ascii, 0, length);
        } finally {
            Arrays.fill(ascii, (byte) 0);
        }
    }

    /** Hex digits into bytes; null if there is an odd number or another character. */
    static byte[] hex(byte[] text, int from, int to) {
        if ((to - from) % 2 != 0) {
            return null;
        }
        byte[] out = new byte[(to - from) / 2];
        for (int i = 0; i < out.length; i++) {
            int high = Character.digit(text[from + 2 * i], 16);
            int low = Character.digit(text[from + 2 * i + 1], 16);
            if (high < 0 || low < 0) {
                Arrays.fill(out, (byte) 0);
                return null;
            }
            out[i] = (byte) (high << 4 | low);
        }
        return out;
    }

    static byte[] sha256(byte[] data, int offset, int length) {
        SHA256Digest digest = new SHA256Digest();
        digest.update(data, offset, length);
        byte[] out = new byte[32];
        digest.doFinal(out, 0);
        return out;
    }

    private static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
