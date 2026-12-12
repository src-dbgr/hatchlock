package app.hatchlock.importer;

import java.util.Map;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.message.Code;
import app.hatchlock.crypto.ForeignKdf;
import app.hatchlock.crypto.Secret;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA224Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.modes.AEADBlockCipher;
import org.bouncycastle.crypto.modes.CFBBlockCipher;
import org.bouncycastle.crypto.modes.EAXBlockCipher;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.OCBBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * Opens an OpenPGP message encrypted with a passphrase (RFC 9580), as Proton Pass writes its encrypted export
 * (OpenPGP.js {@code encryptMessage} with {@code passwords}: a version 4 SKESK with iterated and salted S2K,
 * SHA-256, AES-256, and a version 1 SEIPD packet with a modification detection code), with
 * Bouncy Castle's primitives only. Nothing else of OpenPGP is read: this is the smallest reader that opens such
 * an export, not a general OpenPGP implementation.
 * <p>
 * <b>Accepted:</b> ASCII armor (its CRC-24 checked when present) or binary; marker packets; up to
 * {@link #MAX_KEY_PACKETS} SKESK packets of version 4 (S2K salted, iterated and salted, or Argon2; with or without an
 * encrypted session key) or 6 (AEAD-encrypted session key); then exactly one SEIPD packet of version 1 (CFB with
 * MDC) or 2 (AEAD: OCB, EAX or GCM, in chunks), with AES-128, -192 or -256. Inside: one literal data packet,
 * optionally in one compressed packet (ZIP or ZLIB), and padding.
 * <p>
 * <b>Refused:</b> data without integrity protection (the SED packet, tag 9), a message encrypted to a public key,
 * signed or nested messages, S2K without salt, MD5, ciphers other than AES, BZip2 and anything after the
 * encrypted data. Integrity comes first: no byte of the plaintext is returned unless its MDC or every AEAD tag
 * matched (compared in constant time). Decompression stops at the caller's limit.
 * <p>
 * <b>Wrong passphrase or damaged file.</b> With a version 6 SKESK the tag of the session key tells a wrong
 * passphrase. With version 4 a wrong passphrase gives an invalid session key (an unknown algorithm), or fails the
 * two check bytes of the first block (RFC 9580 5.13.1); both report a wrong passphrase. A file that passes them
 * but not its MDC (or AEAD tags) is reported as damaged or altered. The check bytes only choose the message:
 * the plaintext is never used before the MDC matched.
 */
final class OpenPgpSymmetric {

    /**
     * SKESK packets tried, at most (each costs one key derivation). The cost a file can ask for is bounded in all:
     * at most one of them may use Argon2 (with the limits below), the others iterated S2K, at most 65 MB of hashing
     * each by its encoding (about 0.2 s).
     */
    static final int MAX_KEY_PACKETS = 4;
    /** Argon2 limits of an encrypted import, tighter than {@link ForeignKdf}'s (OpenPGP.js: 64 MiB, 3, 4). */
    static final int MAX_ARGON2_MEMORY_MIB = 256;
    static final int MAX_ARGON2_PASSES = 4;
    static final int MAX_ARGON2_PARALLELISM = 4;
    /** Largest chunk-size octet of a version 2 SEIPD packet (chunks of 4 MiB; RFC 9580 allows at most 16). */
    private static final int MAX_CHUNK_OCTET = 16;

    private static final String ARMOR_BEGIN = "-----BEGIN PGP MESSAGE-----";
    private static final String ARMOR_END = "-----END PGP MESSAGE-----";

    private static final int TAG_PKESK = 1;
    private static final int TAG_SKESK = 3;
    private static final int TAG_COMPRESSED = 8;
    private static final int TAG_SED = 9;
    private static final int TAG_MARKER = 10;
    private static final int TAG_LITERAL = 11;
    private static final int TAG_SEIPD = 18;
    private static final int TAG_MDC = 19;
    private static final int TAG_PADDING = 21;

    private static final int TAG_LENGTH = 16;

    private OpenPgpSymmetric() {
    }

    /** A wrong passphrase: reported like the wrong password of an encrypted Bitwarden export. */
    static BitwardenEncrypted.WrongPasswordException wrongPassphrase() {
        return new BitwardenEncrypted.WrongPasswordException("Wrong passphrase for this encrypted export");
    }

    /**
     * Whether the bytes begin like an OpenPGP message: the ASCII armor of a message, or a binary packet that starts
     * one encrypted with a passphrase (SKESK or marker).
     */
    static boolean looksLikePgp(byte[] file) {
        int i = skipWhiteSpace(file, 0);
        if (startsWith(file, i, ARMOR_BEGIN)) {
            return true;
        }
        // binary: a SKESK packet of version 4 or 6, or a marker packet ("PGP"), with a one- or two-octet length;
        // checked beyond the first byte so that a CSV file starting with a letter such as "É" (0xC3) is no message
        if (file.length < 6 || (file[0] & 0x80) == 0) {
            return false;
        }
        int h = file[0] & 0xff;
        int tag = (h & 0x40) != 0 ? h & 0x3f : (h >> 2) & 0x0f;
        int body = (h & 0x40) != 0 ? ((file[1] & 0xff) < 192 ? 2 : (file[1] & 0xff) < 224 ? 3 : -1)
                : switch (h & 3) {
                    case 0 -> 2;
                    case 1 -> 3;
                    default -> -1;
                };
        if (body < 0) {
            return false;
        }
        if (tag == TAG_SKESK) {
            return file[body] == 4 || file[body] == 6;
        }
        return tag == TAG_MARKER && file[body] == 'P' && file[body + 1] == 'G' && file[body + 2] == 'P';
    }

    /**
     * Decrypts the message.
     *
     * @param file       armored or binary; not modified
     * @param passphrase as typed (UTF-8, not normalised, as OpenPGP.js uses it)
     * @param max        largest plaintext accepted (after decompression), in bytes
     * @return the content of the literal data packet; the caller wipes it
     * @throws BitwardenEncrypted.WrongPasswordException if the passphrase does not open it
     * @throws IllegalArgumentException                  if the message is damaged, altered or of a kind refused here
     */
    static byte[] decrypt(byte[] file, Secret passphrase, int max) {
        byte[] binary = isArmored(file) ? dearmor(file) : file;
        Packets packets = new Packets(binary, 0, binary.length);
        List<Packet> keys = new ArrayList<>();
        Packet data = null;
        while (packets.hasMore()) {
            Packet packet = packets.next();
            switch (packet.tag()) {
                case TAG_SKESK -> {
                    if (keys.size() == MAX_KEY_PACKETS) {
                        throw unsupported("notPassphrase", "The encrypted file has more than " + MAX_KEY_PACKETS
                                + " passphrase packets");
                    }
                    keys.add(packet);
                }
                case TAG_MARKER -> {
                }
                case TAG_PKESK -> throw unsupported("publicKey", "The file is encrypted to an OpenPGP key, not"
                        + " with a passphrase: export again with a passphrase");
                case TAG_SED -> throw unsupported("noIntegrity", "The file is encrypted without integrity protection"
                        + " (an old OpenPGP format that can be altered unnoticed) and is refused");
                case TAG_SEIPD -> {
                    data = packet;
                    if (packets.hasMore()) {
                        throw damaged("The encrypted file has data after its encrypted data");
                    }
                }
                default -> throw unsupported("notPassphrase", "The file is not an OpenPGP message encrypted with a"
                        + " passphrase (packet type " + packet.tag() + ")");
            }
            if (data != null) {
                break;
            }
        }
        if (keys.isEmpty()) {
            throw unsupported("notPassphrase", "The file is not encrypted with a passphrase");
        }
        if (data == null) {
            throw damaged("The encrypted file has no encrypted data");
        }
        if (data.length() < 1 || data.at(0) != 1 && data.at(0) != 2) {
            throw unsupported("algorithm", "The encrypted file uses a version of OpenPGP encryption this app"
                    + " does not read");
        }
        int dataVersion = data.at(0);
        int argon2 = 0;
        for (Packet key : keys) {
            // RFC 9580: a version 4 SKESK goes with SEIPD version 1, version 6 with version 2; never mixed
            if (key.length() < 3 || key.at(0) != (dataVersion == 1 ? 4 : 6)) {
                throw unsupported("algorithm", "The encrypted file mixes OpenPGP versions of its passphrase packet and"
                        + " its encrypted data");
            }
            if (s2kType(key) == 4 && ++argon2 > 1) {
                throw unsupported("algorithm", "The encrypted file has more than one passphrase packet with Argon2");
            }
        }
        byte[] inner = null;
        try {
            for (Packet key : keys) {
                SessionKey session = sessionKey(key, passphrase);
                if (session == null) {
                    continue;
                }
                try {
                    inner = data.at(0) == 1 ? seipdV1(data, session) : seipdV2(data, session);
                } finally {
                    session.close();
                }
                if (inner != null) {
                    break;
                }
            }
            if (inner == null) {
                throw wrongPassphrase();
            }
            return literal(inner, 0, inner.length, max, true);
        } finally {
            if (inner != null) {
                Arrays.fill(inner, (byte) 0);
            }
        }
    }

    // ------------------------------------------------------------------ armor

    private static boolean isArmored(byte[] file) {
        return startsWith(file, skipWhiteSpace(file, 0), ARMOR_BEGIN);
    }

    /** The binary message of an ASCII-armored one; its CRC-24 is checked if present. */
    static byte[] dearmor(byte[] file) {
        int at = skipWhiteSpace(file, 0) + ARMOR_BEGIN.length();
        at = endOfLine(file, at, true);
        // armor headers ("Key: value") up to an empty line
        while (true) {
            if (at >= file.length) {
                throw damaged("The encrypted file ends in its armor header");
            }
            int lineEnd = lineEnd(file, at);
            boolean blank = true;
            for (int i = at; i < lineEnd; i++) {
                if (file[i] != ' ' && file[i] != '\t' && file[i] != '\r') {
                    blank = false;
                    break;
                }
            }
            at = Math.min(file.length, lineEnd + 1);
            if (blank) {
                break;
            }
        }
        byte[] base64 = new byte[file.length - at];
        int length = 0;
        byte[] checksum = null;
        boolean ended = false;
        while (at < file.length) {
            int lineEnd = lineEnd(file, at);
            int from = at;
            int to = lineEnd;
            while (to > from && (file[to - 1] == '\r' || file[to - 1] == ' ' || file[to - 1] == '\t')) {
                to--;
            }
            at = Math.min(file.length, lineEnd + 1);
            if (startsWith(file, from, ARMOR_END)) {
                ended = true;
                break;
            }
            if (to - from == 5 && file[from] == '=') {
                checksum = Arrays.copyOfRange(file, from + 1, to);
                continue;
            }
            for (int i = from; i < to; i++) {
                byte c = file[i];
                if (c == ' ' || c == '\t') {
                    continue;
                }
                if (!(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/'
                        || c == '=')) {
                    throw damaged("The encrypted file has an invalid character in its armor");
                }
                base64[length++] = c;
            }
        }
        if (!ended) {
            throw damaged("The encrypted file is incomplete (no end of its armor)");
        }
        byte[] binary;
        try {
            binary = Base64.getDecoder().decode(Arrays.copyOf(base64, length));
        } catch (IllegalArgumentException e) {
            throw damaged("The encrypted file has invalid base64 in its armor", e);
        }
        if (checksum != null) {
            byte[] expected;
            try {
                expected = Base64.getDecoder().decode(checksum);
            } catch (IllegalArgumentException e) {
                throw damaged("The encrypted file has an invalid armor checksum", e);
            }
            int crc = crc24(binary);
            if (expected.length != 3 || (expected[0] & 0xff) != (crc >> 16 & 0xff) || (expected[1] & 0xff) != (crc >> 8 & 0xff)
                    || (expected[2] & 0xff) != (crc & 0xff)) {
                throw damaged("The encrypted file is damaged (armor checksum)");
            }
        }
        return binary;
    }

    static int crc24(byte[] data) {
        int crc = 0xB704CE;
        for (byte b : data) {
            crc ^= (b & 0xff) << 16;
            for (int i = 0; i < 8; i++) {
                crc <<= 1;
                if ((crc & 0x1000000) != 0) {
                    crc ^= 0x1864CFB;
                }
            }
        }
        return crc & 0xFFFFFF;
    }

    private static int skipWhiteSpace(byte[] b, int at) {
        if (b.length >= 3 && (b[0] & 0xff) == 0xef && (b[1] & 0xff) == 0xbb && (b[2] & 0xff) == 0xbf && at == 0) {
            at = 3;
        }
        while (at < b.length && (b[at] == ' ' || b[at] == '\t' || b[at] == '\r' || b[at] == '\n')) {
            at++;
        }
        return at;
    }

    private static boolean startsWith(byte[] b, int at, String text) {
        byte[] t = text.getBytes(US_ASCII);
        if (at < 0 || at + t.length > b.length) {
            return false;
        }
        for (int i = 0; i < t.length; i++) {
            if (b[at + i] != t[i]) {
                return false;
            }
        }
        return true;
    }

    private static int lineEnd(byte[] b, int at) {
        int i = at;
        while (i < b.length && b[i] != '\n') {
            i++;
        }
        return i;
    }

    /** After the rest of the current line (white space only, when {@code blankRest}). */
    private static int endOfLine(byte[] b, int at, boolean blankRest) {
        int end = lineEnd(b, at);
        if (blankRest) {
            for (int i = at; i < end; i++) {
                if (b[i] != ' ' && b[i] != '\t' && b[i] != '\r') {
                    throw damaged("The encrypted file has an invalid armor line");
                }
            }
        }
        return Math.min(b.length, end + 1);
    }

    // ------------------------------------------------------------------ packets

    /**
     * A packet's body: a range of the buffer, or an array of its own when it came in partial lengths (wiped by
     * the caller when it holds plaintext).
     */
    private record Packet(int tag, byte[] buffer, int offset, int length, boolean assembled) {
        int at(int i) {
            return buffer[offset + i] & 0xff;
        }

        void wipeIfAssembled() {
            if (assembled) {
                Arrays.fill(buffer, (byte) 0);
            }
        }
    }

    /** Reads packets of a buffer range (RFC 9580 4.2, both header formats, partial lengths for data packets). */
    private static final class Packets {
        private final byte[] b;
        private int at;
        private final int end;

        Packets(byte[] b, int from, int to) {
            this.b = b;
            this.at = from;
            this.end = to;
        }

        boolean hasMore() {
            return at < end;
        }

        private int u8() {
            if (at >= end) {
                throw damaged("The encrypted file is damaged (truncated packet)");
            }
            return b[at++] & 0xff;
        }

        Packet next() {
            int h = u8();
            if ((h & 0x80) == 0) {
                throw damaged("The file is not an OpenPGP message (or is damaged)");
            }
            if ((h & 0x40) == 0) { // legacy format
                int tag = (h >> 2) & 0x0f;
                long length = switch (h & 3) {
                    case 0 -> u8();
                    case 1 -> (long) u8() << 8 | u8();
                    case 2 -> (long) u8() << 24 | (long) u8() << 16 | (long) u8() << 8 | u8();
                    default -> end - at; // indeterminate: to the end
                };
                return range(tag, length);
            }
            int tag = h & 0x3f;
            int first = u8();
            if (first < 224 || first == 255) {
                return range(tag, newLength(first));
            }
            if (tag != TAG_LITERAL && tag != TAG_COMPRESSED && tag != TAG_SED && tag != TAG_SEIPD) {
                throw damaged("The encrypted file is damaged (partial length of packet type " + tag + ")");
            }
            // the body comes in parts: walk their headers once for the total, then copy into one array, so that no
            // growing buffer leaves copies of plaintext behind (an inner packet of decrypted data comes this way)
            int start = at;
            long total = 0;
            int octet = first;
            while (true) {
                boolean partial = octet >= 224 && octet < 255;
                long length = partial ? 1L << (octet & 0x1f) : newLength(octet);
                if (length > end - at) {
                    throw damaged("The encrypted file is damaged (truncated packet)");
                }
                total += length;
                at += (int) length;
                if (!partial) {
                    break;
                }
                octet = u8();
            }
            byte[] assembled = new byte[(int) total];
            at = start;
            int filled = 0;
            octet = first;
            while (true) {
                boolean partial = octet >= 224 && octet < 255;
                int length = (int) (partial ? 1L << (octet & 0x1f) : newLength(octet));
                System.arraycopy(b, at, assembled, filled, length);
                filled += length;
                at += length;
                if (!partial) {
                    break;
                }
                octet = u8();
            }
            return new Packet(tag, assembled, 0, assembled.length, true);
        }

        private long newLength(int first) {
            if (first < 192) {
                return first;
            }
            if (first < 224) {
                return ((long) (first - 192) << 8) + u8() + 192;
            }
            return (long) u8() << 24 | (long) u8() << 16 | (long) u8() << 8 | u8();
        }

        private Packet range(int tag, long length) {
            if (length > end - at) {
                throw damaged("The encrypted file is damaged (truncated packet)");
            }
            Packet packet = new Packet(tag, b, at, (int) length, false);
            at += (int) length;
            return packet;
        }
    }

    /**
     * A larger copy of {@code buffer} (its first {@code length} bytes), the old array wiped: the one way a buffer of
     * plaintext grows here, so that growing leaves no copy behind.
     */
    static byte[] grow(byte[] buffer, int length, int newSize) {
        byte[] bigger = new byte[newSize];
        System.arraycopy(buffer, 0, bigger, 0, length);
        Arrays.fill(buffer, (byte) 0);
        return bigger;
    }

    // ------------------------------------------------------------------ keys

    /** A session key with its algorithm; {@code authenticated} if an AEAD tag already proved the passphrase. */
    private record SessionKey(int algorithm, byte[] key, boolean authenticated) implements AutoCloseable {
        @Override
        public void close() {
            Arrays.fill(key, (byte) 0);
        }
    }

    private static int keyLength(int algorithm) {
        return switch (algorithm) {
            case 7 -> 16;
            case 8 -> 24;
            case 9 -> 32;
            default -> -1;
        };
    }

    private static int requireAes(int algorithm) {
        int length = keyLength(algorithm);
        if (length < 0) {
            throw unsupported("algorithm", "The encrypted file uses a cipher other than AES (algorithm " + algorithm
                    + "), which this app does not read");
        }
        return length;
    }

    /** The session key of a SKESK packet; null if the passphrase does not fit it (as far as the packet can tell). */
    private static SessionKey sessionKey(Packet packet, Secret passphrase) {
        Reader r = new Reader(packet);
        int version = r.u8();
        if (version == 4) {
            int cipher = r.u8();
            int keyLength = requireAes(cipher);
            byte[] kek = s2k(r, passphrase.bytes(), keyLength);
            try {
                if (r.remaining() == 0) {
                    return new SessionKey(cipher, kek.clone(), false);
                }
                byte[] esk = r.bytes(r.remaining());
                byte[] plain = cfb(kek, esk, false);
                try {
                    int algorithm = plain[0] & 0xff;
                    int length = keyLength(algorithm);
                    if (length < 0 || plain.length != 1 + length) {
                        return null; // a wrong passphrase decrypts the session key to noise
                    }
                    return new SessionKey(algorithm, Arrays.copyOfRange(plain, 1, plain.length), false);
                } finally {
                    Arrays.fill(plain, (byte) 0);
                }
            } finally {
                Arrays.fill(kek, (byte) 0);
            }
        }
        if (version == 6) {
            int count = r.u8();
            int start = r.position();
            int cipher = r.u8();
            int aead = r.u8();
            int keyLength = requireAes(cipher);
            int nonceLength = nonceLength(aead);
            int s2kLength = r.u8();
            int s2kStart = r.position();
            byte[] derived = s2k(r, passphrase.bytes(), keyLength);
            byte[] kek = null;
            byte[] key = null;
            try {
                if (r.position() - s2kStart != s2kLength) {
                    throw damaged("The encrypted file is damaged (passphrase packet)");
                }
                byte[] nonce = r.bytes(nonceLength);
                if (r.position() - start != count) { // the count covers cipher, AEAD, S2K length, S2K and IV
                    throw damaged("The encrypted file is damaged (passphrase packet)");
                }
                byte[] sealed = r.bytes(r.remaining());
                if (sealed.length != keyLength + TAG_LENGTH) {
                    throw damaged("The encrypted file is damaged (passphrase packet)");
                }
                byte[] info = {(byte) (0xC0 | TAG_SKESK), 6, (byte) cipher, (byte) aead};
                kek = hkdf(derived, null, info, keyLength);
                try {
                    key = aead(aead, kek, nonce, info, sealed);
                } catch (InvalidCipherTextException e) {
                    return null; // the tag of the session key: a wrong passphrase
                }
                SessionKey session = new SessionKey(cipher, key, true);
                key = null;
                return session;
            } finally {
                Arrays.fill(derived, (byte) 0);
                if (kek != null) {
                    Arrays.fill(kek, (byte) 0);
                }
                if (key != null) {
                    Arrays.fill(key, (byte) 0);
                }
            }
        }
        throw unsupported("algorithm", "The encrypted file uses a passphrase packet of version " + version
                + ", which this app does not read");
    }

    /** Reads the fields of a packet body. */
    private static final class Reader {
        private final Packet packet;
        private int at;

        Reader(Packet packet) {
            this.packet = packet;
        }

        int u8() {
            if (at >= packet.length()) {
                throw damaged("The encrypted file is damaged (short packet)");
            }
            return packet.at(at++);
        }

        byte[] bytes(int n) {
            if (n < 0 || at + n > packet.length()) {
                throw damaged("The encrypted file is damaged (short packet)");
            }
            byte[] out = Arrays.copyOfRange(packet.buffer(), packet.offset() + at, packet.offset() + at + n);
            at += n;
            return out;
        }

        int remaining() {
            return packet.length() - at;
        }

        int position() {
            return at;
        }
    }

    /** The key a string-to-key specifier derives from the passphrase (RFC 9580 3.7). */
    private static byte[] s2k(Reader r, byte[] passphrase, int keyLength) {
        int type = r.u8();
        switch (type) {
            case 1, 3 -> {
                Digest digest = digest(r.u8());
                byte[] salt = r.bytes(8);
                long count = Long.MAX_VALUE;
                if (type == 3) {
                    int c = r.u8();
                    count = (16L + (c & 15)) << ((c >> 4) + 6);
                }
                return iterated(digest, salt, passphrase, type == 3 ? count : 0, keyLength);
            }
            case 4 -> {
                byte[] salt = r.bytes(16);
                int passes = r.u8();
                int parallelism = r.u8();
                int exponent = r.u8();
                // memory is 2^exponent KiB. Tighter than ForeignKdf's bounds: the file chooses the cost, and OpenPGP.js
                // writes 64 MiB, 3 passes, parallelism 4
                if (exponent < 14 || exponent > 18) {
                    throw kdfParameter("argon2Memory", exponent < 10 || exponent > 30 ? -1
                            : 1 << (exponent - 10), 16, MAX_ARGON2_MEMORY_MIB);
                }
                if (passes < 2 || passes > MAX_ARGON2_PASSES) {
                    throw kdfParameter("argon2Iterations", passes, 2, MAX_ARGON2_PASSES);
                }
                if (parallelism < 1 || parallelism > MAX_ARGON2_PARALLELISM) {
                    throw kdfParameter("argon2Parallelism", parallelism, 1, MAX_ARGON2_PARALLELISM);
                }
                return ForeignKdf.argon2id(passphrase, salt, 1 << (exponent - 10), passes, parallelism, keyLength);
            }
            case 0 -> throw unsupported("algorithm", "The encrypted file derives its key without a salt (simple"
                    + " S2K), which is refused");
            default -> throw unsupported("algorithm", "The encrypted file uses a key derivation this app does not"
                    + " read (S2K " + type + ")");
        }
    }

    private static Digest digest(int algorithm) {
        return switch (algorithm) {
            case 2 -> new SHA1Digest();
            case 8 -> new SHA256Digest();
            case 9 -> new SHA384Digest();
            case 10 -> new SHA512Digest();
            case 11 -> new SHA224Digest();
            default -> throw unsupported("algorithm", "The encrypted file uses a hash this app does not read for"
                    + " its key derivation (algorithm " + algorithm + ")");
        };
    }

    /**
     * Salted ({@code count} 0) or iterated and salted S2K: the hash of {@code count} bytes of salt || passphrase
     * repeated (at least once), in as many hash contexts as the key needs, the n-th preloaded with n zero bytes.
     */
    private static byte[] iterated(Digest digest, byte[] salt, byte[] passphrase, long count, int keyLength) {
        byte[] input = new byte[salt.length + passphrase.length];
        System.arraycopy(salt, 0, input, 0, salt.length);
        System.arraycopy(passphrase, 0, input, salt.length, passphrase.length);
        long total = Math.max(count, input.length);
        byte[] key = new byte[keyLength];
        byte[] hash = new byte[digest.getDigestSize()];
        try {
            for (int context = 0, filled = 0; filled < keyLength; context++) {
                digest.reset();
                for (int i = 0; i < context; i++) {
                    digest.update((byte) 0);
                }
                long left = total;
                while (left > 0) {
                    int n = (int) Math.min(left, input.length);
                    digest.update(input, 0, n);
                    left -= n;
                }
                digest.doFinal(hash, 0);
                int n = Math.min(hash.length, keyLength - filled);
                System.arraycopy(hash, 0, key, filled, n);
                filled += n;
            }
            return key;
        } finally {
            Arrays.fill(input, (byte) 0);
            Arrays.fill(hash, (byte) 0);
            digest.reset();
        }
    }

    // ------------------------------------------------------------------ encrypted data

    /** AES in OpenPGP's CFB mode with an all-zero IV, no resynchronisation (SEIPD v1 and the SKESK v4 session key). */
    private static byte[] cfb(byte[] key, byte[] input, boolean encrypt) {
        CFBBlockCipher cipher = (CFBBlockCipher) CFBBlockCipher.newInstance(AESEngine.newInstance(), 128);
        cipher.init(encrypt, new ParametersWithIV(new KeyParameter(key), new byte[16]));
        byte[] out = new byte[input.length];
        cipher.processBytes(input, 0, input.length, out, 0);
        return out;
    }

    /** SEIPD version 1: the inner packets, after the check bytes and the MDC; null if the check bytes do not fit. */
    private static byte[] seipdV1(Packet data, SessionKey session) {
        int ciphertextLength = data.length() - 1;
        if (ciphertextLength < 16 + 2 + 22) {
            throw damaged("The encrypted file is damaged (too short)");
        }
        byte[] ciphertext = Arrays.copyOfRange(data.buffer(), data.offset() + 1, data.offset() + data.length());
        byte[] plain = cfb(session.key(), ciphertext, false);
        try {
            if (plain[14] != plain[16] || plain[15] != plain[17]) {
                if (session.authenticated()) { // the key is proven: the data is damaged
                    throw damaged("The encrypted file is damaged or was altered (its integrity check failed)");
                }
                return null; // the check bytes of the first block: a wrong passphrase
            }
            int mdc = plain.length - 22;
            byte[] hash = new byte[20];
            SHA1Digest sha1 = new SHA1Digest();
            sha1.update(plain, 0, mdc + 2);
            sha1.doFinal(hash, 0);
            boolean header = (plain[mdc] & 0xff) == (0xC0 | TAG_MDC) && plain[mdc + 1] == 0x14;
            boolean match = MessageDigest.isEqual(hash, Arrays.copyOfRange(plain, mdc + 2, plain.length));
            if (!header || !match) {
                throw damaged("The encrypted file is damaged or was altered (its integrity check"
                        + " failed)");
            }
            return Arrays.copyOfRange(plain, 18, mdc);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private static int nonceLength(int aead) {
        return switch (aead) {
            case 1 -> 16; // EAX
            case 2 -> 15; // OCB
            case 3 -> 12; // GCM
            default -> throw unsupported("algorithm", "The encrypted file uses an AEAD mode this app does not read"
                    + " (algorithm " + aead + ")");
        };
    }

    private static byte[] aead(int aead, byte[] key, byte[] nonce, byte[] associated, byte[] sealed)
            throws InvalidCipherTextException {
        AEADBlockCipher cipher = switch (aead) {
            case 1 -> new EAXBlockCipher(AESEngine.newInstance());
            case 2 -> new OCBBlockCipher(AESEngine.newInstance(), AESEngine.newInstance());
            case 3 -> GCMBlockCipher.newInstance(AESEngine.newInstance());
            default -> throw new IllegalStateException("Unknown AEAD mode");
        };
        cipher.init(false, new AEADParameters(new KeyParameter(key), TAG_LENGTH * 8, nonce, associated));
        byte[] out = new byte[cipher.getOutputSize(sealed.length)];
        try {
            int n = cipher.processBytes(sealed, 0, sealed.length, out, 0);
            n += cipher.doFinal(out, n);
            if (n != out.length) {
                byte[] exact = Arrays.copyOf(out, n);
                Arrays.fill(out, (byte) 0);
                return exact;
            }
            return out;
        } catch (InvalidCipherTextException | RuntimeException e) {
            Arrays.fill(out, (byte) 0);
            throw e;
        }
    }

    private static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info, int length) {
        HKDFBytesGenerator generator = new HKDFBytesGenerator(new SHA256Digest());
        generator.init(new HKDFParameters(ikm, salt, info));
        byte[] out = new byte[length];
        generator.generateBytes(out, 0, length);
        return out;
    }

    /**
     * SEIPD version 2 (RFC 9580 5.13.2): chunks sealed with AEAD under a key and IV from HKDF, then a final tag over
     * the total length. Null if the first chunk fails while the session key was not authenticated (a wrong
     * passphrase of a version 4 SKESK).
     */
    private static byte[] seipdV2(Packet data, SessionKey session) {
        Reader r = new Reader(data);
        r.u8(); // version 2
        int cipher = r.u8();
        int aead = r.u8();
        int chunkOctet = r.u8();
        int keyLength = requireAes(cipher);
        if (keyLength != session.key().length) {
            if (!session.authenticated()) {
                return null;
            }
            throw damaged("The encrypted file is damaged (session key length)");
        }
        int nonceLength = nonceLength(aead);
        if (chunkOctet > MAX_CHUNK_OCTET) {
            throw unsupported("algorithm", "The encrypted file has chunks larger than this app reads");
        }
        byte[] salt = r.bytes(32);
        int chunkSize = 1 << (chunkOctet + 6);
        byte[] info = {(byte) (0xC0 | TAG_SEIPD), 2, (byte) cipher, (byte) aead, (byte) chunkOctet};
        byte[] derived = hkdf(session.key(), salt, info, keyLength + nonceLength - 8);
        byte[] key = Arrays.copyOf(derived, keyLength);
        byte[] iv = Arrays.copyOfRange(derived, keyLength, derived.length);
        Arrays.fill(derived, (byte) 0);
        int from = data.offset() + r.position();
        int end = data.offset() + data.length() - TAG_LENGTH;
        if (end < from) {
            throw damaged("The encrypted file is damaged (too short)");
        }
        long chunks = ((long) (end - from) + chunkSize + TAG_LENGTH - 1) / (chunkSize + TAG_LENGTH);
        byte[] plain = new byte[(int) Math.max(0, (end - from) - chunks * TAG_LENGTH)]; // exactly the plaintext
        boolean done = false;
        try {
            long index = 0;
            int total = 0;
            for (int at = from; at < end; index++) {
                int length = Math.min(chunkSize + TAG_LENGTH, end - at);
                if (length <= TAG_LENGTH) {
                    throw damaged("The encrypted file is damaged (chunk)");
                }
                byte[] sealed = Arrays.copyOfRange(data.buffer(), at, at + length);
                byte[] chunk;
                try {
                    chunk = aead(aead, key, nonce(iv, index), info, sealed);
                } catch (InvalidCipherTextException e) {
                    if (index == 0 && !session.authenticated()) {
                        return null;
                    }
                    throw damaged("The encrypted file is damaged or was altered (its integrity"
                            + " check failed)");
                }
                if (total + chunk.length > plain.length) {
                    Arrays.fill(chunk, (byte) 0);
                    throw damaged("The encrypted file is damaged (chunk)");
                }
                System.arraycopy(chunk, 0, plain, total, chunk.length);
                total += chunk.length;
                Arrays.fill(chunk, (byte) 0);
                at += length;
            }
            byte[] finalAd = Arrays.copyOf(info, info.length + 8);
            for (int i = 0; i < 8; i++) {
                finalAd[info.length + i] = (byte) ((long) total >>> (56 - 8 * i)); // a long: 8 octets
            }
            byte[] finalTag = Arrays.copyOfRange(data.buffer(), end, end + TAG_LENGTH);
            try {
                aead(aead, key, nonce(iv, index), finalAd, finalTag);
            } catch (InvalidCipherTextException e) {
                if (index == 0 && !session.authenticated()) {
                    return null;
                }
                throw damaged("The encrypted file is damaged or was altered (its integrity check"
                        + " failed)");
            }
            if (total != plain.length) {
                throw damaged("The encrypted file is damaged (chunk)");
            }
            done = true;
            return plain;
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(iv, (byte) 0);
            if (!done) {
                Arrays.fill(plain, (byte) 0); // nothing of a message that failed a tag is returned
            }
        }
    }

    private static byte[] nonce(byte[] iv, long index) {
        byte[] nonce = Arrays.copyOf(iv, iv.length + 8);
        for (int i = 0; i < 8; i++) {
            nonce[iv.length + i] = (byte) (index >>> (56 - 8 * i));
        }
        return nonce;
    }

    // ------------------------------------------------------------------ plaintext

    /**
     * The content of the one literal data packet in {@code b[from, to)}, which may be inside one compressed packet
     * ({@code outer}); padding packets are ignored, anything else refused.
     */
    private static byte[] literal(byte[] b, int from, int to, int max, boolean outer) {
        Packets packets = new Packets(b, from, to);
        byte[] content = null;
        boolean done = false;
        try {
            while (packets.hasMore()) {
                Packet packet = packets.next();
                try {
                    switch (packet.tag()) {
                        case TAG_PADDING, TAG_MARKER -> {
                        }
                        case TAG_LITERAL -> {
                            if (content != null) {
                                throw damaged("The encrypted file holds more than one message");
                            }
                            content = literalContent(packet, max);
                        }
                        case TAG_COMPRESSED -> {
                            if (!outer || content != null) {
                                throw damaged("The encrypted file is compressed more than once");
                            }
                            byte[] inflated = decompress(packet, max);
                            try {
                                content = literal(inflated, 0, inflated.length, max, false);
                            } finally {
                                Arrays.fill(inflated, (byte) 0);
                            }
                        }
                        default -> throw unsupported("signed", "The encrypted file holds something other than"
                                + " a plain message (packet type " + packet.tag() + "), e.g. a signature, which this"
                                + " app does not read");
                    }
                } finally {
                    packet.wipeIfAssembled();
                }
            }
            if (content == null) {
                throw damaged("The encrypted file holds no data");
            }
            done = true;
            return content;
        } finally {
            if (!done && content != null) {
                Arrays.fill(content, (byte) 0);
            }
        }
    }

    private static byte[] literalContent(Packet packet, int max) {
        Reader r = new Reader(packet);
        r.u8(); // format: binary, text or UTF-8; the content is taken as it is
        int nameLength = r.u8();
        r.bytes(nameLength);
        r.bytes(4); // date
        int length = r.remaining();
        if (length > max) {
            throw tooLarge(max, "The encrypted export is larger than " + max / (1024 * 1024) + " MiB");
        }
        return r.bytes(length);
    }

    /** The body of a compressed packet, inflated; never more than {@code max} plus a literal packet's header. */
    private static byte[] decompress(Packet packet, int max) {
        Reader r = new Reader(packet);
        int algorithm = r.u8();
        if (algorithm == 0) {
            return r.bytes(r.remaining());
        }
        if (algorithm != 1 && algorithm != 2) {
            throw unsupported("algorithm", "The encrypted file is compressed with a method this app does not read"
                    + " (algorithm " + algorithm + ")");
        }
        int limit = max + 64 * 1024; // the literal packet's header around the content
        Inflater inflater = new Inflater(algorithm == 1); // 1: raw deflate, 2: zlib
        byte[] out = new byte[Math.min(limit, Math.max(1024, packet.length() * 4))];
        int length = 0;
        try {
            inflater.setInput(packet.buffer(), packet.offset() + 1, packet.length() - 1);
            while (!inflater.finished()) {
                if (length == out.length) {
                    if (out.length == limit) {
                        throw tooLarge(max, "The encrypted export is larger than " + max / (1024 * 1024)
                                + " MiB");
                    }
                    out = grow(out, length, (int) Math.min(limit, (long) out.length * 2));
                }
                int n = inflater.inflate(out, length, out.length - length);
                if (n == 0 && (inflater.needsInput() || inflater.needsDictionary())) {
                    throw damaged("The encrypted file is damaged (compressed data)");
                }
                length += n;
            }
            if (inflater.getRemaining() != 0) {
                throw damaged("The encrypted file is damaged (data after its compressed data)");
            }
            return Arrays.copyOf(out, length);
        } catch (DataFormatException e) {
            throw damaged("The encrypted file is damaged (compressed data)", e);
        } finally {
            inflater.end();
            Arrays.fill(out, (byte) 0);
        }
    }

    /** {@code EXPORT_DAMAGED}: malformed, truncated, or failing its integrity check. */
    private static InvalidInputException damaged(String message) {
        return damaged(message, null);
    }

    private static InvalidInputException damaged(String message, Throwable cause) {
        return new InvalidInputException(Code.EXPORT_DAMAGED, message, Map.of(), cause);
    }

    /** The S2K type of a SKESK packet (v4: after version and cipher; v6: after count, cipher, AEAD, length). */
    private static int s2kType(Packet key) {
        int at = key.at(0) == 6 ? 5 : 2;
        return at < key.length() ? key.at(at) : -1;
    }

    /** {@code KDF_PARAMETER}: a key derivation setting outside what an encrypted import accepts. */
    private static InvalidInputException kdfParameter(String parameter, int value, int min, int max) {
        return new InvalidInputException(Code.KDF_PARAMETER, parameter + " must be between " + min + " and " + max
                + ", the file has " + value, Map.of("parameter", parameter, "value", value, "min", min, "max", max));
    }

    /** {@code PGP_UNSUPPORTED} with its {@code problem}: a message of a kind this reader refuses. */
    private static InvalidInputException unsupported(String problem, String message) {
        return new InvalidInputException(Code.PGP_UNSUPPORTED, message, Map.of("problem", problem));
    }

    private static InvalidInputException tooLarge(int max, String message) {
        return new InvalidInputException(Code.IMPORT_FILE_TOO_LARGE, message, Map.of("max", max / (1024 * 1024)));
    }
}
