package app.hatchlock.importer;

import app.hatchlock.crypto.ForeignKdf;
import app.hatchlock.message.Code;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.ImportItem;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.StreamCipher;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.ChaCha7539Engine;
import org.bouncycastle.crypto.engines.Salsa20Engine;
import org.bouncycastle.crypto.engines.TwofishEngine;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.GZIPInputStream;

/**
 * The container of a KeePass database in the KDBX 4 format (KeePass 2.35 and later, KeePassXC 2.3 and later), read
 * in the order of docs/concepts/kdbx-import.md 7.1, every length and count checked before anything is allocated:
 * <ol>
 *   <li>signature and version ({@link #header}): major version 4 with any minor; KDBX 3.1 and older and KeePass 1
 *       ({@code .kdb}) are refused with the advice to save the file as KDBX 4;</li>
 *   <li>the outer header: cipher, compression, master seed, IV and the KDF parameters (a VariantDictionary); an unknown
 *       or doubled field, a missing one or an IV that does not fit the cipher refuses the file;</li>
 *   <li>the SHA-256 of the header (no key needed: it catches damage and truncation before the KDF runs);</li>
 *   <li>the KDF ({@link #transform}): Argon2d, Argon2id or AES-KDF, each parameter bounded first
 *       ({@link ForeignKdf#checkKdbxArgon2}, {@link ForeignKdf#checkAesKdf});</li>
 *   <li>the header HMAC ({@link #open}): a mismatch is a wrong password or key file ({@link KdbxImport.WrongKeyException});</li>
 *   <li>every block HMAC, in a first pass over the whole file without output: block index, size, the final empty
 *       block and nothing after it;</li>
 *   <li>only then decryption (AES-256-CBC, ChaCha20 or Twofish-CBC), GZip with a running cap on the inflated size, the
 *       inner header (inner stream and binaries) and the XML ({@link #xml}).</li>
 * </ol>
 * Decrypted data lives only in the reused buffers of this class, which {@link #close()} wipes, as it wipes every key
 * and resets every cipher with a zero key.
 */
final class KdbxFile implements AutoCloseable {

    /** Largest file read (the archive cap of the concept entry-model-2, 11: 32 MiB of attachments plus XML). */
    static final int MAX_FILE_BYTES = 40 * 1024 * 1024;
    static final int MAX_FIELD_BYTES = 64 * 1024;
    static final int MAX_HEADER_BYTES = 256 * 1024;
    static final int MAX_DICTIONARY_ITEMS = 64;
    static final int MAX_DICTIONARY_KEY = 64;
    static final int MAX_DICTIONARY_VALUE = 1024;
    static final int MAX_BLOCK_BYTES = 8 * 1024 * 1024;
    /**
     * Least size of a block of data except the last one (KeePass and KeePassXC write 1 MiB): a file of tiny blocks
     * cannot make the MAC pass do a million HMACs.
     */
    static final int MIN_BLOCK_BYTES = 1024;
    /** Largest payload after inflating, counted while inflating. */
    static final long MAX_INFLATED_BYTES = 256L * 1024 * 1024;
    static final int MAX_BINARIES = 1000;

    private static final int SIGNATURE_1 = 0x9AA2D903;
    private static final int SIGNATURE_2 = 0xB54BFB67;
    /** KeePass 1 ({@code .kdb}). */
    private static final int SIGNATURE_2_KDB = 0xB54BFB65;
    /** A pre-release of KeePass 2. */
    private static final int SIGNATURE_2_PRE = 0xB54BFB66;

    static final byte[] AES_256 = uuid("31c1f2e6bf714350be5805216afc5aff");
    static final byte[] CHACHA20 = uuid("d6038a2b8b6f4cb5a524339a31dbb59a");
    static final byte[] TWOFISH = uuid("ad68f29f576f4bb9a36ad47af965346c");
    static final byte[] ARGON2D = uuid("ef636ddf8c29444b91f7a9a403e30a0c");
    static final byte[] ARGON2ID = uuid("9e298b1956db4773b23dfc3ec6f0a1e6");
    /** AES-KDF as KeePass writes it in KDBX 3.1 and 4, and as KeePassXC writes it in KDBX 4. */
    static final byte[] AES_KDF = uuid("c9d9f39a628a4460bf740d08c18a4fea");
    static final byte[] AES_KDF_4 = uuid("7c02bb8279a74ac0927d114a00648238");

    /** Inner stream ids. */
    static final int SALSA20 = 2;
    static final int CHACHA20_STREAM = 3;
    private static final byte[] SALSA20_NONCE = {(byte) 0xE8, 0x30, 0x09, 0x4B, (byte) 0x97, 0x20, 0x5D, 0x2A};

    private static final int CHUNK = 64 * 1024;

    enum Cipher { AES, CHACHA20, TWOFISH }

    /**
     * The KDF of the file.
     *
     * @param kind    {@code argon2d}, {@code argon2id} or {@code aes}
     * @param salt    S (Argon2: the salt; AES-KDF: the seed); no secret
     * @param memory  Argon2 M in bytes
     * @param passes  Argon2 I or AES-KDF R
     */
    record Kdf(String kind, byte[] salt, long memory, long passes, long parallelism, long version) {
        /** The time the KDF is expected to take, in milliseconds. */
        long estimateMillis() {
            return kind.equals("aes") ? ForeignKdf.estimateAesKdfMillis(passes)
                    : ForeignKdf.estimateArgon2Millis(memory, passes);
        }
    }

    /** The outer header: {@code length} bytes from the start, followed by its SHA-256 and its HMAC. */
    record Header(int minor, Cipher cipher, boolean gzip, byte[] seed, byte[] iv, Kdf kdf, int length) {
    }

    /** One binary of the inner header (an attachment's content, null in a preview), or why it is left out. */
    record Binary(byte[] content, String leftOut, long size) {
    }

    private final byte[] file;
    private final Header header;
    private final StreamCipher outer;
    private final CBCBlockCipher cbc;
    private final byte[] macKey;
    private final long ciphertextLength;
    private StreamCipher inner;
    private final List<Binary> binaries = new ArrayList<>();
    private Payload payload;
    /** Bouncy Castle's copies of the keys ({@link KeyParameter#getKey()} is its own array): wiped on close */
    private final List<KeyParameter> keys = new ArrayList<>();
    /** the keystream of protected values that are not kept */
    private final byte[] scratch = new byte[4096];
    private InputStream stream;

    private KdbxFile(byte[] file, Header header, byte[] encryptionKey, byte[] macKey, long ciphertextLength) {
        this.file = file;
        this.header = header;
        this.macKey = macKey;
        this.ciphertextLength = ciphertextLength;
        if (header.cipher() == Cipher.CHACHA20) {
            outer = new ChaCha7539Engine();
            KeyParameter key = keep(new KeyParameter(encryptionKey));
            outer.init(false, new ParametersWithIV(key, header.iv()));
            cbc = null;
        } else {
            BlockCipher engine = header.cipher() == Cipher.AES ? AESEngine.newInstance() : new TwofishEngine();
            cbc = (CBCBlockCipher) CBCBlockCipher.newInstance(engine);
            KeyParameter key = keep(new KeyParameter(encryptionKey));
            cbc.init(false, new ParametersWithIV(key, header.iv()));
            outer = null;
        }
    }

    // ------------------------------------------------------------------ recognising

    /** Whether the file starts with the signature of a KeePass database (KDBX of any version, or KeePass 1). */
    static boolean looksLikeKeePass(byte[] file) {
        if (file.length < 8 || u32(file, 0) != SIGNATURE_1) {
            return false;
        }
        int second = u32(file, 4);
        return second == SIGNATURE_2 || second == SIGNATURE_2_KDB || second == SIGNATURE_2_PRE;
    }

    // ------------------------------------------------------------------ the outer header

    /**
     * Reads and checks the outer header and its SHA-256 (7.1 steps 2 to 4).
     *
     * @throws InvalidInputException {@code KDBX_UNSUPPORTED} for another version, cipher, KDF or compression,
     *                               {@code KDBX_INVALID} for a malformed or damaged header, {@code KDF_PARAMETER} for
     *                               a KDF parameter out of bounds
     */
    static Header header(byte[] file) {
        if (!looksLikeKeePass(file)) {
            throw invalid("header", "This is not a KeePass database");
        }
        int second = u32(file, 4);
        if (second == SIGNATURE_2_KDB) {
            throw unsupported("kdb", "This is a KeePass 1 database (.kdb). Open it in KeePassXC or KeePass 2, save it"
                    + " as KDBX 4 and import that file.");
        }
        if (second == SIGNATURE_2_PRE || file.length < 12) {
            throw unsupported("kdbx3", "This KeePass database has an old format. Open it in KeePassXC or KeePass, save"
                    + " it as KDBX 4 (Database settings, Encryption) and import it again.");
        }
        int minor = u16(file, 8);
        int major = u16(file, 10);
        if (major < 4) {
            throw unsupported("kdbx3", "This KeePass database has the format KDBX " + major + "." + minor + ". Open it"
                    + " in KeePassXC or KeePass, save it as KDBX 4 (Database settings, Encryption) and import it again.");
        }
        if (major > 4) {
            throw unsupported("newer", "This KeePass database has the format KDBX " + major + ", newer than"
                    + " Hatchlock reads (KDBX 4).");
        }
        int at = 12;
        Set<Integer> seen = new HashSet<>();
        Cipher cipher = null;
        Integer compression = null;
        byte[] seed = null;
        byte[] iv = null;
        Kdf kdf = null;
        while (true) {
            if (file.length - at < 5) {
                throw invalid("damaged", "The KeePass database is incomplete (its header ends early)");
            }
            int id = file[at] & 0xFF;
            long length = u32(file, at + 1) & 0xFFFFFFFFL;
            at += 5;
            if (length > MAX_FIELD_BYTES) {
                throw invalid("header", "A header field of the KeePass database is too long");
            }
            if (length > file.length - at) {
                throw invalid("damaged", "The KeePass database is incomplete (its header ends early)");
            }
            int n = (int) length;
            if (at + n > MAX_HEADER_BYTES) {
                throw invalid("header", "The header of the KeePass database is too long");
            }
            if (!seen.add(id)) {
                throw invalid("header", "The KeePass database has a header field twice");
            }
            switch (id) {
                case 0 -> {
                    // end of the header; its data is not read
                }
                case 2 -> cipher = cipher(file, at, n);
                case 3 -> {
                    if (n != 4) {
                        throw invalid("header", "The compression field of the KeePass database is malformed");
                    }
                    compression = u32(file, at);
                    if (compression != 0 && compression != 1) {
                        throw unsupported("compression", "The KeePass database uses a compression Hatchlock does"
                                + " not read");
                    }
                }
                case 4 -> {
                    if (n != 32) {
                        throw invalid("header", "The master seed of the KeePass database is malformed");
                    }
                    seed = Arrays.copyOfRange(file, at, at + n);
                }
                case 7 -> iv = Arrays.copyOfRange(file, at, at + n);
                case 11 -> kdf = kdf(file, at, n);
                case 12 -> dictionary(file, at, n); // public custom data: checked, not kept
                default -> throw invalid("header", "The KeePass database has a header field Hatchlock does not"
                        + " know (" + id + ")");
            }
            at += n;
            if (id == 0) {
                break;
            }
        }
        if (cipher == null || compression == null || seed == null || iv == null || kdf == null) {
            throw invalid("header", "The header of the KeePass database lacks a field");
        }
        if (iv.length != (cipher == Cipher.CHACHA20 ? 12 : 16)) {
            throw invalid("header", "The IV of the KeePass database does not fit its cipher");
        }
        if (file.length - at < 64) {
            throw invalid("damaged", "The KeePass database is incomplete (its header ends early)");
        }
        byte[] hash = KeePassKey.sha256(file, 0, at);
        boolean intact = MessageDigest.isEqual(hash, Arrays.copyOfRange(file, at, at + 32));
        if (!intact) {
            throw invalid("damaged", "The header of the KeePass database is damaged (its checksum does not match)");
        }
        return new Header(minor, cipher, compression == 1, seed, iv, kdf, at);
    }

    private static Cipher cipher(byte[] file, int at, int n) {
        if (n != 16) {
            throw invalid("header", "The cipher field of the KeePass database is malformed");
        }
        byte[] id = Arrays.copyOfRange(file, at, at + 16);
        if (Arrays.equals(id, AES_256)) {
            return Cipher.AES;
        }
        if (Arrays.equals(id, CHACHA20)) {
            return Cipher.CHACHA20;
        }
        if (Arrays.equals(id, TWOFISH)) {
            return Cipher.TWOFISH;
        }
        throw unsupported("cipher", "The KeePass database uses a cipher Hatchlock does not read (it reads AES-256,"
                + " ChaCha20 and Twofish)");
    }

    private static Kdf kdf(byte[] file, int at, int n) {
        Map<String, Object> d = dictionary(file, at, n);
        if (!(d.get("$UUID") instanceof byte[] id) || id.length != 16) {
            throw invalid("header", "The key derivation of the KeePass database has no id");
        }
        if (Arrays.equals(id, AES_KDF) || Arrays.equals(id, AES_KDF_4)) {
            if (!(d.get("S") instanceof byte[] seed) || !(d.get("R") instanceof Long rounds)) {
                throw invalid("header", "The AES-KDF parameters of the KeePass database are incomplete");
            }
            ForeignKdf.checkAesKdf(rounds, seed.length);
            return new Kdf("aes", seed, 0, rounds, 0, 0);
        }
        boolean argon2d = Arrays.equals(id, ARGON2D);
        if (!argon2d && !Arrays.equals(id, ARGON2ID)) {
            throw unsupported("kdf", "The KeePass database uses a key derivation Hatchlock does not read (it reads"
                    + " Argon2d, Argon2id and AES-KDF)");
        }
        if (d.containsKey("K") || d.containsKey("A")) {
            throw unsupported("kdf", "The Argon2 parameters of the KeePass database have a secret key or associated"
                    + " data, which neither KeePass nor KeePassXC writes");
        }
        if (!(d.get("S") instanceof byte[] salt) || !(d.get("M") instanceof Long memory)
                || !(d.get("I") instanceof Long passes) || !(d.get("P") instanceof Long parallelism)
                || !(d.get("V") instanceof Long version)) {
            throw invalid("header", "The Argon2 parameters of the KeePass database are incomplete");
        }
        ForeignKdf.checkKdbxArgon2(memory, passes, parallelism, version, salt.length);
        return new Kdf(argon2d ? "argon2d" : "argon2id", salt, memory, passes, parallelism, version);
    }

    /**
     * A VariantDictionary (version 1.x): numbers as {@link Long} (UInt32, UInt64, Int32, Int64), booleans, strings
     * (as {@link String}) and byte arrays. Unsigned 64-bit values above 2^63 − 1 become negative and fail every bound.
     */
    static Map<String, Object> dictionary(byte[] file, int from, int length) {
        int end = from + length;
        if (length < 2 || (file[from + 1] & 0xFF) != 0x01) {
            throw invalid("header", "A parameter list of the KeePass database has an unknown version");
        }
        int at = from + 2;
        Map<String, Object> items = new java.util.HashMap<>();
        while (true) {
            if (at >= end) {
                throw invalid("header", "A parameter list of the KeePass database is malformed");
            }
            int type = file[at++] & 0xFF;
            if (type == 0) {
                break;
            }
            if (items.size() == MAX_DICTIONARY_ITEMS) {
                throw invalid("header", "A parameter list of the KeePass database has too many items");
            }
            if (end - at < 4) {
                throw invalid("header", "A parameter list of the KeePass database is malformed");
            }
            int keyLength = u32(file, at);
            at += 4;
            if (keyLength < 1 || keyLength > MAX_DICTIONARY_KEY || keyLength > end - at) {
                throw invalid("header", "A parameter list of the KeePass database is malformed");
            }
            String key = new String(file, at, keyLength, java.nio.charset.StandardCharsets.UTF_8);
            at += keyLength;
            if (end - at < 4) {
                throw invalid("header", "A parameter list of the KeePass database is malformed");
            }
            int valueLength = u32(file, at);
            at += 4;
            if (valueLength < 0 || valueLength > MAX_DICTIONARY_VALUE || valueLength > end - at) {
                throw invalid("header", "A parameter list of the KeePass database is malformed");
            }
            int expected = switch (type) { // checked before the value is read: it may be the end of the file
                case 0x04, 0x0C -> 4;
                case 0x05, 0x0D -> 8;
                case 0x08 -> 1;
                default -> valueLength;
            };
            if (valueLength != expected) {
                throw invalid("header", "A parameter list of the KeePass database is malformed");
            }
            Object value = switch (type) {
                case 0x04 -> u32(file, at) & 0xFFFFFFFFL;
                case 0x0C -> (long) u32(file, at);
                case 0x05, 0x0D -> u64(file, at);
                case 0x08 -> file[at] != 0;
                case 0x18 -> new String(file, at, valueLength, java.nio.charset.StandardCharsets.UTF_8);
                case 0x42 -> Arrays.copyOfRange(file, at, at + valueLength);
                default -> throw invalid("header", "A parameter list of the KeePass database has an unknown type");
            };
            at += valueLength;
            if (items.put(key, value) != null) {
                throw invalid("header", "A parameter list of the KeePass database has a key twice");
            }
        }
        if (at != end) {
            throw invalid("header", "A parameter list of the KeePass database has data after its end");
        }
        return items;
    }

    // ------------------------------------------------------------------ the key

    /**
     * The KDF (7.1 step 5) of the composite key, every parameter checked again before it runs.
     *
     * @param composite not modified; the caller wipes it
     * @return {@code T}, 32 bytes; the caller wipes them
     * @throws ForeignKdf.Cancelled if {@code progress} was cancelled (Argon2: after it finished; its result is wiped)
     */
    static byte[] transform(Header header, byte[] composite, ImportProgress progress) {
        Kdf kdf = header.kdf();
        progress.key(kdf.estimateMillis());
        byte[] key = switch (kdf.kind()) {
            case "aes" -> ForeignKdf.aesKdf(composite, kdf.salt(), kdf.passes(), progress::cancelled);
            default -> ForeignKdf.kdbxArgon2(kdf.kind().equals("argon2id"), composite, kdf.salt(), kdf.memory(),
                    kdf.passes(), kdf.parallelism(), kdf.version(), progress::cancelled);
        };
        if (progress.cancelled()) {
            Arrays.fill(key, (byte) 0); // Bouncy Castle's Argon2 cannot be stopped: its result is never used
            throw new ForeignKdf.Cancelled();
        }
        return key;
    }

    /**
     * Checks the header HMAC, then every block HMAC (7.1 steps 6 and 7), and prepares the decryption.
     *
     * @param transformed {@code T}; not modified, the caller wipes it
     * @return the file, ready to decrypt; the caller closes it
     * @throws KdbxImport.WrongKeyException     if the header HMAC does not match
     * @throws InvalidInputException {@code KDBX_INVALID} for a block that is altered, missing or out of bounds
     */
    static KdbxFile open(byte[] file, Header header, byte[] transformed) {
        byte[] encryptionKey = null;
        byte[] macKey = macKey(header.seed(), transformed);
        boolean done = false;
        try {
            byte[] mac = headerMac(macKey, file, header.length());
            boolean match = MessageDigest.isEqual(mac, Arrays.copyOfRange(file, header.length() + 32,
                    header.length() + 64));
            if (!match) {
                throw new KdbxImport.WrongKeyException();
            }
            long ciphertext = verifyBlocks(file, header.length() + 64, macKey);
            if (header.cipher() != Cipher.CHACHA20 && (ciphertext == 0 || ciphertext % 16 != 0)) {
                throw invalid("payload", "The content of the KeePass database is malformed");
            }
            encryptionKey = encryptionKey(header.seed(), transformed);
            KdbxFile opened = new KdbxFile(file, header, encryptionKey, macKey, ciphertext);
            done = true;
            return opened;
        } finally {
            if (encryptionKey != null) {
                Arrays.fill(encryptionKey, (byte) 0);
            }
            if (!done) {
                Arrays.fill(macKey, (byte) 0);
            }
        }
    }

    /** K_enc = SHA-256(master seed ‖ T); the caller wipes it. */
    static byte[] encryptionKey(byte[] seed, byte[] transformed) {
        byte[] key = new byte[32];
        SHA256Digest sha256 = new SHA256Digest();
        sha256.update(seed, 0, seed.length);
        sha256.update(transformed, 0, transformed.length);
        sha256.doFinal(key, 0);
        return key;
    }

    /** K_hmac = SHA-512(master seed ‖ T ‖ 0x01); the caller wipes it. */
    static byte[] macKey(byte[] seed, byte[] transformed) {
        byte[] key = new byte[64];
        SHA512Digest sha512 = new SHA512Digest();
        sha512.update(seed, 0, seed.length);
        sha512.update(transformed, 0, transformed.length);
        sha512.update((byte) 1);
        sha512.doFinal(key, 0);
        return key;
    }

    /**
     * Verifies every block from {@code from}: {@code HMAC ‖ u32 size ‖ data}, the index in the MAC, sizes within
     * bounds, the final empty block followed by nothing.
     *
     * @return the bytes of ciphertext
     */
    private static long verifyBlocks(byte[] file, int from, byte[] macKey) {
        int at = from;
        long total = 0;
        boolean shortBlock = false;
        SHA512Digest sha512 = new SHA512Digest(); // one digest, one index buffer: nothing allocated per block
        byte[] index64 = new byte[8];
        byte[] blockKey = new byte[64];
        byte[] mac = new byte[32];
        try (app.hatchlock.crypto.Hmac hmac = new app.hatchlock.crypto.Hmac(new SHA256Digest(), new byte[64])) {
            for (long index = 0; ; index++) {
                if (file.length - at < 36) {
                    throw invalid("damaged", "The KeePass database is incomplete (a block is missing or cut off)");
                }
                long size = u32(file, at + 32) & 0xFFFFFFFFL;
                if (size > MAX_BLOCK_BYTES) {
                    throw invalid("damaged", "A block of the KeePass database is larger than any KeePass writes");
                }
                if (size > file.length - at - 36) {
                    throw invalid("damaged", "The KeePass database is incomplete (a block is cut off)");
                }
                if (shortBlock && size != 0) {
                    throw invalid("damaged", "A block of the KeePass database is smaller than any KeePass writes");
                }
                for (int i = 0; i < 8; i++) {
                    index64[i] = (byte) (index >>> (8 * i));
                }
                sha512.update(index64, 0, 8);
                sha512.update(macKey, 0, 64);
                sha512.doFinal(blockKey, 0);
                hmac.rekey(blockKey);
                hmac.update(index64);
                hmac.update(file, at + 32, 4 + (int) size);
                hmac.doFinal(mac);
                int difference = 0; // constant time, in place
                for (int i = 0; i < 32; i++) {
                    difference |= mac[i] ^ file[at + i];
                }
                if (difference != 0) {
                    throw invalid("damaged", "The KeePass database is damaged or was altered (a block does not"
                            + " match its checksum)");
                }
                at += 36 + (int) size;
                if (size == 0) {
                    if (at != file.length) {
                        throw invalid("damaged", "The KeePass database has data after its end");
                    }
                    return total;
                }
                shortBlock = size < MIN_BLOCK_BYTES; // only the last block of data may be short
                total += size;
            }
        } finally {
            Arrays.fill(blockKey, (byte) 0);
            Arrays.fill(index64, (byte) 0);
            sha512.reset();
        }
    }

    /** HMAC-SHA-256 of the header's {@code length} bytes under the key of the block index 2^64 − 1. */
    private static byte[] headerMac(byte[] macKey, byte[] file, int length) {
        byte[] blockKey = new byte[64];
        try (app.hatchlock.crypto.Hmac hmac = new app.hatchlock.crypto.Hmac(new SHA256Digest(), new byte[64])) {
            blockKey(macKey, -1L, blockKey);
            hmac.rekey(blockKey);
            hmac.update(file, 0, length);
            return hmac.doFinal();
        } finally {
            Arrays.fill(blockKey, (byte) 0);
        }
    }

    /** The HMAC key of block {@code index} (2^64 − 1: the header): SHA-512(u64 index ‖ K_hmac). */
    static void blockKey(byte[] macKey, long index, byte[] out) {
        SHA512Digest sha512 = new SHA512Digest();
        sha512.update(le64(index), 0, 8);
        sha512.update(macKey, 0, 64);
        sha512.doFinal(out, 0);
    }

    // ------------------------------------------------------------------ the payload

    /**
     * Decrypts and inflates the payload and reads the inner header: the inner stream and the binaries. A binary larger
     * than an attachment may be, or beyond {@code attachmentRoom}, is read past and not kept.
     *
     * @param keepBinaries false for a preview: every binary is read past, its size counted as if it were kept
     * @return the XML that follows; read it before {@link #close()}
     */
    InputStream xml(long attachmentRoom, boolean keepBinaries, ImportProgress progress) {
        payload = new Payload();
        InputStream plain = header.gzip() ? gzip(payload) : payload;
        stream = new Capped(plain);
        try {
            innerHeader(attachmentRoom, keepBinaries, progress);
        } catch (IOException e) {
            throw invalid("payload", "The content of the KeePass database is malformed");
        }
        return stream;
    }

    /** The binaries of the inner header, in their order (the {@code Ref} of an attachment is the index). */
    List<Binary> binaries() {
        return binaries;
    }

    /**
     * XORs {@code length} bytes of a protected value with the inner stream, in place (the stream advances in the
     * document order of the protected values).
     */
    void unprotect(byte[] data, int length) {
        inner.processBytes(data, 0, length, data, 0);
    }

    /** Advances the inner stream by {@code length} bytes (a protected value that is not kept). */
    void skipProtected(long length) {
        for (long left = length; left > 0; ) {
            int n = (int) Math.min(left, scratch.length);
            inner.processBytes(scratch, 0, n, scratch, 0);
            left -= n;
        }
        Arrays.fill(scratch, (byte) 0);
    }

    private void innerHeader(long attachmentRoom, boolean keepBinaries, ImportProgress progress) throws IOException {
        byte[] fieldHead = new byte[5];
        int streamId = -1;
        byte[] streamKey = null;
        long kept = 0;
        try {
            while (true) {
                readFully(stream, fieldHead, 5);
                int id = fieldHead[0] & 0xFF;
                long length = u32(fieldHead, 1) & 0xFFFFFFFFL;
                if (length > Integer.MAX_VALUE - 16) {
                    throw invalid("payload", "A field of the inner header of the KeePass database is too long");
                }
                switch (id) {
                    case 0 -> skip(stream, length);
                    case 1 -> {
                        if (length != 4 || streamId != -1) {
                            throw invalid("payload", "The inner header of the KeePass database is malformed");
                        }
                        byte[] value = new byte[4];
                        readFully(stream, value, 4);
                        streamId = u32(value, 0);
                    }
                    case 2 -> {
                        if (length < 32 || length > 64 || streamKey != null) {
                            throw invalid("payload", "The inner header of the KeePass database is malformed");
                        }
                        streamKey = new byte[(int) length];
                        readFully(stream, streamKey, (int) length);
                    }
                    case 3 -> {
                        if (length < 1) {
                            throw invalid("payload", "A binary of the KeePass database is malformed");
                        }
                        if (binaries.size() == MAX_BINARIES) {
                            throw new InvalidInputException(Code.KDBX_INVALID, "The KeePass database has more than "
                                    + MAX_BINARIES + " attachments", Map.of("problem", "limit", "max", MAX_BINARIES));
                        }
                        skip(stream, 1); // the flag "protected in memory": no meaning here
                        long size = length - 1;
                        if (size > ImportItem.MAX_ATTACHMENT_BYTES) {
                            skip(stream, size);
                            binaries.add(new Binary(null, "tooLarge", size));
                        } else if (kept + size > attachmentRoom) {
                            skip(stream, size);
                            binaries.add(new Binary(null, "vaultFull", size));
                        } else if (!keepBinaries) {
                            skip(stream, size);
                            binaries.add(new Binary(null, null, size));
                            kept += size;
                        } else {
                            HeapCheck.require(size);
                            byte[] content = new byte[(int) size];
                            readFully(stream, content, (int) size);
                            binaries.add(new Binary(content, null, size));
                            kept += size;
                        }
                        progress.check();
                    }
                    default -> throw invalid("payload", "The inner header of the KeePass database has a field"
                            + " Hatchlock does not know");
                }
                if (id == 0) {
                    break;
                }
            }
            if (streamKey == null || streamId == -1) {
                throw invalid("payload", "The inner header of the KeePass database lacks its stream key");
            }
            inner = innerStream(streamId, streamKey, keys);
        } finally {
            if (streamKey != null) {
                Arrays.fill(streamKey, (byte) 0);
            }
        }
    }

    private KeyParameter keep(KeyParameter key) {
        keys.add(key);
        return key;
    }

    static StreamCipher innerStream(int id, byte[] key) {
        List<KeyParameter> copies = new ArrayList<>();
        try {
            return innerStream(id, key, copies);
        } finally {
            copies.forEach(copy -> Arrays.fill(copy.getKey(), (byte) 0));
        }
    }

    /** The inner stream; the copies of its key Bouncy Castle keeps go into {@code keys}, for the caller to wipe. */
    static StreamCipher innerStream(int id, byte[] key, List<KeyParameter> keys) {
        if (id == CHACHA20_STREAM) {
            if (key.length != 64) {
                throw invalid("payload", "The inner stream key of the KeePass database has the wrong length");
            }
            byte[] hash = new byte[64];
            SHA512Digest sha512 = new SHA512Digest();
            sha512.update(key, 0, key.length);
            sha512.doFinal(hash, 0);
            try {
                ChaCha7539Engine engine = new ChaCha7539Engine();
                KeyParameter parameter = new KeyParameter(hash, 0, 32);
                keys.add(parameter);
                engine.init(true, new ParametersWithIV(parameter, Arrays.copyOfRange(hash, 32, 44)));
                return engine;
            } finally {
                Arrays.fill(hash, (byte) 0);
            }
        }
        if (id == SALSA20) {
            byte[] hash = KeePassKey.sha256(key, 0, key.length);
            try {
                Salsa20Engine engine = new Salsa20Engine();
                KeyParameter parameter = new KeyParameter(hash);
                keys.add(parameter);
                engine.init(true, new ParametersWithIV(parameter, SALSA20_NONCE));
                return engine;
            } finally {
                Arrays.fill(hash, (byte) 0);
            }
        }
        throw unsupported("innerStream", "The KeePass database protects its values with a method Hatchlock does not"
                + " read (it reads ChaCha20 and Salsa20)");
    }

    /** GZip with its buffer wiped on close ({@link WipingGzip}). */
    private static InputStream gzip(InputStream in) {
        try {
            return new WipingGzip(in);
        } catch (IOException e) {
            throw invalid("payload", "The compressed content of the KeePass database is malformed");
        }
    }

    /** Wipes the buffers, the keys and the cipher states, and the binaries no attachment took. */
    @Override
    public void close() {
        Arrays.fill(macKey, (byte) 0);
        if (payload != null) {
            payload.wipe();
        }
        if (stream != null) {
            try {
                stream.close();
            } catch (IOException ignored) {
                // nothing more to wipe
            }
        }
        if (outer != null) {
            outer.init(false, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[12]));
        }
        if (cbc != null) {
            cbc.init(false, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[16]));
        }
        if (inner instanceof ChaCha7539Engine chacha) {
            chacha.init(true, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[12]));
        } else if (inner instanceof Salsa20Engine salsa) {
            salsa.init(true, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[8]));
        }
        keys.forEach(key -> Arrays.fill(key.getKey(), (byte) 0));
        for (Binary binary : binaries) {
            if (binary.content() != null) {
                Arrays.fill(binary.content(), (byte) 0);
            }
        }
    }

    /** The decrypted ciphertext of the blocks, verified before ({@link #open}), in chunks of a reused buffer. */
    private final class Payload extends InputStream {
        private final byte[] in = new byte[CHUNK];
        private final byte[] out = new byte[CHUNK];
        private int outAt;
        private int outEnd;
        private long left = ciphertextLength;
        /** the next block's header, and the data left of the current block */
        private int blockAt = header.length() + 64;
        private int dataAt;
        private int dataLeft;

        @Override
        public int read() throws IOException {
            if (outAt == outEnd && !fill()) {
                return -1;
            }
            return out[outAt++] & 0xFF;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) {
                return 0;
            }
            if (outAt == outEnd && !fill()) {
                return -1;
            }
            int n = Math.min(len, outEnd - outAt);
            System.arraycopy(out, outAt, b, off, n);
            outAt += n;
            return n;
        }

        private boolean fill() {
            while (left > 0) {
                int n = (int) Math.min(CHUNK, left);
                for (int got = 0; got < n; ) {
                    if (dataLeft == 0) {
                        dataLeft = u32(file, blockAt + 32);
                        dataAt = blockAt + 36;
                        blockAt = dataAt + dataLeft;
                        continue;
                    }
                    int take = Math.min(n - got, dataLeft);
                    System.arraycopy(file, dataAt, in, got, take);
                    got += take;
                    dataAt += take;
                    dataLeft -= take;
                }
                left -= n;
                outAt = 0;
                if (outer != null) {
                    outer.processBytes(in, 0, n, out, 0);
                    outEnd = n;
                } else {
                    for (int i = 0; i < n; i += 16) {
                        cbc.processBlock(in, i, out, i);
                    }
                    outEnd = n;
                    if (left == 0) {
                        int pad = out[n - 1] & 0xFF;
                        boolean ok = pad >= 1 && pad <= 16;
                        for (int i = 0; ok && i < pad; i++) {
                            ok = out[n - 1 - i] == (byte) pad;
                        }
                        if (!ok) {
                            throw invalid("payload", "The content of the KeePass database is malformed (padding)");
                        }
                        outEnd = n - pad;
                    }
                }
                if (outEnd > 0) {
                    return true;
                }
            }
            return false;
        }

        void wipe() {
            Arrays.fill(in, (byte) 0);
            Arrays.fill(out, (byte) 0);
        }
    }

    /**
     * {@link GZIPInputStream} of one member, whose buffer of compressed bytes is wiped on close. The JDK reads the
     * next member by calling {@link #read(byte[], int, int)} from within itself, once more on the stack for every
     * empty member, so a file of many would end in a {@link StackOverflowError}. KeePass and KeePassXC write one
     * member: that call, a second member, refuses the file.
     */
    private static final class WipingGzip extends GZIPInputStream {
        private boolean reading;

        WipingGzip(InputStream in) throws IOException {
            super(in, 8192);
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (reading) {
                throw new java.util.zip.ZipException("More than one GZIP member");
            }
            reading = true;
            try {
                return super.read(b, off, len);
            } finally {
                reading = false;
            }
        }

        @Override
        public void close() throws IOException {
            Arrays.fill(buf, (byte) 0);
            super.close();
        }
    }

    /** The inflated payload, at most {@link #MAX_INFLATED_BYTES}; damaged compressed data refuses the file. */
    private static final class Capped extends InputStream {
        private final InputStream in;
        private long count;

        Capped(InputStream in) {
            this.in = in;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n < 0 ? -1 : one[0] & 0xFF;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int n;
            try {
                n = in.read(b, off, (int) Math.min(len, MAX_INFLATED_BYTES + 1 - count));
            } catch (java.util.zip.ZipException | java.io.EOFException e) {
                throw invalid("payload", "The compressed content of the KeePass database is malformed");
            }
            if (n > 0) {
                count += n;
                if (count > MAX_INFLATED_BYTES) {
                    throw new InvalidInputException(Code.KDBX_INVALID, "The content of the KeePass database is larger"
                            + " than " + (MAX_INFLATED_BYTES >> 20) + " MiB", Map.of("problem", "tooLarge",
                            "max", MAX_INFLATED_BYTES >> 20));
                }
            }
            return n;
        }

        @Override
        public void close() throws IOException {
            in.close();
        }
    }

    // ------------------------------------------------------------------ errors and helpers

    static InvalidInputException invalid(String problem, String message) {
        return new InvalidInputException(Code.KDBX_INVALID, message, Map.of("problem", problem));
    }

    static InvalidInputException unsupported(String problem, String message) {
        return new InvalidInputException(Code.KDBX_UNSUPPORTED, message, Map.of("problem", problem));
    }

    private static void readFully(InputStream in, byte[] into, int length) throws IOException {
        for (int got = 0; got < length; ) {
            int n = in.read(into, got, length - got);
            if (n < 0) {
                throw invalid("payload", "The content of the KeePass database ends early");
            }
            got += n;
        }
    }

    private static void skip(InputStream in, long length) throws IOException {
        byte[] scratch = new byte[(int) Math.min(Math.max(length, 1), 8192)];
        try {
            for (long left = length; left > 0; ) {
                int n = in.read(scratch, 0, (int) Math.min(left, scratch.length));
                if (n < 0) {
                    throw invalid("payload", "The content of the KeePass database ends early");
                }
                left -= n;
            }
        } finally {
            Arrays.fill(scratch, (byte) 0);
        }
    }

    static int u16(byte[] b, int at) {
        return (b[at] & 0xFF) | (b[at + 1] & 0xFF) << 8;
    }

    static int u32(byte[] b, int at) {
        return (b[at] & 0xFF) | (b[at + 1] & 0xFF) << 8 | (b[at + 2] & 0xFF) << 16 | (b[at + 3] & 0xFF) << 24;
    }

    static long u64(byte[] b, int at) {
        return (u32(b, at) & 0xFFFFFFFFL) | (long) u32(b, at + 4) << 32;
    }

    static byte[] le64(long value) {
        byte[] out = new byte[8];
        for (int i = 0; i < 8; i++) {
            out[i] = (byte) (value >>> (8 * i));
        }
        return out;
    }

    private static byte[] uuid(String hex) {
        return java.util.HexFormat.of().parseHex(hex);
    }
}
