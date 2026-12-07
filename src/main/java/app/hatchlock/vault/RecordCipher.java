package app.hatchlock.vault;

import app.hatchlock.crypto.Hkdf;
import app.hatchlock.crypto.Hmac;
import app.hatchlock.crypto.Secret;
import org.bouncycastle.crypto.digests.SHA512Digest;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * Authenticated, key-committing encryption of one vault record, built only from the
 * wipeable {@link Hkdf} and {@link Hmac} (HMAC-SHA-512).
 * <pre>
 *   nonce      = 32 random bytes                       (fresh for every seal)
 *   k          = HKDF-Expand-SHA512(PRK = key, "seed-perm-pw-mgr/v1/vault/record\0" || nonce, 128)
 *   encKey     = k[0..64),  macKey = k[64..128)
 *   keystream  = HKDF-Expand-SHA512(PRK = encKey, "seed-perm-pw-mgr/v1/vault/keystream", len(plaintext))
 *   ciphertext = plaintext XOR keystream
 *   header     = version (1) || uint16 len(aad) || aad || nonce
 *   tag        = HMAC-SHA512(macKey, header || ciphertext)          (64 bytes)
 *   record     = version || nonce || ciphertext || tag              (aad is not stored)
 * </pre>
 * Security argument:
 * <ul>
 *   <li><b>Unique keys per record.</b> HKDF-Expand is a PRF keyed with the uniformly random
 *       key (the record key RK, or the unlock key UK for the data key). A 256-bit random
 *       nonce never repeats in practice (birthday bound 2^-128 after 2^64 records), so every record gets fresh, independent encKey and macKey.</li>
 *   <li><b>Confidentiality.</b> The keystream is a PRF in counter mode (HKDF-Expand's
 *       T(i) chain is HMAC keyed with encKey), which is IND-CPA; since each encKey is used
 *       for exactly one message, no keystream is ever reused.</li>
 *   <li><b>Integrity.</b> Encrypt-then-MAC with HMAC (a PRF, hence a strongly unforgeable MAC)
 *       over everything that is interpreted - version, aad, nonce and ciphertext - gives
 *       IND-CCA security (Bellare-Namprempre). The tag is checked in constant time
 *       <em>before</em> anything is decrypted. The aad (the record id) binds a record to its
 *       place: records cannot be swapped between entries. The length prefix of the aad makes
 *       the header encoding unambiguous.</li>
 *   <li><b>Key commitment.</b> macKey is 64 bytes, shorter than the SHA-512 block, so two
 *       different macKeys give two different inputs to HMAC's outer hash. A record that verifies
 *       under two different keys therefore needs a collision of SHA-512 (or of HKDF, i.e.
 *       again HMAC-SHA-512, when deriving the macKeys): a record commits to the key it was
 *       sealed with, and the full 64-byte tag keeps that at the 256-bit collision bound.</li>
 * </ul>
 * The plaintext is limited to {@value #MAX_PLAINTEXT_LENGTH} bytes, the maximum output of one
 * HKDF-Expand-SHA512 (255 blocks of 64 bytes, RFC 5869).
 */
final class RecordCipher {

    static final int VERSION = 1;
    static final int NONCE_LENGTH = 32;
    static final int TAG_LENGTH = 64;
    static final int SUBKEY_LENGTH = 64;
    static final int MAX_AAD_LENGTH = 0xFFFF;
    /** 255 HKDF blocks: the longest keystream one HKDF-Expand-SHA512 can produce (16 320 bytes). */
    static final int MAX_PLAINTEXT_LENGTH = 255 * 64;

    // both labels: format identifier from the original name; never change
    static final byte[] RECORD_LABEL = "seed-perm-pw-mgr/v1/vault/record\0".getBytes(US_ASCII);
    static final byte[] KEYSTREAM_LABEL = "seed-perm-pw-mgr/v1/vault/keystream".getBytes(US_ASCII);

    static final int OVERHEAD = 1 + NONCE_LENGTH + TAG_LENGTH;

    private RecordCipher() {
    }

    /** Thrown when a record is malformed, was modified, belongs to another id or another key. */
    static final class InvalidRecordException extends Exception {
        InvalidRecordException(String message) {
            super(message);
        }
    }

    /**
     * Encrypts and authenticates {@code plaintext}. The caller keeps ownership of
     * {@code key} and {@code plaintext} and wipes the plaintext.
     */
    static byte[] seal(Secret key, byte[] aad, byte[] plaintext, SecureRandom random) {
        byte[] nonce = new byte[NONCE_LENGTH];
        random.nextBytes(nonce);
        return seal(key, aad, plaintext, nonce);
    }

    /**
     * Seals {@code length} bytes of {@code plaintext} from {@code offset} (a chunk of an attachment) without
     * copying them first.
     */
    static byte[] seal(Secret key, byte[] aad, byte[] plaintext, int offset, int length, SecureRandom random) {
        byte[] nonce = new byte[NONCE_LENGTH];
        random.nextBytes(nonce);
        return seal(key, aad, plaintext, offset, length, nonce);
    }

    /** Sealing with a given nonce, only for tests. */
    static byte[] seal(Secret key, byte[] aad, byte[] plaintext, byte[] nonce) {
        return seal(key, aad, plaintext, 0, plaintext.length, nonce);
    }

    private static byte[] seal(Secret key, byte[] aad, byte[] plaintext, int offset, int length, byte[] nonce) {
        checkAad(aad);
        java.util.Objects.checkFromIndexSize(offset, length, plaintext.length);
        if (length > MAX_PLAINTEXT_LENGTH) {
            throw new IllegalArgumentException("Record too large: " + length + " bytes, at most "
                    + MAX_PLAINTEXT_LENGTH + " allowed");
        }
        if (nonce.length != NONCE_LENGTH) {
            throw new IllegalArgumentException("Nonce must have " + NONCE_LENGTH + " bytes");
        }
        byte[] record = new byte[OVERHEAD + length];
        record[0] = VERSION;
        System.arraycopy(nonce, 0, record, 1, NONCE_LENGTH);
        int ciphertextOffset = 1 + NONCE_LENGTH;

        byte[] encKey = new byte[SUBKEY_LENGTH];
        byte[] macKey = new byte[SUBKEY_LENGTH];
        try {
            deriveSubkeys(key, nonce, encKey, macKey);
            try (Hkdf.ExpandStream keystream = Hkdf.sha512().expandStream(encKey, KEYSTREAM_LABEL)) {
                for (int i = 0; i < length; i++) {
                    record[ciphertextOffset + i] = (byte) (plaintext[offset + i] ^ keystream.nextByte());
                }
            }
            try (Hmac hmac = new Hmac(new SHA512Digest(), macKey)) {
                byte[] tag = tag(hmac, aad, nonce, record, ciphertextOffset, length);
                System.arraycopy(tag, 0, record, ciphertextOffset + length, TAG_LENGTH);
            }
            return record;
        } finally {
            Arrays.fill(encKey, (byte) 0);
            Arrays.fill(macKey, (byte) 0);
        }
    }

    /**
     * Verifies and decrypts a record. The tag is checked before anything is decrypted.
     *
     * @return the plaintext; the caller wipes it
     * @throws InvalidRecordException if the record is malformed or does not verify under
     *                                {@code key} and {@code aad}
     */
    static byte[] open(Secret key, byte[] aad, byte[] record) throws InvalidRecordException {
        return open(key, aad, record, null, 0);
    }

    /**
     * Verifies a record and decrypts it into {@code target} from {@code targetOffset} (a chunk of an
     * attachment) instead of a new array; the tag is checked before anything is written there.
     *
     * @return the number of plaintext bytes written
     * @throws InvalidRecordException if the record is malformed, does not verify, or does not fit in {@code target}
     */
    static int openInto(Secret key, byte[] aad, byte[] record, byte[] target, int targetOffset)
            throws InvalidRecordException {
        java.util.Objects.requireNonNull(target, "target");
        if (record == null || record.length < OVERHEAD || record.length - OVERHEAD > target.length - targetOffset) {
            throw new InvalidRecordException("Record does not fit");
        }
        open(key, aad, record, target, targetOffset);
        return record.length - OVERHEAD;
    }

    private static byte[] open(Secret key, byte[] aad, byte[] record, byte[] target, int targetOffset)
            throws InvalidRecordException {
        checkAad(aad);
        if (record == null || record.length < OVERHEAD) {
            throw new InvalidRecordException("Record is truncated");
        }
        if (record[0] != VERSION) {
            throw new InvalidRecordException("Unsupported record version " + Byte.toUnsignedInt(record[0]));
        }
        int ciphertextLength = record.length - OVERHEAD;
        if (ciphertextLength > MAX_PLAINTEXT_LENGTH) {
            throw new InvalidRecordException("Record is too large");
        }
        byte[] nonce = Arrays.copyOfRange(record, 1, 1 + NONCE_LENGTH);
        int ciphertextOffset = 1 + NONCE_LENGTH;
        byte[] storedTag = Arrays.copyOfRange(record, ciphertextOffset + ciphertextLength, record.length);

        byte[] encKey = new byte[SUBKEY_LENGTH];
        byte[] macKey = new byte[SUBKEY_LENGTH];
        try {
            deriveSubkeys(key, nonce, encKey, macKey);
            byte[] expectedTag;
            try (Hmac hmac = new Hmac(new SHA512Digest(), macKey)) {
                expectedTag = tag(hmac, aad, nonce, record, ciphertextOffset, ciphertextLength);
            }
            if (!MessageDigest.isEqual(expectedTag, storedTag)) {
                throw new InvalidRecordException("Record authentication failed");
            }
            byte[] plaintext = target != null ? target : new byte[ciphertextLength];
            int plaintextOffset = target != null ? targetOffset : 0;
            try (Hkdf.ExpandStream keystream = Hkdf.sha512().expandStream(encKey, KEYSTREAM_LABEL)) {
                for (int i = 0; i < ciphertextLength; i++) {
                    plaintext[plaintextOffset + i] = (byte) (record[ciphertextOffset + i] ^ keystream.nextByte());
                }
            }
            return plaintext;
        } finally {
            Arrays.fill(encKey, (byte) 0);
            Arrays.fill(macKey, (byte) 0);
        }
    }

    /** k = HKDF-Expand(key, RECORD_LABEL || nonce, 128), split into encKey and macKey without a temporary copy. */
    private static void deriveSubkeys(Secret key, byte[] nonce, byte[] encKey, byte[] macKey) {
        byte[] info = ByteBuffer.allocate(RECORD_LABEL.length + NONCE_LENGTH).put(RECORD_LABEL).put(nonce).array();
        try (Hkdf.ExpandStream stream = Hkdf.sha512().expandStream(key.bytes(), info)) {
            for (int i = 0; i < SUBKEY_LENGTH; i++) {
                encKey[i] = (byte) stream.nextByte();
            }
            for (int i = 0; i < SUBKEY_LENGTH; i++) {
                macKey[i] = (byte) stream.nextByte();
            }
        }
    }

    private static byte[] tag(Hmac hmac, byte[] aad, byte[] nonce, byte[] record, int offset, int length) {
        hmac.update((byte) VERSION);
        hmac.update((byte) (aad.length >>> 8));
        hmac.update((byte) aad.length);
        hmac.update(aad);
        hmac.update(nonce);
        hmac.update(record, offset, length);
        return hmac.doFinal();
    }

    private static void checkAad(byte[] aad) {
        if (aad == null || aad.length > MAX_AAD_LENGTH) {
            throw new IllegalArgumentException("Associated data must be present and at most " + MAX_AAD_LENGTH + " bytes");
        }
    }
}
