package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.Secret;
import app.hatchlock.token.Token;
import app.hatchlock.vault.RecordCipher.InvalidRecordException;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The keyring: keys of tokens the vault cannot derive from its data key, in one record
 * sealed under the record key. Binary, never a String:
 * <pre>
 *   (salt (32) || memory KiB (4) || iterations (1) || parallelism (1) || key (64))*
 * </pre>
 * A key belongs to all tokens with its salt and parameters. It is either
 * {@code Argon2id(master, salt, parameters)} of an imported token, or a former data key of
 * this vault (its tokens carry the former token salt, see the re-keying in
 * {@link SqliteVault}). Both are used the same way: {@code passwordFromKey(key, token)}.
 * <p>
 * Every method works on the plaintext, which the caller wipes.
 */
final class Keyring {

    static final byte[] AAD = "vault-keyring".getBytes(US_ASCII);
    static final int ENTRY_LENGTH = Token.SALT_LENGTH + 6 + KeyDerivationFunction.KEY_LENGTH;
    /** As many keys as fit into one record: 160. */
    static final int MAX_KEYS = RecordCipher.MAX_PLAINTEXT_LENGTH / ENTRY_LENGTH;
    /**
     * Keys of imported tokens a vault accepts: one place stays free for the former data key
     * that a re-key adds (see {@link SqliteVault}), so a vault can always be opened.
     */
    static final int MAX_IMPORTED_KEYS = MAX_KEYS - 1;

    /** Identifies a key: the salt and parameters of the tokens it belongs to (both public). */
    record KeyId(String salt, KdfParameters kdf) {
        static KeyId of(Token token) {
            return of(token.salt(), token.kdf());
        }

        static KeyId of(byte[] salt, KdfParameters kdf) {
            return new KeyId(HexFormat.of().formatHex(salt), kdf);
        }
    }

    private Keyring() {
    }

    /** @return the plaintext; the caller wipes it */
    static byte[] open(Secret recordKey, byte[] sealed) {
        byte[] keys;
        try {
            keys = RecordCipher.open(recordKey, AAD, sealed);
        } catch (InvalidRecordException e) {
            throw new VaultCorruptedException("The keyring was modified or is damaged", e);
        }
        if (keys.length % ENTRY_LENGTH != 0) {
            Arrays.fill(keys, (byte) 0);
            throw new VaultCorruptedException("The keyring is malformed");
        }
        return keys;
    }

    static byte[] seal(Secret recordKey, byte[] keys, SecureRandom random) {
        return RecordCipher.seal(recordKey, AAD, keys, random);
    }

    /** The ids of a sealed keyring; each key may occur only once. */
    static Set<KeyId> ids(Secret recordKey, byte[] sealed) {
        byte[] keys = open(recordKey, sealed);
        try {
            Set<KeyId> ids = new HashSet<>();
            for (int offset = 0; offset < keys.length; offset += ENTRY_LENGTH) {
                if (!ids.add(idAt(keys, offset))) {
                    throw new VaultCorruptedException("The keyring contains a key twice");
                }
            }
            return ids;
        } finally {
            Arrays.fill(keys, (byte) 0);
        }
    }

    static KeyId idAt(byte[] keys, int offset) {
        ByteBuffer entry = ByteBuffer.wrap(keys, offset, ENTRY_LENGTH);
        byte[] salt = new byte[Token.SALT_LENGTH];
        entry.get(salt);
        try {
            KdfParameters parameters = new KdfParameters(entry.getInt(), Byte.toUnsignedInt(entry.get()),
                    Byte.toUnsignedInt(entry.get()));
            return KeyId.of(salt, parameters);
        } catch (IllegalArgumentException e) {
            throw new VaultCorruptedException("The keyring contains invalid parameters", e);
        }
    }

    /**
     * @return a new plaintext with the key appended; the caller wipes both arrays
     * @throws IllegalStateException if the keyring is full
     */
    static byte[] append(byte[] keys, KeyId id, Secret key) {
        if (keys.length / ENTRY_LENGTH >= MAX_KEYS) {
            throw new app.hatchlock.message.RefusedException(app.hatchlock.message.Code.KEYRING_FULL, fullMessage(),
                    java.util.Map.of("max", MAX_IMPORTED_KEYS));
        }
        byte[] extended = Arrays.copyOf(keys, keys.length + ENTRY_LENGTH);
        ByteBuffer.wrap(extended, keys.length, ENTRY_LENGTH)
                .put(HexFormat.of().parseHex(id.salt()))
                .putInt(id.kdf().memoryKiB())
                .put((byte) id.kdf().iterations())
                .put((byte) id.kdf().parallelism())
                .put(key.bytes());
        return extended;
    }

    /** Why a token made outside the vault cannot be added. */
    static String fullMessage() {
        return "The vault cannot hold the keys of more than " + MAX_IMPORTED_KEYS + " different tokens made outside it"
                + " (other salts). Delete entries that use such tokens, or add the password with a new token instead.";
    }

    /** A copy of the key with this id, or null; the caller closes it. */
    static Secret key(byte[] keys, KeyId id) {
        for (int offset = 0; offset < keys.length; offset += ENTRY_LENGTH) {
            if (idAt(keys, offset).equals(id)) {
                int start = offset + ENTRY_LENGTH - KeyDerivationFunction.KEY_LENGTH;
                return Secret.wrap(Arrays.copyOfRange(keys, start, offset + ENTRY_LENGTH));
            }
        }
        return null;
    }

    /** @return a new plaintext with only the keys in {@code needed}; the caller wipes both arrays */
    static byte[] retain(byte[] keys, Set<KeyId> needed) {
        byte[] kept = new byte[keys.length];
        try {
            int length = 0;
            for (int offset = 0; offset < keys.length; offset += ENTRY_LENGTH) {
                if (needed.contains(idAt(keys, offset))) {
                    System.arraycopy(keys, offset, kept, length, ENTRY_LENGTH);
                    length += ENTRY_LENGTH;
                }
            }
            return Arrays.copyOf(kept, length);
        } finally {
            Arrays.fill(kept, (byte) 0);
        }
    }
}
