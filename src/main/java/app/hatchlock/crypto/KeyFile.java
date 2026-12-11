package app.hatchlock.crypto;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * An optional second factor for the vault: 256 random bits kept in a small file, for
 * example on a USB stick.
 * <p>
 * Text form: {@code "spmk1:" + base64url(key (32 bytes) || first 4 bytes of SHA-256(key))},
 * 54 characters - short enough to print and type in again as a paper backup; the checksum
 * catches typos.
 * <p>
 * The key file is mixed into the key that wraps the vault's data key, not into the data key
 * itself (see {@link #unlockKey}): without the key file nobody can open the wrapped data key,
 * so a stolen vault file allows no offline guessing of the master passphrase at all. Turning
 * the key file on or off only re-wraps the data key and never changes a password.
 * <p>
 * The key never becomes a {@link String}; {@link #close()} wipes it.
 */
public final class KeyFile implements AutoCloseable {

    // format identifier from the original name; never change
    public static final String PREFIX = "spmk1:";
    static final int KEY_LENGTH = 32;
    static final int CHECKSUM_LENGTH = 4;
    static final int ID_LENGTH = 8;

    private static final byte[] PREFIX_BYTES = PREFIX.getBytes(US_ASCII);
    // the three labels: format identifier from the original name; never change
    private static final byte[] ID_LABEL = "seed-perm-pw-mgr/v1/keyfile-id\0".getBytes(US_ASCII);
    private static final byte[] UNLOCK_KEY_LABEL = "seed-perm-pw-mgr/v1/vault/kek-with-keyfile".getBytes(US_ASCII);

    private final Secret key;

    private KeyFile(Secret key) {
        this.key = key;
    }

    public static KeyFile generate(SecureRandom random) {
        byte[] key = new byte[KEY_LENGTH];
        random.nextBytes(key);
        return new KeyFile(Secret.wrap(key));
    }

    /**
     * Parses the text form. Whitespace (line breaks, spaces) is ignored. The input is not modified.
     *
     * @throws IllegalArgumentException if it is not a valid key file
     */
    public static KeyFile parse(byte[] text) {
        byte[] compact = new byte[text.length];
        byte[] decoded = null;
        int length = 0;
        try {
            for (byte b : text) {
                if (b != ' ' && b != '\t' && b != '\r' && b != '\n') {
                    compact[length++] = b;
                }
            }
            if (length < PREFIX_BYTES.length
                    || !Arrays.equals(compact, 0, PREFIX_BYTES.length, PREFIX_BYTES, 0, PREFIX_BYTES.length)) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KEY_FILE_INVALID, "This is not a Hatchlock key file",
                        java.util.Map.of("problem", "notKeyFile"));
            }
            try {
                ByteBuffer out = Base64.getUrlDecoder().decode(
                        ByteBuffer.wrap(compact, PREFIX_BYTES.length, length - PREFIX_BYTES.length));
                decoded = new byte[out.remaining()];
                out.get(decoded);
                Arrays.fill(out.array(), (byte) 0);
            } catch (IllegalArgumentException e) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KEY_FILE_INVALID, "The key file contains invalid characters",
                        java.util.Map.of("problem", "characters"), e);
            }
            if (decoded.length != KEY_LENGTH + CHECKSUM_LENGTH) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KEY_FILE_INVALID, "The key file is incomplete",
                        java.util.Map.of("problem", "incomplete"));
            }
            byte[] key = Arrays.copyOf(decoded, KEY_LENGTH);
            if (!MessageDigest.isEqual(checksum(key), Arrays.copyOfRange(decoded, KEY_LENGTH, decoded.length))) {
                Arrays.fill(key, (byte) 0);
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KEY_FILE_INVALID, "The key file is damaged (checksum mismatch)",
                        java.util.Map.of("problem", "checksum"));
            }
            return new KeyFile(Secret.wrap(key));
        } finally {
            Arrays.fill(compact, (byte) 0);
            if (decoded != null) {
                Arrays.fill(decoded, (byte) 0);
            }
        }
    }

    /**
     * Reads a key file from disk.
     *
     * @throws IllegalArgumentException if the file cannot be read or is not a valid key file
     */
    public static KeyFile read(Path file) {
        byte[] content;
        try {
            if (Files.size(file) > 1024) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KEY_FILE_INVALID, "This is not a Hatchlock key file: " + file,
                        java.util.Map.of("problem", "notKeyFile", "file", file.toString()));
            }
            content = Files.readAllBytes(file);
        } catch (IOException e) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KEY_FILE_UNREADABLE, "Cannot read the key file " + file + ": "
                    + e.getMessage(), java.util.Map.of("file", file.toString()), e);
        }
        try {
            return parse(content);
        } finally {
            Arrays.fill(content, (byte) 0);
        }
    }

    /**
     * Writes this key file to a new file that only the owner can read. Never overwrites.
     *
     * @throws IllegalArgumentException if the file exists or cannot be written
     */
    public void write(Path file) {
        byte[] content = encode();
        try {
            Path parent = file.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            try {
                Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            } catch (UnsupportedOperationException e) {
                Files.createFile(file); // Windows: user-private by default in the user's folders
            }
            Files.write(file, content, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
        } catch (FileAlreadyExistsException e) {
            throw new IllegalArgumentException("The file " + file + " already exists - a key file is never overwritten", e);
        } catch (IOException e) {
            throw new IllegalArgumentException("Cannot write the key file " + file + ": " + e.getMessage(), e);
        } finally {
            Arrays.fill(content, (byte) 0);
        }
    }

    /** The text form plus a line break, as ASCII bytes. The caller wipes the array. */
    public byte[] encode() {
        byte[] body = ByteBuffer.allocate(KEY_LENGTH + CHECKSUM_LENGTH).put(key.bytes()).put(checksum(key.bytes())).array();
        byte[] encoded = Base64.getUrlEncoder().withoutPadding().encode(body);
        try {
            return ByteBuffer.allocate(PREFIX_BYTES.length + encoded.length + 1)
                    .put(PREFIX_BYTES).put(encoded).put((byte) '\n').array();
        } finally {
            Arrays.fill(body, (byte) 0);
            Arrays.fill(encoded, (byte) 0);
        }
    }

    /**
     * A short public identifier, stored in the vault so that a wrong key file is reported as
     * such. 64 bits of SHA-512 over a 256-bit random key reveal nothing usable about it.
     */
    public byte[] id() {
        try {
            MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
            sha512.update(ID_LABEL);
            byte[] hash = sha512.digest(key.bytes());
            try {
                return Arrays.copyOf(hash, ID_LENGTH);
            } finally {
                Arrays.fill(hash, (byte) 0);
            }
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-512 is not available", e);
        }
    }

    /**
     * The slot key of a master slot that uses this key file ({@code SK_M}, docs/vault-format-7.md 4.4): it
     * wraps the vault's data key.
     * <pre>
     *   UK = HKDF-Expand(HKDF-Extract(salt = key file, IKM = KEK), "…/vault/kek-with-keyfile", 64)
     * </pre>
     * The caller closes the result.
     */
    public Secret unlockKey(Secret keyEncryptionKey) {
        return derive(keyEncryptionKey, UNLOCK_KEY_LABEL);
    }

    private Secret derive(Secret inputKey, byte[] label) {
        Hkdf hkdf = Hkdf.sha512();
        byte[] prk = hkdf.extract(key.bytes(), inputKey.bytes());
        try {
            return Secret.wrap(hkdf.expand(prk, label, KeyDerivationFunction.KEY_LENGTH));
        } finally {
            Arrays.fill(prk, (byte) 0);
        }
    }

    @Override
    public void close() {
        key.close();
    }

    private static byte[] checksum(byte[] key) {
        try {
            return Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(key), CHECKSUM_LENGTH);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }
}
