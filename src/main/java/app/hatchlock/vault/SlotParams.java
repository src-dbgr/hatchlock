package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.token.Token;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Optional;

/**
 * The public parameters of a key slot (the {@code params} column of format 6) in their
 * canonical binary encoding: a version byte first, then fixed-length fields, big-endian, a
 * length prefix only where the field has a variable length (docs/vault-format-6.md, 4.2):
 * <pre>
 *   master    1 || kek salt (32) || m (4) || t (1) || p (1) || key file (1: 0 none, 1 yes) || key file id (8, if yes)
 *   passkey   1 || credential id length n (2) || credential id (n, 1..1023) || prf salt (32)
 *   recovery  1 || recovery salt (32) || m (4) || t (1) || p (1) || sequence number (4, unsigned)
 *   device    1 || platform (1: 1 macOS, 2 iOS; other values reserved)
 * </pre>
 * Every encoding is exact: no trailing bytes, no other lengths. Argon2id parameters are checked
 * against the floor and ceiling of {@link KdfParameters} when they are decoded, before any run,
 * so a manipulated slot can make the program neither cheap nor slow.
 * <p>
 * {@link #decode} distinguishes a slot this version does not understand (an unknown kind, a
 * parameter version other than 1, a reserved platform: written by a newer version, so the vault
 * is opened read-only and the slot is kept as it is) from a malformed one (a known kind and
 * version with a broken encoding: the file is damaged or was tampered with).
 */
public sealed interface SlotParams {

    /** The only parameter version of format 6. */
    int VERSION = 1;
    /** Length of a key file id in a master slot. */
    int KEY_FILE_ID_LENGTH = 8;
    /** Longest WebAuthn credential id (WebAuthn Level 3: at most 1023 bytes). */
    int MAX_CREDENTIAL_ID_LENGTH = 1023;
    /** Length of a passkey slot's PRF salt. */
    int PRF_SALT_LENGTH = 32;

    SlotKind kind();

    /** The canonical encoding. */
    byte[] encode();

    /**
     * @return the parameters, or empty if this version does not understand them (unknown kind,
     *         unknown parameter version, reserved platform)
     * @throws IllegalArgumentException if the kind and version are known but the encoding is not
     *                                  exactly as specified, or Argon2id parameters are out of bounds
     */
    static Optional<SlotParams> decode(int kindCode, byte[] params) {
        Optional<SlotKind> kind = SlotKind.of(kindCode);
        if (kind.isEmpty() || params == null || params.length == 0 || params[0] != VERSION) {
            if (kind.isPresent() && (params == null || params.length == 0)) {
                throw new IllegalArgumentException("The parameters of a " + kind.get().label() + " slot are empty");
            }
            return Optional.empty();
        }
        ByteBuffer in = ByteBuffer.wrap(params);
        in.get(); // version
        try {
            SlotParams decoded = switch (kind.get()) {
                case MASTER -> {
                    byte[] salt = bytes(in, Token.SALT_LENGTH);
                    KdfParameters kdf = kdf(in);
                    int keyFile = Byte.toUnsignedInt(in.get());
                    if (keyFile > 1) {
                        throw new IllegalArgumentException("Invalid key file flag " + keyFile);
                    }
                    yield new Master(salt, kdf, keyFile == 1 ? bytes(in, KEY_FILE_ID_LENGTH) : null);
                }
                case PASSKEY -> {
                    int length = Short.toUnsignedInt(in.getShort());
                    yield new Passkey(bytes(in, length), bytes(in, PRF_SALT_LENGTH));
                }
                case RECOVERY -> new Recovery(bytes(in, Token.SALT_LENGTH), kdf(in), Integer.toUnsignedLong(in.getInt()));
                case DEVICE -> {
                    int platform = Byte.toUnsignedInt(in.get());
                    if (in.hasRemaining()) {
                        throw new IllegalArgumentException("Trailing bytes in the parameters of a device slot");
                    }
                    if (platform != Device.MACOS && platform != Device.IOS) {
                        yield null; // reserved: a platform of a newer version
                    }
                    yield new Device(platform);
                }
            };
            if (decoded == null) {
                return Optional.empty();
            }
            if (in.hasRemaining()) {
                throw new IllegalArgumentException("Trailing bytes in the parameters of a " + kind.get().label() + " slot");
            }
            return Optional.of(decoded);
        } catch (BufferUnderflowException e) {
            throw new IllegalArgumentException("The parameters of a " + kind.get().label() + " slot are truncated", e);
        }
    }

    private static byte[] bytes(ByteBuffer in, int length) {
        byte[] bytes = new byte[length];
        in.get(bytes);
        return bytes;
    }

    private static KdfParameters kdf(ByteBuffer in) {
        int memory = in.getInt();
        int iterations = Byte.toUnsignedInt(in.get());
        int parallelism = Byte.toUnsignedInt(in.get());
        return new KdfParameters(memory, iterations, parallelism); // floor and ceiling
    }

    private static void putKdf(ByteBuffer out, KdfParameters kdf) {
        out.putInt(kdf.memoryKiB()).put((byte) kdf.iterations()).put((byte) kdf.parallelism());
    }

    /**
     * Master slot: Argon2id of the master passphrase with {@code kekSalt} and {@code kdf}; with a
     * key file if {@code keyFileId} is not null.
     */
    record Master(byte[] kekSalt, KdfParameters kdf, byte[] keyFileId) implements SlotParams {
        public Master {
            if (kekSalt == null || kekSalt.length != Token.SALT_LENGTH || kdf == null
                    || (keyFileId != null && keyFileId.length != KEY_FILE_ID_LENGTH)) {
                throw new IllegalArgumentException("Invalid master slot parameters");
            }
            kekSalt = kekSalt.clone();
            keyFileId = keyFileId == null ? null : keyFileId.clone();
        }

        @Override
        public SlotKind kind() {
            return SlotKind.MASTER;
        }

        @Override
        public byte[] kekSalt() {
            return kekSalt.clone();
        }

        @Override
        public byte[] keyFileId() {
            return keyFileId == null ? null : keyFileId.clone();
        }

        public boolean hasKeyFile() {
            return keyFileId != null;
        }

        @Override
        public byte[] encode() {
            ByteBuffer out = ByteBuffer.allocate(1 + Token.SALT_LENGTH + 6 + 1 + (keyFileId == null ? 0 : KEY_FILE_ID_LENGTH));
            out.put((byte) VERSION).put(kekSalt);
            putKdf(out, kdf);
            out.put((byte) (keyFileId == null ? 0 : 1));
            if (keyFileId != null) {
                out.put(keyFileId);
            }
            return out.array();
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Master that && Arrays.equals(encode(), that.encode());
        }

        @Override
        public int hashCode() {
            return Arrays.hashCode(encode());
        }
    }

    /** Passkey slot: the credential id and the PRF salt sent with every ceremony. */
    record Passkey(byte[] credentialId, byte[] prfSalt) implements SlotParams {
        public Passkey {
            if (credentialId == null || credentialId.length == 0 || credentialId.length > MAX_CREDENTIAL_ID_LENGTH
                    || prfSalt == null || prfSalt.length != PRF_SALT_LENGTH) {
                throw new IllegalArgumentException("Invalid passkey slot parameters");
            }
            credentialId = credentialId.clone();
            prfSalt = prfSalt.clone();
        }

        @Override
        public SlotKind kind() {
            return SlotKind.PASSKEY;
        }

        @Override
        public byte[] credentialId() {
            return credentialId.clone();
        }

        @Override
        public byte[] prfSalt() {
            return prfSalt.clone();
        }

        @Override
        public byte[] encode() {
            return ByteBuffer.allocate(1 + 2 + credentialId.length + PRF_SALT_LENGTH).put((byte) VERSION)
                    .putShort((short) credentialId.length).put(credentialId).put(prfSalt).array();
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Passkey that && Arrays.equals(encode(), that.encode());
        }

        @Override
        public int hashCode() {
            return Arrays.hashCode(encode());
        }
    }

    /** Recovery slot: Argon2id of the recovery secret with {@code salt} and {@code kdf}; its sequence number. */
    record Recovery(byte[] salt, KdfParameters kdf, long sequence) implements SlotParams {
        public Recovery {
            if (salt == null || salt.length != Token.SALT_LENGTH || kdf == null || sequence < 0
                    || sequence > 0xFFFF_FFFFL) {
                throw new IllegalArgumentException("Invalid recovery slot parameters");
            }
            salt = salt.clone();
        }

        @Override
        public SlotKind kind() {
            return SlotKind.RECOVERY;
        }

        @Override
        public byte[] salt() {
            return salt.clone();
        }

        @Override
        public byte[] encode() {
            ByteBuffer out = ByteBuffer.allocate(1 + Token.SALT_LENGTH + 6 + 4).put((byte) VERSION).put(salt);
            putKdf(out, kdf);
            return out.putInt((int) sequence).array();
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Recovery that && Arrays.equals(encode(), that.encode());
        }

        @Override
        public int hashCode() {
            return Arrays.hashCode(encode());
        }
    }

    /** Device slot of a native app: its platform. The device key itself is never in the file. */
    record Device(int platform) implements SlotParams {
        public static final int MACOS = 1;
        public static final int IOS = 2;

        public Device {
            if (platform != MACOS && platform != IOS) {
                throw new IllegalArgumentException("Unknown device platform " + platform);
            }
        }

        @Override
        public SlotKind kind() {
            return SlotKind.DEVICE;
        }

        @Override
        public byte[] encode() {
            return new byte[] {(byte) VERSION, (byte) platform};
        }
    }
}
