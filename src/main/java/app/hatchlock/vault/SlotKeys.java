package app.hatchlock.vault;

import app.hatchlock.crypto.Hkdf;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;

import java.util.Arrays;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The slot keys of format 6 (docs/vault-format-6.md, section 5). Each opens the wrapped data
 * key of one slot. Every construction is fixed with format 6 and pinned by known-answer vectors
 * ({@code src/test/resources/vectors/format6-vectors.json}), also those of the kinds this version
 * cannot use yet, so that a later version (or a second implementation) computes exactly these:
 * <pre>
 *   KEK  = Argon2id(P = NFC(master) as UTF-8, S = kek salt, X = "seed-perm-pw-mgr/v1/argon2id", m, t, p, 64)
 *   SK_M = KEK                                                                        without key file
 *   SK_M = HKDF-Expand(HKDF-Extract(salt = key file, IKM = KEK), "seed-perm-pw-mgr/v1/vault/kek-with-keyfile", 64)
 *   SK_P = HKDF-Expand(HKDF-Extract(salt = slot id, IKM = PRF output), "seed-perm-pw-mgr/v1/vault/slot/passkey", 64)
 *   SK_R = HKDF-Expand(Argon2id(P = recovery secret (32 bytes), S = recovery salt, X as above, m, t, p, 64),
 *                      "seed-perm-pw-mgr/v1/vault/slot/recovery", 64)
 *   SK_D = HKDF-Expand(HKDF-Extract(salt = slot id, IKM = device key), "seed-perm-pw-mgr/v1/vault/slot/device", 64)
 * </pre>
 * HKDF is HKDF-SHA-512 (RFC 5869). {@code SK_M} is exactly the unlock key {@code UK} of format 5,
 * so the migration re-wraps the data key without another Argon2id run. Every method returns a
 * new {@link Secret}; the caller closes it.
 */
final class SlotKeys {

    // new labels of format 6; never change
    static final byte[] PASSKEY_LABEL = "seed-perm-pw-mgr/v1/vault/slot/passkey".getBytes(US_ASCII);
    static final byte[] RECOVERY_LABEL = "seed-perm-pw-mgr/v1/vault/slot/recovery".getBytes(US_ASCII);
    static final byte[] DEVICE_LABEL = "seed-perm-pw-mgr/v1/vault/slot/device".getBytes(US_ASCII);

    /** Length of a PRF output (WebAuthn PRF extension) and of a device key. */
    static final int PRF_OUTPUT_LENGTH = 32;
    static final int DEVICE_KEY_LENGTH = 32;
    /** Length of the recovery secret (before its encoding as a recovery code). */
    static final int RECOVERY_SECRET_LENGTH = 32;

    private SlotKeys() {
    }

    /** SK_M from KEK = Argon2id(master, kek salt, parameters) and the slot's key file, if it has one. */
    static Secret master(Secret kek, KeyFile keyFile) {
        return keyFile == null ? Secret.wrap(kek.bytes().clone()) : keyFile.unlockKey(kek);
    }

    /** SK_P from the PRF output of the passkey (32 bytes) and the slot id. */
    static Secret passkey(byte[] slotId, byte[] prfOutput) {
        requireLength(prfOutput, PRF_OUTPUT_LENGTH, "A PRF output");
        return extractExpand(slotId, prfOutput, PASSKEY_LABEL);
    }

    /** SK_R from {@code Argon2id(recovery secret, recovery salt, parameters)}. */
    static Secret recovery(Secret stretchedSecret) {
        return Secret.wrap(Hkdf.sha512().expand(stretchedSecret.bytes(), RECOVERY_LABEL, KeyDerivationFunction.KEY_LENGTH));
    }

    /** SK_R: Argon2id of the 32 raw bytes of the recovery secret with the slot's salt and parameters, then HKDF. */
    static Secret recovery(KeyDerivationFunction kdf, byte[] secret, SlotParams.Recovery params) {
        requireLength(secret, RECOVERY_SECRET_LENGTH, "A recovery secret");
        try (Secret input = Secret.wrap(secret.clone());
             Secret stretched = kdf.deriveKey(input, params.salt(), params.kdf())) {
            return recovery(stretched);
        }
    }

    /** SK_D from the device key (32 bytes) and the slot id. */
    static Secret device(byte[] slotId, byte[] deviceKey) {
        requireLength(deviceKey, DEVICE_KEY_LENGTH, "A device key");
        return extractExpand(slotId, deviceKey, DEVICE_LABEL);
    }

    private static Secret extractExpand(byte[] slotId, byte[] inputKeyMaterial, byte[] label) {
        requireLength(slotId, Slot.ID_LENGTH, "A slot id");
        Hkdf hkdf = Hkdf.sha512();
        byte[] prk = hkdf.extract(slotId, inputKeyMaterial);
        try {
            return Secret.wrap(hkdf.expand(prk, label, KeyDerivationFunction.KEY_LENGTH));
        } finally {
            Arrays.fill(prk, (byte) 0);
        }
    }

    private static void requireLength(byte[] value, int length, String what) {
        if (value == null || value.length != length) {
            throw new IllegalArgumentException(what + " has " + length + " bytes");
        }
    }
}
