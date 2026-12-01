package app.hatchlock;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.Secret;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Fast stand-in for Argon2id in tests that check logic, not key stretching.
 * Deterministic in passphrase, salt and parameters, like the real KDF.
 */
public final class FastTestKdf implements KeyDerivationFunction {

    private int calls = 0;

    @Override
    public Secret deriveKey(Secret passphrase, byte[] salt, KdfParameters parameters) {
        calls++;
        try {
            MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
            sha512.update(ByteBuffer.allocate(12).putInt(parameters.memoryKiB()).putInt(parameters.iterations())
                    .putInt(parameters.parallelism()).array());
            sha512.update(salt);
            sha512.update(passphrase.bytes());
            return Secret.wrap(sha512.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public int calls() {
        return calls;
    }
}
