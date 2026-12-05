package app.hatchlock.age;

import app.hatchlock.crypto.Hkdf;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

import java.util.Arrays;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The payload of an age v1 file (C2SP "age", section "Payload"): a 16-byte nonce, then the
 * plaintext in 64 KiB chunks, each sealed with ChaCha20-Poly1305 under
 * {@code payload key = HKDF-SHA-256(ikm = file key, salt = nonce, info = "payload")} and the
 * 12-byte nonce {@code 11-byte big-endian chunk counter || 0x01 for the final chunk, else 0x00}
 * (STREAM). The final chunk may be shorter than 64 KiB, and is empty only if the whole
 * plaintext is.
 */
final class AgeStream {

    static final int NONCE_LENGTH = 16;
    static final int CHUNK = 64 * 1024;
    static final int TAG = 16;
    private static final int SEALED_CHUNK = CHUNK + TAG;

    /** Receives verified plaintext, chunk by chunk. */
    interface Sink {
        void write(byte[] plaintext, int length) throws AgeException;
    }

    private AgeStream() {
    }

    /** Length of the sealed payload (nonce included) for {@code plaintextLength} bytes. */
    static long sealedLength(long plaintextLength) {
        long chunks = Math.max(1, (plaintextLength + CHUNK - 1) / CHUNK);
        return NONCE_LENGTH + plaintextLength + chunks * TAG;
    }

    /** Plaintext length of a sealed payload of {@code sealedLength} bytes (nonce included), if it is well-formed. */
    static long plaintextLength(long sealedLength) {
        long body = sealedLength - NONCE_LENGTH;
        long chunks = Math.max(1, (body + SEALED_CHUNK - 1) / SEALED_CHUNK);
        return body - chunks * TAG;
    }

    /** Seals {@code plaintext} into {@code out} at {@code offset}; {@code nonce} must be fresh random bytes. */
    static void seal(byte[] fileKey, byte[] nonce, byte[] plaintext, byte[] out, int offset) {
        System.arraycopy(nonce, 0, out, offset, NONCE_LENGTH);
        int position = offset + NONCE_LENGTH;
        KeyParameter key = payloadKey(fileKey, nonce);
        ChaCha20Poly1305 cipher = new ChaCha20Poly1305();
        try {
            long counter = 0;
            int done = 0;
            do {
                int length = Math.min(CHUNK, plaintext.length - done);
                boolean last = done + length == plaintext.length;
                cipher.init(true, new ParametersWithIV(key, chunkNonce(counter, last)));
                int written = cipher.processBytes(plaintext, done, length, out, position);
                written += cipher.doFinal(out, position + written);
                position += written;
                done += length;
                counter++;
            } while (done < plaintext.length);
        } catch (InvalidCipherTextException e) {
            throw new IllegalStateException(e); // never when sealing
        } finally {
            scrub(cipher);
            Arrays.fill(key.getKey(), (byte) 0);
        }
    }

    /**
     * Opens the payload that starts at {@code offset} and hands every verified chunk to
     * {@code sink} as soon as it is verified. Like the reference implementation, a full chunk
     * that verifies only as the final chunk is released before trailing data is reported, and a
     * full chunk at the end that verifies only as a non-final one before the truncation is.
     *
     * @throws AgeException AGE_DAMAGED if the payload is truncated, modified or followed by data
     */
    static void open(byte[] fileKey, byte[] file, int offset, Sink sink) throws AgeException {
        if (file.length - offset < NONCE_LENGTH) {
            throw AgeException.damaged("the payload nonce is missing");
        }
        byte[] nonce = Arrays.copyOfRange(file, offset, offset + NONCE_LENGTH);
        KeyParameter key = payloadKey(fileKey, nonce);
        byte[] plaintext = new byte[CHUNK];
        ChaCha20Poly1305 cipher = new ChaCha20Poly1305();
        try {
            int position = offset + NONCE_LENGTH;
            long counter = 0;
            while (true) {
                int remaining = file.length - position;
                if (remaining > SEALED_CHUNK) {
                    if (!open(cipher, key, counter, false, file, position, SEALED_CHUNK, plaintext)) {
                        if (open(cipher, key, counter, true, file, position, SEALED_CHUNK, plaintext)) {
                            sink.write(plaintext, CHUNK);
                            throw AgeException.damaged("data after the end of the encrypted content");
                        }
                        throw AgeException.damaged("a chunk of the encrypted content failed its check");
                    }
                    sink.write(plaintext, CHUNK);
                    position += SEALED_CHUNK;
                    counter++;
                    continue;
                }
                if (remaining < TAG) {
                    throw AgeException.damaged(counter == 0 ? "the encrypted content is missing" : "the file is truncated");
                }
                if (remaining == TAG && counter > 0) {
                    throw AgeException.damaged("the last chunk is empty");
                }
                if (!open(cipher, key, counter, true, file, position, remaining, plaintext)) {
                    if (remaining == SEALED_CHUNK && open(cipher, key, counter, false, file, position, remaining, plaintext)) {
                        sink.write(plaintext, CHUNK); // a valid chunk, but not the final one
                        throw AgeException.damaged("the file is truncated");
                    }
                    throw AgeException.damaged(counter == 0 && remaining < SEALED_CHUNK
                            ? "the encrypted content failed its check"
                            : "the file is truncated or a chunk failed its check");
                }
                sink.write(plaintext, remaining - TAG);
                return;
            }
        } finally {
            scrub(cipher);
            Arrays.fill(key.getKey(), (byte) 0);
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    /** Decrypts one chunk into {@code plaintext}; false (and {@code plaintext} wiped) if its tag does not verify. */
    private static boolean open(ChaCha20Poly1305 cipher, KeyParameter key, long counter, boolean last, byte[] file,
                                int position, int length, byte[] plaintext) {
        cipher.init(false, new ParametersWithIV(key, chunkNonce(counter, last)));
        int written = cipher.processBytes(file, position, length, plaintext, 0);
        try {
            cipher.doFinal(plaintext, written);
            return true;
        } catch (InvalidCipherTextException e) {
            Arrays.fill(plaintext, (byte) 0); // released only after verification
            return false;
        }
    }

    static byte[] chunkNonce(long counter, boolean last) {
        byte[] nonce = new byte[12];
        for (int i = 0; i < 8; i++) {
            nonce[10 - i] = (byte) (counter >>> (8 * i));
        }
        nonce[11] = (byte) (last ? 1 : 0);
        return nonce;
    }

    /** The payload key; the caller wipes {@link KeyParameter#getKey()} (BouncyCastle returns its own array). */
    private static KeyParameter payloadKey(byte[] fileKey, byte[] nonce) {
        Hkdf hkdf = Hkdf.sha256();
        byte[] prk = hkdf.extract(nonce, fileKey);
        byte[] key = hkdf.expand(prk, "payload".getBytes(US_ASCII), 32);
        try {
            return new KeyParameter(key); // a copy
        } finally {
            Arrays.fill(prk, (byte) 0);
            Arrays.fill(key, (byte) 0);
        }
    }

    /**
     * Overwrites the key-dependent state that BouncyCastle keeps in the cipher (ChaCha20 state,
     * Poly1305 key) by initialising it once more with an all-zero key.
     */
    static void scrub(ChaCha20Poly1305 cipher) {
        try {
            cipher.init(false, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[12]));
        } catch (RuntimeException ignored) {
            // nothing more can be done; the state holds no long-term key
        }
    }
}
