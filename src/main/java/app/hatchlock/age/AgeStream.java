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

    /**
     * The payload as a stream: the nonce, then each chunk sealed as soon as it is full and more content follows (only
     * then is it known not to be the last); {@link #close()} seals the last one. One plaintext and one sealed chunk,
     * reused and wiped at the end; the sink is not closed.
     */
    static final class SealingStream extends java.io.OutputStream {
        private final java.io.OutputStream sink;
        private final KeyParameter key;
        private final ChaCha20Poly1305 cipher = new ChaCha20Poly1305();
        private final byte[] plaintext = new byte[CHUNK];
        private final byte[] sealed = new byte[SEALED_CHUNK];
        private int length;
        private long counter;
        private boolean closed;

        SealingStream(byte[] fileKey, byte[] nonce, java.io.OutputStream sink) throws java.io.IOException {
            this.sink = sink;
            this.key = payloadKey(fileKey, nonce);
            sink.write(nonce);
        }

        @Override
        public void write(int b) throws java.io.IOException {
            write(new byte[]{(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] data, int offset, int count) throws java.io.IOException {
            java.util.Objects.checkFromIndexSize(offset, count, data.length);
            if (closed) {
                throw new java.io.IOException("closed");
            }
            while (count > 0) {
                if (length == CHUNK) {
                    seal(false); // more follows: not the last chunk
                }
                int n = Math.min(count, CHUNK - length);
                System.arraycopy(data, offset, plaintext, length, n);
                length += n;
                offset += n;
                count -= n;
            }
        }

        private void seal(boolean last) throws java.io.IOException {
            try {
                cipher.init(true, new ParametersWithIV(key, chunkNonce(counter, last)));
                int written = cipher.processBytes(plaintext, 0, length, sealed, 0);
                written += cipher.doFinal(sealed, written);
                sink.write(sealed, 0, written);
            } catch (InvalidCipherTextException e) {
                throw new IllegalStateException(e); // never when sealing
            }
            counter++;
            length = 0;
        }

        /** Seals the last chunk (empty only if the whole content is) and wipes the buffers and the key. */
        @Override
        public void close() throws java.io.IOException {
            if (closed) {
                return;
            }
            closed = true;
            try {
                seal(true);
                sink.flush();
            } finally {
                wipe();
            }
        }

        /**
         * Ends the stream without sealing a last chunk: what was written stays a truncated file that no age reader
         * accepts. Wipes the buffers and the key. For a content that failed half-way; {@link #close()} after it does
         * nothing.
         */
        void abort() {
            if (closed) {
                return;
            }
            closed = true;
            wipe();
        }

        boolean closed() {
            return closed;
        }

        private void wipe() {
            scrub(cipher);
            Arrays.fill(key.getKey(), (byte) 0);
            Arrays.fill(plaintext, (byte) 0);
            Arrays.fill(sealed, (byte) 0);
        }
    }

    /**
     * The payload read from a stream of known length (nonce included): each chunk is verified before its plaintext
     * is handed out, the last one by its position (the length tells which it is). Errors as {@link #open}, as an
     * {@link java.io.IOException} with the {@link AgeException} as its cause. One sealed and one plaintext chunk,
     * reused; {@link #close()} wipes them and closes the source.
     */
    static final class OpeningStream extends java.io.InputStream {
        private final java.io.InputStream source;
        private final ChaCha20Poly1305 cipher = new ChaCha20Poly1305();
        private final byte[] sealed = new byte[SEALED_CHUNK];
        private final byte[] plaintext = new byte[CHUNK];
        private KeyParameter key;
        private long remaining;
        private long counter;
        private int position;
        private int available;
        private boolean finished;

        OpeningStream(byte[] fileKey, java.io.InputStream source, long payloadLength) throws java.io.IOException {
            this.source = source;
            if (payloadLength < NONCE_LENGTH) {
                throw damaged("the payload nonce is missing");
            }
            byte[] nonce = source.readNBytes(NONCE_LENGTH);
            if (nonce.length != NONCE_LENGTH) {
                throw damaged("the file is truncated");
            }
            this.key = payloadKey(fileKey, nonce);
            this.remaining = payloadLength - NONCE_LENGTH;
        }

        private static java.io.IOException damaged(String what) {
            AgeException e = AgeException.damaged(what);
            return new java.io.IOException(e.getMessage(), e);
        }

        @Override
        public int read() throws java.io.IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] out, int offset, int count) throws java.io.IOException {
            java.util.Objects.checkFromIndexSize(offset, count, out.length);
            if (count == 0) {
                return 0;
            }
            while (position == available) {
                if (finished) {
                    return -1;
                }
                next();
            }
            int n = Math.min(count, available - position);
            System.arraycopy(plaintext, position, out, offset, n);
            position += n;
            return n;
        }

        private void next() throws java.io.IOException {
            boolean last = remaining <= SEALED_CHUNK;
            int length = (int) Math.min(remaining, SEALED_CHUNK);
            if (length < TAG) {
                throw damaged(counter == 0 ? "the encrypted content is missing" : "the file is truncated");
            }
            if (last && length == TAG && counter > 0) {
                throw damaged("the last chunk is empty");
            }
            if (source.readNBytes(sealed, 0, length) != length) {
                throw damaged("the file is truncated");
            }
            cipher.init(false, new ParametersWithIV(key, chunkNonce(counter, last)));
            int written = cipher.processBytes(sealed, 0, length, plaintext, 0);
            try {
                cipher.doFinal(plaintext, written);
            } catch (InvalidCipherTextException e) {
                Arrays.fill(plaintext, (byte) 0);
                throw damaged(last ? "the file is truncated or a chunk failed its check"
                        : "a chunk of the encrypted content failed its check");
            }
            if (last && source.read() != -1) {
                Arrays.fill(plaintext, (byte) 0);
                throw damaged("data after the end of the encrypted content");
            }
            remaining -= length; // only now: a chunk is handed out after every check passed
            counter++;
            position = 0;
            available = length - TAG;
            finished = last;
        }

        @Override
        public void close() throws java.io.IOException {
            try {
                source.close();
            } finally {
                scrub(cipher);
                if (key != null) {
                    Arrays.fill(key.getKey(), (byte) 0);
                }
                Arrays.fill(plaintext, (byte) 0);
                Arrays.fill(sealed, (byte) 0);
            }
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
