package app.hatchlock.age;

import app.hatchlock.crypto.Scrypt;
import app.hatchlock.crypto.Secret;
import app.hatchlock.crypto.Utf8;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * Passphrase encryption in the age v1 file format (https://age-encryption.org/v1, specified as
 * C2SP "age"), used for the encrypted export. Only the scrypt recipient is implemented:
 * <pre>
 * age-encryption.org/v1
 * -> scrypt &lt;base64 salt (16 bytes)&gt; &lt;log2 N&gt;
 * &lt;base64 ChaCha20-Poly1305(wrap key, nonce 0, file key)&gt;
 * --- &lt;base64 header MAC&gt;
 * &lt;payload: 16-byte nonce, STREAM of ChaCha20-Poly1305 chunks&gt;
 *
 * file key = 16 random bytes
 * wrap key = scrypt(N = 2^logN, r = 8, p = 1, dkLen = 32,
 *                   S = "age-encryption.org/v1/scrypt" || salt, P = passphrase)
 * </pre>
 * The files open with the official tool ({@code age -d}), and files made with {@code age -p}
 * open here, as long as their work factor is within {@link #MIN_LOG_N}..{@link #MAX_LOG_N}
 * (the tool's default is 18).
 * <p>
 * <b>Passphrase bytes.</b> age takes the passphrase as the UTF-8 bytes typed, without Unicode
 * normalisation, so the passphrase here is not normalised either (unlike the master passphrase,
 * {@link Secret#fromPassphrase}). Normalising would make a file whose passphrase contains a
 * decomposed character unreadable for the age tool.
 * <p>
 * Secrets (passphrase, wrap key, file key, payload key, plaintext) live in owned arrays and are
 * wiped after use; see {@link AgeStream#scrub} for the cipher state.
 */
public final class AgeFile {

    /**
     * Work factor of exports: 2^20, i.e. 1 GiB of scrypt memory, close to the vault's Argon2id
     * (1 GiB). The reference implementation decrypts up to 2^22 by default.
     */
    public static final int DEFAULT_LOG_N = 20;
    /** Highest work factor this app decrypts: bounded by its heap (scrypt needs 128 r N bytes). */
    public static final int MAX_LOG_N = Scrypt.MAX_LOG_N;
    /** Lowest work factor this app decrypts (the age tool writes 18, the official test files 10). */
    public static final int MIN_LOG_N = Scrypt.MIN_LOG_N;
    /** The shortest passphrase for a new export, in characters (code points), as for the master. */
    public static final int MIN_PASSPHRASE_CHARACTERS = 12;

    static final String SCRYPT = "scrypt";
    private static final byte[] SCRYPT_LABEL = "age-encryption.org/v1/scrypt".getBytes(US_ASCII);
    private static final Pattern WORK_FACTOR = Pattern.compile("[1-9][0-9]*");
    private static final int FILE_KEY_LENGTH = 16;
    private static final int SALT_LENGTH = 16;

    private AgeFile() {
    }

    /**
     * A passphrase as age uses it: the UTF-8 bytes of exactly what was typed (not normalised,
     * not trimmed). The input array is wiped.
     *
     * @throws IllegalArgumentException if it is empty or not valid UTF-16
     */
    public static Secret passphrase(char[] typed) {
        try {
            if (typed.length == 0) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.VALUE_REQUIRED, "The export passphrase must not be empty.",
                        java.util.Map.of("what", "exportPassphrase"));
            }
            return Secret.wrap(Utf8.encode(typed));
        } finally {
            Arrays.fill(typed, '\0');
        }
    }

    /**
     * A passphrase received as UTF-8 bytes (e.g. in a request); checked to be valid UTF-8,
     * otherwise taken as it is. The input array is wiped.
     *
     * @throws IllegalArgumentException if it is empty or not valid UTF-8
     */
    public static Secret passphraseFromUtf8(byte[] utf8) {
        try {
            if (utf8.length == 0) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.VALUE_REQUIRED, "The export passphrase must not be empty.",
                        java.util.Map.of("what", "exportPassphrase"));
            }
            char[] check = Utf8.decode(utf8);
            Arrays.fill(check, '\0');
            return Secret.wrap(utf8.clone());
        } finally {
            Arrays.fill(utf8, (byte) 0);
        }
    }

    /**
     * Requires a passphrase for a new export of at least {@link #MIN_PASSPHRASE_CHARACTERS}
     * characters. Decryption accepts any passphrase, because a file made with the age tool may
     * have a shorter one.
     */
    public static void requireStrongEnough(Secret passphrase) {
        if (passphrase.characterCount() < MIN_PASSPHRASE_CHARACTERS) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_PASSPHRASE_TOO_SHORT, "The export passphrase needs at least "
                    + MIN_PASSPHRASE_CHARACTERS + " characters; several random words are best (for a suggestion: hatch"
                    + " passphrase).", java.util.Map.of("min", MIN_PASSPHRASE_CHARACTERS));
        }
    }

    /**
     * Room above the content that an accepted age file may take: the largest header that is
     * parsed (64 KiB) plus the nonce and the 16-byte tag per 64 KiB chunk (1296 bytes for 5 MiB),
     * rounded up to 128 KiB. The web frontend uses the same number ({@code MAX_AGE_BYTES} in
     * {@code web/src/lib/csvImport.ts}), so a file it lets through but whose content is too
     * large is refused here with {@code AGE_TOO_LARGE}, not with a bare {@code 413}.
     */
    public static final int FILE_OVERHEAD_BYTES = 128 * 1024;

    /** The largest age file accepted for at most {@code maxPlaintext} bytes of content (up to about 100 MiB). */
    public static int maxFileLength(int maxPlaintext) {
        return (int) Math.min(Integer.MAX_VALUE - 16, (long) maxPlaintext + FILE_OVERHEAD_BYTES);
    }

    /** True if {@code data} begins like an age file, binary or ASCII armored (no further check). */
    public static boolean looksLikeAge(byte[] data) {
        try {
            AgeHeader.parse(data);
            return true;
        } catch (AgeException e) {
            return e.reason() != AgeException.Reason.NOT_AN_AGE_FILE;
        }
    }

    /**
     * Encrypts {@code plaintext} with {@code passphrase} (scrypt work factor 2^{@code logN}).
     * The inputs are not modified; the caller wipes them. The result is not secret.
     */
    public static byte[] encrypt(byte[] plaintext, Secret passphrase, int logN, SecureRandom random) {
        if (logN < MIN_LOG_N || logN > MAX_LOG_N) {
            throw new IllegalArgumentException("Work factor 2^" + logN + " outside 2^" + MIN_LOG_N + " to 2^" + MAX_LOG_N);
        }
        byte[] fileKey = new byte[FILE_KEY_LENGTH];
        byte[] salt = new byte[SALT_LENGTH];
        byte[] nonce = new byte[AgeStream.NONCE_LENGTH];
        random.nextBytes(fileKey);
        random.nextBytes(salt);
        random.nextBytes(nonce);
        try {
            byte[] body = wrap(passphrase, salt, logN, fileKey);
            byte[] header = AgeHeader.write(
                    List.of(new AgeHeader.Stanza(List.of(SCRYPT, AgeHeader.encode(salt), Integer.toString(logN)), body)),
                    fileKey);
            long length = header.length + AgeStream.sealedLength(plaintext.length);
            if (length > Integer.MAX_VALUE - 16) {
                throw new IllegalArgumentException("Too large to encrypt");
            }
            byte[] file = Arrays.copyOf(header, (int) length);
            AgeStream.seal(fileKey, nonce, plaintext, file, header.length);
            return file;
        } finally {
            Arrays.fill(fileKey, (byte) 0);
        }
    }

    /**
     * Decrypts an age file made with a passphrase. The result is wiped by the caller; on any
     * error nothing is returned and every buffer is wiped.
     *
     * @param maxPlaintext the largest content accepted, in bytes
     * @throws AgeException with the reason (see {@link AgeException.Reason})
     */
    public static byte[] decrypt(byte[] file, Secret passphrase, int maxPlaintext) throws AgeException {
        AgeHeader header = AgeHeader.parse(file);
        byte[] fileKey = fileKey(header, file.length - header.end(), passphrase, maxPlaintext);
        try {
            Output output = new Output(Math.max(0, (int) AgeStream.plaintextLength(file.length - header.end())));
            try {
                AgeStream.open(fileKey, file, header.end(), output);
                return output.toByteArray();
            } finally {
                output.wipe();
            }
        } finally {
            Arrays.fill(fileKey, (byte) 0);
        }
    }

    /**
     * The checks of the header (one scrypt stanza, its salt, work factor and body), of the size, the unwrapping of the
     * file key and the header MAC: the file key, which the caller wipes.
     */
    private static byte[] fileKey(AgeHeader header, long payloadLength, Secret passphrase, long maxPlaintext)
            throws AgeException {
        AgeHeader.Stanza stanza = scryptStanza(header);
        byte[] salt = AgeHeader.decodeCanonical(stanza.arguments().get(1));
        if (salt.length != SALT_LENGTH) {
            throw AgeException.damaged("the scrypt salt is not 16 bytes long");
        }
        int logN = workFactor(stanza.arguments().get(2));
        if (stanza.body().length != FILE_KEY_LENGTH + AgeStream.TAG) { // before decrypting: partitioning oracles
            throw AgeException.damaged("the wrapped file key has the wrong length");
        }
        long plaintextLength = AgeStream.plaintextLength(payloadLength);
        if (plaintextLength > maxPlaintext) {
            throw new AgeException(AgeException.Reason.AGE_TOO_LARGE, "The encrypted file is larger than "
                    + (maxPlaintext >> 20) + " MiB.");
        }
        byte[] fileKey = unwrap(passphrase, salt, logN, stanza.body());
        if (!header.macMatches(fileKey)) {
            Arrays.fill(fileKey, (byte) 0);
            throw AgeException.damaged("the header MAC does not match");
        }
        return fileKey;
    }

    // ------------------------------------------------------------------ streaming

    /**
     * Encrypts a content of known length as a stream: the header is made first (one scrypt run), so the length of
     * the file is known before a byte of content exists ({@link #fileLength}); {@link #open} then writes the header
     * and seals the content chunk by chunk into the sink. Memory: one chunk of plaintext and one sealed chunk,
     * reused, whatever the length. {@link #close()} wipes the file key.
     */
    public static final class Encryptor implements AutoCloseable {
        private final byte[] fileKey;
        private final byte[] nonce;
        private final byte[] header;
        private boolean opened;

        private Encryptor(byte[] fileKey, byte[] nonce, byte[] header) {
            this.fileKey = fileKey;
            this.nonce = nonce;
            this.header = header;
        }

        /** Length of the age file of a content of {@code plaintextLength} bytes. */
        public long fileLength(long plaintextLength) {
            return header.length + AgeStream.sealedLength(plaintextLength);
        }

        /**
         * Writes the header to {@code sink} and returns the stream of the content; its {@code close()} seals the last
         * chunk (and does not close {@code sink}). The content must be written once.
         */
        public Stream open(OutputStream sink) throws IOException {
            if (opened) {
                throw new IllegalStateException("An encryptor seals one file: a second stream would reuse its key and nonce");
            }
            opened = true;
            sink.write(header);
            return new Stream(new AgeStream.SealingStream(fileKey, nonce, sink));
        }

        @Override
        public void close() {
            Arrays.fill(fileKey, (byte) 0);
        }
    }

    /**
     * The content stream of an {@link Encryptor}: {@link #close()} seals the last chunk, {@link #abort()} ends it
     * without (a content that failed half-way must never become a valid, shorter file).
     */
    public static final class Stream extends OutputStream {
        private final AgeStream.SealingStream sealing;

        private Stream(AgeStream.SealingStream sealing) {
            this.sealing = sealing;
        }

        @Override
        public void write(int b) throws IOException {
            sealing.write(b);
        }

        @Override
        public void write(byte[] data, int offset, int count) throws IOException {
            sealing.write(data, offset, count);
        }

        /** Seals the last chunk; the content is complete. */
        @Override
        public void close() throws IOException {
            sealing.close();
        }

        /** Ends without sealing a last chunk and wipes the key and buffers; {@link #close()} after it does nothing. */
        public void abort() {
            sealing.abort();
        }
    }

    /**
     * {@link Encryptor} for a passphrase (scrypt work factor 2^{@code logN}).
     */
    public static Encryptor encryptor(Secret passphrase, int logN, SecureRandom random) {
        if (logN < MIN_LOG_N || logN > MAX_LOG_N) {
            throw new IllegalArgumentException("Work factor 2^" + logN + " outside 2^" + MIN_LOG_N + " to 2^" + MAX_LOG_N);
        }
        byte[] fileKey = new byte[FILE_KEY_LENGTH];
        byte[] salt = new byte[SALT_LENGTH];
        byte[] nonce = new byte[AgeStream.NONCE_LENGTH];
        random.nextBytes(fileKey);
        random.nextBytes(salt);
        random.nextBytes(nonce);
        boolean done = false;
        try {
            byte[] body = wrap(passphrase, salt, logN, fileKey);
            byte[] header = AgeHeader.write(
                    List.of(new AgeHeader.Stanza(List.of(SCRYPT, AgeHeader.encode(salt), Integer.toString(logN)), body)),
                    fileKey);
            done = true;
            return new Encryptor(fileKey, nonce, header);
        } finally {
            if (!done) {
                Arrays.fill(fileKey, (byte) 0);
            }
        }
    }

    /**
     * An age file on disk, opened with its passphrase once (one scrypt run) and then decrypted as often as needed by
     * streaming ({@link #stream()}): never the whole content in memory. Every chunk is verified before its plaintext
     * is handed out; truncation, a modified, missing or reordered chunk and trailing data end a stream with an
     * {@link IOException} whose cause is the {@link AgeException}. A caller that must not act on a partial content
     * reads a stream to its end before it acts (the import: nothing is written before both passes are through).
     * {@link #close()} wipes the file key.
     */
    public static final class Decryptor implements AutoCloseable {
        private final java.nio.file.Path file;
        private final byte[] fileKey;
        private final int headerEnd;
        private final long fileLength;

        private Decryptor(java.nio.file.Path file, byte[] fileKey, int headerEnd, long fileLength) {
            this.file = file;
            this.fileKey = fileKey;
            this.headerEnd = headerEnd;
            this.fileLength = fileLength;
        }

        /** Length of the content. */
        public long plaintextLength() {
            return AgeStream.plaintextLength(fileLength - headerEnd);
        }

        /** A new stream of the content, from its start; the caller closes it. */
        public InputStream stream() throws IOException {
            InputStream in = java.nio.file.Files.newInputStream(file);
            try {
                in.skipNBytes(headerEnd);
                return new AgeStream.OpeningStream(fileKey, in, fileLength - headerEnd);
            } catch (IOException | RuntimeException e) {
                in.close();
                throw e;
            }
        }

        @Override
        public void close() {
            Arrays.fill(fileKey, (byte) 0);
        }
    }

    /** Largest header read: one scrypt stanza needs a few hundred bytes. */
    private static final int MAX_HEADER_BYTES = 16 * 1024;

    /**
     * Opens an age file on disk with its passphrase (as {@link #decrypt}: the header, the work factor, the size, the
     * file key and the header MAC are checked now; the content when it is streamed).
     */
    public static Decryptor decryptor(java.nio.file.Path file, Secret passphrase, long maxPlaintext)
            throws AgeException, IOException {
        long length = java.nio.file.Files.size(file);
        byte[] head;
        try (InputStream in = java.nio.file.Files.newInputStream(file)) {
            head = in.readNBytes((int) Math.min(length, MAX_HEADER_BYTES));
        }
        AgeHeader header = AgeHeader.parse(head);
        byte[] fileKey = fileKey(header, length - header.end(), passphrase, maxPlaintext);
        return new Decryptor(file, fileKey, header.end(), length);
    }

    /** The single scrypt stanza; an scrypt stanza next to any other stanza is refused, as the specification requires. */
    static AgeHeader.Stanza scryptStanza(AgeHeader header) throws AgeException {
        List<AgeHeader.Stanza> stanzas = header.stanzas();
        boolean anyScrypt = stanzas.stream().anyMatch(stanza -> stanza.type().equals(SCRYPT));
        if (!anyScrypt) {
            throw new AgeException(AgeException.Reason.AGE_UNSUPPORTED, "This age file is encrypted to a key ("
                    + stanzas.getFirst().type() + "), not with a passphrase; this app only opens passphrase-encrypted files."
                    + " Decrypt it with age -d and import the CSV file.");
        }
        if (stanzas.size() != 1) {
            throw AgeException.damaged("a passphrase (scrypt) stanza must be the only one in the header");
        }
        AgeHeader.Stanza stanza = stanzas.getFirst();
        if (stanza.arguments().size() != 3) {
            throw AgeException.damaged("the scrypt stanza must have exactly two arguments");
        }
        return stanza;
    }

    /** log2 N: decimal digits without leading zeros, within the accepted range. */
    static int workFactor(String text) throws AgeException {
        if (!WORK_FACTOR.matcher(text).matches()) {
            throw AgeException.damaged("invalid scrypt work factor");
        }
        if (text.length() > 2 || Integer.parseInt(text) > MAX_LOG_N) {
            throw new AgeException(AgeException.Reason.AGE_WORK_FACTOR_TOO_HIGH, "The file's scrypt work factor (2^"
                    + text + ") is higher than this app can run (2^" + MAX_LOG_N + ", 1 GiB of memory). Decrypt it with"
                    + " age -d and import the CSV file.");
        }
        int logN = Integer.parseInt(text);
        if (logN < MIN_LOG_N) {
            throw new AgeException(AgeException.Reason.AGE_UNSUPPORTED, "The file's scrypt work factor (2^" + logN
                    + ") is lower than this app accepts (2^" + MIN_LOG_N + ").");
        }
        return logN;
    }

    private static byte[] wrap(Secret passphrase, byte[] salt, int logN, byte[] fileKey) {
        KeyParameter key = wrapKey(passphrase, salt, logN);
        ChaCha20Poly1305 cipher = new ChaCha20Poly1305();
        try {
            cipher.init(true, new ParametersWithIV(key, new byte[12]));
            byte[] body = new byte[FILE_KEY_LENGTH + AgeStream.TAG];
            int written = cipher.processBytes(fileKey, 0, fileKey.length, body, 0);
            cipher.doFinal(body, written);
            return body;
        } catch (InvalidCipherTextException e) {
            throw new IllegalStateException(e); // never when sealing
        } finally {
            AgeStream.scrub(cipher);
            Arrays.fill(key.getKey(), (byte) 0);
        }
    }

    private static byte[] unwrap(Secret passphrase, byte[] salt, int logN, byte[] body) throws AgeException {
        KeyParameter key = wrapKey(passphrase, salt, logN);
        ChaCha20Poly1305 cipher = new ChaCha20Poly1305();
        byte[] fileKey = new byte[FILE_KEY_LENGTH];
        try {
            cipher.init(false, new ParametersWithIV(key, new byte[12]));
            int written = cipher.processBytes(body, 0, body.length, fileKey, 0);
            cipher.doFinal(fileKey, written);
            return fileKey;
        } catch (InvalidCipherTextException e) {
            Arrays.fill(fileKey, (byte) 0);
            throw new AgeException(AgeException.Reason.WRONG_EXPORT_PASSPHRASE,
                    "Wrong passphrase for this file (or it was not encrypted with a passphrase you know).");
        } finally {
            AgeStream.scrub(cipher);
            Arrays.fill(key.getKey(), (byte) 0);
        }
    }

    /** scrypt(passphrase, "age-encryption.org/v1/scrypt" || salt, 2^logN, 8, 1, 32); the caller wipes the key. */
    private static KeyParameter wrapKey(Secret passphrase, byte[] salt, int logN) {
        byte[] labelledSalt = new byte[SCRYPT_LABEL.length + salt.length];
        System.arraycopy(SCRYPT_LABEL, 0, labelledSalt, 0, SCRYPT_LABEL.length);
        System.arraycopy(salt, 0, labelledSalt, SCRYPT_LABEL.length, salt.length);
        byte[] key = Scrypt.derive(passphrase.bytes(), labelledSalt, logN, 32);
        try {
            return new KeyParameter(key);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    /** The decrypted content, in one array of the expected size. */
    private static final class Output implements AgeStream.Sink {
        private final byte[] bytes;
        private int length = 0;
        /** True once {@link #toByteArray()} gave out the buffer itself: then the caller wipes it. */
        private boolean handedOver = false;

        Output(int capacity) {
            this.bytes = new byte[capacity];
        }

        @Override
        public void write(byte[] plaintext, int count) throws AgeException {
            if (count > bytes.length - length) {
                throw AgeException.damaged("the content is longer than expected");
            }
            System.arraycopy(plaintext, 0, bytes, length, count);
            length += count;
        }

        /** The content: the buffer itself if it is exactly full (the usual case), else a copy. */
        byte[] toByteArray() {
            if (length == bytes.length) {
                handedOver = true;
                return bytes;
            }
            return Arrays.copyOf(bytes, length);
        }

        /** Wipes the buffer, unless it was handed over as the result. */
        void wipe() {
            if (!handedOver) {
                Arrays.fill(bytes, (byte) 0);
            }
        }
    }
}
