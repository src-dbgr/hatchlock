package app.hatchlock.importer;

import app.hatchlock.crypto.ForeignKdf;
import app.hatchlock.crypto.Hkdf;
import app.hatchlock.crypto.Hmac;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.HeapCheck;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.paddings.PKCS7Padding;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Opens a password-protected encrypted Bitwarden export ({@code "encrypted": true, "passwordProtected": true}),
 * following Bitwarden's open-source clients ({@code BaseVaultExportService.buildPasswordExport},
 * {@code DefaultKeyGenerationService.deriveVaultExportKey}, GPL-3.0):
 * <pre>
 * key     = PBKDF2-HMAC-SHA-256(UTF-8(password), UTF-8(salt as written in the file), kdfIterations, 32)    kdfType 0
 *         | Argon2id(UTF-8(password), SHA-256(UTF-8(salt)), kdfMemory MiB, kdfIterations, kdfParallelism, 32)  kdfType 1
 * encKey  = HKDF-Expand-SHA-256(key, "enc", 32),  macKey = HKDF-Expand-SHA-256(key, "mac", 32)
 * EncString type 2 = "2." base64(iv, 16 bytes) "|" base64(AES-256-CBC-PKCS7(encKey, iv, plaintext)) "|"
 *                    base64(HMAC-SHA-256(macKey, iv || ciphertext))
 * encKeyValidation_DO_NOT_EDIT = EncString of a random GUID;  data = EncString of the unencrypted JSON export
 * </pre>
 * <b>Order of the checks</b> (concept entry-model-2, section 11): the file size and the heap check, then the top
 * level read by streaming ({@link TopLevel}: the items of a plain file and the large {@code data} string are never
 * read into memory), the structure of both EncStrings from their bytes (lengths of IV, MAC and ciphertext),
 * every KDF parameter against {@link ForeignKdf}'s bounds - all before the one expensive step, the KDF. Then the
 * MAC of the small validation string (constant time): a mismatch is a wrong password, and nothing of
 * {@code data} has been decoded. Only then is {@code data} decoded from the file's bytes (no String, no split,
 * no re-encoding), its MAC checked (constant time) and decrypted. Keys, the plaintext buffers and the password
 * bytes are wiped.
 */
public final class BitwardenEncrypted {

    /** Largest decrypted content: the 5 MiB of any import. */
    public static final int MAX_PLAINTEXT_BYTES = CsvReader.MAX_INPUT_BYTES;
    /** Largest file: the base64 of the largest ciphertext and some JSON around it. */
    public static final int MAX_FILE_BYTES = (MAX_PLAINTEXT_BYTES + 16) / 3 * 4 + 64 * 1024;
    /**
     * Heap a decryption allocates per byte of the file, at most: the ciphertext (three quarters), the padded and
     * the exact plaintext (three quarters each), and the top-level scan (a few kilobytes).
     */
    static final int DECRYPT_BYTES_PER_BYTE = 3;
    private static final int MAX_VALIDATION_CHARS = 1024;

    private BitwardenEncrypted() {
    }

    /**
     * The wrong password, or a validation string that does not belong to the file; also the wrong passphrase of an
     * encrypted Proton Pass export ({@link ProtonPassExport}).
     */
    public static final class WrongPasswordException extends IllegalArgumentException {
        WrongPasswordException() {
            this("Wrong password for this Bitwarden export");
        }

        WrongPasswordException(String message) {
            super(message);
        }
    }

    /**
     * Decrypts the export.
     *
     * @param file     the file; not modified, the caller wipes it
     * @param password the export's password as typed (UTF-8, not normalised)
     * @return the unencrypted JSON export; the caller wipes it
     * @throws WrongPasswordException   if the password does not open it
     * @throws IllegalArgumentException if the file is damaged, not such an export, or a parameter is out of bounds
     * @throws HeapCheck.Refused        if the app has too little memory for it now
     */
    public static byte[] decrypt(byte[] file, Secret password) {
        if (file.length > MAX_FILE_BYTES) {
            throw BitwardenJson.fileTooLarge(MAX_FILE_BYTES / (1024 * 1024));
        }
        HeapCheck.require((long) file.length * DECRYPT_BYTES_PER_BYTE / HeapCheck.COST_FACTOR + 1);
        TopLevel top = TopLevel.scan(file);
        if (!top.encrypted() || !top.passwordProtected()) {
            BitwardenJson.type(top); // the message for an account-restricted export
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_NOT_PASSWORD_PROTECTED, "This Bitwarden export is not password-protected");
        }
        Parsed parsed = parse(top, file);
        return decrypt(parsed, file, password);
    }

    /** The values of the file, checked; nothing derived and {@code data} not decoded yet. */
    record Parsed(int kdfType, int iterations, int memoryMiB, int parallelism, byte[] salt, EncString validation,
                  Shape data) {
    }

    /** A decoded EncString of type 2. */
    record EncString(byte[] iv, byte[] ciphertext, byte[] mac) {
    }

    /** Where the three base64 parts of an EncString of type 2 are in the file, checked for their lengths. */
    record Shape(TopLevel.Range iv, TopLevel.Range ciphertext, TopLevel.Range mac, int ciphertextLength) {
    }

    static Parsed parse(TopLevel top, byte[] file) {
        String salt = top.salt();
        if (salt == null || salt.isEmpty()) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_DAMAGED, "The encrypted export has no valid \"salt\"");
        }
        if (top.validation() == null) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_DAMAGED, "The encrypted export has no \"encKeyValidation_DO_NOT_EDIT\"");
        }
        if (top.data() == null) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_DAMAGED, "The encrypted export has no \"data\"");
        }
        if (top.validation().length() > MAX_VALIDATION_CHARS) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_DAMAGED, "The encKeyValidation_DO_NOT_EDIT of the export is too long");
        }
        Shape validationShape = shape(file, top.validation(), "encKeyValidation_DO_NOT_EDIT", MAX_VALIDATION_CHARS);
        Shape dataShape = shape(file, top.data(), "data", MAX_PLAINTEXT_BYTES + 16);
        int kdfType = integer(top.kdfType(), "kdfType", 0, 1);
        int iterations = integer(top.kdfIterations(), "kdfIterations", 0, Integer.MAX_VALUE);
        int memory = 0;
        int parallelism = 0;
        if (kdfType == 0) {
            bound(iterations, ForeignKdf.MIN_PBKDF2_ITERATIONS, ForeignKdf.MAX_PBKDF2_ITERATIONS, "PBKDF2 iterations");
        } else {
            memory = integer(top.kdfMemory(), "kdfMemory", 0, Integer.MAX_VALUE);
            parallelism = integer(top.kdfParallelism(), "kdfParallelism", 0, Integer.MAX_VALUE);
            bound(memory, ForeignKdf.MIN_ARGON2_MEMORY_MIB, ForeignKdf.MAX_ARGON2_MEMORY_MIB, "Argon2id memory (MiB)");
            bound(iterations, ForeignKdf.MIN_ARGON2_ITERATIONS, ForeignKdf.MAX_ARGON2_ITERATIONS, "Argon2id iterations");
            bound(parallelism, ForeignKdf.MIN_ARGON2_PARALLELISM, ForeignKdf.MAX_ARGON2_PARALLELISM,
                    "Argon2id parallelism");
        }
        return new Parsed(kdfType, iterations, memory, parallelism, salt.getBytes(UTF_8),
                decode(file, validationShape, "encKeyValidation_DO_NOT_EDIT"), dataShape);
    }

    static byte[] decrypt(Parsed parsed, byte[] file, Secret password) {
        byte[] key = null;
        byte[] encKey = null;
        byte[] macKey = null;
        byte[] salt = parsed.salt();
        byte[] saltHash = null;
        try {
            if (parsed.kdfType() == 0) {
                key = ForeignKdf.pbkdf2Sha256(password.bytes(), salt, parsed.iterations());
            } else {
                saltHash = new byte[32];
                SHA256Digest digest = new SHA256Digest();
                digest.update(salt, 0, salt.length);
                digest.doFinal(saltHash, 0);
                key = ForeignKdf.argon2id(password.bytes(), saltHash, parsed.memoryMiB(), parsed.iterations(),
                        parsed.parallelism());
            }
            encKey = Hkdf.sha256().expand(key, "enc".getBytes(US_ASCII), 32);
            macKey = Hkdf.sha256().expand(key, "mac".getBytes(US_ASCII), 32);
            if (!macMatches(macKey, parsed.validation())) {
                throw new WrongPasswordException(); // data was never decoded
            }
            EncString data = decode(file, parsed.data(), "data");
            if (!macMatches(macKey, data)) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_DAMAGED, "The encrypted data of the export is damaged (its MAC does not match)");
            }
            return aesCbcDecrypt(encKey, data);
        } finally {
            wipe(key);
            wipe(encKey);
            wipe(macKey);
            wipe(saltHash);
        }
    }

    /** HMAC-SHA-256(macKey, iv || ciphertext) compared with the stored MAC in constant time. */
    static boolean macMatches(byte[] macKey, EncString value) {
        byte[] mac;
        try (Hmac hmac = new Hmac(new SHA256Digest(), macKey)) {
            hmac.update(value.iv());
            hmac.update(value.ciphertext());
            mac = hmac.doFinal();
        }
        return MessageDigest.isEqual(mac, value.mac());
    }

    static byte[] aesCbcDecrypt(byte[] encKey, EncString value) {
        PaddedBufferedBlockCipher cipher = new PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(AESEngine.newInstance()),
                new PKCS7Padding());
        KeyParameter keyParameter = new KeyParameter(encKey);
        byte[] out = new byte[cipher.getOutputSize(value.ciphertext().length)];
        try {
            cipher.init(false, new ParametersWithIV(keyParameter, value.iv()));
            int length = cipher.processBytes(value.ciphertext(), 0, value.ciphertext().length, out, 0);
            length += cipher.doFinal(out, length);
            if (length > MAX_PLAINTEXT_BYTES) {
                throw BitwardenJson.fileTooLarge(MAX_PLAINTEXT_BYTES / (1024 * 1024));
            }
            return Arrays.copyOf(out, length);
        } catch (InvalidCipherTextException e) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_DAMAGED, "The encrypted data of the export is damaged (padding)",
                    java.util.Map.of(), e);
        } finally {
            wipe(out);
            wipe(keyParameter.getKey());
            // overwrite the expanded AES key schedule that Bouncy Castle keeps
            cipher.init(false, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[16]));
        }
    }

    /**
     * The shape of {@code 2.iv|ciphertext|mac} in the file's bytes: type 2 only (AES-256-CBC with HMAC-SHA-256), three
     * parts of canonical padded base64 whose decoded lengths are a 16-byte IV, a 32-byte MAC and a ciphertext of whole
     * blocks of at most {@code maxCiphertext} bytes. Nothing is decoded.
     */
    static Shape shape(byte[] file, TopLevel.Range range, String what, int maxCiphertext) {
        int from = range.from();
        int to = range.to();
        if (to - from < 2 || file[from] != '2' || file[from + 1] != '.') {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_DAMAGED, "The " + what + " of the export is not an EncString of type 2"
                    + " (AES-256-CBC with HMAC-SHA-256)");
        }
        int first = indexOf(file, from + 2, to, (byte) '|');
        int second = first < 0 ? -1 : indexOf(file, first + 1, to, (byte) '|');
        if (second < 0 || indexOf(file, second + 1, to, (byte) '|') >= 0) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_DAMAGED, "The " + what + " of the export is damaged (truncated?)");
        }
        TopLevel.Range iv = new TopLevel.Range(from + 2, first);
        TopLevel.Range ciphertext = new TopLevel.Range(first + 1, second);
        TopLevel.Range mac = new TopLevel.Range(second + 1, to);
        int ivLength = decodedLength(file, iv, what);
        int ciphertextLength = decodedLength(file, ciphertext, what);
        int macLength = decodedLength(file, mac, what);
        if (ivLength != 16 || macLength != 32 || ciphertextLength == 0 || ciphertextLength % 16 != 0
                || ciphertextLength > maxCiphertext) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_DAMAGED, "The " + what + " of the export is damaged (truncated?)");
        }
        return new Shape(iv, ciphertext, mac, ciphertextLength);
    }

    static EncString decode(byte[] file, Shape shape, String what) {
        return new EncString(base64(file, shape.iv(), what), base64(file, shape.ciphertext(), what),
                base64(file, shape.mac(), what));
    }

    /**
     * The decoded length of a canonical padded base64 part, checked without decoding: a multiple of 4 characters of
     * the standard alphabet, padding only at the end, and the bits that padding leaves unused zero.
     */
    private static int decodedLength(byte[] file, TopLevel.Range range, String what) {
        int length = range.length();
        if (length == 0 || length % 4 != 0) {
            throw invalidBase64(what);
        }
        int padding = file[range.to() - 1] == '=' ? file[range.to() - 2] == '=' ? 2 : 1 : 0;
        for (int i = range.from(); i < range.to() - padding; i++) {
            if (sextet(file[i]) < 0) {
                throw invalidBase64(what);
            }
        }
        int last = sextet(file[range.to() - padding - 1]);
        if ((padding == 1 && (last & 0x3) != 0) || (padding == 2 && (last & 0xf) != 0)) {
            throw invalidBase64(what); // not canonical: unused bits set
        }
        return length / 4 * 3 - padding;
    }

    private static byte[] base64(byte[] file, TopLevel.Range range, String what) {
        try {
            ByteBuffer decoded = Base64.getDecoder().decode(ByteBuffer.wrap(file, range.from(), range.length()));
            return decoded.array().length == decoded.remaining() ? decoded.array()
                    : Arrays.copyOfRange(decoded.array(), decoded.position(), decoded.limit());
        } catch (IllegalArgumentException e) {
            throw invalidBase64(what);
        }
    }

    private static int sextet(byte b) {
        if (b >= 'A' && b <= 'Z') {
            return b - 'A';
        }
        if (b >= 'a' && b <= 'z') {
            return b - 'a' + 26;
        }
        if (b >= '0' && b <= '9') {
            return b - '0' + 52;
        }
        return b == '+' ? 62 : b == '/' ? 63 : -1;
    }

    private static IllegalArgumentException invalidBase64(String what) {
        return new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_DAMAGED, "The " + what + " of the export is damaged (invalid base64)");
    }

    private static int indexOf(byte[] bytes, int from, int to, byte b) {
        for (int i = from; i < to; i++) {
            if (bytes[i] == b) {
                return i;
            }
        }
        return -1;
    }

    private static int integer(Long value, String key, int min, int max) {
        if (value == null) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_DAMAGED, "The encrypted export has no valid \"" + key + "\"");
        }
        if (value < min || value > max) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KDF_PARAMETER, "The \"" + key + "\" of the encrypted export is not"
                    + " supported (" + value + ")", java.util.Map.of("parameter", key, "value", value, "min", min, "max", max));
        }
        return value.intValue();
    }

    private static void bound(int value, int min, int max, String what) {
        if (value < min || value > max) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KDF_PARAMETER, "The export's " + what + " (" + value + ") is outside what"
                    + " Hatchlock accepts (" + min + " to " + max + "). Export again in Bitwarden with its default settings.",
                    java.util.Map.of("parameter", what, "value", value, "min", min, "max", max));
        }
    }

    private static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
