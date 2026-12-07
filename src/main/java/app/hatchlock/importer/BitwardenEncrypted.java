package app.hatchlock.importer;

import app.hatchlock.crypto.ForeignKdf;
import app.hatchlock.crypto.Hkdf;
import app.hatchlock.crypto.Hmac;
import app.hatchlock.crypto.Secret;
import app.hatchlock.importer.SecretJson.Num;
import app.hatchlock.importer.SecretJson.Obj;
import app.hatchlock.importer.SecretJson.Str;
import app.hatchlock.vault.HeapCheck;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.paddings.PKCS7Padding;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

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
 * <b>Order of the checks</b> (concept entry-model-2, section 11): the file size, then the structure (both
 * EncStrings well-formed, lengths of IV, MAC and ciphertext), then every KDF parameter against
 * {@link ForeignKdf}'s bounds, then the heap check for the plaintext - all before the one expensive step, the
 * KDF. Then the MAC of the validation string (constant time): a mismatch is a wrong password; then the MAC
 * of the data (constant time) before anything is decrypted. Keys, the plaintext buffers and the password
 * bytes are wiped.
 */
public final class BitwardenEncrypted {

    /** Largest decrypted content: the 5 MiB of any import. */
    public static final int MAX_PLAINTEXT_BYTES = CsvReader.MAX_INPUT_BYTES;
    /** Largest file: the base64 of the largest ciphertext and some JSON around it. */
    public static final int MAX_FILE_BYTES = (MAX_PLAINTEXT_BYTES + 16) / 3 * 4 + 64 * 1024;
    private static final int MAX_SALT_CHARS = 1024;

    private BitwardenEncrypted() {
    }

    /** The wrong password, or a validation string that does not belong to the file. */
    public static final class WrongPasswordException extends IllegalArgumentException {
        WrongPasswordException() {
            super("Wrong password for this Bitwarden export");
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
     */
    public static byte[] decrypt(byte[] file, Secret password) {
        if (file.length > MAX_FILE_BYTES) {
            throw new IllegalArgumentException("The file is larger than " + MAX_FILE_BYTES / (1024 * 1024) + " MiB");
        }
        Parsed parsed;
        try (SecretJson.Document document = SecretJson.parse(file)) {
            Obj root = document.root();
            if (BitwardenJson.type(root) != BitwardenJson.Type.PASSWORD_PROTECTED) {
                throw new IllegalArgumentException("This Bitwarden export is not password-protected");
            }
            parsed = parse(root);
        }
        return decrypt(parsed, password);
    }

    /** The values of the file, checked; nothing derived yet. */
    record Parsed(int kdfType, int iterations, int memoryMiB, int parallelism, byte[] salt, EncString validation,
                  EncString data) {
    }

    /** A parsed EncString of type 2. */
    record EncString(byte[] iv, byte[] ciphertext, byte[] mac) {
    }

    static Parsed parse(Obj root) {
        String salt = string(root, "salt");
        if (salt.isEmpty() || salt.length() > MAX_SALT_CHARS) {
            throw new IllegalArgumentException("The salt of the export is empty or too long");
        }
        EncString validation = encString(string(root, "encKeyValidation_DO_NOT_EDIT"), "encKeyValidation_DO_NOT_EDIT",
                1024);
        EncString data = encString(string(root, "data"), "data", MAX_PLAINTEXT_BYTES + 16);
        int kdfType = integer(root, "kdfType", 0, 1);
        int iterations = integer(root, "kdfIterations", 0, Integer.MAX_VALUE);
        int memory = 0;
        int parallelism = 0;
        if (kdfType == 0) {
            bound(iterations, ForeignKdf.MIN_PBKDF2_ITERATIONS, ForeignKdf.MAX_PBKDF2_ITERATIONS, "PBKDF2 iterations");
        } else {
            memory = integer(root, "kdfMemory", 0, Integer.MAX_VALUE);
            parallelism = integer(root, "kdfParallelism", 0, Integer.MAX_VALUE);
            bound(memory, ForeignKdf.MIN_ARGON2_MEMORY_MIB, ForeignKdf.MAX_ARGON2_MEMORY_MIB, "Argon2id memory (MiB)");
            bound(iterations, ForeignKdf.MIN_ARGON2_ITERATIONS, ForeignKdf.MAX_ARGON2_ITERATIONS, "Argon2id iterations");
            bound(parallelism, ForeignKdf.MIN_ARGON2_PARALLELISM, ForeignKdf.MAX_ARGON2_PARALLELISM,
                    "Argon2id parallelism");
        }
        return new Parsed(kdfType, iterations, memory, parallelism, salt.getBytes(UTF_8), validation, data);
    }

    static byte[] decrypt(Parsed parsed, Secret password) {
        HeapCheck.require(parsed.data().ciphertext().length);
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
                throw new WrongPasswordException();
            }
            if (!macMatches(macKey, parsed.data())) {
                throw new IllegalArgumentException("The encrypted data of the export is damaged (its MAC does not match)");
            }
            return aesCbcDecrypt(encKey, parsed.data());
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
            byte[] plaintext = Arrays.copyOf(out, length);
            if (plaintext.length > MAX_PLAINTEXT_BYTES) {
                wipe(plaintext);
                throw new IllegalArgumentException("The export is larger than " + MAX_PLAINTEXT_BYTES / (1024 * 1024) + " MiB");
            }
            return plaintext;
        } catch (InvalidCipherTextException e) {
            throw new IllegalArgumentException("The encrypted data of the export is damaged (padding)", e);
        } finally {
            wipe(out);
            wipe(keyParameter.getKey());
            // overwrite the expanded AES key schedule that Bouncy Castle keeps
            cipher.init(false, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[16]));
        }
    }

    /**
     * Parses {@code 2.iv|ciphertext|mac}: type 2 only (AES-256-CBC with HMAC-SHA-256), canonical base64 with
     * padding, a 16-byte IV, a 32-byte MAC and a ciphertext of whole blocks of at most {@code maxCiphertext}.
     */
    static EncString encString(String text, String what, int maxCiphertext) {
        if (!text.startsWith("2.")) {
            throw new IllegalArgumentException("The " + what + " of the export is not an EncString of type 2"
                    + " (AES-256-CBC with HMAC-SHA-256)");
        }
        String[] parts = text.substring(2).split("\\|", -1);
        if (parts.length != 3) {
            throw new IllegalArgumentException("The " + what + " of the export is damaged (truncated?)");
        }
        if (parts[1].length() > (maxCiphertext + 2) / 3 * 4) {
            throw new IllegalArgumentException("The " + what + " of the export is too large");
        }
        byte[] iv = base64(parts[0], what);
        byte[] ciphertext = base64(parts[1], what);
        byte[] mac = base64(parts[2], what);
        if (iv.length != 16 || mac.length != 32 || ciphertext.length == 0 || ciphertext.length % 16 != 0
                || ciphertext.length > maxCiphertext) {
            throw new IllegalArgumentException("The " + what + " of the export is damaged (truncated?)");
        }
        return new EncString(iv, ciphertext, mac);
    }

    private static byte[] base64(String text, String what) {
        try {
            byte[] bytes = Base64.getDecoder().decode(text);
            if (!Base64.getEncoder().encodeToString(bytes).equals(text)) {
                throw new IllegalArgumentException("not canonical");
            }
            return bytes;
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("The " + what + " of the export is damaged (invalid base64)", e);
        }
    }

    private static String string(Obj root, String key) {
        if (!(root.get(key) instanceof Str(char[] chars))) {
            throw new IllegalArgumentException("The encrypted export has no \"" + key + "\"");
        }
        return new String(chars);
    }

    private static int integer(Obj root, String key, int min, int max) {
        if (!(root.get(key) instanceof Num(String literal)) || !literal.matches("[0-9]{1,10}")) {
            throw new IllegalArgumentException("The encrypted export has no valid \"" + key + "\"");
        }
        long value = Long.parseLong(literal);
        if (value < min || value > max) {
            throw new IllegalArgumentException("The \"" + key + "\" of the encrypted export is not supported ("
                    + literal + ")");
        }
        return (int) value;
    }

    private static void bound(int value, int min, int max, String what) {
        if (value < min || value > max) {
            throw new IllegalArgumentException("The export's " + what + " (" + value + ") is outside what Hatchlock"
                    + " accepts (" + min + " to " + max + "). Export again in Bitwarden with its default settings.");
        }
    }

    private static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
