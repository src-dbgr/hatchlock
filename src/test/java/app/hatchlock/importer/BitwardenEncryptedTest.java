package app.hatchlock.importer;

import app.hatchlock.crypto.Secret;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Password-protected Bitwarden exports. The files are made in the test by an independent implementation of
 * Bitwarden's algorithm ({@code BaseVaultExportService.buildPasswordExport} and
 * {@code DefaultKeyGenerationService.deriveVaultExportKey} of bitwarden/clients): JCE PBKDF2 and
 * javax.crypto AES/CBC and HMAC, or Bouncy Castle's Argon2id used directly; then opened by
 * {@link BitwardenEncrypted}. Bitwarden's own fixture (src/test/resources/bitwarden/SOURCE.txt) has no published
 * password: it is checked for its structure and for the refusal of a wrong password. Malicious files are refused
 * before the KDF runs.
 */
public class BitwardenEncryptedTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String PLAIN = """
            {"encrypted":false,"folders":[],"items":[{"type":1,"name":"Encrypted login","favorite":false,
             "login":{"username":"eve","password":"pässwörd 😀","uris":[{"uri":"https://e.example"}]}}]}""";

    // ---- an independent implementation of the export ----

    static byte[] pbkdf2(String password, String salt, int iterations) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        // the JCE takes the password's characters and encodes them as UTF-8, as TextEncoder does
        return factory.generateSecret(new PBEKeySpec(password.toCharArray(), salt.getBytes(UTF_8), iterations, 256))
                .getEncoded();
    }

    static byte[] argon2(String password, String salt, int memoryMiB, int iterations, int parallelism) throws Exception {
        byte[] saltHash = MessageDigest.getInstance("SHA-256").digest(salt.getBytes(UTF_8));
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id).withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(saltHash).withMemoryAsKB(memoryMiB * 1024).withIterations(iterations)
                .withParallelism(parallelism).build());
        byte[] key = new byte[32];
        generator.generateBytes(password.getBytes(UTF_8), key);
        return key;
    }

    static byte[] hkdfExpand(byte[] prk, String info) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        mac.update(info.getBytes(UTF_8));
        mac.update((byte) 1);
        return mac.doFinal(); // 32 bytes: one block
    }

    static String encString(byte[] encKey, byte[] macKey, byte[] plaintext) throws Exception {
        byte[] iv = new byte[16];
        RANDOM.nextBytes(iv);
        Cipher aes = Cipher.getInstance("AES/CBC/PKCS5Padding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encKey, "AES"), new IvParameterSpec(iv));
        byte[] ct = aes.doFinal(plaintext);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
        mac.update(iv);
        mac.update(ct);
        Base64.Encoder b64 = Base64.getEncoder();
        return "2." + b64.encodeToString(iv) + "|" + b64.encodeToString(ct) + "|" + b64.encodeToString(mac.doFinal());
    }

    /** A password-protected export of {@code plaintext}, made as Bitwarden makes it. */
    static ObjectNode export(byte[] key, String salt, byte[] plaintext) throws Exception {
        byte[] encKey = hkdfExpand(key, "enc");
        byte[] macKey = hkdfExpand(key, "mac");
        ObjectNode file = JSON.createObjectNode();
        file.put("encrypted", true);
        file.put("passwordProtected", true);
        file.put("salt", salt);
        file.put("kdfType", 0);
        file.put("kdfIterations", 600000);
        file.put("encKeyValidation_DO_NOT_EDIT", encString(encKey, macKey, "2f1c3b0e-0d5b-4d0e-9a1c-cd1e2f3a4b5c".getBytes(UTF_8)));
        file.put("data", encString(encKey, macKey, plaintext));
        return file;
    }

    public static ObjectNode pbkdf2Export(String password, int iterations) throws Exception {
        String salt = Base64.getEncoder().encodeToString(new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16});
        ObjectNode file = export(pbkdf2(password, salt, iterations), salt, PLAIN.getBytes(UTF_8));
        file.put("kdfIterations", iterations);
        return file;
    }

    public static byte[] bytes(ObjectNode file) throws Exception {
        return JSON.writerWithDefaultPrettyPrinter().writeValueAsBytes(file);
    }

    static Secret password(String text) {
        return Secret.wrap(text.getBytes(UTF_8));
    }

    // ---- tests ----

    @Test
    void opensAnExportWithPbkdf2() throws Exception {
        byte[] file = bytes(pbkdf2Export("export pässword", 5000));
        assertEquals(ImportFile.Type.BITWARDEN_ENCRYPTED, ImportFile.typeOf(file));
        byte[] plain;
        try (Secret password = password("export pässword")) {
            plain = ImportFile.decrypt(file, password);
        }
        assertEquals(PLAIN, new String(plain, UTF_8));
        try (EntryImportResult result = BitwardenJson.parse(plain)) {
            assertEquals("Encrypted login", result.items().getFirst().content().title());
            assertArrayEquals("pässwörd 😀".toCharArray(), result.items().getFirst().password());
        }
    }

    @Test
    void opensAnExportWithArgon2id() throws Exception {
        String salt = "c2FsdHNhbHRzYWx0c2FsdA==";
        ObjectNode file = export(argon2("argon pass", salt, 16, 2, 1), salt, PLAIN.getBytes(UTF_8));
        file.put("kdfType", 1);
        file.put("kdfIterations", 2);
        file.put("kdfMemory", 16);
        file.put("kdfParallelism", 1);
        try (Secret password = password("argon pass")) {
            assertEquals(PLAIN, new String(BitwardenEncrypted.decrypt(bytes(file), password), UTF_8));
        }
    }

    @Test
    void aFixedVectorOfBitwardensAlgorithm() throws Exception {
        // PBKDF2-SHA-256("password", "Oy0xcgVRzxQ+9NpB5GLehw==" as UTF-8, 100 000) and its stretched keys,
        // computed once with Python's hashlib and hmac (an implementation independent of this one and of the JCE)
        byte[] key = pbkdf2("password", "Oy0xcgVRzxQ+9NpB5GLehw==", 100_000);
        byte[] mine = app.hatchlock.crypto.ForeignKdf.pbkdf2Sha256("password".getBytes(UTF_8),
                "Oy0xcgVRzxQ+9NpB5GLehw==".getBytes(UTF_8), 100_000);
        assertArrayEquals(key, mine);
        assertEquals(PbkdfVector.KEY, java.util.HexFormat.of().formatHex(mine));
        assertEquals(PbkdfVector.ENC, java.util.HexFormat.of().formatHex(hkdfExpand(mine, "enc")));
        assertEquals(PbkdfVector.MAC, java.util.HexFormat.of().formatHex(hkdfExpand(mine, "mac")));
    }

    /** The vector of {@link #aFixedVectorOfBitwardensAlgorithm}, from Python (hashlib.pbkdf2_hmac, hmac). */
    static final class PbkdfVector {
        static final String KEY = "42c44d36f2871919adb051cb90c3c14110a6f57056622cb90f91aeeb837fa86b";
        static final String ENC = "2dbc84bdc068c7cc8e675b8e014bf101e6e06cb1451463bcc7a786c7885d4fdd";
        static final String MAC = "8aaf9c332e17a816288f4c2cab9e021c3d49d3a767addb4e06eb4d95def424ca";
    }

    @Test
    void bitwardensOwnFixtureIsRecognisedAndAWrongPasswordIsRefusedByTheMac() throws Exception {
        byte[] file = BitwardenJsonTest.resource("bitwarden-clients-password-protected.json");
        assertEquals(ImportFile.Type.BITWARDEN_ENCRYPTED, ImportFile.typeOf(file));
        try (Secret password = password("not the password")) {
            assertThrows(BitwardenEncrypted.WrongPasswordException.class, () -> BitwardenEncrypted.decrypt(file, password));
        }
    }

    @Test
    void aWrongPasswordAndADamagedFileAreRefusedBeforeDecrypting() throws Exception {
        ObjectNode file = pbkdf2Export("right", 5000);
        try (Secret wrong = password("wrong")) {
            assertThrows(BitwardenEncrypted.WrongPasswordException.class, () -> BitwardenEncrypted.decrypt(bytes(file), wrong));
        }
        String data = file.get("data").asText();
        String[] parts = data.substring(2).split("\\|");
        byte[] ct = Base64.getDecoder().decode(parts[1]);
        ct[0] ^= 1;
        file.put("data", "2." + parts[0] + "|" + Base64.getEncoder().encodeToString(ct) + "|" + parts[2]);
        try (Secret right = password("right")) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> BitwardenEncrypted.decrypt(bytes(file), right));
            assertTrue(e.getMessage().contains("MAC"), e.getMessage());
        }
    }

    private static void refusedQuickly(ObjectNode file, String message) throws Exception {
        byte[] bytes = bytes(file);
        long start = System.nanoTime();
        try (Secret password = password("x")) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> BitwardenEncrypted.decrypt(bytes, password));
            assertTrue(e.getMessage().contains(message), e.getMessage());
        }
        assertTrue(System.nanoTime() - start < 2_000_000_000L, "refused before the KDF");
    }

    @Test
    void maliciousParametersAreRefusedBeforeTheKdfRuns() throws Exception {
        ObjectNode file = pbkdf2Export("p", 5000);
        file.put("kdfIterations", 2_000_001);
        refusedQuickly(file, "PBKDF2 iterations");
        file.put("kdfIterations", 4_999);
        refusedQuickly(file, "PBKDF2 iterations");
        file.put("kdfIterations", 99_999_999_999L);
        refusedQuickly(file, "kdfIterations");
        file.put("kdfType", 2);
        refusedQuickly(file, "kdfType");

        ObjectNode argon = pbkdf2Export("p", 5000);
        argon.put("kdfType", 1);
        argon.put("kdfIterations", 3);
        argon.put("kdfMemory", 1025);
        argon.put("kdfParallelism", 4);
        refusedQuickly(argon, "Argon2id memory");
        argon.put("kdfMemory", 64);
        argon.put("kdfIterations", 11);
        refusedQuickly(argon, "Argon2id iterations");
        argon.put("kdfIterations", 3);
        argon.put("kdfParallelism", 17);
        refusedQuickly(argon, "Argon2id parallelism");
        argon.remove("kdfMemory");
        refusedQuickly(argon, "kdfMemory");
    }

    @Test
    void truncatedOrMalformedEncStringsAreRefusedBeforeTheKdfRuns() throws Exception {
        ObjectNode file = pbkdf2Export("p", 5000);
        file.put("kdfIterations", 2_000_000); // the most expensive accepted: must never run here
        String data = file.get("data").asText();
        file.put("data", data.substring(0, data.lastIndexOf('|')));
        refusedQuickly(file, "truncated");
        file.put("data", data.replace("2.", "0."));
        refusedQuickly(file, "type 2");
        String[] parts = data.substring(2).split("\\|");
        file.put("data", "2." + parts[0] + "|" + parts[1].substring(0, parts[1].length() - 4) + "|" + parts[2]);
        refusedQuickly(file, "damaged");
        file.put("data", data);
        file.put("encKeyValidation_DO_NOT_EDIT", "2.!!|AAAA|AAAA");
        refusedQuickly(file, "base64");
        file.remove("encKeyValidation_DO_NOT_EDIT");
        refusedQuickly(file, "encKeyValidation_DO_NOT_EDIT");
    }

    @Test
    void aWrongPasswordCostsAlmostNothingAndTheRightOneLittleMoreThanTheFile() throws Exception {
        String salt = "c2FsdHNhbHRzYWx0c2FsdA==";
        byte[] plain = ImportMemoryTest.bitwardenLogins(CsvReader.MAX_INPUT_BYTES - 64 * 1024);
        byte[] file = bytes(withIterations(export(pbkdf2("big export", salt, 5000), salt, plain), 5000));
        assertTrue(file.length > 6 << 20);
        ImportFile.typeOf(file); // classes loaded
        long start = ImportMemoryTest.allocated();
        assertEquals(ImportFile.Type.BITWARDEN_ENCRYPTED, ImportFile.typeOf(file));
        long typeBytes = ImportMemoryTest.allocated() - start;
        start = ImportMemoryTest.allocated();
        try (Secret wrong = password("wrong")) {
            assertThrows(BitwardenEncrypted.WrongPasswordException.class, () -> BitwardenEncrypted.decrypt(file, wrong));
        }
        long wrongBytes = ImportMemoryTest.allocated() - start;
        start = ImportMemoryTest.allocated();
        byte[] decrypted;
        try (Secret right = password("big export")) {
            decrypted = BitwardenEncrypted.decrypt(file, right);
        }
        long rightBytes = ImportMemoryTest.allocated() - start;
        System.out.printf("encrypted export of %d bytes: type %d KiB, wrong password %d KiB, decryption %d MiB%n",
                file.length, typeBytes >> 10, wrongBytes >> 10, rightBytes >> 20);
        assertArrayEquals(plain, decrypted);
        assertTrue(typeBytes < 256 << 10, "the type without reading data or items");
        assertTrue(wrongBytes < 1 << 20, "data is never decoded for a wrong password");
        assertTrue(rightBytes < (long) file.length * BitwardenEncrypted.DECRYPT_BYTES_PER_BYTE, "within the heap check");
    }

    private static ObjectNode withIterations(ObjectNode file, int iterations) {
        file.put("kdfIterations", iterations);
        return file;
    }

    @Test
    void oversizedFilesAreRefused() {
        byte[] huge = new byte[BitwardenEncrypted.MAX_FILE_BYTES + 1];
        Arrays.fill(huge, (byte) ' ');
        huge[0] = '{';
        try (Secret password = password("x")) {
            assertThrows(IllegalArgumentException.class, () -> BitwardenEncrypted.decrypt(huge, password));
        }
        assertThrows(IllegalArgumentException.class, () -> ImportFile.typeOf(new byte[ImportFile.MAX_FILE_BYTES + 1]));
    }
}
