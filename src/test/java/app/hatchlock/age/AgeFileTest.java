package app.hatchlock.age;

import app.hatchlock.crypto.Secret;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.stream.Stream;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class AgeFileTest {

    private static final int TEST_LOG_N = 10;
    private static final int MAX = 10 * 1024 * 1024;
    private static final SecureRandom RANDOM = new SecureRandom();

    // ---- official test vectors (C2SP CCTV, see src/test/resources/age/cctv/SOURCE.txt) ----

    /** One vector: its metadata lines and the age file. */
    private record Vector(String name, Map<String, List<String>> meta, byte[] file) {
        String expect() {
            return meta.get("expect").getFirst();
        }

        String one(String key) {
            List<String> values = meta.get(key);
            return values == null ? null : values.getFirst();
        }
    }

    @TestFactory
    Stream<DynamicTest> officialTestVectors() throws IOException, URISyntaxException {
        Path folder = Path.of(AgeFileTest.class.getResource("/age/cctv/SOURCE.txt").toURI()).getParent();
        List<Path> files;
        try (Stream<Path> list = Files.list(folder)) {
            files = list.filter(file -> !file.getFileName().toString().endsWith(".txt")).sorted().toList();
        }
        assertEquals(80, files.size(), "vectors copied");
        return files.stream().map(file -> DynamicTest.dynamicTest(file.getFileName().toString(), () -> check(read(file))));
    }

    private static void check(Vector vector) throws Exception {
        if (vector.meta().containsKey("passphrase")) {
            checkWithPassphrase(vector);
        } else {
            // encrypted to an X25519 key: the full API refuses it; the header and payload layers are
            // checked with the file key the vector states
            assertThrows(AgeException.class, () -> decrypt(vector.file(), "password"));
            checkWithFileKey(vector);
        }
    }

    private static void checkWithPassphrase(Vector vector) throws Exception {
        String passphrase = vector.one("passphrase");
        if ("yes".equals(vector.one("armored"))) { // armor_scrypt: ASCII armor is not supported
            AgeException e = assertThrows(AgeException.class, () -> decrypt(vector.file(), passphrase));
            assertEquals(AgeException.Reason.AGE_UNSUPPORTED, e.reason());
            return;
        }
        switch (vector.expect()) {
            case "success" -> assertEquals(vector.one("payload"), sha256(decrypt(vector.file(), passphrase)));
            case "no match" -> {
                AgeException e = assertThrows(AgeException.class, () -> decrypt(vector.file(), passphrase));
                // "Scrypt" in upper case is an unknown stanza type: nothing in the file is for a passphrase
                assertTrue(Set.of(AgeException.Reason.WRONG_EXPORT_PASSPHRASE, AgeException.Reason.AGE_UNSUPPORTED)
                        .contains(e.reason()), e.reason().name());
            }
            case "header failure" -> {
                AgeException e = assertThrows(AgeException.class, () -> decrypt(vector.file(), passphrase));
                assertTrue(Set.of(AgeException.Reason.AGE_DAMAGED, AgeException.Reason.AGE_WORK_FACTOR_TOO_HIGH)
                                .contains(e.reason()),
                        e.reason() + ": " + e.getMessage());
                if (vector.name().startsWith("scrypt_work_factor_") && !vector.name().endsWith("_23")
                        && !vector.name().endsWith("_overflow")) {
                    assertEquals(AgeException.Reason.AGE_DAMAGED, e.reason(), "malformed, not merely out of range");
                }
            }
            default -> fail("unexpected " + vector.expect());
        }
    }

    private static void checkWithFileKey(Vector vector) throws Exception {
        String fileKeyHex = vector.one("file key");
        if (fileKeyHex == null) {
            assertEquals("header failure", vector.expect(), vector.name());
            assertThrows(AgeException.class, () -> AgeHeader.parse(vector.file()));
            return;
        }
        byte[] fileKey = Hex.decode(fileKeyHex);
        ByteArrayOutputStream released = new ByteArrayOutputStream();
        AgeStream.Sink sink = (plaintext, length) -> released.write(plaintext, 0, length);
        switch (vector.expect()) {
            case "success" -> {
                AgeHeader header = AgeHeader.parse(vector.file());
                assertTrue(header.macMatches(fileKey));
                AgeStream.open(fileKey, vector.file(), header.end(), sink);
                assertEquals(vector.one("payload"), sha256(released.toByteArray()));
            }
            case "HMAC failure" -> assertFalse(AgeHeader.parse(vector.file()).macMatches(fileKey));
            case "payload failure" -> {
                AgeHeader header = AgeHeader.parse(vector.file());
                assertTrue(header.macMatches(fileKey));
                AgeException e = assertThrows(AgeException.class,
                        () -> AgeStream.open(fileKey, vector.file(), header.end(), sink));
                assertEquals(AgeException.Reason.AGE_DAMAGED, e.reason());
                assertEquals(vector.one("payload"), sha256(released.toByteArray()), "plaintext released before the error");
            }
            case "header failure" -> {
                String name = vector.name();
                if (name.startsWith("stanza_") || name.startsWith("hmac_") || name.equals("header_crlf")) {
                    // malformed header: refused by the parser itself, before any MAC or payload
                    AgeException e = assertThrows(AgeException.class, () -> AgeHeader.parse(vector.file()));
                    assertEquals(AgeException.Reason.AGE_DAMAGED, e.reason(), name + ": " + e.getMessage());
                } else if (name.equals("empty") || name.equals("version_unsupported")) {
                    // not an age v1 file at all
                    AgeException e = assertThrows(AgeException.class, () -> AgeHeader.parse(vector.file()));
                    assertEquals(name.equals("empty") ? AgeException.Reason.NOT_AN_AGE_FILE : AgeException.Reason.AGE_UNSUPPORTED,
                            e.reason(), name + ": " + e.getMessage());
                } else if (name.equals("stream_no_nonce") || name.equals("stream_short_nonce")) {
                    // the header is well-formed; the payload nonce is missing or short
                    assertThrows(AgeException.class, () -> {
                        AgeHeader header = AgeHeader.parse(vector.file());
                        if (!header.macMatches(fileKey)) {
                            throw AgeException.damaged("mac");
                        }
                        AgeStream.open(fileKey, vector.file(), header.end(), sink);
                    });
                } else {
                    fail("unexpected header failure vector " + name);
                }
            }
            case "no match" -> {
                // X25519-specific; nothing to check without X25519
            }
            default -> fail("unexpected " + vector.expect());
        }
    }

    private static Vector read(Path file) {
        try {
            byte[] bytes = Files.readAllBytes(file);
            Map<String, List<String>> meta = new HashMap<>();
            int position = 0;
            while (true) {
                int end = indexOf(bytes, (byte) '\n', position);
                String line = new String(bytes, position, end - position, UTF_8);
                position = end + 1;
                if (line.isEmpty()) {
                    break;
                }
                int colon = line.indexOf(": ");
                meta.computeIfAbsent(line.substring(0, colon), key -> new ArrayList<>()).add(line.substring(colon + 2));
            }
            byte[] content = Arrays.copyOfRange(bytes, position, bytes.length);
            if (meta.containsKey("compressed")) {
                content = inflate(content);
            }
            return new Vector(file.getFileName().toString(), meta, content);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static int indexOf(byte[] bytes, byte value, int from) {
        for (int i = from; i < bytes.length; i++) {
            if (bytes[i] == value) {
                return i;
            }
        }
        throw new IllegalArgumentException("no line end");
    }

    private static byte[] inflate(byte[] compressed) {
        Inflater inflater = new Inflater();
        inflater.setInput(compressed);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[65536];
        try {
            while (!inflater.finished()) {
                int n = inflater.inflate(buffer);
                if (n == 0 && (inflater.needsInput() || inflater.needsDictionary())) {
                    throw new IllegalStateException("truncated zlib data");
                }
                out.write(buffer, 0, n);
            }
        } catch (DataFormatException e) {
            throw new IllegalStateException(e);
        } finally {
            inflater.end();
        }
        return out.toByteArray();
    }

    // ---- own files ----

    @Test
    void roundTripsContentOfEveryChunkBoundary() throws Exception {
        Random random = new Random(1);
        int chunk = AgeStream.CHUNK;
        for (int size : new int[]{0, 1, 100, chunk - 1, chunk, chunk + 1, 2 * chunk, 3 * chunk + 7}) {
            byte[] plaintext = new byte[size];
            random.nextBytes(plaintext);
            byte[] file = encrypt(plaintext, "correct horse battery staple");
            assertEquals(AgeStream.sealedLength(size), file.length - AgeHeader.parse(file).end(), "size " + size);
            assertArrayEquals(plaintext, decrypt(file, "correct horse battery staple"), "size " + size);
        }
    }

    @Test
    void writesASingleScryptStanzaAsTheSpecificationDescribes() throws Exception {
        byte[] file = encrypt("x".getBytes(US_ASCII), "correct horse battery staple");
        String header = new String(file, 0, AgeHeader.parse(file).end(), US_ASCII);
        String[] lines = header.split("\n");
        assertEquals(4, lines.length);
        assertEquals("age-encryption.org/v1", lines[0]);
        assertTrue(lines[1].matches("-> scrypt [A-Za-z0-9+/]{22} " + TEST_LOG_N), lines[1]);
        assertTrue(lines[2].matches("[A-Za-z0-9+/]{43}"), lines[2]);
        assertTrue(lines[3].matches("--- [A-Za-z0-9+/]{43}"), lines[3]);
        assertTrue(AgeFile.looksLikeAge(file));
        assertEquals(20, AgeFile.DEFAULT_LOG_N);
    }

    @Test
    void eachFileHasItsOwnSaltFileKeyAndNonce() throws Exception {
        byte[] first = encrypt(new byte[10], "correct horse battery staple");
        byte[] second = encrypt(new byte[10], "correct horse battery staple");
        assertFalse(Arrays.equals(Arrays.copyOf(first, 60), Arrays.copyOf(second, 60)));
        int end = AgeHeader.parse(first).end();
        assertFalse(Arrays.equals(Arrays.copyOfRange(first, end, first.length), Arrays.copyOfRange(second, end, second.length)));
    }

    @Test
    void aWrongPassphraseIsReportedAsSuch() throws Exception {
        byte[] file = encrypt("secret".getBytes(US_ASCII), "correct horse battery staple");
        AgeException e = assertThrows(AgeException.class, () -> decrypt(file, "correct horse battery stapler"));
        assertEquals(AgeException.Reason.WRONG_EXPORT_PASSPHRASE, e.reason());
        assertFalse(e.getMessage().contains("correct"));
    }

    @Test
    void thePassphraseIsNotNormalisedAsInTheAgeTool() throws Exception {
        byte[] file = encrypt("secret".getBytes(US_ASCII), "café au lait, bitte");
        assertEquals(AgeException.Reason.WRONG_EXPORT_PASSPHRASE,
                assertThrows(AgeException.class, () -> decrypt(file, "café au lait, bitte")).reason());
        assertArrayEquals("secret".getBytes(US_ASCII), decrypt(file, "café au lait, bitte"));
    }

    @Test
    void everyModificationIsDetected() throws Exception {
        byte[] plaintext = new byte[3 * AgeStream.CHUNK + 100];
        new Random(2).nextBytes(plaintext);
        byte[] file = encrypt(plaintext, "correct horse battery staple");
        int end = AgeHeader.parse(file).end();
        int sealed = AgeStream.CHUNK + AgeStream.TAG;
        int payload = end + AgeStream.NONCE_LENGTH;

        // a flipped bit anywhere in the header MAC, the payload nonce or any chunk
        for (int position : new int[]{end - 10, end + 3, payload + 5, payload + sealed + 5, payload + 2 * sealed + 5,
                payload + 3 * sealed + 5, file.length - 1}) {
            byte[] modified = file.clone();
            modified[position] ^= 1;
            assertDamaged(modified, "bit at " + position);
        }
        // truncated at a chunk boundary (the last full chunk is not final), or by one byte
        assertDamaged(Arrays.copyOf(file, payload + 3 * sealed), "last chunk removed");
        assertDamaged(Arrays.copyOf(file, payload + sealed), "two chunks removed");
        assertDamaged(Arrays.copyOf(file, file.length - 1), "one byte removed");
        assertDamaged(Arrays.copyOf(file, payload), "payload removed");
        assertDamaged(Arrays.copyOf(file, end + 5), "nonce cut");
        // reordered chunks
        byte[] swapped = file.clone();
        System.arraycopy(file, payload, swapped, payload + sealed, sealed);
        System.arraycopy(file, payload + sealed, swapped, payload, sealed);
        assertDamaged(swapped, "chunks swapped");
        // an extra chunk, trailing data
        byte[] extra = Arrays.copyOf(file, file.length + sealed);
        System.arraycopy(file, payload, extra, file.length, sealed);
        assertDamaged(extra, "extra chunk");
        assertDamaged(Arrays.copyOf(file, file.length + 1), "trailing byte");
        // a changed header line (the salt) changes the wrap key: the passphrase no longer fits
        byte[] salt = file.clone();
        salt[32] = (byte) (salt[32] == 'A' ? 'B' : 'A');
        assertThrows(AgeException.class, () -> decrypt(salt, "correct horse battery staple"));
    }

    private static void assertDamaged(byte[] file, String what) {
        AgeException e = assertThrows(AgeException.class, () -> decrypt(file, "correct horse battery staple"), what);
        assertEquals(AgeException.Reason.AGE_DAMAGED, e.reason(), what + ": " + e.getMessage());
    }

    @Test
    void contentAboveTheLimitIsRefusedBeforeDecrypting() throws Exception {
        byte[] file = encrypt(new byte[1000], "correct horse battery staple");
        try (Secret passphrase = AgeFile.passphrase("correct horse battery staple".toCharArray())) {
            assertEquals(AgeException.Reason.AGE_TOO_LARGE,
                    assertThrows(AgeException.class, () -> AgeFile.decrypt(file, passphrase, 999)).reason());
            assertEquals(1000, AgeFile.decrypt(file, passphrase, 1000).length);
        }
    }

    @Test
    void theFileLimitLeavesRoomSoThatTooMuchContentIsReportedAsSuch() throws Exception {
        int max = 5 * 1024 * 1024;
        assertEquals(max + 128 * 1024, AgeFile.maxFileLength(max)); // = MAX_AGE_BYTES in web/src/lib/csvImport.ts
        byte[] full = encrypt(new byte[max], "correct horse battery staple");
        assertTrue(full.length <= AgeFile.maxFileLength(max), "a full export fits");
        byte[] over = encrypt(new byte[max + 64 * 1024], "correct horse battery staple");
        assertTrue(over.length <= AgeFile.maxFileLength(max), "read in full, so that the reason can be given");
        try (Secret passphrase = AgeFile.passphrase("correct horse battery staple".toCharArray())) {
            assertEquals(AgeException.Reason.AGE_TOO_LARGE,
                    assertThrows(AgeException.class, () -> AgeFile.decrypt(over, passphrase, max)).reason());
            byte[] content = AgeFile.decrypt(full, passphrase, max);
            assertEquals(max, content.length); // the buffer itself, not a copy
        }
    }

    @Test
    void otherFilesAreNotAgeFiles() {
        byte[] csv = "folder,favorite,type,name\n".getBytes(US_ASCII);
        assertFalse(AgeFile.looksLikeAge(csv));
        assertFalse(AgeFile.looksLikeAge(new byte[0]));
        assertEquals(AgeException.Reason.NOT_AN_AGE_FILE,
                assertThrows(AgeException.class, () -> decrypt(csv, "x")).reason());
        byte[] armored = "-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n-----END AGE ENCRYPTED FILE-----\n".getBytes(US_ASCII);
        assertTrue(AgeFile.looksLikeAge(armored));
        assertEquals(AgeException.Reason.AGE_UNSUPPORTED, assertThrows(AgeException.class, () -> decrypt(armored, "x")).reason());
    }

    @Test
    void workFactorsOutsideTheAcceptedRangeAreRefusedBeforeAnyScryptRun() throws Exception {
        byte[] file = encrypt(new byte[1], "correct horse battery staple");
        String text = new String(file, US_ASCII);
        for (String logN : new String[]{"9", "21", "22", "30", "123"}) {
            byte[] changed = text.replaceFirst(" 10\n", " " + logN + "\n").getBytes(US_ASCII);
            AgeException e = assertThrows(AgeException.class, () -> decrypt(changed, "correct horse battery staple"));
            assertEquals(logN.equals("9") ? AgeException.Reason.AGE_UNSUPPORTED : AgeException.Reason.AGE_WORK_FACTOR_TOO_HIGH,
                    e.reason(), logN);
        }
    }

    @Test
    void aNewExportPassphraseNeedsTwelveCharacters() {
        try (Secret shortOne = AgeFile.passphrase("eleven char".toCharArray());
             Secret enough = AgeFile.passphrase("twelve chars".toCharArray())) {
            assertThrows(IllegalArgumentException.class, () -> AgeFile.requireStrongEnough(shortOne));
            AgeFile.requireStrongEnough(enough);
        }
        assertThrows(IllegalArgumentException.class, () -> AgeFile.passphrase(new char[0]));
        assertThrows(IllegalArgumentException.class, () -> AgeFile.passphraseFromUtf8(new byte[]{(byte) 0xC3}));
        char[] typed = "typed".toCharArray();
        AgeFile.passphrase(typed).close();
        assertArrayEquals(new char[5], typed, "wiped");
    }

    // ---- helpers ----

    private static byte[] encrypt(byte[] plaintext, String passphrase) {
        try (Secret secret = AgeFile.passphrase(passphrase.toCharArray())) {
            return AgeFile.encrypt(plaintext, secret, TEST_LOG_N, RANDOM);
        }
    }

    private static byte[] decrypt(byte[] file, String passphrase) throws AgeException {
        try (Secret secret = AgeFile.passphrase(passphrase.toCharArray())) {
            return AgeFile.decrypt(file, secret, MAX);
        }
    }

    private static String sha256(byte[] bytes) {
        try {
            return Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
