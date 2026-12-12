package app.hatchlock.importer;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.importer.ProtonPassFixtures.Pgp;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.TestVaults;
import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.zip.CRC32;
import java.util.zip.Deflater;

import static app.hatchlock.importer.ProtonPassFixtures.PASSPHRASE;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The files of a Proton Pass export: the ZIP archive (as Proton writes it, and deflated), the encrypted export
 * (OpenPGP written by Bouncy Castle's own OpenPGP library in the shape of OpenPGP.js, and in variants), a wrong
 * passphrase, altered and refused messages, zip bombs, and the import through {@link ImportFile} with the
 * duplicate check of the preview.
 */
class ProtonPassExportTest {

    @TempDir
    Path dir;

    private static Secret passphrase(char[] chars) {
        return Secret.fromPassphrase(chars.clone());
    }

    private static byte[] protonZip(String name, byte[] data) {
        return ProtonPassFixtures.clientZip(ProtonPassFixtures.files(name, data));
    }

    private static int count(byte[] file) {
        try (ImportPreview plan = ImportFile.plan(file, List.of(), DuplicateMode.SKIP)) {
            return plan.count();
        }
    }

    // ------------------------------------------------------------------ ZIP

    @Test
    void theZipExportAsProtonPassWritesIt() throws Exception {
        byte[] zip = protonZip(ProtonPassExport.DATA_JSON, ProtonPassFixtures.json());
        assertEquals(ImportFile.Type.ZIP, ImportFile.typeOf(zip));
        assertFalse(ImportFile.typeOf(zip).encrypted());
        try (ImportPreview plan = ImportFile.plan(zip, List.of(), DuplicateMode.SKIP)) {
            assertEquals(ProtonPassJson.FORMAT, plan.format());
            assertEquals(11, plan.count());
            assertEquals(2, plan.skipped());
            assertEquals(new ImportPreview.Item("card", "Test Visa", "", ""), plan.item(5));
        }
    }

    @Test
    void aDeflatedZipWithAttachments() throws Exception {
        var files = ProtonPassFixtures.files("Proton Pass/files/share-personal.item-1.invoice.pdf",
                "%PDF-test".getBytes(UTF_8));
        files.put(ProtonPassExport.DATA_JSON, ProtonPassFixtures.json());
        assertEquals(11, count(ProtonPassFixtures.deflatedZip(files)));
    }

    @Test
    void theUnzippedJsonIsReadToo() throws Exception {
        byte[] json = ProtonPassFixtures.json();
        assertEquals(ImportFile.Type.JSON, ImportFile.typeOf(json));
        assertEquals(11, count(json));
    }

    @Test
    void aZipThatIsNoProtonPassExportIsRefused() throws Exception {
        byte[] other = ProtonPassFixtures.deflatedZip(java.util.Map.of("readme.txt", "hello".getBytes(UTF_8)));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> count(other));
        assertTrue(e.getMessage().contains("not a Proton Pass export"), e.getMessage());
        assertEquals(app.hatchlock.message.Code.NOT_A_PROTON_PASS_EXPORT, ((app.hatchlock.message.Coded) e).code());
        byte[] nested = protonZip(ProtonPassExport.DATA_JSON, protonZip(ProtonPassExport.DATA_JSON, "{}".getBytes(UTF_8)));
        assertThrows(IllegalArgumentException.class, () -> count(nested), "never an archive inside the archive");
        byte[] twice = ProtonPassFixtures.clientZip(new java.util.LinkedHashMap<>(java.util.Map.of(
                ProtonPassExport.DATA_JSON, "{}".getBytes(UTF_8))));
        byte[] truncated = Arrays.copyOf(twice, twice.length - 5);
        assertThrows(IllegalArgumentException.class, () -> count(truncated));
    }

    @Test
    void aZipBombIsStoppedAtTheLimit() throws Exception {
        // 64 MiB of zeros deflate to about 64 KiB; the central directory declares it honestly: refused by its size
        byte[] zeros = new byte[64 * 1024 * 1024];
        byte[] honest = ProtonPassFixtures.deflatedZip(ProtonPassFixtures.files(ProtonPassExport.DATA_JSON, zeros));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> count(honest));
        assertTrue(e.getMessage().contains("larger than"), e.getMessage());

        // the same data declared as 1 KiB: inflation stops after 1 KiB, never more
        byte[] lying = deflatedClaiming(zeros, 1024);
        e = assertThrows(IllegalArgumentException.class, () -> count(lying));
        assertTrue(e.getMessage().contains("larger than its declared size"), e.getMessage());
        assertEquals(java.util.Map.of("problem", "damaged"), ((app.hatchlock.message.Coded) e).data());
    }

    @Test
    void tooManyEntriesAreRefused() {
        var files = new java.util.LinkedHashMap<String, byte[]>();
        for (int i = 0; i <= ZipArchive.MAX_ENTRIES; i++) {
            files.put("Proton Pass/files/" + i, new byte[0]);
        }
        files.put(ProtonPassExport.DATA_JSON, "{\"vaults\":{}}".getBytes(UTF_8));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> count(ProtonPassFixtures.clientZip(files)));
        assertTrue(e.getMessage().contains("more than"), e.getMessage());
    }

    /** A ZIP archive with one deflated entry whose central directory claims {@code size} bytes. */
    private static byte[] deflatedClaiming(byte[] data, int size) {
        Deflater deflater = new Deflater(9, true);
        deflater.setInput(data);
        deflater.finish();
        ByteArrayOutputStream compressed = new ByteArrayOutputStream();
        byte[] buffer = new byte[1 << 16];
        while (!deflater.finished()) {
            compressed.write(buffer, 0, deflater.deflate(buffer));
        }
        deflater.end();
        byte[] deflated = compressed.toByteArray();
        byte[] name = ProtonPassExport.DATA_JSON.getBytes(UTF_8);
        CRC32 crc = new CRC32();
        crc.update(data, 0, size);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        u32(out, 0x04034b50);
        u16(out, 20);
        u16(out, 0);
        u16(out, 8);
        u32(out, 0);
        u32(out, (int) crc.getValue());
        u32(out, deflated.length);
        u32(out, size);
        u16(out, name.length);
        u16(out, 0);
        out.writeBytes(name);
        out.writeBytes(deflated);
        int directory = out.size();
        u32(out, 0x02014b50);
        u16(out, 20);
        u16(out, 20);
        u16(out, 0);
        u16(out, 8);
        u32(out, 0);
        u32(out, (int) crc.getValue());
        u32(out, deflated.length);
        u32(out, size);
        u16(out, name.length);
        u32(out, 0);
        u32(out, 0);
        u32(out, 0);
        u32(out, 0);
        out.writeBytes(name);
        int directorySize = out.size() - directory;
        u32(out, 0x06054b50);
        u32(out, 0);
        u16(out, 1);
        u16(out, 1);
        u32(out, directorySize);
        u32(out, directory);
        u16(out, 0);
        return out.toByteArray();
    }

    private static void u16(ByteArrayOutputStream out, int value) {
        out.write(value & 0xff);
        out.write(value >>> 8 & 0xff);
    }

    private static void u32(ByteArrayOutputStream out, int value) {
        u16(out, value & 0xffff);
        u16(out, value >>> 16 & 0xffff);
    }

    // ------------------------------------------------------------------ encrypted

    @Test
    void theEncryptedExportAsProtonPassWritesIt() throws Exception {
        byte[] json = ProtonPassFixtures.json();
        byte[] message = ProtonPassFixtures.encrypt(json, PASSPHRASE, Pgp.proton());
        assertTrue(new String(message, UTF_8).startsWith("-----BEGIN PGP MESSAGE-----"));
        byte[] zip = protonZip(ProtonPassExport.DATA_PGP, message);
        assertEquals(ImportFile.Type.PROTON_PASS_ENCRYPTED, ImportFile.typeOf(zip));
        assertTrue(ImportFile.typeOf(zip).encrypted());
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> count(zip));
        assertTrue(e.getMessage().contains("passphrase"), e.getMessage());
        try (Secret secret = passphrase(PASSPHRASE)) {
            byte[] plain = ImportFile.decrypt(zip, secret);
            assertArrayEquals(json, plain);
            assertEquals(11, count(plain));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"binary", "noSessionKeyPacket", "compressed", "ocb", "eax", "gcm", "argon2"})
    void variantsOfTheOpenPgpMessage(String variant) throws Exception {
        Pgp how = switch (variant) {
            case "binary" -> new Pgp(false, true, false, 0, false, false);
            case "noSessionKeyPacket" -> new Pgp(true, false, false, 0, false, false);
            case "compressed" -> new Pgp(true, true, false, 0, true, false);
            case "ocb" -> new Pgp(true, true, true, AEADAlgorithmTags.OCB, false, false);
            case "eax" -> new Pgp(false, true, true, AEADAlgorithmTags.EAX, true, false);
            case "gcm" -> new Pgp(true, true, true, AEADAlgorithmTags.GCM, false, false);
            case "argon2" -> new Pgp(true, true, true, AEADAlgorithmTags.OCB, false, true);
            default -> throw new AssertionError(variant);
        };
        byte[] json = ProtonPassFixtures.json();
        byte[] message = ProtonPassFixtures.encrypt(json, PASSPHRASE, how);
        assertEquals(ImportFile.Type.PROTON_PASS_ENCRYPTED, ImportFile.typeOf(message), "a .pgp file of its own");
        try (Secret secret = passphrase(PASSPHRASE)) {
            assertArrayEquals(json, ImportFile.decrypt(message, secret));
            assertArrayEquals(json, ImportFile.decrypt(protonZip(ProtonPassExport.DATA_PGP, message), secret));
        }
        try (Secret wrong = passphrase("not the passphrase".toCharArray())) {
            assertThrows(BitwardenEncrypted.WrongPasswordException.class, () -> ImportFile.decrypt(message, wrong));
        }
    }

    @Test
    void anOlderExportHadTheWholeArchiveEncrypted() throws Exception {
        byte[] zip = protonZip(ProtonPassExport.DATA_JSON, ProtonPassFixtures.json());
        byte[] message = ProtonPassFixtures.encrypt(zip, PASSPHRASE, Pgp.proton());
        try (Secret secret = passphrase(PASSPHRASE)) {
            assertEquals(11, count(ImportFile.decrypt(message, secret)));
        }
    }

    @Test
    void aWrongPassphraseIsReportedAsSuch() throws Exception {
        byte[] zip = protonZip(ProtonPassExport.DATA_PGP, ProtonPassFixtures.encrypt(ProtonPassFixtures.json(),
                PASSPHRASE, Pgp.proton()));
        try (Secret wrong = passphrase("wrong passphrase".toCharArray())) {
            BitwardenEncrypted.WrongPasswordException e = assertThrows(BitwardenEncrypted.WrongPasswordException.class,
                    () -> ImportFile.decrypt(zip, wrong));
            assertEquals("Wrong passphrase for this encrypted export", e.getMessage());
        }
    }

    @Test
    void anAlteredCiphertextFailsItsIntegrityCheck() throws Exception {
        for (Pgp how : List.of(new Pgp(false, true, false, 0, false, false),
                new Pgp(false, true, true, AEADAlgorithmTags.OCB, false, false))) {
            byte[] message = ProtonPassFixtures.encrypt(ProtonPassFixtures.json(), PASSPHRASE, how);
            byte[] altered = message.clone();
            altered[altered.length - 200] ^= 0x01; // inside the encrypted data, far from its first block
            try (Secret secret = passphrase(PASSPHRASE)) {
                IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                        () -> ImportFile.decrypt(altered, secret));
                assertFalse(e instanceof BitwardenEncrypted.WrongPasswordException, how.toString());
                assertTrue(e.getMessage().contains("integrity check failed"), e.getMessage());
                assertEquals(app.hatchlock.message.Code.EXPORT_DAMAGED, ((app.hatchlock.message.Coded) e).code());
            }
        }
    }

    @Test
    void anAlteredArmorFailsItsChecksum() throws Exception {
        byte[] message = ProtonPassFixtures.encrypt(ProtonPassFixtures.json(), PASSPHRASE, Pgp.proton());
        // Bouncy Castle writes the platform's line separator (CRLF on Windows): alter the data the same way on all
        String armored = new String(message, UTF_8).replace("\r\n", "\n");
        int body = armored.indexOf("\n\n");
        assertTrue(body > 0, "an armor header ends with an empty line");
        int line = armored.indexOf('\n', body + 2) + 1; // the second line of base64
        char c = armored.charAt(line + 3);
        String altered = armored.substring(0, line + 3) + (c == 'A' ? 'B' : 'A') + armored.substring(line + 4);
        assertTrue(altered.contains("\n="), "BC writes a CRC-24");
        try (Secret secret = passphrase(PASSPHRASE)) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> ImportFile.decrypt(altered.getBytes(UTF_8), secret));
            assertTrue(e.getMessage().contains("checksum"), e.getMessage());
        }
    }

    @Test
    void dataWithoutIntegrityProtectionIsRefused() throws Exception {
        // SKESK v4 (iterated S2K, SHA-256, AES-256) followed by a SED packet (tag 9): never decrypted
        byte[] skesk = {(byte) 0xC3, 13, 4, 9, 3, 8, 1, 2, 3, 4, 5, 6, 7, 8, (byte) 0xff};
        byte[] sed = new byte[2 + 40];
        sed[0] = (byte) 0xC9;
        sed[1] = 40;
        byte[] message = concat(skesk, sed);
        assertEquals(ImportFile.Type.PROTON_PASS_ENCRYPTED, ImportFile.typeOf(message));
        try (Secret secret = passphrase(PASSPHRASE)) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> ImportFile.decrypt(message, secret));
            assertTrue(e.getMessage().contains("without integrity protection"), e.getMessage());
            assertEquals(app.hatchlock.message.Code.PGP_UNSUPPORTED, ((app.hatchlock.message.Coded) e).code());
            assertEquals(java.util.Map.of("problem", "noIntegrity"), ((app.hatchlock.message.Coded) e).data(),
                    "the web app shows its own text for it");
            byte[] pkesk = {(byte) 0xC1, 1, 3};
            e = assertThrows(IllegalArgumentException.class, () -> OpenPgpSymmetric.decrypt(concat(skesk, pkesk),
                    secret, 1024));
            assertTrue(e.getMessage().contains("OpenPGP key"), e.getMessage());
            byte[] simple = {(byte) 0xC3, 4, 4, 9, 0, 8};
            byte[] seipd = new byte[2 + 41];
            seipd[0] = (byte) 0xD2;
            seipd[1] = 41;
            seipd[2] = 1;
            e = assertThrows(IllegalArgumentException.class, () -> OpenPgpSymmetric.decrypt(concat(simple, seipd),
                    secret, 1024));
            assertTrue(e.getMessage().contains("without a salt"), e.getMessage());
        }
    }

    @Test
    void decompressionStopsAtTheLimit() throws Exception {
        byte[] zeros = new byte[1024 * 1024];
        byte[] message = ProtonPassFixtures.encrypt(zeros, PASSPHRASE, new Pgp(false, true, false, 0, true, false));
        assertTrue(message.length < 16 * 1024, "compresses well");
        try (Secret secret = passphrase(PASSPHRASE)) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> OpenPgpSymmetric.decrypt(message, secret, 1024));
            assertTrue(e.getMessage().contains("larger than"), e.getMessage());
            assertEquals(zeros.length, OpenPgpSymmetric.decrypt(message, secret, zeros.length).length);
        }
    }

    @Test
    void aCsvStartingWithANonAsciiLetterIsNoMessage() {
        byte[] csv = "Éléments,url,username,password\nA,https://a.example,u,p\n".getBytes(UTF_8);
        assertFalse(OpenPgpSymmetric.looksLikePgp(csv));
        assertEquals(ImportFile.Type.CSV, ImportFile.typeOf(csv));
    }

    @Test
    void growingABufferWipesTheOldOne() {
        byte[] old = "plaintext".getBytes(UTF_8);
        byte[] bigger = OpenPgpSymmetric.grow(old, old.length, 32);
        assertEquals("plaintext", new String(bigger, 0, 9, UTF_8));
        assertEquals(32, bigger.length);
        assertArrayEquals(new byte[old.length], old, "no copy of the plaintext is left behind");
    }

    /** A SKESK v6 with Argon2 S2K (AES-256, OCB) of the given parameters, its session key never checked. */
    private static byte[] argon2Skesk(int passes, int parallelism, int exponent) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(6);
        body.write(1 + 1 + 1 + 20 + 15);
        body.write(9);
        body.write(2);
        body.write(20);
        body.write(4);
        body.writeBytes(new byte[16]);
        body.write(passes);
        body.write(parallelism);
        body.write(exponent);
        body.writeBytes(new byte[15]);
        body.writeBytes(new byte[32 + 16]);
        byte[] b = body.toByteArray();
        return concat(new byte[]{(byte) 0xC3, (byte) b.length}, b);
    }

    private static byte[] seipd(int version) {
        byte[] body = new byte[version == 2 ? 4 + 32 + 16 + 17 : 1 + 60];
        body[0] = (byte) version;
        if (version == 2) {
            body[1] = 9;
            body[2] = 2;
            body[3] = 6;
        }
        return concat(new byte[]{(byte) 0xD2, (byte) body.length}, body);
    }

    @Test
    void theKeyDerivationAFileAsksForIsBounded() {
        try (Secret secret = passphrase(PASSPHRASE)) {
            // 1 GiB of Argon2 memory: refused before any work, tighter than ForeignKdf's bounds
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> OpenPgpSymmetric.decrypt(concat(argon2Skesk(3, 4, 20), seipd(2)), secret, 1024));
            assertEquals(app.hatchlock.message.Code.KDF_PARAMETER, ((app.hatchlock.message.Coded) e).code());
            assertEquals("argon2Memory", ((app.hatchlock.message.Coded) e).data().get("parameter"));
            e = assertThrows(IllegalArgumentException.class,
                    () -> OpenPgpSymmetric.decrypt(concat(argon2Skesk(10, 4, 16), seipd(2)), secret, 1024));
            assertEquals("argon2Iterations", ((app.hatchlock.message.Coded) e).data().get("parameter"));
            e = assertThrows(IllegalArgumentException.class,
                    () -> OpenPgpSymmetric.decrypt(concat(argon2Skesk(3, 16, 16), seipd(2)), secret, 1024));
            assertEquals("argon2Parallelism", ((app.hatchlock.message.Coded) e).data().get("parameter"));
            // at most one Argon2 key packet per message
            byte[] two = concat(concat(argon2Skesk(3, 4, 16), argon2Skesk(3, 4, 16)), seipd(2));
            e = assertThrows(IllegalArgumentException.class, () -> OpenPgpSymmetric.decrypt(two, secret, 1024));
            assertTrue(e.getMessage().contains("more than one passphrase packet with Argon2"), e.getMessage());
            // RFC 9580 pairs SKESK v6 with SEIPD v2 and v4 with v1: mixed is refused
            e = assertThrows(IllegalArgumentException.class,
                    () -> OpenPgpSymmetric.decrypt(concat(argon2Skesk(3, 4, 16), seipd(1)), secret, 1024));
            assertTrue(e.getMessage().contains("mixes OpenPGP versions"), e.getMessage());
            byte[] v4 = {(byte) 0xC3, 13, 4, 9, 3, 8, 1, 2, 3, 4, 5, 6, 7, 8, (byte) 0xff};
            e = assertThrows(IllegalArgumentException.class,
                    () -> OpenPgpSymmetric.decrypt(concat(v4, seipd(2)), secret, 1024));
            assertTrue(e.getMessage().contains("mixes OpenPGP versions"), e.getMessage());
        }
    }

    @Test
    void aLocalHeaderThatDiffersFromTheCentralDirectoryIsRefused() throws Exception {
        byte[] zip = protonZip(ProtonPassExport.DATA_JSON, ProtonPassFixtures.json());
        byte[] name = ProtonPassExport.DATA_JSON.getBytes(UTF_8);
        int at = indexOf(zip, name, indexOf(zip, "Proton Pass/".getBytes(UTF_8), 0) + 1); // the second local header
        zip[at + name.length - 1] = 'x'; // "data.jsox" locally, "data.json" in the central directory
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> count(zip));
        assertTrue(e.getMessage().contains("differ"), e.getMessage());
    }

    private static int indexOf(byte[] haystack, byte[] needle, int from) {
        outer:
        for (int i = from; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        throw new AssertionError("not found");
    }

    @Test
    void theCrc24OfRfc9580() {
        assertEquals(0xB704CE, OpenPgpSymmetric.crc24(new byte[0]));
        assertEquals(0x21CF02, OpenPgpSymmetric.crc24("123456789".getBytes(UTF_8)));
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    // ------------------------------------------------------------------ preview and import

    @Test
    void thePreviewMarksDuplicatesAndTheImportCreatesEveryKind() throws Exception {
        SqliteVault vault = new SqliteVault(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
        try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            TestVaults.create(vault, master);
        }
        byte[] zip = protonZip(ProtonPassExport.DATA_JSON, ProtonPassFixtures.json());
        try (ImportPreview plan = ImportFile.plan(zip, vault.entries(), DuplicateMode.SKIP)) {
            assertEquals(0, plan.duplicates());
            ImportReport report = plan.importInto(vault);
            assertEquals(11, report.imported());
            assertEquals(2, report.skipped());
        }
        assertEquals(java.util.Set.of(EntryContent.LOGIN, EntryContent.CARD, EntryContent.IDENTITY, EntryContent.NOTE,
                        EntryContent.OTHER),
                vault.entries().stream().map(entry -> vault.details(entry.id()).kind())
                        .collect(java.util.stream.Collectors.toSet()));
        try (ImportPreview again = ImportFile.plan(zip, vault.entries(), DuplicateMode.SKIP)) {
            assertEquals(11, again.duplicates(), "the second import finds every entry in the vault");
            assertTrue(again.isDuplicate(10));
            assertEquals(0, again.toImport());
        }
    }
}
