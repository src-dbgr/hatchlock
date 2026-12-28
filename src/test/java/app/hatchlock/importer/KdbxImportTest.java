package app.hatchlock.importer;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.ForeignKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;
import app.hatchlock.message.Notice;
import app.hatchlock.vault.AttachmentInfo;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.ImportItem;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.TestVaults;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static app.hatchlock.importer.KdbxFixtures.entry;
import static app.hatchlock.importer.KdbxFixtures.group;
import static app.hatchlock.importer.KdbxFixtures.string;
import static app.hatchlock.importer.KdbxFixtures.time;
import static app.hatchlock.importer.KdbxFixtures.uuid;
import static app.hatchlock.importer.KdbxFixtures.xml;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The mapping of a KeePass database (KDBX 4) to format 7, every cipher, KDF, compression and inner stream, the key
 * files, and the import into a vault. The files are written by {@link KdbxFixtures}, apart from the reader.
 */
class KdbxImportTest {

    static final String PASSWORD = "test-password";

    @TempDir
    Path dir;

    static EntryImportResult read(byte[] file) {
        return read(file, PASSWORD, null);
    }

    static EntryImportResult read(byte[] file, String password, byte[] keyFile) {
        return KdbxImport.parse(file, password == null ? null : password.getBytes(UTF_8), keyFile,
                ImportItem.MAX_VAULT_ATTACHMENT_BYTES, null, ImportProgress.none());
    }

    static Code code(Throwable e) {
        return ((Coded) e).code();
    }

    static String secret(char[] chars) {
        return new String(chars);
    }

    static FieldDraft field(ImportItem item, String label) {
        return item.fields().stream().filter(f -> f.label().equals(label)).findFirst()
                .orElseThrow(() -> new AssertionError("no field " + label + " in " + labels(item)));
    }

    static List<String> labels(ImportItem item) {
        return item.fields().stream().map(FieldDraft::label).toList();
    }

    static ImportItem titled(EntryImportResult result, String title) {
        return result.items().stream().filter(i -> i.content().title().equals(title)).findFirst()
                .orElseThrow(() -> new AssertionError("no item " + title));
    }

    static List<Code> warningCodes(EntryImportResult result) {
        return result.warnings().stream().map(Notice::code).toList();
    }

    // ------------------------------------------------------------------ the mapping

    static final byte[] ATTACHMENT = "attachment content, test only".getBytes(UTF_8);
    static final byte[] SECOND = "second attachment".getBytes(UTF_8);

    /** A database with every kind of data the mapping knows. */
    static String richXml() {
        String history = "<History>\n"
                + entry("", "Title", "Mail", "*Password", "old-1")
                        .replace(time(1_700_000_000L), time(1_600_000_001L))
                + entry("", "Title", "Mail", "*Password", "old-2")
                        .replace(time(1_700_000_000L), time(1_600_000_002L))
                + entry("", "Title", "Mail", "*Password", "current-pw")
                        .replace(time(1_700_000_000L), time(1_600_000_003L))
                + entry("", "Title", "Mail", "*Password", "old-2")
                        .replace(time(1_700_000_000L), time(1_600_000_004L))
                + entry("", "Title", "Mail", "*Password", "old-3")
                        .replace(time(1_700_000_000L), time(1_600_000_005L))
                + entry("", "Title", "Mail", "*Password", "old-4")
                        .replace(time(1_700_000_000L), time(1_600_000_006L))
                + entry("", "Title", "Mail", "*Password", "old-5")
                        .replace(time(1_700_000_000L), time(1_600_000_007L))
                + entry("", "Title", "Mail", "*Password", "old-6")
                        .replace(time(1_700_000_000L), time(1_600_000_008L))
                + "</History>\n";
        String mail = entry("<Binary><Key>notes.txt</Key><Value Ref=\"0\"/></Binary>\n"
                        + "<Binary><Key>notes.txt</Key><Value Ref=\"1\"/></Binary>\n"
                        + "<CustomData><Item><Key>KPXC_BROWSER</Key><Value>x</Value></Item></CustomData>\n" + history,
                "Title", "Mail", "UserName", "user@example.com", "*Password", "current-pw",
                "URL", "https://mail.example.com", "Notes", "short notes",
                "KP2A_URL", "https://second.example.com", "KP2A_URL_1", "https://third.example.com",
                "*Recovery PIN", "4321", "Account", "A-1", "otp",
                "otpauth://totp/Example:user?secret=JBSWY3DPEHPK3PXP&amp;issuer=Example")
                .replace("<Tags/>", "<Tags>private;mail, important</Tags>")
                .replace("<Expires>False</Expires>", "<Expires>True</Expires><ExpiryTime>" + time(1_893_456_000L)
                        + "</ExpiryTime>");
        String timeOtp = entry("", "Title", "Bank", "UserName", "u", "*Password", "p",
                "*TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP", "TimeOtp-Length", "8", "TimeOtp-Period", "60",
                "TimeOtp-Algorithm", "HMAC-SHA-256");
        String seed = entry("", "Title", "Old KeePassXC", "*Password", "p", "*TOTP Seed", "JBSWY3DPEHPK3PXP",
                "TOTP Settings", "30;6");
        String steam = entry("", "Title", "Steam", "*Password", "p", "*TOTP Seed", "JBSWY3DPEHPK3PXP",
                "TOTP Settings", "30;S");
        String hotp = entry("", "Title", "Counter", "*Password", "p", "*HmacOtp-Secret-Base32", "JBSWY3DPEHPK3PXP",
                "HmacOtp-Counter", "7");
        String note = entry("", "Title", "Just a note", "Notes", "the text of a note");
        String other = entry("<IconID>12</IconID>", "Title", "Wifi", "UserName", "router", "*Key", "wifi-key")
                .replace("<IconID>0</IconID>\n", "").replace("<ForegroundColor/>", "<ForegroundColor>#FF0000</ForegroundColor>");
        String ref = entry("", "Title", "Reference", "UserName", "{REF:U@I:46C9B1FFBD4ABC4BBB260C6190BAD20C}",
                "*Password", "{REF:P@I:46C9B1FFBD4ABC4BBB260C6190BAD20C}");
        String passkey = entry("", "Title", "Passkey site", "UserName", "u", "*Password", "p",
                "KPEX_PASSKEY_RELYING_PARTY", "example.com", "*KPEX_PASSKEY_PRIVATE_KEY_PEM", "-----BEGIN fake");
        String untitled = entry("", "UserName", "nobody", "*Password", "p");
        String trashed = entry("", "Title", "Deleted", "*Password", "trashed-pw", "*Other", "trashed-secret");
        String recycleBin = group(99, "Recycle Bin", trashed);
        String work = group(2, "Work", timeOtp + seed + group(3, "Mail", steam + hotp));
        String meta = "<RecycleBinEnabled>True</RecycleBinEnabled>\n<RecycleBinUUID>" + uuid(99)
                + "</RecycleBinUUID>\n<CustomIcons><Icon><UUID>" + uuid(5) + "</UUID><Data>iVBORw0KGgo=</Data></Icon>"
                + "</CustomIcons>\n";
        return xml(meta, mail + recycleBin + work + note + other + ref + passkey + untitled);
    }

    static byte[] rich() {
        return KdbxFixtures.builder().xml(richXml()).binary(ATTACHMENT).binary(SECOND).build();
    }

    @Test
    void everyKindOfDataIsMappedToFormatSeven() {
        try (EntryImportResult result = read(rich())) {
            assertEquals(KdbxImport.FORMAT, result.format());
            assertEquals(1, result.skipped(), "the entry in the recycle bin");

            ImportItem mail = titled(result, "Mail");
            assertEquals("login", mail.content().kind());
            assertEquals("user@example.com", mail.content().username());
            assertEquals("current-pw", secret(mail.password()));
            assertEquals(List.of("https://mail.example.com", "https://second.example.com", "https://third.example.com"),
                    mail.content().urls());
            assertEquals("short notes", mail.content().notes());
            assertEquals(List.of("private", "mail", "important"), mail.content().tags(), "root entries get no group tag");
            assertEquals("2030-01-01", mail.content().expires());
            assertEquals("hidden", field(mail, "Recovery PIN").kind());
            assertEquals("4321", secret(field(mail, "Recovery PIN").secret()));
            assertEquals("text", field(mail, "Account").kind());
            assertEquals("A-1", field(mail, "Account").value());
            FieldDraft code = field(mail, BitwardenJson.TOTP_LABEL);
            assertEquals("totp", code.kind());
            assertTrue(secret(code.secret()).startsWith("otpauth://totp/Example%3Auser?secret=JBSWY3DPEHPK3PXP"),
                    secret(code.secret()));
            // the five newest previous passwords that differ from the current one and from each other
            assertEquals(List.of("old-6", "old-5", "old-4", "old-3", "old-2"),
                    mail.history().stream().map(KdbxImportTest::secret).toList());
            assertEquals(List.of("notes.txt", "notes (2).txt"),
                    mail.attachments().stream().map(ImportItem.Attachment::name).toList());
            assertArrayEquals(ATTACHMENT, mail.attachments().get(0).content());
            assertArrayEquals(SECOND, mail.attachments().get(1).content());

            ImportItem bank = titled(result, "Bank");
            assertEquals(List.of("Work"), bank.content().tags());
            String bankUri = secret(field(bank, BitwardenJson.TOTP_LABEL).secret());
            assertTrue(bankUri.contains("secret=JBSWY3DPEHPK3PXP") && bankUri.contains("algorithm=SHA256")
                    && bankUri.contains("digits=8") && bankUri.contains("period=60"), bankUri);
            assertFalse(labels(bank).stream().anyMatch(l -> l.startsWith("TimeOtp")), "the parts are not kept");

            ImportItem old = titled(result, "Old KeePassXC");
            assertTrue(secret(field(old, BitwardenJson.TOTP_LABEL).secret()).contains("secret=JBSWY3DPEHPK3PXP"));

            ImportItem steam = titled(result, "Steam");
            assertEquals(List.of("Work/Mail"), steam.content().tags(), "the full path below the root");
            assertTrue(steam.fields().stream().noneMatch(f -> f.kind().equals("totp")), "a Steam code is reported");

            ImportItem counter = titled(result, "Counter");
            assertEquals("hidden", field(counter, "HmacOtp-Secret-Base32").kind());
            assertEquals("7", field(counter, "HmacOtp-Counter").value());

            ImportItem note = titled(result, "Just a note");
            assertEquals("note", note.content().kind());
            assertEquals("the text of a note", secret(field(note, "Note").secret()));

            ImportItem wifi = titled(result, "Wifi");
            assertEquals("other", wifi.content().kind());
            assertNull(wifi.password());
            assertEquals("router", field(wifi, "Username").value());
            assertEquals("wifi-key", secret(field(wifi, "Key").secret()));

            ImportItem ref = titled(result, "Reference");
            assertEquals("{REF:P@I:46C9B1FFBD4ABC4BBB260C6190BAD20C}", secret(ref.password()), "kept as literal text");

            ImportItem passkey = titled(result, "Passkey site");
            assertTrue(labels(passkey).isEmpty(), "no passkey part is imported: " + labels(passkey));

            assertNotNull(titled(result, "(no name)"));

            List<Code> codes = warningCodes(result);
            assertTrue(codes.contains(Code.ITEM_IN_TRASH));
            assertTrue(codes.contains(Code.ITEM_PLACEHOLDER));
            assertTrue(codes.contains(Code.ITEM_HOTP));
            assertTrue(codes.contains(Code.ITEM_OTP_INVALID), "Steam");
            assertTrue(codes.contains(Code.ITEM_PASSKEY));
            assertTrue(codes.contains(Code.ITEM_HISTORY_BEYOND));
            Notice trash = result.warnings().stream().filter(w -> w.code() == Code.ITEM_IN_TRASH).findFirst().orElseThrow();
            assertEquals("keepass", trash.data().get("app"));

            List<String> lost = result.notImported().stream().map(n -> n.what().code() + n.what().data().toString()
                    + "=" + n.count()).toList();
            assertTrue(lost.contains("LOST_IN_TRASH{app=keepass}=1"), lost.toString());
            assertTrue(lost.contains("LOST_KEEPASS{kind=placeholders}=1"), lost.toString());
            assertTrue(lost.contains("LOST_KEEPASS{kind=hotp}=1"), lost.toString());
            assertTrue(lost.contains("LOST_KEEPASS{kind=customData}=1"), lost.toString());
            assertTrue(lost.contains("LOST_KEEPASS{kind=history}=1"), lost.toString());
            assertTrue(lost.contains("LOST_KEEPASS{kind=icons}=1"), lost.toString());
            assertTrue(lost.contains("LOST_KEEPASS{kind=colors}=1"), lost.toString());
            assertTrue(lost.contains("LOST_PASSKEYS{}=1"), lost.toString());
            assertTrue(lost.contains("LOST_OLD_HISTORY{max=5}=1"), lost.toString());
            assertTrue(lost.stream().anyMatch(l -> l.startsWith("LOST_DATES{}=")), lost.toString());
            for (Notice warning : result.warnings()) {
                for (String value : List.of("current-pw", "old-", "4321", "wifi-key", "trashed", "JBSWY3DPEHPK3PXP")) {
                    assertFalse(warning.message().contains(value), warning.message());
                    assertFalse(warning.data().toString().contains(value), warning.data().toString());
                }
            }
        }
    }

    @Test
    void theInnerStreamStaysInStepAcrossHistoryAndRecycleBin() {
        // protected values before, inside and after the history and the recycle bin; each decrypts only if the
        // stream advanced over every value before it, in document order
        String history = "<History>" + entry("", "*Password", "h1", "*Extra", "h2") + "</History>";
        String xml = xml("<RecycleBinUUID>" + uuid(9) + "</RecycleBinUUID>",
                entry(history, "Title", "First", "*Password", "p1", "*A", "a1")
                        + group(9, "Trash", entry("", "Title", "Gone", "*Password", "t1", "*B", "t2"))
                        + entry("", "Title", "Last", "*Password", "p2", "*C", "c2"));
        for (int stream : new int[]{2, 3}) {
            try (EntryImportResult result = read(KdbxFixtures.builder().innerStream(stream).xml(xml).build())) {
                assertEquals("p1", secret(titled(result, "First").password()));
                assertEquals(List.of("h1"), titled(result, "First").history().stream().map(KdbxImportTest::secret).toList());
                assertEquals("a1", secret(field(titled(result, "First"), "A").secret()));
                assertEquals("p2", secret(titled(result, "Last").password()), "stream " + stream);
                assertEquals("c2", secret(field(titled(result, "Last"), "C").secret()));
            }
        }
    }

    @Test
    void everyCipherKdfCompressionAndInnerStream() {
        String xml = xml("", entry("", "Title", "Site", "UserName", "u", "*Password", "pässwörd 🔑"));
        for (String cipher : List.of(KdbxFixtures.AES, KdbxFixtures.CHACHA20, KdbxFixtures.TWOFISH)) {
            for (String kdf : List.of(KdbxFixtures.ARGON2D, KdbxFixtures.ARGON2ID, KdbxFixtures.AES_KDF)) {
                for (boolean gzip : new boolean[]{true, false}) {
                    for (int stream : new int[]{2, 3}) {
                        KdbxFixtures.Builder builder = KdbxFixtures.builder().cipher(cipher).kdf(kdf).gzip(gzip)
                                .innerStream(stream).xml(xml);
                        builder.minor = stream == 2 ? 0 : 1;
                        try (EntryImportResult result = read(builder.build())) {
                            assertEquals("pässwörd 🔑", secret(titled(result, "Site").password()),
                                    cipher + " " + kdf + " " + gzip + " " + stream);
                        }
                    }
                }
            }
        }
    }

    @Test
    void smallBlocksAndAnArgon2VersionOneZero() {
        KdbxFixtures.Builder builder = KdbxFixtures.builder().blockSize(KdbxFile.MIN_BLOCK_BYTES).gzip(false)
                .xml(xml("", entry("", "Title", "Site", "*Password", "p".repeat(500), "Notes", "n".repeat(3000))));
        builder.version = 0x10;
        try (EntryImportResult result = read(builder.build())) {
            assertEquals(500, titled(result, "Site").password().length);
        }
    }

    @Test
    void keePassXcDefaultsOpenWithinTheBudget() {
        // KeePassXC: Argon2d, 64 MiB, parallelism min(cores, 4), passes tuned to about 1 s
        KdbxFixtures.Builder builder = KdbxFixtures.builder().argon2(64L << 20, 10, 4)
                .xml(xml("", entry("", "Title", "Site", "*Password", "p")));
        long start = System.nanoTime();
        try (EntryImportResult result = read(builder.build())) {
            assertEquals(1, result.items().size());
        }
        assertTrue(System.nanoTime() - start < 60_000_000_000L);
    }

    // ------------------------------------------------------------------ keys

    @Test
    void passwordKeyFileOrBoth() throws Exception {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        List<byte[]> keyFiles = List.of(key, HexFormat.of().formatHex(key).getBytes(UTF_8),
                KdbxFixtures.xmlKeyFile(key), KdbxFixtures.xmlKeyFileV1(key),
                "any file at all can be a key file, test only\n".repeat(10).getBytes(UTF_8));
        String xml = xml("", entry("", "Title", "Site", "*Password", "p"));
        for (byte[] keyFile : keyFiles) {
            for (String password : Arrays.asList(PASSWORD, null)) {
                byte[] file = KdbxFixtures.builder().password(password).keyFile(keyFile).xml(xml).build();
                try (EntryImportResult result = read(file, password, keyFile)) {
                    assertEquals(1, result.items().size());
                }
                assertEquals(Code.KDBX_WRONG_KEY, code(assertThrows(KdbxImport.WrongKeyException.class,
                        () -> read(file, "wrong", keyFile))));
                byte[] other = keyFile.clone();
                other[other.length / 2] ^= 1;
                assertThrows(IllegalArgumentException.class, () -> read(file, password, other));
            }
        }
    }

    @Test
    void wrongPasswordAndMissingKeyFile() {
        byte[] file = KdbxFixtures.builder().xml(xml("", "")).build();
        KdbxImport.WrongKeyException wrong = assertThrows(KdbxImport.WrongKeyException.class,
                () -> read(file, "not the password", null));
        assertTrue(wrong.getMessage().contains("YubiKey"), "names challenge-response");
        assertEquals(Code.VALUE_REQUIRED, code(assertThrows(IllegalArgumentException.class, () -> read(file, "", null))));
    }

    @Test
    void aDamagedXmlKeyFileIsRefused() throws Exception {
        byte[] key = new byte[32];
        byte[] keyFile = KdbxFixtures.xmlKeyFile(key);
        String text = new String(keyFile, UTF_8);
        int at = text.indexOf("Hash=\"") + 6;
        byte[] damaged = (text.substring(0, at) + (text.charAt(at) == '0' ? '1' : '0') + text.substring(at + 1))
                .getBytes(UTF_8);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> KeePassKey.keyFileKey(damaged));
        assertEquals(Code.KEY_FILE_INVALID, code(e));
        assertEquals("checksum", ((Coded) e).data().get("problem"));
        IllegalArgumentException large = assertThrows(IllegalArgumentException.class,
                () -> KeePassKey.keyFileKey(new byte[KeePassKey.MAX_KEY_FILE_BYTES + 1]));
        assertEquals("tooLarge", ((Coded) large).data().get("problem"));
        // an XML key file with a DTD is no XML key file: it is hashed like any file, nothing expanded
        byte[] dtd = ("<?xml version=\"1.0\"?><!DOCTYPE KeyFile [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>"
                + "<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>&x;</Data></Key></KeyFile>").getBytes(UTF_8);
        assertArrayEquals(KeePassKey.sha256(dtd, 0, dtd.length), KeePassKey.keyFileKey(dtd));
    }

    /**
     * Values computed outside the JVM (Python's hashlib and OpenSSL 3's {@code kdf ARGON2D}, {@code enc -aes-256-ecb}
     * and {@code enc -chacha20}): password "test-password", key-file key 00..1f, AES-KDF seed 20..3f with 100 rounds,
     * Argon2 salt 40..5f with 1 MiB, 2 passes, 2 lanes, version 0x13, master seed 60..7f, inner stream key 80..bf.
     */
    @Test
    void independentVectors() {
        HexFormat hex = HexFormat.of();
        byte[] composite = KeePassKey.composite(PASSWORD.getBytes(UTF_8), range(0x00, 32));
        assertEquals("b6897fdc36b760be8137276d5ca566e74dac4014e751244aee5d98824dae746c", hex.formatHex(composite));
        assertEquals("59445934c9c66bfdd3f1c4b43c4b758dce55f53d61317916a39b130ab5d9959f",
                hex.formatHex(ForeignKdf.aesKdf(composite, range(0x20, 32), 100, () -> false)));
        byte[] t = ForeignKdf.kdbxArgon2(false, composite, range(0x40, 32), 1 << 20, 2, 2, 0x13);
        assertEquals("7c8c2fe710a8de2d6113d51e5045f50b2cc4c33736461236f1312b0c08916dbe", hex.formatHex(t));
        assertEquals("e39d41988fea8025cc0697e0a704e4c1157103bd979b66b6e37a07eca5ce4b61",
                hex.formatHex(ForeignKdf.kdbxArgon2(true, composite, range(0x40, 32), 1 << 20, 2, 2, 0x13)));
        assertEquals("3933d1ed4fdfaaab62f7e46ff8837a9dae03ee919a565f1868a53f69b422b0d0",
                hex.formatHex(KdbxFile.encryptionKey(range(0x60, 32), t)));
        byte[] macKey = KdbxFile.macKey(range(0x60, 32), t);
        assertEquals("ff3a6c9954bb5a983c665cf97fcb48732b5c31b523a0034efdd64cfa84db4bfaeb89ee9501fd063b40778e29c6f9b3fe"
                + "b5c76cf84c78d62444588cfbc27e49be", hex.formatHex(macKey));
        byte[] block = new byte[64];
        KdbxFile.blockKey(macKey, 0, block);
        assertEquals("abfdeded9cb50a15ea33c7a5e0244d55b4deadf4c0e78a34d72f133fb371621d1ca5feb04bee492c5ba9922d1bc12a88"
                + "9bebdfe462291fcda6b599ec7fd5eafe", hex.formatHex(block));
        KdbxFile.blockKey(macKey, -1L, block);
        assertEquals("cc50f28dee1bf008c56a26eb1f4d5ea625e986ba50b35816bf24c241840098359d841a7eb34359936dfd0fb495e1fe18"
                + "caf80fde06920961e03a37f4d9c4483e", hex.formatHex(block));
        byte[] stream = new byte[64];
        KdbxFile.innerStream(3, range(0x80, 64)).processBytes(stream, 0, 64, stream, 0);
        assertEquals("ba341bcf7d1bff8bec321efb517f46cdb445945c4af686ca42a8ff7992ae69761bfcd6fb446e779540e52367debd3504"
                + "461b0f2b374d52afdf618e754159588c", hex.formatHex(stream));
    }

    private static byte[] range(int from, int length) {
        byte[] out = new byte[length];
        for (int i = 0; i < length; i++) {
            out[i] = (byte) (from + i);
        }
        return out;
    }

    // ------------------------------------------------------------------ recognising and old formats

    @Test
    void theFileIsRecognisedAndOldFormatsGetAdvice() {
        byte[] file = rich();
        assertEquals(ImportFile.Type.KEEPASS, ImportFile.typeOf(file));
        assertTrue(ImportFile.Type.KEEPASS.encrypted());
        assertEquals(Code.EXPORT_NEEDS_PASSWORD, code(assertThrows(IllegalArgumentException.class,
                () -> ImportFile.plan(file, List.of(), DuplicateMode.SKIP))));

        byte[] kdbx3 = file.clone();
        kdbx3[10] = 3;
        kdbx3[8] = 1;
        IllegalArgumentException old = assertThrows(IllegalArgumentException.class, () -> read(kdbx3));
        assertEquals(Code.KDBX_UNSUPPORTED, code(old));
        assertEquals("kdbx3", ((Coded) old).data().get("problem"));
        assertTrue(old.getMessage().contains("KDBX 4"));

        byte[] kdb = file.clone();
        kdb[4] = 0x65;
        assertEquals("kdb", ((Coded) assertThrows(IllegalArgumentException.class, () -> read(kdb))).data().get("problem"));

        byte[] newer = file.clone();
        newer[10] = 5;
        assertEquals("newer", ((Coded) assertThrows(IllegalArgumentException.class, () -> read(newer))).data().get("problem"));

        KdbxFixtures.Builder unknownCipher = KdbxFixtures.builder().cipher("00112233445566778899aabbccddeeff");
        assertEquals("cipher", ((Coded) assertThrows(IllegalArgumentException.class,
                () -> read(unknownCipher.build()))).data().get("problem"));
        KdbxFixtures.Builder unknownKdf = KdbxFixtures.builder().kdf("00112233445566778899aabbccddeeff");
        assertEquals("kdf", ((Coded) assertThrows(IllegalArgumentException.class,
                () -> read(unknownKdf.build()))).data().get("problem"));
        KdbxFixtures.Builder salsaOuter = KdbxFixtures.builder().innerStream(1);
        assertEquals("innerStream", ((Coded) assertThrows(IllegalArgumentException.class,
                () -> read(salsaOuter.build()))).data().get("problem"));
    }

    // ------------------------------------------------------------------ preview and import

    private SqliteVault vault() {
        SqliteVault vault = new SqliteVault(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
        try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            TestVaults.create(vault, master);
        }
        return vault;
    }

    private static EntryDetails details(SqliteVault vault, String title) {
        return vault.entries().stream().map(entry -> vault.details(entry.id()))
                .filter(details -> details.title().equals(title)).findFirst().orElseThrow();
    }

    @Test
    void thePreviewThenTheImportIntoAVault() throws Exception {
        byte[] file = rich();
        byte[] password = PASSWORD.getBytes(UTF_8);
        try (SqliteVault vault = vault()) {
            int count;
            try (ImportPreview preview = ImportFile.planKeePass(file, password, null, vault.entries(), DuplicateMode.SKIP,
                    vault.attachmentRoom(), ImportProgress.none())) {
                assertEquals(KdbxImport.FORMAT, preview.format());
                count = preview.count();
                assertEquals(0, preview.duplicates());
            }
            try (ImportPreview plan = ImportFile.planKeePass(file, password, null, vault.entries(), DuplicateMode.SKIP,
                    vault.attachmentRoom(), ImportProgress.none())) {
                assertEquals(count, plan.importInto(vault).imported());
            }
            EntryDetails mail = details(vault, "Mail");
            List<AttachmentInfo> attachments = vault.attachments(mail.id());
            assertEquals(2, attachments.size());
            assertArrayEquals(ATTACHMENT, vault.attachment(mail.id(), attachments.getFirst().id()));
            Entry entry = vault.entries().stream().filter(e -> e.id().equals(mail.id())).findFirst().orElseThrow();
            assertEquals(5, entry.history().size());
            assertEquals(List.of("Work/Mail"), details(vault, "Steam").tags());
            assertEquals(ImportItem.MAX_VAULT_ATTACHMENT_BYTES - ATTACHMENT.length - SECOND.length, vault.attachmentRoom());

            try (ImportPreview again = ImportFile.planKeePass(file, password, null, vault.entries(), DuplicateMode.SKIP,
                    vault.attachmentRoom(), ImportProgress.none())) {
                assertEquals(count, again.duplicates(), "a second import finds every entry");
            }
        }
    }

    @Test
    void attachmentsWithinTheLimits() {
        StringBuilder binaries = new StringBuilder();
        KdbxFixtures.Builder builder = KdbxFixtures.builder();
        for (int i = 0; i < 12; i++) {
            builder.binary(("file " + i).getBytes(UTF_8));
            binaries.append("<Binary><Key>f").append(i).append(".txt</Key><Value Ref=\"").append(i).append("\"/></Binary>");
        }
        builder.binary(new byte[(int) ImportItem.MAX_ATTACHMENT_BYTES + 1]);
        binaries.append("<Binary><Key>large.bin</Key><Value Ref=\"12\"/></Binary>");
        binaries.append("<Binary><Key>missing.bin</Key><Value Ref=\"40\"/></Binary>");
        byte[] file = builder.xml(xml("", entry(binaries.toString(), "Title", "Files", "*Password", "p")
                + entry("<Binary><Key>a.txt</Key><Value Ref=\"0\"/></Binary>", "Title", "Room", "*Password", "p")))
                .build();
        try (EntryImportResult result = read(file)) {
            ImportItem files = titled(result, "Files");
            assertEquals(ImportItem.MAX_ATTACHMENTS, files.attachments().size());
            List<String> problems = result.warnings().stream().filter(w -> w.code() == Code.ITEM_ATTACHMENT_LEFT_OUT)
                    .map(w -> (String) w.data().get("problem")).toList();
            assertEquals(List.of("beyond", "beyond", "beyond", "missing"), problems, "10 kept; the rest beyond");
        }
        // the room of the vault: 5 bytes left, the first file (6 bytes) does not fit
        try (EntryImportResult result = KdbxImport.parse(file, PASSWORD.getBytes(UTF_8), null, 5, null,
                ImportProgress.none())) {
            assertTrue(titled(result, "Files").attachments().isEmpty());
            assertTrue(result.warnings().stream().anyMatch(w -> "vaultFull".equals(w.data().get("problem"))));
        }
        // the large and the missing file
        byte[] few = KdbxFixtures.builder().binary(new byte[(int) ImportItem.MAX_ATTACHMENT_BYTES + 1])
                .xml(xml("", entry("<Binary><Key>large.bin</Key><Value Ref=\"0\"/></Binary>"
                        + "<Binary><Key>missing.bin</Key><Value Ref=\"7\"/></Binary>", "Title", "F", "*Password", "p")))
                .build();
        try (EntryImportResult result = read(few)) {
            List<Object> problems = result.warnings().stream().filter(w -> w.code() == Code.ITEM_ATTACHMENT_LEFT_OUT)
                    .map(w -> w.data().get("problem")).toList();
            assertEquals(List.of("tooLarge", "missing"), problems);
        }
    }

    @Test
    void longValuesFollowTheSharedRules() {
        String longText = "t".repeat(1500);
        String longNotes = "n".repeat(5000);
        String huge = "h".repeat(KdbxXml.MAX_VALUE_CHARS + 10);
        byte[] file = KdbxFixtures.builder().xml(xml("", entry("", "Title", "Long", "*Password", "p",
                "Long text", longText, "Notes", longNotes)
                + entry("", "Title", "Huge", "*Password", "p", "*Huge", huge)
                + entry("", "Title", "After", "*Password", "after"))).build();
        try (EntryImportResult result = read(file)) {
            ImportItem item = titled(result, "Long");
            assertEquals("hidden", field(item, "Long text").kind(), "text over 1 000 characters");
            assertEquals("", item.content().notes());
            assertTrue(labels(item).contains("Notes"), "long notes as hidden fields");
            assertEquals(1, result.skipped(), "a value longer than any entry: left out");
            Notice breaks = result.warnings().stream().filter(w -> w.code() == Code.ITEM_BREAKS_RULE).findFirst()
                    .orElseThrow();
            assertEquals("ENTRY_TOO_LARGE", ((Map<?, ?>) breaks.data().get("cause")).get("reason"));
            assertEquals("after", secret(titled(result, "After").password()), "the stream advanced over the long value");
        }
    }

    @Test
    void progressReportsThePhases() {
        ImportProgress progress = new ImportProgress();
        List<ImportProgress.Phase> phases = new ArrayList<>();
        progress.onChange(() -> phases.add(progress.phase()));
        try (EntryImportResult result = KdbxImport.parse(rich(), PASSWORD.getBytes(UTF_8), null,
                ImportItem.MAX_VAULT_ATTACHMENT_BYTES, null, progress)) {
            assertFalse(result.items().isEmpty());
        }
        assertEquals(List.of(ImportProgress.Phase.KEY, ImportProgress.Phase.READING), phases);
        assertTrue(progress.estimateMillis() > 0);
    }

    @Test
    void theUtf8DecoderOfProtectedValuesIsStrict() {
        for (String text : List.of("", "a", "ä", "€", "😀", "a😀ä€z", "\u07ff\u0800\uffff")) {
            assertEquals(text, new String(KdbxXml.utf8(text.getBytes(UTF_8))));
        }
        for (int[] bad : new int[][]{{0x80}, {0xC0, 0x80}, {0xC2}, {0xE0, 0x80, 0x80}, {0xED, 0xA0, 0x80},
                {0xF0, 0x80, 0x80, 0x80}, {0xF4, 0x90, 0x80, 0x80}, {0xF5, 0x80, 0x80, 0x80}, {0xE2, 0x82}, {0xFF}}) {
            byte[] bytes = new byte[bad.length];
            for (int i = 0; i < bad.length; i++) {
                bytes[i] = (byte) bad[i];
            }
            assertEquals(Code.KDBX_INVALID, code(assertThrows(IllegalArgumentException.class, () -> KdbxXml.utf8(bytes))),
                    Arrays.toString(bad));
        }
    }

    @Test
    void protectedNotesStayHiddenAndKeeOtpIsReadWithoutStrings() {
        byte[] file = KdbxFixtures.builder().xml(xml("", entry("", "*Title", "Protected title", "*UserName", "u",
                "*Password", "p", "*Notes", "secret notes", "otp", "key=JBSWY3DPEHPK3PXP&amp;size=8&amp;step=60")
                + entry("", "Title", "Bare", "*Password", "p", "otp", "JBSWY3DPEHPK3PXP===="))).build();
        try (EntryImportResult result = read(file)) {
            ImportItem item = titled(result, "Protected title");
            assertEquals("", item.content().notes(), "protected notes are no plain notes");
            assertEquals("secret notes", secret(field(item, "Notes").secret()));
            assertEquals("hidden", field(item, "Notes").kind());
            assertEquals("u", item.content().username());
            String uri = secret(field(item, BitwardenJson.TOTP_LABEL).secret());
            assertTrue(uri.contains("secret=JBSWY3DPEHPK3PXP") && uri.contains("digits=8") && uri.contains("period=60"),
                    uri);
            assertTrue(secret(field(titled(result, "Bare"), BitwardenJson.TOTP_LABEL).secret())
                    .contains("secret=JBSWY3DPEHPK3PXP"));
        }
    }

    @Test
    void timesInIso8601AreReadAsWell() {
        Map<String, String> days = new java.util.LinkedHashMap<>();
        days.put("2027-03-01T12:00:00Z", "2027-03-01");
        days.put("2028-02-29T23:59:59.123456789Z", "2028-02-29");
        days.put("2027-03-01T00:30:00+02:00", "2027-02-28");
        days.put(time(java.time.Instant.parse("2027-03-01T12:00:00Z").getEpochSecond()), "2027-03-01");
        for (String none : List.of("2027-02-29T12:00:00Z", "2027-13-01T12:00:00Z", "2027-03-01T24:00:01Z",
                "2027-03-01", "2027-03-01T12:00:00", "2027-03-01T12:00:00.Z", "2027-03-01T12:00:00Zx", "x", "")) {
            days.put(none, null);
        }
        days.forEach((text, day) -> {
            String times = "<Times><Expires>True</Expires><ExpiryTime> " + text + " </ExpiryTime></Times>";
            try (EntryImportResult result = read(KdbxFixtures.builder()
                    .xml(xml("", entry(times, "Title", "S", "*Password", "p"))).build())) {
                assertEquals(day, result.items().getFirst().content().expires(), text);
            }
        });
        String history = "<History>" + entry("", "*Password", "newer").replace(time(1_700_000_000L), "2024-01-02T00:00:00Z")
                + entry("", "*Password", "newest").replace(time(1_700_000_000L), "2024-01-03T00:00:00Z") + "</History>";
        try (EntryImportResult result = read(KdbxFixtures.builder()
                .xml(xml("", entry(history, "Title", "S", "*Password", "p"))).build())) {
            assertEquals(List.of("newest", "newer"),
                    result.items().getFirst().history().stream().map(String::new).toList());
        }
    }

    /** A preview names what an import would leave out, but keeps no attachment and needs no memory for one. */
    @Test
    void aPreviewDecidesOnAttachmentsWithoutKeepingThem() {
        int size = (int) ImportItem.MAX_ATTACHMENT_BYTES;
        KdbxFixtures.Builder builder = KdbxFixtures.builder();
        StringBuilder refs = new StringBuilder();
        for (int i = 0; i < 12; i++) {
            builder.binary(new byte[i == 11 ? size + 1 : size]);
            refs.append("<Binary><Key>f").append(i).append("</Key><Value Ref=\"").append(i).append("\"/></Binary>");
        }
        String large = "<Binary><Key>large</Key><Value Ref=\"11\"/></Binary>";
        byte[] file = builder.xml(xml("", entry(refs.toString(), "Title", "Files", "*Password", "p")
                + entry(large + "<Binary><Key>last</Key><Value Ref=\"0\"/></Binary>"
                        + "<Binary><Key>full</Key><Value Ref=\"1\"/></Binary>", "Title", "Room", "*Password", "p")))
                .build();
        long room = 11L * size;
        List<Notice> imported;
        try (ImportPreview plan = ImportFile.planKeePass(file, PASSWORD.getBytes(UTF_8), null, List.of(),
                DuplicateMode.SKIP, room, ImportProgress.none())) {
            imported = plan.warnings();
        }
        assertEquals(List.of("beyond", "beyond", "tooLarge", "vaultFull"),
                imported.stream().map(w -> w.data().get("problem")).toList());
        long start = ImportMemoryTest.allocated();
        try (ImportPreview preview = ImportFile.planKeePass(file, PASSWORD.getBytes(UTF_8), null, List.of(),
                DuplicateMode.SKIP, room, ImportProgress.none(), false)) {
            long allocated = ImportMemoryTest.allocated() - start;
            assertEquals(imported, preview.warnings(), "the same decisions as the import");
            assertEquals(2, preview.count());
            assertTrue(allocated < 4L << 20, (allocated >> 20) + " MiB for 12 MiB of attachments");
        }
        try (EntryImportResult result = KdbxImport.parse(file, PASSWORD.getBytes(UTF_8), null, room, null,
                ImportProgress.none(), false)) {
            assertTrue(result.items().stream().allMatch(item -> item.attachments().isEmpty()));
        }
    }
}
