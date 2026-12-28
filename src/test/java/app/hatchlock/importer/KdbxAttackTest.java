package app.hatchlock.importer;

import app.hatchlock.crypto.ForeignKdf;
import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;
import app.hatchlock.vault.ImportItem;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static app.hatchlock.importer.KdbxFixtures.entry;
import static app.hatchlock.importer.KdbxFixtures.xml;
import static app.hatchlock.importer.KdbxImportTest.PASSWORD;
import static app.hatchlock.importer.KdbxImportTest.code;
import static app.hatchlock.importer.KdbxImportTest.read;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The attacker of docs/concepts/kdbx-import.md section 8: the author of a {@code .kdbx} the user imports, who may
 * know its key. Every bound holds before work or allocation, nothing decrypted is used before its MAC matched, and
 * every check after the MAC holds on its own.
 */
class KdbxAttackTest {

    @TempDir
    Path dir;

    private static Object problem(Throwable e) {
        return ((Coded) e).data().get("problem");
    }

    private static IllegalArgumentException refused(byte[] file) {
        return assertThrows(IllegalArgumentException.class, () -> read(file));
    }

    // ------------------------------------------------------------------ the KDF

    @Test
    void kdfParametersBeyondTheBoundsAreRefusedBeforeAnyAllocation() {
        record Case(String name, KdbxFixtures.Builder builder, String parameter) {
        }
        List<Case> cases = List.of(
                new Case("2 GiB", KdbxFixtures.builder().argon2(2L << 30, 1, 1), "argon2Memory"),
                new Case("1 TiB", KdbxFixtures.builder().argon2(1L << 40, 1, 1), "argon2Memory"),
                new Case("memory above 2^63", KdbxFixtures.builder().argon2(-1024, 1, 1), "argon2Memory"),
                new Case("512 KiB", KdbxFixtures.builder().argon2(512 * 1024, 1, 1), "argon2Memory"),
                new Case("passes 10^9", KdbxFixtures.builder().argon2(1 << 20, 1_000_000_000L, 1), "argon2Iterations"),
                new Case("passes 0", KdbxFixtures.builder().argon2(1 << 20, 0, 1), "argon2Iterations"),
                new Case("1 GiB x 21", KdbxFixtures.builder().argon2(1L << 30, 21, 1), "argon2Work"),
                new Case("64 MiB x 321", KdbxFixtures.builder().argon2(64L << 20, 321, 1), "argon2Work"),
                new Case("parallelism 128", KdbxFixtures.builder().argon2(1 << 20, 1, 128), "argon2Parallelism"),
                new Case("AES rounds 10^12", KdbxFixtures.builder().kdf(KdbxFixtures.AES_KDF), "aesRounds"));
        for (Case c : cases) {
            c.builder().skipTransform = true;
            if (c.name().startsWith("AES")) {
                c.builder().rounds = 1_000_000_000_000L;
            }
            byte[] file = c.builder().build();
            long before = ImportMemoryTest.allocated();
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> read(file), c.name());
            long allocated = ImportMemoryTest.allocated() - before;
            assertEquals(Code.KDF_PARAMETER, code(e), c.name());
            assertEquals(c.parameter(), ((Coded) e).data().get("parameter"), c.name());
            assertEquals("keepass", ((Coded) e).data().get("app"), c.name());
            assertTrue(allocated < 4L << 20, c.name() + ": " + allocated + " bytes allocated");
        }
        KdbxFixtures.Builder version = KdbxFixtures.builder();
        version.version = 0x11;
        version.skipTransform = true;
        assertEquals("argon2Version", ((Coded) assertThrows(IllegalArgumentException.class,
                () -> read(version.build()))).data().get("parameter"));
        KdbxFixtures.Builder secret = KdbxFixtures.builder();
        secret.kdfExtra.put("K", new byte[32]);
        secret.skipTransform = true;
        assertEquals(Code.KDBX_UNSUPPORTED, code(assertThrows(IllegalArgumentException.class, () -> read(secret.build()))));
        KdbxFixtures.Builder salt = KdbxFixtures.builder();
        salt.kdfExtra.put("S", new byte[4]);
        salt.skipTransform = true;
        assertEquals("argon2Salt", ((Coded) assertThrows(IllegalArgumentException.class,
                () -> read(salt.build()))).data().get("parameter"));
    }

    @Test
    void theBudgetAllowsKeePassXcsMaximum() {
        ForeignKdf.checkKdbxArgon2(64L << 20, 320, 4, 0x13, 32); // 5 s of KeePassXC at its default memory
        ForeignKdf.checkKdbxArgon2(1L << 30, 20, 4, 0x13, 32);
        ForeignKdf.checkAesKdf(ForeignKdf.MAX_AES_KDF_ROUNDS, 32);
    }

    @Test
    void aCancelDuringTheAesKdfStopsIt() throws Exception {
        KdbxFixtures.Builder builder = KdbxFixtures.builder().kdf(KdbxFixtures.AES_KDF);
        builder.rounds = ForeignKdf.MAX_AES_KDF_ROUNDS;
        builder.skipTransform = true;
        byte[] file = builder.build();
        ImportProgress progress = new ImportProgress();
        CompletableFuture<Throwable> run = CompletableFuture.supplyAsync(() -> {
            try {
                KdbxImport.parse(file, PASSWORD.getBytes(UTF_8), null, 0, null, progress).close();
                return null;
            } catch (Throwable t) {
                return t;
            }
        });
        while (progress.phase() != ImportProgress.Phase.KEY) {
            Thread.onSpinWait();
        }
        assertTrue(progress.estimateMillis() > 1000, "about 10 s here: " + progress.estimateMillis());
        long start = System.nanoTime();
        progress.cancel();
        Throwable t = run.get(30, TimeUnit.SECONDS);
        assertInstanceOf(ForeignKdf.Cancelled.class, t);
        assertTrue(System.nanoTime() - start < 5_000_000_000L, "stops within a few checks");
    }

    @Test
    void aCancelledArgon2RunDecryptsNothing() {
        ImportProgress progress = new ImportProgress();
        progress.cancel(); // Argon2 cannot be stopped: it finishes, and its result is discarded
        byte[] file = KdbxFixtures.builder().xml(xml("", entry("", "Title", "S", "*Password", "p"))).build();
        assertThrows(ForeignKdf.Cancelled.class, () -> KdbxImport.parse(file, PASSWORD.getBytes(UTF_8), null, 0,
                null, progress));
    }

    @Test
    void aCancelDuringTheXmlPassKeepsNothing() {
        StringBuilder entries = new StringBuilder();
        for (int i = 0; i < 300; i++) {
            entries.append(entry("", "Title", "Site " + i, "*Password", "p" + i));
        }
        byte[] file = KdbxFixtures.builder().xml(xml("", entries.toString())).build();
        ImportProgress progress = new ImportProgress();
        progress.onChange(() -> {
            if (progress.phase() == ImportProgress.Phase.READING) {
                progress.cancel();
            }
        });
        assertThrows(ForeignKdf.Cancelled.class, () -> KdbxImport.parse(file, PASSWORD.getBytes(UTF_8), null,
                ImportItem.MAX_VAULT_ATTACHMENT_BYTES, null, progress));
    }

    // ------------------------------------------------------------------ header and blocks

    private static byte[] valid() {
        // three blocks of the least size KeePass files may have, and a short last one
        return KdbxFixtures.builder().blockSize(KdbxFile.MIN_BLOCK_BYTES).gzip(false)
                .xml(xml("", entry("", "Title", "Site", "*Password", "p", "Notes", "n".repeat(3000)))).build();
    }

    @Test
    void anAlteredHeaderIsRefused() throws Exception {
        byte[] file = valid();
        int length = KdbxFile.header(file).length();
        byte[] altered = file.clone();
        altered[length - 2] ^= 1; // inside the end field's data
        assertEquals("damaged", problem(refused(altered)), "the SHA-256 of the header");
        // with a matching SHA-256 (no key needed), the HMAC still does not match
        System.arraycopy(java.security.MessageDigest.getInstance("SHA-256").digest(Arrays.copyOf(altered, length)), 0,
                altered, length, 32);
        assertInstanceOf(KdbxImport.WrongKeyException.class, refused(altered));
        // a doubled field, an unknown one, a KDBX 3 field
        for (int id : new int[]{4, 1, 5, 9, 200}) {
            KdbxFixtures.Builder builder = KdbxFixtures.builder();
            builder.extraFields.put(id, new byte[32]);
            builder.skipTransform = true;
            assertEquals("header", problem(refused(builder.build())), "field " + id);
        }
        byte[] cut = Arrays.copyOf(file, 40);
        assertEquals(Code.KDBX_INVALID, code(refused(cut)));
    }

    @Test
    void alteredTruncatedReorderedOrExtendedBlocksAreRefused() {
        byte[] file = valid();
        int first = KdbxFile.header(file).length() + 64;
        byte[] altered = file.clone();
        altered[first + 36 + 5] ^= 1;
        assertEquals("damaged", problem(refused(altered)));

        assertEquals("damaged", problem(refused(Arrays.copyOf(file, file.length - 10))), "truncated");
        assertEquals("damaged", problem(refused(Arrays.copyOf(file, file.length - 36))), "the final block dropped");
        byte[] trailing = Arrays.copyOf(file, file.length + 1);
        assertEquals("damaged", problem(refused(trailing)), "data after the final block");

        // blocks 0 and 1 swapped (both of the same size): their MACs bind the index
        byte[] swapped = file.clone();
        int block = 36 + KdbxFile.MIN_BLOCK_BYTES;
        System.arraycopy(file, first, swapped, first + block, block);
        System.arraycopy(file, first + block, swapped, first, block);
        assertEquals("damaged", problem(refused(swapped)));

        // a block size beyond 8 MiB
        byte[] large = file.clone();
        large[first + 35] = 0x7f;
        assertEquals("damaged", problem(refused(large)));
    }

    @Test
    void badPaddingBehindValidMacsIsNoOracle() {
        KdbxFixtures.Builder builder = KdbxFixtures.builder().gzip(false).xml(xml("", ""));
        builder.badPadding = true;
        IllegalArgumentException e = refused(builder.build());
        assertEquals(Code.KDBX_INVALID, code(e));
        assertEquals("payload", problem(e));
    }

    // ------------------------------------------------------------------ the payload

    @Test
    void aGzipBombStopsAtTheCapWithinATimeBound() {
        KdbxFixtures.Builder builder = KdbxFixtures.builder().xml(xml("", ""));
        builder.bomb = KdbxFile.MAX_INFLATED_BYTES + (16 << 20);
        byte[] file = builder.build();
        assertTrue(file.length < 2 << 20, "a small file: " + file.length);
        assertTimeoutPreemptively(Duration.ofSeconds(60), () -> {
            IllegalArgumentException e = refused(file);
            assertEquals("tooLarge", problem(e));
        });
    }

    @Test
    void anInnerHeaderBinaryLongerThanWhatIsLeft() {
        KdbxFixtures.Builder builder = KdbxFixtures.builder().xml(xml("", ""));
        builder.payloadHook = plain -> {
            // stream id and key, then a binary that claims 1000 bytes of the 30 left
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(plain, 0, 5 + 4 + 5 + 64);
            out.write(3);
            out.writeBytes(KdbxFixtures.le32(1000));
            out.writeBytes(new byte[30]);
            return out.toByteArray();
        };
        assertEquals("payload", problem(refused(builder.build())));
    }

    @Test
    void innerHeaderMisuse() {
        KdbxFixtures.Builder unknown = KdbxFixtures.builder().xml(xml("", ""));
        unknown.payloadHook = plain -> KdbxFixtures.concat(new byte[]{9, 1, 0, 0, 0, 0}, plain);
        assertEquals("payload", problem(refused(unknown.build())));
        KdbxFixtures.Builder shortKey = KdbxFixtures.builder().xml(xml("", ""));
        shortKey.payloadHook = plain -> {
            byte[] changed = plain.clone();
            changed[10] = 40; // the key field claims 40 bytes: the rest is read as the next fields
            return changed;
        };
        assertEquals(Code.KDBX_INVALID, code(refused(shortKey.build())));
    }

    @Test
    void protectedValuesThatAreNoBase64() {
        KdbxFixtures.Builder builder = KdbxFixtures.builder().xml(xml("", entry("", "Title", "S", "*Password", "p")));
        int inner = 5 + 4 + 5 + 64 + 5; // stream id, stream key, end
        builder.payloadHook = plain -> KdbxFixtures.concat(Arrays.copyOf(plain, inner),
                new String(plain, inner, plain.length - inner, UTF_8)
                        .replaceFirst("(Protected=\"True\">)[^<]*", "$1!!!!").getBytes(UTF_8));
        assertEquals("protectedValue", problem(refused(builder.build())));
    }

    // ------------------------------------------------------------------ the XML

    private static byte[] withXml(String xml) {
        KdbxFixtures.Builder builder = KdbxFixtures.builder().xml(xml);
        return builder.build();
    }

    @Test
    void documentTypesAndEntitiesAreRefusedAndNeverExpanded() throws Exception {
        Path secret = dir.resolve("secret.txt");
        Files.writeString(secret, "do-not-read");
        String body = "<KeePassFile><Meta/><Root><Group><Name>&x;</Name></Group></Root></KeePassFile>";
        List<String> documents = List.of(
                "<?xml version=\"1.0\"?><!DOCTYPE KeePassFile [<!ENTITY x SYSTEM \"" + secret.toUri() + "\">]>" + body,
                "<?xml version=\"1.0\"?><!DOCTYPE KeePassFile [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;"
                        + "&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\"><!ENTITY x \"&c;&c;&c;&c;&c;"
                        + "&c;&c;&c;&c;&c;\">]>" + body,
                "<?xml version=\"1.0\"?><!DOCTYPE KeePassFile SYSTEM \"" + secret.toUri() + "\">" + body,
                "<?xml version=\"1.0\"?>" + body);
        for (String document : documents) {
            IllegalArgumentException e = refused(withXml(document));
            assertEquals(Code.KDBX_INVALID, code(e), document);
            assertTrue(List.of("dtd", "xml").contains(problem(e)), document + ": " + problem(e));
            assertFalse(e.getMessage().contains("do-not-read"));
        }
        assertEquals("dtd", problem(refused(withXml(documents.getFirst()))));
        assertEquals("dtd", problem(refused(withXml(documents.getLast()))), "an undeclared entity");
    }

    @Test
    void depthAndCountLimits() {
        String deep = "<Group><Name>g</Name>".repeat(70) + "</Group>".repeat(70);
        assertEquals("limit", problem(refused(withXml(xml("", deep)))));

        StringBuilder strings = new StringBuilder();
        for (int i = 0; i <= KdbxXml.MAX_STRINGS; i++) {
            strings.append("<String><Key>k").append(i).append("</Key><Value>v</Value></String>");
        }
        IllegalArgumentException many = refused(withXml(xml("", "<Entry>" + strings + "</Entry>")));
        assertEquals(Map.of("problem", "limit", "what", "strings", "max", KdbxXml.MAX_STRINGS), ((Coded) many).data());

        String history = "<History>" + "<Entry/>".repeat(KdbxXml.MAX_HISTORY + 1) + "</History>";
        assertEquals("history", ((Coded) refused(withXml(xml("", "<Entry>" + history + "</Entry>")))).data().get("what"));

        String attributes = "<Entry " + "a0=\"1\" a1=\"1\" a2=\"1\" a3=\"1\" a4=\"1\" a5=\"1\" a6=\"1\" a7=\"1\" a8=\"1\" "
                + "a9=\"1\" b0=\"1\" b1=\"1\" b2=\"1\" b3=\"1\" b4=\"1\" b5=\"1\" b6=\"1\"/>";
        assertEquals("attributes", ((Coded) refused(withXml(xml("", attributes)))).data().get("what"));

        String elements = "<a/>".repeat(KdbxXml.MAX_ELEMENTS + 1);
        assertTimeoutPreemptively(Duration.ofSeconds(60), () ->
                assertEquals("elements", ((Coded) refused(withXml(xml("<X>" + elements + "</X>", "")))).data().get("what")));
    }

    @Test
    void moreEntriesThanAnImportTakes() {
        String entries = "<Entry/>".repeat(BitwardenJson.MAX_ITEMS + 1);
        assertTimeoutPreemptively(Duration.ofSeconds(60), () ->
                assertEquals(Code.IMPORT_TOO_MANY_ITEMS, code(refused(withXml(xml("", entries))))));
    }

    @Test
    void noKeePassXml() {
        assertEquals("xml", problem(refused(withXml("<?xml version=\"1.0\"?><Other/>"))));
        assertEquals("xml", problem(refused(withXml("<?xml version=\"1.0\"?><KeePassFile><Meta>"))));
        assertEquals("xml", problem(refused(withXml("not xml at all"))));
    }

    @Test
    void theRecycleBinUuidOfZerosIsNoRecycleBin() {
        String zero = "AAAAAAAAAAAAAAAAAAAAAA==";
        String doc = xml("<RecycleBinUUID>" + zero + "</RecycleBinUUID>", "").replaceFirst("<UUID>[^<]*</UUID>",
                "<UUID>" + zero + "</UUID>");
        doc = doc.replace("<IconID>48</IconID>\n", "<IconID>48</IconID>\n" + entry("", "Title", "S", "*Password", "p"));
        try (EntryImportResult result = read(withXml(doc))) {
            assertEquals(1, result.items().size());
        }
    }

    @Test
    void aFileLargerThanTheCapIsRefusedByItsSize() throws ExecutionException, InterruptedException {
        byte[] file = Arrays.copyOf(valid(), KdbxFile.MAX_FILE_BYTES + 1);
        assertEquals(Code.IMPORT_FILE_TOO_LARGE, code(refused(file)));
        assertEquals(Code.IMPORT_FILE_TOO_LARGE, code(assertThrows(IllegalArgumentException.class,
                () -> ImportFile.typeOf(file))));
    }

    // ------------------------------------------------------------------ memory: no input grows a buffer or a copy

    /** Allocated bytes of one read of {@code file} (refused or not). */
    private static long allocation(byte[] file) {
        long before = ImportMemoryTest.allocated();
        try (EntryImportResult ignored = read(file)) {
            // read
        } catch (IllegalArgumentException refused) {
            // refused
        }
        return ImportMemoryTest.allocated() - before;
    }

    @Test
    void tokensThatWouldGrowTheParsersBuffersAreRefusedBeforeTheParserSeesThem() {
        String big = "A".repeat(8 << 20);
        record Case(String meta, String problem, Object what) {
        }
        List<Case> cases = List.of(
                new Case("<X a=\"" + big + "\"/>", "limit", "tag"),
                new Case("<X a='>" + big + "'/>", "limit", "tag"),
                new Case("<X>" + big + "</X>", "limit", "text"),
                new Case("<!--" + big + "-->", "xml", null),
                new Case("<?pi " + big + "?>", "xml", null),
                new Case("<X><![CDATA[" + big + "]]></X>", "xml", null));
        for (Case c : cases) {
            byte[] file = withXml(xml(c.meta(), entry("", "Title", "t", "*Password", "p")));
            assertTrue(file.length < 1 << 20, "a small file");
            IllegalArgumentException e = refused(file);
            assertEquals(c.problem(), problem(e), c.meta().substring(0, 12));
            assertEquals(c.what(), ((Coded) e).data().get("what"), c.meta().substring(0, 12));
            long allocated = allocation(file);
            assertTrue(allocated < 24L << 20, c.meta().substring(0, 12) + ": " + (allocated >> 20) + " MiB");
        }
        // the XML declaration at the start stays allowed (the fixtures write one), a second one is refused
        assertEquals("xml", problem(refused(withXml(xml("<?xml version=\"1.0\"?>", "")))));
    }

    @Test
    void longValuesAreReadPastWithoutBeingCopied() {
        String value = "v".repeat(60_000);
        // 200 strings of 60 000 characters in one entry, protected and not; then 100 entries with such notes
        String[] strings = new String[404];
        strings[0] = "Title";
        strings[1] = "Many";
        strings[2] = "*Password";
        strings[3] = "p";
        for (int i = 0; i < 200; i++) {
            strings[4 + 2 * i] = (i % 2 == 0 ? "*k" : "k") + i;
            strings[5 + 2 * i] = value;
        }
        StringBuilder entries = new StringBuilder(entry("", strings));
        for (int i = 0; i < 100; i++) {
            entries.append(entry("", "Title", "Notes " + i, "*Password", "p", "Notes", value));
        }
        entries.append(entry("", "Title", "After", "*Password", "after"));
        byte[] file = withXml(xml("", entries.toString()));
        long allocated = allocation(file);
        assertTrue(allocated < 32L << 20, "18 MiB of XML: " + (allocated >> 20) + " MiB");
        try (EntryImportResult result = read(file)) {
            assertEquals(1, result.items().size(), "only the entry after them");
            assertEquals("after", new String(result.items().getFirst().password()), "the inner stream in step");
            assertEquals(101, result.skipped());
        }
    }

    @Test
    void previousPasswordsLongerThanAPasswordAreNotKept() {
        String history = "<History>" + entry("", "*Password", "h".repeat(5000)) + entry("", "*Password", "short")
                + "</History>";
        try (EntryImportResult result = read(withXml(xml("", entry(history, "Title", "S", "*Password", "p"))))) {
            assertEquals(List.of("short"), result.items().getFirst().history().stream().map(String::new).toList());
        }
    }

    @Test
    void tinyBlocksAreRefusedWithoutWorkPerBlock() {
        KdbxFixtures.Builder builder = KdbxFixtures.builder().blockSize(1).gzip(false)
                .xml(xml("", entry("", "Title", "t", "*Password", "p", "Notes", "n".repeat(100_000))));
        byte[] file = builder.build();
        IllegalArgumentException e = refused(file);
        assertEquals("damaged", problem(e));
        assertTrue(e.getMessage().contains("smaller"), e.getMessage());
        long allocated = allocation(file);
        assertTrue(allocated < 2L << 20, (allocated >> 10) + " KiB for a file of " + (file.length >> 10) + " KiB");
        // a valid file of 1 MiB blocks: the MAC pass allocates nothing per block
        byte[] large = KdbxFixtures.builder().blockSize(KdbxFile.MIN_BLOCK_BYTES).gzip(false)
                .xml(xml("", entry("", "Title", "t", "*Password", "p", "Notes", "n".repeat(20_000)))).build();
        long before = ImportMemoryTest.allocated();
        KdbxFile.Header header = KdbxFile.header(large);
        byte[] t = KdbxFile.transform(header, KeePassKey.composite(PASSWORD.getBytes(UTF_8), null), new ImportProgress());
        KdbxFile.open(large, header, t).close();
        long verify = ImportMemoryTest.allocated() - before;
        assertTrue(verify < 256 << 10, (verify >> 10) + " KiB for " + (large.length >> 10) + " KiB in blocks of 1 KiB");
    }

    /** A database whose XML is exactly {@code xml} (any bytes, any encoding). */
    private static byte[] withRawXml(byte[] xml) {
        KdbxFixtures.Builder builder = KdbxFixtures.builder().xml(xml("", ""));
        int inner = 5 + 4 + 5 + 64 + 5; // stream id, stream key, end
        builder.payloadHook = plain -> KdbxFixtures.concat(Arrays.copyOf(plain, inner), xml);
        return builder.build();
    }

    @Test
    void onlyUtf8ReachesTheParser() {
        String comment = "<!--" + "\u013c\u013e\u0122".repeat(2_000_000) + "-->"; // ļľĢ: low bytes < > "
        String doc = xml(comment, entry("", "Title", "t", "*Password", "p"));
        java.nio.charset.Charset utf16le = java.nio.charset.StandardCharsets.UTF_16LE;
        List<byte[]> documents = List.of(
                KdbxFixtures.concat(new byte[]{(byte) 0xFF, (byte) 0xFE}, doc.getBytes(utf16le)), // UTF-16LE with BOM
                doc.getBytes(utf16le), // without BOM: 3C 00 3F 00
                doc.getBytes(java.nio.charset.StandardCharsets.UTF_16), // UTF-16BE with BOM
                doc.replace("encoding=\"utf-8\"", "encoding=\"UTF-16\"").getBytes(utf16le),
                doc.replace("encoding=\"utf-8\"", "encoding=\"UTF-16\"").getBytes(UTF_8),
                doc.replace("encoding=\"utf-8\"", "encoding=\"ISO-2022-JP\"").getBytes(UTF_8),
                // ISO-2022-JP: an escape sequence starts double-byte text in which " and > are no characters
                KdbxFixtures.concat("<?xml version=\"1.0\"?><KeePassFile><Meta><X a=\"".getBytes(UTF_8),
                        new byte[]{0x1B, '$', 'B', '"', '>', 0x1B, '(', 'B'}, "\"/></Meta></KeePassFile>".getBytes(UTF_8)));
        for (byte[] document : documents) {
            byte[] file = withRawXml(document);
            IllegalArgumentException e = refused(file);
            assertEquals(Code.KDBX_INVALID, code(e));
            assertEquals("xml", problem(e));
            long allocated = allocation(file);
            assertTrue(allocated < 24L << 20, (allocated >> 20) + " MiB");
        }
        String plain = xml("", entry("", "Title", "t", "Password", "p")); // raw: no protected value
        try (EntryImportResult result = read(withRawXml(plain.replace("encoding=\"utf-8\"", "encoding=\"UTF-8\"")
                .getBytes(UTF_8)))) {
            assertEquals(1, result.items().size(), "UTF-8 declared in any case is read");
        }
    }

    // ------------------------------------------------------------------ lengths, members and the inner stream

    @Test
    void aParameterListCutOffAtTheEndOfTheFileIsRefused() {
        byte[] start = {0x03, (byte) 0xD9, (byte) 0xA2, (byte) 0x9A, 0x67, (byte) 0xFB, 0x4B, (byte) 0xB5, 1, 0, 4, 0};
        for (int type : new int[]{0x04, 0x05, 0x08, 0x0C, 0x0D}) { // numbers and booleans with a value of no bytes
            byte[] list = {0, 1, (byte) type, 1, 0, 0, 0, 'P', 0, 0, 0, 0};
            byte[] file = KdbxFixtures.concat(start, new byte[]{11}, KdbxFixtures.le32(list.length), list);
            IllegalArgumentException e = refused(file);
            assertEquals(Code.KDBX_INVALID, code(e), "type " + type);
            assertEquals("header", problem(e), "type " + type);
        }
    }

    private static byte[] gzip(byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (java.util.zip.GZIPOutputStream gzip = new java.util.zip.GZIPOutputStream(out)) {
            gzip.write(content);
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        return out.toByteArray();
    }

    @Test
    void onlyOneGzipMemberIsRead() {
        byte[] empty = gzip(new byte[0]);
        for (int members : new int[]{0, 1, 100_000}) { // empty members between two parts of the payload
            KdbxFixtures.Builder builder = KdbxFixtures.builder()
                    .xml(xml("", entry("", "Title", "t", "*Password", "p")));
            builder.compressor = plain -> {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                out.writeBytes(gzip(Arrays.copyOf(plain, 200)));
                for (int i = 0; i < members; i++) {
                    out.writeBytes(empty);
                }
                out.writeBytes(gzip(Arrays.copyOfRange(plain, 200, plain.length)));
                return out.toByteArray();
            };
            IllegalArgumentException e = refused(builder.build());
            assertEquals(Code.KDBX_INVALID, code(e), members + " empty members");
            assertEquals("payload", problem(e), members + " empty members");
        }
    }

    @Test
    void protectedValuesInElementsThatAreNotReadAdvanceTheInnerStream() {
        String hidden = "<Value Protected=\"True\">not read</Value>";
        String after = entry("", "Title", "After", "*Password", "right");
        List<String> roots = List.of(
                "<CustomData><Item><Key>k</Key>" + hidden + "</Item></CustomData>" + after,
                "<Unknown>" + hidden + "<A><B>" + hidden + "</B></A></Unknown>" + after,
                entry("<Binary><Key>a.txt</Key>" + hidden + "</Binary>", "Title", "Before", "*Password", "p") + after,
                entry("<CustomData><Item>" + hidden + "</Item></CustomData>", "Title", "Before", "*Password", "p") + after,
                entry("<History><Entry><Unknown>" + hidden + "</Unknown></Entry></History>", "Title", "Before",
                        "*Password", "p") + after,
                entry("<AutoType><Association>" + hidden + "</Association></AutoType>", "Title", "Before", "*Password",
                        "p") + after,
                entry("<String><Key>k</Key><Unknown>" + hidden + "</Unknown><Value>v</Value></String>", "Title",
                        "Before", "*Password", "p") + after);
        for (String root : roots) {
            try (EntryImportResult result = read(withXml(xml("", root)))) {
                assertEquals("right", new String(KdbxImportTest.titled(result, "After").password()), root);
            }
        }
        try (EntryImportResult result = read(withXml(xml("<CustomData>" + hidden + "</CustomData>", after)))) {
            assertEquals("right", new String(KdbxImportTest.titled(result, "After").password()), "in Meta");
        }
        // where the reader expects plain text, a protected value refuses the file instead of being read as text
        String key = entry("<Tags Protected=\"True\">AAAA</Tags>", "Title", "t", "*Password", "p");
        assertEquals("protectedValue", problem(refused(withXml(xml("", key)))));
    }

    // ------------------------------------------------------------------ memory: no count or name grows it either

    private static void assertAllocates(long mib, byte[] file, String what) {
        allocation(file); // classes loaded
        long allocated = allocation(file);
        assertTrue(allocated < mib << 20, what + ": " + (allocated >> 20) + " MiB");
    }

    @Test
    void longGroupNamesInDeepGroupsAreNotCopiedPerGroup() {
        String name = "n".repeat(65_000);
        String deep = ("<Group><Name>" + name + "</Name>").repeat(50) + "<Group/>".repeat(300)
                + entry("", "Title", "Deep", "*Password", "p").repeat(20) + "</Group>".repeat(50);
        byte[] file = withXml(xml("", deep));
        assertAllocates(8, file, "50 long names, 320 groups and entries below them");
        try (EntryImportResult result = read(file)) {
            assertEquals(20, result.items().size());
            assertEquals(List.of("n".repeat(BitwardenJson.MAX_TAG)), result.items().getFirst().content().tags());
            assertTrue(KdbxImportTest.warningCodes(result).contains(Code.ITEM_TAG_SHORTENED));
        }
        assertAllocates(8, withXml(xml("", "<Group>" + ("<Name>" + name + "</Name>").repeat(500) + "</Group>")),
                "500 names of one group");
    }

    @Test
    void timesThatAreNoTimesCostNothing() {
        for (String time : List.of("x", "2024-13-45T00:00:00Z", "AAAAAAAAAAA!", "t".repeat(500))) {
            int count = 50_000;
            String times = "<Times>" + ("<LastModificationTime>" + time + "</LastModificationTime>").repeat(count)
                    + ("<ExpiryTime>" + time + "</ExpiryTime>").repeat(count) + "</Times>";
            assertAllocates(8, withXml(xml("", entry(times, "Title", "t", "*Password", "p"))), time);
        }
    }

    @Test
    void moreAttachmentsOrOlderVersionsOfAnEntryThanTheLimit() {
        String binaries = "<Binary><Key>a</Key></Binary>".repeat(KdbxFile.MAX_BINARIES + 1);
        IllegalArgumentException many = refused(withXml(xml("", entry(binaries, "Title", "t", "*Password", "p"))));
        assertEquals(Map.of("problem", "limit", "what", "binaries", "max", KdbxFile.MAX_BINARIES),
                ((Coded) many).data());
        String histories = ("<History>" + "<Entry/>".repeat(KdbxXml.MAX_HISTORY / 2 + 1) + "</History>").repeat(2);
        assertEquals("history", ((Coded) refused(withXml(xml("", "<Entry>" + histories + "</Entry>")))).data().get("what"));
    }

    @Test
    void warningsAreCappedAndTheRestCounted() {
        String missing = "<Binary><Key>a</Key></Binary>".repeat(KdbxFile.MAX_BINARIES);
        int entries = 40;
        StringBuilder root = new StringBuilder();
        for (int i = 0; i < entries; i++) {
            root.append(entry(missing, "Title", "t".repeat(60) + i, "*Password", "p"));
        }
        byte[] file = withXml(xml("", root.toString()));
        try (EntryImportResult result = read(file)) {
            assertEquals(entries, result.items().size());
            assertEquals(KdbxXml.MAX_WARNINGS + 1, result.warnings().size());
            assertEquals(Code.IMPORT_MORE_WARNINGS, result.warnings().getLast().code());
            assertEquals(entries * KdbxFile.MAX_BINARIES - KdbxXml.MAX_WARNINGS,
                    result.warnings().getLast().data().get("count"));
            assertEquals(entries, result.notImported().stream()
                    .filter(n -> n.what().equals(OnePasswordJson.ATTACHMENT_MISSING)).findFirst().orElseThrow().count(),
                    "the summary still counts every entry");
        }
        assertAllocates(48, file, "40 000 missing attachments");
    }

    @Test
    void longKeysAndTagListsAreBounded() {
        String[] strings = new String[204];
        for (int i = 0; i < 202; i += 2) {
            strings[i] = "k" + i + "k".repeat(50_000);
            strings[i + 1] = "v";
        }
        strings[202] = "*Password";
        strings[203] = "p";
        byte[] keys = withXml(xml("", entry("", strings) + entry("", "Title", "After", "*Password", "p")));
        assertAllocates(8, keys, "101 keys of 50 000 characters");
        try (EntryImportResult result = read(keys)) {
            assertEquals(1, result.items().size(), "an entry beyond what one can hold is left out");
            assertEquals(1, result.skipped());
        }
        StringBuilder tagged = new StringBuilder();
        for (int i = 0; i < 50; i++) {
            tagged.append(entry("<Tags>" + "a,b;".repeat(6000) + "</Tags>", "Title", "t" + i, "*Password", "p"));
        }
        byte[] tags = withXml(xml("", tagged.toString()));
        assertAllocates(16, tags, "50 entries with 12 000 tags each");
        try (EntryImportResult result = read(tags)) {
            assertEquals(List.of("a", "b"), result.items().getFirst().content().tags());
            assertTrue(KdbxImportTest.warningCodes(result).contains(Code.ITEM_TAGS_BEYOND), "the rest is named");
        }
    }

    @Test
    void theHeapIsCheckedWhileElementsAreRead() {
        byte[] file = withXml(xml("<X>" + "<a/>".repeat(10_000) + "</X>", "")); // no entry, no value, no binary
        java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
        app.hatchlock.vault.HeapCheck.setForTest(() -> calls.incrementAndGet() > 4 ? 1L << 40 : 0,
                () -> 1L << 40);
        try {
            assertThrows(app.hatchlock.vault.HeapCheck.Refused.class, () -> read(file));
        } finally {
            app.hatchlock.vault.HeapCheck.resetForTest();
        }
    }
}
