package app.hatchlock.vault;

import app.hatchlock.crypto.Argon2idKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The format 7 fixtures (src/test/resources/fixtures/format7, see the README there), made by
 * {@link #writeTheFixtures} with this version: {@code vault.db}, a vault of format 7 with every entry
 * kind and field kind, a trashed entry, a tombstone, an attachment, notes moved by the update from
 * format 6 and an entry of a later version (unknown kind, {@code ext} and {@code crit}); and
 * {@code format6.db}, the format 6 vault it was updated from. {@code expected.json} holds every value
 * the app shows. A second implementation of format 7 and every later Hatchlock must open both with
 * the published master passphrase and show exactly these values; {@code format6.db} must be updated
 * to format 7 with the values of {@code format6Updated}. Real Argon2id (1 GiB).
 * <p>
 * To make the fixtures anew (only while format 7 is unreleased): {@code mvn test
 * -Dtest=Format7FixtureTest -Dhatchlock.writeFixtures=<path of src/test/resources/fixtures/format7>}.
 */
class Format7FixtureTest {

    static final String MASTER = "fixture master passphrase";
    /** The instant at which the one-time codes of {@code expected.json} are computed. */
    static final Instant TOTP_TIME = Instant.parse("2026-12-07T12:00:00Z");
    private static final ObjectMapper MAPPER = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    private static final JsonNodeFactory F = JsonNodeFactory.instance;
    private static final HexFormat HEX = HexFormat.of();

    @TempDir
    Path temp;

    private static Path source() throws Exception {
        return Path.of(Format7FixtureTest.class.getResource("/fixtures/format7").toURI());
    }

    private static JsonNode expected() throws Exception {
        return new ObjectMapper().readTree(source().resolve("expected.json").toFile());
    }

    private static SqliteVault unlocked(Path file, boolean interactive) throws Exception {
        SqliteVault vault = SqliteVault.open(file, new Argon2idKdf(), new SecureRandom(), interactive);
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master, null);
        }
        return vault;
    }

    private Path copy(String name) throws Exception {
        Path folder = Files.createDirectories(temp.resolve(name.replace(".db", "")));
        Path file = folder.resolve(name);
        Files.copy(source().resolve(name), file);
        return file;
    }

    // ------------------------------------------------------------------ the tests

    @Test
    void theFormat7FixtureOpensWithEveryValue() throws Exception {
        JsonNode expected = expected();
        Path file = copy("vault.db");
        assertEquals(OptionalInt.of(7), VaultRepository.headerVersion(file));
        String before = NewerFormats.sha256(file);
        try (SqliteVault vault = unlocked(file, false)) { // without a terminal: no purge, nothing written
            assertEquals(7, vault.format());
            assertEquals(new SlotSummary(true, false, 0, true, 0, 0), vault.slots());
            assertEquals(expected.get("vault"), described(vault));
        }
        assertEquals(before, NewerFormats.sha256(file), "byte-identical");
        // what the fixture must hold (section 21)
        JsonNode entries = expected.get("vault").get("entries");
        Set<String> kinds = new TreeSet<>();
        Set<String> fieldKinds = new TreeSet<>();
        entries.forEach(e -> {
            kinds.add(e.get("kind").asText());
            e.get("fields").forEach(f -> fieldKinds.add(f.get("kind").asText()));
        });
        assertTrue(kinds.containsAll(EntryV2.KINDS), kinds.toString());
        assertTrue(fieldKinds.containsAll(EntryV2.Field.KINDS), fieldKinds.toString());
        assertEquals(1, count(entries, e -> !e.get("trashed").isNull()), "a trashed entry");
        assertEquals(1, expected.get("vault").get("tombstones").asInt(), "a tombstone");
        assertEquals(1, count(entries, e -> !e.get("attachments").isEmpty()), "an attachment");
        assertEquals(1, count(entries, e -> e.get("movedNotes").asBoolean()), "notes moved by the update");
        assertEquals(1, count(entries, e -> e.get("readOnly").asBoolean()), "an entry of a later version");
    }

    private static long count(JsonNode entries, java.util.function.Predicate<JsonNode> test) {
        List<JsonNode> list = new ArrayList<>();
        entries.forEach(list::add);
        return list.stream().filter(test).count();
    }

    @Test
    void anInteractiveUnlockPurgesTheTrashOnlyWhenDueAndTheRecoveryCodeOpensIt() throws Exception {
        JsonNode expected = expected();
        Path file = copy("vault.db");
        JsonNode trashedEntry = null;
        for (JsonNode e : expected.get("vault").get("entries")) {
            if (!e.get("trashed").isNull()) {
                trashedEntry = e;
            }
        }
        Instant trashed = Instant.parse(trashedEntry.get("trashed").asText());
        boolean due = trashed.plus(SqliteVault.PURGE_AFTER).isBefore(Instant.now().minusSeconds(60));
        boolean notDue = trashed.plus(SqliteVault.PURGE_AFTER).isAfter(Instant.now().plusSeconds(60));
        try (SqliteVault vault = unlocked(file, true)) {
            assertTrue(vault.readOnly().isEmpty());
            if (due) { // 13.2: purged at an interactive unlock, with a tombstone
                assertTrue(vault.trash().isEmpty());
                assertEquals(2, vault.tombstonesForTest().size());
            } else if (notDue) {
                assertEquals(1, vault.trash().size());
                assertEquals(1, vault.tombstonesForTest().size());
            }
            vault.lockVault();
            try (RecoveryCodeOffer next = vault.startRecovery(expected.get("recoveryCode").asText().toCharArray())) {
                assertEquals(2, next.sequence());
                assertEquals(VaultService.State.RECOVERING, vault.state());
            }
            vault.lockVault(); // abandoned: nothing changed
        }
    }

    @Test
    void theFormat6FixtureIsUpdatedToTheExpectedFormat7Vault() throws Exception {
        JsonNode expected = expected();
        Path file = copy("format6.db");
        assertEquals(OptionalInt.of(6), VaultRepository.headerVersion(file));
        String before = NewerFormats.sha256(file);
        try (SqliteVault vault = unlocked(file, false)) {
            assertEquals(6, vault.format());
            assertEquals(expected.get("format6"), described(vault));
        }
        assertEquals(before, NewerFormats.sha256(file), "byte-identical");
        // a crash inside the update's transaction: rolled back, the file unchanged, read-only in format 6
        try (SqliteVault vault = SqliteVault.open(file, new Argon2idKdf(), new SecureRandom(), true);
             Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.beforeMigrationCommitForTest(format -> {
                throw new VaultStorageException("simulated crash in the transaction to format " + format);
            });
            vault.unlockVault(master, null);
            assertEquals(6, vault.format());
            assertEquals(ReadOnly.Reason.UPDATE_FAILED, vault.readOnly().orElseThrow().reason());
        }
        assertEquals(before, NewerFormats.sha256(file), "rolled back");
        try (SqliteVault vault = unlocked(file, true)) {
            assertEquals(7, vault.format());
            FormatUpdate update = vault.formatUpdate().orElseThrow();
            assertEquals(6, update.fromFormat());
            JsonNode after = expected.get("format6Updated");
            assertEquals(after.get("movedNotes"), MAPPER.valueToTree(update.movedNotes()));
            assertEquals(after.get("vault"), described(vault));
            VaultState state = vault.stateForTest();
            assertEquals(List.of(6), state.formatUpdates().stream().map(VaultState.FormatChange::from).toList());
            assertEquals(List.of(7), state.formatUpdates().stream().map(VaultState.FormatChange::to).toList());
            assertEquals(List.of(update.backup().toString()), state.preUpdateBackups().stream()
                    .map(VaultState.Backup::file).toList());
            assertTrue(state.recoveryCodeRequiredSince().isEmpty(), "the recovery slot is kept");
        }
        assertEquals(OptionalInt.of(7), VaultRepository.headerVersion(file));
    }

    // ------------------------------------------------------------------ what the app shows

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    /** {@link #describe} as read back from its JSON text, to compare with {@code expected.json}. */
    private static JsonNode described(SqliteVault vault) throws Exception {
        return new ObjectMapper().readTree(MAPPER.writeValueAsString(describe(vault)));
    }

    /** Everything this version shows of the vault: per entry (by title) every value, secret ones opened. */
    static ObjectNode describe(SqliteVault vault) {
        ObjectNode out = F.objectNode().put("format", vault.format());
        if (vault.format() >= 7) {
            out.put("tombstones", vault.tombstonesForTest().size());
            out.put("cardNumberHint", vault.cardNumberHint());
        }
        List<Entry> all = new ArrayList<>(vault.entries());
        all.addAll(vault.trash());
        all.sort(Comparator.comparing(entry -> vault.details(entry.id()).title()));
        ArrayNode entries = out.putArray("entries");
        for (Entry entry : all) {
            entries.add(describe(vault, entry));
        }
        return out;
    }

    private static ObjectNode describe(SqliteVault vault, Entry entry) {
        UUID id = entry.id();
        EntryDetails d = vault.details(id);
        ObjectNode e = F.objectNode().put("kind", d.kind()).put("title", d.title()).put("username", d.username());
        ArrayNode urls = e.putArray("urls");
        d.urls().forEach(urls::add);
        e.put("notes", d.notes());
        ArrayNode tags = e.putArray("tags");
        d.tags().forEach(tags::add);
        e.put("favorite", d.favorite()).put("expires", d.expires()).put("reprompt", d.reprompt())
                .put("readOnly", d.readOnly()).put("trashed", d.trashed() == null ? null : d.trashed().toString())
                .put("rev", d.rev()).put("created", d.created().toString()).put("updated", d.updated().toString());
        e.put("password", d.hasPassword() ? reveal(vault.password(id)) : null);
        e.put("token", entry.token() == null ? null : TokenCodec.encode(entry.token()));
        ArrayNode previous = e.putArray("previous");
        for (int i = 0; i < entry.history().size(); i++) {
            previous.add(reveal(vault.previousPassword(id, i)));
        }
        ArrayNode fields = e.putArray("fields");
        for (EntryField field : d.fields()) {
            ObjectNode f = fields.addObject().put("kind", field.kind()).put("label", field.label()).put("role", field.role())
                    .put("value", field.value()).put("hint", field.hint()).put("known", field.known());
            if (field.kind().equals(EntryV2.Field.HIDDEN)) {
                f.put("secret", reveal(vault.fieldValue(id, field.id())));
            } else if (field.kind().equals(EntryV2.Field.TOTP)) {
                f.put("uri", reveal(vault.fieldValue(id, field.id())));
                f.put("code", vault.oneTimeCode(id, field.id(), TOTP_TIME).code());
            } else if (!field.known()) { // shown without a value (section 12), but kept in the file unchanged
                EntryV2.Field stored = vault.entryV2ForTest(id).fields().stream()
                        .filter(candidate -> candidate.id().equals(field.id())).findFirst().orElseThrow();
                f.put("storedValue", stored.value());
            }
        }
        ArrayNode attachments = e.putArray("attachments");
        boolean seven = vault.format() >= 7;
        if (seven) {
            for (AttachmentInfo info : vault.attachments(id)) {
                byte[] content = vault.attachment(id, info.id());
                attachments.addObject().put("name", info.name()).put("size", info.size())
                        .put("created", info.created().toString()).put("sha512", HEX.formatHex(Manifest.sha512(content)));
            }
        }
        e.put("movedNotes", seven && vault.hasMovedNotes(id));
        return e;
    }

    // ------------------------------------------------------------------ the maker

    /** Content of the attachment: the generator of the vectors (section 21), 20 000 bytes (two chunks). */
    static byte[] attachmentContent() {
        return Format7VectorsTest.attachmentContent(20_000);
    }

    @Test
    @EnabledIfSystemProperty(named = "hatchlock.writeFixtures", matches = ".+")
    void writeTheFixtures() throws Exception {
        Path out = Path.of(System.getProperty("hatchlock.writeFixtures"));
        Files.createDirectories(out);
        SecureRandom random = new SecureRandom();
        Argon2idKdf kdf = new Argon2idKdf();
        Path work = temp.resolve("work");
        Files.createDirectories(work);

        // the format 6 vault, as Hatchlock 2.0 wrote it (Format6Vaults), with a master and a recovery slot
        Format6Vaults.Builder content = new Format6Vaults.Builder(random);
        RecoveryCode recovery = RecoveryCode.generate(random);
        content.recovery = recovery;
        content.state = "{\"zFuture\":{\"kept\":[1e2,1.50,123456789012345678901234567890]}}";
        Instant created = Instant.parse("2026-01-02T03:04:05.123456Z");
        Instant updated = Instant.parse("2026-06-07T08:09:10Z");
        Token current = content.ownToken();
        Token previous = content.ownToken();
        UUID github = UUID.randomUUID();
        UUID olderSecret = UUID.randomUUID();
        content.secrets.put(olderSecret.toString(), new String[] {github.toString(), "an older stored Pässword"});
        content.entryJson.put(github.toString(), Format6Vaults.json("github.com", "https://github.com/login", "octo",
                "line 1\nline 2", TokenCodec.encode(current), null,
                List.of(new String[] {TokenCodec.encode(previous), null}, new String[] {null, olderSecret.toString()}),
                created, updated).getBytes(UTF_8));
        UUID library = UUID.randomUUID();
        UUID libraryNow = UUID.randomUUID();
        UUID libraryOld = UUID.randomUUID();
        content.secrets.put(libraryNow.toString(), new String[] {library.toString(), "saved password two"});
        content.secrets.put(libraryOld.toString(), new String[] {library.toString(), "saved password one"});
        content.entryJson.put(library.toString(), Format6Vaults.json("library.example", "", "1234", "", null, libraryNow,
                List.<String[]>of(new String[] {null, libraryOld.toString()}), created, created).getBytes(UTF_8));
        // too large for later changes in format 7 (section 20, step 3): its notes move into a hidden field
        UUID big = UUID.randomUUID();
        String bigNotes = "Notes of an entry of an older version: " + "€".repeat(3437);
        content.entryJson.put(big.toString(), Format6Vaults.json("Big notes " + "€".repeat(190),
                "https://big.example/" + "€".repeat(1400), "é".repeat(200), bigNotes,
                TokenCodec.encode(content.ownToken()), null, List.of(), created, updated).getBytes(UTF_8));
        Path format6 = work.resolve("format6.db");
        Format6Vaults.write(format6, kdf, MASTER, content, random);
        Files.copy(format6, out.resolve("format6.db"), java.nio.file.StandardCopyOption.REPLACE_EXISTING);

        // the format 7 vault: the same vault updated, then one entry of every kind and field kind
        Path folder = Files.createDirectories(work.resolve("vault"));
        Path file = folder.resolve("vault.db");
        Files.copy(format6, file);
        try (SqliteVault vault = unlocked(file, true)) {
            assertEquals(7, vault.format());
            assertEquals(List.of("Big notes " + "€".repeat(190)), vault.formatUpdate().orElseThrow().movedNotes());
            Entry mail = vault.add(new EntryDraft("mail.example", "https://mail.example/login", "me@mail.example", ""),
                    PasswordPolicy.DEFAULT);
            vault.addField(mail.id(), FieldDraft.totp("One-time code", "",
                    "otpauth://totp/Mail:me%40mail.example?secret=JBSWY3DPEHPK3PXP&issuer=Mail".toCharArray()));
            vault.createEntry(new EntryContent(EntryContent.NOTE, "Shopping list", "", List.of(), "Milk\nEggs\n\"organic\"",
                    List.of("home"), true, null), List.of());
            vault.createEntry(EntryContent.titled(EntryContent.NOTE, "Diary"),
                    List.of(FieldDraft.hidden("Body", "note.body", "Dear diary, a secret note.".toCharArray())));
            vault.createEntry(new EntryContent(EntryContent.CARD, "Visa", "", List.of(), "", List.of("finance"), false,
                    "2029-03"), List.of(FieldDraft.text("Cardholder", "card.holder", "Jane Doe"),
                    FieldDraft.hidden("Number", "card.number", "4242 4242 4242 4242".toCharArray()),
                    FieldDraft.date("Expiry", "card.expiry", "2029-03"),
                    FieldDraft.hidden("CVV", "card.cvv", "123".toCharArray()),
                    FieldDraft.hidden("PIN", "card.pin", "0000".toCharArray()),
                    FieldDraft.text("Brand", "card.brand", "Visa")));
            vault.createEntry(EntryContent.titled(EntryContent.IDENTITY, "Jane"), List.of(
                    FieldDraft.text("Name", "id.name", "Jane Doe"), FieldDraft.text("Email", "id.email", "jane@example.com"),
                    FieldDraft.text("Phone", "id.phone", "+41 79 000 00 00"),
                    FieldDraft.text("Address", "id.address", "Main Street 1\n8000 Zürich"),
                    FieldDraft.text("Company", "id.company", "Example Ltd"),
                    FieldDraft.date("Born", "id.birthdate", "1990-02-28"),
                    FieldDraft.hidden("Passport", "id.document", "X1234567".toCharArray())));
            EntryDetails other = vault.createEntry(new EntryContent(EntryContent.OTHER, "Router", "",
                            List.of("http://192.168.1.1/", "https://router.example"), "admin console", List.of("network"),
                            false, "2027-12-31"),
                    List.of(FieldDraft.text("Customer no.", "", "A-1234"),
                            FieldDraft.hidden("Recovery phrase", "", "correct horse battery staple".toCharArray()),
                            FieldDraft.totp("One-time code", "", "JBSW Y3DP EHPK 3PXP".toCharArray()),
                            FieldDraft.date("Valid until", "", "2029-03-31")));
            vault.attach(other.id(), "passport scan.pdf", attachmentContent());
            EntryDetails old = vault.createEntry(new EntryContent(EntryContent.OTHER, "Old router", "", List.of(),
                    "in the trash", List.of(), false, null), List.of());
            vault.moveToTrash(old.id());
            EntryDetails purged = vault.createEntry(new EntryContent(EntryContent.NOTE, "Purged note", "", List.of(),
                    "deleted for good", List.of(), false, null), List.of());
            vault.moveToTrash(purged.id());
            vault.delete(purged.id()); // a tombstone
            // an entry of a later version: an unknown kind, ext with number literals, crit (read-only here)
            UUID wifiSecret = UUID.randomUUID();
            String wifi = "{\"kind\":\"wifi\",\"title\":\"Home network\",\"username\":\"\",\"urls\":[],\"token\":null,"
                    + "\"secret\":\"" + wifiSecret + "\",\"history\":[],\"notes\":\"written by a later version\",\"fields\":["
                    + "{\"id\":\"" + UUID.randomUUID() + "\",\"kind\":\"wpa\",\"label\":\"Network\",\"role\":\"wifi.ssid\","
                    + "\"value\":\"home\",\"ext\":{},\"crit\":[]}],\"attachments\":[],\"tags\":[],\"favorite\":false,"
                    + "\"expires\":null,\"reprompt\":false,\"trashed\":null,\"rev\":1,\"created\":\"2026-12-07T10:00:00Z\","
                    + "\"updated\":\"2026-12-07T10:00:00Z\",\"ext\":{\"later\":{\"n\":[1e2,1.50,123456789012345678901234567890]}},"
                    + "\"crit\":[\"later\"]}";
            vault.insertRawEntryForTest(wifi.getBytes(UTF_8), Map.of(wifiSecret, "wifi Pässword".getBytes(UTF_8)));
        }
        Files.copy(file, out.resolve("vault.db"), java.nio.file.StandardCopyOption.REPLACE_EXISTING);

        // expected.json: what this version shows of both vaults, and of the format 6 vault after the update
        ObjectNode expected = F.objectNode();
        expected.put("about", "What Hatchlock shows of the fixtures of this folder (README.md); written by"
                + " Format7FixtureTest.writeTheFixtures, checked by Format7FixtureTest. Entries by title; hidden values"
                + " (\"secret\"), TOTP URIs and passwords as the app shows them; one-time codes at totpTime; attachments"
                + " by SHA-512 of their content.");
        expected.put("master", MASTER).put("recoveryCode", new String(recovery.text())).put("totpTime", TOTP_TIME.toString());
        try (SqliteVault vault = unlocked(out.resolve("vault.db"), false)) {
            expected.set("vault", describe(vault));
        }
        Path six = Files.createDirectories(work.resolve("six")).resolve("format6.db");
        Files.copy(out.resolve("format6.db"), six);
        try (SqliteVault vault = unlocked(six, false)) {
            expected.set("format6", describe(vault));
        }
        try (SqliteVault vault = unlocked(six, true)) {
            ObjectNode after = expected.putObject("format6Updated");
            after.set("movedNotes", MAPPER.valueToTree(vault.formatUpdate().orElseThrow().movedNotes()));
            after.set("vault", describe(vault));
        }
        Files.writeString(out.resolve("expected.json"), MAPPER.writeValueAsString(expected) + "\n", UTF_8);
        for (String left : List.of("vault.db.lock", "vault.db-journal", "format6.db.lock", "format6.db-journal")) {
            Files.deleteIfExists(out.resolve(left));
        }
    }
}
