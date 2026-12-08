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
 * The format 7 fixture (src/test/resources/fixtures/format7, see the README there): {@code vault.db}, a
 * vault of format 7 with every entry kind and field kind, a trashed entry, a tombstone, an attachment, a
 * hidden field labelled "Notes", reserved and unknown keys in the state record and an entry of a later
 * version (unknown kind, {@code ext} and {@code crit}). {@code expected.json} holds every value the app
 * shows. A second implementation of format 7 and every later Hatchlock must open it with the published
 * master passphrase and show exactly these values. Real Argon2id (1 GiB). The fixture is released and
 * is never made anew.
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
        assertEquals(1, count(entries, e -> e.get("fields").toString().contains("\"label\":\"Notes\"")),
                "a hidden field labelled Notes, as the former update of format 6 wrote it: an ordinary field");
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
        out.put("tombstones", vault.tombstonesForTest().size());
        out.put("cardNumberHint", vault.cardNumberHint());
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
        for (AttachmentInfo info : vault.attachments(id)) {
            byte[] content = vault.attachment(id, info.id());
            attachments.addObject().put("name", info.name()).put("size", info.size())
                    .put("created", info.created().toString()).put("sha512", HEX.formatHex(Manifest.sha512(content)));
        }
        return e;
    }
}
