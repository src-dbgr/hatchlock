package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.otp.Totp;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Entry kinds, fields, their secret records and one-time codes of format 7 (docs/vault-format-7.md,
 * sections 9.3, 9.6, 10, 11 and 16): round trips through the file, immutable secrets without orphans,
 * TOTP codes computed in the vault, and the card number hint with its setting.
 */
class FieldsTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    /** RFC 6238 seed "12345678901234567890" in base32. */
    private static final String RFC_KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private Path file() {
        return dir.resolve("vault.db");
    }

    private SqliteVault created() {
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
        }
        return vault;
    }

    private SqliteVault reopened() throws Exception {
        SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, false);
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        return vault;
    }

    private long count(String table) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("SELECT COUNT(*) FROM " + table)) {
            return row.getLong(1);
        }
    }

    private Set<String> secretIds() throws Exception {
        Set<String> ids = new HashSet<>();
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("SELECT id FROM secrets")) {
            while (rows.next()) {
                ids.add(rows.getString(1));
            }
        }
        return ids;
    }

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    private static EntryField field(EntryDetails details, String label) {
        return details.fields().stream().filter(f -> f.label().equals(label)).findFirst().orElseThrow();
    }

    private static List<FieldDraft> card(String number) {
        return List.of(FieldDraft.text("Holder", "card.holder", "Jane Doe"),
                FieldDraft.hidden("Number", "card.number", number.toCharArray()),
                FieldDraft.date("Valid until", "card.expiry", "2029-03"),
                FieldDraft.hidden("CVV", "card.cvv", "123".toCharArray()));
    }

    private static EntryContent content(String kind, String title) {
        return EntryContent.titled(kind, title);
    }

    @Test
    void aCardIsCreatedWithItsFieldsAndReadBackAfterReopening() throws Exception {
        UUID id;
        try (SqliteVault vault = created()) {
            EntryDetails card = vault.createEntry(content("card", "  Visa  "), card("4111 1111 1111 4242"));
            id = card.id();
            assertEquals("card", card.kind());
            assertEquals("Visa", card.title(), "trimmed");
            assertEquals(1, card.rev());
            assertEquals(4, card.fields().size());
            assertEquals("4242", field(card, "Number").hint());
            assertEquals("", field(card, "CVV").hint());
            assertNull(field(card, "Number").value(), "never a hidden value in the details");
            assertEquals("Jane Doe", field(card, "Holder").value());
            assertEquals("2029-03", field(card, "Valid until").value());
            assertEquals(2, count("secrets"), "the two hidden values");
            assertFalse(vault.entries().stream().filter(e -> e.id().equals(id)).findFirst().orElseThrow().draft().notes()
                    .contains("4111"));
        }
        try (SqliteVault vault = reopened()) {
            EntryDetails card = vault.details(id);
            assertEquals("Visa", card.title());
            assertEquals("4111 1111 1111 4242", reveal(vault.fieldValue(id, field(card, "Number").id())));
            assertEquals("123", reveal(vault.fieldValue(id, field(card, "CVV").id())));
            assertThrows(IllegalArgumentException.class, () -> vault.fieldValue(id, field(card, "Holder").id()));
            assertThrows(NoSuchElementException.class, () -> vault.fieldValue(id, UUID.randomUUID()));
            assertThrows(IllegalStateException.class, () -> vault.password(id), "a card has no password");
        }
    }

    @Test
    void aChangedValueIsANewSecretAndTheOldOneIsDeletedInTheSameTransaction() throws Exception {
        try (SqliteVault vault = created()) {
            EntryDetails card = vault.createEntry(content("card", "Visa"), card("4111111111114242"));
            UUID id = card.id();
            UUID number = field(card, "Number").id();
            Set<String> before = secretIds();
            UUID secretBefore = vault.entryV2ForTest(id).fields().get(1).secret();

            EntryDetails relabelled = vault.updateField(id, number, FieldDraft.hidden("Card number", "card.number", null));
            assertEquals(2, relabelled.rev());
            assertEquals(number, field(relabelled, "Card number").id(), "the id stays");
            assertEquals(secretBefore, vault.entryV2ForTest(id).fields().get(1).secret(), "same value: same secret");
            assertEquals(before, secretIds());

            EntryDetails changed = vault.updateField(id, number, FieldDraft.hidden("Card number", "card.number",
                    "5500 0000 0000 0004".toCharArray()));
            assertEquals(3, changed.rev());
            assertEquals("0004", field(changed, "Card number").hint());
            UUID secretAfter = vault.entryV2ForTest(id).fields().get(1).secret();
            assertNotEquals(secretBefore, secretAfter, "a changed value is a new secret record");
            assertFalse(secretIds().contains(secretBefore.toString()), "the old one is gone");
            assertTrue(secretIds().contains(secretAfter.toString()));
            assertEquals(2, count("secrets"), "no orphan");
            assertEquals("5500 0000 0000 0004", reveal(vault.fieldValue(id, number)));

            // a hidden field turned into text: its secret is deleted
            EntryDetails text = vault.updateField(id, field(changed, "CVV").id(), FieldDraft.text("CVV", "", "999"));
            assertEquals("999", field(text, "CVV").value());
            assertEquals(1, count("secrets"));
            // a text field turned into hidden needs a value
            UUID cvv = field(text, "CVV").id();
            assertThrows(IllegalArgumentException.class, () -> vault.updateField(id, cvv, FieldDraft.hidden("CVV", "", null)));

            EntryDetails removed = vault.removeField(id, number);
            assertEquals(3, removed.fields().size());
            assertEquals(0, count("secrets"), "the removed field's secret is deleted with it");
            assertEquals(Set.copyOf(vault.entryV2ForTest(id).secretRefs().stream().map(UUID::toString).toList()),
                    secretIds(), "every secret has exactly its reference");
        }
        reopened().close(); // the reader rules of the whole vault (every secret referenced once) still hold
    }

    @Test
    void deletingAnEntryWithFieldsLeavesNoSecret() throws Exception {
        try (SqliteVault vault = created()) {
            Entry login = vault.addStored(new EntryDraft("bank.example", "", "jane", ""), "pw".toCharArray());
            vault.addField(login.id(), FieldDraft.hidden("PIN", "", "0000".toCharArray()));
            vault.addField(login.id(), FieldDraft.totp("Code", "", RFC_KEY.toCharArray()));
            assertEquals(3, count("secrets"));
            vault.delete(login.id());
            assertEquals(0, count("secrets"));
        }
    }

    @Test
    void fieldsAreAddedToLoginsAndReorderedAndRevBumpsOnlyOnAChange() throws Exception {
        try (SqliteVault vault = created()) {
            Entry login = vault.add(new EntryDraft("shop.example", "https://shop.example", "alice", ""), PasswordPolicy.DEFAULT);
            UUID id = login.id();
            EntryDetails one = vault.addField(id, FieldDraft.text("Customer no.", "", "A-1234"));
            EntryDetails two = vault.addField(id, FieldDraft.date("Member since", "", "2020-01-31"));
            assertEquals(3, two.rev());
            assertEquals(List.of("Customer no.", "Member since"), two.fields().stream().map(EntryField::label).toList());
            UUID a = one.fields().getFirst().id();
            UUID b = two.fields().get(1).id();
            EntryDetails reordered = vault.reorderFields(id, List.of(b, a));
            assertEquals(List.of("Member since", "Customer no."), reordered.fields().stream().map(EntryField::label).toList());
            assertEquals(4, reordered.rev());
            assertEquals(4, vault.reorderFields(id, List.of(b, a)).rev(), "the same order changes nothing");
            assertThrows(IllegalArgumentException.class, () -> vault.reorderFields(id, List.of(a)));
            assertThrows(IllegalArgumentException.class, () -> vault.reorderFields(id, List.of(a, a)));
            assertThrows(NoSuchElementException.class, () -> vault.reorderFields(id, List.of(a, UUID.randomUUID())));
            // the login API still works and keeps the fields
            Entry updated = vault.update(id, new EntryDraft("shop.example", "https://shop.example", "bob", ""));
            assertEquals("bob", updated.draft().username());
            assertEquals(2, vault.details(id).fields().size());
            // writer rules of the codec apply
            assertThrows(IllegalArgumentException.class, () -> vault.addField(id, FieldDraft.date("Bad", "", "2020-02-30")));
            assertThrows(IllegalArgumentException.class, () -> vault.addField(id, FieldDraft.text("Role", "card.number", "x")),
                    "a known role only with its field kind");
            assertThrows(IllegalArgumentException.class, () -> vault.addField(id, FieldDraft.text("Big", "", "x".repeat(1001))));
            assertThrows(IllegalArgumentException.class, () -> vault.addField(id, FieldDraft.hidden("Empty", "", new char[0])));
            assertThrows(IllegalArgumentException.class, () -> vault.addField(id, FieldDraft.hidden("Long", "",
                    "x".repeat(4097).toCharArray())));
            assertEquals(5, vault.details(id).rev(), "nothing written by the refused changes");
        }
    }

    @Test
    void kindsAreCreatedAndEditedByTheirRules() throws Exception {
        try (SqliteVault vault = created()) {
            EntryDetails note = vault.createEntry(new EntryContent("note", "Recipe", "", List.of(" https://a.example "),
                    "flour\n", List.of(" baking ", "Café"), true, "2027-05"), List.of());
            assertEquals(List.of("https://a.example"), note.urls());
            assertEquals(List.of("baking", "Café"), note.tags());
            assertTrue(note.favorite());
            assertEquals("2027-05", note.expires());
            UUID id = note.id();

            EntryDetails card = vault.editEntry(id, new EntryContent("card", "Recipe card", "", List.of("https://a.example",
                    "https://b.example"), "flour\n", List.of("baking"), false, null));
            assertEquals("card", card.kind(), "note, card, identity and other change among each other");
            assertEquals(2, card.rev());
            assertEquals(2, vault.editEntry(id, new EntryContent("card", "Recipe card", "", List.of("https://a.example",
                    "https://b.example"), "flour\n", List.of("baking"), false, null)).rev(), "unchanged: same rev");

            assertThrows(IllegalArgumentException.class, () -> vault.createEntry(content("login", "x"), List.of()));
            assertThrows(IllegalArgumentException.class, () -> vault.createEntry(content("recipe", "x"), List.of()));
            assertThrows(IllegalArgumentException.class, () -> vault.createEntry(new EntryContent("note", "x", "user",
                    List.of(), "", List.of(), false, null), List.of()), "only a login has a username");
            assertThrows(IllegalArgumentException.class, () -> vault.createEntry(content("note", "  "), List.of()));
            assertThrows(IllegalArgumentException.class, () -> vault.createEntry(new EntryContent("note", "x", "",
                    List.of(), "", List.of("a", "A"), false, null), List.of()), "tags once, ignoring case");
            assertThrows(IllegalArgumentException.class, () -> vault.createEntry(new EntryContent("note", "x", "",
                    List.of(), "", List.of(), false, "2027-13"), List.of()));

            Entry login = vault.add(new EntryDraft("site", "", "", ""), PasswordPolicy.DEFAULT);
            assertThrows(IllegalArgumentException.class, () -> vault.editEntry(login.id(), content("note", "site")),
                    "a login keeps its kind");
            EntryDetails edited = vault.editEntry(login.id(), new EntryContent("login", "site", "me",
                    List.of("https://site.example"), "", List.of("x"), false, null));
            assertEquals("me", edited.username());
            assertTrue(edited.hasPassword());

            // trash and read-only entries are refused
            vault.moveToTrash(id);
            assertThrows(IllegalStateException.class, () -> vault.addField(id, FieldDraft.text("a", "", "b")));
            assertThrows(IllegalStateException.class, () -> vault.editEntry(id, content("card", "y")));
            UUID raw = vault.insertRawEntryForTest(Format7VaultTest.entryJson("recipe", "Bread", null,
                    ",\"ext\":{},\"crit\":[]").getBytes(UTF_8), Map.of());
            assertThrows(EntryReadOnlyException.class, () -> vault.addField(raw, FieldDraft.text("a", "", "b")));
            assertThrows(EntryReadOnlyException.class, () -> vault.editEntry(raw, content("note", "Bread")));
            assertEquals("recipe", vault.details(raw).kind());
            assertTrue(vault.details(raw).readOnly());
        }
    }

    @Test
    void aFieldOfALaterKindIsKeptAndCannotBeChanged() throws Exception {
        try (SqliteVault vault = created()) {
            UUID fieldId = UUID.randomUUID();
            String fields = "\"fields\":[{\"id\":\"" + fieldId + "\",\"kind\":\"passkey\",\"label\":\"Key\",\"role\":\"\","
                    + "\"value\":\"v\",\"ext\":{},\"crit\":[]}]";
            UUID id = vault.insertRawEntryForTest(Format7VaultTest.entryJson("other", "Later", null,
                    ",\"ext\":{},\"crit\":[]").replace("\"fields\":[]", fields).getBytes(UTF_8), Map.of());
            EntryDetails details = vault.details(id);
            assertFalse(details.fields().getFirst().known());
            assertNull(details.fields().getFirst().value(), "shown without its value (section 12)");
            assertThrows(EntryReadOnlyException.class, () -> vault.updateField(id, fieldId, FieldDraft.text("Key", "", "w")));
            EntryDetails added = vault.addField(id, FieldDraft.text("Note", "", "n"));
            assertEquals(2, added.fields().size(), "other fields can be added beside it");
            assertEquals(List.of(added.fields().get(1).id(), fieldId), vault.reorderFields(id,
                    List.of(added.fields().get(1).id(), fieldId)).fields().stream().map(EntryField::id).toList());
        }
    }

    /** Section 12, rule 4: a whole field of a later kind may be removed, with every secret it names. */
    @Test
    void aFieldOfALaterKindIsRemovedWithItsSecretsUnlessItsCritNamesAnUnknownKey() throws Exception {
        UUID id;
        UUID fieldId = UUID.randomUUID();
        UUID secret = UUID.randomUUID();
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        try (SqliteVault vault = created()) {
            String fields = "\"fields\":[{\"id\":\"" + fieldId + "\",\"kind\":\"passkey\",\"label\":\"Key\",\"role\":\"\","
                    + "\"value\":\"v\",\"secret\":\"" + secret + "\",\"secrets\":[\"" + first + "\",\"" + second + "\"],"
                    + "\"ext\":{\"later\":1},\"crit\":[]}]";
            id = vault.insertRawEntryForTest(Format7VaultTest.entryJson("other", "Later", null,
                    ",\"ext\":{},\"crit\":[]").replace("\"fields\":[]", fields).getBytes(UTF_8), Map.of(
                    secret, "s".getBytes(UTF_8), first, "a".getBytes(UTF_8), second, "b".getBytes(UTF_8)));
            assertTrue(secretIds().containsAll(Set.of(secret.toString(), first.toString(), second.toString())));
            EntryDetails removed = vault.removeField(id, fieldId);
            assertTrue(removed.fields().isEmpty());
            assertFalse(removed.readOnly());
        }
        Set<String> left = secretIds();
        for (UUID gone : List.of(secret, first, second)) {
            assertFalse(left.contains(gone.toString()), "no orphan secret (section 19)");
        }
        try (SqliteVault vault = reopened()) { // the manifest agrees
            assertTrue(vault.details(id).fields().isEmpty());

            UUID critical = UUID.randomUUID();
            String fields = "\"fields\":[{\"id\":\"" + critical + "\",\"kind\":\"passkey\",\"label\":\"Key\",\"role\":\"\","
                    + "\"value\":\"v\",\"ext\":{\"later\":1},\"crit\":[\"later\"]}]";
            UUID guarded = vault.insertRawEntryForTest(Format7VaultTest.entryJson("other", "Guarded", null,
                    ",\"ext\":{},\"crit\":[]").replace("\"fields\":[]", fields).getBytes(UTF_8), Map.of());
            long generation = vault.generationForTest();
            assertThrows(EntryReadOnlyException.class, () -> vault.removeField(guarded, critical), "rule 3 applies");
            assertEquals(generation, vault.generationForTest(), "nothing written");
        }
    }

    // ---- one-time codes ----

    @Test
    void aOneTimeCodeIsComputedInTheVaultAndItsUriNormalised() throws Exception {
        UUID id;
        UUID field;
        try (SqliteVault vault = created()) {
            Entry login = vault.add(new EntryDraft("github", "", "", ""), PasswordPolicy.DEFAULT);
            id = login.id();
            String typed = "otpauth://TOTP/GitHub:octo?secret=" + RFC_KEY.toLowerCase()
                    + "&issuer=GitHub&digits=8&image=https%3A%2F%2Fx.example";
            EntryDetails details = vault.addField(id, FieldDraft.totp("One-time code", "", typed.toCharArray()));
            field = details.fields().getFirst().id();
            assertEquals("totp", details.fields().getFirst().kind());
            assertNull(details.fields().getFirst().value());
            assertNull(details.fields().getFirst().hint());
        }
        try (SqliteVault vault = reopened()) {
            assertEquals("otpauth://totp/GitHub%3Aocto?secret=" + RFC_KEY + "&issuer=GitHub&algorithm=SHA1&digits=8&period=30",
                    reveal(vault.fieldValue(id, field)), "the stored, normalised URI (show secret)");
            Totp.Code code = vault.oneTimeCode(id, field, Instant.ofEpochSecond(1111111109));
            assertEquals("07081804", code.code(), "RFC 6238 Appendix B");
            assertEquals(1, code.remaining());
            Totp.Code now = vault.oneTimeCode(id, field);
            assertEquals(8, now.code().length());
            assertTrue(now.remaining() >= 1 && now.remaining() <= 30);
        }
    }

    @Test
    void aBareKeyIsTakenAndInvalidInputWritesNothing() throws Exception {
        try (SqliteVault vault = created()) {
            Entry login = vault.add(new EntryDraft("site", "", "", ""), PasswordPolicy.DEFAULT);
            UUID id = login.id();
            EntryDetails details = vault.addField(id, FieldDraft.totp("Code", "", " gezd gnbv gy3t qojq gezd gnbv gy3t qojq ".toCharArray()));
            UUID field = details.fields().getFirst().id();
            assertEquals("otpauth://totp/?secret=" + RFC_KEY + "&algorithm=SHA1&digits=6&period=30",
                    reveal(vault.fieldValue(id, field)));
            assertEquals("287082", vault.oneTimeCode(id, field, Instant.ofEpochSecond(59)).code());
            long generation = vault.generationForTest();
            long secrets = count("secrets");
            for (String input : List.of("otpauth://hotp/x?secret=" + RFC_KEY, "steam://" + RFC_KEY, "ABC",
                    "otpauth://totp/x?secret=" + RFC_KEY + "#frag", "otpauth://totp/x?secret=" + RFC_KEY + "&period=5")) {
                assertThrows(IllegalArgumentException.class, () -> vault.addField(id, FieldDraft.totp("x", "", input.toCharArray())), input);
                assertThrows(IllegalArgumentException.class, () -> vault.updateField(id, field, FieldDraft.totp("x", "", input.toCharArray())), input);
            }
            assertEquals(generation, vault.generationForTest(), "nothing written");
            assertEquals(secrets, count("secrets"));
            assertThrows(NoSuchElementException.class, () -> vault.oneTimeCode(id, UUID.randomUUID()), "no such field");
        }
    }

    @Test
    void aStoredValueThatBreaksTheReaderRulesIsAnErrorForThatFieldOnly() throws Exception {
        UUID id;
        UUID good = UUID.randomUUID();
        UUID bad = UUID.randomUUID();
        try (SqliteVault vault = created()) {
            UUID goodSecret = UUID.randomUUID();
            UUID badSecret = UUID.randomUUID();
            String fields = "\"fields\":[{\"id\":\"" + good + "\",\"kind\":\"totp\",\"label\":\"Good\",\"role\":\"\",\"secret\":\""
                    + goodSecret + "\",\"ext\":{},\"crit\":[]},{\"id\":\"" + bad + "\",\"kind\":\"totp\",\"label\":\"Bad\","
                    + "\"role\":\"\",\"secret\":\"" + badSecret + "\",\"ext\":{},\"crit\":[]}]";
            id = vault.insertRawEntryForTest(Format7VaultTest.entryJson("other", "Codes", null, ",\"ext\":{},\"crit\":[]")
                    .replace("\"fields\":[]", fields).getBytes(UTF_8), Map.of(
                    goodSecret, ("otpauth://totp/?secret=" + RFC_KEY + "&unknown=1").getBytes(UTF_8),
                    badSecret, ("otpauth://totp/?secret=" + RFC_KEY + "&digits=10").getBytes(UTF_8)));
        }
        try (SqliteVault vault = reopened()) { // the vault opens: TOTP values are not checked on unlock
            assertEquals("287082", vault.oneTimeCode(id, good, Instant.ofEpochSecond(59)).code(), "unknown parameters ignored");
            IllegalStateException e = assertThrows(IllegalStateException.class, () -> vault.oneTimeCode(id, bad));
            assertTrue(e.getMessage().contains("Bad"), e.getMessage());
            assertFalse(e.getMessage().contains(RFC_KEY));
        }
    }

    @Test
    void oneTimeCodesNeedATotpField() throws Exception {
        try (SqliteVault vault = created()) {
            EntryDetails card = vault.createEntry(content("card", "Visa"), card("4242424242424242"));
            assertThrows(IllegalArgumentException.class, () -> vault.oneTimeCode(card.id(), field(card, "Number").id()));
        }
    }

    // ---- card number hint ----

    @Test
    void theCardNumberHintFollowsTheSettingInOneTransaction() throws Exception {
        UUID visa;
        try (SqliteVault vault = created()) {
            assertTrue(vault.cardNumberHint(), "on by default");
            visa = vault.createEntry(content("card", "Visa"), card("4111111111114242")).id();
            UUID master = vault.createEntry(content("card", "Master"), card("5500-0000-0000-0004")).id();
            UUID plain = vault.createEntry(content("note", "Plain"), List.of()).id();

            CardNumberHintChange off = vault.setCardNumberHint(false);
            assertFalse(off.enabled());
            assertEquals(2, off.changed());
            assertEquals(List.of(), off.skipped());
            assertFalse(vault.cardNumberHint());
            assertEquals("", field(vault.details(visa), "Number").hint());
            assertEquals(2, vault.details(visa).rev());
            assertEquals(1, vault.details(plain).rev(), "entries without a hint are not touched");

            EntryDetails added = vault.createEntry(content("card", "Amex"), card("3782 822463 10005"));
            assertEquals("", field(added, "Number").hint(), "writers follow the setting");
            assertEquals(0, vault.setCardNumberHint(false).changed(), "nothing to change");

            CardNumberHintChange on = vault.setCardNumberHint(true);
            assertEquals(3, on.changed());
            assertEquals("4242", field(vault.details(visa), "Number").hint());
            assertEquals("0004", field(vault.details(master), "Number").hint());
            assertEquals("0005", field(vault.details(added.id()), "Number").hint());
            assertEquals(3, vault.details(visa).rev());
        }
        try (SqliteVault vault = reopened()) {
            assertTrue(vault.cardNumberHint());
            assertEquals(JsonValue.Bool.class, vault.stateForTest().get(VaultState.CARD_NUMBER_HINT).getClass());
            assertEquals("4242", field(vault.details(visa), "Number").hint());
        }
    }

    @Test
    void entriesTheHintCannotChangeAreSkippedAndNamed() throws Exception {
        try (SqliteVault vault = created()) {
            UUID kept = vault.createEntry(content("card", "Fine"), card("4111111111114242")).id();
            // hints "" while the setting is on: written by another implementation, each refused for its own reason
            List<String> titles = new ArrayList<>();
            titles.add(rawCard(vault, "Read-only", "\"crit\":[\"x\"]", "\"ext\":{\"x\":1}", 1, "", "4111111111111111"));
            titles.add(rawCard(vault, "Largest rev", "\"crit\":[]", "\"ext\":{}", EntryV2Codec.MAX_REV, "",
                    "4111111111111111"));
            rawCard(vault, "Damaged", "\"crit\":[]", "\"ext\":{}", 1, "", null);
            titles.add("Damaged");
            String big = rawCard(vault, "Big", "\"crit\":[]", "\"ext\":{}", 1, "PAD", "4111111111111111");
            titles.add(big);
            CardNumberHintChange off = vault.setCardNumberHint(false);
            assertEquals(1, off.changed(), "only the fine card had a hint");
            long generation = vault.generationForTest();
            CardNumberHintChange on = vault.setCardNumberHint(true);
            assertEquals(1, on.changed());
            assertEquals(titles.stream().sorted(String.CASE_INSENSITIVE_ORDER).toList(), on.skipped());
            assertEquals(generation + 1, vault.generationForTest(), "one transaction");
            assertEquals("4242", field(vault.details(kept), "Number").hint());
        }
    }

    private static EntryContent tagged(String title, String... tags) {
        return new EntryContent("note", title, "", List.of(), "", List.of(tags), false, null);
    }

    @Test
    void aTagIsRenamedOnEveryEntryInOneTransaction() throws Exception {
        UUID work;
        try (SqliteVault vault = created()) {
            work = vault.createEntry(tagged("Work", "Work", "dev"), List.of()).id();
            UUID both = vault.createEntry(tagged("Both", "work", "Job"), List.of()).id();
            UUID trashed = vault.createEntry(tagged("Old", "WORK"), List.of()).id();
            vault.moveToTrash(trashed);
            UUID other = vault.createEntry(tagged("Other", "home"), List.of()).id();
            long generation = vault.generationForTest();

            TagRename renamed = vault.renameTag(" work ", " job ");
            assertEquals(new TagRename("job", 3, List.of()), renamed);
            assertEquals(generation + 1, vault.generationForTest(), "one transaction");
            assertEquals(List.of("job", "dev"), vault.details(work).tags());
            assertEquals(List.of("job"), vault.details(both).tags(), "a tag the entry has already is kept once");
            assertEquals(List.of("job"), vault.details(trashed).tags(), "also in the trash");
            assertEquals(1, vault.details(other).rev(), "entries without the tag are not touched");

            assertEquals(new TagRename("Job", 3, List.of()), vault.renameTag("JOB", "Job"), "only the case changes");
            generation = vault.generationForTest();
            assertEquals(new TagRename("x", 0, List.of()), vault.renameTag("nothing", "x"));
            assertEquals(generation, vault.generationForTest(), "nothing written");

            assertThrows(IllegalArgumentException.class, () -> vault.renameTag("Job", " "));
            assertThrows(IllegalArgumentException.class, () -> vault.renameTag("", "x"));
            assertThrows(IllegalArgumentException.class, () -> vault.renameTag("Job", "a,b"));
            assertThrows(IllegalArgumentException.class, () -> vault.renameTag("Job", "a\tb"));
            assertThrows(IllegalArgumentException.class, () -> vault.renameTag("Job", "x".repeat(51)));
            assertEquals(List.of("Job", "dev"), vault.details(work).tags());
        }
        try (SqliteVault vault = reopened()) {
            assertEquals(List.of("Job", "dev"), vault.details(work).tags());
        }
    }

    @Test
    void entriesATagCannotBeRenamedOnAreSkippedAndNamed() throws Exception {
        try (SqliteVault vault = created()) {
            UUID fine = vault.createEntry(tagged("Fine", "bank"), List.of()).id();
            String readOnly = Format7VaultTest.entryJson("note", "Read-only", null, ",\"ext\":{\"x\":1},\"crit\":[\"x\"]")
                    .replace("\"tags\":[]", "\"tags\":[\"bank\"]");
            vault.insertRawEntryForTest(readOnly.getBytes(UTF_8), Map.of());
            TagRename renamed = vault.renameTag("bank", "finance");
            assertEquals(1, renamed.changed());
            assertEquals(List.of("Read-only"), renamed.skipped());
            assertEquals(List.of("finance"), vault.details(fine).tags());
        }
    }

    /**
     * A card with a hidden card number whose hint is {@code ""}; {@code notes} "PAD" fills the entry up to 2
     * bytes below the byte limit; {@code number} null stores a value that is not UTF-8 (a damaged secret).
     */
    private static String rawCard(SqliteVault vault, String title, String crit, String ext, long rev, String notes,
                                  String number) {
        UUID secret = UUID.randomUUID();
        String fields = "\"fields\":[{\"id\":\"" + UUID.randomUUID() + "\",\"kind\":\"hidden\",\"label\":\"Number\","
                + "\"role\":\"card.number\",\"secret\":\"" + secret + "\",\"hint\":\"\",\"ext\":{},\"crit\":[]}]";
        String json = Format7VaultTest.entryJson("card", title, null, "," + ext + "," + crit)
                .replace("\"fields\":[]", fields).replace("\"rev\":1", "\"rev\":" + rev);
        if (notes.equals("PAD")) {
            int count = EntryV2Codec.byteCount(EntryV2Codec.decode(UUID.randomUUID(), json.getBytes(UTF_8)));
            int pad = EntryV2Codec.MAX_BYTE_COUNT - 2 - count; // an emoji takes 12 bytes (two escapes) and 2 code units
            json = json.replace("\"notes\":\"\"", "\"notes\":\"" + "\uD83D\uDE00".repeat(pad / 12) + "n".repeat(pad % 12) + "\"");
        }
        byte[] value = number == null ? new byte[]{(byte) 0xff, (byte) 0xfe} : number.getBytes(UTF_8);
        vault.insertRawEntryForTest(json.getBytes(UTF_8), Map.of(secret, value));
        return title;
    }
}
