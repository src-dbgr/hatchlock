package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The re-prompt flag (docs/concepts/entry-model-2.md 4.2, docs/vault-format-7.md 11.4): showing, copying and
 * exporting hidden and TOTP values of a flagged entry, its one-time codes, clearing the flag, turning a hidden
 * field into text and changing the kind need a re-entry; one re-entry (one Argon2id run) opens every flagged
 * entry for two minutes on the wall clock, ended by any lock.
 */
class RepromptTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    private static final String RFC_KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();
    private Instant now = Instant.parse("2026-12-07T10:00:00Z");
    private SqliteVault vault;
    private UUID card;
    private UUID number;
    private UUID code;
    private UUID plain;
    private UUID plainNumber;
    private UUID login;
    private UUID scan;

    @BeforeEach
    void create() {
        vault = new SqliteVault(dir.resolve("vault.db"), kdf, RANDOM);
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
        }
        vault.wallClockForTest(() -> now);
        EntryDetails created = vault.createEntry(EntryContent.titled("card", "Visa").withReprompt(true), List.of(
                FieldDraft.hidden("Number", "card.number", "4111111111114242".toCharArray()),
                FieldDraft.totp("Code", "", RFC_KEY.toCharArray()),
                FieldDraft.text("Holder", "card.holder", "Jane")));
        assertTrue(created.reprompt(), "setting the flag needs no re-entry");
        card = created.id();
        number = created.fields().getFirst().id();
        code = created.fields().get(1).id();
        scan = vault.attach(card, "scan.txt", "a scan".getBytes(java.nio.charset.StandardCharsets.UTF_8)).id(); // needs no re-entry
        EntryDetails other = vault.createEntry(EntryContent.titled("card", "Plain"), List.of(
                FieldDraft.hidden("Number", "card.number", "5555555555554444".toCharArray())));
        plain = other.id();
        plainNumber = other.fields().getFirst().id();
        login = vault.add(new EntryDraft("Visa online", "jane", "", ""), PasswordPolicy.DEFAULT).id();
        vault.rotate(login, PasswordPolicy.DEFAULT); // a previous password
        assertTrue(vault.editEntry(login, EntryContent.of(vault.details(login)).withReprompt(true)).reprompt());
    }

    @AfterEach
    void close() {
        vault.close();
    }

    private void reEnter() throws Exception {
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.verifyReEntry(new ReEntry.Master(master, null));
        }
    }

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    /** Every guarded operation of the concept, each on a fresh state of the flagged entry. */
    private List<Executable> guarded() {
        return List.of(
                () -> reveal(vault.fieldValue(card, number)),
                () -> reveal(vault.fieldValue(card, code)),
                () -> vault.oneTimeCode(card, code, Instant.ofEpochSecond(59)),
                () -> vault.exportOf(card).close(),
                () -> reveal(vault.password(login)),
                () -> reveal(vault.previousPassword(login, 0)),
                () -> vault.exportOf(login).close(),
                () -> java.util.Arrays.fill(vault.attachment(card, scan), (byte) 0));
    }

    private void assertAllRefused(String when) {
        for (Executable operation : guarded()) {
            ReEntryRequiredException e = assertThrows(ReEntryRequiredException.class, operation, when);
            assertTrue(e.getMessage().contains("Visa"), e.getMessage());
        }
    }

    private void assertAllAllowed(String when) throws Throwable {
        for (Executable operation : guarded()) {
            operation.execute();
        }
        assertEquals("287082", vault.oneTimeCode(card, code, Instant.ofEpochSecond(59)).code(), when);
        assertEquals("4111111111114242", reveal(vault.fieldValue(card, number)), when);
    }

    @Test
    void everyGuardedOperationIsRefusedWithoutAReEntryAndAllowedWithinTheWindow() throws Throwable {
        assertTrue(vault.repromptOpenUntil().isEmpty(), "the unlock is no re-entry");
        assertAllRefused("before the re-entry");
        assertEquals("5555555555554444", reveal(vault.fieldValue(plain, plainNumber)), "entries without the flag");
        Entry unflagged = vault.add(new EntryDraft("other site", "", "", ""), PasswordPolicy.DEFAULT);
        assertEquals(32, reveal(vault.password(unflagged.id())).length(), "logins without the flag");
        assertEquals("Visa", vault.details(card).title(), "the details never hold a hidden value: always shown");

        int calls = kdf.calls();
        reEnter();
        assertEquals(calls + 1, kdf.calls(), "one Argon2id run");
        assertEquals(Optional.of(now.plus(VaultService.REPROMPT_WINDOW)), vault.repromptOpenUntil());
        assertAllAllowed("right after the re-entry");
        now = now.plus(Duration.ofSeconds(119));
        assertAllAllowed("within two minutes");
        assertEquals(calls + 1, kdf.calls(), "every operation of the window without another Argon2id run");

        now = now.plusSeconds(1);
        assertTrue(vault.repromptOpenUntil().isEmpty());
        assertAllRefused("after two minutes");
        reEnter();
        assertAllAllowed("a new window");
        assertEquals(calls + 2, kdf.calls(), "one run per window");
    }

    @Test
    void anyLockEndsTheWindow() throws Throwable {
        reEnter();
        assertAllAllowed("open");
        vault.lockVault();
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        assertTrue(vault.repromptOpenUntil().isEmpty());
        assertAllRefused("after a lock and an unlock");
    }

    @Test
    void aClockSetBackClosesTheWindow() throws Throwable {
        reEnter();
        now = now.minusSeconds(1);
        assertAllRefused("the clock was set back");
    }

    @Test
    void aWrongReEntryOpensNothing() {
        try (Secret wrong = Secret.fromPassphrase("not the master passphrase".toCharArray())) {
            assertThrows(WrongMasterException.class, () -> vault.verifyReEntry(new ReEntry.Master(wrong, null)));
        }
        assertAllRefused("after a wrong re-entry");
    }

    @Test
    void clearingTheFlagTurningAHiddenFieldIntoTextAndChangingTheKindNeedAReEntry() throws Exception {
        long rev = vault.details(card).rev();
        EntryContent current = EntryContent.of(vault.details(card));
        assertThrows(ReEntryRequiredException.class, () -> vault.editEntry(card, current.withReprompt(false)));
        assertThrows(ReEntryRequiredException.class, () -> vault.editEntry(card, new EntryContent("other", "Visa", "",
                List.of(), "", List.of(), false, null)));
        assertThrows(ReEntryRequiredException.class, () -> vault.updateField(card, number,
                FieldDraft.text("Number", "", "shown")));
        assertThrows(ReEntryRequiredException.class, () -> vault.updateField(card, code,
                FieldDraft.date("Code", "", "2027-01")));
        assertEquals(rev, vault.details(card).rev(), "nothing written");

        // what reveals nothing needs no re-entry
        EntryDetails renamed = vault.editEntry(card, new EntryContent("card", "Visa gold", "", List.of(), "n",
                List.of(), true, null));
        assertTrue(renamed.reprompt(), "an edit without the flag keeps it");
        vault.updateField(card, number, FieldDraft.hidden("Card number", "card.number", null));
        vault.updateField(card, number, FieldDraft.hidden("Card number", "card.number", "4000000000000002".toCharArray()));
        assertTrue(vault.editEntry(card, EntryContent.of(vault.details(card)).withReprompt(true)).reprompt());

        reEnter();
        assertFalse(vault.editEntry(card, EntryContent.of(vault.details(card)).withReprompt(false)).reprompt(),
                "cleared within the window");
        vault.lockVault();
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        assertEquals("4000000000000002", reveal(vault.fieldValue(card, number)), "no flag: no re-entry");
        assertTrue(vault.editEntry(card, EntryContent.of(vault.details(card)).withReprompt(true)).reprompt(),
                "setting it again needs none");
        assertThrows(ReEntryRequiredException.class, () -> vault.updateField(card, number, FieldDraft.text("N", "", "x")));
        reEnter();
        assertEquals("text", vault.updateField(card, number, FieldDraft.text("N", "", "x")).fields().getFirst().kind());
        assertEquals("other", vault.editEntry(card, new EntryContent("other", "Visa", "", List.of(), "", List.of(), false,
                null)).kind());
    }

    @Test
    void theFlagIsKeptInTheFileAndByTheLoginApi() throws Exception {
        Entry login = vault.add(new EntryDraft("site", "me", "", ""), PasswordPolicy.DEFAULT);
        EntryDetails flagged = vault.editEntry(login.id(), EntryContent.of(vault.details(login.id())).withReprompt(true));
        assertTrue(flagged.reprompt());
        vault.update(login.id(), new EntryDraft("site", "you", "", ""));
        assertTrue(vault.details(login.id()).reprompt(), "the login view keeps it");
        vault.close();
        vault = SqliteVault.open(dir.resolve("vault.db"), kdf, RANDOM, false);
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        assertTrue(vault.details(login.id()).reprompt());
        assertTrue(vault.details(card).reprompt());
    }

    @Test
    void anExportOfAnEntryWithoutHiddenValuesNeedsNoReEntry() throws Exception {
        EntryDetails note = vault.createEntry(new EntryContent("note", "Plain text", "", List.of(), "notes", List.of(),
                false, null, true), List.of(FieldDraft.text("A", "", "b")));
        vault.exportOf(note.id()).close();
        assertThrows(ReEntryRequiredException.class, () -> vault.exportOf(card).close());
        assertTrue(vault.repromptOpenUntil().isEmpty());
    }
}
