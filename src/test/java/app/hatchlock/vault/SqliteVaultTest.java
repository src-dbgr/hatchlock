package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.PasswordManager;
import app.hatchlock.PasswordManager.GeneratedPassword;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.CharacterClass;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import app.hatchlock.vault.VaultService.State;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class SqliteVaultTest {

    private static final String MASTER = "correct horse battery staple";
    private static final PasswordPolicy POLICY = PasswordPolicy.DEFAULT;
    private static final PasswordPolicy SHORT_POLICY =
            new PasswordPolicy(20, EnumSet.of(CharacterClass.LOWERCASE, CharacterClass.UPPERCASE, CharacterClass.DIGITS));

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();
    private final SecureRandom random = new SecureRandom();

    private Path file() {
        return dir.resolve("vault.db");
    }

    private SqliteVault newVault() {
        return new SqliteVault(file(), kdf, random);
    }

    private static Secret master(String text) {
        return Secret.fromPassphrase(text.toCharArray());
    }

    private SqliteVault createdVault() {
        SqliteVault vault = newVault();
        try (Secret master = master(MASTER)) {
            TestVaults.create(vault, master);
        }
        return vault;
    }

    private static EntryDraft draft(String site, String username) {
        return new EntryDraft(site, "https://" + site + "/login", username, "some notes");
    }

    // ---------------------------------------------------------------- life cycle

    @Test
    void lifeCycle() throws WrongMasterException {
        SqliteVault vault = newVault();
        assertEquals(State.UNINITIALIZED, vault.state());
        assertEquals(KdfParameters.DEFAULT, vault.kdfParameters());
        assertFalse(Files.exists(file()), "nothing is written before create");

        try (Secret master = master(MASTER)) {
            TestVaults.create(vault, master);
            assertDoesNotThrow(master::bytes, "the caller keeps ownership of the master");
        }
        assertEquals(State.UNLOCKED, vault.state());
        assertEquals(KdfParameters.DEFAULT, vault.kdfParameters());

        vault.lockVault();
        assertEquals(State.LOCKED, vault.state());
        vault.lockVault(); // idempotent
        assertEquals(State.LOCKED, vault.state());

        try (Secret master = master(MASTER)) {
            vault.unlockVault(master);
        }
        assertEquals(State.UNLOCKED, vault.state());
    }

    @Test
    void wrongMasterIsRejectedAndVaultStaysLocked() {
        SqliteVault vault = createdVault();
        vault.lockVault();
        try (Secret wrong = master("correct horse battery stapler")) {
            assertThrows(WrongMasterException.class, () -> vault.unlockVault(wrong));
        }
        assertEquals(State.LOCKED, vault.state());
        assertThrows(IllegalStateException.class, vault::entries);
    }

    @Test
    void wrongMasterWhileUnlockedChangesNothing() {
        SqliteVault vault = createdVault();
        Entry entry = vault.add(draft("example.org", "alice"), POLICY);
        try (Secret wrong = master("not the master at all")) {
            assertThrows(WrongMasterException.class, () -> vault.unlockVault(wrong));
        }
        assertEquals(State.UNLOCKED, vault.state());
        assertEquals(List.of(entry), vault.entries());
    }

    @Test
    void operationsRequireAnUnlockedVault() {
        SqliteVault uninitialized = newVault();
        assertThrows(IllegalStateException.class, uninitialized::entries);
        try (Secret master = master(MASTER)) {
            assertThrows(IllegalStateException.class, () -> uninitialized.unlockVault(master));
        }

        SqliteVault vault = createdVault();
        Entry entry = vault.add(draft("example.org", "alice"), POLICY);
        vault.lockVault();
        UUID id = entry.id();
        assertThrows(IllegalStateException.class, vault::entries);
        assertThrows(IllegalStateException.class, () -> vault.add(draft("a.org", ""), POLICY));
        assertThrows(IllegalStateException.class, () -> vault.importToken(draft("a.org", ""), entry.token()));
        assertThrows(IllegalStateException.class, () -> vault.update(id, draft("a.org", "")));
        assertThrows(IllegalStateException.class, () -> vault.rotate(id, POLICY));
        assertThrows(IllegalStateException.class, () -> vault.delete(id));
        assertThrows(IllegalStateException.class, () -> vault.password(id));
        assertThrows(IllegalStateException.class, () -> vault.previousPassword(id, 0));
        assertThrows(IllegalStateException.class, () -> vault.addStored(draft("a.org", ""), "pw".toCharArray()));
        assertThrows(IllegalStateException.class, () -> vault.setStoredPassword(id, "pw".toCharArray()));
        assertThrows(IllegalStateException.class, () -> vault.importAll(List.of()));
        try (Secret master = master(MASTER)) {
            assertThrows(IllegalStateException.class, () -> vault.changeMaster(master, master, null));
            assertThrows(IllegalStateException.class, () -> vault.importToken(draft("a.org", ""), entry.token(), new ReEntry.Master(master, null)));
        }
    }

    @Test
    void createTwiceIsRejected() {
        SqliteVault vault = createdVault();
        try (Secret master = master(MASTER)) {
            assertThrows(IllegalStateException.class, () -> vault.create(master, null, new RecoveryConfirmation.Printed()));
            // also from a second instance on the same file
            assertThrows(IllegalStateException.class, () -> newVault().create(master, null, new RecoveryConfirmation.Printed()));
        }
    }

    @Test
    void stateSurvivesReopening() throws WrongMasterException {
        SqliteVault vault = createdVault();
        Entry first = vault.add(draft("example.org", "alice"), POLICY);
        Entry second = vault.add(draft("other.org", "bob"), SHORT_POLICY);
        vault.rotate(second.id(), POLICY);
        List<Entry> before = vault.entries();
        char[] password;
        try (Password p = vault.password(first.id())) {
            password = p.characters().clone();
        }

        SqliteVault reopened = newVault();
        assertEquals(State.LOCKED, reopened.state());
        assertEquals(KdfParameters.DEFAULT, reopened.kdfParameters());
        try (Secret master = master(MASTER)) {
            reopened.unlockVault(master);
        }
        assertEquals(before, reopened.entries());
        try (Password p = reopened.password(first.id())) {
            assertTrue(p.matches(password));
        }
    }

    // ---------------------------------------------------------------- CRUD

    @Test
    void addUpdateDeleteAndSorting() {
        SqliteVault vault = createdVault();
        Entry zeta = vault.add(draft("zeta.org", "z"), POLICY);
        Entry alphaBob = vault.add(draft("Alpha.org", "bob"), POLICY);
        Entry alphaAlice = vault.add(draft("alpha.org", "Alice"), POLICY);
        Entry beta = vault.add(draft("beta.org", ""), SHORT_POLICY);

        assertEquals(List.of(alphaAlice, alphaBob, beta, zeta), vault.entries());
        assertEquals(POLICY, zeta.token().policy());
        assertEquals(SHORT_POLICY, beta.token().policy());
        assertTrue(zeta.history().isEmpty());
        assertEquals(zeta.created(), zeta.updated());

        Entry updated = vault.update(zeta.id(), new EntryDraft("aaa.org", "", "carol", "new notes"));
        assertEquals(zeta.id(), updated.id());
        assertEquals(zeta.token(), updated.token(), "update keeps the token");
        assertEquals(zeta.created(), updated.created());
        assertFalse(updated.updated().isBefore(zeta.updated()));
        assertEquals("new notes", updated.draft().notes());
        assertEquals(List.of(updated, alphaAlice, alphaBob, beta), vault.entries());

        vault.delete(alphaBob.id());
        assertEquals(List.of(updated, alphaAlice, beta), vault.entries());

        UUID unknown = UUID.randomUUID();
        assertThrows(NoSuchElementException.class, () -> vault.update(unknown, draft("x.org", "")));
        assertThrows(NoSuchElementException.class, () -> vault.delete(unknown));
        assertThrows(NoSuchElementException.class, () -> vault.password(unknown));
        assertThrows(NoSuchElementException.class, () -> vault.rotate(unknown, POLICY));
        assertThrows(NoSuchElementException.class, () -> vault.delete(alphaBob.id()));
    }

    @Test
    void rotateKeepsHistoryNewestFirstCappedAtFive() {
        SqliteVault vault = createdVault();
        Entry entry = vault.add(draft("example.org", "alice"), POLICY);
        char[] original;
        try (Password p = vault.password(entry.id())) {
            original = p.characters().clone();
        }

        Entry rotated = vault.rotate(entry.id(), SHORT_POLICY);
        assertEquals(List.of(Entry.Previous.of(entry.token())), rotated.history());
        assertNotEquals(entry.token(), rotated.token());
        assertEquals(SHORT_POLICY, rotated.token().policy());
        try (Password previous = vault.previousPassword(entry.id(), 0); Password current = vault.password(entry.id())) {
            assertTrue(previous.matches(original));
            assertFalse(current.matches(original));
            assertTrue(SHORT_POLICY.isSatisfiedBy(current.characters()));
        }

        List<Token> tokens = new ArrayList<>();
        tokens.add(entry.token());
        tokens.add(rotated.token());
        Entry last = rotated;
        for (int i = 0; i < 6; i++) {
            last = vault.rotate(entry.id(), POLICY);
            tokens.add(last.token());
        }
        // tokens: oldest ... newest (current); history = the five before the current one, newest first
        List<Entry.Previous> expected = new ArrayList<>(tokens.subList(tokens.size() - 6, tokens.size() - 1).stream()
                .map(Entry.Previous::of).toList());
        java.util.Collections.reverse(expected);
        assertEquals(Entry.MAX_HISTORY, last.history().size());
        assertEquals(expected, last.history());
        assertThrows(IndexOutOfBoundsException.class, () -> vault.previousPassword(entry.id(), Entry.MAX_HISTORY));
        assertThrows(IndexOutOfBoundsException.class, () -> vault.previousPassword(entry.id(), -1));
    }

    @Test
    void passwordsOfVaultTokensComeFromTheDataKey() throws Exception {
        SqliteVault vault = createdVault();
        int callsAfterCreate = kdf.calls();
        Entry entry = vault.add(draft("example.org", "alice"), POLICY);
        VaultRepository.Metadata metadata = new VaultRepository(file()).loadMetadata().orElseThrow();
        Slot slot = metadata.slots().getFirst();
        SlotParams.Master params = (SlotParams.Master) slot.decodedParams().orElseThrow();
        assertArrayEquals(metadata.tokenSalt(), entry.token().salt());
        assertFalse(java.util.Arrays.equals(metadata.tokenSalt(), params.kekSalt()), "token salt and KEK salt are independent");
        assertEquals(KdfParameters.DEFAULT, entry.token().kdf());

        // independent recomputation: KEK -> open the master slot -> DK -> password
        try (Secret master = master(MASTER);
             Secret kek = kdf.deriveKey(master, params.kekSalt(), params.kdf());
             Secret dataKey = Secret.wrap(RecordCipher.open(kek, slot.aad(), slot.wrapped()));
             Password expected = PasswordManager.passwordFromKey(dataKey, entry.token());
             Password actual = vault.password(entry.id())) {
            assertTrue(actual.matches(expected.characters()));
            assertTrue(POLICY.isSatisfiedBy(actual.characters()));
        }
        // the master alone (Argon2id over the token salt, as `hatch token` does) gives another password
        try (Secret master = master(MASTER);
             Password outside = new PasswordManager(kdf, random).derive(master, entry.token());
             Password actual = vault.password(entry.id())) {
            assertFalse(actual.matches(outside.characters()), "vault tokens need the vault file");
        }
        assertEquals(callsAfterCreate + 2, kdf.calls(), "only the test's own derivations ran the KDF");
    }

    /** One place in the keyring stays free for a re-key; keys nobody needs any more make room. */
    @Test
    void theKeyringKeepsRoomForAReKey() throws Exception {
        SqliteVault vault = createdVault();
        List<Entry> imported = new ArrayList<>();
        try (Secret master = master(MASTER)) {
            for (int i = 0; i < Keyring.MAX_IMPORTED_KEYS; i++) {
                imported.add(vault.importToken(draft("site" + i, ""), foreignToken(), new ReEntry.Master(master, null)));
            }
            IllegalStateException full = assertThrows(IllegalStateException.class,
                    () -> vault.importToken(draft("one.too.many", ""), foreignToken(), new ReEntry.Master(master, null)));
            assertTrue(full.getMessage().contains(Keyring.MAX_IMPORTED_KEYS + " different tokens made outside"),
                    full.getMessage());

            vault.delete(imported.getFirst().id()); // its key is no longer needed
            assertNotNull(vault.importToken(draft("fits.again", ""), foreignToken(), new ReEntry.Master(master, null)));
        }
        assertEquals(Keyring.MAX_IMPORTED_KEYS, vault.entries().size());
        vault.close();
    }

    private Token foreignToken() {
        byte[] salt = new byte[Token.SALT_LENGTH];
        random.nextBytes(salt);
        return new Token(KdfParameters.MINIMUM, salt, new byte[Token.SEED_LENGTH], SHORT_POLICY);
    }

    @Test
    void importedTokenWithAnotherSaltNeedsTheMasterOnceAndWorksAfterUnlock() throws Exception {
        PasswordManager manager = new PasswordManager(kdf, random);
        Token token;
        char[] expected;
        try (Secret master = master(MASTER)) {
            GeneratedPassword generated = manager.generate(master, SHORT_POLICY, KdfParameters.MINIMUM, 1).getFirst();
            token = generated.token();
            expected = generated.password().characters().clone();
            generated.close();
        }

        SqliteVault vault = createdVault();
        assertThrows(MasterRequiredException.class, () -> vault.importToken(draft("legacy.org", "alice"), token));
        try (Secret wrong = master("not the master at all")) {
            assertThrows(WrongMasterException.class, () -> vault.importToken(draft("legacy.org", "alice"), token, new ReEntry.Master(wrong, null)));
        }
        assertTrue(vault.entries().isEmpty());
        Entry entry;
        try (Secret master = master(MASTER)) {
            entry = vault.importToken(draft("legacy.org", "alice"), token, new ReEntry.Master(master, null));
        }
        assertEquals(token, entry.token());
        int calls = kdf.calls();
        try (Password first = vault.password(entry.id()); Password second = vault.password(entry.id())) {
            assertTrue(first.matches(expected));
            assertTrue(second.matches(expected));
        }
        assertEquals(calls, kdf.calls(), "the key comes from the keyring, no Argon2id");

        // a second token of the same batch (same salt) needs no master any more
        Token sibling = new Token(token.kdf(), token.salt(), new byte[Token.SEED_LENGTH], SHORT_POLICY);
        vault.importToken(draft("sibling.org", ""), sibling);

        // after lock and unlock: the master is not kept, the keyring still has the key
        vault.lockVault();
        try (Secret master = master(MASTER)) {
            vault.unlockVault(master);
        }
        try (Secret master = master(MASTER)) {
            for (Secret secret : vault.secretsForTest()) {
                assertFalse(java.util.Arrays.equals(secret.bytes(), master.bytes()), "no copy of the master");
            }
        }
        calls = kdf.calls();
        try (Secret master = master(MASTER); Password viaManager = manager.derive(master, token);
             Password viaVault = vault.password(entry.id())) {
            assertTrue(viaVault.matches(viaManager.characters()));
        }
        assertEquals(calls + 1, kdf.calls(), "only the test's own derivation ran the KDF");
    }

    @Test
    void keyringKeepsOnlyKeysThatAreStillNeeded() throws Exception {
        PasswordManager manager = new PasswordManager(kdf, random);
        SqliteVault vault = createdVault();
        Entry imported;
        try (Secret master = master(MASTER)) {
            Token token = manager.generate(master, POLICY, KdfParameters.MINIMUM, 1).getFirst().token();
            imported = vault.importToken(draft("legacy.org", ""), token, new ReEntry.Master(master, null));
        }
        int withKey = keyring().length;
        vault.rotate(imported.id(), POLICY);
        assertEquals(withKey, keyring().length, "the previous password still needs the key");
        for (int i = 0; i < Entry.MAX_HISTORY; i++) {
            vault.rotate(imported.id(), POLICY);
        }
        assertEquals(withKey - Keyring.ENTRY_LENGTH, keyring().length, "the key left with the last foreign token");
        vault.lockVault();
        try (Secret master = master(MASTER)) {
            vault.unlockVault(master);
        }
        assertEquals(1, vault.entries().size());
    }

    // ---------------------------------------------------------------- stored passwords

    @Test
    void storedEntriesKeepTheirPasswordAndHistoryAcrossKinds() throws Exception {
        SqliteVault vault = createdVault();
        char[] first = "first-Pässwörd 🔑".toCharArray();
        Entry stored = vault.addStored(draft("shop.example", "alice"), first.clone());
        assertEquals(Entry.Kind.STORED, stored.kind());
        assertNull(stored.token());
        try (Password password = vault.password(stored.id())) {
            assertTrue(password.matches(first));
        }

        Entry changed = vault.setStoredPassword(stored.id(), "second".toCharArray());
        assertEquals(Entry.Kind.STORED, changed.kind());
        assertEquals(List.of(Entry.Previous.STORED), changed.history());
        try (Password current = vault.password(stored.id()); Password previous = vault.previousPassword(stored.id(), 0)) {
            assertTrue(current.matches("second".toCharArray()));
            assertTrue(previous.matches(first));
        }

        Entry rotated = vault.rotate(stored.id(), POLICY);
        assertEquals(Entry.Kind.GENERATED, rotated.kind());
        assertEquals(List.of(Entry.Previous.STORED, Entry.Previous.STORED), rotated.history());
        assertThrows(IllegalStateException.class, () -> vault.setStoredPassword(stored.id(), "x".toCharArray()),
                "a generated entry is rotated, not set");
        char[] generated;
        try (Password current = vault.password(stored.id()); Password previous = vault.previousPassword(stored.id(), 0);
             Password older = vault.previousPassword(stored.id(), 1)) {
            assertTrue(POLICY.isSatisfiedBy(current.characters()));
            assertTrue(previous.matches("second".toCharArray()), "the stored password is the most recent previous one");
            assertTrue(older.matches(first));
            generated = current.characters().clone();
        }

        // everything survives a new instance
        vault.lockVault();
        SqliteVault reopened = newVault();
        try (Secret master = master(MASTER)) {
            reopened.unlockVault(master);
        }
        assertEquals(List.of(rotated), reopened.entries());
        try (Password current = reopened.password(stored.id()); Password previous = reopened.previousPassword(stored.id(), 0);
             Password older = reopened.previousPassword(stored.id(), 1)) {
            assertTrue(current.matches(generated));
            assertTrue(previous.matches("second".toCharArray()));
            assertTrue(older.matches(first));
        }
    }

    @Test
    void historyOfStoredPasswordsIsCappedAndDroppedSecretsAreDeleted() throws Exception {
        SqliteVault vault = createdVault();
        Entry entry = vault.addStored(draft("shop.example", ""), "p0".toCharArray());
        for (int i = 1; i <= 7; i++) {
            vault.setStoredPassword(entry.id(), ("p" + i).toCharArray());
        }
        Entry last = vault.entries().getFirst();
        assertEquals(Entry.MAX_HISTORY, last.history().size());
        for (int i = 0; i < Entry.MAX_HISTORY; i++) {
            try (Password previous = vault.previousPassword(entry.id(), i)) {
                assertTrue(previous.matches(("p" + (6 - i)).toCharArray()));
            }
        }
        assertEquals(1 + Entry.MAX_HISTORY, count("secrets"), "dropped secrets are deleted");
        vault.delete(entry.id());
        assertEquals(0, count("secrets"));
        assertEquals(0, count("entries"));
    }

    @Test
    void invalidStoredPasswordsAreRejected() {
        SqliteVault vault = createdVault();
        assertThrows(IllegalArgumentException.class, () -> vault.addStored(draft("a.org", ""), new char[0]));
        assertThrows(IllegalArgumentException.class,
                () -> vault.addStored(draft("a.org", ""), new char[VaultService.MAX_STORED_PASSWORD_LENGTH + 1]));
        assertThrows(IllegalArgumentException.class, () -> vault.addStored(draft("a.org", ""), new char[] {'a', '\uD800'}));
        char[] longest = new char[VaultService.MAX_STORED_PASSWORD_LENGTH];
        java.util.Arrays.fill(longest, '€'); // 3 UTF-8 bytes each: still fits into one record
        Entry entry = vault.addStored(draft("a.org", ""), longest);
        try (Password password = vault.password(entry.id())) {
            assertTrue(password.matches(longest));
        }
        assertEquals(1, vault.entries().size());
    }

    @Test
    void importAllNamesTheFailingItemByPositionAndLineButNeverThePassword() {
        SqliteVault vault = createdVault();
        List<ImportItem> items = List.of(
                new ImportItem(draft("one.org", ""), "first-secret".toCharArray(), 2),
                new ImportItem(draft("two.org", ""), "broken\uD800secret".toCharArray(), 7));
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class, () -> vault.importAll(items));
        assertTrue(error.getMessage().startsWith("Item 2 (line 7): "), error.getMessage());
        assertFalse(error.getMessage().contains("secret"), error.getMessage());
        assertTrue(vault.entries().isEmpty());
    }

    @Test
    void importAllSkipsOrAddsDuplicatesInTheSameTransaction() {
        SqliteVault vault = createdVault();
        vault.add(new EntryDraft("GitHub.com", "", "Alice", ""), POLICY);
        List<ImportItem> items = List.of(
                new ImportItem(new EntryDraft(" github.com ", "", "alice", ""), "a".toCharArray()),
                new ImportItem(new EntryDraft("gitlab.com", "", "alice", ""), "b".toCharArray()),
                new ImportItem(new EntryDraft("gitlab.com", "", "alice", ""), "c".toCharArray()));
        ImportOutcome skipped = vault.importAll(items, DuplicateMode.SKIP);
        assertEquals(2, skipped.imported().size(), "equal rows of one batch are no duplicates of each other");
        assertEquals(1, skipped.duplicatesSkipped());
        assertEquals(3, vault.entries().size());

        ImportOutcome added = vault.importAll(items, DuplicateMode.ADD);
        assertEquals(3, added.imported().size());
        assertEquals(0, added.duplicatesSkipped());
        assertEquals(6, vault.entries().size());
    }

    @Test
    void importAllRestoresAGeneratedEntryOnlyIfItsTokenDerivesTheSamePassword() throws Exception {
        SqliteVault vault = createdVault();
        Entry original = vault.add(draft("github.com", "alice"), POLICY);
        char[] password;
        try (Password current = vault.password(original.id())) {
            password = current.characters().clone();
        }
        Token foreign = foreignToken(); // no key in this vault
        List<ImportItem> items = List.of(
                new ImportItem(draft("restored.org", ""), password.clone(), 2, original.token()),
                new ImportItem(draft("changed.org", ""), "another password".toCharArray(), 3, original.token()),
                new ImportItem(draft("foreign.org", ""), password.clone(), 4, foreign),
                new ImportItem(draft("plain.org", ""), password.clone(), 5));
        List<Entry> imported = vault.importAll(items);
        assertEquals(List.of(Entry.Kind.GENERATED, Entry.Kind.STORED, Entry.Kind.STORED, Entry.Kind.STORED),
                imported.stream().map(Entry::kind).toList());
        assertEquals(original.token(), imported.getFirst().token());
        try (Password restored = vault.password(imported.get(0).id());
             Password changed = vault.password(imported.get(1).id())) {
            assertTrue(restored.matches(password));
            assertTrue(changed.matches("another password".toCharArray()), "the password is never changed");
        }

        vault.lockVault();
        vault.unlockVault(master(MASTER)); // the manifest covers the new entries
        assertEquals(5, vault.entries().size());
    }

    @Test
    void verifyMasterChecksThePassphraseOfTheUnlockedVault() throws Exception {
        SqliteVault vault = createdVault();
        try (Secret right = master(MASTER); Secret wrong = master("not the master at all")) {
            vault.verifyReEntry(new ReEntry.Master(right, null));
            assertThrows(WrongMasterException.class, () -> vault.verifyReEntry(new ReEntry.Master(wrong, null)));
            vault.lockVault();
            assertThrows(IllegalStateException.class, () -> vault.verifyReEntry(new ReEntry.Master(right, null)));
        }
    }

    @Test
    void duplicatesOfUsesTheImportRule() {
        SqliteVault vault = createdVault();
        Entry existing = vault.add(new EntryDraft("GitHub.com", "", "Alice", ""), POLICY);
        vault.add(new EntryDraft("github.com", "", "other", ""), POLICY);
        assertEquals(List.of(existing), vault.duplicatesOf("  github.COM ", "aLiCe "));
        assertEquals(List.of(), vault.duplicatesOf("github.com", ""));
        assertEquals(List.of(), vault.duplicatesOf("gitlab.com", "alice"));
    }

    @Test
    void aDraftThatPassesValidationAlwaysFitsIntoItsRecord() {
        SqliteVault vault = createdVault();
        // the worst case: control characters (6 bytes each in JSON) up to the byte budget ...
        String notes = "\u0001".repeat((EntryDraft.MAX_ENCODED_LENGTH - 4) / 6);
        EntryDraft largest = new EntryDraft("ab", "", "", notes + "x".repeat((EntryDraft.MAX_ENCODED_LENGTH - 4) % 6 + 2));
        assertEquals(EntryDraft.MAX_ENCODED_LENGTH, EntryDraft.encodedLength(largest.site(), largest.url(),
                largest.username(), largest.notes()));
        // ... with the longest rest of the record: a full history of tokens
        Entry entry = vault.addStored(new EntryDraft("ab", "", "", ""), "pw".toCharArray());
        for (int i = 0; i <= Entry.MAX_HISTORY; i++) {
            vault.rotate(entry.id(), POLICY);
        }
        assertDoesNotThrow(() -> vault.update(entry.id(), largest));
        assertEquals(largest, vault.entries().getFirst().draft());

        String emoji = "\uD83D\uDE00".repeat(EntryDraft.MAX_NOTES_LENGTH / 2); // 4000 chars, 24000 bytes
        IllegalArgumentException tooLarge = assertThrows(IllegalArgumentException.class,
                () -> vault.add(new EntryDraft("ab", "", "", emoji), POLICY));
        assertTrue(tooLarge.getMessage().contains("too large"), tooLarge.getMessage());
        assertThrows(IllegalArgumentException.class, () -> new EntryDraft("ab", "", "", "lone \uD800 surrogate"));
    }

    @Test
    void importAllIsAllOrNothing() throws Exception {
        SqliteVault vault = createdVault();
        long generation = vault.generationForTest();
        List<ImportItem> invalid = List.of(
                new ImportItem(draft("one.org", ""), "one".toCharArray()),
                new ImportItem(draft("two.org", ""), new char[0]),
                new ImportItem(draft("three.org", ""), "three".toCharArray()));
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class, () -> vault.importAll(invalid));
        assertTrue(error.getMessage().startsWith("Item 2: "), error.getMessage());
        assertTrue(vault.entries().isEmpty());
        assertEquals(generation, vault.generationForTest());
        assertEquals(0, count("entries"));
        assertEquals(0, count("secrets"));

        List<ImportItem> items = new ArrayList<>();
        for (int i = 0; i < 50; i++) {
            items.add(new ImportItem(draft("site" + i + ".org", "user"), ("password-" + i).toCharArray()));
        }
        List<Entry> imported = vault.importAll(items);
        items.forEach(ImportItem::close);
        assertEquals(50, imported.size());
        assertEquals(generation + 1, vault.generationForTest(), "one transaction");
        assertEquals("site7.org", imported.get(7).draft().site());
        try (Password password = vault.password(imported.get(7).id())) {
            assertTrue(password.matches("password-7".toCharArray()));
        }
        vault.lockVault();
        try (Secret master = master(MASTER)) {
            vault.unlockVault(master);
        }
        assertEquals(50, vault.entries().size());
    }

    @Test
    void aFailedWriteLeavesTheImportUndone() throws Exception {
        SqliteVault vault = createdVault();
        vault.add(draft("example.org", ""), POLICY);
        // make the database refuse the second insert of one transaction: a trigger aborts it
        try (Connection connection = database(file()); java.sql.Statement ddl = connection.createStatement()) {
            ddl.execute("CREATE TRIGGER refuse BEFORE INSERT ON secrets WHEN (SELECT COUNT(*) FROM secrets) >= 1 "
                    + "BEGIN SELECT RAISE(ABORT, 'refused'); END");
        }
        List<ImportItem> items = List.of(new ImportItem(draft("one.org", ""), "one".toCharArray()),
                new ImportItem(draft("two.org", ""), "two".toCharArray()));
        assertThrows(VaultStorageException.class, () -> vault.importAll(items));
        assertEquals(1, vault.entries().size(), "memory unchanged");
        assertEquals(0, count("secrets"));
        assertEquals(1, count("entries"));
        vault.lockVault();
        try (Connection connection = database(file()); java.sql.Statement ddl = connection.createStatement()) {
            ddl.execute("DROP TRIGGER refuse"); // a trigger in a vault is refused on unlock
        }
        try (Secret master = master(MASTER)) {
            vault.unlockVault(master); // the manifest still matches
        }
        assertEquals(1, vault.entries().size());
    }

    // ---------------------------------------------------------------- storage

    @Test
    void databaseContainsNoPlaintext() throws Exception {
        SqliteVault vault = createdVault();
        Entry entry = vault.add(new EntryDraft("very-unique-site-name", "https://very-unique-url.example",
                "very-unique-user-name", "very-unique-notes"), POLICY);
        vault.update(entry.id(), new EntryDraft("very-unique-site-name", "", "very-unique-user-name", "edited"));
        String encodedToken = entry.token().toString();
        Entry stored = vault.addStored(draft("stored.example", ""), "very-unique-stored-password".toCharArray());
        vault.setStoredPassword(stored.id(), "another-unique-stored-password".toCharArray());
        try (ImportItem item = new ImportItem(draft("csv.example", ""), "very-unique-imported-password".toCharArray())) {
            vault.importAll(List.of(item));
        }
        vault.rotate(stored.id(), POLICY);
        vault.lockVault();

        byte[] raw = Files.readAllBytes(file());
        for (String needle : List.of("very-unique-site-name", "very-unique-url", "very-unique-user-name",
                "very-unique-notes", encodedToken, encodedToken.substring(5, 30), "very-unique-stored-password",
                "another-unique-stored-password", "very-unique-imported-password", "unique-stored", "unique-imported")) {
            assertFalse(contains(raw, needle.getBytes(UTF_8)), needle);
            assertFalse(contains(raw, needle.getBytes(java.nio.charset.StandardCharsets.UTF_16LE)), needle);
            assertFalse(contains(raw, needle.getBytes(java.nio.charset.StandardCharsets.UTF_16BE)), needle);
        }
        assertFalse(Files.exists(dir.resolve("vault.db-journal")), "no journal left behind");
        assertFalse(Files.exists(dir.resolve("vault.db-wal")));
    }

    @Test
    void filePermissionsAreOwnerOnly() {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        Path nested = dir.resolve("a").resolve("b").resolve("vault.db");
        SqliteVault vault = new SqliteVault(nested, kdf, random);
        try (Secret master = master(MASTER)) {
            TestVaults.create(vault, master);
        }
        vault.add(draft("example.org", "alice"), POLICY);
        try {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(nested)));
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(nested.getParent())));
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(dir.resolve("a"))));
        } catch (java.io.IOException e) {
            fail(e);
        }
    }

    @Test
    void tamperedRecordIsDetected() throws Exception {
        SqliteVault vault = createdVault();
        Entry first = vault.add(draft("example.org", "alice"), POLICY);
        Entry second = vault.add(draft("other.org", "bob"), POLICY);
        vault.lockVault();

        // swap the two records: each is authentic, but bound to the other id
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file())) {
            byte[] a = record(connection, first.id());
            byte[] b = record(connection, second.id());
            setRecord(connection, first.id(), b);
            setRecord(connection, second.id(), a);
        }
        try (Secret master = master(MASTER)) {
            assertThrows(VaultCorruptedException.class, () -> vault.unlockVault(master));
        }
        assertEquals(State.LOCKED, vault.state());
        assertTrue(vault.secretsForTest().isEmpty());
    }

    @Test
    void manipulatedKdfParametersAreRejected() throws Exception {
        createdVault().lockVault();
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             PreparedStatement update = connection.prepareStatement("UPDATE vault SET kdf_memory_kib = ? WHERE id = 1")) {
            update.setInt(1, 1024);
            update.executeUpdate();
        }
        assertThrows(VaultCorruptedException.class, this::newVault);
    }

    // ---------------------------------------------------------------- memory

    @Test
    void lockWipesKeysAndEntries() throws Exception {
        SqliteVault vault = createdVault();
        Entry entry = vault.add(draft("example.org", "alice"), POLICY);
        PasswordManager manager = new PasswordManager(kdf, random);
        Entry imported;
        try (Secret master = master(MASTER)) {
            Token foreign = manager.generate(master, POLICY, KdfParameters.MINIMUM, 1).getFirst().token();
            imported = vault.importToken(draft("legacy.org", ""), foreign, new ReEntry.Master(master, null));
        }
        vault.password(imported.id()).close();
        vault.password(entry.id()).close();

        List<Secret> secrets = vault.secretsForTest();
        assertEquals(2, secrets.size(), "data key and record key - no master, no KEK, no cached foreign key");
        List<byte[]> raw = secrets.stream().map(Secret::bytes).toList();
        for (byte[] bytes : raw) {
            assertFalse(allZero(bytes));
        }

        vault.lockVault();

        for (byte[] bytes : raw) {
            assertTrue(allZero(bytes), "key material is wiped");
        }
        for (Secret secret : secrets) {
            assertThrows(IllegalStateException.class, secret::bytes);
        }
        assertTrue(vault.secretsForTest().isEmpty());
        assertEquals(State.LOCKED, vault.state());
        assertThrows(IllegalStateException.class, vault::entries);
    }

    @Test
    void concurrentAddsAreAllStored() throws Exception {
        SqliteVault vault = createdVault();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Future<Entry>> futures = new ArrayList<>();
            for (int i = 0; i < 40; i++) {
                int n = i;
                futures.add(pool.submit(() -> vault.add(draft("site" + n + ".org", "user"), POLICY)));
            }
            for (Future<Entry> future : futures) {
                future.get();
            }
        } finally {
            pool.shutdown();
        }
        assertEquals(40, vault.entries().size());
        vault.lockVault();
        try (Secret master = master(MASTER)) {
            vault.unlockVault(master);
        }
        assertEquals(40, vault.entries().size());
    }

    @Test
    void oversizedEntryIsRejectedBeforeStoring() {
        SqliteVault vault = createdVault();
        // 4000 control characters: each becomes a 6-byte JSON escape
        String notes = "\u0001".repeat(EntryDraft.MAX_NOTES_LENGTH);
        assertThrows(IllegalArgumentException.class, () -> vault.add(new EntryDraft("x.org", "", "", notes), POLICY));
        assertTrue(vault.entries().isEmpty());
    }

    // ---------------------------------------------------------------- manifest

    private void assertUnlockFailsAsCorrupted(SqliteVault vault) {
        try (Secret master = master(MASTER)) {
            assertThrows(VaultCorruptedException.class, () -> vault.unlockVault(master));
        }
        assertEquals(State.LOCKED, vault.state());
        assertTrue(vault.secretsForTest().isEmpty(), "all keys wiped");
        assertEquals(-1, vault.generationForTest());
        // also a fresh instance refuses
        try (Secret master = master(MASTER)) {
            SqliteVault reopened = newVault();
            assertThrows(VaultCorruptedException.class, () -> reopened.unlockVault(master));
            assertEquals(State.LOCKED, reopened.state());
        }
    }

    private Connection database(Path path) throws Exception {
        return DriverManager.getConnection("jdbc:sqlite:" + path);
    }

    @Test
    void rollbackOfOneRecordIsDetected() throws Exception {
        SqliteVault vault = createdVault();
        Entry entry = vault.add(draft("example.org", "alice"), POLICY);
        vault.add(draft("other.org", "bob"), POLICY);
        byte[] old;
        try (Connection connection = database(file())) {
            old = record(connection, entry.id());
        }
        vault.rotate(entry.id(), POLICY);
        vault.lockVault();
        try (Connection connection = database(file())) {
            setRecord(connection, entry.id(), old);
        }
        assertUnlockFailsAsCorrupted(vault);
    }

    @Test
    void rollbackOfTheManifestAloneIsDetected() throws Exception {
        SqliteVault vault = createdVault();
        Entry entry = vault.add(draft("example.org", "alice"), POLICY);
        byte[] oldManifest = manifest();
        vault.rotate(entry.id(), POLICY);
        vault.lockVault();
        setManifest(oldManifest);
        assertUnlockFailsAsCorrupted(vault);
    }

    @Test
    void deletedRowIsDetected() throws Exception {
        SqliteVault vault = createdVault();
        Entry entry = vault.add(draft("example.org", "alice"), POLICY);
        vault.add(draft("other.org", "bob"), POLICY);
        vault.lockVault();
        try (Connection connection = database(file());
             PreparedStatement delete = connection.prepareStatement("DELETE FROM entries WHERE id = ?")) {
            delete.setString(1, entry.id().toString());
            assertEquals(1, delete.executeUpdate());
        }
        assertUnlockFailsAsCorrupted(vault);
    }

    @Test
    void insertedForeignRowIsDetected() throws Exception {
        SqliteVault vault = createdVault();
        Entry entry = vault.add(draft("example.org", "alice"), POLICY);
        vault.lockVault();
        try (Connection connection = database(file())) {
            insertRow(connection, UUID.randomUUID().toString(), record(connection, entry.id()));
        }
        assertUnlockFailsAsCorrupted(vault);
    }

    @Test
    void rowFromAnotherVaultIsDetected() throws Exception {
        Path otherFile = dir.resolve("other.db");
        SqliteVault other = new SqliteVault(otherFile, kdf, random);
        try (Secret master = master(MASTER)) {
            TestVaults.create(other, master);
        }
        Entry foreign = other.add(draft("foreign.org", "mallory"), POLICY);

        SqliteVault vault = createdVault();
        vault.add(draft("example.org", "alice"), POLICY);
        vault.lockVault();
        byte[] foreignRecord;
        try (Connection connection = database(otherFile)) {
            foreignRecord = record(connection, foreign.id());
        }
        try (Connection connection = database(file())) {
            insertRow(connection, foreign.id().toString(), foreignRecord);
        }
        assertUnlockFailsAsCorrupted(vault);
    }

    @Test
    void tamperedManifestIsDetected() throws Exception {
        SqliteVault vault = createdVault();
        vault.add(draft("example.org", "alice"), POLICY);
        vault.lockVault();
        byte[] manifest = manifest();
        manifest[manifest.length / 2] ^= 1;
        setManifest(manifest);
        assertUnlockFailsAsCorrupted(vault);
    }

    @Test
    void normalWritesKeepTheManifestValid() throws WrongMasterException {
        SqliteVault vault = createdVault();
        assertEquals(0, vault.generationForTest());
        Entry first = vault.add(draft("example.org", "alice"), POLICY);
        Entry second = vault.add(draft("other.org", "bob"), POLICY);
        vault.update(first.id(), draft("example.com", "alice"));
        vault.rotate(second.id(), SHORT_POLICY);
        vault.delete(first.id());
        vault.add(draft("third.org", "carol"), POLICY);
        assertEquals(6, vault.generationForTest());
        List<Entry> before = vault.entries();

        SqliteVault reopened = newVault();
        try (Secret master = master(MASTER)) {
            reopened.unlockVault(master);
        }
        assertEquals(before, reopened.entries());
        assertEquals(6, reopened.generationForTest());
        reopened.delete(second.id());
        reopened.lockVault();
        try (Secret master = master(MASTER)) {
            reopened.unlockVault(master);
        }
        assertEquals(7, reopened.generationForTest());
        assertEquals(1, reopened.entries().size());
    }

    @Test
    void emptyVaultUnlocksWithInitialManifest() throws WrongMasterException {
        createdVault().lockVault();
        SqliteVault vault = newVault();
        try (Secret master = master(MASTER)) {
            vault.unlockVault(master);
        }
        assertEquals(0, vault.generationForTest());
        assertTrue(vault.entries().isEmpty());
    }

    private byte[] manifest() throws Exception {
        try (Connection connection = database(file());
             PreparedStatement select = connection.prepareStatement("SELECT manifest_record FROM vault WHERE id = 1");
             ResultSet row = select.executeQuery()) {
            assertTrue(row.next());
            return row.getBytes(1);
        }
    }

    private void setManifest(byte[] manifest) throws Exception {
        try (Connection connection = database(file());
             PreparedStatement update = connection.prepareStatement("UPDATE vault SET manifest_record = ? WHERE id = 1")) {
            update.setBytes(1, manifest);
            assertEquals(1, update.executeUpdate());
        }
    }

    private byte[] keyring() throws Exception {
        try (Connection connection = database(file());
             PreparedStatement select = connection.prepareStatement("SELECT keyring_record FROM vault WHERE id = 1");
             ResultSet row = select.executeQuery()) {
            assertTrue(row.next());
            return row.getBytes(1);
        }
    }

    private int count(String table) throws Exception {
        try (Connection connection = database(file());
             PreparedStatement select = connection.prepareStatement("SELECT COUNT(*) FROM " + table);
             ResultSet row = select.executeQuery()) {
            return row.getInt(1);
        }
    }

    private static void insertRow(Connection connection, String id, byte[] record) throws Exception {
        try (PreparedStatement insert = connection.prepareStatement("INSERT INTO entries (id, record) VALUES (?, ?)")) {
            insert.setString(1, id);
            insert.setBytes(2, record);
            assertEquals(1, insert.executeUpdate());
        }
    }

    @Test
    void errorDuringCreateWipesTheDerivedKey() throws Exception {
        List<Secret> derived = new ArrayList<>();
        app.hatchlock.crypto.KeyDerivationFunction capturing = (passphrase, salt, parameters) -> {
            Secret key = kdf.deriveKey(passphrase, salt, parameters);
            derived.add(key);
            return key;
        };
        var failing = new SecureRandom() {
            private boolean armed; // after the recovery code was offered
            private int calls = 0;

            @Override
            public void nextBytes(byte[] bytes) {
                if (armed && ++calls > 3) { // the two salts and the data key succeed, the first nonce fails
                    throw new OutOfMemoryError("simulated");
                }
                super.nextBytes(bytes);
            }
        };
        SqliteVault vault = new SqliteVault(file(), capturing, failing);
        try (Secret master = master(MASTER); RecoveryCodeOffer offer = vault.offerRecoveryCode(null)) {
            failing.armed = true;
            assertThrows(OutOfMemoryError.class, () -> vault.create(master, null, TestVaults.confirm(offer)));
        }
        assertEquals(1, derived.size());
        assertThrows(IllegalStateException.class, derived.getFirst()::bytes, "the key was closed");
        assertEquals(State.UNINITIALIZED, vault.state());
        assertTrue(vault.secretsForTest().isEmpty());
    }

    // ---------------------------------------------------------------- helpers

    private static byte[] record(Connection connection, UUID id) throws Exception {
        try (PreparedStatement select = connection.prepareStatement("SELECT record FROM entries WHERE id = ?")) {
            select.setString(1, id.toString());
            try (ResultSet row = select.executeQuery()) {
                assertTrue(row.next());
                return row.getBytes(1);
            }
        }
    }

    private static void setRecord(Connection connection, UUID id, byte[] record) throws Exception {
        try (PreparedStatement update = connection.prepareStatement("UPDATE entries SET record = ? WHERE id = ?")) {
            update.setBytes(1, record);
            update.setString(2, id.toString());
            assertEquals(1, update.executeUpdate());
        }
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static boolean allZero(byte[] bytes) {
        for (byte b : bytes) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }
}
