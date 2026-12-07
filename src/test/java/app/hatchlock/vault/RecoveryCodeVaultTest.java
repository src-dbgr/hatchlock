package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The recovery slot of a vault (concept 3.3, 5.1 to 5.4, 13.5): new vaults are {@code {M, R}}, the
 * recovery code opens nothing but the restricted recover flow, which ends with a new master and a
 * new code in one transaction; abandoned flows change nothing; a new code replaces the old one only
 * when it is committed; vaults without a code get it in the mandatory step, which never keeps a
 * read-only vault locked.
 */
class RecoveryCodeVaultTest {

    private static final String MASTER = "a long master passphrase";
    private static final String NEW_MASTER = "the new master passphrase";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private Path file() {
        return dir.resolve("vault.db");
    }

    private SqliteVault open() {
        return new SqliteVault(file(), kdf, new SecureRandom());
    }

    private static Secret secret(String passphrase) {
        return Secret.fromPassphrase(passphrase.toCharArray());
    }

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    /** A vault {M, R} with one entry; returns its recovery code. */
    private String created() {
        try (SqliteVault vault = open(); Secret master = secret(MASTER)) {
            String code = TestVaults.create(vault, master);
            vault.add(new EntryDraft("github.com", "", "octo", ""), PasswordPolicy.DEFAULT);
            return code;
        }
    }

    private String passwordOf(SqliteVault vault) {
        return reveal(vault.password(vault.entries().getFirst().id()));
    }

    private static RecoveryConfirmation.Groups confirm(RecoveryCodeOffer offer) {
        return TestVaults.confirm(offer);
    }

    /** Unlocks with the master and returns the password of the entry; fails if the master does not open it. */
    private String unlockedPassword(String master) throws Exception {
        try (SqliteVault vault = open(); Secret secret = secret(master)) {
            vault.unlockVault(secret);
            return passwordOf(vault);
        }
    }

    @Test
    void aNewVaultHasAMasterAndARecoveryCode() throws Exception {
        String code = created();
        assertTrue(code.matches("spmr1:([0-9A-HJKMNP-TV-Z]{5}-){10}[0-9A-HJKMNP-TV-Z]{5}"), code);
        try (SqliteVault vault = open(); Secret master = secret(MASTER)) {
            assertEquals(new SlotSummary(true, false, 0, true, 0, 0), vault.slots(), "known before the unlock");
            vault.unlockVault(master);
            assertTrue(vault.recoveryCodeDue().isEmpty());
            RecoveryCodeInfo info = vault.recoveryCode().orElseThrow();
            assertEquals(1, info.sequence());
            assertTrue(info.created().isAfter(Instant.now().minusSeconds(60)));
            assertTrue(vault.stateForTest().recoveryCodeRequiredSince().isEmpty(), "new vaults are never {M}");
            List<Slot> slots = vault.slotsForTest();
            assertEquals(List.of(1, 3), slots.stream().map(Slot::kind).sorted().toList());
            SlotParams.Recovery params = (SlotParams.Recovery) slots.stream().filter(s -> s.kind() == 3).findFirst()
                    .orElseThrow().decodedParams().orElseThrow();
            assertEquals(1, params.sequence());
            assertEquals(vault.kdfParameters(), params.kdf(), "the vault's Argon2id parameters");
        }
    }

    @Test
    void creationNeedsTheOfferedCodeConfirmedBeforeAnythingIsWritten() throws Exception {
        try (SqliteVault vault = open(); Secret master = secret(MASTER)) {
            assertThrows(RecoveryCodeExpiredException.class, () -> vault.create(master, null, new RecoveryConfirmation.Printed()),
                    "no code offered");
            try (RecoveryCodeOffer offer = vault.offerRecoveryCode(null)) {
                assertEquals(1, offer.sequence());
                assertTrue(offer.firstGroup() >= 1 && offer.firstGroup() < offer.secondGroup() && offer.secondGroup() <= 11);
                int before = kdf.calls();
                RecoveryConfirmation.Groups swapped = new RecoveryConfirmation.Groups(
                        TestVaults.group(offer, offer.secondGroup()), TestVaults.group(offer, offer.firstGroup()));
                assertThrows(RecoveryConfirmationException.class, () -> vault.create(master, null, swapped));
                assertEquals(before, kdf.calls(), "refused before any key derivation");
                assertFalse(Files.exists(file()));
                vault.lockVault(); // e.g. the idle lock: the offer is discarded
                assertThrows(RecoveryCodeExpiredException.class, () -> vault.create(master, null, confirm(offer)));
                assertFalse(Files.exists(file()));
            }
            try (RecoveryCodeOffer offer = vault.offerRecoveryCode(null)) {
                // typed in lower case, with an alias and spaces: as the user reads the sheet
                char[] first = (" " + new String(TestVaults.group(offer, offer.firstGroup())).toLowerCase().replace('0', 'o') + " ")
                        .toCharArray();
                vault.create(master, null, new RecoveryConfirmation.Groups(first, TestVaults.group(offer, offer.secondGroup())));
                assertEquals(VaultService.State.UNLOCKED, vault.state());
            }
        }
    }

    @Test
    void printedCodesAreAcceptedOnlyWhenAVaultIsCreated() throws Exception {
        String code;
        try (SqliteVault vault = open(); Secret master = secret(MASTER); RecoveryCodeOffer offer = vault.offerRecoveryCode(null)) {
            vault.create(master, null, new RecoveryConfirmation.Printed()); // hatch init --print-recovery-code
            code = new String(offer.text());
            try (Secret again = secret(MASTER)) {
                vault.offerRecoveryCode(new ReEntry.Master(again, null)).close();
            }
            assertThrows(IllegalArgumentException.class, () -> vault.commitRecoveryCode(new RecoveryConfirmation.Printed()));
        }
        try (SqliteVault vault = open()) {
            vault.startRecovery(code.toCharArray()).close(); // the printed code is the vault's
        }
    }

    @Test
    void theRecoveryCodeSetsANewMasterAndANewCodeInOneStep() throws Exception {
        String code = created();
        String password = unlockedPassword(MASTER);
        String newCode;
        try (SqliteVault vault = open(); Secret next = secret(NEW_MASTER)) {
            try (RecoveryCodeOffer offer = vault.startRecovery(code.toCharArray())) {
                assertEquals(VaultService.State.RECOVERING, vault.state());
                assertEquals(2, offer.sequence());
                assertFalse(new String(offer.text()).equals(code));
                vault.finishRecovery(next, null, confirm(offer));
                newCode = new String(offer.text());
            }
            assertEquals(VaultService.State.UNLOCKED, vault.state());
            assertEquals(password, passwordOf(vault), "no password changes");
            assertEquals(2, vault.recoveryCode().orElseThrow().sequence());
            assertEquals(List.of(1, 3), vault.slotsForTest().stream().map(Slot::kind).sorted().toList());
        }
        assertEquals(password, unlockedPassword(NEW_MASTER));
        assertThrows(WrongMasterException.class, () -> unlockedPassword(MASTER));
        try (SqliteVault vault = open()) {
            assertThrows(WrongRecoveryCodeException.class, () -> vault.startRecovery(code.toCharArray()), "the old code is replaced");
            assertEquals(VaultService.State.LOCKED, vault.state());
            vault.startRecovery(newCode.toCharArray()).close();
            assertEquals(VaultService.State.RECOVERING, vault.state());
        }
    }

    @Test
    void recoveringRefusesEverythingButFinishingAndLocking() throws Exception {
        String code = created();
        try (SqliteVault vault = open(); Secret master = secret(MASTER); RecoveryCodeOffer offer = vault.startRecovery(code.toCharArray())) {
            UUID id = UUID.randomUUID();
            EntryDraft draft = new EntryDraft("x.example", "", "", "");
            ReEntry reEntry = new ReEntry.Master(master, null);
            List<org.junit.jupiter.api.function.Executable> refused = List.of(
                    vault::entries,
                    () -> vault.add(draft, PasswordPolicy.DEFAULT),
                    () -> vault.addStored(draft, "pw".toCharArray()),
                    () -> vault.password(id),
                    () -> vault.previousPassword(id, 0),
                    () -> vault.update(id, draft),
                    () -> vault.rotate(id, PasswordPolicy.DEFAULT),
                    () -> vault.setStoredPassword(id, "pw".toCharArray()),
                    () -> vault.delete(id),
                    () -> vault.duplicatesOf("x", "y"),
                    () -> vault.importAll(List.of()),
                    () -> vault.verifyReEntry(reEntry), // the recovery code is never a re-entry, nor does it make one
                    () -> vault.setMaster(reEntry, master, null),
                    () -> vault.unlockVault(master),
                    () -> vault.offerRecoveryCode(reEntry),
                    () -> vault.offerRecoveryCode(null),
                    () -> vault.commitRecoveryCode(confirm(offer)),
                    () -> vault.startRecovery(code.toCharArray()),
                    () -> vault.updateFormat(master, null, dir.resolve("elsewhere")));
            for (org.junit.jupiter.api.function.Executable call : refused) {
                assertThrows(IllegalStateException.class, call);
                assertEquals(VaultService.State.RECOVERING, vault.state());
            }
            assertTrue(vault.recoveryCode().isEmpty());
            assertTrue(vault.recoveryCodeDue().isEmpty());
        }
    }

    @Test
    void anAbandonedRecoveryChangesNothing() throws Exception {
        String code = created();
        String password = unlockedPassword(MASTER);
        byte[] before = Files.readAllBytes(file());
        try (SqliteVault vault = open(); Secret next = secret(NEW_MASTER)) {
            // locked (cancel, the idle lock) before the end
            vault.startRecovery(code.toCharArray()).close();
            vault.lockVault();
            assertEquals(VaultService.State.LOCKED, vault.state());
            // the groups of the new code typed wrongly: nothing is written, the flow can go on or be left
            try (RecoveryCodeOffer offer = vault.startRecovery(code.toCharArray())) {
                char[] wrong = "00000".toCharArray();
                assertThrows(RecoveryConfirmationException.class,
                        () -> vault.finishRecovery(next, null, new RecoveryConfirmation.Groups(wrong, wrong)));
                assertEquals(VaultService.State.RECOVERING, vault.state());
            }
        } // closed in the middle of the flow
        try (SqliteVault vault = open(); Secret next = secret(NEW_MASTER)) {
            // a new code offered by a second start replaces the first one's
            RecoveryCodeOffer first = vault.startRecovery(code.toCharArray());
            vault.lockVault();
            RecoveryCodeOffer second = vault.startRecovery(code.toCharArray());
            assertThrows(RecoveryConfirmationException.class, () -> vault.finishRecovery(next, null, confirm(first))
                    , "the code of the abandoned flow");
            first.close();
            second.close();
        }
        assertArrayEquals(before, Files.readAllBytes(file()), "byte-identical");
        assertEquals(password, unlockedPassword(MASTER));
        try (SqliteVault vault = open()) {
            vault.startRecovery(code.toCharArray()).close(); // the old code still opens the flow
        }
    }

    @Test
    void typosAreFoundBeforeArgon2idAndWrongCodesOpenNothing() throws Exception {
        String code = created();
        String otherCode;
        try (SqliteVault other = new SqliteVault(dir.resolve("other.db"), kdf, new SecureRandom()); Secret master = secret(MASTER)) {
            otherCode = TestVaults.create(other, master);
        }
        char[] typo = code.toCharArray();
        typo[20] = typo[20] == 'X' ? 'Y' : 'X';
        try (SqliteVault vault = open()) {
            int before = kdf.calls();
            InvalidRecoveryCodeException e = assertThrows(InvalidRecoveryCodeException.class, () -> vault.startRecovery(typo));
            assertEquals(before, kdf.calls(), "no Argon2id run for a typo");
            assertTrue(e.getMessage().startsWith("This recovery code has a typo."), e.getMessage());
            assertThrows(WrongRecoveryCodeException.class, () -> vault.startRecovery(otherCode.toCharArray()));
            assertEquals(before + 1, kdf.calls());
            assertEquals(VaultService.State.LOCKED, vault.state());
            assertTrue(vault.secretsForTest().isEmpty());
            // the code without prefix, in lower case and with spaces opens it
            vault.startRecovery(code.substring(6).replace('-', ' ').toLowerCase().toCharArray()).close();
        }
    }

    @Test
    void theRecoverFlowKeepsOrRemovesTheKeyFileAsAsked() throws Exception {
        Path keyPath = dir.resolve("vault.key");
        String code;
        try (KeyFile keyFile = KeyFile.generate(new SecureRandom())) {
            Files.write(keyPath, keyFile.encode());
        }
        try (SqliteVault vault = open(); Secret master = secret(MASTER); KeyFile keyFile = KeyFile.read(keyPath)) {
            code = TestVaults.create(vault, master, keyFile);
        }
        try (SqliteVault vault = open(); Secret next = secret(NEW_MASTER); KeyFile keyFile = KeyFile.read(keyPath)) {
            assertTrue(vault.requiresKeyFile());
            try (RecoveryCodeOffer offer = vault.startRecovery(code.toCharArray())) {
                assertTrue(vault.requiresKeyFile(), "the flow asks for the key file or for its explicit removal");
                vault.finishRecovery(next, keyFile, confirm(offer));
                code = new String(offer.text());
            }
            assertTrue(vault.requiresKeyFile());
        }
        try (SqliteVault vault = open(); Secret next = secret(NEW_MASTER); KeyFile keyFile = KeyFile.read(keyPath)) {
            vault.unlockVault(next, keyFile);
        }
        try (SqliteVault vault = open(); Secret next = secret(NEW_MASTER); RecoveryCodeOffer offer = vault.startRecovery(code.toCharArray())) {
            vault.finishRecovery(next, null, confirm(offer));
            assertFalse(vault.requiresKeyFile(), "removed");
        }
        try (SqliteVault vault = open(); Secret next = secret(NEW_MASTER)) {
            vault.unlockVault(next);
        }
    }

    @Test
    void aNewCodeReplacesTheOldOneOnlyWhenItIsConfirmedAndNeedsTheMaster() throws Exception {
        String code = created();
        Path copy = Files.copy(file(), dir.resolve("copy.db"));
        String newCode;
        try (SqliteVault vault = open(); Secret master = secret(MASTER); Secret wrong = secret("not the master passphrase")) {
            vault.unlockVault(master);
            assertThrows(IllegalArgumentException.class, () -> vault.offerRecoveryCode(null), "a re-entry is needed");
            assertThrows(WrongMasterException.class, () -> vault.offerRecoveryCode(new ReEntry.Master(wrong, null)));
            assertThrows(RecoveryCodeExpiredException.class, () -> vault.commitRecoveryCode(
                    new RecoveryConfirmation.Groups("x".toCharArray(), "y".toCharArray())));
            // offered, then the session is locked: the old code stays
            vault.offerRecoveryCode(new ReEntry.Master(master, null)).close();
            vault.lockVault();
            vault.unlockVault(master);
            assertThrows(RecoveryCodeExpiredException.class, () -> vault.commitRecoveryCode(
                    new RecoveryConfirmation.Groups("x".toCharArray(), "y".toCharArray())));
            try (RecoveryCodeOffer offer = vault.offerRecoveryCode(new ReEntry.Master(master, null))) {
                assertEquals(2, offer.sequence());
                assertThrows(RecoveryConfirmationException.class, () -> vault.commitRecoveryCode(
                        new RecoveryConfirmation.Groups("00000".toCharArray(), "00000".toCharArray())));
                assertEquals(1, vault.recoveryCode().orElseThrow().sequence(), "not yet");
                vault.commitRecoveryCode(confirm(offer));
                newCode = new String(offer.text());
            }
            assertEquals(2, vault.recoveryCode().orElseThrow().sequence());
            assertEquals(2, vault.slotsForTest().size(), "the old recovery slot was removed in the same transaction");
            assertThrows(RecoveryCodeExpiredException.class, () -> vault.commitRecoveryCode(
                    new RecoveryConfirmation.Groups("x".toCharArray(), "y".toCharArray())), "committed once");
        }
        try (SqliteVault vault = open()) {
            assertThrows(WrongRecoveryCodeException.class, () -> vault.startRecovery(code.toCharArray()));
            vault.startRecovery(newCode.toCharArray()).close();
        }
        // a copy made before still opens with the old code (concept 2, consequence 2)
        try (SqliteVault old = new SqliteVault(copy, kdf, new SecureRandom())) {
            old.startRecovery(code.toCharArray()).close();
            old.lockVault();
            assertThrows(WrongRecoveryCodeException.class, () -> old.startRecovery(newCode.toCharArray()));
        }
    }

    /** A vault {M} as the update from format 5 leaves it: the mandatory recovery code is due. */
    private Instant updatedVault() throws Exception {
        NewerFormats.format5(file(), kdf, MASTER);
        try (SqliteVault vault = SqliteVault.open(file(), kdf, new SecureRandom(), true); Secret master = secret(MASTER)) {
            vault.unlockVault(master);
            assertEquals(7, vault.format());
            assertFalse(vault.slots().recovery());
            return vault.recoveryCodeDue().orElseThrow();
        }
    }

    @Test
    void theMandatoryCodeOfAnUpdatedVaultNeedsNoReEntryAndEndsTheTransientSet() throws Exception {
        Instant since = updatedVault();
        assertTrue(since.isAfter(Instant.now().minusSeconds(60)));
        String code;
        try (SqliteVault vault = open(); Secret master = secret(MASTER)) {
            assertEquals(new SlotSummary(true, false, 0, false, 0, 0), vault.slots());
            assertTrue(vault.recoveryCodeDue().isEmpty(), "known only after the unlock");
            assertThrows(NoRecoveryCodeException.class, () -> vault.startRecovery("0".repeat(55).toCharArray()));
            vault.unlockVault(master);
            assertEquals(Optional.of(since), vault.recoveryCodeDue(), "every unlock, until it has one");
            assertEquals(Optional.of(since), vault.stateForTest().recoveryCodeRequiredSince());
            assertTrue(vault.recoveryCode().isEmpty());
            try (RecoveryCodeOffer offer = vault.offerRecoveryCode(null)) { // follows the unlock: no re-entry
                assertEquals(1, offer.sequence());
                vault.commitRecoveryCode(confirm(offer));
                code = new String(offer.text());
            }
            assertTrue(vault.recoveryCodeDue().isEmpty());
            assertTrue(vault.stateForTest().recoveryCodeRequiredSince().isEmpty(), "the state key is removed");
            assertEquals(5, vault.stateForTest().migratedFrom().orElseThrow(), "the rest of the state stays");
            assertThrows(IllegalArgumentException.class, () -> vault.offerRecoveryCode(null), "from now on with a re-entry");
        }
        try (SqliteVault vault = open(); Secret master = secret(MASTER)) {
            vault.unlockVault(master);
            assertTrue(vault.recoveryCodeDue().isEmpty());
            vault.lockVault();
            vault.startRecovery(code.toCharArray()).close();
        }
    }

    @Test
    void theMandatoryCodeNeedsTheMasterAgainIfTheUnlockWasAWhileAgo() throws Exception {
        updatedVault();
        try (SqliteVault vault = open(); Secret master = secret(MASTER); Secret wrong = secret("not the master passphrase")) {
            vault.unlockVault(master);
            vault.offerRecoveryCode(null).close(); // right after the unlock: no re-entry
            vault.unlockedAtForTest(Instant.now().minus(SqliteVault.MANDATORY_WITHOUT_REENTRY).minusSeconds(1));
            assertThrows(ReEntryRequiredException.class, () -> vault.offerRecoveryCode(null),
                    "someone at an unattended session must not create a code they keep");
            assertThrows(WrongMasterException.class, () -> vault.offerRecoveryCode(new ReEntry.Master(wrong, null)));
            try (RecoveryCodeOffer offer = vault.offerRecoveryCode(new ReEntry.Master(master, null))) {
                vault.commitRecoveryCode(confirm(offer));
            }
            assertTrue(vault.recoveryCodeDue().isEmpty());
        }
    }

    @Test
    void aMismatchNamesTheGroupThatIsWrong() throws Exception {
        try (SqliteVault vault = open(); Secret master = secret(MASTER); RecoveryCodeOffer offer = vault.offerRecoveryCode(null)) {
            char[] wrong = "ZZZZZ".toCharArray();
            RecoveryConfirmationException second = assertThrows(RecoveryConfirmationException.class, () -> vault.create(master, null,
                    new RecoveryConfirmation.Groups(TestVaults.group(offer, offer.firstGroup()), wrong)));
            assertEquals(List.of(offer.secondGroup()), second.wrongGroups());
            assertTrue(second.getMessage().startsWith("Group " + offer.secondGroup() + " does not match"), second.getMessage());
            RecoveryConfirmationException both = assertThrows(RecoveryConfirmationException.class,
                    () -> vault.create(master, null, new RecoveryConfirmation.Groups(wrong, wrong)));
            assertEquals(List.of(offer.firstGroup(), offer.secondGroup()), both.wrongGroups());
        }
    }

    @Test
    void aReadOnlyVaultWithoutCodeIsNeverKeptLocked() throws Exception {
        updatedVault();
        // opened from backups/ (a copy) and on a read-only folder: read-only, so the code is not due
        Path copy = new VaultDirectory(dir).backup("vault", dir.resolve("backups"));
        try (SqliteVault vault = SqliteVault.open(copy, kdf, new SecureRandom(), true); Secret master = secret(MASTER)) {
            vault.unlockVault(master);
            assertTrue(vault.readOnly().isPresent());
            assertTrue(vault.recoveryCodeDue().isEmpty());
            assertEquals(2, vault.entries().size(), "it opens and can be read");
            assertThrows(VaultReadOnlyException.class, () -> vault.offerRecoveryCode(null));
        }
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"));
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("r-xr-xr-x"));
        try (SqliteVault vault = SqliteVault.open(file(), kdf, new SecureRandom(), true); Secret master = secret(MASTER)) {
            vault.unlockVault(master);
            assertEquals(ReadOnly.Reason.NOT_WRITABLE, vault.readOnly().orElseThrow().reason());
            assertTrue(vault.recoveryCodeDue().isEmpty());
        } finally {
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
        }
    }

    /** After the vault was opened read-write, its file can no longer be written (a full disk, a medium gone read-only). */
    private void failWrites() throws Exception {
        Files.setPosixFilePermissions(file(), PosixFilePermissions.fromString("r--------"));
    }

    @Test
    void aFailedCommitOfTheMandatoryCodeDiscardsItAndLeavesTheVaultReadOnly() throws Exception {
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"));
        updatedVault();
        try (SqliteVault vault = open(); Secret master = secret(MASTER)) {
            vault.unlockVault(master);
            try (RecoveryCodeOffer offer = vault.offerRecoveryCode(null)) {
                failWrites(); // the medium fails at the moment of the commit
                RecoveryCodeNotSavedException e = assertThrows(RecoveryCodeNotSavedException.class,
                        () -> vault.commitRecoveryCode(confirm(offer)));
                assertTrue(e.getMessage().contains("was not stored and opens nothing"), e.getMessage());
                assertEquals(ReadOnly.Reason.RECOVERY_CODE_NOT_SAVED, vault.readOnly().orElseThrow().reason());
                assertTrue(vault.recoveryCodeDue().isEmpty(), "never kept locked: it opens read-only");
                assertEquals(2, vault.entries().size());
                assertThrows(VaultReadOnlyException.class, () -> vault.add(new EntryDraft("x", "", "", ""), PasswordPolicy.DEFAULT));
                assertThrows(VaultReadOnlyException.class, () -> vault.commitRecoveryCode(confirm(offer)));
            }
            Files.setPosixFilePermissions(file(), PosixFilePermissions.fromString("rw-------"));
            vault.lockVault();
            vault.unlockVault(master);
            assertTrue(vault.recoveryCodeDue().isPresent(), "due again at the next unlock");
            assertTrue(vault.readOnly().isEmpty());
        }
    }

    @Test
    void aFailedRegenerationKeepsTheOldCode() throws Exception {
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"));
        String code = created();
        try (SqliteVault vault = open(); Secret master = secret(MASTER)) {
            vault.unlockVault(master);
            try (RecoveryCodeOffer offer = vault.offerRecoveryCode(new ReEntry.Master(master, null))) {
                failWrites();
                RecoveryCodeNotSavedException e = assertThrows(RecoveryCodeNotSavedException.class,
                        () -> vault.commitRecoveryCode(confirm(offer)));
                assertTrue(e.getMessage().contains("previous recovery code stays valid"), e.getMessage());
                assertTrue(vault.readOnly().isEmpty(), "only the mandatory step makes it read-only");
                assertThrows(RecoveryCodeExpiredException.class, () -> vault.commitRecoveryCode(confirm(offer)), "discarded");
            }
        }
        Files.setPosixFilePermissions(file(), PosixFilePermissions.fromString("rw-------"));
        try (SqliteVault vault = open()) {
            vault.startRecovery(code.toCharArray()).close();
        }
    }

    @Test
    void aRemovedRecoverySlotIsDetected() throws Exception {
        created();
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             PreparedStatement delete = connection.prepareStatement("DELETE FROM slots WHERE kind = ?")) {
            delete.setInt(1, SlotKind.RECOVERY.code());
            assertEquals(1, delete.executeUpdate());
        }
        try (SqliteVault vault = open(); Secret master = secret(MASTER)) {
            assertThrows(VaultCorruptedException.class, () -> vault.unlockVault(master), "the manifest covers every slot");
        }
    }

    @Test
    void aRecoverySlotOfAnotherVaultOpensNothingHere() throws Exception {
        created();
        String otherCode;
        Path other = dir.resolve("other.db");
        try (SqliteVault vault = new SqliteVault(other, kdf, new SecureRandom()); Secret master = secret(MASTER)) {
            otherCode = TestVaults.create(vault, master);
        }
        byte[][] foreign = new byte[1][];
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + other);
             PreparedStatement select = connection.prepareStatement("SELECT id, params, wrapped, meta FROM slots WHERE kind = 3");
             java.sql.ResultSet row = select.executeQuery()) {
            assertTrue(row.next());
            foreign[0] = row.getBytes(3);
            try (Connection target = DriverManager.getConnection("jdbc:sqlite:" + file());
                 PreparedStatement update = target.prepareStatement(
                         "UPDATE slots SET id = ?, params = ?, wrapped = ?, meta = ? WHERE kind = 3")) {
                update.setBytes(1, row.getBytes(1));
                update.setBytes(2, row.getBytes(2));
                update.setBytes(3, row.getBytes(3));
                update.setBytes(4, row.getBytes(4));
                assertEquals(1, update.executeUpdate());
            }
        }
        try (SqliteVault vault = open()) {
            // the other vault's code opens the other vault's data key, whose manifest does not fit this file
            assertThrows(VaultCorruptedException.class, () -> vault.startRecovery(otherCode.toCharArray()));
            assertEquals(VaultService.State.LOCKED, vault.state());
            assertTrue(vault.secretsForTest().isEmpty());
        }
    }
}
