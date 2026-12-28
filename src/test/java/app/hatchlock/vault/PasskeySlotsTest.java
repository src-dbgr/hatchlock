package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.TestAuthenticator;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Passkey slots on a real vault: adding, unlocking, testing and removing them, re-entry, and vaults without a master. */
class PasskeySlotsTest {

    private static final String MASTER = "a long master passphrase";
    private static final String NEW_MASTER = "the new master passphrase";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();
    private final TestAuthenticator laptop = new TestAuthenticator(1);
    private final TestAuthenticator yubikey = new TestAuthenticator(2);
    private SqliteVault vault;
    private String recoveryCode;

    @BeforeEach
    void create() {
        vault = open();
        try (Secret master = secret(MASTER)) {
            recoveryCode = TestVaults.create(vault, master);
        }
    }

    @AfterEach
    void close() {
        vault.close();
    }

    private SqliteVault open() {
        return new SqliteVault(dir.resolve("vault.db"), kdf, new SecureRandom());
    }

    /** Closes the vault and opens its file again: only what was written counts. */
    private void reopen() {
        vault.close();
        vault = open();
    }

    private static Secret secret(String text) {
        return Secret.fromPassphrase(text.toCharArray());
    }

    private static ReEntry.Master master(String text) {
        return new ReEntry.Master(secret(text), null);
    }

    private byte[] saltOf(TestAuthenticator key) {
        return vault.passkeys().stream().filter(p -> Arrays.equals(p.credentialId(), key.credentialId)).findFirst()
                .orElseThrow().prfSalt();
    }

    private ReEntry.Passkey answer(TestAuthenticator key) {
        return key.answer(saltOf(key));
    }

    private SlotInfo add(TestAuthenticator key, String label) throws Exception {
        PasskeyOffer offer = vault.offerPasskey(master(MASTER), label);
        return vault.commitPasskey(offer.prfSalt(), key.answer(offer.prfSalt()), List.of("internal"));
    }

    private void unlockWith(TestAuthenticator key) {
        vault.unlockWithPasskey(answer(key));
    }

    private static void refused(Code code, Executable action) {
        Exception e = assertThrows(Exception.class, action);
        assertEquals(code, assertInstanceOf(Coded.class, e).code(), e.toString());
    }

    @Test
    void aPasskeyIsAddedWithTheMasterAndUnlocksWithoutArgon2id() throws Exception {
        Entry entry = vault.add(new EntryDraft("a.example", "", "me", ""), PasswordPolicy.DEFAULT);
        String password = text(vault.password(entry.id()));
        SlotInfo added = add(laptop, "  MacBook Touch ID ");
        assertEquals("passkey", added.kind());
        assertEquals("MacBook Touch ID", added.label());
        assertTrue(added.removable());
        assertEquals(1, vault.slots().passkeys());
        assertEquals(List.of("internal"), vault.passkeys().getFirst().transports());

        reopen();
        assertEquals(1, vault.slots().passkeys());
        assertEquals(List.of(), vault.passkeys().getFirst().transports(), "in the encrypted meta record");
        int runs = kdf.calls();
        unlockWith(laptop);
        assertEquals(runs, kdf.calls());
        assertEquals(VaultService.State.UNLOCKED, vault.state());
        assertEquals(password, text(vault.password(entry.id())), "the same data key");
        assertEquals("MacBook Touch ID", vault.slotList().get(1).label());

        vault.lockVault();
        try (Secret master = secret(MASTER)) {
            vault.unlockVault(master);
        }
        assertEquals(VaultService.State.UNLOCKED, vault.state());
    }

    private static String text(app.hatchlock.password.Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    @Test
    void anotherOutputOrCredentialOpensNothing() throws Exception {
        add(laptop, "");
        byte[] salt = saltOf(laptop);
        vault.lockVault();
        for (ReEntry.Passkey wrong : List.of(
                yubikey.answer(salt), // no slot of this credential
                new ReEntry.Passkey(laptop.credentialId, Secret.wrap(yubikey.prf(salt))),
                new ReEntry.Passkey(laptop.credentialId, Secret.wrap(laptop.prf(new byte[32]))), // another salt
                new ReEntry.Passkey(laptop.credentialId, Secret.wrap(laptop.prf(salt, false))))) { // without UV
            assertThrows(WrongPasskeyException.class, () -> vault.unlockWithPasskey(wrong));
            assertEquals(VaultService.State.LOCKED, vault.state());
        }
        unlockWith(laptop);
        assertThrows(WrongPasskeyException.class, () -> vault.verifyReEntry(new ReEntry.Passkey(laptop.credentialId,
                Secret.wrap(laptop.prf(salt, false)))));
        assertTrue(vault.repromptOpenUntil().isEmpty());
    }

    @Test
    void addingNeedsAReEntryAndAnOfferOfThisUnlock() throws Exception {
        assertThrows(WrongMasterException.class, () -> vault.offerPasskey(master("not the master"), "x"));
        refused(Code.PASSKEY_EXPIRED, () -> vault.commitPasskey(new byte[32], laptop.answer(new byte[32]), List.of()));

        PasskeyOffer first = vault.offerPasskey(master(MASTER), "x");
        PasskeyOffer second = vault.offerPasskey(master(MASTER), "x");
        assertEquals(16, first.userId().length);
        assertFalse(Arrays.equals(first.userId(), second.userId()));
        assertFalse(Arrays.equals(first.prfSalt(), second.prfSalt()));
        refused(Code.PASSKEY_EXPIRED, () -> vault.commitPasskey(first.prfSalt(), laptop.answer(first.prfSalt()), List.of()));
        vault.lockVault();
        assertThrows(IllegalStateException.class, () -> vault.commitPasskey(second.prfSalt(), laptop.answer(second.prfSalt()), List.of()));
        try (Secret master = secret(MASTER)) {
            vault.unlockVault(master);
        }
        refused(Code.PASSKEY_EXPIRED, () -> vault.commitPasskey(second.prfSalt(), laptop.answer(second.prfSalt()), List.of()));
        assertEquals(0, vault.slots().passkeys());

        add(laptop, "x");
        PasskeyOffer again = vault.offerPasskey(master(MASTER), "x");
        assertArrayEquals(laptop.credentialId, again.existing().getFirst());
        refused(Code.PASSKEY_EXISTS, () -> vault.commitPasskey(again.prfSalt(), laptop.answer(again.prfSalt()), List.of()));
        assertEquals(1, vault.slots().passkeys());
    }

    @Test
    void theNameIsShortAndPrintable() throws Exception {
        for (String bad : List.of("x".repeat(65), "a\nb", "a\u202eb", "\ud800")) {
            refused(Code.PASSKEY_NAME_INVALID, () -> vault.offerPasskey(master(MASTER), bad));
        }
        assertEquals("ä".repeat(64), add(laptop, "ä".repeat(64)).label());
    }

    @Test
    void aVaultHasAtMostSixteenPasskeys() throws Exception {
        for (int i = 1; i <= 16; i++) {
            add(new TestAuthenticator(i), "key " + i);
        }
        int runs = kdf.calls();
        assertThrows(SlotPolicyException.class, () -> vault.offerPasskey(master(MASTER), "one more"));
        assertEquals(runs, kdf.calls(), "refused before anything else");
        reopen();
        unlockWith(new TestAuthenticator(16));
        assertEquals(16, vault.slots().passkeys());
    }

    @Test
    void aPasskeyConfirmsSensitiveOperations() throws Exception {
        add(laptop, "laptop");
        vault.verifyReEntry(answer(laptop));
        assertTrue(vault.repromptOpenUntil().isPresent());

        try (RecoveryCodeOffer offer = vault.offerRecoveryCode(answer(laptop))) {
            vault.commitRecoveryCode(TestVaults.confirm(offer));
            assertEquals(2, vault.recoveryCode().orElseThrow().sequence());
        }
        PasskeyOffer offer = vault.offerPasskey(answer(laptop), "key");
        vault.commitPasskey(offer.prfSalt(), yubikey.answer(offer.prfSalt()), List.of("usb", "nfc"));
        assertEquals(2, vault.slots().passkeys());
        assertEquals("key", vault.testPasskey(answer(yubikey)).label());
    }

    @Test
    void aForgottenMasterIsReplacedWithAPasskey() throws Exception {
        add(laptop, "");
        try (Secret next = secret(NEW_MASTER)) {
            assertThrows(WrongPasskeyException.class, () -> vault.setMaster(yubikey.answer(new byte[32]), next, null));
            vault.setMaster(answer(laptop), next, null);
        }
        reopen();
        try (Secret old = secret(MASTER); Secret next = secret(NEW_MASTER)) {
            assertThrows(WrongMasterException.class, () -> vault.unlockVault(old));
            vault.unlockVault(next);
        }
        assertEquals(1, vault.slots().passkeys());
    }

    @Test
    void theKeyFileOfTheNewMasterIsTheOneGiven() throws Exception {
        add(laptop, "");
        try (KeyFile keyFile = KeyFile.generate(new SecureRandom()); Secret next = secret(NEW_MASTER)) {
            vault.setMaster(answer(laptop), next, keyFile);
            assertTrue(vault.requiresKeyFile());
            reopen();
            assertThrows(KeyFileRequiredException.class, () -> vault.unlockVault(next));
            vault.unlockVault(next, keyFile);
        }
    }

    @Test
    void theMasterIsRemovedOnlyWithAPasskeyThatWorks() throws Exception {
        long before = vault.generationForTest();
        refused(Code.SLOT_POLICY, () -> vault.removeMaster(master(MASTER)));
        add(laptop, "laptop");
        refused(Code.PASSKEY_PROOF_REQUIRED, () -> vault.removeMaster(master(MASTER)));
        assertThrows(WrongPasskeyException.class, () -> vault.removeMaster(new ReEntry.Passkey(laptop.credentialId,
                Secret.wrap(new byte[32]))));
        assertEquals(before + 1, vault.generationForTest(), "only the passkey was written");

        vault.removeMaster(answer(laptop));
        assertEquals(new SlotSummary(false, false, 1, true, 0, 0), vault.slots());
        assertThrows(NoMasterException.class, () -> vault.removeMaster(answer(laptop)));
        reopen();
        try (Secret old = secret(MASTER)) {
            assertThrows(NoMasterException.class, () -> vault.unlockVault(old));
        }
        unlockWith(laptop);

        // and set again, without the old one
        try (Secret next = secret(NEW_MASTER)) {
            assertThrows(NoMasterException.class, () -> vault.setMaster(master(MASTER), next, null));
            vault.setMaster(answer(laptop), next, null);
            reopen();
            vault.unlockVault(next);
        }
    }

    @Test
    void aVaultWithoutAMasterKeepsAPasskeyThatWorks() throws Exception {
        String laptopId = add(laptop, "laptop").id();
        String keyId = add(yubikey, "key").id();
        vault.removeMaster(answer(laptop));
        assertThrows(NoMasterException.class, () -> vault.removeSlot(master(MASTER), keyId));
        refused(Code.PASSKEY_PROOF_REQUIRED, () -> vault.removeSlot(answer(yubikey), keyId));
        assertEquals("key", vault.removeSlot(answer(laptop), keyId).label());
        refused(Code.SLOT_POLICY, () -> vault.removeSlot(answer(laptop), laptopId));
        assertEquals(1, vault.slots().passkeys());
        reopen();
        byte[] salt = saltOf(laptop);
        assertThrows(WrongPasskeyException.class, () -> vault.unlockWithPasskey(yubikey.answer(salt)));
        unlockWith(laptop);
    }

    @Test
    void withAMasterEveryPasskeyMayGo() throws Exception {
        String id = add(laptop, "").id();
        vault.removeSlot(answer(laptop), id); // confirmed with itself: the master stays
        assertEquals(0, vault.slots().passkeys());
        String again = add(laptop, "").id();
        vault.removeSlot(master(MASTER), again);
        assertEquals(0, vault.slots().passkeys());
    }

    @Test
    void theRecoverFlowMayEndWithoutAMasterAfterATest() throws Exception {
        add(laptop, "laptop");
        vault.lockVault();
        try (RecoveryCodeOffer offer = vault.startRecovery(recoveryCode.toCharArray())) {
            refused(Code.PASSKEY_PROOF_REQUIRED, () -> vault.finishRecoveryWithoutMaster(TestVaults.confirm(offer)));
            assertThrows(WrongPasskeyException.class, () -> vault.testPasskey(new ReEntry.Passkey(laptop.credentialId,
                    Secret.wrap(new byte[32]))));
            refused(Code.PASSKEY_PROOF_REQUIRED, () -> vault.finishRecoveryWithoutMaster(TestVaults.confirm(offer)));
            assertEquals("laptop", vault.testPasskey(answer(laptop)).label());
            assertEquals(VaultService.State.RECOVERING, vault.state(), "a test unlocks nothing");
        }
        // abandoned: the test does not count for the next flow
        vault.lockVault();
        try (RecoveryCodeOffer offer = vault.startRecovery(recoveryCode.toCharArray())) {
            refused(Code.PASSKEY_PROOF_REQUIRED, () -> vault.finishRecoveryWithoutMaster(TestVaults.confirm(offer)));
            vault.testPasskey(answer(laptop));
            vault.finishRecoveryWithoutMaster(TestVaults.confirm(offer));
        }
        assertEquals(new SlotSummary(false, false, 1, true, 0, 0), vault.slots());
        reopen();
        assertThrows(WrongRecoveryCodeException.class, () -> vault.startRecovery(recoveryCode.toCharArray()));
        unlockWith(laptop);
        refused(Code.NOT_RECOVERING, () -> vault.finishRecoveryWithoutMaster(null));
    }

    @Test
    void aReKeyIsConfirmedWithAPasskeyAndSetsANewMaster() throws Exception {
        add(laptop, "");
        try (Secret same = secret(MASTER)) {
            assertThrows(SameMasterException.class, () -> vault.offerRekey(answer(laptop), same, null, true));
        }
        byte[] salt = saltOf(laptop);
        try (Secret next = secret(NEW_MASTER); RecoveryCodeOffer offer = vault.offerRekey(answer(laptop), next, null, true)) {
            RekeyOutcome outcome = vault.rekey(answer(laptop), next, null, true, TestVaults.confirm(offer));
            assertEquals(1, outcome.removedPasskeys());
        }
        reopen();
        assertThrows(WrongPasskeyException.class, () -> vault.unlockWithPasskey(laptop.answer(salt)));
        try (Secret next = secret(NEW_MASTER)) {
            vault.unlockVault(next);
        }
    }

    @Test
    void aTokenIsImportedIntoAVaultWithoutAMaster() throws Exception {
        add(laptop, "");
        vault.removeMaster(answer(laptop));
        byte[] salt = new byte[Token.SALT_LENGTH];
        Arrays.fill(salt, (byte) 9);
        byte[] seed = new byte[Token.SEED_LENGTH];
        Token token = new Token(KdfParameters.DEFAULT, salt, seed, PasswordPolicy.DEFAULT);
        EntryDraft draft = new EntryDraft("b.example", "", "", "");
        assertThrows(MasterRequiredException.class, () -> vault.importToken(draft, token));
        Entry entry = vault.importToken(draft, token, master("the token's own passphrase"));
        assertFalse(text(vault.password(entry.id())).isEmpty());
    }

    @Test
    void aLockedVaultRefusesEverythingButTheUnlock() throws Exception {
        add(laptop, "");
        ReEntry.Passkey answer = answer(laptop);
        vault.lockVault();
        assertThrows(IllegalStateException.class, () -> vault.testPasskey(answer));
        assertThrows(IllegalStateException.class, () -> vault.removeMaster(answer));
        assertThrows(IllegalStateException.class, () -> vault.offerPasskey(answer, ""));
        assertThrows(IllegalStateException.class, () -> vault.verifyReEntry(answer));
        assertEquals(VaultService.State.LOCKED, vault.state());
    }

    @Test
    void aWrongKeyFileIsNeverBoundToTheNewMaster() throws Exception {
        add(laptop, "");
        try (KeyFile own = KeyFile.generate(new SecureRandom()); KeyFile other = KeyFile.generate(new SecureRandom());
             Secret master = secret(MASTER); Secret next = secret(NEW_MASTER)) {
            vault.setMaster(master(MASTER), master, own);
            long generation = vault.generationForTest();
            int runs = kdf.calls();
            assertThrows(WrongKeyFileException.class, () -> vault.setMaster(answer(laptop), next, other));
            assertThrows(WrongKeyFileException.class, () -> vault.offerRekey(answer(laptop), next, other, true));
            assertEquals(runs, kdf.calls(), "before any Argon2id run");
            assertEquals(generation, vault.generationForTest());

            vault.setMaster(answer(laptop), next, own); // kept
            reopen();
            vault.unlockVault(next, own);
            vault.setMaster(answer(laptop), next, null); // removed
            assertFalse(vault.requiresKeyFile());
            vault.setMaster(answer(laptop), next, other); // turned on again, with any key file
            assertTrue(vault.requiresKeyFile());
            try (RecoveryCodeOffer offer = vault.offerRekey(answer(laptop), master, null, true)) {
                vault.rekey(answer(laptop), master, null, true, TestVaults.confirm(offer)); // removed by the re-key
            }
            assertFalse(vault.requiresKeyFile());
        }
    }

    @Test
    void aPasskeyDoesNotSetTheCurrentMasterAgain() throws Exception {
        add(laptop, "");
        long generation = vault.generationForTest();
        try (Secret same = secret(MASTER); KeyFile keyFile = KeyFile.generate(new SecureRandom())) {
            assertThrows(SameMasterException.class, () -> vault.setMaster(answer(laptop), same, null));
            assertEquals(generation, vault.generationForTest());
            vault.setMaster(answer(laptop), same, keyFile); // the key file changes
            assertThrows(SameMasterException.class, () -> vault.setMaster(answer(laptop), same, keyFile));
            vault.setMaster(answer(laptop), same, null);
        }
    }

    @Test
    void cancellingDropsOnlyTheOfferNamed() throws Exception {
        PasskeyOffer first = vault.offerPasskey(master(MASTER), "");
        PasskeyOffer second = vault.offerPasskey(master(MASTER), "");
        vault.cancelPasskey(first.prfSalt());
        vault.commitPasskey(second.prfSalt(), laptop.answer(second.prfSalt()), List.of());
        PasskeyOffer third = vault.offerPasskey(master(MASTER), "");
        vault.cancelPasskey(third.prfSalt());
        refused(Code.PASSKEY_EXPIRED, () -> vault.commitPasskey(third.prfSalt(), yubikey.answer(third.prfSalt()), List.of()));
    }
}
