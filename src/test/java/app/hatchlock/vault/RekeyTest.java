package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.PasswordManager;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The re-key of concept unlock-and-recovery, section 9 (phase 4): every password, value and attachment identical
 * right after it, {@code rev} unchanged, the former data key opening nothing of the new file, old secrets and old
 * copies useless against it, one transaction (an abort half-way leaves the vault as it was), the rotation list, the
 * check-off and the forget step, and the refusals.
 */
class RekeyTest {

    static final SecureRandom RANDOM = new SecureRandom();
    static final String OLD = "the old master passphrase";
    static final String NEW = "the new master passphrase";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private Path file() {
        return dir.resolve("vault.db");
    }

    private SqliteVault vault() {
        return new SqliteVault(file(), kdf, RANDOM);
    }

    static Secret master(String passphrase) {
        return Secret.fromPassphrase(passphrase.toCharArray());
    }

    private static String text(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    /** What a re-key must keep: every password, value, attachment and entry JSON, by entry. */
    private record Contents(Map<UUID, List<String>> passwords, Map<UUID, List<String>> values,
                            Map<String, String> attachments, Map<UUID, String> json) {
    }

    private Contents contents(SqliteVault vault) {
        Map<UUID, List<String>> passwords = new TreeMap<>();
        Map<UUID, List<String>> values = new TreeMap<>();
        Map<String, String> attachments = new TreeMap<>();
        Map<UUID, String> json = new TreeMap<>();
        List<Entry> all = new ArrayList<>(vault.entries());
        all.addAll(vault.trash());
        for (Entry entry : all) {
            UUID id = entry.id();
            EntryV2 v2 = vault.entryV2ForTest(id);
            json.put(id, new String(EntryV2Codec.encode(v2), StandardCharsets.UTF_8));
            if (entry.token() != null || v2.secret() != null) {
                List<String> list = new ArrayList<>();
                if (v2.trashed() == null) {
                    list.add(text(vault.password(id)));
                    for (int i = 0; i < entry.history().size(); i++) {
                        list.add(text(vault.previousPassword(id, i)));
                    }
                }
                passwords.put(id, list);
            }
            List<String> fieldValues = new ArrayList<>();
            for (EntryV2.Field field : v2.fields()) {
                if (field.secret() != null) {
                    fieldValues.add(HexFormat.of().formatHex(vault.openSecretForTest(id, field.secret())));
                }
            }
            values.put(id, fieldValues);
            for (UUID attachment : v2.attachments()) {
                attachments.put(attachment.toString(), HexFormat.of().formatHex(vault.attachment(id, attachment)));
            }
        }
        return new Contents(passwords, values, attachments, json);
    }

    /** Every kind of record: generated, stored and imported passwords with history, a card, a note, an attachment, a tombstone, the trash. */
    private void fill(SqliteVault vault) throws Exception {
        Entry generated = vault.add(new EntryDraft("github.com", "https://github.com/login", "alice", ""), PasswordPolicy.DEFAULT);
        vault.rotate(generated.id(), PasswordPolicy.DEFAULT);
        Entry stored = vault.addStored(new EntryDraft("shop.example", "", "", ""), "stored one".toCharArray());
        vault.setStoredPassword(stored.id(), "stored two".toCharArray());
        try (Secret master = master(OLD)) {
            Token token = new PasswordManager(kdf, RANDOM).generate(master, PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 1)
                    .getFirst().token();
            vault.importToken(new EntryDraft("cli.example", "", "", ""), token, new ReEntry.Master(master, null));
        }
        EntryDetails card = vault.createEntry(EntryContent.titled(EntryContent.CARD, "Visa"),
                List.of(FieldDraft.hidden("Number", "card.number", "4111 1111 1111 1111".toCharArray()),
                        FieldDraft.hidden("CVV", "card.cvv", "123".toCharArray())));
        byte[] file = new byte[3 * AttachmentHeader.CHUNK_SIZE + 17];
        RANDOM.nextBytes(file);
        vault.attach(card.id(), "scan.pdf", file);
        vault.attach(generated.id(), "empty.txt", new byte[0]);
        vault.createEntry(EntryContent.titled(EntryContent.NOTE, "Security answers"), List.of());
        Entry gone = vault.add(new EntryDraft("gone.example", "", "", ""), PasswordPolicy.DEFAULT);
        vault.delete(gone.id()); // a tombstone
        Entry trashed = vault.add(new EntryDraft("old.example", "", "", ""), PasswordPolicy.DEFAULT);
        vault.moveToTrash(trashed.id());
    }

    private SqliteVault created() {
        SqliteVault vault = vault();
        try (Secret master = master(OLD)) {
            TestVaults.create(vault, master);
        }
        return vault;
    }

    /** Offers and confirms the re-key's recovery code and re-keys; returns the text of the new code. */
    static String rekey(SqliteVault vault, String current, String next, KeyFile keyFile, KeyFile newKeyFile,
                        boolean removeOtherSlots) throws Exception {
        try (Secret old = master(current); Secret fresh = master(next)) {
            ReEntry.Master reEntry = new ReEntry.Master(old, keyFile);
            try (RecoveryCodeOffer offer = vault.offerRekey(reEntry, fresh, newKeyFile, removeOtherSlots)) {
                vault.rekey(reEntry, fresh, newKeyFile, removeOtherSlots, TestVaults.confirm(offer));
                return new String(offer.text());
            }
        }
    }

    @Test
    void everyPasswordValueAndAttachmentIsIdenticalAndRevUnchanged() throws Exception {
        SqliteVault vault = created();
        fill(vault);
        Contents before = contents(vault);
        long generation = vault.generationForTest();
        byte[] tokenSalt = salt();
        int keyring = vault.keyringSizeForTest();

        String code = rekey(vault, OLD, NEW, null, null, false);

        assertEquals(generation + 1, vault.generationForTest(), "one write, generation + 1");
        assertFalse(Arrays.equals(tokenSalt, salt()), "a new token salt");
        assertEquals(keyring + 1, vault.keyringSizeForTest(), "the former data key joins the keyring");
        assertEquals(before, contents(vault), "same session");
        // a new token uses the new data key; an old token still derives its old password
        Entry added = vault.add(new EntryDraft("new.example", "", "", ""), PasswordPolicy.DEFAULT);
        assertArrayEquals(salt(), added.token().salt());
        vault.lockVault();

        SqliteVault reopened = vault();
        try (Secret old = master(OLD)) {
            assertThrows(WrongMasterException.class, () -> reopened.unlockVault(old), "the old master opens nothing");
        }
        try (Secret fresh = master(NEW)) {
            reopened.unlockVault(fresh);
        }
        Contents after = contents(reopened);
        after.passwords().remove(added.id());
        after.values().remove(added.id());
        after.json().remove(added.id());
        assertEquals(before, after, "the file read again");
        reopened.lockVault();
        try (RecoveryCodeOffer offer = reopened.startRecovery(code.toCharArray())) {
            assertTrue(offer.sequence() > 1, "the new recovery code opens the re-keyed vault");
        }
    }

    @Test
    void theFormerDataKeyAndOldSecretsOpenNothingOfTheNewFile() throws Exception {
        SqliteVault vault = created();
        String oldCode;
        try (Secret master = master(OLD); RecoveryCodeOffer offer = vault.offerRecoveryCode(new ReEntry.Master(master, null))) {
            vault.commitRecoveryCode(TestVaults.confirm(offer));
            oldCode = new String(offer.text());
        }
        fill(vault);
        byte[] formerDataKey = vault.dataKeyForTest();
        Path copy = dir.resolve("copy-before.db");
        Files.copy(file(), copy);

        rekey(vault, OLD, NEW, null, null, false);
        byte[] newDataKey = vault.dataKeyForTest();
        List<Sealed> records = sealedRecords(vault);
        assertTrue(records.size() > 20, "every kind of record is checked: " + records.size());
        try (Secret former = Secret.wrap(formerDataKey.clone()); Secret formerRecordKey = SqliteVault.recordKeyOf(former);
             Secret now = Secret.wrap(newDataKey); Secret recordKey = SqliteVault.recordKeyOf(now)) {
            for (Sealed record : records) {
                assertThrows(RecordCipher.InvalidRecordException.class,
                        () -> RecordCipher.open(formerRecordKey, record.aad(), record.record()), record.what());
                assertThrows(RecordCipher.InvalidRecordException.class,
                        () -> RecordCipher.open(former, record.aad(), record.record()), record.what());
                RecordCipher.open(recordKey, record.aad(), record.record()); // and the new key opens each one
            }
        }
        vault.lockVault();

        // the old copy still opens with the old master (it cannot be changed), the new file not
        SqliteVault old = new SqliteVault(copy, kdf, RANDOM);
        try (Secret master = master(OLD)) {
            old.unlockVault(master);
            assertArrayEquals(formerDataKey, old.dataKeyForTest(), "an old copy gives the former data key");
        }
        old.lockVault();
        SqliteVault current = vault();
        try (Secret master = master(OLD)) {
            assertThrows(WrongMasterException.class, () -> current.unlockVault(master));
        }
        assertThrows(WrongRecoveryCodeException.class, () -> current.startRecovery(oldCode.toCharArray()),
                "the old recovery code opens nothing");
    }

    record Sealed(String what, byte[] aad, byte[] record) {
    }

    /** Every sealed record of the file with its aad, read straight from SQLite. */
    private List<Sealed> sealedRecords(SqliteVault vault) throws Exception {
        List<Sealed> records = new ArrayList<>();
        Map<String, UUID> secretOwners = new LinkedHashMap<>();
        Map<String, UUID> attachmentOwners = new LinkedHashMap<>();
        List<Entry> all = new ArrayList<>(vault.entries());
        all.addAll(vault.trash());
        for (Entry entry : all) {
            EntryV2 v2 = vault.entryV2ForTest(entry.id());
            v2.secretRefs().forEach(secret -> secretOwners.put(secret.toString(), entry.id()));
            v2.attachments().forEach(attachment -> attachmentOwners.put(attachment.toString(), entry.id()));
        }
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement select = connection.createStatement()) {
            try (ResultSet row = select.executeQuery("SELECT keyring_record, state_record, manifest_record FROM vault")) {
                row.next();
                records.add(new Sealed("keyring", Keyring.AAD, row.getBytes(1)));
                records.add(new Sealed("state", VaultState.AAD, row.getBytes(2)));
                records.add(new Sealed("manifest", Manifest.AAD, row.getBytes(3)));
            }
            try (ResultSet rows = select.executeQuery("SELECT id, meta FROM slots")) {
                while (rows.next()) {
                    records.add(new Sealed("slot meta", Slot.metaAad(rows.getBytes(1)), rows.getBytes(2)));
                }
            }
            try (ResultSet rows = select.executeQuery("SELECT id, record FROM entries")) {
                while (rows.next()) {
                    records.add(new Sealed("entry", rows.getString(1).getBytes(StandardCharsets.US_ASCII), rows.getBytes(2)));
                }
            }
            try (ResultSet rows = select.executeQuery("SELECT id, record FROM secrets")) {
                while (rows.next()) {
                    UUID secret = UUID.fromString(rows.getString(1));
                    records.add(new Sealed("secret", SqliteVault.secretAad(secretOwners.get(secret.toString()), secret),
                            rows.getBytes(2)));
                }
            }
            try (ResultSet rows = select.executeQuery("SELECT id, record FROM tombstones")) {
                while (rows.next()) {
                    records.add(new Sealed("tombstone", Tombstone.aad(rows.getString(1)), rows.getBytes(2)));
                }
            }
            Map<String, Integer> chunkCounts = new TreeMap<>();
            try (ResultSet rows = select.executeQuery("SELECT id, record FROM attachments")) {
                while (rows.next()) {
                    String id = rows.getString(1);
                    records.add(new Sealed("header", AttachmentHeader.aad(attachmentOwners.get(id), id), rows.getBytes(2)));
                }
            }
            try (ResultSet rows = select.executeQuery("SELECT id FROM chunks")) {
                while (rows.next()) {
                    chunkCounts.merge(rows.getString(1).substring(0, 36), 1, Integer::sum);
                }
            }
            try (ResultSet rows = select.executeQuery("SELECT id, record FROM chunks")) {
                while (rows.next()) {
                    String id = rows.getString(1);
                    String attachment = id.substring(0, 36);
                    int n = Integer.parseInt(id.substring(37), 16);
                    records.add(new Sealed("chunk", AttachmentHeader.chunkAad(attachment, n, chunkCounts.get(attachment)),
                            rows.getBytes(2)));
                }
            }
        }
        return records;
    }

    private byte[] salt() throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement select = connection.createStatement();
             ResultSet row = select.executeQuery("SELECT token_salt FROM vault")) {
            row.next();
            return row.getBytes(1);
        }
    }

    private byte[] fileBytes() throws Exception {
        return Files.readAllBytes(file());
    }

    @Test
    void anAbortHalfWayLeavesTheVaultAsItWas() throws Exception {
        SqliteVault vault = created();
        fill(vault);
        Contents before = contents(vault);
        byte[] file = fileBytes();
        long generation = vault.generationForTest();
        vault.rekeyChunkHookForTest(n -> {
            if (n == 2) {
                throw new IllegalStateException("stopped half-way");
            }
        });
        RecoveryCodeNotSavedException failed = assertThrows(RecoveryCodeNotSavedException.class,
                () -> rekey(vault, OLD, NEW, null, null, false));
        assertTrue(failed.getMessage().contains("opens nothing"), failed.getMessage());
        assertTrue(failed.getMessage().contains("stopped half-way"), failed.getMessage());
        vault.rekeyChunkHookForTest(n -> { });
        assertArrayEquals(file, fileBytes(), "the transaction was rolled back: the file is byte for byte as before");
        assertEquals(generation, vault.generationForTest());
        assertEquals(before, contents(vault), "the vault in memory works on with the former keys");
        vault.add(new EntryDraft("still.writable", "", "", ""), PasswordPolicy.DEFAULT);
        vault.lockVault();

        SqliteVault reopened = vault();
        try (Secret fresh = master(NEW)) {
            assertThrows(WrongMasterException.class, () -> reopened.unlockVault(fresh));
        }
        try (Secret old = master(OLD)) {
            reopened.unlockVault(old);
        }
        Contents after = contents(reopened);
        assertEquals(before.attachments(), after.attachments());
        assertTrue(after.passwords().keySet().containsAll(before.passwords().keySet()));
        // and a re-key afterwards goes through
        rekey(reopened, OLD, NEW, null, null, false);
    }

    @Test
    void theRotationListIsCheckedOffThenTheOldPasswordsAreForgotten() throws Exception {
        SqliteVault vault = created();
        fill(vault);
        Entry github = vault.entries().stream().filter(e -> e.draft().site().equals("github.com")).findFirst().orElseThrow();
        String githubPassword = text(vault.password(github.id()));
        long githubRev = vault.entryV2ForTest(github.id()).rev();
        assertTrue(vault.rotation().isEmpty(), "no re-key yet");
        assertThrows(RefusedException.class, () -> forget(vault, OLD));
        int all = vault.entries().size() + vault.trash().size();

        RekeyOutcome outcome;
        try (Secret old = master(OLD); Secret fresh = master(NEW)) {
            ReEntry.Master reEntry = new ReEntry.Master(old, null);
            try (RecoveryCodeOffer offer = vault.offerRekey(reEntry, fresh, null, false)) {
                outcome = vault.rekey(reEntry, fresh, null, false, TestVaults.confirm(offer));
            }
        }
        assertEquals(all, outcome.open(), "every entry of the vault is on the list, the trash included");
        RotationList list = vault.rotation().orElseThrow();
        assertEquals(outcome.since(), list.since());
        assertEquals(all, list.items().size());
        assertEquals(githubRev, vault.entryV2ForTest(github.id()).rev(), "the re-key changed no rev");
        assertTrue(list.items().stream().anyMatch(RotationList.Item::trashed));
        assertEquals(List.of("cli.example", "github.com", "old.example", "Security answers", "shop.example", "Visa"),
                list.items().stream().map(RotationList.Item::title).toList(), "sorted by title");

        // an entry added after the re-key is not on the list
        vault.add(new EntryDraft("after.example", "", "", ""), PasswordPolicy.DEFAULT);
        assertEquals(all, vault.rotation().orElseThrow().items().size());

        // rotate in the vault first: the entry stays open (rotated), the old password one click away
        vault.rotate(github.id(), PasswordPolicy.DEFAULT);
        RotationList.Item item = item(vault, github.id());
        assertTrue(item.rotated() && item.generated() && item.password());
        assertEquals(githubPassword, text(vault.previousPassword(github.id(), 0)));
        assertThrows(RefusedException.class, () -> forget(vault, NEW), "entries are still open");

        // "Changed at the site" checks it off (rev + 1)
        long rev = vault.entryV2ForTest(github.id()).rev();
        vault.rotationDone(github.id());
        assertEquals(rev + 1, vault.entryV2ForTest(github.id()).rev());
        assertTrue(vault.rotation().orElseThrow().items().stream().noneMatch(i -> i.id().equals(github.id())));
        vault.rotationDone(github.id()); // twice: nothing happens
        assertEquals(rev + 1, vault.entryV2ForTest(github.id()).rev());

        for (RotationList.Item open : vault.rotation().orElseThrow().items()) {
            vault.rotationDone(open.id());
        }
        assertTrue(vault.rotation().orElseThrow().items().isEmpty());
        int keyring = vault.keyringSizeForTest();
        assertTrue(keyring >= 2, "the former data key and the imported token's key");

        try (Secret wrong = master("not the master")) {
            assertThrows(WrongMasterException.class, () -> vault.forgetBeforeRekey(new ReEntry.Master(wrong, null)),
                    "the forget step needs the master, like an export");
        }
        assertTrue(vault.rotation().isPresent());
        ForgetOutcome forgotten = forget(vault, NEW);
        assertTrue(vault.rotation().isEmpty(), "the list is closed");
        assertTrue(forgotten.previousRemoved() >= 3, "github: two previous, shop: one");
        assertTrue(vault.entryV2ForTest(github.id()).history().isEmpty());
        assertNull(RotationDone.at(vault.entryV2ForTest(github.id())), "the check marks go with the list");
        // shop (stored), cli (imported) and old.example (trashed, generated) still use a password from before
        assertEquals(3, forgotten.stillOld());
        assertEquals(2, forgotten.keysKept(), "the former key (old.example) and the imported token's key stay");
        assertEquals(forgotten.keysKept(), vault.keyringSizeForTest());

        // once nothing needs the former key, it leaves the keyring with its last token
        Entry trashed = vault.trash().getFirst();
        vault.delete(trashed.id());
        assertEquals(1, vault.keyringSizeForTest(), "only the imported token's key is left");
        vault.lockVault();
        SqliteVault reopened = vault();
        try (Secret fresh = master(NEW)) {
            reopened.unlockVault(fresh);
        }
        assertTrue(reopened.rotation().isEmpty());
    }

    private static ForgetOutcome forget(SqliteVault vault, String master) throws Exception {
        try (Secret secret = master(master)) {
            return vault.forgetBeforeRekey(new ReEntry.Master(secret, null));
        }
    }

    @Test
    void everyEntryIsOnTheListWhateverTheClocksOfItsWriters() throws Exception {
        SqliteVault vault = created();
        Entry ahead = vault.add(new EntryDraft("ahead.example", "", "", ""), PasswordPolicy.DEFAULT);
        vault.add(new EntryDraft("normal.example", "", "", ""), PasswordPolicy.DEFAULT);
        // a device whose clock ran a day ahead wrote the entry, and a check mark of an earlier rotation
        java.time.Instant future = java.time.Instant.now().plus(java.time.Duration.ofDays(1));
        vault.rewriteEntryForTest(ahead.id(), v2 -> RotationDone.marked(new EntryV2(v2.kind(), v2.title(), v2.username(),
                v2.urls(), v2.token(), v2.secret(), v2.history(), v2.notes(), v2.fields(), v2.attachments(), v2.tags(),
                v2.favorite(), v2.expires(), v2.reprompt(), v2.trashed(), v2.rev(), future, v2.updated(), v2.ext(),
                v2.crit()), future.plusSeconds(60)));
        RekeyOutcome outcome;
        try (Secret old = master(OLD); Secret fresh = master(NEW)) {
            ReEntry.Master reEntry = new ReEntry.Master(old, null);
            try (RecoveryCodeOffer offer = vault.offerRekey(reEntry, fresh, null, false)) {
                outcome = vault.rekey(reEntry, fresh, null, false, TestVaults.confirm(offer));
            }
        }
        assertEquals(2, outcome.open(), "both entries, the one from the future and its old check mark included");
        assertTrue(outcome.since().isAfter(future.plusSeconds(60)));
        assertEquals(2, vault.rotation().orElseThrow().items().size());
        vault.rotationDone(ahead.id()); // checked off with this clock: still counts for this re-key
        assertEquals(1, vault.rotation().orElseThrow().items().size());
    }

    @Test
    void theReKeyMustBringWhatItsCodeWasOfferedFor() throws Exception {
        SqliteVault vault = created();
        long generation = vault.generationForTest();
        try (Secret old = master(OLD); Secret fresh = master(NEW); Secret other = master("another new master passphrase");
             KeyFile keyFile = KeyFile.generate(RANDOM)) {
            ReEntry.Master reEntry = new ReEntry.Master(old, null);
            try (RecoveryCodeOffer offer = vault.offerRekey(reEntry, fresh, null, false)) {
                RefusedException master = assertThrows(RefusedException.class,
                        () -> vault.rekey(reEntry, other, null, false, TestVaults.confirm(offer)));
                assertEquals(Code.REKEY_OFFER_MISMATCH, master.code());
                assertThrows(RefusedException.class, () -> vault.rekey(reEntry, fresh, keyFile, false, TestVaults.confirm(offer)));
                assertThrows(RefusedException.class, () -> vault.rekey(reEntry, fresh, null, true, TestVaults.confirm(offer)));
                assertEquals(generation, vault.generationForTest());
                vault.rekey(reEntry, fresh, null, false, TestVaults.confirm(offer)); // the offered choice still goes through
            }
        }
    }

    private static RotationList.Item item(SqliteVault vault, UUID id) {
        return vault.rotation().orElseThrow().items().stream().filter(i -> i.id().equals(id)).findFirst().orElseThrow();
    }

    @Test
    void aSecondReKeyPutsEveryEntryBackOnTheListAndKeepsBothFormerKeys() throws Exception {
        SqliteVault vault = created();
        Entry entry = vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
        String password = text(vault.password(entry.id()));
        rekey(vault, OLD, NEW, null, null, false);
        vault.rotationDone(entry.id());
        assertTrue(vault.rotation().orElseThrow().items().isEmpty());
        rekey(vault, NEW, "a third master passphrase", null, null, false);
        assertEquals(1, vault.rotation().orElseThrow().items().size(), "checked off before the second re-key: open again");
        assertEquals(1, vault.keyringSizeForTest(), "only keys a token needs: the first former key");
        assertEquals(password, text(vault.password(entry.id())));
        vault.rotate(entry.id(), PasswordPolicy.DEFAULT);
        assertEquals(1, vault.keyringSizeForTest(), "the old token, now in the history, still needs the first former key");
        assertEquals(password, text(vault.previousPassword(entry.id(), 0)));
    }

    @Test
    void theNewMasterMustDifferAndOtherSlotsNeedConsent() throws Exception {
        SqliteVault vault = created();
        try (Secret old = master(OLD); Secret same = master(OLD)) {
            assertThrows(SameMasterException.class, () -> vault.offerRekey(new ReEntry.Master(old, null), same, null, false));
        }
        try (Secret wrong = master("not the master"); Secret fresh = master(NEW)) {
            assertThrows(WrongMasterException.class, () -> vault.offerRekey(new ReEntry.Master(wrong, null), fresh, null, false));
        }
        // a passkey and a device slot (written by a later version): removed only with consent
        Random random = new Random(7);
        byte[] salt = new byte[32];
        random.nextBytes(salt);
        vault.changeSlotsForTest(List.of(), List.of(
                vault.slotForTest(SlotKind.PASSKEY, new SlotParams.Passkey(Arrays.copyOf(salt, 16), salt).encode()),
                vault.slotForTest(SlotKind.DEVICE, new SlotParams.Device(1).encode())));
        try (Secret old = master(OLD); Secret fresh = master(NEW)) {
            RefusedException refused = assertThrows(RefusedException.class,
                    () -> vault.offerRekey(new ReEntry.Master(old, null), fresh, null, false));
            assertEquals(Code.REKEY_REMOVES_SLOTS, refused.code());
        }
        try (Secret old = master(OLD); Secret fresh = master(NEW)) {
            ReEntry.Master reEntry = new ReEntry.Master(old, null);
            try (RecoveryCodeOffer offer = vault.offerRekey(reEntry, fresh, null, true)) {
                RekeyOutcome outcome = vault.rekey(reEntry, fresh, null, true, TestVaults.confirm(offer));
                assertEquals(1, outcome.removedPasskeys());
                assertEquals(1, outcome.removedDevices());
            }
        }
        assertEquals(new SlotSummary(true, false, 0, true, 0, 0), vault.slots());
    }

    @Test
    void wrongGroupsOrAMissingOfferChangeNothing() throws Exception {
        SqliteVault vault = created();
        vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
        long generation = vault.generationForTest();
        try (Secret old = master(OLD); Secret fresh = master(NEW)) {
            ReEntry.Master reEntry = new ReEntry.Master(old, null);
            assertThrows(RecoveryCodeExpiredException.class, () -> vault.rekey(reEntry, fresh, null, false,
                    new RecoveryConfirmation.Groups("00000".toCharArray(), "00000".toCharArray())));
            try (RecoveryCodeOffer offer = vault.offerRekey(reEntry, fresh, null, false)) {
                assertThrows(RecoveryConfirmationException.class, () -> vault.rekey(reEntry, fresh, null, false,
                        new RecoveryConfirmation.Groups("ZZZZZ".toCharArray(), "ZZZZZ".toCharArray())));
                assertThrows(app.hatchlock.message.InvalidInputException.class, () -> vault.rekey(reEntry, fresh, null,
                        false, new RecoveryConfirmation.Printed()), "a re-key's code is always confirmed by typing");
            }
        }
        assertEquals(generation, vault.generationForTest());
    }

    @Test
    void theKeyFileIsKeptOrReplacedAsChosen() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM); KeyFile other = KeyFile.generate(RANDOM)) {
            SqliteVault vault = vault();
            try (Secret master = master(OLD)) {
                TestVaults.create(vault, master, keyFile);
            }
            rekey(vault, OLD, NEW, keyFile, other, false);
            vault.lockVault();
            SqliteVault reopened = vault();
            try (Secret fresh = master(NEW)) {
                assertThrows(WrongKeyFileException.class, () -> reopened.unlockVault(fresh, keyFile));
                reopened.unlockVault(fresh, other);
            }
        }
    }

    @Test
    void aFullKeyringRefusesTheReKeyBeforeAnythingIsAsked() throws Exception {
        SqliteVault vault = created();
        vault.add(new EntryDraft("own.example", "", "", ""), PasswordPolicy.DEFAULT);
        rekey(vault, OLD, NEW, null, null, false); // the first former key
        // imports fill the keyring up to 159 keys, the former key included: one place stays free
        PasswordManager manager = new PasswordManager(kdf, RANDOM);
        try (Secret master = master(NEW)) {
            for (int i = 0; vault.keyringSizeForTest() < Keyring.MAX_IMPORTED_KEYS; i++) {
                Token token = manager.generate(master, PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 1).getFirst().token();
                vault.importToken(new EntryDraft("import" + i + ".example", "", "", ""), token,
                        new ReEntry.Master(master, null));
            }
        }
        vault.add(new EntryDraft("second.example", "", "", ""), PasswordPolicy.DEFAULT); // a token of the current key
        rekey(vault, NEW, "a third master passphrase", null, null, false); // the free place takes the second former key
        assertEquals(Keyring.MAX_KEYS, vault.keyringSizeForTest());
        vault.add(new EntryDraft("third.example", "", "", ""), PasswordPolicy.DEFAULT);
        long generation = vault.generationForTest();
        try (Secret current = master("a third master passphrase"); Secret fresh = master("a fourth master passphrase")) {
            RefusedException refused = assertThrows(RefusedException.class,
                    () -> vault.offerRekey(new ReEntry.Master(current, null), fresh, null, false));
            assertEquals(Code.REKEY_KEYRING_FULL, refused.code());
        }
        assertEquals(generation, vault.generationForTest());
    }

    @Test
    void tooLittleMemoryRefusesTheReKeyAndANewUnlockNumberEndsTheBridgeSessions() throws Exception {
        SqliteVault vault = created();
        fill(vault);
        long generation = vault.generationForTest();
        long serial = vault.unlockSerial();
        try {
            HeapCheck.setForTest(() -> 900L << 20, () -> 1L << 30);
            assertThrows(HeapCheck.Refused.class, () -> rekey(vault, OLD, NEW, null, null, false));
        } finally {
            HeapCheck.resetForTest();
        }
        assertEquals(generation, vault.generationForTest(), "nothing was written");
        assertEquals(serial, vault.unlockSerial());
        rekey(vault, OLD, NEW, null, null, false);
        assertNotEquals(serial, vault.unlockSerial(), "the bridge ends every session opened under the former key");
        assertNotEquals(0, vault.unlockSerial(), "still unlocked");
    }

    @Test
    void aReadOnlyVaultIsNotReKeyed() throws Exception {
        SqliteVault vault = created();
        vault.lockVault();
        Path trash = dir.resolve(".trash");
        Files.createDirectories(trash);
        Path copy = trash.resolve("vault.db"); // a file in .trash/ opens read-only
        Files.copy(file(), copy);
        SqliteVault readOnly = SqliteVault.open(copy, kdf, RANDOM);
        try (Secret old = master(OLD); Secret fresh = master(NEW)) {
            readOnly.unlockVault(old);
            assertThrows(VaultReadOnlyException.class, () -> readOnly.offerRekey(new ReEntry.Master(old, null), fresh, null, false));
        } finally {
            readOnly.close();
        }
    }

    private static final java.time.Instant LAST = java.time.Instant.parse("9999-12-31T23:59:59.999999999Z");

    private static EntryV2 created(EntryV2 v2, java.time.Instant at) {
        return new EntryV2(v2.kind(), v2.title(), v2.username(), v2.urls(), v2.token(), v2.secret(), v2.history(), v2.notes(),
                v2.fields(), v2.attachments(), v2.tags(), v2.favorite(), v2.expires(), v2.reprompt(), v2.trashed(), v2.rev(),
                at, v2.updated(), v2.ext(), v2.crit());
    }

    /** Locked and opened from the file with this master. */
    private SqliteVault reopened(SqliteVault vault, String passphrase) throws Exception {
        vault.lockVault();
        SqliteVault again = vault();
        try (Secret master = master(passphrase)) {
            again.unlockVault(master);
        }
        return again;
    }

    /** The latest time that the format can hold, which a file of another computer may carry: no list begins after it. */
    @Test
    void anEntryFromTheEndOfTimeLeavesAVaultThatOpens() throws Exception {
        SqliteVault vault = created();
        Entry odd = vault.add(new EntryDraft("odd.example", "", "", ""), PasswordPolicy.DEFAULT);
        Entry normal = vault.add(new EntryDraft("normal.example", "", "", ""), PasswordPolicy.DEFAULT);
        vault.rewriteEntryForTest(odd.id(), v2 -> created(v2, LAST));
        rekey(vault, OLD, NEW, null, null, false);
        vault = reopened(vault, NEW);
        assertEquals(LAST, vault.rotation().orElseThrow().since());
        assertEquals(2, vault.rotation().orElseThrow().items().size());
        vault.rotationDone(odd.id());
        assertEquals(List.of(normal.id()), vault.rotation().orElseThrow().items().stream().map(RotationList.Item::id).toList());

        // the limit of docs/vault-format-7.md 16: what was checked off at that time stays so in the next re-key
        rekey(vault, NEW, "a third master passphrase", null, null, false);
        vault = reopened(vault, "a third master passphrase");
        assertEquals(List.of(normal.id()), vault.rotation().orElseThrow().items().stream().map(RotationList.Item::id).toList());
        vault.rotationDone(normal.id());
        forget(vault, "a third master passphrase");
        assertTrue(reopened(vault, "a third master passphrase").rotation().isEmpty());
    }

    @Test
    void aCheckMarkFromBeyondTheEndOfTimeCountsForNothing() throws Exception {
        SqliteVault vault = created();
        for (java.time.Instant at : List.of(LAST.plusNanos(1), java.time.Instant.MAX)) {
            Entry entry = vault.add(new EntryDraft("site.example", "", "", ""), PasswordPolicy.DEFAULT);
            vault.rewriteEntryForTest(entry.id(), v2 -> RotationDone.marked(v2, at));
        }
        rekey(vault, OLD, NEW, null, null, false);
        assertEquals(2, reopened(vault, NEW).rotation().orElseThrow().items().size());
    }

    /** The limit of docs/vault-format-7.md 16: no re-key can be later than this mark. */
    @Test
    void aCheckMarkAtTheEndOfTimeLeavesAVaultThatOpens() throws Exception {
        SqliteVault vault = created();
        Entry entry = vault.add(new EntryDraft("site.example", "", "", ""), PasswordPolicy.DEFAULT);
        vault.rewriteEntryForTest(entry.id(), v2 -> RotationDone.marked(v2, LAST));
        rekey(vault, OLD, NEW, null, null, false);
        RotationList list = reopened(vault, NEW).rotation().orElseThrow();
        assertEquals(LAST, list.since());
        assertEquals(List.of(), list.items());
    }

    /** The other devices would not have the new key. Without the sync, the same vault can be re-keyed. */
    @Test
    void aVaultThatSyncsIsNotRekeyed() throws Exception {
        SyncedDevices devices = new SyncedDevices(dir.resolve("devices"));
        String master = "a long master passphrase";
        try (SqliteVault syncing = devices.first("mac", "a.example")) {
            long generation = syncing.generationForTest();
            // before the re-entry is checked, so before any key derivation
            RefusedException refused = assertThrows(RefusedException.class,
                    () -> rekey(syncing, "a wrong master passphrase", NEW, null, null, false));
            assertEquals(Code.REKEY_WHILE_SYNCING, refused.code());
            assertEquals(generation, syncing.generationForTest());
        }
        java.nio.file.Path copy = java.nio.file.Files.copy(devices.file("mac"), dir.resolve("copy.db"));
        try (SqliteVault alone = SyncedDevices.open(copy)) {
            rekey(alone, master, NEW, null, null, false);
        }
    }

    @Test
    void aSyncSetUpAfterTheOfferStopsTheRekey() throws Exception {
        try (SqliteVault vault = SqliteVault.open(file(), new FastTestKdf(), RANDOM); // with a lock, so with an id
             Secret old = master(OLD); Secret fresh = master(NEW)) {
            TestVaults.create(vault, old);
            ReEntry.Master reEntry = new ReEntry.Master(old, null);
            try (RecoveryCodeOffer offer = vault.offerRekey(reEntry, fresh, null, false)) {
                vault.setUpSync(java.nio.file.Files.createDirectories(dir.resolve("cloud")), "family", "Mac");
                RefusedException refused = assertThrows(RefusedException.class,
                        () -> vault.rekey(reEntry, fresh, null, false, TestVaults.confirm(offer)));
                assertEquals(Code.REKEY_WHILE_SYNCING, refused.code());
            }
        }
    }

    /** Only the registry tells, since the configuration cannot be read; after the last device left it stops nothing. */
    @Test
    void onlyDevicesThatStillSyncStopARekey() throws Exception {
        SyncedDevices devices = new SyncedDevices(dir.resolve("devices"));
        java.nio.file.Path config;
        try (SqliteVault mac = devices.first("mac", "a.example")) {
            config = mac.syncConfigForTest();
            assertEquals(null, new SyncCycle(mac, java.time.InstantSource.system()).leave(mac.syncToken()).problem());
        }
        java.nio.file.Files.delete(config);
        java.nio.file.Files.createDirectories(config.resolve("in the way"));
        try (SqliteVault mac = SyncedDevices.open(devices.file("mac"))) {
            rekey(mac, "a long master passphrase", NEW, null, null, false);
        }
    }

    /** A folder in the place of the configuration: this computer has no id, and only the registry names the devices. */
    @Test
    void withoutALocalConfigurationTheRegistryDecides() throws Exception {
        SyncedDevices devices = new SyncedDevices(dir.resolve("devices"));
        String master = "a long master passphrase";
        devices.first("mac", "a.example").close();
        java.nio.file.Path alone = dir.resolve("alone.db");
        try (SqliteVault vault = SqliteVault.open(alone, new FastTestKdf(), SyncedDevices.RANDOM)) {
            TestVaults.create(vault, SyncedDevices.master());
        }
        for (java.nio.file.Path file : List.of(devices.file("mac"), alone)) {
            java.nio.file.Path config;
            try (VaultLock lock = VaultLock.acquire(file)) {
                config = lock.syncConfig();
            }
            java.nio.file.Files.deleteIfExists(config);
            java.nio.file.Files.createDirectories(config.resolve("in the way"));
        }
        try (SqliteVault syncing = SyncedDevices.open(devices.file("mac"))) {
            assertEquals(Code.REKEY_WHILE_SYNCING, assertThrows(RefusedException.class,
                    () -> rekey(syncing, master, NEW, null, null, false)).code());
        }
        try (SqliteVault vault = SyncedDevices.open(alone)) {
            rekey(vault, master, NEW, null, null, false);
        }
    }
}
