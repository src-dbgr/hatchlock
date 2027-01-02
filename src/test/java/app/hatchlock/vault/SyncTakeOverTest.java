package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.LocalMerge;
import app.hatchlock.token.Token;
import app.hatchlock.vault.CatchUpRefusedException.Reason;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static app.hatchlock.vault.SyncedDevices.RANDOM;
import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.draft;
import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.id;
import static app.hatchlock.vault.SyncedDevices.notes;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The mac re-keyed while the pc was away, and the pc takes that over (concept folder-sync 7.2, docs/sync-1.md 13.4). */
class SyncTakeOverTest extends HeldSlots {

    private static final String MASTER = "a long master passphrase";
    private static final String NEW = RekeyTest.NEW;

    private static void rekey(SqliteVault vault, String from, String to) throws Exception {
        RekeyTest.rekey(vault, from, to, null, null, false);
    }

    private void rekeyTheMac() throws Exception {
        rekey(mac, MASTER, NEW);
        devices.publish(mac);
    }

    private CatchUpPreview preview() throws Exception {
        return SyncCatchUp.preview(pc, null, secret(NEW), null, null);
    }

    private CatchUpOutcome take() throws Exception {
        return SyncCatchUp.take(pc, preview().shown(), secret(NEW), null, null);
    }

    private void reopenThePc(String master) throws Exception {
        pc.close();
        pc = SqliteVault.open(devices.file("pc"), new FastTestKdf(), RANDOM);
        pc.unlockVault(secret(master));
    }

    /** Real cycles, which pass over the files of a former epoch. */
    private void synced() {
        sync(pc, mac, pc, mac, pc);
    }

    static void sync(SqliteVault... vaults) {
        for (SqliteVault vault : vaults) {
            SyncCycle.Report report = new SyncCycle(vault, InstantSource.system()).run();
            assertEquals(null, report.problem(), report::toString);
        }
    }

    private static UUID add(SqliteVault vault, String site) {
        return vault.add(draft(site, "one"), PasswordPolicy.DEFAULT).id();
    }

    private static String password(SqliteVault vault, UUID id) {
        try (var password = vault.password(id)) {
            return new String(password.characters());
        }
    }

    private Path fileOf(String device) {
        return devices.exchange().resolve(ExchangeFolder.nameOf(device));
    }

    private static Set<UUID> rotation(SqliteVault vault) {
        return Set.copyOf(vault.rotation().orElseThrow().items().stream().map(RotationList.Item::id).toList());
    }

    private static JsonValue member(SqliteVault vault, String key) {
        return ((JsonValue.Obj) vault.stateForTest().json().get("sync")).get(key);
    }

    private static RefusedException refused(String problem, org.junit.jupiter.api.function.Executable call) {
        RefusedException e = assertThrows(RefusedException.class, call);
        assertEquals(Code.MERGE_REFUSED, e.code());
        assertEquals(problem, e.data().get("problem"));
        return e;
    }

    private void same() {
        assertEquals(mac.logicalEntriesForTest(), pc.logicalEntriesForTest());
        assertEquals(mac.tombstonesForTest(), pc.tombstonesForTest());
        assertEquals(mac.slotsForTest(), pc.slotsForTest());
    }

    // ---- what becomes of the vault

    @Test
    void theNewEpochDecidesAndOwnChangesAreAddedForReview() throws Exception {
        for (String site : List.of("same.example", "here.example", "there.example", "gone-here.example", "gone-there.example")) {
            add(mac, site);
        }
        everywhere();
        byte[] formerKey = pc.dataKeyForTest();
        edit(pc, "here.example", "by pc");
        pc.attach(id(pc, "here.example"), "here.bin", new byte[40_000]);
        edit(pc, "gone-there.example", "by pc");
        UUID added = add(pc, "new.example");
        pc.attach(added, "new.bin", "what only the pc has".getBytes(UTF_8));
        UUID stored = pc.addStored(draft("stored.example", ""), "typed by hand".toCharArray()).id();
        UUID deleted = id(pc, "gone-here.example");
        pc.delete(deleted);
        newRecoveryCode(pc, reEntry());
        pc.setBrowserAccess(!mac.browserAccess());
        String generated = password(pc, added);
        String old = password(pc, id(pc, "here.example"));
        edit(mac, "there.example", "by mac");
        mac.delete(id(mac, "gone-there.example"));
        rekeyTheMac();
        byte[] devicesThere = member(mac, "devices").canonical();
        assertEquals(SyncCycle.Problem.OTHER_KEY, new SyncCycle(pc, InstantSource.system()).run().problem());
        long serial = pc.unlockSerial();

        CatchUpOutcome outcome = take();

        assertEquals(Set.of(added, stored), Set.copyOf(outcome.added()));
        assertEquals(2, outcome.copies().size());
        assertEquals(List.of(deleted), outcome.deletedHere());
        assertEquals(2, outcome.droppedSlots().size());
        assertTrue(outcome.rotationList());
        assertEquals(List.of(), outcome.earlier());
        assertEquals(mac.slotsForTest(), pc.slotsForTest(), "byte for byte");
        assertEquals(mac.browserAccess(), pc.browserAccess());
        assertArrayEquals(devicesThere, member(pc, "devices").canonical());
        assertArrayEquals(member(mac, "removedSlots").canonical(), member(pc, "removedSlots").canonical());
        assertArrayEquals(member(mac, "epoch").canonical(), member(pc, "epoch").canonical());
        assertNotEquals(serial, pc.unlockSerial());
        assertEquals("[by pc, one]", notes(pc, "here.example"));
        assertEquals("[by mac]", notes(pc, "there.example"));
        assertEquals("[by pc]", notes(pc, "gone-there.example"));
        assertEquals("[one]", notes(pc, "gone-here.example"));
        for (UUID id : outcome.copies()) {
            assertEquals("rekey", LocalMerge.copyMark(pc.entryV2ForTest(id).ext()).why());
        }
        for (int i = 0; i < 2; i++) {
            assertEquals(generated, password(pc, added));
            assertEquals("typed by hand", password(pc, stored));
            UUID copy = outcome.copies().stream().filter(id -> !pc.attachments(id).isEmpty()).findFirst().orElseThrow();
            assertEquals(old, password(pc, copy));
            assertArrayEquals(new byte[40_000], pc.attachment(copy, pc.attachments(copy).getFirst().id()));
            assertEquals("what only the pc has", new String(pc.attachment(added, pc.attachments(added).getFirst().id()), UTF_8));
            Set<UUID> open = rotation(pc);
            assertTrue(open.containsAll(outcome.added()) && open.containsAll(outcome.copies()));
            reopenThePc(NEW); // once more as an unlock finds it
        }
        opensNothing(formerKey);
        pc.close();
        pc = SqliteVault.open(devices.file("pc"), new FastTestKdf(), RANDOM);
        assertThrows(WrongMasterException.class, () -> pc.unlockVault(secret(MASTER)));
        pc.unlockVault(secret(NEW));

        assertEquals(null, new SyncCycle(pc, InstantSource.system()).run().problem(), "the pause is over");
        synced();
        same();
        edit(pc, "new.example", "later");
        edit(mac, "stored.example", "later too");
        synced();
        same();
        assertEquals("[later]", notes(mac, "new.example"));
        assertEquals("[later too]", notes(pc, "stored.example"));
        assertEquals(generated, password(mac, added));
    }

    /** No record of the file opens with the former key, and every one of them with the new one. */
    private void opensNothing(byte[] formerKey) throws Exception {
        try (Secret former = SqliteVault.recordKeyOf(Secret.wrap(formerKey));
             Secret now = SqliteVault.recordKeyOf(Secret.wrap(pc.dataKeyForTest()));
             Connection connection = DriverManager.getConnection("jdbc:sqlite:" + devices.file("pc"));
             Statement select = connection.createStatement()) {
            int checked = 0;
            for (String table : List.of("entries", "tombstones")) {
                try (ResultSet row = select.executeQuery("SELECT id, record FROM " + table)) {
                    while (row.next()) {
                        byte[] aad = table.equals("entries") ? row.getString(1).getBytes(UTF_8) : Tombstone.aad(row.getString(1));
                        byte[] record = row.getBytes(2);
                        RecordCipher.open(now, aad, record);
                        assertThrows(RecordCipher.InvalidRecordException.class, () -> RecordCipher.open(former, aad, record));
                        checked++;
                    }
                }
            }
            assertTrue(checked > 5);
            try (ResultSet row = select.executeQuery("SELECT keyring_record, state_record, manifest_record FROM vault")) {
                row.next();
                byte[][] records = {row.getBytes(1), row.getBytes(2), row.getBytes(3)};
                assertThrows(VaultCorruptedException.class, () -> Keyring.open(former, records[0]));
                assertThrows(RecordCipher.InvalidRecordException.class, () -> RecordCipher.open(former, VaultState.AAD, records[1]));
                assertThrows(RecordCipher.InvalidRecordException.class, () -> RecordCipher.open(former, Manifest.AAD, records[2]));
            }
        }
    }

    /** What the former epoch says of its versions proves nothing: whoever has the former key can claim any edit. */
    @Test
    void aFormerVersionNeverWins() throws Exception {
        pc.rewriteEntryForTest(id(pc, "a.example"), v2 -> v2.withExt(JsonValue.parse(("{\"sync\":{\"vv\":{\"" + device(mac) + "\":99,\""
                + device(pc) + "\":9},\"base\":[\"aaaaaaaaaaaaaaaa\"],\"rev\":" + (v2.rev() + 1) + "}}").getBytes(UTF_8), 8)));
        pc.rewriteEntryForTest(id(pc, "a.example"), v2 -> LoginView.withDraft(v2, draft("a.example", "forged"), java.time.Instant.now()));
        rekeyTheMac();
        UUID main = id(mac, "a.example");
        CatchUpOutcome outcome = take();
        assertEquals(1, outcome.copies().size());
        assertEquals("one", pc.details(main).notes());
        synced();
        assertEquals("one", mac.details(main).notes());
        same();
    }

    /** The other computer has closed its list: the former key comes back for a password, and the outcome says what is missing. */
    @Test
    void aRotationListThatIsClosedAlready() throws Exception {
        rekey(mac, MASTER, NEW);
        for (RotationList.Item item : mac.rotation().orElseThrow().items()) {
            mac.rotate(item.id(), PasswordPolicy.DEFAULT);
            mac.rotationDone(item.id());
        }
        RekeyTest.forget(mac, NEW);
        assertEquals(0, mac.keyringSizeForTest());
        devices.publish(mac);
        UUID added = add(pc, "new.example");
        String password = password(pc, added);
        CatchUpOutcome outcome = take();
        assertFalse(outcome.rotationList());
        assertEquals(1, pc.keyringSizeForTest());
        assertEquals(password, password(pc, added));
    }

    @Test
    void withoutOwnTokensTheFormerKeyIsNotKept() throws Exception {
        rekey(mac, MASTER, NEW);
        for (RotationList.Item item : mac.rotation().orElseThrow().items()) {
            mac.rotate(item.id(), PasswordPolicy.DEFAULT);
            mac.rotationDone(item.id());
        }
        RekeyTest.forget(mac, NEW);
        devices.publish(mac);
        pc.addStored(draft("stored.example", ""), "typed by hand".toCharArray());
        take();
        assertEquals(0, pc.keyringSizeForTest());
    }

    // ---- this computer's id

    @Test
    void theIdStaysOnlyWithoutOwnEdits() throws Exception {
        rekeyTheMac();
        String before = device(pc);
        take();
        assertEquals(before, device(pc));
        reopenThePc(NEW);
        assertEquals(before, device(pc));
        synced();
        same();

        edit(pc, "a.example", "not published");
        rekey(mac, NEW, "the third one");
        devices.publish(mac);
        SyncCatchUp.take(pc, SyncCatchUp.preview(pc, null, secret("the third one"), null, null).shown(), secret("the third one"), null, null);
        String after = device(pc);
        assertNotEquals(before, after, "its counter stands for the edit that is a copy now");
        assertFalse(LocalMerge.isRemoved(pc.stateForTest().json(), before));
        reopenThePc("the third one");
        assertEquals(after, device(pc));
        edit(pc, "a.example", "again");
        synced();
        same();
    }

    private Map<Path, byte[]> filesOfThePc() throws Exception {
        Path config = pc.syncConfigForTest();
        Map<Path, byte[]> files = new java.util.HashMap<>();
        for (Path file : List.of(devices.file("pc"), config, Path.of(config.toString().replace(".json", ".hw")),
                DeviceIdentity.indexFile(config))) {
            files.put(file, Files.readAllBytes(file));
        }
        return files;
    }

    /** The whole computer as it was, with the local files that should not be in a backup. */
    private void restore(Map<Path, byte[]> files, String master) throws Exception {
        pc.close();
        for (Map.Entry<Path, byte[]> file : files.entrySet()) {
            Files.write(file.getKey(), file.getValue());
        }
        reopenThePc(master);
    }

    /** Removing an id drops what its file holds: it is only named if that is known to be nothing new. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theFormerIdIsNamedIfItsFileCouldBeRead(boolean readable) throws Exception {
        rekeyTheMac();
        String id = device(pc);
        edit(pc, "a.example", "only here");
        devices.publish(pc);
        if (!readable) {
            Files.write(fileOf(id), java.util.Arrays.copyOf(Files.readAllBytes(fileOf(id)), 20));
        }
        CatchUpOutcome outcome = SyncCatchUp.take(pc, SyncCatchUp.preview(pc, ExchangeFolder.nameOf(device(mac)), secret(NEW), null, null).shown(),
                secret(NEW), null, null);
        assertNotEquals(id, device(pc));
        assertEquals(readable ? id : null, outcome.formerId());
    }

    /** Its own file of the new epoch is there as well, and may be the one that is taken over. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aComputerRestoredToBeforeItTookOver(boolean fromItsOwn) throws Exception {
        rekeyTheMac();
        Map<Path, byte[]> backup = filesOfThePc();
        String id = device(pc);
        take();
        edit(pc, "a.example", "before the restore");
        devices.publish(pc); // nobody has merged it yet
        restore(backup, MASTER);
        assertEquals(id, device(pc));
        CatchUpPreview.Shown shown = SyncCatchUp.preview(pc, ExchangeFolder.nameOf(fromItsOwn ? id : device(mac)), secret(NEW), null, null)
                .shown();
        assertEquals(fromItsOwn ? id : device(mac), shown.deviceId());
        assertNull(SyncCatchUp.take(pc, shown, secret(NEW), null, null).formerId(), "its file holds an edit: nobody may remove that id");
        assertEquals(fromItsOwn ? "[before the restore]" : "[one]", notes(pc, "a.example"));
        assertNotEquals(id, device(pc), "a file of the new epoch has this id");
        edit(pc, "a.example", "after the restore");
        edit(pc, "a.example", "after the restore, twice");
        synced();
        same();
        assertEquals(fromItsOwn ? "[after the restore, twice]" : "[after the restore, twice, before the restore]", notes(mac, "a.example"));
    }

    @Test
    void theOtherComputerHasSeenTheIdInTheNewEpoch() throws Exception {
        rekeyTheMac();
        Map<Path, byte[]> backup = filesOfThePc();
        String id = device(pc);
        take();
        devices.publish(pc);
        devices.cycle(mac);
        Files.delete(fileOf(id));
        restore(backup, MASTER);
        take();
        assertNotEquals(id, device(pc));
        edit(pc, "a.example", "later");
        synced();
        same();
    }

    /** Nothing of the former epoch is read, but the user learns that something is left out. */
    @Test
    void ownChangesThatTheVaultDoesNotHoldAreNamed() throws Exception {
        Map<Path, byte[]> backup = filesOfThePc();
        String id = device(pc);
        edit(pc, "a.example", "lost with the disk");
        devices.publish(pc);
        restore(backup, MASTER);
        rekeyTheMac();
        List<String> files = List.of(ExchangeFolder.nameOf(id));
        assertEquals(files, preview().earlier());
        assertEquals(files, take().earlier());
        assertTrue(Files.exists(fileOf(id)));
    }

    @Test
    void theSameForAnEarlierId() throws Exception {
        byte[] backup = Files.readAllBytes(devices.file("pc"));
        String id = device(pc);
        edit(pc, "a.example", "lost with the disk");
        devices.publish(pc);
        pc.close();
        Files.write(devices.file("pc"), backup);
        reopenThePc(MASTER);
        edit(pc, "a.example", "here");
        assertNotEquals(id, device(pc));
        rekeyTheMac();
        assertEquals(List.of(ExchangeFolder.nameOf(id)), preview().earlier());
    }

    @Test
    void aComputerThatWasRemovedThereStaysRemoved() throws Exception {
        edit(pc, "a.example", "by pc");
        rekey(mac, MASTER, NEW);
        mac.removeDevice(new ReEntry.Master(secret(NEW), null), device(pc));
        devices.publish(mac);
        String before = device(pc);
        CatchUpOutcome outcome = take();
        assertEquals(1, outcome.copies().size());
        assertNotEquals(before, device(pc));
        assertEquals(SyncCycle.Problem.REMOVED, new SyncCycle(pc, InstantSource.system()).run().problem());
        reopenThePc(NEW);
        assertEquals(SyncCycle.Problem.REMOVED, new SyncCycle(pc, InstantSource.system()).run().problem());
    }

    // ---- what is refused; nothing changes

    private void unchanged(org.junit.jupiter.api.function.Executable call) throws Throwable {
        byte[] before = Files.readAllBytes(devices.file("pc"));
        String id = device(pc);
        call.execute();
        assertArrayEquals(before, Files.readAllBytes(devices.file("pc")));
        assertEquals(id, device(pc));
        add(pc, "still works.example");
        reopenThePc(MASTER);
    }

    @Test
    void anotherSnapshotThanTheOneThatWasShown() throws Throwable {
        rekeyTheMac();
        CatchUpPreview.Shown shown = preview().shown();
        add(mac, "one more.example");
        devices.publish(mac);
        unchanged(() -> assertEquals(Reason.ANOTHER_SNAPSHOT, assertThrows(CatchUpRefusedException.class,
                () -> SyncCatchUp.take(pc, shown, secret(NEW), null, null)).reason()));
        take();
    }

    /** The same content under another name is the same. */
    @Test
    void theFileWasRenamed() throws Exception {
        rekeyTheMac();
        CatchUpPreview.Shown shown = preview().shown();
        Files.move(fileOf(device(mac)), devices.exchange().resolve("zz.hlsync"));
        SyncCatchUp.take(pc, shown, secret(NEW), null, null);
        assertEquals(mac.slotsForTest(), pc.slotsForTest());
    }

    /** Whoever had the former key gave the pc an entry with the id of a secret that the mac has. */
    @Test
    void anEntryWithARecordOfAnotherBecomesACopy() throws Exception {
        UUID there = mac.addStored(draft("stored.example", ""), "typed by hand".toCharArray()).id();
        UUID secretId = mac.secretIdsForTest(there).getFirst();
        pc.insertRawEntryForTest(EntryV2Codec.encode(mac.entryV2ForTest(there)), Map.of(secretId, "x".getBytes(UTF_8)));
        rekeyTheMac();
        CatchUpOutcome outcome = take();
        assertEquals(List.of(), outcome.added());
        assertEquals("x", password(pc, outcome.copies().getFirst()));
        assertEquals("typed by hand", password(pc, there));
    }

    /** The mac was given other values under the ids of the pc's secrets: the pc's passwords are neither replaced nor lost. */
    @Test
    void anotherValueUnderTheSameId() throws Exception {
        UUID id = pc.addStored(draft("stored.example", ""), "typed by hand".toCharArray()).id();
        UUID other = pc.addStored(draft("other.example", ""), "before".toCharArray()).id();
        everywhere();
        mac.replaceSecretForTest(mac.secretIdsForTest(id).getFirst(), "forged".getBytes(UTF_8)); // the same JSON
        pc.setStoredPassword(other, "changed here".toCharArray());
        UUID changed = pc.entryV2ForTest(other).secret();
        plant(mac, pc.entryV2ForTest(id), changed);
        rekeyTheMac();
        CatchUpOutcome outcome = take();
        assertEquals(Set.of("typed by hand", "changed here"),
                Set.copyOf(outcome.copies().stream().map(copy -> password(pc, copy)).toList()));
        assertEquals("forged", password(pc, id));
    }

    /** The vault gets an entry like this one whose password is another one, under this id. */
    private static void plant(SqliteVault vault, EntryV2 like, UUID secretId) {
        String json = new String(EntryV2Codec.encode(like), UTF_8).replace(like.secret().toString(), secretId.toString());
        vault.insertRawEntryForTest(json.getBytes(UTF_8), Map.of(secretId, "forged".getBytes(UTF_8)));
    }

    /** Whoever had the former key has the sync id, and computed from it what the ids of a copy are in an ordinary merge. */
    @Test
    void theIdsOfACopyCannotBeTakenBefore() throws Exception {
        UUID id = pc.addStored(draft("stored.example", ""), "typed by hand".toCharArray()).id();
        everywhere();
        pc.setStoredPassword(id, "changed here".toCharArray());
        byte[] kSync = java.util.HexFormat.of().parseHex(LocalMerge.syncId(pc.stateForTest().json()));
        EntryV2 mine = pc.entryV2ForTest(id);
        String copy = LocalMerge.derivedId(kSync, "copy", id.toString(), LocalMerge.contentHash(SqliteVault.entryJson(mine)));
        UUID taken = UUID.fromString(LocalMerge.derivedId(kSync, "copy-secret", copy, mine.secret().toString()));
        plant(mac, mac.entryV2ForTest(id), taken);
        plant(pc, mac.entryV2ForTest(id), taken);
        rekeyTheMac();
        CatchUpOutcome outcome = take();
        assertEquals(List.of("changed here", "forged"), outcome.copies().stream().map(one -> password(pc, one)).sorted().toList());
        synced();
        same();
    }

    /** Readers take more than writers write, and a catch-up adds to an entry. */
    @Test
    void anEntryThatIsFullAlready() throws Throwable {
        UUID note = add(pc, "full.example");
        pc.rewriteEntryForTest(note, v2 -> v2.withExt(JsonValue.parse(("{\"later\":\"" + "x".repeat(15_800)
                + "\"}").getBytes(UTF_8), 8)));
        rekeyTheMac();
        unchanged(() -> assertEquals("full.example", refused("too-large", this::take).data().get("title")));
        pc.delete(note);
        take();
    }

    @Test
    void noPlaceForAnotherKey() throws Throwable {
        for (int i = 0; i < Keyring.MAX_KEYS - 1; i++) {
            byte[] salt = new byte[Token.SALT_LENGTH];
            salt[0] = (byte) i;
            salt[1] = 1;
            mac.importToken(draft("token " + i, ""), token(salt), new ReEntry.Master(secret(MASTER), null));
        }
        UUID one = pc.importToken(draft("one more.example", ""), token(new byte[Token.SALT_LENGTH]), new ReEntry.Master(secret(MASTER), null)).id();
        rekeyTheMac();
        unchanged(() -> assertEquals("one more.example", refused("keyring-full", this::take).data().get("title")));
        pc.delete(one);
        take();
    }

    @Test
    void aKeyThatIsAnotherOneThere() throws Throwable {
        byte[] salt = new byte[Token.SALT_LENGTH];
        salt[0] = 1;
        byte[] other = new byte[Token.SALT_LENGTH];
        other[0] = 2;
        UUID fine = pc.importToken(draft("fine.example", ""), token(other), new ReEntry.Master(secret(MASTER), null)).id();
        String password = password(pc, fine);
        UUID bad = pc.importToken(draft("bad.example", ""), token(salt), new ReEntry.Master(secret(MASTER), null)).id();
        mac.setMaster(reEntry(), secret("another one"), null);
        mac.importToken(draft("theirs.example", ""), token(salt), new ReEntry.Master(secret("another one"), null));
        rekey(mac, "another one", NEW);
        devices.publish(mac);
        unchanged(() -> assertEquals("bad.example", refused("keyring-conflict", this::take).data().get("title")));
        pc.moveToTrash(bad);
        refused("keyring-conflict", this::take);
        pc.delete(bad);
        take();
        assertEquals(password, password(pc, fine));
    }

    private static Token token(byte[] salt) {
        return new Token(KdfParameters.MINIMUM, salt, new byte[Token.SEED_LENGTH], PasswordPolicy.DEFAULT);
    }

    @Test
    void moreAttachmentsThanAVaultHolds() throws Throwable {
        for (SqliteVault vault : List.of(mac, pc)) {
            for (int i = 0; i < 2; i++) {
                UUID id = add(vault, "files " + i);
                for (int n = 0; n < 9; n++) {
                    vault.attach(id, n + ".bin", new byte[1 << 20]);
                }
            }
        }
        rekeyTheMac();
        unchanged(() -> refused("attachment-limit", this::take));
    }

    @Test
    void anErrorBeforeTheCommit() throws Throwable {
        edit(pc, "a.example", "by pc");
        rekeyTheMac();
        pc.takeOverHooksForTest(n -> {
        }, step -> {
            if (step.equals("verified")) {
                throw new IllegalStateException("no power");
            }
        });
        unchanged(() -> assertThrows(IllegalStateException.class, this::take));
        take();
        synced();
        same();
    }

    @Test
    void aLockThatIsAnnounced() throws Throwable {
        rekeyTheMac();
        CatchUpPreview.Shown shown = preview().shown();
        List<String> read = new ArrayList<>();
        unchanged(() -> assertEquals(Code.VAULT_STATE, assertThrows(RefusedException.class, () -> SyncCatchUp.take(pc, shown,
                secret(NEW), null, null, name -> {
                    read.add(name);
                    pc.announceLock();
                })).code()));
        assertEquals(1, read.size());
    }

    /** Later on, when the files are read and everything was checked. */
    @Test
    void aLockThatIsAnnouncedRightBeforeTheWrite() throws Exception {
        rekeyTheMac();
        Files.write(devices.exchange().resolve("zz.hlsync"), TestVaults.unknown(Files.readAllBytes(fileOf(device(pc))), 1, 0));
        byte[] before = Files.readAllBytes(devices.file("pc"));
        List<String> steps = new ArrayList<>();
        pc.takeOverHooksForTest(n -> steps.add("row"), step -> {
            steps.add(step);
            pc.announceLock();
        });
        assertEquals(Code.VAULT_STATE, assertThrows(RefusedException.class, this::take).code());
        assertEquals(List.of("renewed"), steps);
        assertArrayEquals(before, Files.readAllBytes(devices.file("pc")));
    }

    @Test
    void aCycleWhileTheFileIsRead() throws Exception {
        edit(pc, "a.example", "by pc");
        rekeyTheMac();
        CatchUpPreview.Shown shown = preview().shown();
        SyncCycle cycle = new SyncCycle(pc, InstantSource.system());
        SyncCatchUp.take(pc, shown, secret(NEW), null, null, name -> assertEquals(SyncCycle.Problem.OTHER_KEY, cycle.run().problem()));
        assertEquals(null, cycle.run().problem());
        synced();
        same();
        assertEquals("[by pc, one]", notes(mac, "a.example"));
    }

    @Test
    void anotherProgramWroteTheVault() throws Exception {
        rekeyTheMac();
        CatchUpPreview.Shown shown = preview().shown();
        byte[] before = Files.readAllBytes(devices.file("pc"));
        assertThrows(VaultStorageException.class, () -> SyncCatchUp.take(pc, shown, secret(NEW), null, null, name -> {
            try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + devices.file("pc"));
                 Statement update = connection.createStatement()) {
                update.executeUpdate("UPDATE vault SET manifest_record = randomblob(length(manifest_record))");
            } catch (java.sql.SQLException e) {
                throw new AssertionError(e);
            }
        }));
        Files.write(devices.file("pc"), before, java.nio.file.StandardOpenOption.TRUNCATE_EXISTING);
        reopenThePc(MASTER);
    }

    // ---- after the commit

    /** The vault is taken over, whatever happens to the local files: the next unlock takes a new id. */
    @Test
    void theLocalFilesCannotBeWrittenAfterwards() throws Exception {
        edit(pc, "a.example", "by pc");
        rekeyTheMac();
        Path config = pc.syncConfigForTest();
        Path aside = config.resolveSibling("aside");
        pc.takeOverHooksForTest(n -> {
        }, step -> {
            if (step.equals("committed")) {
                try {
                    Files.move(config, aside, StandardCopyOption.REPLACE_EXISTING);
                    Files.createDirectories(config.resolve("in the way"));
                } catch (java.io.IOException e) {
                    throw new AssertionError(e);
                }
            }
        });
        String id = device(pc);
        assertEquals(1, take().copies().size());
        assertEquals("[by pc, one]", notes(pc, "a.example"));
        Files.delete(config.resolve("in the way"));
        Files.delete(config);
        Files.move(aside, config);
        reopenThePc(NEW);
        synced();
        assertNotEquals(id, device(pc));
        same();
    }

    @Test
    void anErrorAfterTheCommitLocksTheVaultAndSaysSo() throws Exception {
        edit(pc, "a.example", "by pc");
        rekeyTheMac();
        pc.syncEvents(new SqliteVault.SyncEvents() {
            @Override
            public void unlocked() {
            }

            @Override
            public void committed() {
            }

            @Override
            public void merged() {
                throw new IllegalStateException("unforeseen");
            }

            @Override
            public void slotChanges() {
            }

            @Override
            public void locked() {
            }
        });
        VaultStorageException e = assertThrows(TakenOverException.class, this::take);
        assertTrue(e.getMessage().contains("was taken over"), e.getMessage());
        assertEquals(VaultService.State.LOCKED, pc.state());
        reopenThePc(NEW);
        assertEquals("[by pc, one]", notes(pc, "a.example"));
        synced();
        same();
    }
}
