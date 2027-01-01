package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.PasswordManager;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.sync.Envelope;
import app.hatchlock.sync.ExchangeFolder.Pulled;
import app.hatchlock.sync.LocalMerge;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.token.Token;
import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.SnapshotsOutcome.Verdict;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.draft;
import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.id;
import static app.hatchlock.vault.SyncedDevices.notes;
import static app.hatchlock.vault.SyncedDevices.verdicts;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Files that must not be merged although their tag is right (concept folder-sync 3.3, 3.6 steps 4 to 7, 3.7, 6.2): each
 * is told apart, changes nothing, and does not keep the others out.
 */
class SnapshotMergeRefusalTest {

    @TempDir
    Path dir;
    private SyncedDevices devices;
    private SqliteVault mac;
    private SqliteVault pc;
    private SqliteVault tablet;

    /** Three devices; the pc's snapshot has an edit and an attachment that the mac lacks, the tablet's an edit. */
    @BeforeEach
    void threeDevices() throws Exception {
        devices = new SyncedDevices(dir);
        mac = devices.first("mac", "a.example", "b.example");
        pc = devices.join("pc", "mac");
        tablet = devices.join("tablet", "mac");
        mac.mergeSnapshots(List.of());
        edit(pc, "a.example", "by the pc");
        pc.attach(id(pc, "a.example"), "scan.pdf", new byte[40_000]);
        edit(tablet, "b.example", "by the tablet");
        devices.publish(pc);
        devices.publish(tablet);
    }

    @AfterEach
    void close() {
        mac.close();
        pc.close();
        tablet.close();
    }

    private Pulled pull(SqliteVault from) throws Exception {
        return devices.pull(mac, device(from) + ".hlsync");
    }

    // ------------------------------------------------------------------ crafted files with a valid tag

    /** The header of a crafted file: what the genuine one says unless it is changed. */
    private static final class Fields {
        private byte[] dev;
        private long seq;
        private byte[] ident;
        private Envelope.Unlock unlock;
    }

    @FunctionalInterface
    private interface Craft {
        void change(Path payload, Fields header) throws Exception;
    }

    /** The pc's snapshot with another payload or header under a right tag, as a holder of the vault's key can make it. */
    private Pulled crafted(Craft craft) throws Exception {
        Pulled genuine = pull(pc);
        Fields fields = new Fields();
        fields.dev = genuine.header().dev();
        fields.seq = genuine.header().seq();
        fields.ident = genuine.header().ident();
        fields.unlock = genuine.header().unlock();
        craft.change(genuine.payload(), fields);
        String name = "crafted " + System.nanoTime() + ".hlsync";
        Envelope.write(mac.snapshotKeyForTest(), fields.dev, fields.seq, fields.ident, fields.unlock, genuine.payload(),
                devices.exchange().resolve(name));
        return devices.pull(mac, name);
    }

    private static void sql(Path file, String sql) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
             Statement statement = connection.createStatement()) {
            statement.executeUpdate(sql);
        }
    }

    private static void poke(Path file, long at, int... bytes) throws Exception {
        ByteBuffer buffer = ByteBuffer.allocate(bytes.length);
        for (int b : bytes) {
            buffer.put((byte) b);
        }
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.WRITE)) {
            channel.write(buffer.flip(), at);
        }
    }

    /** Changes the payload as a program with the vault's key does; the header then names the new manifest. */
    private static void asAVault(Path payload, Fields header, java.util.function.Consumer<SqliteVault> change) throws Exception {
        try (SqliteVault vault = new SqliteVault(payload, new FastTestKdf(), SyncedDevices.RANDOM)) {
            vault.unlockVault(SyncedDevices.master());
            change.accept(vault);
        }
        header.ident = MessageDigest.getInstance("SHA-256")
                .digest(new VaultRepository(payload, true).manifestRecord().orElseThrow());
    }

    private static Craft state(java.util.function.UnaryOperator<String> change) {
        return (payload, header) -> asAVault(payload, header, vault -> {
            String before = new String(vault.stateForTest().json().canonical(), UTF_8);
            String after = change.apply(before);
            assertNotEquals(before, after);
            vault.rewriteStateForTest(VaultState.parse(after.getBytes(UTF_8)));
        });
    }

    /** Alone the file leaves the vault byte for byte as it was; beside a good one, only the good one is merged. */
    private void assertLeftOut(Verdict verdict, String reason, Pulled file) throws Exception {
        String before = NewerFormats.sha256(devices.file("mac"));
        SnapshotsOutcome alone = mac.mergeSnapshots(List.of(file));
        assertEquals(List.of(verdict), verdicts(alone), reason);
        assertEquals(reason, alone.files().getFirst().reason());
        assertFalse(alone.changed());
        assertEquals(before, NewerFormats.sha256(devices.file("mac")), reason);
        assertEquals("[one]", notes(mac, "a.example"));
    }

    @Test
    void aCraftedFileIsLeftOutForWhatIsWrongWithIt() throws Exception {
        assertLeftOut(Verdict.DAMAGED, "database", crafted((payload, header) -> poke(payload, 0, 'X')));
        assertLeftOut(Verdict.DAMAGED, "database", crafted((payload, header) -> poke(payload, 18, 2, 2)));
        assertLeftOut(Verdict.DAMAGED, "database", crafted((payload, header) -> poke(payload, 63, 6)));
        assertLeftOut(Verdict.NEWER_FORMAT, null, crafted((payload, header) -> poke(payload, 63, 8)));
        assertLeftOut(Verdict.DAMAGED, "database", crafted((payload, header) ->
                sql(payload, "CREATE TRIGGER t AFTER INSERT ON entries BEGIN DELETE FROM entries; END")));
        assertLeftOut(Verdict.DAMAGED, "vault", crafted((payload, header) ->
                sql(payload, "UPDATE entries SET record = zeroblob(length(record))")));
        assertLeftOut(Verdict.DAMAGED, "vault", crafted((payload, header) ->
                sql(payload, "DELETE FROM entries WHERE id = (SELECT min(id) FROM entries)")));
        assertLeftOut(Verdict.DAMAGED, "attachment", crafted((payload, header) -> {
            try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + payload);
                 Statement select = connection.createStatement();
                 ResultSet row = select.executeQuery("SELECT record FROM chunks ORDER BY id LIMIT 1");
                 PreparedStatement update = connection.prepareStatement(
                         "UPDATE chunks SET record = ? WHERE id = (SELECT min(id) FROM chunks)")) {
                assertTrue(row.next());
                byte[] record = row.getBytes(1);
                record[record.length - 1] ^= 1; // the manifest covers chunks by id only
                update.setBytes(1, record);
                assertEquals(1, update.executeUpdate());
            }
        }));
    }

    @Test
    void aFileWhosePayloadIsNotWhatItsHeaderSaysIsLeftOut() throws Exception {
        assertLeftOut(Verdict.DAMAGED, "ident", crafted((payload, header) -> header.ident = new byte[32]));
        assertLeftOut(Verdict.DAMAGED, "publisher", crafted((payload, header) -> header.seq = 9));
        assertLeftOut(Verdict.DAMAGED, "publisher", crafted((payload, header) -> header.dev = new byte[] {1, 2, 3, 4}));
        assertLeftOut(Verdict.DAMAGED, "unlock", crafted((payload, header) -> header.unlock = new Envelope.Unlock(
                header.unlock.tokenSalt(), header.unlock.m(), header.unlock.t(), header.unlock.p(), List.of())));
        assertLeftOut(Verdict.DAMAGED, "unlock", crafted((payload, header) -> header.unlock = new Envelope.Unlock(
                header.unlock.tokenSalt(), header.unlock.m(), header.unlock.t() + 1, header.unlock.p(), header.unlock.slots())));
        assertLeftOut(Verdict.DAMAGED, "other-vault", crafted(state(json ->
                json.replaceFirst("\"vault\":\"[0-9a-f]{64}\"", "\"vault\":\"" + "ab".repeat(32) + "\""))));
        assertLeftOut(Verdict.DAMAGED, "damaged-state", crafted(state(json -> json.replaceFirst("\"forgot\":null", "\"forgot\":1"))));
        String epoch = mac.liveStateForTest().epoch();
        assertLeftOut(Verdict.DAMAGED, "epoch", crafted(state(json ->
                json.replace("[\"" + epoch + "\"]", "[\"" + epoch + "\",\"00000000000000bb\"]"))));
        assertLeftOut(Verdict.DAMAGED, "epoch", crafted(state(json ->
                json.replace("\"epoch\":\"" + epoch, "\"epoch\":\"00000000000000bb"))));
    }

    @Test
    void theOthersAreMergedAllTheSame() throws Exception {
        Pulled broken = crafted((payload, header) -> sql(payload, "UPDATE entries SET record = zeroblob(length(record))"));
        SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(broken, pull(tablet)));
        assertEquals(List.of(Verdict.DAMAGED, Verdict.MERGED), verdicts(outcome));
        assertEquals(List.of(device(tablet)), outcome.from());
        assertNull(heard(pc));
        assertNotNull(heard(tablet));
        assertEquals("[by the tablet]", notes(mac, "b.example"));
        assertEquals("[one]", notes(mac, "a.example"));
        assertEquals(List.of(Verdict.MERGED), verdicts(mac.mergeSnapshots(List.of(pull(pc)))), "its number is still free");
    }

    /** One secret id with two contents: which one is right cannot be told, and a secret never changes. */
    @Test
    void aFileThatContradictsTheVaultIsLeftOut() throws Exception {
        mac.addStored(draft("s.example", ""), "the stored password".toCharArray());
        pc.mergeSnapshots(List.of(devices.pull(pc, devices.publish(mac))));
        devices.publish(pc);
        Pulled other = crafted((payload, header) -> asAVault(payload, header, vault ->
                vault.replaceSecretForTest(vault.secretIdsForTest(id(vault, "s.example")).getFirst(), "another".getBytes(UTF_8))));
        SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(other, pull(tablet)));
        assertEquals(List.of(Verdict.CONTRADICTS, Verdict.MERGED), verdicts(outcome));
        assertEquals("damaged", outcome.files().getFirst().reason());
        assertEquals("[one]", notes(mac, "a.example"));
        try (Password password = mac.password(id(mac, "s.example"))) {
            assertEquals("the stored password", new String(password.characters()));
        }
    }

    @Test
    void aFileThatBringsTooManyDevicesFindsNoRoom() throws Exception {
        Pulled many = crafted((payload, header) -> asAVault(payload, header, vault -> {
            Obj state = vault.stateForTest().json();
            for (int i = 0; i < 28; i++) {
                state = LocalMerge.registered(state, "%08x".formatted(i), "x", Set.of(), "2026-12-30T08:00:00Z");
            }
            vault.rewriteStateForTest(VaultState.parse(state.canonical()));
        }));
        pc.mergeSnapshots(List.of(devices.pull(pc, devices.publish(mac)))); // 3 devices here, 30 there: 33 with the tablet's
        mac.mergeSnapshots(List.of(pull(tablet)));
        for (int i = 0; i < 2; i++) {
            mac.rewriteStateForTest(VaultState.parse(LocalMerge.registered(mac.stateForTest().json(), "ffffff0" + i, "y",
                    Set.of(), "2026-12-30T08:00:00Z").canonical()));
        }
        SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(many));
        assertEquals(List.of(Verdict.NO_ROOM), verdicts(outcome));
        assertEquals("too-many-devices", outcome.files().getFirst().reason());
        assertEquals("[one]", notes(mac, "a.example"));
    }

    // ------------------------------------------------------------------ numbers and devices

    @Test
    void anOlderFileAndAReusedNumberAreLeftOut() throws Exception {
        Pulled first = pull(pc);
        edit(pc, "a.example", "by the pc, again");
        devices.publish(pc);
        mac.mergeSnapshots(List.of(pull(pc)));
        assertEquals(List.of(Verdict.OLDER), verdicts(mac.mergeSnapshots(List.of(first))));
        Pulled reused = crafted((payload, header) -> asAVault(payload, header, vault ->
                vault.add(draft("evil.example", ""), PasswordPolicy.DEFAULT)));
        assertEquals(List.of(Verdict.REUSED_NUMBER), verdicts(mac.mergeSnapshots(List.of(reused))));
        assertEquals("[by the pc, again]", notes(mac, "a.example"));
        assertEquals("[]", notes(mac, "evil.example"));
    }

    /** Two files with one number of one device: every device merges the same one, whatever their order. */
    @Test
    void oneNumberStandsForOneContentInAnyOrder() throws Exception {
        Pulled second = crafted((payload, header) -> asAVault(payload, header, vault ->
                vault.add(draft("other.example", ""), PasswordPolicy.DEFAULT)));
        Pulled first = pull(pc);
        boolean firstWins = java.util.Arrays.compareUnsigned(first.header().ident(), second.header().ident()) < 0;
        assertEquals(List.of(firstWins ? Verdict.MERGED : Verdict.REUSED_NUMBER, firstWins ? Verdict.REUSED_NUMBER
                : Verdict.MERGED), verdicts(mac.mergeSnapshots(List.of(first, second))));
        tablet.mergeSnapshots(List.of(second, first));
        assertEquals(notes(mac, "other.example"), notes(tablet, "other.example"));
    }

    @Test
    void theSameSnapshotUnderTwoNamesIsMergedOnce() throws Exception {
        assertEquals(List.of(Verdict.MERGED, Verdict.KNOWN), verdicts(mac.mergeSnapshots(List.of(pull(pc), pull(pc)))));
    }

    /** A damaged file must not take the number away from the good one, whatever its ident. */
    @Test
    void aDamagedFileClaimsNoNumber() throws Exception {
        Pulled broken = crafted((payload, header) -> sql(payload, "UPDATE entries SET record = zeroblob(length(record))"));
        Pulled brokenSmall = crafted((payload, header) -> header.ident = new byte[32]);
        assertEquals(List.of(Verdict.DAMAGED, Verdict.DAMAGED, Verdict.MERGED),
                verdicts(mac.mergeSnapshots(List.of(broken, brokenSmall, pull(pc)))));
        assertEquals("[by the pc]", notes(mac, "a.example"));
    }

    /** Older than another file of the call, but newer than what is recorded: it may hold edits that the other lacks. */
    @Test
    void twoNumbersOfOneDeviceAreBothMerged() throws Exception {
        Pulled first = pull(pc);
        devices.publish(pc);
        assertEquals(List.of(Verdict.MERGED, Verdict.MERGED), verdicts(mac.mergeSnapshots(List.of(pull(pc), first))));
        assertEquals(List.of(Verdict.KNOWN), verdicts(mac.mergeSnapshots(List.of(pull(pc)))), "the larger number counts");
    }

    /** This computer cannot read its own copy: no verdict about the file, which a cycle would remember. */
    @Test
    void aLocalReadErrorIsNoVerdict() throws Exception {
        Pulled gone = pull(pc);
        Files.delete(gone.payload());
        assertThrows(VaultStorageException.class, () -> mac.mergeSnapshots(List.of(gone, pull(tablet))));
        assertEquals("[one]", notes(mac, "b.example"));
    }

    @Test
    void anImplausibleNumberIsMergedButNotRecorded() throws Exception {
        long far = (1L << 20) + 2;
        Craft jump = (payload, header) -> {
            header.seq = far;
            state(json -> json.replaceFirst("\"seq\":1,\"at\"", "\"seq\":" + far + ",\"at\"")).change(payload, header);
        };
        Pulled implausible = crafted(jump);
        assertEquals(List.of(Verdict.MERGED_IMPLAUSIBLE), verdicts(mac.mergeSnapshots(List.of(implausible))));
        assertEquals("[by the pc]", notes(mac, "a.example"));
        assertEquals(List.of(Verdict.MERGED), verdicts(mac.mergeSnapshots(List.of(pull(pc)))), "its real number is not old");
    }

    @Test
    void aRemovedDeviceIsIgnoredAndARemovedComputerMergesNothing() throws Exception {
        Obj state = tablet.stateForTest().json();
        tablet.rewriteStateForTest(VaultState.parse(LocalMerge.registered(state, device(tablet), "x",
                Set.of(device(pc)), "2026-12-30T08:00:00Z").canonical()));
        devices.publish(tablet);
        mac.mergeSnapshots(List.of(pull(tablet)));
        assertEquals(List.of(Verdict.REMOVED_DEVICE), verdicts(mac.mergeSnapshots(List.of(pull(pc)))));
        assertEquals("[one]", notes(mac, "a.example"));

        SnapshotsOutcome told = pc.mergeSnapshots(List.of(devices.pull(pc, device(tablet) + ".hlsync")));
        assertTrue(told.removedHere());
        String before = NewerFormats.sha256(devices.file("pc"));
        assertEquals(SyncSetupException.Problem.REMOVED, assertThrows(SyncSetupException.class,
                () -> pc.mergeSnapshots(List.of(devices.pull(pc, device(tablet) + ".hlsync")))).problem());
        assertEquals(before, NewerFormats.sha256(devices.file("pc")));
    }

    @Test
    void filesOfThisDevicesOwnIdAreNeverMerged() throws Exception {
        String own = device(mac) + ".hlsync";
        devices.publish(mac);
        Pulled old = devices.pull(mac, own);
        edit(mac, "a.example", "two");
        devices.publish(mac);
        assertEquals(List.of(Verdict.OWN_OLDER, Verdict.OWN), verdicts(mac.mergeSnapshots(List.of(old, devices.pull(mac, own)))));

        byte[] dev = HexFormat.of().parseHex(device(mac));
        Craft foreign = (payload, header) -> {
            header.dev = dev;
            asAVault(payload, header, vault -> vault.add(draft("clone.example", ""), PasswordPolicy.DEFAULT));
        };
        for (long seq : new long[] {2, 3}) {
            assertEquals(List.of(Verdict.OWN_SPLIT), verdicts(mac.mergeSnapshots(List.of(crafted((payload, header) -> {
                foreign.change(payload, header);
                header.seq = seq;
            })))));
        }
        assertEquals(List.of(Verdict.OWN_IMPLAUSIBLE), verdicts(mac.mergeSnapshots(List.of(crafted((payload, header) -> {
            foreign.change(payload, header);
            header.seq = 1L << 21;
        })))));
        assertEquals("[]", notes(mac, "clone.example"));
    }

    /**
     * Such a file is read again and again, and the vault stays as it is. The unlock methods it brings are held; the index
     * must not take this occasion to describe edits that came after the state record it names.
     */
    @Test
    void anIndexWrittenAloneKeepsItsVectors() throws Exception {
        long far = (1L << 20) + 2;
        java.util.function.UnaryOperator<String> number = json -> json.replaceFirst("\"seq\":1,\"at\"", "\"seq\":" + far + ",\"at\"");
        Pulled first = crafted((payload, header) -> {
            header.seq = far;
            state(number).change(payload, header);
        });
        mac.mergeSnapshots(List.of(first));
        SyncIndexFile.Index before = mac.syncIndexForTest();
        assertEquals(0, before.held().size());
        edit(mac, "b.example", "after the index");
        long generation = mac.generationForTest();
        Slot passkey = mac.slotForTest(SlotKind.PASSKEY, new SlotParams.Passkey(new byte[] {1}, new byte[32]).encode());
        Pulled second = crafted((payload, header) -> {
            header.seq = far;
            state(number).change(payload, header);
            asAVault(payload, header, vault -> vault.changeSlotsForTest(List.of(), List.of(passkey)));
            header.unlock = new Envelope.Unlock(header.unlock.tokenSalt(), header.unlock.m(), header.unlock.t(), header.unlock.p(),
                    new VaultRepository(payload, true).loadMetadata().orElseThrow().slots().stream()
                            .filter(s -> s.kind() != SlotKind.RECOVERY.code()).sorted(java.util.Comparator.comparing(Slot::idHex))
                            .map(s -> new Envelope.UnlockSlot(s.id(), s.kind(), s.params(), s.wrapped())).toList());
        });
        SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(second));
        assertEquals(List.of(Verdict.MERGED_IMPLAUSIBLE), verdicts(outcome), outcome.files().getFirst().reason());
        assertEquals(1, outcome.slots().pending().size());
        assertEquals(generation, mac.generationForTest(), "the vault was not written");
        SyncIndexFile.Index after = mac.syncIndexForTest();
        assertEquals(List.of(passkey), after.held().get(device(pc)).added());
        org.junit.jupiter.api.Assertions.assertArrayEquals(before.state(), after.state());
        org.junit.jupiter.api.Assertions.assertArrayEquals(before.vectors(), after.vectors());
        assertEquals(1, mac.mergeSnapshots(List.of()).slots().pending().size());
    }

    /**
     * The vault and the local files of this computer went back together, so they agree; another device still has the later
     * edits. The counters of those edits must not be given out again.
     */
    @Test
    void editsOfThisDeviceThatOnlyAnotherOneHasGiveANewId() throws Exception {
        mac.close();
        Path file = devices.file("mac");
        Path config;
        try (VaultLock lock = VaultLock.acquire(file)) {
            config = lock.syncConfig();
        }
        Path high = config.resolveSibling(config.getFileName().toString().replace(".json", ".hw"));
        List<Path> all = List.of(file, config, high);
        for (Path path : all) {
            Files.copy(path, dir.resolve("saved " + path.getFileName()));
        }
        mac = SyncedDevices.open(file);
        edit(mac, "a.example", "after the backup");
        String old = device(mac);
        tablet.mergeSnapshots(List.of(devices.pull(tablet, devices.publish(mac))));
        devices.publish(tablet);
        mac.close();
        for (Path path : all) {
            Files.copy(dir.resolve("saved " + path.getFileName()), path, StandardCopyOption.REPLACE_EXISTING);
        }
        mac = SyncedDevices.open(file);
        assertEquals(old, device(mac), "nothing here shows that the computer went back");
        SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(pull(tablet)));
        assertTrue(outcome.newId());
        assertNotEquals(old, device(mac));
        assertEquals("[after the backup]", notes(mac, "a.example"), "it comes back");
        mac.registerDevice(Set.of());
        edit(mac, "b.example", "under the new id");
        SnapshotsOutcome next = tablet.mergeSnapshots(List.of(devices.pull(tablet, devices.publish(mac))));
        assertEquals(List.of(Verdict.MERGED), verdicts(next));
        assertEquals(mac.logicalEntriesForTest(), tablet.logicalEntriesForTest());
    }

    // ------------------------------------------------------------------ files that cannot be merged together

    /** The file alone and beside the tablet's: it is left out each time, and the tablet's edit arrives. */
    private void assertKeepsNobodyOut(Verdict verdict, String reason, Pulled file) throws Exception {
        assertLeftOut(verdict, reason, file);
        SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(file, pull(tablet)));
        assertEquals(List.of(verdict, Verdict.MERGED), verdicts(outcome));
        assertEquals("[by the tablet]", notes(mac, "b.example"));
        assertEquals("[one]", notes(mac, "a.example"));
        assertTrue(outcome.changed() && outcome.news());
        assertEquals(1, outcome.updated());
    }

    /** One secret under two entries: valid in each vault, impossible in the merged one. */
    @Test
    void aFileThatOnlyContradictsTheResultKeepsNobodyOut() throws Exception {
        mac.addStored(draft("s.example", ""), "the stored password".toCharArray());
        mac.mergeSnapshots(List.of());
        pc.mergeSnapshots(List.of(devices.pull(pc, devices.publish(mac))));
        devices.publish(pc);
        assertKeepsNobodyOut(Verdict.CONTRADICTS, "damaged", crafted((payload, header) -> asAVault(payload, header,
                vault -> vault.moveEntryForTest(id(vault, "s.example")))));
    }

    /** The master was changed on one device only, then one token was imported on both: two keys for one token. */
    @Test
    void anImportWithAnotherMasterKeepsNobodyOut() throws Exception {
        try (Secret old = SyncedDevices.master(); Secret next = Secret.fromPassphrase("another long master phrase".toCharArray())) {
            Token token = new PasswordManager(new FastTestKdf(), SyncedDevices.RANDOM).generate(old, PasswordPolicy.DEFAULT,
                    KdfParameters.MINIMUM, 1).getFirst().token();
            pc.importToken(draft("cli.example", ""), token, new ReEntry.Master(old, null));
            mac.setMaster(new ReEntry.Master(old, null), next, null);
            mac.importToken(draft("cli.example", ""), token, new ReEntry.Master(next, null));
        }
        mac.mergeSnapshots(List.of());
        devices.publish(pc);
        assertKeepsNobodyOut(Verdict.CONTRADICTS, "keyring-conflict", pull(pc));
    }

    /** The reader allows a rotation without {@code since}: it is no open list, and no reason to fail. */
    @Test
    void aRotationWithoutATimeIsNone() throws Exception {
        Pulled file = crafted(state(json -> json.replaceFirst("\"forgot\":null", "\"forgot\":\"2026-01-01T00:00:00Z\"")
                .replaceFirst("\\{", "{\"rotation\":{\"entries\":[]},")));
        assertEquals(List.of(Verdict.MERGED, Verdict.MERGED), verdicts(mac.mergeSnapshots(List.of(file, pull(tablet)))));
        assertFalse(mac.stateForTest().json().has("rotation"));
    }

    @Test
    void tooManyAttachmentsKeepNobodyOut() throws Exception {
        byte[] big = new byte[1 << 20];
        for (int i = 0; i < 17; i++) {
            mac.attach(mac.add(draft("mac " + i, ""), PasswordPolicy.DEFAULT).id(), "a", big);
            pc.attach(pc.add(draft("pc " + i, ""), PasswordPolicy.DEFAULT).id(), "a", big);
        }
        mac.mergeSnapshots(List.of());
        devices.publish(pc);
        assertKeepsNobodyOut(Verdict.NO_ROOM, "attachment-limit", pull(pc));
    }

    /** Thirty more entries on every device, so that a second file costs clearly more than a merge adds to the vault. */
    private void fill() throws Exception {
        for (int i = 0; i < 30; i++) {
            mac.add(draft("site " + i, ""), PasswordPolicy.DEFAULT);
        }
        mac.mergeSnapshots(List.of());
        String name = devices.publish(mac);
        for (SqliteVault other : List.of(pc, tablet)) {
            other.mergeSnapshots(List.of(devices.pull(other, name)));
            devices.publish(other);
        }
    }

    /** Room for one file, not for two. */
    private long roomForOne(Pulled file) throws Exception {
        VaultRepository.Records own = new VaultRepository(devices.file("mac"), true).records();
        VaultRepository.Records one = new VaultRepository(file.payload(), true).records();
        return (SqliteVault.mergeRecordCost(own.count() + one.count(), own.bytes() + one.bytes()) + 500_000) * 5 / 4;
    }

    /** Too little memory for all at once is not too little for each; each merge is asked for before anything is read. */
    @Test
    void whatDoesNotFitTogetherIsMergedOneByOne() throws Exception {
        fill();
        List<Pulled> files = List.of(pull(pc), pull(tablet));
        long room = roomForOne(files.getFirst());
        long generation = mac.generationForTest();
        HeapCheck.setForTest(() -> 0, () -> room);
        try {
            SnapshotsOutcome outcome = mac.mergeSnapshots(files);
            assertEquals(List.of(Verdict.MERGED, Verdict.MERGED), verdicts(outcome));
            assertEquals(2, outcome.updated());
            assertEquals(2, outcome.newDevices().size());
            assertEquals(generation + 2, mac.generationForTest(), "two transactions");
        } finally {
            HeapCheck.resetForTest();
        }
    }

    @Test
    void withoutMemoryForAnyFileNothingIsWritten() throws Exception {
        List<Pulled> files = List.of(pull(pc), pull(tablet));
        String before = NewerFormats.sha256(devices.file("mac"));
        HeapCheck.setForTest(() -> 90, () -> 100);
        try {
            assertThrows(HeapCheck.Refused.class, () -> mac.mergeSnapshots(files));
        } finally {
            HeapCheck.resetForTest();
        }
        VaultRepository.Records own = new VaultRepository(devices.file("mac"), true).records();
        HeapCheck.setForTest(() -> 0, () -> SqliteVault.mergeRecordCost(own.count(), own.bytes()) * 5 / 4 + 50_000);
        try {
            assertEquals(List.of(Verdict.NO_MEMORY, Verdict.NO_MEMORY), verdicts(mac.mergeSnapshots(files)));
        } finally {
            HeapCheck.resetForTest();
        }
        assertEquals(before, NewerFormats.sha256(devices.file("mac")));
    }

    /** A secret that all three devices hold, for {@link #refused}. */
    private void shareSecret() throws Exception {
        mac.addStored(draft("s.example", ""), "the stored password".toCharArray());
        mac.mergeSnapshots(List.of());
        pc.mergeSnapshots(List.of(devices.pull(pc, devices.publish(mac))));
        devices.publish(pc);
    }

    /** A file of a fourth device that lets every merge with it fail, so that the others are merged one by one. */
    private Pulled refused() throws Exception {
        return crafted((payload, header) -> {
            header.dev = HexFormat.of().parseHex("ffffffff");
            asAVault(payload, header, vault -> {
                vault.moveEntryForTest(id(vault, "s.example"));
                vault.rewriteStateForTest(VaultState.parse(new String(LocalMerge.registered(vault.stateForTest().json(),
                        "ffffffff", "x", Set.of(), "2026-12-30T08:00:00Z").canonical(), UTF_8)
                        .replace("\"dev\":\"" + device(pc), "\"dev\":\"ffffffff").getBytes(UTF_8)));
            });
        });
    }

    private static Craft otherSecret(String site) {
        return (payload, header) -> asAVault(payload, header, vault -> vault.replaceSecretForTest(
                vault.secretIdsForTest(id(vault, site)).getFirst(), "another".getBytes(UTF_8)));
    }

    /** Which of the two is right cannot be told: one of them is merged, and the vault is not kept waiting for ever. */
    @Test
    void ofTwoFilesThatContradictEachOtherOneIsMerged() throws Exception {
        pc.addStored(draft("n.example", ""), "the pc's password".toCharArray());
        devices.publish(pc);
        tablet.mergeSnapshots(List.of(devices.pull(tablet, device(pc) + ".hlsync")));
        devices.publish(tablet);
        SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(crafted(otherSecret("n.example")), pull(tablet)));
        assertEquals(Set.of(Verdict.CONTRADICTS, Verdict.MERGED), Set.copyOf(verdicts(outcome)));
        assertTrue(outcome.news());
    }

    @Test
    void aFileThatContradictsTheVaultDoesNotTakeTheNumberOfAGoodOne() throws Exception {
        shareSecret();
        Pulled good = pull(pc);
        Pulled bad;
        do {
            bad = crafted(otherSecret("s.example"));
        } while (java.util.Arrays.compareUnsigned(bad.header().ident(), good.header().ident()) > 0);
        assertEquals(List.of(Verdict.CONTRADICTS, Verdict.MERGED), verdicts(mac.mergeSnapshots(List.of(bad, good))));
        assertEquals("[by the pc]", notes(mac, "a.example"));
    }

    /** Whoever hides from the registry would change entries here without being announced (concept 5.8). */
    @Test
    void aPublisherThatItsOwnRegistryDoesNotNameIsRefused() throws Exception {
        Pulled hidden = crafted((payload, header) -> {
            header.dev = new byte[] {0, 0, 0, 7};
            asAVault(payload, header, vault -> vault.rewriteStateForTest(VaultState.parse(
                    new String(vault.stateForTest().json().canonical(), UTF_8)
                            .replace("\"dev\":\"" + device(pc), "\"dev\":\"00000007").getBytes(UTF_8))));
        });
        SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(hidden));
        assertEquals(List.of(Verdict.DAMAGED), verdicts(outcome));
        assertEquals("unregistered", outcome.files().getFirst().reason());
    }

    /** Together, the file of a device that another one removed is still merged; so it is one by one, whatever the ids. */
    @Test
    void aRemovalLearnedInTheSameCallDropsNoEdit() throws Exception {
        shareSecret();
        tablet.rewriteStateForTest(VaultState.parse(LocalMerge.registered(tablet.stateForTest().json(), device(tablet), "x",
                Set.of(device(pc)), "2026-12-30T08:00:00Z").canonical()));
        tablet.rewriteStateForTest(VaultState.parse(LocalMerge.registered(tablet.stateForTest().json(), "00000000", "x",
                Set.of(), "2026-12-30T08:00:00Z").canonical()));
        devices.publish(tablet);
        // the same file under the smallest device id, which would come first by its id
        Pulled remover = crafted((payload, header) -> {
            Pulled genuine = pull(tablet);
            Files.copy(genuine.payload(), payload, StandardCopyOption.REPLACE_EXISTING);
            header.dev = new byte[4];
            header.seq = genuine.header().seq();
            asAVault(payload, header, vault -> vault.rewriteStateForTest(VaultState.parse(
                    new String(vault.stateForTest().json().canonical(), UTF_8)
                            .replace("\"dev\":\"" + device(tablet), "\"dev\":\"00000000").getBytes(UTF_8))));
        });
        SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(remover, pull(pc), refused()));
        assertEquals(List.of(Verdict.MERGED, Verdict.MERGED, Verdict.CONTRADICTS), verdicts(outcome));
        assertEquals(Set.of("00000000", device(pc)), Set.copyOf(outcome.from()), "not the one that was refused");
        assertEquals("[by the pc]", notes(mac, "a.example"));
        assertEquals(List.of(Verdict.REMOVED_DEVICE), verdicts(mac.mergeSnapshots(List.of(pull(pc)))));
    }

    /** Merges the first file and fails to read the second one. */
    private void failAfterTheFirst(List<Pulled> files) throws Exception {
        long room = roomForOne(files.getFirst());
        long generation = mac.generationForTest();
        HeapCheck.setForTest(() -> {
            if (mac.generationForTest() > generation) { // the first one is merged
                try {
                    Files.deleteIfExists(files.get(1).payload());
                } catch (java.io.IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            }
            return 0;
        }, () -> room);
        try {
            assertThrows(VaultStorageException.class, () -> mac.mergeSnapshots(files));
        } finally {
            HeapCheck.resetForTest();
        }
    }

    private java.time.Instant heard(SqliteVault other) {
        return mac.syncDetails().devices().stream().filter(d -> d.id().equals(device(other))).findFirst().map(SyncDetails.Device::heard)
                .orElse(null);
    }

    private List<Pulled> bothById() throws Exception {
        List<Pulled> files = new java.util.ArrayList<>(List.of(pull(pc), pull(tablet)));
        files.sort(java.util.Comparator.comparing(file -> file.header().devHex()));
        return files;
    }

    /** What the first file brought is told by the next call if a later one could not be read. */
    @Test
    void whatWasMergedBeforeAFailureIsToldLater() throws Exception {
        fill();
        List<Pulled> files = bothById();
        failAfterTheFirst(files);
        SnapshotsOutcome next = mac.mergeSnapshots(List.of(files.get(0)));
        assertEquals(List.of(Verdict.KNOWN), verdicts(next));
        assertTrue(next.news() && next.changed());
        assertEquals(1, next.updated());
        assertEquals(List.of(files.get(0).header().devHex()), next.from());
        assertFalse(mac.mergeSnapshots(List.of()).news(), "told once");
    }

    @Test
    void aRemovalFromBeforeANewSetUpIsNotToldAfterIt() throws Exception {
        fill();
        SqliteVault first = device(pc).compareTo(device(tablet)) < 0 ? pc : tablet;
        first.rewriteStateForTest(VaultState.parse(LocalMerge.registered(first.stateForTest().json(), device(first), "x",
                Set.of(device(mac)), "2026-12-30T08:00:00Z").canonical()));
        devices.publish(first);
        failAfterTheFirst(bothById());
        assertThrows(SyncSetupException.class, () -> mac.mergeSnapshots(List.of()));
        mac.setUpSync(dir.resolve("cloud"), "family", "mac again");
        assertFalse(mac.mergeSnapshots(List.of()).removedHere());
    }

    /** Eighteen new passkeys together are too many, nine are not: none of them is taken over without the user. */
    @Test
    void whatFindsNoRoomBesideAnotherFileIsMergedAlone() throws Exception {
        for (SqliteVault vault : List.of(pc, tablet)) {
            List<Slot> passkeys = new java.util.ArrayList<>();
            for (int i = 0; i < 9; i++) {
                passkeys.add(vault.slotForTest(SlotKind.PASSKEY,
                        new SlotParams.Passkey(new byte[] {(byte) i}, new byte[32]).encode()));
            }
            vault.changeSlotsForTest(List.of(), passkeys);
            devices.publish(vault);
        }
        assertEquals(List.of(Verdict.MERGED, Verdict.MERGED), verdicts(mac.mergeSnapshots(List.of(pull(pc), pull(tablet)))));
        assertEquals("[by the pc]", notes(mac, "a.example"));
        assertEquals("[by the tablet]", notes(mac, "b.example"));
    }

    /** An implausible number is not recorded, but it stands for one content within the call. */
    @Test
    void oneImplausibleNumberIsMergedOnce() throws Exception {
        shareSecret();
        long far = (1L << 20) + 9;
        List<Pulled> two = new java.util.ArrayList<>();
        for (String site : List.of("far.example", "away.example")) {
            two.add(crafted((payload, header) -> {
                header.seq = far;
                asAVault(payload, header, vault -> {
                    vault.add(draft(site, ""), PasswordPolicy.DEFAULT);
                    vault.rewriteStateForTest(VaultState.parse(new String(vault.stateForTest().json().canonical(), UTF_8)
                            .replaceFirst("\"seq\":[0-9]+,\"at\"", "\"seq\":" + far + ",\"at\"").getBytes(UTF_8)));
                });
            }));
        }
        SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(two.get(0), two.get(1), refused()));
        assertEquals(Set.of(Verdict.MERGED_IMPLAUSIBLE, Verdict.REUSED_NUMBER),
                Set.copyOf(verdicts(outcome).subList(0, 2)));
    }

    // ------------------------------------------------------------------ a new id

    /** The pc's snapshot with an edit counted under the mac's id that the mac does not know. */
    private Craft countedByTheMac(java.util.function.Consumer<SqliteVault> more) {
        String old = device(mac);
        return (payload, header) -> asAVault(payload, header, vault -> {
            vault.rewriteEntryForTest(id(vault, "b.example"), v2 -> v2.withExt(JsonValue.parse(("{\"sync\":{\"vv\":{\"" + old
                    + "\":5},\"base\":[\"0000000000000001\"],\"rev\":" + v2.rev() + "}}").getBytes(UTF_8), 32)));
            more.accept(vault);
        });
    }

    @Test
    void aNewIdIsToldAlsoIfTheMergeAfterItFails() throws Exception {
        Pulled file = crafted(countedByTheMac(vault -> {
        }));
        Path high = highWater();
        String old = device(mac);
        byte[] before = Files.readAllBytes(high);
        Files.delete(high);
        Files.createDirectories(high.resolve("in the way")); // the new id cannot be recorded
        assertThrows(VaultStorageException.class, () -> mac.mergeSnapshots(List.of(file)));
        assertEquals("[one]", notes(mac, "a.example"), "nothing under an id that is not on the disk");
        Files.delete(high.resolve("in the way"));
        Files.delete(high);
        Files.write(high, before);
        mac.close();
        mac = SyncedDevices.open(devices.file("mac"));
        SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(file));
        assertTrue(outcome.newId());
        assertNotEquals(old, device(mac));
        assertFalse(mac.mergeSnapshots(List.of()).newId(), "told once");
    }

    private Path highWater() throws Exception {
        Path config;
        mac.close();
        try (VaultLock lock = VaultLock.acquire(devices.file("mac"))) {
            config = lock.syncConfig();
        }
        mac = SyncedDevices.open(devices.file("mac"));
        device(mac);
        return config.resolveSibling(config.getFileName().toString().replace(".json", ".hw"));
    }

    @Test
    void aRemovalOfTheFormerIdIsToldTogetherWithTheNewOne() throws Exception {
        String old = device(mac);
        SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(crafted(countedByTheMac(vault -> vault.rewriteStateForTest(
                VaultState.parse(LocalMerge.registered(vault.stateForTest().json(), device(pc), "x", Set.of(old),
                        "2026-12-30T08:00:00Z").canonical()))))));
        assertTrue(outcome.newId() && outcome.removedHere());
        assertThrows(SyncSetupException.class, () -> mac.mergeSnapshots(List.of()));
    }

    @Test
    void aVaultThatDoesNotSyncMergesNoSnapshot() throws Exception {
        Path alone = dir.resolve("alone.db");
        try (SqliteVault vault = SqliteVault.open(alone, new FastTestKdf(), SyncedDevices.RANDOM)) {
            TestVaults.create(vault, SyncedDevices.master());
            assertThrows(IllegalStateException.class, () -> vault.mergeSnapshots(List.of()));
        }
    }
}
