package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.sync.Envelope;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.vault.CatchUpRefusedException.Reason;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.InstantSource;
import java.util.List;

import static app.hatchlock.vault.SyncedDevices.RANDOM;
import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.draft;
import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.notes;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The mac and the pc re-keyed the vault while apart, and the user picks the one to keep (concept folder-sync 7.3). */
class SyncBothRekeyedTest extends HeldSlots {

    private static final String MASTER = "a long master passphrase";
    private static final String MACS = RekeyTest.NEW;
    private static final String PCS = "the one that the pc got";

    private static void rekey(SqliteVault vault, String from, String to, KeyFile its, KeyFile next) throws Exception {
        vault.allowRekeyWhileSyncingForTest();
        RekeyTest.rekey(vault, from, to, its, next, false);
    }

    private static void rekey(SqliteVault vault, String from, String to) throws Exception {
        rekey(vault, from, to, null, null);
    }

    private void rekeyBoth() throws Exception {
        rekey(mac, MASTER, MACS);
        rekey(pc, MASTER, PCS);
        devices.publish(mac);
        devices.publish(pc);
    }

    private static CatchUpPreview preview(SqliteVault vault, String file, String master) throws Exception {
        return SyncCatchUp.preview(vault, file, secret(master), null, null);
    }

    private static CatchUpOutcome take(SqliteVault vault, String file, String master) throws Exception {
        return SyncCatchUp.take(vault, preview(vault, file, master).shown(), secret(master), null, null);
    }

    private static void keepOwn(SqliteVault vault, String file, String master) throws Exception {
        SyncCatchUp.keepOwn(vault, preview(vault, file, master).shown(), secret(master), null, null);
    }

    private static SyncCycle.Problem cycle(SqliteVault vault) {
        return new SyncCycle(vault, InstantSource.system()).run().problem();
    }

    private static void refused(Reason reason, Executable call) {
        assertEquals(reason, assertThrows(CatchUpRefusedException.class, call).reason());
    }

    private static String fileOf(SqliteVault vault) {
        return ExchangeFolder.nameOf(device(vault));
    }

    private SqliteVault reopen(String name, SqliteVault vault, String master) throws Exception {
        vault.close();
        SqliteVault again = SqliteVault.open(devices.file(name), new FastTestKdf(), RANDOM);
        again.unlockVault(secret(master));
        return again;
    }

    private static void same(SqliteVault a, SqliteVault b) {
        assertEquals(a.logicalEntriesForTest(), b.logicalEntriesForTest());
        assertEquals(a.tombstonesForTest(), b.tombstonesForTest());
        assertEquals(a.slotsForTest(), b.slotsForTest());
    }

    /** Someone with a vault's file and all its secrets of that time re-keys a copy of it, and publishes that. */
    private SqliteVault thiefWith(String name, String master) throws Exception {
        Files.createDirectories(devices.file("thief").getParent());
        Files.copy(devices.file(name), devices.file("thief"));
        SqliteVault thief = SqliteVault.open(devices.file("thief"), new FastTestKdf(), RANDOM);
        thief.unlockVault(secret(master));
        thief.setUpSync(devices.exchange().getParent(), "family", "mac");
        return thief;
    }

    /** Such a re-key that opens with {@code master}. */
    private String forge(SqliteVault thief, String former, String master) throws Exception {
        rekey(thief, former, "something in between");
        thief.setMaster(new ReEntry.Master(secret("something in between"), null), secret(master), null);
        return devices.publish(thief);
    }

    // ---- the choice

    @Test
    void theOtherOneIsKept() throws Exception {
        rekeyBoth();
        edit(mac, "a.example", "by mac");
        edit(pc, "a.example", "by pc");
        pc.add(draft("new.example", "of the pc"), PasswordPolicy.DEFAULT);
        devices.publish(mac);
        devices.publish(pc);
        assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(pc));
        assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(mac));
        CatchUpPreview found = preview(pc, null, MACS);
        assertTrue(found.concurrent());
        assertFalse(found.givenUp() || found.formerUnknown());
        String former = device(pc);

        CatchUpOutcome outcome = SyncCatchUp.take(pc, found.shown(), secret(MACS), null, null);

        assertEquals(1, outcome.added().size());
        assertEquals(1, outcome.copies().size());
        assertEquals(2, outcome.droppedSlots().size(), "the pc's own new passphrase and recovery code");
        assertTrue(outcome.rotationList());
        assertNotEquals(former, device(pc), "so that its file with the key given up stays in the folder");
        assertTrue(Files.exists(devices.exchange().resolve(ExchangeFolder.nameOf(former))));
        assertEquals(null, cycle(pc), "which pauses nothing here");
        pc = reopen("pc", pc, MACS);
        assertEquals(null, cycle(pc));

        assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(mac), "the mac's user has to decide as well");
        keepOwn(mac, null, PCS);
        SyncTakeOverTest.sync(mac, pc, mac, pc);
        same(mac, pc);
        assertEquals("[by mac, by pc]", notes(mac, "a.example"));
        assertEquals("[of the pc]", notes(mac, "new.example"));
    }

    @Test
    void theOwnOneIsKept() throws Exception {
        rekeyBoth();
        assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(mac));
        mac.close();
        byte[] before = Files.readAllBytes(devices.file("mac"));
        mac = reopen("mac", mac, MACS);

        keepOwn(mac, null, PCS);

        assertEquals(List.of(), mac.strangers());
        mac.close();
        assertArrayEquals(before, Files.readAllBytes(devices.file("mac")), "the vault does not change");
        mac = reopen("mac", mac, MACS);
        assertEquals(null, cycle(mac));
        edit(pc, "a.example", "by pc");
        devices.publish(pc);
        assertEquals(null, cycle(mac), "nor does a later file of that epoch pause it");
        assertEquals("[one]", notes(mac, "a.example"), "and it is not read");

        rekey(pc, PCS, "the third one");
        devices.publish(pc);
        assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(mac), "another re-key is another question");
        assertTrue(preview(mac, null, "the third one").concurrent());
        keepOwn(mac, null, "the third one");
        assertEquals(null, cycle(mac));

        take(pc, null, MACS);
        SyncTakeOverTest.sync(pc, mac, pc, mac, pc);
        same(mac, pc);
        assertEquals("[by pc, one]", notes(mac, "a.example"));
    }

    /** A genuine later re-key of the epoch that was kept pauses, on both computers, whatever was given up before. */
    @Test
    void aLaterRekeyStillPauses() throws Exception {
        rekeyBoth();
        take(pc, null, MACS);
        keepOwn(mac, null, PCS);
        SyncTakeOverTest.sync(pc, mac, pc, mac, pc);
        rekey(mac, MACS, "a later one");
        devices.publish(mac);
        assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(pc));
        CatchUpPreview found = preview(pc, null, "a later one");
        assertFalse(found.concurrent());
        assertEquals(List.of(), found.others(), "what was given up is no candidate any more");
        take(pc, null, "a later one");
        SyncTakeOverTest.sync(pc, mac, pc, mac, pc);
        same(mac, pc);
    }

    @Test
    void theUserChangesTheirMind() throws Exception {
        rekeyBoth();
        keepOwn(mac, null, PCS);
        assertEquals(SyncSetupException.Problem.NO_SNAPSHOT,
                assertThrows(SyncSetupException.class, () -> preview(mac, null, PCS)).problem());
        String former = fileOf(mac);
        take(mac, fileOf(pc), PCS);
        assertEquals(null, cycle(mac));
        assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(pc), "what the mac left behind");
        keepOwn(pc, former, MACS);
        SyncTakeOverTest.sync(pc, mac, pc, mac, pc);
        same(mac, pc);
    }

    /** Its own epoch that it gave up: the passphrase is a former one of this computer, but of exactly that epoch. */
    @Test
    void backToTheOwnOne() throws Exception {
        rekeyBoth();
        Path kept = devices.exchange().resolve("kept.hlsync");
        Files.copy(devices.exchange().resolve(fileOf(pc)), kept);
        take(pc, null, MACS);
        assertEquals(null, cycle(pc));
        CatchUpPreview found = preview(pc, "kept.hlsync", PCS);
        assertTrue(found.concurrent() && found.givenUp());
        keepOwn(pc, "kept.hlsync", PCS);
        take(pc, "kept.hlsync", PCS);
        pc = reopen("pc", pc, PCS);
    }

    /** Only the slot of exactly that epoch: its id can be copied onto a file with another key, and its slot into a new epoch. */
    @Test
    void whatWasGivenUpIsNoPassForAnythingElse() throws Exception {
        rekeyBoth();
        String formerEpoch = pc.liveStateForTest().chain().getFirst();
        Slot first = slot(pc, SlotKind.MASTER); // of the pc's own re-key
        take(pc, null, MACS);
        SqliteVault.CatchUpStart start = pc.startCatchUp();
        try {
            FormerMasters.Former own = start.former().getLast();
            assertArrayEquals(first.wrapped(), own.slot().wrapped());
            assertFalse(start.chain().contains(own.epoch()));
            Envelope.UnlockSlot another = new Envelope.UnlockSlot(own.slot().id(), own.slot().kind(), own.slot().params(), new byte[161]);
            rules(start, PCS).opened(own.epoch(), own.slot());
            refused(Reason.FORMER_MASTER, () -> rules(start, PCS).opened(own.epoch(), another));
            refused(Reason.FORMER_MASTER, () -> rules(start, PCS).opened("0123456789abcdef", own.slot()));
            SyncCatchUp twice = rules(start, PCS);
            twice.opened(own.epoch(), own.slot());
            refused(Reason.FORMER_MASTER, () -> twice.opened("0123456789abcdef", own.slot()));

            FormerMasters.Former before = start.former().getFirst();
            assertEquals(formerEpoch, before.epoch());
            refused(Reason.FORMER_MASTER, () -> rules(start, MASTER).opened("0123456789abcdef", before.slot()));
        } finally {
            pc.endCatchUp(start);
        }
        try (SqliteVault thief = thiefWith("pc", MACS)) {
            forge(thief, MACS, PCS);
            refused(Reason.FORMER_MASTER, () -> preview(pc, fileOf(thief), PCS));
        }
    }

    /** The same for the one that the user decided against without ever being in it. */
    @Test
    void whatWasDecidedAgainstIsNoPassEither() throws Exception {
        rekeyBoth();
        Slot theirs = slot(pc, SlotKind.MASTER);
        String epoch = pc.liveStateForTest().epoch();
        keepOwn(mac, null, PCS);
        SqliteVault.CatchUpStart start = mac.startCatchUp();
        try {
            FormerMasters.Former last = start.former().getLast();
            assertEquals(epoch, last.epoch());
            assertArrayEquals(theirs.wrapped(), last.slot().wrapped());
            rules(start, PCS).opened(epoch, last.slot());
            refused(Reason.FORMER_MASTER, () -> rules(start, PCS).opened("0123456789abcdef", last.slot()));
            refused(Reason.FORMER_MASTER, () -> rules(start, MASTER).opened("0123456789abcdef", last.slot()));
        } finally {
            mac.endCatchUp(start);
        }
        try (SqliteVault thief = thiefWith("mac", MACS)) {
            forge(thief, MACS, PCS);
            refused(Reason.FORMER_MASTER, () -> preview(mac, fileOf(thief), PCS));
        }
        CatchUpPreview real = preview(mac, fileOf(pc), PCS);
        assertTrue(real.givenUp());
        assertFalse(real.formerUnknown());
    }

    private static SyncCatchUp rules(SqliteVault.CatchUpStart start, String master) {
        return new SyncCatchUp(start, false, secret(master), null, null, () -> {
        });
    }

    @Test
    void aPassphraseThatWasGivenUpAndCannotBeTriedIsADoubt() throws Exception {
        KeyFile its = KeyFile.generate(RANDOM);
        rekey(mac, MASTER, MACS);
        rekey(pc, MASTER, PCS, null, its);
        devices.publish(mac);
        devices.publish(pc);
        SyncCatchUp.take(pc, SyncCatchUp.preview(pc, null, secret(MACS), null, its).shown(), secret(MACS), null, its);
        assertEquals(null, cycle(pc));
        rekey(mac, MACS, "a later one");
        devices.publish(mac);
        assertTrue(preview(pc, null, "a later one").formerUnknown());
        assertFalse(SyncCatchUp.preview(pc, null, secret("a later one"), null, its).formerUnknown());
    }

    /** It never knew the former passphrase, which the user is told; joining again would change nothing about that. */
    @Test
    void aComputerThatJoinedAfterTheyParted() throws Exception {
        rekeyBoth();
        Files.createDirectories(devices.file("late").getParent());
        Files.copy(devices.file("mac"), devices.file("late"));
        SqliteVault late = SqliteVault.open(devices.file("late"), new FastTestKdf(), RANDOM);
        try (late) {
            late.unlockVault(secret(MACS));
            late.setUpSync(devices.exchange().getParent(), "family", "late");
            assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(late));
            CatchUpPreview found = preview(late, null, PCS);
            assertTrue(found.concurrent() && found.formerUnknown());
            keepOwn(late, null, PCS);
            assertEquals(null, cycle(late));
        }
    }

    /** Files of the epoch that was given up, as many as are on record, leave room for a later re-key under a name that nobody knows. */
    @Test
    void aFullListHidesNoLaterRekey() throws Exception {
        rekeyBoth();
        for (int i = 0; i < 16; i++) {
            Files.copy(devices.exchange().resolve(fileOf(pc)), devices.exchange().resolve("copy " + i + ".hlsync"));
        }
        assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(mac));
        keepOwn(mac, null, PCS);
        assertEquals(null, cycle(mac));
        try (SqliteVault other = thiefWith("mac", MACS)) { // another computer of the user
            rekey(other, MACS, "a later one");
            devices.publish(other);
            assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(mac));
        }
    }

    @Test
    void norDoesOneOfAnEpochThatWasTakenOver() throws Exception {
        rekey(mac, MASTER, MACS);
        devices.publish(mac);
        for (int i = 0; i < 16; i++) {
            Files.copy(devices.exchange().resolve(fileOf(mac)), devices.exchange().resolve("copy " + i + ".hlsync"));
        }
        assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(pc));
        take(pc, null, MACS);
        assertEquals(null, cycle(pc));
        try (SqliteVault other = thiefWith("mac", MACS)) {
            rekey(other, MACS, "a later one");
            devices.publish(other);
            assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(pc));
        }
    }

    /** The local files as they were right after the commit: nothing is forgotten, only the pause has to be ended by hand. */
    @Test
    void aCrashRightAfterTheCommit() throws Exception {
        rekeyBoth();
        edit(pc, "a.example", "by pc");
        devices.publish(pc);
        Path config = pc.syncConfigForTest();
        byte[][] then = new byte[1][];
        pc.takeOverHooksForTest(n -> {
        }, step -> {
            if (step.equals("committed")) {
                try {
                    then[0] = Files.readAllBytes(config);
                } catch (java.io.IOException e) {
                    throw new AssertionError(e);
                }
            }
        });
        take(pc, null, MACS);
        pc.close();
        Files.write(config, then[0]);
        pc = reopen("pc", pc, MACS);
        assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(pc), "its own file with the key that was given up");
        assertTrue(preview(pc, null, PCS).givenUp(), "which is known all the same");
        keepOwn(pc, null, PCS);
        assertEquals(null, cycle(pc));
        try (SqliteVault thief = thiefWith("pc", MACS)) {
            forge(thief, MACS, MASTER);
            refused(Reason.FORMER_MASTER, () -> preview(pc, null, MASTER));
            forge(thief, MASTER, PCS);
            refused(Reason.FORMER_MASTER, () -> preview(pc, fileOf(thief), PCS));
        }
    }

    /** One that did not re-key takes one of the two over and then meets the other. */
    @Test
    void aThirdComputer() throws Exception {
        SqliteVault third = devices.join("third", "pc");
        try {
            devices.cycle(third);
            everywhere();
            rekeyBoth();
            assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(mac));
            keepOwn(mac, null, PCS);
            take(third, fileOf(mac), MACS);
            assertEquals(SyncCycle.Problem.OTHER_KEY, cycle(third));
            assertTrue(preview(third, null, PCS).concurrent());
            keepOwn(third, null, PCS);
            take(pc, fileOf(mac), MACS);
            SyncTakeOverTest.sync(third, pc, mac, third, pc, mac, third, pc);
            same(mac, third);
            same(mac, pc);
        } finally {
            third.close();
        }
    }

    // ---- what the user was shown

    @Test
    void aRekeyHereAfterThePreview() throws Exception {
        rekey(mac, MASTER, MACS);
        devices.publish(mac);
        CatchUpPreview.Shown shown = preview(pc, null, MACS).shown();
        refused(Reason.ANOTHER_SNAPSHOT, () -> SyncCatchUp.keepOwn(pc, shown, secret(MACS), null, null));
        rekey(pc, MASTER, PCS);
        refused(Reason.ANOTHER_SNAPSHOT, () -> SyncCatchUp.take(pc, shown, secret(MACS), null, null));
        refused(Reason.ANOTHER_SNAPSHOT, () -> SyncCatchUp.keepOwn(pc, shown, secret(MACS), null, null));
        assertEquals(List.of(), pc.identityForTest().record().folder().givenUp());
        pc = reopen("pc", pc, PCS);
    }

    /** What counts is the epoch: the other computer may have published again since. */
    @Test
    void aLaterSnapshotOfTheEpochThatIsGivenUp() throws Exception {
        rekeyBoth();
        CatchUpPreview.Shown shown = preview(mac, null, PCS).shown();
        edit(pc, "a.example", "by pc");
        devices.publish(pc);
        SyncCatchUp.keepOwn(mac, shown, secret(PCS), null, null);
        assertEquals(null, cycle(mac));
    }

    // ---- a re-key that someone with the former key made up

    @Test
    void theFormerPassphraseIsRefusedAfterAnOwnRekey() throws Exception {
        try (SqliteVault thief = thiefWith("pc", MASTER)) {
            rekey(pc, MASTER, PCS);
            forge(thief, MASTER, MASTER);
            refused(Reason.FORMER_MASTER, () -> preview(pc, null, MASTER));
            rekey(pc, PCS, "the pc's second one");
            refused(Reason.FORMER_MASTER, () -> preview(pc, null, MASTER));
            pc = reopen("pc", pc, "the pc's second one");
            refused(Reason.FORMER_MASTER, () -> preview(pc, null, MASTER));
        }
    }

    @Test
    void soIsOneThatWaitedBeforeIt() throws Exception {
        mac.setMaster(reEntry(), secret("the second one"), null);
        everywhere();
        assertEquals(1, pc.heldSlotChanges().size());
        try (SqliteVault thief = thiefWith("pc", MASTER)) {
            rekey(pc, MASTER, PCS);
            forge(thief, MASTER, "the second one");
            refused(Reason.FORMER_MASTER, () -> preview(pc, null, "the second one"));
        }
    }

    /** Also where the made-up one extends this computer's chain, which anyone can read in the header of its file. */
    @Test
    void soIsOneFromBeforeTheLastRekeyInAContinuation() throws Exception {
        rekey(mac, MASTER, MACS);
        devices.publish(mac);
        take(pc, null, MACS);
        try (SqliteVault thief = thiefWith("pc", MACS)) {
            forge(thief, MACS, MASTER);
            refused(Reason.FORMER_MASTER, () -> preview(pc, null, MASTER));
        }
    }

    /** Whoever has the former key brings any number of passphrases that wait: the vault's own one is remembered all the same. */
    @Test
    void manyThatWaitDisplaceNothing() throws Exception {
        List<SqliteVault> others = new java.util.ArrayList<>();
        try (SqliteVault thief = thiefWith("pc", MASTER)) {
            for (int i = 0; i < SyncCatchUp.MAX_WAITING + 1; i++) {
                SqliteVault other = devices.join("other " + i, "pc");
                others.add(other);
                other.setMaster(reEntry(), secret("the one of " + i), null);
                devices.publish(other);
            }
            devices.cycle(pc);
            rekey(pc, MASTER, PCS);
            forge(thief, MASTER, MASTER);
            refused(Reason.FORMER_MASTER, () -> preview(pc, null, MASTER));
            rekey(mac, MASTER, MACS);
            devices.publish(mac);
            assertTrue(preview(pc, null, MACS).formerUnknown(), "but not all that waited");
        } finally {
            others.forEach(SqliteVault::close);
        }
    }

    @Test
    void aFormerPassphraseWithAKeyFileThatIsNotThere() throws Exception {
        KeyFile former = KeyFile.generate(RANDOM);
        pc.setMaster(reEntry(), secret(MASTER), former);
        rekey(mac, MASTER, MACS);
        devices.publish(mac);
        rekey(pc, MASTER, PCS, former, null);
        devices.publish(pc);
        assertTrue(preview(pc, null, MACS).formerUnknown());
        CatchUpPreview found = SyncCatchUp.preview(pc, null, secret(MACS), null, former);
        assertFalse(found.formerUnknown());
        refused(Reason.ANOTHER_SNAPSHOT, () -> SyncCatchUp.take(pc, found.shown(), secret(MACS), null, null));
        refused(Reason.ANOTHER_SNAPSHOT, () -> SyncCatchUp.keepOwn(pc, found.shown(), secret(MACS), null, null));
        SyncCatchUp.take(pc, found.shown(), secret(MACS), null, former);
    }

    /** Nobody knows what waited, which the user is told from then on. */
    @Test
    void withoutTheIndexAtTheRekey() throws Exception {
        rekey(mac, MASTER, MACS);
        devices.publish(mac);
        Files.delete(DeviceIdentity.indexFile(pc.syncConfigForTest()));
        rekey(pc, MASTER, PCS);
        devices.publish(pc);
        assertTrue(preview(pc, null, MACS).formerUnknown());
    }

    @Test
    void afterARekeyByAVersionWithoutSync() throws Exception {
        rekey(mac, MASTER, MACS);
        devices.publish(mac);
        pc.rekeyLikeAnOldVersionForTest();
        RekeyTest.rekey(pc, MASTER, PCS, null, null, false);
        cycle(pc); // writes the index
        assertTrue(preview(pc, null, MACS).formerUnknown());
    }

    // ---- the former master slots

    @Test
    void theyAreKeptOnlySealed() throws Exception {
        Slot former = slot(pc, SlotKind.MASTER);
        String hex = java.util.HexFormat.of().formatHex(former.wrapped());
        rekey(pc, MASTER, PCS);
        Path config = pc.syncConfigForTest();
        assertEquals(1, pc.identityForTest().record().folder().former().size());
        assertFalse(Files.readString(config).contains(hex));
    }

    @Test
    void ownOnesStayBeforeThoseThatWaited() {
        List<FormerMasters.Former> all = List.of();
        all = FormerMasters.and(all, "a", slots(1).getFirst(), slots(3), true);
        all = FormerMasters.and(all, "b", slots(1).getFirst(), slots(1), true);
        assertEquals("[a true true, a false false, a false false, a false false, b true true, b false false]", text(all));
        all = FormerMasters.and(all, "c", slots(1).getFirst(), slots(3), true);
        assertEquals("[a true false, b true false, c true true, c false false, c false false, c false false]", text(all));
        for (String epoch : List.of("d", "e", "f", "g")) {
            all = FormerMasters.and(all, epoch, slots(1).getFirst(), List.of(), true);
        }
        assertEquals("[b true false, c true false, d true true, e true true, f true true, g true true]", text(all));
    }

    @Test
    void anEarlierPassphraseOfTheSameEpochStays() {
        Envelope.UnlockSlot first = slots(1).getFirst();
        Envelope.UnlockSlot second = new Envelope.UnlockSlot(new byte[16], 1, new byte[4], new byte[161]);
        List<FormerMasters.Former> all = FormerMasters.and(List.of(), "a", first, List.of(), true);
        assertEquals("[a true true]", text(FormerMasters.and(all, "a", first, List.of(), true)));
        all = FormerMasters.and(all, "a", second, List.of(), true);
        assertEquals("[a false false, a true true]", text(all));
        assertTrue(SyncJoin.isSame(first, all.getFirst().slot()) && SyncJoin.isSame(second, all.getLast().slot()));
    }

    private static String text(List<FormerMasters.Former> all) {
        return all.stream().map(one -> one.epoch() + " " + one.own() + " " + one.complete()).toList().toString();
    }

    private static List<Envelope.UnlockSlot> slots(int n) {
        return java.util.stream.IntStream.range(0, n).mapToObj(i -> new Envelope.UnlockSlot(new byte[16], 1, new byte[3],
                new byte[161])).toList();
    }
}
