package app.hatchlock.sync;

import app.hatchlock.sync.DeviceCounters.Held;
import app.hatchlock.sync.Sequences.Publish;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What this computer remembers of folder sync, and when it may go on under its id (concept folder-sync 3.3). */
class LocalRecordTest {

    private static final String ME = "3f9c01ab";
    private static final String PEER = "a07e55d2";
    private static final String NEW = "77c0de11";
    private static final String SYNC_ID = "ab".repeat(32);
    private static final String EPOCH = "c3a9000000000001";
    private static final String NEXT_EPOCH = "c3a9000000000002";
    private static final String IDENT = "0f".repeat(32);
    private static final String ENTRY = "00000000-0000-4000-8000-000000000001";

    private static LiveState live(String publisher, long sequence, long generation) {
        return new LiveState(SYNC_ID, EPOCH, List.of(EPOCH), publisher, sequence, generation, Set.of());
    }

    private static LiveState rekeyed(long sequence, long generation) {
        return new LiveState(SYNC_ID, NEXT_EPOCH, List.of(EPOCH, NEXT_EPOCH), ME, sequence, generation, Set.of());
    }

    private static HighWater high(long sequence, long generation) {
        return new HighWater(ME, EPOCH, sequence, 4, generation);
    }

    private static List<Held> vault(long counter) {
        return List.of(new Held(ENTRY, Json.parse("{\"sync\":{\"vv\":{\"" + ME + "\":" + counter
                + "},\"base\":[\"00112233aabbccdd\"],\"rev\":9}}"), 9, false));
    }

    private static LocalRecord counted(long counter) {
        return new LocalRecord(DeviceCounters.none(ME).with(vault(counter)), null);
    }

    /** Counter 4 given out, nothing published. */
    private static LocalRecord setUp() {
        return new LocalRecord(DeviceCounters.none("0000beef"), null)
                .syncingThrough(ME, "/home/me/Dropbox", "vault", "Mac", live(PEER, 6, 19)).with(counted(4).counters());
    }

    /** Counter 4 given out, number 7 published at generation 20. */
    private static LocalRecord syncing() {
        return setUp().published(live(ME, 7, 20), IDENT);
    }

    // ------------------------------------------------------------------ text

    @Test
    void withoutFolderSyncTheTextIsWhatEarlierVersionsWriteAndRead() {
        assertEquals("{\"device\":\"3f9c01ab\",\"counters\":{},\"check\":\""
                + "470303ca81f2d548f0aa3fbdf0da64fd4155be54523329be534875a3d6c32a9a\"}\n",
                new LocalRecord(DeviceCounters.none(ME), null).toText());
        String text = counted(4).toText();
        assertTrue(text.matches("\\{\"device\":\"3f9c01ab\",\"counters\":\\{\"[0-9a-f]{32}\":4},\"check\":\"[0-9a-f]{64}\"}\n"), text);
        assertEquals(text, LocalRecord.parse(text).toText());
        assertNull(LocalRecord.parse(text).folder());
    }

    @Test
    void theSetupSurvivesTheTextWithAnyFolderName() {
        for (String folder : List.of("/home/me/Dropbox", "C:\\Users\\me\\\"One\"Drive", "/a}{,\"check\":\"\n\u2028\u0085/ü 🔑")) {
            LocalRecord record = syncing();
            FolderSetup setup = record.folder();
            LocalRecord moved = new LocalRecord(record.counters(), new FolderSetup(setup.vault(), folder, setup.exchange(), setup.label(),
                    setup.epoch(), setup.publishes(), List.of(PEER, NEW), setup.waiting(), List.of("0000beef"), new java.util.TreeMap<>(java.util.Map.of(PEER, HEARD)),
                    List.of("ab".repeat(32)), List.of(new Stranger("x \u2028\".hlsync", "ab".repeat(8), PEER, 3, "cd".repeat(32))),
                    List.of("ef".repeat(8)), List.of("00ff", "01")));
            LocalRecord read = LocalRecord.parse(moved.toText());
            assertEquals(moved.folder(), read.folder());
            assertEquals(moved.toText(), read.toText());
        }
        assertFalse(syncing().toText().contains(SYNC_ID), "the sync id is a secret of the vault");
    }

    @Test
    void halfACharacterInANameIsNoText() {
        assertTrue(WindowsFolder.isText("ü 🔑.hlsync"));
        assertFalse(WindowsFolder.isText("x\uD83D.hlsync"));
        assertFalse(WindowsFolder.isText("\uDD11x.hlsync"));
    }

    private static final WaitingMaster WAITING = new WaitingMaster("ab".repeat(16), "01ff", "00".repeat(92));

    @Test
    void aWaitingMasterStaysWithTheSetupOfItsVault() {
        LocalRecord record = syncing().waitingFor(WAITING);
        LocalRecord read = LocalRecord.parse(record.toText());
        assertEquals(WAITING, read.waiting());
        assertEquals(record.toText(), read.toText());
        assertEquals(syncing().toText(), read.waitingFor(null).toText());
        assertEquals(WAITING, record.published(live(ME, 8, 21), IDENT).waiting());
        assertEquals(WAITING, record.renewed(NEW, live(ME, 7, 20)).waiting());
        assertEquals(WAITING, record.syncingThrough(NEW, "/other", "vault", "Mac", live(ME, 7, 20)).waiting());
        LiveState another = new LiveState("22".repeat(32), live(ME, 7, 20).epoch(), live(ME, 7, 20).chain(), ME, 7, 20, java.util.Set.of(ME));
        assertNull(record.renewed(NEW, another).waiting());
        assertNull(record.syncingThrough(NEW, "/other", "vault", "Mac", another).waiting());
        assertNull(counted(4).waiting());
        for (String[] bad : new String[][] {{"ab", "01", "00"}, {"AB".repeat(16), "01", "00"}, {"ab".repeat(16), "", "00"},
                {"ab".repeat(16), "01", "0"}, {"ab".repeat(16), "01", "00".repeat(513)}}) {
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> new WaitingMaster(bad[0], bad[1], bad[2]));
        }
    }

    @Test
    void theDevicesThatTheUserHasSeenStayWithTheSetupOfItsVault() {
        LocalRecord record = syncing().knowing(List.of(PEER, NEW));
        LocalRecord read = LocalRecord.parse(record.toText());
        assertEquals(List.of(PEER, NEW), read.folder().known());
        assertEquals(record.toText(), read.toText());
        assertEquals(List.of(), syncing().folder().known());
        assertEquals(syncing().toText(), read.knowing(List.of()).toText());
        assertEquals(List.of(PEER, NEW), record.waitingFor(WAITING).published(live(ME, 8, 21), IDENT).folder().known());
        assertEquals(List.of(PEER, NEW), LocalRecord.parse(record.waitingFor(WAITING).toText()).folder().known());
        assertEquals(List.of(PEER, NEW), record.renewed("0000beef", live(ME, 7, 20)).folder().known());
        assertEquals(List.of(PEER, NEW), record.syncingThrough("0000beef", "/other", "vault", "Mac", live(ME, 7, 20)).folder().known());
        LiveState another = new LiveState("22".repeat(32), EPOCH, List.of(EPOCH), ME, 7, 20, Set.of(ME));
        assertEquals(List.of(), record.syncingThrough("0000beef", "/other", "vault", "Mac", another).folder().known());
    }

    @Test
    void whatTheUserGaveUpAndTheFormerMastersStayWithTheSetupOfItsVault() {
        Stranger one = new Stranger("one.hlsync", "ab".repeat(8), PEER, 3, "cd".repeat(32));
        Stranger two = new Stranger("two.hlsync", "ef".repeat(8), PEER, 3, "cd".repeat(32));
        LocalRecord record = syncing().pausedBy(one, Set.of(), List.of()).pausedBy(two, Set.of(), List.of()).remembering(List.of("00ff")).givingUp(List.of("ab".repeat(8)));
        assertEquals(List.of(two), record.folder().strangers());
        LiveState another = new LiveState("22".repeat(32), EPOCH, List.of(EPOCH), ME, 7, 20, Set.of(ME));
        for (LocalRecord next : List.of(LocalRecord.parse(record.toText()), record.waitingFor(WAITING), record.knowing(List.of(PEER)),
                record.hearing(new java.util.TreeMap<>()), record.ignoring(two, null), record.published(live(ME, 8, 21), IDENT),
                record.renewed(NEW, live(ME, 7, 20)), record.pausedBy(one, Set.of(), List.of()),
                record.syncingThrough(NEW, "/other", "vault", "Mac", live(ME, 7, 20)))) {
            assertEquals(List.of("ab".repeat(8)), next.folder().givenUp());
            assertEquals(List.of("00ff"), next.folder().former());
        }
        FolderSetup other = record.syncingThrough(NEW, "/other", "vault", "Mac", another).folder();
        assertEquals(List.of(), other.givenUp());
        assertEquals(List.of(), other.former());

        LocalRecord full = syncing();
        for (int i = 0; i < 16; i++) {
            full = full.pausedBy(new Stranger(i + ".hlsync", "ab".repeat(8), PEER, 3, "cd".repeat(32)), Set.of(), List.of(EPOCH));
        }
        assertEquals(full, full.pausedBy(two, Set.of(), List.of(EPOCH)), "no room");
        assertEquals(List.of(two), full.pausedBy(two, Set.of(), List.of("ab".repeat(8))).folder().strangers(), "those of a former epoch take none");

        LocalRecord many = record;
        for (int i = 0; i < 70; i++) {
            many = many.givingUp(List.of(String.format("%016x", i)));
        }
        many = LocalRecord.parse(many.givingUp(List.of(String.format("%016x", 6))).toText());
        assertEquals(64, many.folder().givenUp().size());
        assertEquals(String.format("%016x", 7), many.folder().givenUp().getFirst());
        assertEquals(String.format("%016x", 6), many.folder().givenUp().getLast());
    }

    private static final FolderSetup.Heard HEARD = new FolderSetup.Heard("c3a9000000000001", 7, java.time.Instant.parse("2026-12-14T10:02:00.123456789Z"));

    @Test
    void whatWasHeardOfTheOthersStaysWithTheSetupOfItsVault() {
        java.util.TreeMap<String, FolderSetup.Heard> all = new java.util.TreeMap<>();
        for (int i = 0; i < 32; i++) {
            all.put(String.format("%08x", i), new FolderSetup.Heard(EPOCH, i == 0 ? Json.MAX_INTEGER : i,
                    java.time.Instant.parse(i % 2 == 0 ? "2026-12-14T10:02:00Z" : "2026-12-14T10:02:00.000001Z")));
        }
        for (LocalRecord record : List.of(syncing().hearing(all), syncing().hearing(all).knowing(List.of(PEER)),
                syncing().hearing(all).waitingFor(WAITING), syncing().waitingFor(WAITING).knowing(List.of(PEER)).hearing(all))) {
            LocalRecord read = LocalRecord.parse(record.toText());
            assertEquals(record.folder(), read.folder());
            assertEquals(all, read.folder().heard());
            assertEquals(record.toText(), read.toText());
            assertEquals(all, record.published(live(ME, 8, 21), IDENT).folder().heard());
            assertEquals(all, record.renewed("0000beef", live(ME, 7, 20)).folder().heard());
            assertEquals(all, record.syncingThrough("0000beef", "/other", "vault", "Mac", live(ME, 7, 20)).folder().heard());
        }
        assertEquals(syncing().toText(), syncing().hearing(all).hearing(new java.util.TreeMap<>()).toText());
        LiveState another = new LiveState("22".repeat(32), EPOCH, List.of(EPOCH), ME, 7, 20, Set.of(ME));
        assertEquals(java.util.Map.of(), syncing().hearing(all).syncingThrough("0000beef", "/other", "vault", "Mac", another).folder().heard());
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> new FolderSetup.Heard(EPOCH, 0, HEARD.at()), "nothing is written that is not read again");
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> new FolderSetup.Heard(EPOCH, 1, java.time.Instant.MAX));
    }

    @Test
    void aTextChangedInAnyPlaceIsNotRead() {
        for (String text : List.of(counted(4).toText(), syncing().toText(), syncing().knowing(List.of(PEER)).toText(),
                syncing().waitingFor(WAITING).toText())) {
            for (int i = 0; i < text.length(); i++) {
                char other = text.charAt(i) == '1' ? '2' : '1';
                assertNull(LocalRecord.parse(text.substring(0, i) + other + text.substring(i + 1)), "at " + i);
                assertNull(LocalRecord.parse(text.substring(0, i)), "cut at " + i);
            }
        }
        String high = high(7, 20).toText();
        assertEquals(high(7, 20), HighWater.parse(high));
        for (int i = 0; i < high.length(); i++) {
            char other = high.charAt(i) == '1' ? '2' : '1';
            assertNull(HighWater.parse(high.substring(0, i) + other + high.substring(i + 1)), "at " + i);
        }
    }

    // ------------------------------------------------------------------ the device id

    @Test
    void theIdStaysWhileTheVaultOnlyGoesForward() {
        LocalRecord record = syncing();
        assertTrue(record.agreesWith(high(7, 20), vault(4), live(ME, 7, 20)));
        assertTrue(record.agreesWith(high(7, 20), vault(4), live(ME, 7, 25)), "a version without sync wrote");
        assertTrue(record.agreesWith(high(7, 20), vault(4), live(ME, 8, 21)), "a crash before the number was recorded");
        assertTrue(record.agreesWith(high(6, 19), vault(4), live(ME, 7, 20)), "a crash between the two files");
        assertTrue(record.agreesWith(high(7, 20), vault(4), rekeyed(0, 21)), "a re-key");
        assertTrue(record.agreesWith(high(7, 20), vault(4), live(PEER, 9, 30)), "computers that take turns on one file");
    }

    @Test
    void aVaultThatWentBackCostsTheId() {
        LocalRecord record = syncing();
        assertFalse(record.agreesWith(null, vault(4), live(ME, 7, 20)), "no high-water file: this computer was restored");
        assertFalse(record.agreesWith(new HighWater(PEER, EPOCH, 7, 4, 20), vault(4), live(ME, 7, 20)), "of another id");
        assertFalse(record.agreesWith(high(7, 21), vault(4), live(ME, 7, 20)), "an older generation");
        assertFalse(record.agreesWith(high(8, 20), vault(4), live(ME, 7, 20)), "an older number");
        assertFalse(record.agreesWith(high(6, 19), vault(4), live(ME, 6, 20)), "an older number than the publishes");
        assertFalse(record.agreesWith(high(7, 20), vault(3), live(ME, 7, 20)), "a lower counter");
        assertFalse(record.agreesWith(high(7, 20), vault(5), live(ME, 7, 20)), "a counter from elsewhere");
        assertFalse(record.agreesWith(high(7, 20), vault(3), live(PEER, 9, 30)), "another device's vault in its place");
        assertFalse(record.published(rekeyed(1, 21), IDENT).agreesWith(new HighWater(ME, NEXT_EPOCH, 1, 4, 21), vault(4),
                live(ME, 7, 30)), "from before a re-key, whatever its generation");
        assertFalse(record.agreesWith(high(8, 20), vault(4), live(PEER, 9, 30)), "an old record: a number is missing");
        assertFalse(record.agreesWith(new HighWater(ME, EPOCH, 7, 5, 20), vault(4), live(PEER, 9, 30)), "a counter is missing");
        assertTrue(counted(4).agreesWith(null, vault(4), live(PEER, 9, 30)), "without folder sync only the counters count");
    }

    @Test
    void aNewIdKeepsTheFolderAndRemembersTheOldOne() {
        LocalRecord renewed = syncing().renewed(NEW, live(ME, 6, 18));
        assertEquals(NEW, renewed.device());
        assertEquals("/home/me/Dropbox", renewed.folder().folder());
        assertEquals(List.of(), renewed.folder().publishes());
        assertEquals(List.of(ME), renewed.folder().retire());
        HighWater high = new HighWater(NEW, EPOCH, 0, 0, 18);
        assertTrue(renewed.agreesWith(high, List.of(), live(ME, 6, 18)));
        assertTrue(renewed.agreesWith(high, List.of(), live(ME, 6, 19)), "the vault names the old id until the next publish");
        assertEquals(1, renewed.nextSequence(high, live(ME, 6, 19)), "its numbers start anew");

        LocalRecord published = renewed.published(live(NEW, 1, 20), IDENT);
        assertTrue(published.agreesWith(new HighWater(NEW, EPOCH, 1, 0, 20), List.of(), live(NEW, 1, 20)));
        assertFalse(published.agreesWith(new HighWater(NEW, EPOCH, 1, 0, 20), List.of(), live(ME, 6, 19)), "back before it");
        assertEquals(List.of(ME), published.folder().retire(), "until the registry has it");
    }

    @Test
    void anIdOfAnotherDeviceIsNeverRetired() {
        LocalRecord unpublished = setUp();
        assertEquals(List.of(), unpublished.renewed(NEW, live(PEER, 9, 30)).folder().retire());
        assertEquals(List.of(ME), syncing().renewed(NEW, live(PEER, 9, 30)).folder().retire());
    }

    /** The old id may have published before, under numbers that a record without a setup does not know. */
    @Test
    void turningSyncOnAlwaysTakesANewId() {
        LocalRecord on = counted(4).syncingThrough(NEW, "/f", "vault", "Mac", live(ME, 6, 19));
        assertEquals(NEW, on.device());
        assertEquals(0, on.counters().total());
        assertEquals(List.of(ME), on.folder().retire(), "the vault names it");
        assertEquals(List.of(), counted(4).syncingThrough(NEW, "/f", "vault", "Mac", live(PEER, 6, 19)).folder().retire());
        LocalRecord moved = syncing().syncingThrough(NEW, "/other", "vault", "Mac", live(PEER, 9, 30));
        assertEquals(List.of(ME), moved.folder().retire(), "it published");
        assertEquals("/other", moved.folder().folder());
        assertEquals(1, moved.nextSequence(null, live(PEER, 9, 30)));
        LocalRecord again = moved.syncingThrough(PEER, "/other", "vault", "Mac", live(ME, 9, 30));
        assertEquals(List.of(ME), again.folder().retire(), "kept");
        LiveState registered = new LiveState(SYNC_ID, EPOCH, List.of(EPOCH), PEER, 6, 19, Set.of(ME));
        assertEquals(List.of(ME), counted(4).syncingThrough(NEW, "/f", "vault", "Mac", registered).folder().retire(),
                "the registry names it");
    }

    @Test
    void theVaultHoldsTheLastSnapshotOnlyIfItNamesIt() {
        assertTrue(syncing().holdsLastPublish(live(ME, syncing().folder().lastSequence(EPOCH), 30)));
        assertFalse(syncing().holdsLastPublish(live(ME, syncing().folder().lastSequence(EPOCH) - 1, 30)));
        assertFalse(syncing().holdsLastPublish(live(PEER, 100, 30)));
        assertFalse(counted(4).holdsLastPublish(live(ME, 6, 19)), "without a setup nobody knows");
        LocalRecord fresh = counted(4).syncingThrough(NEW, "/f", "vault", "Mac", live(PEER, 6, 19));
        assertTrue(fresh.holdsLastPublish(live(PEER, 6, 19)), "never published");
    }

    @Test
    void anotherVaultUnderTheSameNameGetsANewIdAndNoSetup() {
        LocalRecord record = syncing();
        for (LiveState other : List.of(new LiveState("cd".repeat(32), EPOCH, List.of(EPOCH), ME, 7, 20, Set.of()),
                new LiveState(null, EPOCH, List.of(EPOCH), null, 0, 20, Set.of()))) {
            assertFalse(record.agreesWith(high(7, 20), vault(4), other));
            assertNull(record.renewed(NEW, other).folder());
        }
    }

    // ------------------------------------------------------------------ sequence numbers

    @Test
    void theNextNumberIsAboveEveryNumberKnown() {
        LocalRecord record = syncing();
        assertEquals(8, record.nextSequence(high(7, 20), live(ME, 7, 20)));
        assertEquals(10, record.nextSequence(high(7, 20), live(ME, 9, 22)), "the vault: a crash after its transaction");
        assertEquals(12, record.nextSequence(high(11, 20), live(ME, 7, 20)), "the high-water file");
        assertEquals(8, record.nextSequence(high(2, 20), live(ME, 3, 20)), "the publishes");
        assertEquals(8, record.nextSequence(high(7, 20), live(PEER, 500, 20)), "never a peer's");
        assertEquals(1, record.nextSequence(high(7, 20), rekeyed(0, 21)), "a new epoch");
        assertThrows(IllegalStateException.class,
                () -> record.nextSequence(high(7, 20), live(ME, Json.MAX_INTEGER, 20)));
    }

    @Test
    void theLastSixteenPublishesOfTheEpochAreKept() {
        LocalRecord record = syncing();
        assertThrows(IllegalStateException.class, () -> record.published(live(ME, 7, 21), IDENT), "a number used twice");
        assertThrows(IllegalStateException.class, () -> record.published(live(PEER, 9, 21), IDENT), "a peer's");
        LocalRecord many = record;
        for (long seq = 8; seq <= 30; seq++) {
            many = many.published(live(ME, seq, 13 + seq), IDENT);
        }
        assertEquals(16, many.folder().publishes().size());
        assertEquals(new Publish(15, IDENT), many.folder().publishes().getFirst());
        assertEquals(new Publish(30, IDENT), many.folder().publishes().getLast());
        LocalRecord next = many.published(rekeyed(1, 50), IDENT);
        assertEquals(List.of(new Publish(1, IDENT)), next.folder().publishes());
        assertNotEquals(many.folder().epoch(), next.folder().epoch());
    }
}
