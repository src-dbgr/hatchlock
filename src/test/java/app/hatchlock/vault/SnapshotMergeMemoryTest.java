package app.hatchlock.vault;

import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.sync.ExchangeFolder.Pulled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.draft;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What a merge of several snapshots allocates (Epsilon never frees it), against what it asks {@link HeapCheck} for. */
class SnapshotMergeMemoryTest {

    @TempDir
    Path dir;

    @Test
    void aMergeOfSnapshotsAllocatesNoMoreThanItAsksFor() throws Exception {
        // devices, entries, bytes of notes, entries edited on each of them, MiB of attachments that they all hold
        int[][] sizes = {{1, 50, 40, 50, 0}, {1, 500, 40, 0, 0}, {3, 100, 40, 100, 0}, {3, 300, 40, 0, 0},
                {3, 60, 3_900, 60, 0}, {3, 200, 3_900, 0, 0}, {5, 100, 1_000, 30, 0}, {2, 40, 40, 10, 4}};
        for (int[] size : sizes) {
            measure(size[0], size[1], size[2], size[3], size[4], false);
        }
        measure(2, 300, 40, 20, 0, true);
        measure(2, 300, 1_500, 0, 0, true);
        measure(2, 300, 1_500, 100, 0, true);
        measure(3, 150, 3_900, 0, 0, true);
    }

    @Test
    void neitherDoManyEntriesOrLongVectors() throws Exception {
        measure(1, 2_000, 40, 0, 0, false);
        longVectors = true;
        measure(1, 200, 40, 0, 0, false);
    }

    /** Every copy keeps attachments of its own: finding what they were made from must not take a look at all others. */
    @Test
    void norDoManySmallAttachmentsOfCopies() throws Exception {
        SyncedDevices devices = new SyncedDevices(Files.createDirectories(dir.resolve("small")));
        try (SqliteVault live = devices.first("live")) {
            for (int i = 0; i < 20; i++) {
                live.add(draft("site-" + i + ".example", "x"), PasswordPolicy.DEFAULT);
            }
            try (SqliteVault peer = devices.join("peer", "live")) {
                for (SqliteVault vault : List.of(live, peer)) {
                    for (Entry entry : vault.entries()) {
                        for (int n = 0; n < 5; n++) {
                            vault.attach(entry.id(), vault == live ? "here" + n : "there" + n, new byte[10]);
                        }
                    }
                }
                devices.publish(peer);
                Pulled pulled = devices.pull(live, device(peer) + ".hlsync");
                long start = HostIndexMemoryTest.allocated();
                SnapshotsOutcome outcome = live.mergeSnapshots(List.of(pulled));
                long used = HostIndexMemoryTest.allocated() - start;
                assertEquals(20, outcome.copies().size());
                assertEquals(5, live.attachments(outcome.copies().getFirst()).size());
                System.out.printf("merge with 20 copies of 5 small attachments each: %d KiB allocated%n", used >> 10);
                assertTrue(used <= 60L << 20, used + " bytes; measured: 34 MiB, and 300 with a look at all others");
            }
        }
    }

    /** A preview, and then the write, which looks for the snapshot again: each within what its checks ask for. */
    @Test
    void norDoesACatchUp() throws Exception {
        for (int[] size : new int[][] {{50, 40, 0}, {1_000, 40, 0}, {300, 3_900, 0}, {40, 40, 6}}) {
            SyncedDevices devices = new SyncedDevices(Files.createDirectories(dir.resolve("rekey-" + size[0] + "-" + size[1] + "-" + size[2])));
            try (SqliteVault mac = devices.first("mac")) {
                List<ImportItem> items = new ArrayList<>();
                for (int i = 0; i < size[0]; i++) {
                    items.add(new ImportItem(draft("site-" + i + ".example", "x".repeat(size[1])), ("stored " + i).toCharArray()));
                }
                mac.importAll(items);
                for (int i = 0; i < size[2]; i++) {
                    mac.attach(mac.entries().get(i).id(), "file.bin", new byte[1 << 20]);
                }
                try (SqliteVault pc = devices.join("pc", "mac")) {
                    for (Entry entry : pc.entries()) {
                        pc.update(entry.id(), draft(entry.draft().site(), "y".repeat(size[1])));
                    }
                    for (int i = 0; i < size[2]; i++) {
                        pc.attach(pc.entries().get(20 + i).id(), "own.bin", new byte[1 << 20]);
                    }
                    mac.allowRekeyWhileSyncingForTest();
                    RekeyTest.rekey(mac, "a long master passphrase", RekeyTest.NEW, null, null, false);
                    devices.publish(mac);
                    VaultRepository.Records here = new VaultRepository(devices.file("pc"), true).records();
                    VaultRepository.Records there = new VaultRepository(devices.file("mac"), true).records();
                    long attached = (long) size[2] << 20;
                    long found = SqliteVault.mergeRecordCost(there.count(), there.bytes()) + SqliteVault.MERGE_CHECK_COST * attached;
                    CatchUpPreview[] preview = new CatchUpPreview[1];
                    try (app.hatchlock.crypto.Secret fresh = app.hatchlock.crypto.Secret.fromPassphrase(RekeyTest.NEW.toCharArray())) {
                        within("preview of a catch-up", size, found + SqliteVault.mergeRecordCost(here.count() + there.count(),
                                here.bytes() + there.bytes()), () -> preview[0] = SyncCatchUp.preview(pc, null, fresh, null, null));
                        assertEquals(size[0], preview[0].copies());
                        within("catch-up", size, found + SqliteVault.takeOverCost(here, there) + (2 + SqliteVault.MERGE_WRITE_COST) * attached,
                                () -> assertEquals(size[0], SyncCatchUp.take(pc, preview[0].shown(), fresh, null, null).copies().size()));
                    }
                }
            }
        }
    }

    private static void within(String what, int[] size, long asked, org.junit.jupiter.api.function.Executable call) throws Exception {
        long start = HostIndexMemoryTest.allocated();
        try {
            call.execute();
        } catch (Exception | Error e) {
            throw e;
        } catch (Throwable e) {
            throw new AssertionError(e);
        }
        long used = HostIndexMemoryTest.allocated() - start;
        System.out.printf("%s with %d entries (%d bytes of notes), %d MiB of attachments on each side: %d KiB allocated, %d KiB asked for%n",
                what, size[0], size[1], size[2], used >> 10, asked >> 10);
        assertTrue(used <= asked, used + " of " + asked);
    }

    private boolean longVectors;

    private void measure(int peers, int entries, int notes, int edited, int mebibytes, boolean empty)
            throws Exception {
        SyncedDevices devices = new SyncedDevices(Files.createDirectories(dir.resolve(
                peers + "-" + entries + "-" + notes + "-" + edited + empty + longVectors)));
        try (SqliteVault live = devices.first("live")) {
            List<ImportItem> items = new ArrayList<>();
            for (int i = 0; i < entries; i++) {
                items.add(new ImportItem(draft("site-" + i + ".example", "x".repeat(notes)), ("stored " + i).toCharArray()));
            }
            if (!empty) {
                live.importAll(items);
            }
            if (longVectors) {
                for (Entry entry : live.entries()) {
                    live.rewriteEntryForTest(entry.id(), v2 -> v2.withExt(SnapshotTest.longVector(v2.rev())));
                }
            }
            List<Path> files = new ArrayList<>(List.of(devices.file("live")));
            List<Pulled> pulled = new ArrayList<>();
            String before = null;
            for (int p = 0; p < peers; p++) {
                try (SqliteVault peer = devices.join("peer " + p, before == null ? "live" : before)) {
                    if (p == 0) {
                        if (empty) { // every entry is new to the vault
                            for (int i = 0; i < entries; i++) { // generated: a token to read in every entry
                                peer.add(items.get(i).draft(), PasswordPolicy.DEFAULT);
                            }
                        }
                        for (int i = 0; i < mebibytes; i++) {
                            peer.attach(peer.entries().get(entries - 1 - i).id(), "file.bin", new byte[1 << 20]);
                        }
                    }
                    for (Entry entry : peer.entries().subList(0, edited)) {
                        peer.update(entry.id(), draft(entry.draft().site(), ("by " + p).repeat(notes / 4)));
                    }
                    devices.publish(peer);
                    pulled.add(devices.pull(live, device(peer) + ".hlsync"));
                    files.add(pulled.getLast().payload());
                }
                before = empty || mebibytes > 0 ? "peer 0" : null;
            }
            long count = 0;
            long bytes = 0;
            for (Path file : files) {
                VaultRepository.Records records = new VaultRepository(file, true).records();
                count += records.count();
                bytes += records.bytes();
            }
            long written = Math.max(entries, (long) edited * peers); // every entry gets its vector, each edit but one a copy
            long asked = SqliteVault.mergeRecordCost(count, bytes) + SqliteVault.mergeWriteCost(written, written * (notes + (longVectors ? 1_000L : 400L)))
                    + ((long) SqliteVault.MERGE_CHECK_COST * peers + SqliteVault.MERGE_WRITE_COST) * mebibytes * (1 << 20);
            long start = HostIndexMemoryTest.allocated();
            live.mergeSnapshots(pulled);
            long used = HostIndexMemoryTest.allocated() - start;
            System.out.printf("merge of %d snapshots of %d entries (%d bytes of notes, %d edited), %d MiB of attachments%s:"
                    + " %d KiB allocated, %d KiB asked for%n", peers, entries, notes, edited, mebibytes,
                    empty ? ", all new" : "", used >> 10, asked >> 10);
            assertTrue(used <= asked, used + " of " + asked);
        }
    }
}
