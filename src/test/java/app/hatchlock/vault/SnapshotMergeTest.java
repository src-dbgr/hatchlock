package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.FastTestKdf;
import app.hatchlock.PasswordManager;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import app.hatchlock.vault.SnapshotsOutcome.Verdict;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.draft;
import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.id;
import static app.hatchlock.vault.SyncedDevices.notes;
import static app.hatchlock.vault.SyncedDevices.verdicts;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Devices that exchange their snapshots through a folder (concept folder-sync 3.4 step 3, 5): every edit reaches every
 * vault, nothing is lost, and all end up equal.
 */
class SnapshotMergeTest {

    @TempDir
    Path dir;
    private SyncedDevices devices;

    @BeforeEach
    void folder() throws Exception {
        devices = new SyncedDevices(dir);
    }

    @Test
    void everyKindOfChangeReachesTheOtherDevice() throws Exception {
        try (SqliteVault mac = devices.first("mac", "a.example", "b.example", "c.example")) {
            UUID deleted = id(mac, "c.example");
            try (SqliteVault pc = devices.join("pc", "mac")) {
                devices.publish(pc);
                edit(mac, "a.example", "two");
                mac.moveToTrash(deleted);
                mac.delete(deleted);
                byte[] content = new byte[40_000];
                SyncedDevices.RANDOM.nextBytes(content);
                mac.attach(id(mac, "b.example"), "scan.pdf", content);
                Token foreign;
                try (Secret master = SyncedDevices.master()) {
                    foreign = new PasswordManager(new FastTestKdf(), SyncedDevices.RANDOM).generate(master,
                            PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 1).getFirst().token();
                    mac.importToken(draft("cli.example", "imported"), foreign, new ReEntry.Master(master, null));
                }
                assertEquals(List.of(Verdict.MERGED), verdicts(mac.mergeSnapshots(List.of(devices.pull(mac, device(pc) + ".hlsync")))));
                devices.publish(mac);

                pc.addStored(draft("d.example", "new"), "a stored password".toCharArray());
                SnapshotsOutcome outcome = pc.mergeSnapshots(List.of(devices.pull(pc, device(mac) + ".hlsync")));
                assertEquals(List.of(Verdict.MERGED), verdicts(outcome));
                assertTrue(outcome.changed() && outcome.news());
                assertEquals(1, outcome.added());
                assertEquals(2, outcome.updated());
                assertEquals(1, outcome.removed());
                assertEquals(List.of(), outcome.copies());
                assertEquals("[two]", notes(pc, "a.example"));
                assertEquals("[new]", notes(pc, "d.example"));
                assertEquals(1, pc.keyringSizeForTest(), "the imported token's key came along");
                AttachmentInfo scan = pc.attachments(id(pc, "b.example")).getFirst();
                assertArrayEquals(content, pc.attachment(id(pc, "b.example"), scan.id()));

                devices.publish(pc);
                mac.mergeSnapshots(List.of(devices.pull(mac, device(pc) + ".hlsync")));
                assertEquals(pc.logicalEntriesForTest(), mac.logicalEntriesForTest());
            }
        }
        try (SqliteVault pc = SyncedDevices.open(devices.file("pc"))) {
            assertEquals(4, pc.entries().size(), "the file verifies at the next unlock");
        }
    }

    @Test
    void twoEditsOfOneEntryAreBothKeptAndBothDevicesAgree() throws Exception {
        try (SqliteVault mac = devices.first("mac", "a.example"); SqliteVault pc = devices.join("pc", "mac")) {
            edit(mac, "a.example", "on the mac");
            edit(pc, "a.example", "on the pc, later");
            devices.publish(mac);
            devices.publish(pc);
            SnapshotsOutcome here = mac.mergeSnapshots(List.of(devices.pull(mac, device(pc) + ".hlsync")));
            SnapshotsOutcome there = pc.mergeSnapshots(List.of(devices.pull(pc, device(mac) + ".hlsync")));
            assertEquals(1, here.copies().size());
            assertEquals(here.copies(), there.copies(), "the same copy under the same id");
            assertEquals("[on the mac, on the pc, later]", notes(mac, "a.example"));
            assertEquals(mac.logicalEntriesForTest(), pc.logicalEntriesForTest());
        }
    }

    /** Merged one after the other, the superseded version would have become a conflict copy. */
    @Test
    void aVersionThatOneOfTheFilesSupersedesMakesNoCopy() throws Exception {
        try (SqliteVault mac = devices.first("mac", "a.example"); SqliteVault pc = devices.join("pc", "mac");
             SqliteVault tablet = devices.join("tablet", "mac")) {
            edit(mac, "a.example", "first");
            String old = devices.publish(mac);
            pc.mergeSnapshots(List.of(devices.pull(pc, old)));
            edit(pc, "a.example", "second");
            String next = devices.publish(pc);
            SnapshotsOutcome outcome = tablet.mergeSnapshots(List.of(devices.pull(tablet, old), devices.pull(tablet, next)));
            assertEquals(List.of(Verdict.MERGED, Verdict.MERGED), verdicts(outcome));
            assertEquals(List.of(), outcome.copies());
            assertEquals("[second]", notes(tablet, "a.example"));
        }
    }

    @Test
    void theSameSnapshotIsMergedOnceAndAHeartbeatIsNoNews() throws Exception {
        try (SqliteVault mac = devices.first("mac", "a.example"); SqliteVault pc = devices.join("pc", "mac")) {
            pc.mergeSnapshots(List.of());
            edit(mac, "a.example", "two");
            String name = devices.publish(mac);
            assertTrue(pc.mergeSnapshots(List.of(devices.pull(pc, name))).news());
            long generation = pc.generationForTest();
            SnapshotsOutcome again = pc.mergeSnapshots(List.of(devices.pull(pc, name)));
            assertEquals(List.of(Verdict.KNOWN), verdicts(again));
            assertFalse(again.changed());
            assertEquals(generation, pc.generationForTest());

            devices.publish(mac); // nothing but a new number
            SnapshotsOutcome heartbeat = pc.mergeSnapshots(List.of(devices.pull(pc, name)));
            assertEquals(List.of(Verdict.MERGED), verdicts(heartbeat));
            assertTrue(heartbeat.changed(), "the number is recorded");
            assertFalse(heartbeat.news(), "two devices would answer each other for ever");
            assertEquals(List.of(Verdict.KNOWN), verdicts(pc.mergeSnapshots(List.of(devices.pull(pc, name)))));
        }
    }

    @Test
    void theFirstMergeWithoutAFileGivesEveryEntryAVector() throws Exception {
        try (SqliteVault mac = devices.first("mac", "a.example", "b.example")) {
            SnapshotsOutcome outcome = mac.mergeSnapshots(List.of());
            assertTrue(outcome.changed());
            assertFalse(outcome.news());
            for (Entry entry : mac.entries()) {
                assertTrue(mac.extForTest(entry.id()).contains("\"sync\":{\"vv\":{}"), mac.extForTest(entry.id()));
            }
            assertFalse(mac.mergeSnapshots(List.of()).changed());
        }
    }

    @Test
    void aSettingAndTheRegistryAreMergedButNoSlot() throws Exception {
        try (SqliteVault mac = devices.first("mac", "a.example"); SqliteVault pc = devices.join("pc", "mac")) {
            pc.setCardNumberHint(false);
            pc.changeSlotsForTest(List.of(), List.of(pc.slotForTest(SlotKind.PASSKEY,
                    new SlotParams.Passkey(new byte[] {1}, new byte[32]).encode())));
            List<String> slots = mac.slotsForTest().stream().map(Slot::idHex).toList();
            SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(devices.pull(mac, devices.publish(pc))));
            assertEquals(List.of("cardNumberHint"), outcome.settings());
            assertFalse(mac.cardNumberHint());
            assertEquals(List.of(device(pc)), outcome.newDevices());
            assertEquals(slots, mac.slotsForTest().stream().map(Slot::idHex).toList());
            assertEquals(1, outcome.slots().pending().size());
        }
    }

    /**
     * Three devices edit, add, delete and sync in random order. In the end every device has merged every other's last
     * snapshot: all are equal, and every version that nobody replaced knowingly is still there.
     */
    @Test
    void devicesThatSyncInAnyOrderEndUpEqualAndLoseNoEdit() throws Exception {
        for (long seed = 1; seed <= 4; seed++) {
            Random random = new Random(seed);
            devices = new SyncedDevices(Files.createDirectories(dir.resolve("seed " + seed)));
            List<SqliteVault> vaults = new ArrayList<>();
            try {
                vaults.add(devices.first("0", "a.example", "b.example", "c.example"));
                vaults.add(devices.join("1", "0"));
                vaults.add(devices.join("2", "0"));
                Set<String> alive = new TreeSet<>(); // versions that were written and neither replaced nor deleted where they were seen
                alive.add("one");
                int written = 0;
                for (int step = 0; step < 24; step++) {
                    SqliteVault vault = vaults.get(random.nextInt(3));
                    List<Entry> entries = vault.entries();
                    Entry entry = entries.get(random.nextInt(entries.size()));
                    switch (random.nextInt(6)) {
                        case 0, 1 -> {
                            String notes = "version " + ++written;
                            Thread.sleep(2);
                            vault.update(entry.id(), draft(entry.draft().site(), notes));
                            alive.add(notes);
                            alive.remove(entry.draft().notes());
                        }
                        case 2 -> {
                            String notes = "version " + ++written;
                            vault.add(draft("new " + written, notes), PasswordPolicy.DEFAULT);
                            alive.add(notes);
                        }
                        case 3 -> {
                            if (entries.size() > 3) {
                                vault.moveToTrash(entry.id());
                                vault.delete(entry.id());
                                alive.remove(entry.draft().notes());
                            }
                        }
                        default -> devices.cycle(vault);
                    }
                }
                for (int round = 0; round < 3; round++) {
                    for (SqliteVault vault : vaults) {
                        devices.cycle(vault);
                    }
                }
                Map<UUID, String> expected = vaults.getFirst().logicalEntriesForTest();
                for (SqliteVault vault : vaults) {
                    assertEquals(expected, vault.logicalEntriesForTest(), "seed " + seed);
                    assertFalse(devices.cycle(vault).news(), "seed " + seed + ": it comes to rest");
                }
                Set<String> left = new TreeSet<>(vaults.getFirst().entries().stream().map(e -> e.draft().notes()).toList());
                alive.remove("one"); // on three entries at once: not told apart
                for (String version : alive) {
                    assertTrue(left.contains(version), "seed " + seed + " lost " + version + ", left " + left);
                }
            } finally {
                vaults.forEach(SqliteVault::close);
            }
        }
    }
}
