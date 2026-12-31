package app.hatchlock.vault;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Another computer that appears in the registry is announced until the user has seen it (concept folder-sync 5.8, 9.3). */
class NewDevicesTest extends HeldSlots {

    private int news;

    private void listen() {
        mac.syncEvents(new SqliteVault.SyncEvents() {
            @Override
            public void unlocked() {
            }

            @Override
            public void committed() {
            }

            @Override
            public void merged() {
            }

            @Override
            public void slotChanges() {
                news++;
            }

            @Override
            public void locked() {
            }
        });
    }

    private static List<String> labels(SqliteVault vault) {
        return vault.newDevices().stream().map(SyncDetails.NewDevice::label).toList();
    }

    private static void seen(SqliteVault vault) {
        vault.seenDevices(vault.newDevices().stream().map(SyncDetails.NewDevice::id).toList());
    }

    private void reopenMac() throws Exception {
        reopen(SyncedDevices.master());
    }

    @Test
    void itIsAnnouncedUntilTheUserHasSeenItAlsoAfterARestart() throws Exception {
        SyncDetails.NewDevice found = mac.newDevices().getFirst();
        assertEquals(List.of("pc"), labels(mac));
        assertEquals(SyncedDevices.device(pc), found.id());
        reopenMac();
        assertEquals(List.of(found), mac.newDevices());
        SyncedDevices.edit(mac, "a.example", "an edit");
        devices.cycle(mac);
        assertEquals(List.of(found), mac.newDevices());

        byte[] vault = Files.readAllBytes(devices.file("mac"));
        seen(mac);
        assertEquals(List.of(), mac.newDevices());
        reopenMac();
        assertEquals(List.of(), mac.newDevices());
        assertEquals(java.util.HexFormat.of().formatHex(vault),
                java.util.HexFormat.of().formatHex(Files.readAllBytes(devices.file("mac"))), "only this computer's own file");
        assertEquals(List.of("mac"), labels(pc), "each computer asks its own user");
    }

    @Test
    void itTellsWhenThereIsAnotherOneAndOnlyThen() throws Exception {
        seen(mac);
        listen();
        SyncedDevices.edit(pc, "a.example", "an edit");
        everywhere();
        assertEquals(0, news);
        try (SqliteVault nas = devices.join("nas", "pc")) {
            devices.cycle(nas);
            devices.cycle(mac);
            assertEquals(1, news);
            assertEquals(List.of("nas"), labels(mac));
            seen(mac);
            assertEquals(2, news, "for the other tabs");
            seen(mac);
            assertEquals(2, news);
        }
    }

    /** What the user was not shown is still announced. */
    @Test
    void onlyWhatWasShownIsSeen() throws Exception {
        String shown = mac.newDevices().getFirst().id();
        try (SqliteVault nas = devices.join("nas", "pc")) {
            devices.cycle(nas);
            devices.cycle(mac);
            mac.seenDevices(List.of(shown, "00000000", "no id"));
            assertEquals(List.of("nas"), labels(mac));
            assertEquals(List.of(shown), mac.identityForTest().record().folder().known(), "nothing that is not in the registry");
        }
    }

    @Test
    void aKnownOneThatIsRemovedIsNoNews() throws Exception {
        seen(mac);
        leave(pc);
        devices.cycle(mac);
        assertEquals(List.of(), mac.newDevices());
    }

    private static void leave(SqliteVault vault) {
        assertNull(new SyncCycle(vault, java.time.InstantSource.system()).leave(vault.syncToken()).problem());
    }

    /** Its first and only snapshot brings edits and marks its own id: the edits are merged, so the user hears of it. */
    @Test
    void oneThatComesAndLeavesAtOnceIsAnnounced() throws Exception {
        seen(mac);
        listen();
        try (SqliteVault stranger = devices.join("stranger", "pc")) {
            SyncedDevices.edit(stranger, "a.example", "by a stranger");
            String id = SyncedDevices.device(stranger);
            leave(stranger);
            devices.cycle(mac);
            assertEquals("[by a stranger]", SyncedDevices.notes(mac, "a.example"));
            assertEquals(1, news);
            SyncDetails.NewDevice found = mac.newDevices().getFirst();
            assertEquals(1, mac.newDevices().size());
            assertEquals(id, found.id());
            assertNull(found.label());
            assertNull(found.added());
            org.junit.jupiter.api.Assertions.assertNotNull(found.removed());
            seen(mac);
            assertEquals(List.of(), mac.newDevices());
        }
    }

    /** This computer after its vault was restored: new to the others, not to itself, and it still knows the others. */
    @Test
    void anotherIdOfThisComputerIsNoNewOne() throws Exception {
        seen(mac);
        seen(pc);
        String old = SyncedDevices.device(mac);
        Path backup = dir.resolve("backup.db");
        mac.close();
        Files.copy(devices.file("mac"), backup);
        reopenMac();
        SyncedDevices.edit(mac, "a.example", "after the backup");
        mac.close();
        Files.copy(backup, devices.file("mac"), StandardCopyOption.REPLACE_EXISTING);
        reopenMac();
        assertNotEquals(old, SyncedDevices.device(mac));
        assertEquals(List.of(), mac.newDevices());
        mac.registerDevice(Set.of());
        assertEquals(List.of(), mac.newDevices());
        everywhere();
        assertEquals(List.of(), mac.newDevices());
        assertEquals(List.of(SyncedDevices.device(mac)), pc.newDevices().stream().map(SyncDetails.NewDevice::id).toList());
    }

    @Test
    void anotherFolderChangesNothing() throws Exception {
        String shown = mac.newDevices().getFirst().id();
        mac.setUpSync(Files.createDirectories(dir.resolve("other")), "family", "mac");
        assertEquals(List.of("pc"), labels(mac), "still to be answered");
        mac.seenDevices(List.of(shown));
        mac.setUpSync(Files.createDirectories(dir.resolve("third")), "family", "mac");
        assertEquals(List.of(), mac.newDevices());
    }

    /** Whoever was removed before a set-up is history; every active computer is asked about, also after "Stop at once". */
    @Test
    void aNewSetUpAsksAboutTheActiveOnesOnly() throws Exception {
        seen(mac);
        leave(mac);
        assertThrows(IllegalStateException.class, mac::newDevices);
        assertThrows(IllegalStateException.class, () -> mac.seenDevices(List.of()));
        mac.setUpSync(devices.exchange().getParent(), "family", "mac");
        assertEquals(List.of("pc"), labels(mac), "not the former id of this computer");
        seen(mac);
        mac.forgetSync(mac.syncToken());
        mac.setUpSync(devices.exchange().getParent(), "family", "mac");
        assertEquals(Set.of("pc", "mac"), Set.copyOf(labels(mac)), "its former id is still in use for all that anyone knows");
    }

    @Test
    void aManualMergeTellsAsWell() throws Exception {
        seen(mac);
        try (SqliteVault nas = devices.join("nas", "pc")) {
            devices.cycle(nas);
        }
        Path copy = dir.resolve("copy.db");
        Files.copy(devices.file("nas"), copy);
        listen();
        mac.mergeCopy(copy);
        assertNotEquals(0, news);
        assertEquals(List.of("nas"), labels(mac));
    }

    /** If it cannot be recorded, it is still announced, and the vault goes on. */
    @Test
    void aFailureLeavesItAnnounced() throws Exception {
        Path sync = mac.syncConfigForTest().getParent();
        Path aside = sync.resolveSibling("sync-aside");
        Files.move(sync, aside);
        Files.writeString(sync, "no folder");
        String id = mac.newDevices().getFirst().id();
        assertThrows(VaultStorageException.class, () -> mac.seenDevices(List.of(id)));
        assertEquals(List.of("pc"), labels(mac));
        Files.delete(sync);
        Files.move(aside, sync);
        mac.seenDevices(List.of(id));
        assertEquals(List.of(), mac.newDevices());
    }

    @Test
    void aLockedVaultSaysNothing() {
        mac.lockVault();
        assertThrows(RuntimeException.class, mac::newDevices);
        assertThrows(RuntimeException.class, () -> mac.seenDevices(List.of()));
    }
}
