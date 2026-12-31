package app.hatchlock.vault;

import app.hatchlock.crypto.Secret;
import app.hatchlock.sync.LocalMerge;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Two devices of which one changes an unlock method, for the tests of what the other does with it (concept 5.8). */
abstract class HeldSlots {

    @TempDir
    Path dir;
    SyncedDevices devices;
    SqliteVault mac;
    SqliteVault pc;

    @BeforeEach
    void twoDevices() throws Exception {
        devices = new SyncedDevices(dir);
        mac = devices.first("mac", "a.example");
        pc = devices.join("pc", "mac");
        everywhere();
        assertEquals(List.of(), mac.heldSlotChanges());
    }

    @AfterEach
    void close() {
        mac.close();
        pc.close();
    }

    /** Cycles until both devices have seen everything of each other. */
    void everywhere() throws Exception {
        for (SqliteVault vault : List.of(pc, mac, pc, mac, pc)) {
            assertFalse(SyncedDevices.verdicts(devices.cycle(vault)).contains(SnapshotsOutcome.Verdict.CONTRADICTS));
            assertEquals(vault.heldInIndexForTest(), vault.heldSlotChanges(), "what is known is what the index says");
        }
    }

    /** The mac as an unlock finds it. */
    void reopen(Secret master) throws Exception {
        mac.close();
        mac = SqliteVault.open(devices.file("mac"), new app.hatchlock.FastTestKdf(), SyncedDevices.RANDOM);
        mac.unlockVault(master);
    }

    static ReEntry reEntry() {
        return new ReEntry.Master(SyncedDevices.master(), null);
    }

    static Secret secret(String text) {
        return Secret.fromPassphrase(text.toCharArray());
    }

    static Slot passkey(SqliteVault vault, int n) {
        return vault.slotForTest(SlotKind.PASSKEY, new SlotParams.Passkey(new byte[] {(byte) n}, new byte[32]).encode());
    }

    static HeldSlotChange only(SqliteVault vault) {
        List<HeldSlotChange> held = vault.heldSlotChanges();
        assertEquals(1, held.size(), held::toString);
        return held.getFirst();
    }

    static Slot slot(SqliteVault vault, SlotKind kind) {
        return vault.slotsForTest().stream().filter(s -> s.kind() == kind.code()).findFirst().orElseThrow();
    }

    static Set<String> removed(SqliteVault vault) {
        return LocalMerge.removedSlots(vault.stateForTest().json());
    }

    static void newRecoveryCode(SqliteVault vault, ReEntry reEntry) throws Exception {
        try (RecoveryCodeOffer offer = vault.offerRecoveryCode(reEntry)) {
            vault.commitRecoveryCode(TestVaults.confirm(offer));
        }
    }

    static void assertProblem(SlotChangeException.Problem problem, org.junit.jupiter.api.function.Executable call) {
        assertEquals(problem, assertThrows(SlotChangeException.class, call).problem());
    }

    void assertSettled() throws Exception {
        everywhere();
        assertEquals(List.of(), mac.heldSlotChanges());
        assertEquals(List.of(), pc.heldSlotChanges());
        assertEquals(Set.copyOf(mac.slotsForTest()), Set.copyOf(pc.slotsForTest()), "byte for byte");
    }
}
