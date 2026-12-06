package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Property tests of the slot invariant (concept 5.1; docs/vault-format-6.md, 4.6) against a model
 * written from the concept's list of allowed sets, not from {@link SlotPolicy}: over random slot
 * sets, and over random sequences of slot operations on a real vault, where every change the
 * invariant refuses must leave the file as it was.
 */
class SlotPolicyPropertyTest {

    @TempDir
    Path dir;

    /**
     * The concept's rule: {@code {M, R}}, {@code {M, R, P…}}, {@code {R, P…}}, each with any number of
     * device slots (at most 16 passkeys and 16 devices, at most one master and one recovery slot);
     * {@code {M}} (with devices) only while the recovery code is due.
     */
    private static boolean allowed(Map<SlotKind, Integer> count, boolean due) {
        int m = count.get(SlotKind.MASTER);
        int r = count.get(SlotKind.RECOVERY);
        int p = count.get(SlotKind.PASSKEY);
        int d = count.get(SlotKind.DEVICE);
        if (m > 1 || r > 1 || p > 16 || d > 16) {
            return false;
        }
        String set = (m == 1 ? "M" : "") + (r == 1 ? "R" : "") + (p > 0 ? "P" : "");
        return List.of("MR", "MRP", "RP").contains(set) || (due && set.equals("M"));
    }

    private static Map<SlotKind, Integer> counts(List<Slot> slots) {
        Map<SlotKind, Integer> count = new EnumMap<>(SlotKind.class);
        for (SlotKind kind : SlotKind.values()) {
            count.put(kind, 0);
        }
        slots.forEach(slot -> count.merge(slot.knownKind().orElseThrow(), 1, Integer::sum));
        return count;
    }

    private static Slot slot(SlotKind kind, Random random) {
        byte[] id = new byte[16];
        random.nextBytes(id);
        return new Slot(id, kind.code(), params(kind, random), new byte[] {1}, new byte[] {1});
    }

    private static byte[] params(SlotKind kind, Random random) {
        byte[] salt = new byte[32];
        random.nextBytes(salt);
        return switch (kind) {
            case MASTER -> new SlotParams.Master(salt, KdfParameters.DEFAULT, null).encode();
            case PASSKEY -> new SlotParams.Passkey(java.util.Arrays.copyOf(salt, 16), salt).encode();
            case RECOVERY -> new SlotParams.Recovery(salt, KdfParameters.DEFAULT, 1 + random.nextInt(100)).encode();
            case DEVICE -> new SlotParams.Device(1 + random.nextInt(2)).encode();
        };
    }

    @Test
    void thePolicyAcceptsExactlyTheAllowedSets() {
        Random random = new Random(51);
        int accepted = 0;
        for (int i = 0; i < 20_000; i++) {
            List<Slot> slots = new ArrayList<>();
            int[] counts = {random.nextInt(3), random.nextInt(3), random.nextInt(4) == 0 ? random.nextInt(18) : random.nextInt(3),
                    random.nextInt(4) == 0 ? random.nextInt(18) : random.nextInt(3)};
            SlotKind[] kinds = {SlotKind.MASTER, SlotKind.RECOVERY, SlotKind.PASSKEY, SlotKind.DEVICE};
            for (int k = 0; k < kinds.length; k++) {
                for (int n = 0; n < counts[k]; n++) {
                    slots.add(slot(kinds[k], random));
                }
            }
            java.util.Collections.shuffle(slots, random);
            boolean due = random.nextBoolean();
            boolean expected = allowed(counts(slots), due);
            try {
                SlotPolicy.check(slots, due);
                assertTrue(expected, "accepted " + counts(slots) + ", due " + due);
                accepted++;
            } catch (SlotPolicyException e) {
                assertTrue(!expected, "refused " + counts(slots) + ", due " + due + ": " + e.getMessage());
            }
        }
        assertTrue(accepted > 1_000, "the sample covers allowed sets too: " + accepted);
    }

    /** Operations on the slot set; each either keeps the invariant (and is written) or is refused (and nothing changes). */
    private enum Operation {
        ADD_PASSKEY, REMOVE_PASSKEY, ADD_DEVICE, REMOVE_DEVICE, REMOVE_MASTER, ADD_MASTER, REPLACE_MASTER,
        REMOVE_RECOVERY, ADD_RECOVERY, REPLACE_RECOVERY, REMOVE_MASTER_AND_ADD_PASSKEY, REMOVE_LAST_PASSKEY
    }

    @Test
    void randomSequencesOfSlotOperationsNeverLeaveAForbiddenSet() throws Exception {
        for (long seed = 1; seed <= 6; seed++) {
            runSequence(seed, seed % 2 == 0);
        }
    }

    private void runSequence(long seed, boolean updated) throws Exception {
        Random random = new Random(seed);
        Path file = dir.resolve("vault-" + seed + ".db");
        FastTestKdf kdf = new FastTestKdf();
        if (updated) {
            NewerFormats.format5(file, kdf, "a long master passphrase"); // {M}: the recovery code is due
        }
        try (SqliteVault vault = SqliteVault.open(file, kdf, new SecureRandom(), true);
             Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            if (updated) {
                vault.unlockVault(master);
            } else {
                TestVaults.create(vault, master);
            }
            for (int step = 0; step < 120; step++) {
                List<Slot> current = vault.slotsForTest();
                boolean due = vault.stateForTest().recoveryCodeRequiredSince().isPresent();
                Operation operation = Operation.values()[random.nextInt(Operation.values().length)];
                List<Slot> removed = new ArrayList<>();
                List<Slot> added = new ArrayList<>();
                switch (operation) {
                    case ADD_PASSKEY -> added.add(vault.slotForTest(SlotKind.PASSKEY, params(SlotKind.PASSKEY, random)));
                    case ADD_DEVICE -> added.add(vault.slotForTest(SlotKind.DEVICE, params(SlotKind.DEVICE, random)));
                    case ADD_MASTER -> added.add(vault.slotForTest(SlotKind.MASTER, params(SlotKind.MASTER, random)));
                    case ADD_RECOVERY -> added.add(vault.slotForTest(SlotKind.RECOVERY, params(SlotKind.RECOVERY, random)));
                    case REMOVE_PASSKEY, REMOVE_LAST_PASSKEY -> pick(current, SlotKind.PASSKEY, random, removed);
                    case REMOVE_DEVICE -> pick(current, SlotKind.DEVICE, random, removed);
                    case REMOVE_MASTER -> pick(current, SlotKind.MASTER, random, removed);
                    case REMOVE_RECOVERY -> pick(current, SlotKind.RECOVERY, random, removed);
                    case REPLACE_MASTER -> {
                        pick(current, SlotKind.MASTER, random, removed);
                        added.add(vault.slotForTest(SlotKind.MASTER, params(SlotKind.MASTER, random)));
                    }
                    case REPLACE_RECOVERY -> {
                        pick(current, SlotKind.RECOVERY, random, removed);
                        added.add(vault.slotForTest(SlotKind.RECOVERY, params(SlotKind.RECOVERY, random)));
                    }
                    case REMOVE_MASTER_AND_ADD_PASSKEY -> {
                        pick(current, SlotKind.MASTER, random, removed);
                        added.add(vault.slotForTest(SlotKind.PASSKEY, params(SlotKind.PASSKEY, random)));
                    }
                }
                List<Slot> next = new ArrayList<>(current);
                next.removeAll(removed);
                next.addAll(added);
                boolean expected = allowed(counts(next), due);
                long generation = vault.generationForTest();
                try {
                    vault.changeSlotsForTest(removed, added);
                    if (!expected) {
                        fail(operation + " made " + counts(next) + " (due " + due + ")");
                    }
                    assertEquals(counts(next), counts(vault.slotsForTest()));
                } catch (SlotPolicyException e) {
                    if (expected) {
                        fail(operation + " refused " + counts(next) + " (due " + due + "): " + e.getMessage());
                    }
                    assertEquals(counts(current), counts(vault.slotsForTest()), "refused: nothing changed");
                    assertEquals(generation, vault.generationForTest(), "refused: nothing written");
                }
                Map<SlotKind, Integer> stored = storedCounts(file);
                assertEquals(counts(vault.slotsForTest()), stored, "the file has exactly the slots in memory");
                assertTrue(allowed(stored, due), "the file is always allowed: " + stored);
            }
        }
    }

    private static void pick(List<Slot> current, SlotKind kind, Random random, List<Slot> into) {
        List<Slot> of = current.stream().filter(slot -> slot.kind() == kind.code()).toList();
        if (!of.isEmpty()) {
            into.add(of.get(random.nextInt(of.size())));
        }
    }

    private static Map<SlotKind, Integer> storedCounts(Path file) throws Exception {
        Map<SlotKind, Integer> count = new EnumMap<>(SlotKind.class);
        for (SlotKind kind : SlotKind.values()) {
            count.put(kind, 0);
        }
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("SELECT kind FROM slots")) {
            while (rows.next()) {
                count.merge(SlotKind.of(rows.getInt(1)).orElseThrow(), 1, Integer::sum);
            }
        }
        return count;
    }
}
