package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Device slots in the Java app (docs/concepts/device-slot.md, sections 6, 7 and phase J of 17): the fixture vault with
 * odd meta values opens, stays writable and lists every slot, the odd values shown as unknown or cut; only device slots
 * of version 1 are removed, in one transaction that keeps every other slot byte-identical; master, recovery, passkey
 * and slots of newer versions never.
 */
class DeviceSlotsTest {

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private Path fixture() {
        Path file = dir.resolve("vault.db");
        DeviceSlotFixture.create(file, kdf);
        return file;
    }

    private static Secret master() {
        return Secret.fromPassphrase(DeviceSlotFixture.MASTER.toCharArray());
    }

    private SqliteVault unlocked(Path file) throws Exception {
        SqliteVault vault = new SqliteVault(file, kdf, new SecureRandom());
        try (Secret master = master()) {
            vault.unlockVault(master);
        }
        return vault;
    }

    private static SlotInfo find(List<SlotInfo> list, String id) {
        return list.stream().filter(s -> s.id().equals(id)).findFirst().orElseThrow();
    }

    @Test
    void theFixtureOpensStaysWritableAndListsEverySlot() throws Exception {
        Path file = fixture();
        try (SqliteVault vault = unlocked(file)) {
            assertTrue(vault.readOnly().isEmpty(), "odd meta values never make a vault read-only");
            assertEquals(new SlotSummary(true, false, 0, true, 3, 0), vault.slots());
            vault.add(new EntryDraft("b.example", "", "", ""), PasswordPolicy.DEFAULT); // writable
            List<SlotInfo> list = vault.slotList();
            assertEquals(List.of("master", "recovery", "device", "device", "device"), list.stream().map(SlotInfo::kind).toList());

            SlotInfo passcode = find(list, DeviceSlotFixture.PASSCODE);
            assertEquals("Work Mac", passcode.label());
            assertEquals(Instant.parse("2026-12-01T09:00:00Z"), passcode.created());
            assertEquals("macOS", passcode.platform());
            assertEquals("passcode", passcode.protection());
            assertEquals("Mac", passcode.model());
            assertEquals("se-hybrid-1", passcode.construction());
            assertFalse(passcode.protectionUnknown() || passcode.modelUnknown() || passcode.constructionUnknown());
            assertEquals("01010101", passcode.shortId());
            assertTrue(passcode.removable());
            assertFalse(passcode.newer());

            SlotInfo odd = find(list, DeviceSlotFixture.ODD);
            assertEquals("iOS", odd.platform());
            assertNull(odd.protection(), "a protection this version does not know is never shown as biometric");
            assertTrue(odd.protectionUnknown());
            assertEquals("iPhone", odd.model());
            assertTrue(odd.removable());

            SlotInfo wrong = find(list, DeviceSlotFixture.WRONG_TYPES);
            assertEquals("", wrong.label());
            assertNull(wrong.created());
            assertNull(wrong.protection());
            assertTrue(wrong.protectionUnknown(), "protection 7: unknown, never refused");
            assertEquals("M".repeat(SlotInfo.MAX_MODEL), wrong.model(), "cut to 64 code units, never refused");
            assertFalse(wrong.modelUnknown());
            assertNull(wrong.construction());
            assertTrue(wrong.constructionUnknown());
            assertTrue(wrong.removable());

            for (SlotInfo slot : list.subList(0, 2)) {
                assertFalse(slot.removable(), slot.kind());
                assertNull(slot.platform());
                assertNull(slot.protection());
            }
        }
        try (SqliteVault vault = unlocked(file)) {
            assertEquals(2, vault.entries().size(), "the write went to the file");
            assertEquals(5, vault.slotList().size());
        }
    }

    @Test
    void aModelIsNeverCutInsideASurrogatePair() {
        String model = "a".repeat(SlotInfo.MAX_MODEL - 1) + "😀"; // 65 code units, the pair across the cut
        byte[] id = new byte[16];
        Slot slot = new Slot(id, SlotKind.DEVICE.code(), new SlotParams.Device(1).encode(), new byte[1], new byte[1]);
        SlotMeta meta = SlotMeta.parse(("{\"model\":\"" + model + "\"}").getBytes(java.nio.charset.StandardCharsets.UTF_8));
        SlotInfo info = SlotInfo.of(slot, meta);
        assertEquals("a".repeat(SlotInfo.MAX_MODEL - 1), info.model());
        assertNull(info.protection());
        assertTrue(info.protectionUnknown(), "missing: unknown, never biometric");
        assertNull(info.construction());
        assertFalse(info.constructionUnknown(), "absent is not unknown");
    }

    @Test
    void aLiteralUnknownIsAModelAndOtherTypesAreFlagged() {
        Slot slot = new Slot(new byte[16], SlotKind.DEVICE.code(), new SlotParams.Device(2).encode(), new byte[1], new byte[1]);
        SlotInfo literal = SlotInfo.of(slot, SlotMeta.parse(
                "{\"model\":\"unknown\",\"protection\":\"unknown\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        assertEquals("unknown", literal.model());
        assertFalse(literal.modelUnknown(), "a model called unknown is a model");
        assertTrue(literal.protectionUnknown());
        SlotInfo typed = SlotInfo.of(slot, SlotMeta.parse(
                "{\"model\":{\"a\":1},\"construction\":1.50}".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        assertNull(typed.model());
        assertTrue(typed.modelUnknown());
        assertTrue(typed.constructionUnknown());
    }

    /** {@code n} nested arrays around 1: an undefined value of depth n (8.1 counts the value itself as 1). */
    private static String nested(int n) {
        return "[".repeat(n) + "1" + "]".repeat(n);
    }

    @Test
    void metaValuesFollowTheRulesOfUndefinedValues() {
        for (String key : List.of("model", "protection", "construction", "later")) {
            SlotMeta.parse(("{\"" + key + "\":" + nested(32) + "}").getBytes(java.nio.charset.StandardCharsets.UTF_8));
            assertThrows(IllegalArgumentException.class, () -> SlotMeta.parse(("{\"" + key + "\":" + nested(33) + "}")
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8)), key + " 33 deep");
            assertThrows(IllegalArgumentException.class, () -> SlotMeta.parse(("{\"" + key + "\":" + "1".repeat(101) + "}")
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8)), key + ": a number literal of 101 characters");
            SlotMeta.parse(("{\"" + key + "\":" + "1".repeat(100) + "}").getBytes(java.nio.charset.StandardCharsets.UTF_8));
            assertThrows(IllegalArgumentException.class, () -> SlotMeta.parse(("{\"" + key + "\":\"\\ud800\"}")
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8)), key + ": an unpaired surrogate");
        }
    }

    @Test
    void aVaultWithAMetaValueTooDeepIsDamaged() throws Exception {
        Path file = fixture();
        try (SqliteVault vault = unlocked(file)) {
            // written past the writer's checks (as a buggy or hostile writer could): the reader must refuse it
            byte[] id = HexFormat.of().parseHex("04040404040404040404040404040404");
            vault.addRawSlotWithMetaForTest(id, SlotKind.DEVICE, new SlotParams.Device(1).encode(),
                    Format6VectorsTest.bytes("a wrap", 161), ("{\"model\":" + nested(33) + "}")
                            .getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        assertThrows(VaultCorruptedException.class, () -> unlocked(file).close());
    }

    @Test
    void removingADeviceSlotIsOneTransactionAndKeepsTheOthers() throws Exception {
        Path file = fixture();
        try (SqliteVault vault = unlocked(file)) {
            List<Slot> before = vault.slotsForTest();
            long generation = vault.generationForTest();
            try (Secret wrong = Secret.fromPassphrase("not the master passphrase".toCharArray())) {
                assertThrows(WrongMasterException.class,
                        () -> vault.removeDeviceSlot(new ReEntry.Master(wrong, null), DeviceSlotFixture.ODD));
            }
            assertEquals(generation, vault.generationForTest(), "a wrong re-entry changes nothing");
            SlotInfo removed;
            try (Secret master = master()) {
                removed = vault.removeDeviceSlot(new ReEntry.Master(master, null), DeviceSlotFixture.ODD.toUpperCase());
            }
            assertEquals(DeviceSlotFixture.ODD, removed.id());
            assertEquals(generation + 1, vault.generationForTest(), "one transaction");
            List<Slot> after = vault.slotsForTest();
            List<Slot> expected = new ArrayList<>(before);
            expected.removeIf(slot -> slot.idHex().equals(DeviceSlotFixture.ODD));
            assertEquals(sorted(expected), sorted(after), "every other slot byte-identical");
            assertEquals(2, vault.slots().devices());
            try (Secret master = master()) {
                RefusedException again = assertThrows(RefusedException.class,
                        () -> vault.removeDeviceSlot(new ReEntry.Master(master, null), DeviceSlotFixture.ODD));
                assertEquals(Code.SLOT_NOT_FOUND, again.code());
            }
        }
        try (SqliteVault vault = unlocked(file)) {
            assertEquals(List.of(DeviceSlotFixture.PASSCODE, DeviceSlotFixture.WRONG_TYPES),
                    vault.slotList().stream().filter(s -> s.kind().equals("device")).map(SlotInfo::id).toList());
        }
    }

    private static List<String> sorted(List<Slot> slots) {
        return slots.stream().map(s -> s.idHex() + s.kind() + HexFormat.of().formatHex(s.params())
                + HexFormat.of().formatHex(s.wrapped()) + HexFormat.of().formatHex(s.meta())).sorted().toList();
    }

    @Test
    void masterRecoveryPasskeysAndNewerSlotsAreNeverRemoved() throws Exception {
        Path file = fixture();
        Random random = new Random(4);
        byte[] salt = new byte[32];
        random.nextBytes(salt);
        try (SqliteVault vault = unlocked(file)) {
            vault.changeSlotsForTest(List.of(), List.of(
                    vault.slotForTest(SlotKind.PASSKEY, new SlotParams.Passkey(java.util.Arrays.copyOf(salt, 16), salt).encode())));
            String passkey = vault.slotList().stream().filter(s -> s.kind().equals("passkey")).findFirst().orElseThrow().id();
            String masterId = vault.slotList().get(0).id();
            String recoveryId = vault.slotList().stream().filter(s -> s.kind().equals("recovery")).findFirst().orElseThrow().id();
            long generation = vault.generationForTest();
            for (Map.Entry<String, String> refused : Map.of(masterId, "master", recoveryId, "recovery", passkey, "passkey").entrySet()) {
                try (Secret master = master()) {
                    RefusedException e = assertThrows(RefusedException.class,
                            () -> vault.removeDeviceSlot(new ReEntry.Master(master, null), refused.getKey()));
                    assertEquals(Code.SLOT_NOT_REMOVABLE, e.code());
                    assertEquals(refused.getValue(), e.data().get("kind"));
                }
            }
            assertEquals(generation, vault.generationForTest(), "nothing written");

        }
        // slots of a newer version: an unknown kind, a device slot of parameter version 2, a reserved platform (each in a
        // vault of its own: the first such slot makes a vault read-only, so no second one can be written)
        Map<Integer, byte[]> newer = Map.of(9, new byte[] {1, 2, 3}, SlotKind.DEVICE.code(), new byte[] {2, 1},
                -SlotKind.DEVICE.code(), new byte[] {1, 3});
        int n = 0;
        for (Map.Entry<Integer, byte[]> slot : newer.entrySet()) {
            Path other = dir.resolve("newer-" + n++);
            java.nio.file.Files.createDirectories(other);
            Path otherFile = other.resolve("vault.db");
            DeviceSlotFixture.create(otherFile, kdf);
            byte[] id = HexFormat.of().parseHex("09090909090909090909090909090909");
            try (SqliteVault vault = unlocked(otherFile)) {
                vault.addRawSlotForTest(id, Math.abs(slot.getKey()), slot.getValue(), Format6VectorsTest.bytes("a wrap", 161));
            }
            try (SqliteVault vault = unlocked(otherFile)) {
                assertTrue(vault.readOnly().isPresent(), "a slot only a newer version understands makes the vault read-only");
                List<SlotInfo> list = vault.slotList();
                SlotInfo info = find(list, HexFormat.of().formatHex(id));
                assertTrue(info.newer());
                assertFalse(info.removable());
                assertEquals(slot.getKey() == 9 ? "unknown" : "device", info.kind());
                if (slot.getKey() == 9) {
                    assertEquals(info, list.getLast(), "unknown kinds last");
                }
                long generationNewer = vault.generationForTest();
                try (Secret master = master()) {
                    RefusedException e = assertThrows(RefusedException.class,
                            () -> vault.removeDeviceSlot(new ReEntry.Master(master, null), HexFormat.of().formatHex(id)));
                    assertEquals(Code.SLOT_NOT_REMOVABLE, e.code());
                    assertEquals("newer", e.data().get("kind"));
                    assertThrows(VaultReadOnlyException.class,
                            () -> vault.removeDeviceSlot(new ReEntry.Master(master, null), DeviceSlotFixture.PASSCODE),
                            "a read-only vault is not written, not even to remove a device");
                }
                assertEquals(generationNewer, vault.generationForTest());
                assertEquals(6, vault.slotList().size());
            }
        }
    }

    @Test
    void theSlotListNeedsAnUnlockedVault() throws Exception {
        Path file = fixture();
        try (SqliteVault vault = new SqliteVault(file, kdf, new SecureRandom())) {
            assertThrows(RefusedException.class, vault::slotList);
            try (Secret master = master()) {
                assertThrows(RefusedException.class, () -> vault.removeDeviceSlot(new ReEntry.Master(master, null),
                        DeviceSlotFixture.PASSCODE));
            }
        }
    }

    /** Removing a device slot from any allowed slot set leaves an allowed set (device slots count for no part of it). */
    @Test
    void removingADeviceSlotNeverViolatesThePolicy() {
        Random random = new Random(17);
        int checked = 0;
        for (int i = 0; i < 5_000; i++) {
            List<Slot> slots = new ArrayList<>();
            int masters = random.nextInt(2);
            int passkeys = masters == 0 ? 1 + random.nextInt(16) : random.nextInt(17);
            int devices = 1 + random.nextInt(16);
            for (int n = 0; n < masters; n++) {
                slots.add(slot(SlotKind.MASTER, new SlotParams.Master(new byte[32], KdfParameters.DEFAULT, null).encode(), random));
            }
            slots.add(slot(SlotKind.RECOVERY, new SlotParams.Recovery(new byte[32], KdfParameters.DEFAULT, 1).encode(), random));
            for (int n = 0; n < passkeys; n++) {
                slots.add(slot(SlotKind.PASSKEY, new SlotParams.Passkey(new byte[] {1}, new byte[32]).encode(), random));
            }
            for (int n = 0; n < devices; n++) {
                slots.add(slot(SlotKind.DEVICE, new SlotParams.Device(1 + random.nextInt(2)).encode(), random));
            }
            SlotPolicy.check(slots);
            List<Slot> devicesOnly = slots.stream().filter(s -> s.kind() == SlotKind.DEVICE.code()).toList();
            Slot gone = devicesOnly.get(random.nextInt(devicesOnly.size()));
            List<Slot> after = new ArrayList<>(slots);
            after.remove(gone);
            SlotPolicy.check(after);
            checked++;
        }
        assertEquals(5_000, checked);
    }

    private static Slot slot(SlotKind kind, byte[] params, Random random) {
        byte[] id = new byte[16];
        random.nextBytes(id);
        return new Slot(id, kind.code(), params, new byte[] {1}, new byte[] {1});
    }
}
