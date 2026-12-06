package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The encodings of format 6 besides the known-answer vectors: slot params, aad, state, meta, slot policy. */
class SlotFormatTest {

    private static byte[] filled(int length, int value) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }

    @Test
    void masterParamsHaveTheirFixedLayout() {
        SlotParams.Master without = new SlotParams.Master(filled(32, 1), KdfParameters.DEFAULT, null);
        byte[] encoded = without.encode();
        assertEquals(1 + 32 + 4 + 1 + 1 + 1, encoded.length);
        assertEquals(1, encoded[0]);
        assertEquals("00100000", HexFormat.of().formatHex(encoded, 33, 37)); // 1 GiB in KiB, big-endian
        assertEquals(2, encoded[37]);
        assertEquals(4, encoded[38]);
        assertEquals(0, encoded[39]);
        assertEquals(Optional.of(without), SlotParams.decode(1, encoded));

        SlotParams.Master with = new SlotParams.Master(filled(32, 1), KdfParameters.DEFAULT, filled(8, 9));
        byte[] keyed = with.encode();
        assertEquals(48, keyed.length);
        assertEquals(1, keyed[39]);
        assertEquals(Optional.of(with), SlotParams.decode(1, keyed));
    }

    @Test
    void malformedParamsOfAKnownKindAreRefused() {
        byte[] master = new SlotParams.Master(filled(32, 1), KdfParameters.DEFAULT, filled(8, 9)).encode();
        assertThrows(IllegalArgumentException.class, () -> SlotParams.decode(1, Arrays.copyOf(master, master.length - 1)));
        assertThrows(IllegalArgumentException.class, () -> SlotParams.decode(1, Arrays.copyOf(master, master.length + 1)));
        byte[] flag = master.clone();
        flag[39] = 2;
        assertThrows(IllegalArgumentException.class, () -> SlotParams.decode(1, flag));
        byte[] cheap = master.clone();
        cheap[33] = 0;
        cheap[34] = 0;
        cheap[35] = 0x10; // 4 MiB: below the floor
        assertThrows(IllegalArgumentException.class, () -> SlotParams.decode(1, cheap));
        byte[] slow = master.clone();
        slow[37] = (byte) 200; // 200 passes: above the ceiling
        assertThrows(IllegalArgumentException.class, () -> SlotParams.decode(1, slow));
        assertThrows(IllegalArgumentException.class, () -> SlotParams.decode(1, new byte[0]));
        byte[] passkey = new SlotParams.Passkey(filled(20, 7), filled(32, 3)).encode();
        byte[] noId = passkey.clone();
        noId[1] = 0;
        noId[2] = 0;
        assertThrows(IllegalArgumentException.class, () -> SlotParams.decode(2, noId));
        assertThrows(IllegalArgumentException.class, () -> new SlotParams.Passkey(new byte[1024], filled(32, 3)));
        assertThrows(IllegalArgumentException.class, () -> SlotParams.decode(4, new byte[] {1, 1, 0}));
    }

    @Test
    void slotsOfANewerVersionAreNotUnderstoodButNotRefused() {
        assertEquals(Optional.empty(), SlotParams.decode(5, new byte[] {1, 2, 3}));
        assertEquals(Optional.empty(), SlotParams.decode(200, new byte[0]));
        byte[] version2 = new SlotParams.Master(filled(32, 1), KdfParameters.DEFAULT, null).encode();
        version2[0] = 2;
        assertEquals(Optional.empty(), SlotParams.decode(1, version2));
        assertEquals(Optional.empty(), SlotParams.decode(4, new byte[] {1, 3}), "reserved platform");
        assertEquals(Optional.of(new SlotParams.Device(2)), SlotParams.decode(4, new byte[] {1, 2}));
    }

    @Test
    void everyKindRoundTrips() {
        List<SlotParams> all = List.of(
                new SlotParams.Master(filled(32, 1), KdfParameters.MINIMUM, null),
                new SlotParams.Passkey(filled(1023, 7), filled(32, 3)),
                new SlotParams.Passkey(filled(1, 7), filled(32, 3)),
                new SlotParams.Recovery(filled(32, 5), KdfParameters.DEFAULT, 0xFFFF_FFFFL),
                new SlotParams.Device(1));
        for (SlotParams params : all) {
            assertEquals(Optional.of(params), SlotParams.decode(params.kind().code(), params.encode()), params.toString());
        }
        byte[] recovery = all.get(3).encode();
        assertEquals("ffffffff", HexFormat.of().formatHex(recovery, recovery.length - 4, recovery.length));
    }

    @Test
    void aadNamesKindIdAndTheHashOfEveryParameter() {
        byte[] id = HexFormat.of().parseHex("00112233445566778899aabbccddeeff");
        byte[] params = new byte[] {1, 2};
        String aad = new String(Slot.aad(SlotKind.DEVICE, id, params), StandardCharsets.US_ASCII);
        assertEquals("vault-slot/device/00112233445566778899aabbccddeeff/"
                + HexFormat.of().formatHex(Manifest.sha512(params)), aad);
        assertEquals("vault-slot-meta/00112233445566778899aabbccddeeff",
                new String(Slot.metaAad(id), StandardCharsets.US_ASCII));
        assertThrows(IllegalArgumentException.class, () -> new Slot(new byte[15], 1, params, params, params));
        assertThrows(IllegalArgumentException.class, () -> new Slot(id, 0, params, params, params));
        assertThrows(IllegalArgumentException.class, () -> new Slot(id, 256, params, params, params));
    }

    @Test
    void stateKeepsKeysItDoesNotKnow() {
        String json = "{\"future\":{\"a\":[1,2.50,\"x\"]},\"migratedFrom\":5,\"migratedAt\":\"2026-12-06T10:00:00Z\","
                + "\"zzz\":123456789012345678901234567890}";
        VaultState state = VaultState.parse(json.getBytes(StandardCharsets.UTF_8));
        assertEquals(Optional.of(5), state.migratedFrom());
        assertEquals(List.of("future", "zzz"), List.copyOf(state.unknownKeys()));
        VaultState rewritten = VaultState.parse(state.migrated(4, Instant.parse("2027-01-01T00:00:00Z"),
                new VaultState.Backup("/b/v.db", 4, Instant.parse("2027-01-01T00:00:00Z"))).encode());
        assertEquals(state.get("future"), rewritten.get("future"));
        assertEquals(state.get("zzz"), rewritten.get("zzz"));
        assertEquals(Optional.of(4), rewritten.migratedFrom());
        assertEquals(Optional.of(Instant.parse("2027-01-01T00:00:00Z")), rewritten.recoveryCodeRequiredSince());
        assertEquals(1, rewritten.preUpdateBackups().size());
    }

    @Test
    void stateRefusesDamage() {
        for (String json : List.of("[]", "null", "{\"migratedFrom\":\"5\"}", "{\"migratedFrom\":9}",
                "{\"migratedAt\":\"yesterday\"}", "{\"a\":1,\"a\":2}", "{} {}", "{\"rotation\":{\"since\":"
                        + "\"2026-12-06T10:00:00Z\",\"entries\":[\"x\"]}}", "{\"preUpdateBackups\":[{\"file\":1}]}")) {
            assertThrows(IllegalArgumentException.class, () -> VaultState.parse(json.getBytes(StandardCharsets.UTF_8)), json);
        }
        assertTrue(VaultState.parse("{}".getBytes(StandardCharsets.UTF_8)).unknownKeys().isEmpty());
    }

    @Test
    void metaIgnoresUnknownKeys() {
        SlotMeta meta = SlotMeta.parse("{\"label\":\"iPhone\",\"created\":\"2026-12-06T10:00:00Z\",\"x\":1,\"transports\":[\"usb\"]}"
                .getBytes(StandardCharsets.UTF_8));
        assertEquals("iPhone", meta.label());
        assertEquals(List.of("usb"), meta.transports());
        assertEquals("{\"label\":\"\",\"created\":\"2026-12-06T10:00:00Z\"}",
                new String(new SlotMeta("", Instant.parse("2026-12-06T10:00:00Z"), null).encode(), StandardCharsets.UTF_8));
        assertNull(SlotMeta.parse("{}".getBytes(StandardCharsets.UTF_8)).created());
        assertThrows(IllegalArgumentException.class, () -> SlotMeta.parse("{\"label\":1}".getBytes(StandardCharsets.UTF_8)));
    }

    private static Slot slot(SlotKind kind) {
        return new Slot(filled(16, kind.code() * 16 + (int) (Math.random() * 15)), kind.code(), new byte[] {1}, new byte[] {1},
                new byte[] {1});
    }

    @Test
    void slotPolicyAllowsExactlyTheSetsOfTheConcept() {
        Slot m = slot(SlotKind.MASTER);
        Slot r = slot(SlotKind.RECOVERY);
        Slot p = slot(SlotKind.PASSKEY);
        Slot d = slot(SlotKind.DEVICE);
        for (List<Slot> allowed : List.of(List.of(m, r), List.of(m, r, p), List.of(r, p), List.of(m, r, d), List.of(r, p, d))) {
            SlotPolicy.check(allowed, false);
            SlotPolicy.check(allowed, true);
        }
        SlotPolicy.check(List.of(m), true);
        SlotPolicy.check(List.of(m, d), true);
        assertThrows(SlotPolicyException.class, () -> SlotPolicy.check(List.of(m), false));
        for (List<Slot> refused : List.of(List.<Slot>of(), List.of(r), List.of(r, d), List.of(p), List.of(m, p),
                List.of(d), List.of(m, slot(SlotKind.MASTER), r), List.of(m, r, slot(SlotKind.RECOVERY)),
                List.of(m, r, new Slot(filled(16, 0), 9, new byte[1], new byte[1], new byte[1])))) {
            assertThrows(SlotPolicyException.class, () -> SlotPolicy.check(refused, true), refused.toString());
        }
        List<Slot> many = new java.util.ArrayList<>(List.of(m, r));
        for (int i = 0; i < 17; i++) {
            byte[] id = filled(16, 0);
            id[0] = (byte) i;
            many.add(new Slot(id, 2, new byte[1], new byte[1], new byte[1]));
        }
        assertThrows(SlotPolicyException.class, () -> SlotPolicy.check(many, false));
        assertFalse(many.isEmpty());
    }
}
