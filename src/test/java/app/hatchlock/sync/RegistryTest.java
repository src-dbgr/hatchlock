package app.hatchlock.sync;

import app.hatchlock.sync.SyncSetupException.Problem;
import app.hatchlock.vault.JsonValue;
import app.hatchlock.vault.JsonValue.Obj;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The state key {@code sync} of a set-up and its device registry (concept folder-sync 4.2, 8.1; docs/sync-1.md 8, 12). */
class RegistryTest {

    private static final String EPOCH = "c3a9000000000001";
    private static final String ID = "ab".repeat(32);
    private static final String NOW = "2026-12-30T08:00:00Z";
    private static final String LATER = "2026-12-31T08:00:00Z";
    private static final String ME = "3f9c01ab";
    private static final String OLD = "a07e55d2";

    private static Obj json(String text) {
        return JsonValue.parse(text.getBytes(UTF_8), 32);
    }

    private static Obj fresh() {
        return LocalMerge.setUp(json("{\"browserAccess\":false}"), EPOCH, List.of("22".repeat(16), "11".repeat(16)), ID, ME);
    }

    private static String devices(Obj state) {
        return new String(((Obj) ((Obj) state.get("sync")).get("devices")).canonical(), UTF_8);
    }

    private static Problem refused(org.junit.jupiter.api.function.Executable call) {
        return assertThrows(SyncSetupException.class, call).problem();
    }

    @Test
    void aSetUpAddsTheKeyWithThisDevice() {
        Obj state = LocalMerge.registered(fresh(), ME, "MacBook", Set.of(), NOW);
        assertEquals("{\"browserAccess\":false,\"sync\":{\"vault\":\"" + ID + "\",\"epoch\":{\"chain\":[\"" + EPOCH
                + "\"]},\"devices\":{\"" + ME + "\":{\"label\":\"MacBook\",\"labelAt\":\"" + NOW + "\",\"added\":\"" + NOW
                + "\"}},\"slots\":[\"" + "11".repeat(16) + "\",\"" + "22".repeat(16) + "\"],\"removedSlots\":[],\"lww\":{},"
                + "\"merge\":{},\"forgot\":null,\"pub\":{\"dev\":\"" + ME + "\",\"epoch\":\"" + EPOCH
                + "\",\"seq\":0,\"seen\":{}}}}", new String(state.canonical(), UTF_8));
        assertTrue(SyncState.valid(state));
    }

    /** A difference between the key and the vault is how a merge notices a re-key or a removed slot: it must stay. */
    @Test
    void anExistingKeyKeepsEverythingButTheRegistry() {
        Obj before = fresh();
        Obj again = LocalMerge.setUp(before, "00000000000000bb", List.of(), "cd".repeat(32), OLD);
        assertSame(before, again);
        SyncState was = SyncState.of(before);
        SyncState is = SyncState.of(LocalMerge.registered(again, OLD, "iMac", Set.of(), NOW));
        assertEquals(Set.of(OLD), is.devices().keySet());
        assertEquals(was, is.with(is.chain(), is.since(), was.devices(), is.slots(), is.removedSlots(), is.lww(),
                is.merge(), is.forgot(), is.pub()));
    }

    @Test
    void aDamagedKeyIsNotReplaced() {
        Obj damaged = json("{\"sync\":{\"vault\":\"x\"}}");
        assertEquals(Problem.DAMAGED_STATE, refused(() -> LocalMerge.setUp(damaged, EPOCH, List.of(), ID, ME)));
        assertEquals(Problem.DAMAGED_STATE, refused(() -> LocalMerge.registered(damaged, ME, "x", Set.of(), NOW)));
    }

    @Test
    void registeringAgainChangesNothingAndAMarkKeepsItsFirstDate() {
        Obj state = LocalMerge.registered(fresh(), OLD, "MacBook", Set.of(), NOW);
        assertSame(state, LocalMerge.registered(state, OLD, "other", Set.of(), LATER));
        Obj marked = LocalMerge.registered(state, ME, "MacBook", Set.of(OLD), NOW);
        assertEquals("{\"" + ME + "\":{\"label\":\"MacBook\",\"labelAt\":\"" + NOW + "\",\"added\":\"" + NOW + "\"},\""
                + OLD + "\":{\"removed\":\"" + NOW + "\"}}", devices(marked));
        assertSame(marked, LocalMerge.registered(marked, ME, "MacBook", Set.of(OLD), LATER));
    }

    /** The registry of a restored vault may not know the id that was used after the backup. */
    @Test
    void anUnknownRetiredIdIsMarkedToo() {
        assertTrue(devices(LocalMerge.registered(fresh(), ME, "MacBook", Set.of(OLD), NOW))
                .contains("\"" + OLD + "\":{\"removed\":\"" + NOW + "\"}"));
    }

    @Test
    void aRemovedDeviceStaysRemoved() {
        Obj removed = LocalMerge.registered(fresh(), OLD, "iMac", Set.of(ME), NOW);
        assertEquals(Problem.REMOVED, refused(() -> LocalMerge.registered(removed, ME, "MacBook", Set.of(), LATER)));
    }

    @Test
    void theRegistryHolds32IdsMarksIncluded() {
        Obj state = fresh();
        for (int i = 0; i < 31; i++) {
            state = LocalMerge.registered(state, "000000%02x".formatted(i), "n" + i,
                    i == 0 ? Set.of() : Set.of("000000%02x".formatted(i - 1)), NOW);
        }
        Obj full = LocalMerge.registered(state, ME, "MacBook", Set.of(), NOW);
        assertEquals(32, SyncState.of(full).devices().size());
        assertEquals(Problem.REGISTRY_FULL, refused(() -> LocalMerge.registered(full, OLD, "iMac", Set.of(), NOW)));
        assertSame(full, LocalMerge.registered(full, ME, "MacBook", Set.of(), NOW));
    }

    @Test
    void aStateThatWouldNotFitItsRecordIsRefused() {
        Obj big = json("{\"later\":\"" + "x".repeat(SyncMerge.RECORD_LIMIT - 700) + "\"}");
        Obj state = LocalMerge.setUp(big, EPOCH, List.of(), ID, ME);
        String label = "x".repeat(48);
        assertEquals(Problem.NO_ROOM, refused(() -> {
            Obj next = state;
            for (int i = 0; i < 32; i++) {
                next = LocalMerge.registered(next, "000000%02x".formatted(i), label, Set.of(), NOW);
            }
        }));
    }

    @Test
    void aLabelHasAtMost48BytesAsItIsStored() {
        for (String good : List.of("x", "x".repeat(48), "ü".repeat(24), "Büro Mac")) {
            LocalMerge.requireLabel(good);
            assertTrue(SyncState.valid(LocalMerge.registered(fresh(), ME, good, Set.of(), NOW)), good);
        }
        for (String bad : new String[] {null, "", " \t", "x".repeat(49), "ü".repeat(25), "\"".repeat(25), "\ud800"}) {
            assertEquals(Problem.LABEL, refused(() -> LocalMerge.requireLabel(bad)), String.valueOf(bad));
        }
    }

    @Test
    void aRenewedDeviceKeepsTheLabelThatTheRegistryHas() {
        Obj state = LocalMerge.registered(fresh(), OLD, "renamed elsewhere", Set.of("00000001"), NOW);
        assertEquals("renamed elsewhere", LocalMerge.labelOf(state, List.of("00000001", OLD), "at set-up"));
        assertEquals("at set-up", LocalMerge.labelOf(state, List.of("00000001"), "at set-up"));
        assertEquals("at set-up", LocalMerge.labelOf(state, List.of(), "at set-up"));
    }

    @Test
    void theLiveStateNamesTheRegistry() {
        Obj state = LocalMerge.registered(fresh(), ME, "MacBook", Set.of(OLD), NOW);
        assertEquals(Set.of(ME, OLD), LiveState.of(state, EPOCH, 1).devices());
        assertEquals(Set.of(), LiveState.of(json("{}"), EPOCH, 1).devices());
    }
}
