package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.sync.LocalMerge;
import app.hatchlock.vault.JsonValue.Obj;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;

/** A merge keeps a setting that was changed here and not in the copy (docs/sync-1.md 9.2). */
class SettingChangeTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String NOW = "2026-12-30T08:00:00Z";
    private static final String ME = "3f9c01ab";
    private static final String EPOCH = "00000000000000aa";

    @TempDir
    Path dir;
    private Path file;
    private int copies;

    private interface Setting {
        void set(SqliteVault vault, boolean on);
    }

    private interface Value {
        boolean of(SqliteVault vault);
    }

    private static SqliteVault open(Path file) throws Exception {
        SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM);
        vault.unlockVault(Secret.fromPassphrase("a long master passphrase".toCharArray()));
        return vault;
    }

    private static SqliteVault openRekeyed(Path file) throws Exception {
        SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM);
        vault.unlockVault(RekeyTest.master(RekeyTest.NEW));
        return vault;
    }

    /** As a version writes it that knows no records, 2.4.1 for example. */
    private static void setAsAnOlderVersion(SqliteVault vault, boolean on) {
        vault.rewriteStateForTest(vault.stateForTest().withBrowserAccess(on));
    }

    private static void add(SqliteVault vault, String site) {
        vault.add(new EntryDraft(site, "", "user", ""), PasswordPolicy.DEFAULT);
    }

    private Path copy() throws Exception {
        return Files.copy(file, dir.resolve("vault (conflicted copy " + ++copies + ").db"));
    }

    @BeforeEach
    void vault() throws Exception {
        file = dir.resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM)) {
            TestVaults.create(vault, Secret.fromPassphrase("a long master passphrase".toCharArray()));
            add(vault, "a.example");
        }
    }

    /** The first merge gives the vault the key that holds the record. */
    private void merged() throws Exception {
        Path copy = copy();
        try (SqliteVault vault = open(copy)) {
            add(vault, "first.example");
        }
        try (SqliteVault vault = open(file)) {
            vault.mergeCopy(copy);
        }
    }

    private void aChangeSurvives(Setting setting, Value value) throws Exception {
        merged();
        for (boolean on : new boolean[] {false, true, false}) { // the hash alone would decide for the same value each time
            Path copy = copy();
            try (SqliteVault vault = open(copy)) {
                add(vault, "there-" + copies + ".example");
            }
            try (SqliteVault vault = open(file)) {
                setting.set(vault, on);
                MergeOutcome outcome = vault.mergeCopy(copy);
                assertEquals(on, value.of(vault));
                assertEquals(List.of(), outcome.settings());
                assertEquals(1, outcome.added());
            }
        }
    }

    @Test
    void browserAccessChangedHereSurvivesAMerge() throws Exception {
        aChangeSurvives(SqliteVault::setBrowserAccess, SqliteVault::browserAccess);
    }

    @Test
    void cardNumberHintsChangedHereSurviveAMerge() throws Exception {
        aChangeSurvives(SqliteVault::setCardNumberHint, SqliteVault::cardNumberHint);
    }

    @Test
    void aChangeInTheCopyIsTakenOverAndReported() throws Exception {
        merged();
        for (boolean on : new boolean[] {false, true}) {
            Path copy = copy();
            try (SqliteVault vault = open(copy)) {
                vault.setBrowserAccess(on);
            }
            try (SqliteVault vault = open(file)) {
                assertEquals(List.of("browserAccess"), vault.mergeCopy(copy).settings());
                assertEquals(on, vault.browserAccess());
            }
        }
    }

    /** A re-key by an older version is not in the epoch chain until a merge or a change of a setting writes it there. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void aChangeAfterARekeySurvivesOnEitherSide(boolean byAnOlderVersion) throws Exception {
        merged();
        try (SqliteVault vault = open(file)) {
            if (byAnOlderVersion) {
                vault.rekeyLikeAnOldVersionForTest();
            }
            vault.setBrowserAccess(false);
            vault.setBrowserAccess(true);
            RekeyTest.rekey(vault, "a long master passphrase", RekeyTest.NEW, null, null, false);
        }
        byte[] rekeyed = Files.readAllBytes(file);
        for (boolean here : new boolean[] {true, false}) {
            for (boolean older : new boolean[] {false, true}) {
                Files.write(file, rekeyed);
                Path copy = copy();
                try (SqliteVault vault = openRekeyed(here ? file : copy)) {
                    if (older) {
                        setAsAnOlderVersion(vault, false);
                    } else {
                        vault.setBrowserAccess(false);
                    }
                }
                try (SqliteVault vault = openRekeyed(file)) {
                    assertEquals(here ? List.of() : List.of("browserAccess"), vault.mergeCopy(copy).settings());
                    assertFalse(vault.browserAccess(), here + " " + older);
                }
            }
        }
    }

    @Test
    void aChangeInTheCopyByAnOlderVersionCountsAndOnlyOnce() throws Exception {
        merged();
        try (SqliteVault vault = open(file)) {
            vault.setBrowserAccess(false);
            vault.setBrowserAccess(true);
        }
        for (boolean on : new boolean[] {false, true}) {
            Path copy = copy();
            try (SqliteVault vault = open(copy)) {
                setAsAnOlderVersion(vault, on);
            }
            try (SqliteVault vault = open(file)) {
                assertEquals(List.of("browserAccess"), vault.mergeCopy(copy).settings());
                assertEquals(on, vault.browserAccess());
                assertFalse(vault.mergeCopy(copy).changed());
            }
        }
    }

    @Test
    void aVaultThatNeverMergedRecordsNothing() throws Exception {
        try (SqliteVault vault = open(file)) {
            vault.setBrowserAccess(false);
            vault.setCardNumberHint(false);
            assertFalse(vault.stateForTest().json().has("sync"));
        }
    }

    // ------------------------------------------------------------------ the rule itself

    private static Obj json(String text) {
        return JsonValue.parse(text.getBytes(UTF_8), 32);
    }

    private static Obj state(String value, String lww, String more) {
        return json("{\"browserAccess\":" + value + ",\"sync\":{\"vault\":\"" + "ab".repeat(32)
                + "\",\"epoch\":{\"chain\":[\"00000000000000aa\"]},\"devices\":{},\"removedSlots\":[],\"lww\":{" + lww
                + "},\"merge\":{},\"forgot\":null,\"pub\":{\"dev\":\"" + ME
                + "\",\"epoch\":\"00000000000000aa\",\"seq\":0,\"seen\":{}}}" + more + "}");
    }

    private static String item(long n) {
        return "\"browserAccess\":{\"n\":" + n + ",\"dev\":\"a07e55d2\",\"v\":\"00000000000000cc\",\"at\":\"" + NOW + "\"}";
    }

    private static String lww(Obj state) {
        return new String(((Obj) state.get("sync")).get("lww").canonical(), UTF_8);
    }

    private static long recorded(Obj before, Obj after) {
        Obj item = (Obj) ((Obj) ((Obj) LocalMerge.settingChanged(before, after, "browserAccess", EPOCH, List.of(), ME, NOW).get("sync"))
                .get("lww")).get("browserAccess");
        assertEquals(new JsonValue.Str(ME), item.get("dev"));
        assertEquals(new JsonValue.Str(NOW), item.get("at"));
        assertFalse(item.get("v").equals(new JsonValue.Str("00000000000000cc")));
        return Long.parseLong(new String(item.get("n").canonical(), UTF_8));
    }

    @Test
    void aChangeCountsOneAboveTheVaultsNumber() { // and one for the value that the item does not know
        assertEquals(1, recorded(state("true", "", ""), state("false", "", "")));
        assertEquals(9, recorded(state("true", item(7), ""), state("false", item(7), "")));
        long most = 9_007_199_254_740_991L;
        assertEquals(most, recorded(state("true", item(most), ""), state("false", item(most), "")));
    }

    /** The item of {@link #item} is of another value: a writer that records nothing changed the setting since. */
    @Test
    void aChangeOnTopOfOneThatWasNotRecordedCountsBoth() {
        Obj on = state("true", "", "");
        Obj off = LocalMerge.settingChanged(on, state("false", "", ""), "browserAccess", EPOCH, List.of(), ME, NOW);
        assertEquals(2, recorded(off, with(off, true)));
        assertEquals(3, recorded(with(off, true), off));
    }

    private static Obj with(Obj state, boolean on) {
        return VaultState.parse(state.canonical()).withBrowserAccess(on).json();
    }

    @Test
    void anUnrecordedRekeyIsRecordedFirst() {
        String slot = "11".repeat(16);
        Obj after = LocalMerge.settingChanged(state("true", item(7), ""), state("false", item(7), ""), "browserAccess",
                "00000000000000bb", List.of(slot), ME, NOW);
        Obj sync = (Obj) after.get("sync");
        assertEquals("{\"chain\":[\"00000000000000aa\",\"00000000000000bb\"]}", new String(sync.get("epoch").canonical(), UTF_8));
        assertEquals("[\"" + slot + "\"]", new String(sync.get("slots").canonical(), UTF_8));
        assertEquals("{\"dev\":\"" + ME + "\",\"epoch\":\"00000000000000bb\",\"seq\":0,\"seen\":{}}",
                new String(sync.get("pub").canonical(), UTF_8));
        assertEquals(new JsonValue.Str(ME), ((Obj) ((Obj) sync.get("lww")).get("browserAccess")).get("dev"));
        assertEquals("2", new String(((Obj) ((Obj) sync.get("lww")).get("browserAccess")).get("n").canonical(), UTF_8),
                "from 0: the change that was not recorded, and this one");
    }

    @Test
    void whatIsNoChangeOrCannotBeRecordedLeavesTheStateAsItIs() {
        Obj on = state("true", item(7), "");
        Obj off = state("false", item(7), "");
        Obj absent = state("null", "", "");
        absent = new Obj(absent.members().stream().filter(m -> !m.key().equals("browserAccess")).toList());
        Obj explicit = state("true", "", "");
        assertSame(explicit, LocalMerge.settingChanged(absent, explicit, "browserAccess", EPOCH, List.of(), ME, NOW), "absent is on");
        assertSame(on, LocalMerge.settingChanged(on, on, "browserAccess", EPOCH, List.of(), ME, NOW));
        assertSame(off, LocalMerge.settingChanged(on, off, "browserAccess", EPOCH, List.of(), null, NOW), "no device id");
        Obj plain = json("{\"browserAccess\":false}");
        assertSame(plain, LocalMerge.settingChanged(json("{}"), plain, "browserAccess", EPOCH, List.of(), ME, NOW));
        Obj damaged = json("{\"browserAccess\":false,\"sync\":{}}");
        assertSame(damaged, LocalMerge.settingChanged(json("{\"sync\":{}}"), damaged, "browserAccess", EPOCH, List.of(), ME, NOW));
        String big = ",\"later\":\"" + "x".repeat(16_320 - state("false", "", "").canonical().length - 60) + "\"";
        Obj full = state("false", "", big);
        assertSame(full, LocalMerge.settingChanged(state("true", "", big), full, "browserAccess", EPOCH, List.of(), ME, NOW), "no room");
        assertEquals("{}", lww(full));
    }
}
