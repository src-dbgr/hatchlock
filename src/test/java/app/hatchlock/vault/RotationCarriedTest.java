package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Entries that sync carried over a re-key on the rotation list (docs/vault-format-7.md 16). */
class RotationCarriedTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;
    private SqliteVault vault;
    private Instant since;

    @BeforeEach
    void rekeyed() throws Exception {
        vault = new SqliteVault(dir.resolve("vault.db"), new FastTestKdf(), RANDOM);
        try (Secret master = RekeyTest.master(RekeyTest.OLD)) {
            TestVaults.create(vault, master);
        }
        RekeyTest.rekey(vault, RekeyTest.OLD, RekeyTest.NEW, null, null, false);
        since = vault.rotation().orElseThrow().since();
        Thread.sleep(5); // made after the list began
    }

    private UUID carried(String site, Instant at) {
        UUID id = vault.add(new EntryDraft(site, "", "", ""), PasswordPolicy.DEFAULT).id();
        vault.rewriteEntryForTest(id, v2 -> v2.withExt(JsonValue.parse(("{\"sync\":{\"vv\":{},\"base\":[\"aaaaaaaaaaaaaaaa\"],"
                + "\"rev\":1,\"rekey\":\"" + at + "\"}}").getBytes(java.nio.charset.StandardCharsets.UTF_8), 8)));
        return id;
    }

    private List<UUID> open() {
        List<UUID> open = vault.rotation().orElseThrow().items().stream().map(RotationList.Item::id).toList();
        assertEquals(open.size(), vault.rotationSummary().orElseThrow().open());
        return open;
    }

    @Test
    void itIsOpenUntilItIsCheckedOff() throws Exception {
        vault.add(new EntryDraft("new.example", "", "", ""), PasswordPolicy.DEFAULT);
        UUID id = carried("carried.example", Instant.now());
        assertEquals(List.of(id), open());
        assertEquals(Code.ROTATION_OPEN, assertThrows(RefusedException.class, () -> RekeyTest.forget(vault, RekeyTest.NEW)).code());
        vault.rotate(id, PasswordPolicy.DEFAULT);
        assertEquals(List.of(id), open());
        assertTrue(vault.rotation().orElseThrow().items().getFirst().rotated());
        vault.rotationDone(id);
        assertEquals(List.of(), open());
        ForgetOutcome forgotten = RekeyTest.forget(vault, RekeyTest.NEW);
        assertEquals(1, forgotten.previousRemoved());
        assertEquals(0, forgotten.stillOld());
        assertEquals(List.of(), vault.entryV2ForTest(id).history());
    }

    /** The password was changed after the re-key, but before this computer knew of it: with the former key. */
    @Test
    void aPasswordSetBeforeItWasCarriedIsAnOldOne() throws Exception {
        Instant at = Instant.now().plusSeconds(3600);
        UUID id = carried("carried.example", at);
        assertFalse(vault.rotation().orElseThrow().items().getFirst().rotated());
        vault.rotationDone(id); // with a clock that is behind
        assertEquals(List.of(), open());
        assertEquals(at, RotationDone.at(vault.entryV2ForTest(id)));
        assertEquals(1, RekeyTest.forget(vault, RekeyTest.NEW).stillOld());
    }

    @Test
    void aMarkFromBeforeDoesNotCount() {
        UUID id = carried("carried.example", since.plusSeconds(60));
        vault.rewriteEntryForTest(id, v2 -> RotationDone.marked(v2, since.plusSeconds(59)));
        assertEquals(List.of(id), open());
        vault.rewriteEntryForTest(id, v2 -> RotationDone.marked(v2, since.plusSeconds(60)));
        assertEquals(List.of(), open());
    }
}
