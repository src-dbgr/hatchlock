package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** When the current password was set: {@code ext.passwordSet} (docs/vault-format-7.md, 12.1). */
class PasswordAgeTest {

    @TempDir
    Path dir;

    private SqliteVault created() {
        SqliteVault vault = new SqliteVault(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
        try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            TestVaults.create(vault, master);
        }
        return vault;
    }

    private static void assertRecent(Instant at) {
        assertNotNull(at);
        assertTrue(Duration.between(at, Instant.now()).abs().toMinutes() < 5, at.toString());
    }

    @Test
    void aNewOrChangedPasswordIsRecordedOtherChangesKeepTheTime() {
        try (SqliteVault vault = created()) {
            UUID stored = vault.addStored(new EntryDraft("Shop", "", "me", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            UUID generated = vault.add(new EntryDraft("Mail", "", "me", ""), PasswordPolicy.DEFAULT).id();
            assertRecent(vault.passwordSetForTest(stored));
            assertRecent(vault.passwordSetForTest(generated));

            Instant longAgo = Instant.parse("2023-05-01T08:00:00Z");
            vault.backdatePasswordForTest(stored, longAgo);
            vault.backdatePasswordForTest(generated, longAgo);
            vault.update(stored, new EntryDraft("Shop", "https://shop.example", "me", "notes"));
            vault.editEntry(stored, new EntryContent("login", "Shop", "me", List.of("https://shop.example"), "notes",
                    List.of("work"), true, null));
            vault.moveToTrash(stored);
            vault.restore(stored);
            assertEquals(longAgo, vault.passwordSetForTest(stored), "not a password change");

            vault.setStoredPassword(stored, "Vb8$qN3!xZ6@pL1#".toCharArray());
            vault.rotate(generated, PasswordPolicy.DEFAULT);
            assertRecent(vault.passwordSetForTest(stored));
            assertRecent(vault.passwordSetForTest(generated));
        }
    }

    @Test
    void importedPasswordsHaveNoKnownAge() {
        try (SqliteVault vault = created()) {
            UUID id = vault.importAll(List.of(new ImportItem(new EntryDraft("Old", "", "me", ""),
                    "t7#Kq9!zR2@mW4$xLp".toCharArray()))).getFirst().id();
            assertNull(vault.passwordSetForTest(id));
            UUID note = vault.createEntry(new EntryContent("note", "Recipe", "", List.of(), "flour", List.of(), false,
                    null), List.of()).id();
            assertNull(vault.passwordSetForTest(note), "no password, no time");
        }
    }

    @Test
    void aValueWrittenForAnotherPasswordIsStale() {
        EntryV2 entry = LoginView.newLogin(new EntryDraft("Shop", "", "me", ""), null, UUID.randomUUID(),
                Instant.parse("2025-01-01T00:00:00Z"));
        Instant at = Instant.parse("2024-02-03T04:05:06.123Z");
        EntryV2 stamped = PasswordAge.stamped(entry, at);
        assertEquals(at, PasswordAge.setAt(stamped));
        assertEquals(List.of("passwordSet"), stamped.ext().keys());

        // an older writer changes the password and keeps ext as it is (section 12, rule 2)
        EntryV2 olderWriter = new EntryV2(stamped.kind(), stamped.title(), stamped.username(), stamped.urls(), null,
                UUID.randomUUID(), stamped.history(), stamped.notes(), stamped.fields(), stamped.attachments(),
                stamped.tags(), stamped.favorite(), stamped.expires(), stamped.reprompt(), stamped.trashed(), 2,
                stamped.created(), stamped.updated(), stamped.ext(), stamped.crit());
        assertNull(PasswordAge.setAt(olderWriter));
        assertEquals(stamped.ext(), olderWriter.ext());
        // the canonical form reads back the same
        assertEquals(at, PasswordAge.setAt(EntryV2Codec.decode(UUID.randomUUID(), EntryV2Codec.encode(stamped))));
    }

    @Test
    void otherKeysOfExtStayInTheirPlace() {
        EntryV2 entry = LoginView.newLogin(new EntryDraft("Shop", "", "me", ""), null, UUID.randomUUID(), Instant.now());
        JsonValue.Obj ext = new JsonValue.Obj(List.of(new JsonValue.Member("aLater", new JsonValue.Str("x")),
                new JsonValue.Member("passwordSet", new JsonValue.Str("malformed")),
                new JsonValue.Member("zLater", JsonValue.Num.of(1))));
        EntryV2 withExt = new EntryV2(entry.kind(), entry.title(), entry.username(), entry.urls(), entry.token(),
                entry.secret(), entry.history(), entry.notes(), entry.fields(), entry.attachments(), entry.tags(),
                entry.favorite(), entry.expires(), entry.reprompt(), entry.trashed(), entry.rev(), entry.created(),
                entry.updated(), ext, entry.crit());
        assertNull(PasswordAge.setAt(withExt), "malformed: unknown");
        EntryV2 stamped = PasswordAge.stamped(withExt, Instant.now());
        assertEquals(List.of("aLater", "passwordSet", "zLater"), stamped.ext().keys());
        assertEquals(List.of("aLater", "zLater"), PasswordAge.without(stamped).ext().keys());
    }
}
