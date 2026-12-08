package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class PasswordHealthTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;

    private SqliteVault created() {
        SqliteVault vault = new SqliteVault(dir.resolve("vault.db"), new FastTestKdf(), RANDOM);
        try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            TestVaults.create(vault, master);
        }
        return vault;
    }

    private static EntryDraft draft(String site) {
        return new EntryDraft(site, "", "me", "");
    }

    @Test
    void weakAndReusedPasswordsAreFoundAndNothingIsWritten() throws Exception {
        try (SqliteVault vault = created()) {
            UUID weak = vault.addStored(draft("Weak"), "Summer2024!".toCharArray()).id();
            UUID shared1 = vault.addStored(draft("Shop"), "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            UUID shared2 = vault.addStored(draft("Forum"), "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            UUID strong = vault.addStored(draft("Strong"), "Vb8$qN3!xZ6@pL1#".toCharArray()).id();
            UUID generated = vault.add(draft("Generated"), PasswordPolicy.DEFAULT).id();
            UUID trashed = vault.addStored(draft("Old"), "Summer2024!".toCharArray()).id();
            vault.moveToTrash(trashed);
            long generation = vault.generationForTest();
            byte[] before = Files.readAllBytes(dir.resolve("vault.db"));

            PasswordHealth health = vault.passwordHealth();

            assertEquals(5, health.checked(), "the trash is left out");
            assertEquals(List.of(), health.skipped());
            Map<UUID, PasswordHealth.Issue> issues = health.issues().stream()
                    .collect(Collectors.toMap(PasswordHealth.Issue::id, i -> i));
            assertEquals(java.util.Set.of(weak, shared1, shared2), issues.keySet());
            assertTrue(issues.get(weak).weak());
            assertEquals(0, issues.get(weak).reuseGroup(), "the copy in the trash does not count");
            assertFalse(issues.get(shared1).weak());
            assertEquals(1, issues.get(shared1).reuseGroup());
            assertEquals(1, issues.get(shared2).reuseGroup());
            assertEquals(2, issues.get(shared2).reuseCount());
            assertFalse(issues.containsKey(strong));
            assertFalse(issues.containsKey(generated), "a policy has at least 64 bits: never weak");
            assertTrue(health.issues().getFirst().bits() <= health.issues().getLast().bits(), "weakest first");

            assertEquals(generation, vault.generationForTest(), "nothing written");
            assertArrayEquals(before, Files.readAllBytes(dir.resolve("vault.db")));
        }
    }
}
