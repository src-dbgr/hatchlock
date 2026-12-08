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
import java.time.Instant;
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

    @Test
    void passwordsFoundInAPwnedPasswordsFileAreListedFirst() throws Exception {
        java.util.TreeMap<String, Long> known = new java.util.TreeMap<>();
        known.put(app.hatchlock.health.BreachListTest.sha1("Vb8$qN3!xZ6@pL1#"), 42L);
        known.put(app.hatchlock.health.BreachListTest.sha1("Summer2024!"), 7L);
        Path file = app.hatchlock.health.BreachListTest.breachFile(dir, 5000, "\r\n", known);
        try (SqliteVault vault = created();
             app.hatchlock.health.BreachList breaches = app.hatchlock.health.BreachList.open(file)) {
            UUID leakedStrong = vault.addStored(draft("Leaked"), "Vb8$qN3!xZ6@pL1#".toCharArray()).id();
            UUID weak = vault.addStored(draft("Weak"), "Summer2024!".toCharArray()).id();
            vault.addStored(draft("Fine"), "t7#Kq9!zR2@mW4$xLp".toCharArray());
            byte[] before = Files.readAllBytes(dir.resolve("vault.db"));

            PasswordHealth health = vault.passwordHealth(breaches);

            assertTrue(health.breachChecked());
            assertEquals(List.of(leakedStrong, weak), health.issues().stream().map(PasswordHealth.Issue::id).toList(),
                    "a strong but leaked password is reported, the most often seen first");
            assertEquals(42, health.issues().getFirst().breached());
            assertFalse(health.issues().getFirst().weak());
            assertEquals(7, health.issues().getLast().breached());
            assertFalse(vault.passwordHealth().breachChecked());
            assertEquals(0, vault.passwordHealth().issues().getFirst().breached(), "not looked up without a file");
            assertArrayEquals(before, Files.readAllBytes(dir.resolve("vault.db")));
        }
    }

    @Test
    void passwordsSetMoreThanAYearAgoAreListedAsOld() throws Exception {
        try (SqliteVault vault = created()) {
            UUID old = vault.addStored(draft("Old"), "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            UUID recent = vault.addStored(draft("Recent"), "Vb8$qN3!xZ6@pL1#".toCharArray()).id();
            UUID unknown = vault.importAll(List.of(new ImportItem(draft("Imported"), "Qz4!mV8#tR2$wX6@".toCharArray())))
                    .getFirst().id();
            Instant longAgo = Instant.now().minus(java.time.Duration.ofDays(400));
            vault.backdatePasswordForTest(old, longAgo);
            vault.backdatePasswordForTest(recent, Instant.now().minus(java.time.Duration.ofDays(300)));

            PasswordHealth health = vault.passwordHealth();

            assertEquals(List.of(old), health.issues().stream().map(PasswordHealth.Issue::id).toList(),
                    "within a year, or not known: not listed");
            PasswordHealth.Issue issue = health.issues().getFirst();
            assertTrue(issue.old());
            assertFalse(issue.weak());
            assertEquals(longAgo, issue.setAt());
            assertNull(vault.passwordSetForTest(unknown));
        }
    }
}
