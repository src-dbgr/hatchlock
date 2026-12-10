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

    private static java.util.Set<java.util.Set<UUID>> groups(PasswordHealth health) {
        return health.duplicates().stream()
                .map(d -> d.entries().stream().map(PasswordHealth.Member::id).collect(Collectors.toSet()))
                .collect(Collectors.toSet());
    }

    @Test
    void duplicatesHaveTheSameSiteAndUsernameIgnoringCaseAndSpace() throws Exception {
        try (SqliteVault vault = created()) {
            UUID a = vault.addStored(new EntryDraft("Shop", "", "Ann", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            UUID b = vault.add(new EntryDraft(" shop ", "", "ann ", ""), PasswordPolicy.DEFAULT).id();
            vault.addStored(new EntryDraft("Shop", "", "bob", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray());
            vault.addStored(new EntryDraft("Forum", "", "ann", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray());

            PasswordHealth health = vault.passwordHealth();

            assertEquals(java.util.Set.of(java.util.Set.of(a, b)), groups(health));
            PasswordHealth.Duplicate group = health.duplicates().getFirst();
            assertFalse(group.samePassword(), "a generated and a saved password");
            assertEquals(java.util.Set.of(Entry.Kind.GENERATED, Entry.Kind.STORED),
                    group.entries().stream().map(PasswordHealth.Member::kind).collect(Collectors.toSet()));
        }
    }

    @Test
    void theHostOfAUrlMatchesTheSiteOrUrlHostOfAnother() throws Exception {
        try (SqliteVault vault = created()) {
            UUID named = vault.addStored(new EntryDraft("GitHub", "https://github.com", "ann", ""),
                    "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            UUID bySite = vault.addStored(new EntryDraft("github.com", "", "ann", ""),
                    "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            UUID byUrl = vault.addStored(new EntryDraft("Code", "https://www.GitHub.com/login", "ANN", ""),
                    "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            vault.addStored(new EntryDraft("Git", "https://github.com", "bob", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray());
            // the same site host without a URL on either side is not the rule of the import
            vault.addStored(new EntryDraft("www.forum.example", "", "ann", ""), "Vb8$qN3!xZ6@pL1#".toCharArray());
            vault.addStored(new EntryDraft("forum.example", "", "ann", ""), "Vb8$qN3!xZ6@pL1#".toCharArray());

            PasswordHealth health = vault.passwordHealth();

            assertEquals(java.util.Set.of(java.util.Set.of(named, bySite, byUrl)), groups(health));
            assertTrue(health.duplicates().getFirst().samePassword());
        }
    }

    @Test
    void groupsAreTransitiveOrderedBySiteAndTheirEntriesByLastChange() throws Exception {
        try (SqliteVault vault = created()) {
            // a and c have nothing in common, but both match b
            UUID a = vault.addStored(new EntryDraft("Zeta", "https://zeta.example", "ann", ""),
                    "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            UUID b = vault.addStored(new EntryDraft("zeta.example", "https://login.zeta.example", "ann", ""),
                    "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            UUID c = vault.addStored(new EntryDraft("Zeta login", "https://login.zeta.example/x", "ann", ""),
                    "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            UUID d = vault.addStored(new EntryDraft("Alpha", "", "ann", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            UUID e = vault.addStored(new EntryDraft("alpha", "", "ann", ""), "Vb8$qN3!xZ6@pL1#".toCharArray()).id();
            vault.update(a, new EntryDraft("Zeta", "https://zeta.example", "ann", "changed last"));

            PasswordHealth health = vault.passwordHealth();

            assertEquals(2, health.duplicates().size());
            assertEquals(java.util.Set.of(d, e), groups(health).stream().filter(g -> g.contains(d)).findFirst().orElseThrow());
            assertTrue(health.duplicates().getFirst().entries().stream().anyMatch(m -> m.id().equals(d)), "Alpha first");
            assertFalse(health.duplicates().getFirst().samePassword());
            PasswordHealth.Duplicate zeta = health.duplicates().get(1);
            assertEquals(java.util.Set.of(a, b, c), zeta.entries().stream().map(PasswordHealth.Member::id)
                    .collect(Collectors.toSet()));
            assertEquals(a, zeta.entries().getFirst().id(), "the most recently changed first");
            List<Instant> updated = zeta.entries().stream().map(PasswordHealth.Member::updated).toList();
            assertEquals(updated.stream().sorted(java.util.Comparator.reverseOrder()).toList(), updated);
            assertTrue(zeta.samePassword());
            assertEquals("https://zeta.example", zeta.entries().getFirst().url());
        }
    }

    @Test
    void theTrashAndEntriesOfOtherKindsOrWithoutAUsernameNeverCount() throws Exception {
        try (SqliteVault vault = created()) {
            UUID kept = vault.addStored(new EntryDraft("Shop", "", "ann", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            UUID trashed = vault.addStored(new EntryDraft("Shop", "", "ann", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
            vault.moveToTrash(trashed);
            vault.addStored(new EntryDraft("Bank", "", "", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray());
            vault.addStored(new EntryDraft("Bank", "", "", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray());
            vault.createEntry(new EntryContent(EntryContent.NOTE, "Shop", "", List.of(), "", List.of(), false, null, null),
                    List.of());

            PasswordHealth health = vault.passwordHealth();

            assertEquals(List.of(), health.duplicates(), "only " + kept + " is left of the Shop logins");
        }
    }

    @Test
    void theReportNamesNoPasswordOrHashOfADuplicate() throws Exception {
        try (SqliteVault vault = created()) {
            vault.addStored(new EntryDraft("Shop", "", "ann", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray());
            vault.addStored(new EntryDraft("shop", "", "ann", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray());

            String report = vault.passwordHealth().toString();

            assertTrue(report.contains("samePassword=true"), report);
            assertFalse(report.contains("t7#Kq9"), report);
            for (java.lang.reflect.RecordComponent component : PasswordHealth.Member.class.getRecordComponents()) {
                assertNotEquals(byte[].class, component.getType());
                assertNotEquals(char[].class, component.getType());
            }
        }
    }
}
