package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.health.BreachList;
import app.hatchlock.health.BreachListTest;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.management.ManagementFactory;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.TreeMap;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The password report's findings as the browser bridge gets them ({@link VaultService#bridgeHealth}, DESIGN.md
 * 9.18): flags only, computed once per unlock and change of entries (or taken from the user's own check), and
 * {@link HealthFlag#BREACHED} only from the user's last check with a Pwned Passwords file, for passwords unchanged
 * since.
 */
class BridgeHealthTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String STRONG = "Vb8$qN3!xZ6@pL1#";
    private static final String SHARED = "t7#Kq9!zR2@mW4$xLp";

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

    private static int mask(HealthFlag... flags) {
        int mask = 0;
        for (HealthFlag flag : flags) {
            mask |= flag.bit();
        }
        return mask;
    }

    @Test
    void theFlagsAreThoseOfTheReport() {
        try (SqliteVault vault = created()) {
            UUID weak = vault.addStored(draft("Weak"), "Summer2024!".toCharArray()).id();
            UUID shared1 = vault.addStored(draft("Shop"), SHARED.toCharArray()).id();
            UUID shared2 = vault.addStored(draft("Forum"), SHARED.toCharArray()).id();
            UUID strong = vault.addStored(draft("Strong"), STRONG.toCharArray()).id();
            UUID generated = vault.add(draft("Generated"), PasswordPolicy.DEFAULT).id();
            UUID old = vault.addStored(draft("Old"), "Qz4!mV8#tR2$wX6@".toCharArray()).id();
            vault.backdatePasswordForTest(old, Instant.now().minus(Duration.ofDays(400)));
            UUID trashed = vault.addStored(draft("Trashed"), "Summer2024!".toCharArray()).id();
            vault.moveToTrash(trashed);

            assertEquals(mask(HealthFlag.WEAK), vault.bridgeHealth(weak), "the copy in the trash does not count");
            assertEquals(mask(HealthFlag.REUSED), vault.bridgeHealth(shared1));
            assertEquals(mask(HealthFlag.REUSED), vault.bridgeHealth(shared2));
            assertEquals(0, vault.bridgeHealth(strong));
            assertEquals(0, vault.bridgeHealth(generated));
            assertEquals(mask(HealthFlag.OLD), vault.bridgeHealth(old));
            assertEquals(0, vault.bridgeHealth(trashed), "nothing for the trash");
            assertEquals(0, vault.bridgeHealth(UUID.randomUUID()));
        }
    }

    @Test
    void aChangeOfEntriesComputesTheFlagsAgain() {
        try (SqliteVault vault = created()) {
            UUID shared1 = vault.addStored(draft("Shop"), SHARED.toCharArray()).id();
            UUID shared2 = vault.addStored(draft("Forum"), SHARED.toCharArray()).id();
            assertEquals(mask(HealthFlag.REUSED), vault.bridgeHealth(shared1));

            vault.setStoredPassword(shared2, STRONG.toCharArray());
            assertEquals(0, vault.bridgeHealth(shared1), "no longer shared");

            vault.setStoredPassword(shared2, "password".toCharArray());
            assertEquals(mask(HealthFlag.WEAK), vault.bridgeHealth(shared2));
            vault.moveToTrash(shared2);
            assertEquals(0, vault.bridgeHealth(shared2));
        }
    }

    @Test
    void leaksComeOnlyFromTheUsersCheckWithAFileAndOnlyForTheSamePassword() throws Exception {
        TreeMap<String, Long> known = new TreeMap<>();
        known.put(BreachListTest.sha1(STRONG), 12L);
        known.put(BreachListTest.sha1(SHARED), 3L);
        Path file = BreachListTest.breachFile(dir, 1000, "\r\n", known);
        try (SqliteVault vault = created()) {
            UUID leaked = vault.addStored(draft("Leaked"), STRONG.toCharArray()).id();
            UUID renamed = vault.addStored(draft("Renamed"), SHARED.toCharArray()).id();
            assertEquals(0, vault.bridgeHealth(leaked), "no file, no leak: the bridge never reads one");

            try (BreachList breaches = BreachList.open(file)) {
                vault.passwordHealth(breaches);
            }
            assertEquals(mask(HealthFlag.BREACHED), vault.bridgeHealth(leaked));
            assertEquals(mask(HealthFlag.BREACHED), vault.bridgeHealth(renamed));

            vault.passwordHealth(); // the dialog opens with a check without the file: the leaks stay known
            assertEquals(mask(HealthFlag.BREACHED), vault.bridgeHealth(leaked));

            vault.update(renamed, new EntryDraft("Renamed again", "", "me", ""));
            assertEquals(mask(HealthFlag.BREACHED), vault.bridgeHealth(renamed), "the same password");
            vault.setStoredPassword(leaked, "Hq3!vB7@mK9#zT2$".toCharArray());
            assertEquals(0, vault.bridgeHealth(leaked), "a new password is not known to be leaked");

            vault.lockVault();
            try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
                vault.unlockVault(master);
            }
            assertEquals(0, vault.bridgeHealth(renamed), "an unlock forgets the leaks: the user checks again");
        }
    }

    @Test
    void theFirstLookupPaysOnePassWithinItsBudgetAndTheNextOnesNothing() {
        try (SqliteVault vault = created()) {
            UUID first = null;
            for (int i = 0; i < 2000; i++) {
                UUID id = vault.addStored(draft("Site " + i), ("password-" + i).toCharArray()).id();
                first = first == null ? id : first;
            }
            vault.passwordHealth(); // warm-up of the code paths
            vault.update(first, draft("Site 0, renamed")); // a change: the next lookup computes the flags again
            long before = allocated();
            long start = System.nanoTime();
            assertEquals(mask(HealthFlag.WEAK), vault.bridgeHealth(first));
            long pass = allocated() - before;
            long millis = (System.nanoTime() - start) / 1_000_000;
            before = allocated();
            for (int i = 0; i < 100; i++) {
                vault.bridgeHealth(first);
            }
            long lookups = allocated() - before;
            System.out.println("bridge health: one pass over 2000 logins " + pass + " bytes (" + pass / 2000
                    + " per login), " + millis + " ms; 100 lookups after it " + lookups + " bytes");
            assertTrue(pass < SqliteVault.HEALTH_BYTES_PER_ENTRY * 2000, pass + " bytes");
            assertTrue(lookups < 16 * 1024, lookups + " bytes");
        }
    }

    @Test
    void thePassesOfAnUnlockHaveABudgetAndTheUsersCheckRenewsTheFlags() {
        try (SqliteVault vault = created()) {
            UUID weak = vault.addStored(draft("Weak"), "Summer2024!".toCharArray()).id();
            long passes = 3;
            vault.healthBudgetForTest(passes * SqliteVault.HEALTH_BYTES_PER_ENTRY);
            for (long i = 0; i < passes; i++) {
                assertEquals(mask(HealthFlag.WEAK), vault.bridgeHealth(weak));
                vault.update(weak, draft("Weak " + i)); // a change: a pass at the next lookup
            }
            assertEquals(0, vault.bridgeHealth(weak), "the budget of the unlock is spent");
            vault.passwordHealth(); // the user's own check
            assertEquals(mask(HealthFlag.WEAK), vault.bridgeHealth(weak));
        }
    }

    @Test
    void withoutRoomInTheHeapThereAreNoFlagsAndNoPass() {
        try (SqliteVault vault = created()) {
            UUID weak = vault.addStored(draft("Weak"), "Summer2024!".toCharArray()).id();
            HeapCheck.setForTest(() -> 80L * 1024 * 1024 - 1024, () -> 100L * 1024 * 1024);
            try {
                assertEquals(0, vault.bridgeHealth(weak));
            } finally {
                HeapCheck.resetForTest();
            }
            assertEquals(mask(HealthFlag.WEAK), vault.bridgeHealth(weak), "computed at the next lookup");
        }
    }

    static long allocated() {
        return ((com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean()).getCurrentThreadAllocatedBytes();
    }
}
