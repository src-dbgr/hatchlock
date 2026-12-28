package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.health.BreachList;
import app.hatchlock.health.BreachListTest;
import app.hatchlock.password.CharacterClass;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.management.ManagementFactory;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.TreeMap;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The password report's findings as the browser bridge gets them ({@link VaultService#bridgeHealth}, DESIGN.md
 * 9.18): flags only, computed on the health thread after the unlock and every change (here: when the test asks),
 * never in a lookup; {@link HealthFlag#BREACHED} only from the user's last check with a Pwned Passwords file; no
 * flags and no reuse partner for re-prompt logins or passwords the bridge set since the user's check.
 */
class BridgeHealthTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    private static final String STRONG = "Vb8$qN3!xZ6@pL1#";
    private static final String SHARED = "t7#Kq9!zR2@mW4$xLp";

    @TempDir
    Path dir;

    private SqliteVault created() {
        SqliteVault vault = new SqliteVault(dir.resolve("vault.db"), new FastTestKdf(), RANDOM);
        vault.manualHealthForTest();
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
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

    private static UUID login(SqliteVault vault, String title, String password, boolean reprompt) {
        return vault.createStoredLogin(new EntryContent("login", title, "me", List.of(), "", List.of(), false, null,
                reprompt), List.of(), password.toCharArray()).id();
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
            assertEquals(0, vault.bridgeHealth(weak), "nothing before the first pass: a lookup never runs one");
            vault.computePendingHealth();

            assertEquals(mask(HealthFlag.WEAK), vault.bridgeHealth(weak), "the copy in the trash does not count");
            assertEquals(mask(HealthFlag.REUSED), vault.bridgeHealth(shared1));
            assertEquals(mask(HealthFlag.REUSED), vault.bridgeHealth(shared2));
            assertEquals(0, vault.bridgeHealth(strong));
            assertEquals(0, vault.bridgeHealth(generated));
            assertEquals(mask(HealthFlag.OLD), vault.bridgeHealth(old));
            assertEquals(0, vault.bridgeHealth(trashed), "nothing for the trash");
            assertEquals(0, vault.bridgeHealth(UUID.randomUUID()));
            assertFalse(vault.bridgeHealthUnavailable());
        }
    }

    @Test
    void aChangeRunsAPassAndUntilThenTheChangedEntryHasNoFlags() {
        try (SqliteVault vault = created()) {
            UUID shared1 = vault.addStored(draft("Shop"), SHARED.toCharArray()).id();
            UUID shared2 = vault.addStored(draft("Forum"), SHARED.toCharArray()).id();
            vault.computePendingHealth();
            assertEquals(mask(HealthFlag.REUSED), vault.bridgeHealth(shared1));

            vault.setStoredPassword(shared2, "password".toCharArray());
            assertEquals(0, vault.bridgeHealth(shared2), "changed: no flags until the next pass");
            assertEquals(mask(HealthFlag.REUSED), vault.bridgeHealth(shared1), "the last ready flags");
            vault.computePendingHealth();
            assertEquals(0, vault.bridgeHealth(shared1), "no longer shared");
            assertEquals(mask(HealthFlag.WEAK), vault.bridgeHealth(shared2));
            vault.moveToTrash(shared2);
            vault.computePendingHealth();
            assertEquals(0, vault.bridgeHealth(shared2));
        }
    }

    @Test
    void reuseCountsOnlyLoginsTheBridgeMayFlag() {
        try (SqliteVault vault = created()) {
            UUID plain = login(vault, "Plain", SHARED, false);
            UUID guarded = login(vault, "Guarded", SHARED, true);
            vault.computePendingHealth();
            assertEquals(0, vault.bridgeHealth(plain), "a re-prompt login is no partner");
            assertEquals(0, vault.bridgeHealth(guarded));
            assertEquals(2, vault.passwordHealth().issues().stream().filter(i -> i.reuseGroup() > 0).count(),
                    "the app's own report still shows the pair");
            assertEquals(0, vault.bridgeHealth(plain));
        }
    }

    @Test
    void aPasswordTheBridgeSetIsNeitherFlaggedNorAPartnerUntilTheUsersCheck() {
        try (SqliteVault vault = created()) {
            UUID other = login(vault, "Other site", SHARED, false);
            vault.computePendingHealth();
            assertEquals(0, vault.bridgeHealth(other));

            UUID saved = login(vault, "Saved by a browser", SHARED, false); // a browser saves a guess
            vault.markBridgeWritten(saved);
            assertEquals(0, vault.bridgeHealth(saved));
            vault.computePendingHealth();
            assertEquals(0, vault.bridgeHealth(other), "no oracle: the saved guess is no partner");
            assertEquals(0, vault.bridgeHealth(saved));

            vault.passwordHealth(); // the user's own check
            assertEquals(mask(HealthFlag.REUSED), vault.bridgeHealth(other));
            assertEquals(mask(HealthFlag.REUSED), vault.bridgeHealth(saved));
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
            vault.computePendingHealth();
            assertEquals(0, vault.bridgeHealth(leaked), "no file, no leak: the bridge never reads one");

            try (BreachList breaches = BreachList.open(file)) {
                vault.passwordHealth(breaches);
            }
            assertEquals(mask(HealthFlag.BREACHED), vault.bridgeHealth(leaked));
            assertEquals(mask(HealthFlag.BREACHED), vault.bridgeHealth(renamed));

            PasswordHealth withoutFile = vault.passwordHealth(); // the dialog opens with a check without the file
            assertEquals(mask(HealthFlag.BREACHED), vault.bridgeHealth(leaked));
            assertTrue(withoutFile.issues().stream().filter(i -> i.id().equals(leaked)).findFirst().orElseThrow()
                    .breachedEarlier(), "the report says what the browser shows");

            vault.update(renamed, new EntryDraft("Renamed again", "", "me", ""));
            assertEquals(mask(HealthFlag.BREACHED), vault.bridgeHealth(renamed), "the same password");
            vault.setStoredPassword(leaked, "Hq3!vB7@mK9#zT2$".toCharArray());
            vault.computePendingHealth();
            assertEquals(0, vault.bridgeHealth(leaked), "a new password is not known to be leaked");
            assertTrue(vault.passwordHealth().issues().stream().noneMatch(i -> i.id().equals(leaked)));

            vault.lockVault();
            try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
                vault.unlockVault(master);
            }
            vault.computePendingHealth();
            assertEquals(0, vault.bridgeHealth(renamed), "an unlock forgets the leaks: the user checks again");
        }
    }

    @Test
    void aPassStaysWithinItsReserveAndLookupsCostNothing() {
        try (SqliteVault vault = created()) {
            UUID first = null;
            for (int i = 0; i < 2000; i++) {
                UUID id = vault.addStored(draft("Site " + i), ("password-" + i).toCharArray()).id();
                first = first == null ? id : first;
            }
            vault.computePendingHealth(); // warm-up of the code paths
            vault.update(first, draft("Site 0, renamed"));
            long reserve = vault.healthPassCost();
            long before = allocated();
            long start = System.nanoTime();
            vault.computePendingHealth();
            long pass = allocated() - before;
            long millis = (System.nanoTime() - start) / 1_000_000;
            before = allocated();
            for (int i = 0; i < 100; i++) {
                assertEquals(mask(HealthFlag.WEAK), vault.bridgeHealth(first));
            }
            long lookups = allocated() - before;
            System.out.println("bridge health: one pass over 2000 logins " + pass + " bytes (" + pass / 2000
                    + " per login, reserve " + reserve + "), " + millis + " ms; 100 lookups after it " + lookups
                    + " bytes");
            assertTrue(pass < reserve, pass + " bytes");
            assertTrue(lookups < 4 * 1024, lookups + " bytes");
        }
    }

    @Test
    void aPassOverLongPasswordsAndTokensOfOtherVaultsStaysWithinItsReserve() throws Exception {
        try (SqliteVault vault = created(); Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            String longest = "Xy7!".repeat(VaultService.MAX_STORED_PASSWORD_LENGTH / 4 - 1);
            for (int i = 0; i < 200; i++) {
                vault.addStored(draft("Long " + i), (longest + i % 10 + "a!").toCharArray());
            }
            PasswordPolicy policy = new PasswordPolicy(20, EnumSet.of(CharacterClass.LOWERCASE,
                    CharacterClass.UPPERCASE, CharacterClass.DIGITS));
            byte[][] salts = new byte[Math.min(40, Keyring.MAX_IMPORTED_KEYS)][];
            for (int k = 0; k < salts.length; k++) {
                salts[k] = new byte[Token.SALT_LENGTH];
                RANDOM.nextBytes(salts[k]);
            }
            for (int i = 0; i < 400; i++) { // tokens of other vaults: the keyring is opened for each
                byte[] seed = new byte[Token.SEED_LENGTH];
                RANDOM.nextBytes(seed);
                vault.importToken(draft("Foreign " + i), new Token(KdfParameters.MINIMUM, salts[i % salts.length],
                        seed, policy), new ReEntry.Master(master, null));
            }
            vault.computePendingHealth(); // warm-up
            vault.update(vault.entries().getFirst().id(), draft("Renamed"));
            long reserve = vault.healthPassCost();
            long before = allocated();
            vault.computePendingHealth();
            long pass = allocated() - before;
            System.out.println("bridge health: one pass over 200 passwords of 4096 characters and 400 tokens of "
                    + salts.length + " other vaults " + pass + " bytes (reserve " + reserve + ")");
            assertTrue(pass < reserve, pass + " bytes, reserve " + reserve);
        }
    }

    @Test
    void thePassesOfAnUnlockHaveABudgetAndTheUsersCheckRenewsTheFlags() {
        try (SqliteVault vault = created()) {
            UUID weak = vault.addStored(draft("Weak"), "Summer2024!".toCharArray()).id();
            vault.computePendingHealth();
            vault.healthBudgetForTest(3 * vault.healthPassCost() + vault.healthPassCost() / 2);
            for (int i = 0; i < 2; i++) {
                vault.update(weak, draft("Weak " + i));
                vault.computePendingHealth();
                assertEquals(mask(HealthFlag.WEAK), vault.bridgeHealth(weak));
            }
            vault.update(weak, draft("Weak again"));
            vault.computePendingHealth();
            assertEquals(0, vault.bridgeHealth(weak), "the budget of the unlock is spent");
            assertTrue(vault.bridgeHealthUnavailable());
            vault.passwordHealth(); // the user's own check
            assertEquals(mask(HealthFlag.WEAK), vault.bridgeHealth(weak));
            assertFalse(vault.bridgeHealthUnavailable());
        }
    }

    @Test
    void withoutRoomInTheHeapThePassSaysSo() {
        try (SqliteVault vault = created()) {
            UUID weak = vault.addStored(draft("Weak"), "Summer2024!".toCharArray()).id();
            HeapCheck.setForTest(() -> 80L * 1024 * 1024 - 1024, () -> 100L * 1024 * 1024);
            try {
                vault.computePendingHealth();
            } finally {
                HeapCheck.resetForTest();
            }
            assertEquals(0, vault.bridgeHealth(weak));
            assertTrue(vault.bridgeHealthUnavailable());
            vault.update(weak, draft("Weak, renamed"));
            vault.computePendingHealth();
            assertEquals(mask(HealthFlag.WEAK), vault.bridgeHealth(weak));
            assertFalse(vault.bridgeHealthUnavailable());
        }
    }

    static long allocated() {
        return ((com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean()).getCurrentThreadAllocatedBytes();
    }
}
