package app.hatchlock.bridge;

import app.hatchlock.crypto.PassphraseGenerator;
import app.hatchlock.password.Password;
import app.hatchlock.vault.Entry;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import static app.hatchlock.bridge.BridgeFixture.CHROME;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The write path of the bridge (docs/concepts/browser-extension.md 9; docs/API.md "Saving and generating"): the
 * scope "may save logins", proposals and confirmations, which login a write may reach, the values it accepts, and
 * the write budgets.
 */
class BridgeWriteTest {

    @TempDir
    Path dir;

    private BridgeFixture fixture;
    private TestExtension extension;

    @BeforeEach
    void setUp() {
        fixture = new BridgeFixture(dir);
        extension = fixture.paired(CHROME);
    }

    @AfterEach
    void tearDown() throws Exception {
        fixture.close();
    }

    private void grantWrite() throws Exception {
        assertTrue(fixture.service.setWriteScope(extension.pairingId, true));
    }

    private Entry entry(String title, String username) {
        return fixture.vault.entries().stream()
                .filter(e -> e.draft().site().equals(title) && e.draft().username().equals(username))
                .findFirst().orElse(null);
    }

    private String password(UUID id) {
        try (Password p = fixture.vault.password(id)) {
            return new String(p.characters());
        }
    }

    private String token(TestExtension.Answer proposal) {
        assertNull(proposal.error(), () -> String.valueOf(proposal.json()));
        assertEquals("proposal", proposal.json().path("type").asText());
        return proposal.json().path("token").asText();
    }

    /** The EFF Large Wordlist the passphrase generator draws from. */
    private static final java.util.Set<String> WORDS = wordlist();

    private static java.util.Set<String> wordlist() {
        try (java.io.InputStream in = PassphraseGenerator.class.getResourceAsStream("eff_large_wordlist.txt")) {
            assertNotNull(in);
            return java.util.Set.copyOf(List.of(new String(in.readAllBytes(), StandardCharsets.UTF_8).split("\n")));
        } catch (java.io.IOException e) {
            throw new AssertionError(e);
        }
    }

    /**
     * How many words of the list a passphrase is made of, or -1 if it is not made of them. Not a split at the
     * separator: four words of the list have a hyphen of their own ({@code drop-down}, {@code felt-tip},
     * {@code t-shirt}, {@code yo-yo}), so a word is one part between separators or two joined by a hyphen.
     */
    static int wordCount(String passphrase) {
        String[] parts = passphrase.split(String.valueOf(PassphraseGenerator.SEPARATOR), -1);
        int[] count = new int[parts.length + 1]; // count[i]: words of the first i parts, -1 if impossible
        Arrays.fill(count, -1);
        count[0] = 0;
        int ambiguous = 0;
        for (int i = 1; i <= parts.length; i++) {
            if (count[i - 1] >= 0 && WORDS.contains(parts[i - 1])) {
                count[i] = count[i - 1] + 1;
            }
            if (i >= 2 && count[i - 2] >= 0 && WORDS.contains(parts[i - 2] + "-" + parts[i - 1])) {
                if (count[i] >= 0 && count[i] != count[i - 2] + 1) {
                    ambiguous++;
                }
                count[i] = Math.max(count[i], count[i - 2] + 1);
            }
        }
        assertEquals(0, ambiguous, "the list has no word that is two of its words joined");
        return count[parts.length];
    }

    @Test
    void passphrasesAreCountedInWordsOfTheListNotInHyphens() {
        assertEquals(5, wordCount("yo-yo-t-shirt-drop-down-felt-tip-abacus"));
        assertEquals(5, wordCount("abacus-abdomen-abdominal-abide-abiding"));
        assertEquals(-1, wordCount("abacus-notaword-abide"));
        for (int seed = 0; seed < 50; seed++) {
            SecureRandom random;
            try {
                random = SecureRandom.getInstance("SHA1PRNG");
            } catch (java.security.NoSuchAlgorithmException e) {
                throw new AssertionError(e);
            }
            random.setSeed(seed);
            for (int words = PassphraseGenerator.MIN_WORDS; words <= PassphraseGenerator.MAX_WORDS; words++) {
                char[] passphrase = new PassphraseGenerator(random).generate(words);
                assertEquals(words, wordCount(new String(passphrase)), "seed " + seed);
                Arrays.fill(passphrase, '\0');
            }
        }
    }

    private void next() {
        fixture.advance(Duration.ofSeconds(3)); // past the write interval
    }

    // ------------------------------------------------------------------ the scope

    @Test
    void withoutTheWriteScopeNothingIsSavedAndTheAppAsksOnce() throws Exception {
        assertFalse(fixture.store.load(extension.pairingId).pairing().write(), "off by default");
        int before = fixture.vault.entries().size();
        assertEquals("NO_WRITE", extension.save("new.example", "ann", "secret-1").error());
        assertEquals("NO_WRITE", extension.generate("new.example", "ann", "").error());
        assertEquals(before, fixture.vault.entries().size());
        List<BridgeService.ConfirmationView> asked = fixture.service.uiState().confirmations();
        assertEquals(1, asked.size(), "one prompt, however often it is asked");
        assertEquals("writeScope", asked.getFirst().kind());

        // refused: not asked again in this unlock
        assertEquals(BridgeService.Decision.DONE, fixture.service.refuse(asked.getFirst().id()));
        assertEquals("NO_WRITE", extension.save("new.example", "ann", "secret-1").error());
        assertTrue(fixture.service.uiState().confirmations().isEmpty());
    }

    @Test
    void allowingTheScopeInTheAppLetsTheNextSaveThrough() throws Exception {
        assertEquals("NO_WRITE", extension.save("new.example", "ann", "secret-1").error());
        BridgeService.ConfirmationView asked = fixture.service.uiState().confirmations().getFirst();
        assertEquals(BridgeService.Decision.TOO_EARLY, fixture.service.allow(asked.id()));
        fixture.advance(Duration.ofSeconds(2));
        assertEquals(BridgeService.Decision.DONE, fixture.service.allow(asked.id()));
        assertTrue(fixture.store.load(extension.pairingId).pairing().write());
        assertTrue(fixture.service.pairings().getFirst().write());
        String token = token(extension.save("new.example", "ann", "secret-1"));
        assertEquals("created", extension.confirmWrite(token, "new.example").json().path("action").asText());
    }

    @Test
    void withdrawingTheScopeDropsAWaitingProposal() throws Exception {
        grantWrite();
        String token = token(extension.save("new.example", "ann", "secret-1"));
        assertTrue(fixture.service.setWriteScope(extension.pairingId, false));
        assertEquals("NOT_FOUND", extension.confirmWrite(token, "new.example").error(), "the proposal is gone");
        assertEquals("NO_WRITE", extension.save("new.example", "ann", "secret-1").error());
        grantWrite();
        assertEquals("NOT_FOUND", extension.confirmWrite(token, "new.example").error(), "and stays gone");
        assertNull(entry("new.example", "ann"));
    }

    @Test
    void theScopeSurvivesTheDailyTouchAndIsAbsentInOldFiles() throws Exception {
        grantWrite();
        fixture.advance(Duration.ofDays(1));
        fixture.relock();
        extension.hello(BridgeFixture.INSTANCE); // writes lastUsed
        assertTrue(fixture.store.load(extension.pairingId).pairing().write());
        String file = new String(fixture.files.files.get(extension.pairingId), StandardCharsets.US_ASCII);
        fixture.files.files.put(extension.pairingId, file.replace("write=1\n", "write=yes\n")
                .getBytes(StandardCharsets.US_ASCII));
        assertFalse(fixture.store.load(extension.pairingId).pairing().write(), "only write=1 grants it");
    }

    // ------------------------------------------------------------------ where a write may go

    @Test
    void noWriteWithNoBrowserAccess() throws Exception {
        grantWrite();
        String token = token(extension.save("new.example", "ann", "secret-1"));
        fixture.vault.setBrowserAccess(false);
        assertEquals("NO_ACCESS", extension.confirmWrite(token, "new.example").error());
        assertEquals("NO_ACCESS", extension.save("new.example", "ann", "secret-1").error());
        assertNull(entry("new.example", "ann"));
    }

    @Test
    void noWriteIntoAReadOnlyVault() throws Exception {
        grantWrite();
        fixture.vault.lockVault();
        // a backup copy opens read-only (DESIGN 15.3); the same pairing talks to an instance that has it open
        Path copy = java.nio.file.Files.copy(dir.resolve("vault.db"), java.nio.file.Files.createDirectories(
                dir.resolve("backups")).resolve("vault-20261206T101500Z.db"));
        try (app.hatchlock.vault.SqliteVault readOnly = new app.hatchlock.vault.SqliteVault(copy,
                new app.hatchlock.FastTestKdf(), new java.security.SecureRandom());
             app.hatchlock.crypto.Secret master = app.hatchlock.crypto.Secret.fromPassphrase(
                     BridgeFixture.MASTER.toCharArray())) {
            readOnly.unlockVault(master);
            assertTrue(readOnly.readOnly().isPresent());
            BridgeService service = new BridgeService(readOnly, fixture.store, new java.security.SecureRandom(),
                    fixture.clock, () -> fixture.nanos, fixture.hooks);
            service.attach(BridgeFixture.INSTANCE);
            TestExtension other = new TestExtension(service, CHROME);
            other.pairingId = extension.pairingId;
            other.pairingKey = extension.pairingKey;
            assertNull(TestExtension.error(other.hello(BridgeFixture.INSTANCE)));
            int before = readOnly.entries().size();
            assertEquals("READ_ONLY", other.save("new.example", "ann", "secret-1").error());
            assertEquals("READ_ONLY", other.generate("new.example", "ann", "").error());
            assertEquals("READ_ONLY", other.save("github.com", "octo", "changed").error());
            assertEquals(before, readOnly.entries().size());
            assertTrue(service.uiState().confirmations().isEmpty(), "nothing to ask: a read-only vault never writes");
        }
    }

    @Test
    void aSaveCreatesAStoredLoginForTheOriginOnly() throws Exception {
        grantWrite();
        TestExtension.Answer proposal = extension.save("new.example", " ann ", "secret-1");
        JsonNode json = proposal.json();
        assertEquals("create", json.path("action").asText());
        assertEquals("save", json.path("kind").asText());
        assertEquals("new.example", json.path("title").asText());
        assertEquals("ann", json.path("username").asText());
        assertNull(entry("new.example", "ann"), "nothing before the confirmation");
        TestExtension.Answer saved = extension.confirmWrite(token(proposal), "new.example");
        assertEquals("saved", saved.json().path("type").asText());
        Entry created = entry("new.example", "ann");
        assertNotNull(created);
        assertEquals(Entry.Kind.STORED, created.kind());
        assertEquals("secret-1", password(created.id()));
        assertEquals(List.of("https://new.example"), fixture.vault.details(created.id()).urls());
        assertEquals("", fixture.vault.details(created.id()).notes());
        assertEquals("saved", fixture.service.activity().getFirst().what());
        assertEquals("new.example", fixture.service.activity().getFirst().host());
        assertEquals(1, fixture.service.uiState().notices().size(), "shown in the app until seen");
        next();
        assertEquals("NOT_FOUND", extension.confirmWrite(token(proposal), "new.example").error(), "used once");
    }

    @Test
    void aSaveOnAKnownLoginProposesAnUpdateThatKeepsThePreviousPassword() throws Exception {
        grantWrite();
        TestExtension.Answer proposal = extension.save("github.com", "OCTO", "new-github-password");
        assertEquals("update", proposal.json().path("action").asText());
        assertEquals("GitHub", proposal.json().path("title").asText(), "the target entry is shown");
        TestExtension.Answer saved = extension.confirmWrite(token(proposal), "github.com");
        assertEquals("updated", saved.json().path("action").asText());
        assertEquals("new-github-password", password(fixture.github));
        try (Password previous = fixture.vault.previousPassword(fixture.github, 0)) {
            assertEquals("github-password", new String(previous.characters()), "previous password 1");
        }
    }

    @Test
    void anUnchangedPasswordLooksUpdatedToTheBrowserAndIsShownAsUnchangedInTheApp() throws Exception {
        grantWrite();
        TestExtension.Answer same = extension.confirmWrite(token(extension.save("github.com", "octo",
                "github-password")), "github.com");
        assertEquals("updated", same.json().path("action").asText(), "no equality oracle towards the browser");
        assertEquals("unchanged", fixture.service.activity().getFirst().what(), "the app says what happened");
        try (Password previous = fixture.vault.previousPassword(fixture.github, 0)) {
            fail("nothing was written: " + previous.length());
        } catch (RuntimeException expected) {
            // no previous password: the password was not replaced
        }
        next();
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token(extension.save("github.com", "octo", "other")),
                "github.com").error(), "counted as the login's replacement of the day all the same");
    }

    // ------------------------------------------------------------------ the history of a login (H1)

    private BridgeService.ConfirmationView waiting() {
        return fixture.service.uiState().confirmations().getLast();
    }

    private void allowLast() {
        String id = waiting().id(); // shown in the app now
        fixture.advance(Duration.ofSeconds(2));
        assertEquals(BridgeService.Decision.DONE, fixture.service.allow(id));
    }

    @Test
    void sixSavesOnOneLoginStopAfterTheFirstReplacementOfTheDay() throws Exception {
        grantWrite();
        assertEquals("updated", extension.confirmWrite(token(extension.save("github.com", "octo", "p1")), "github.com")
                .json().path("action").asText());
        for (int i = 2; i <= 6; i++) {
            next();
            String token = token(extension.save("github.com", "octo", "p" + i));
            assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token, "github.com").error(), "write " + i);
        }
        assertEquals("p1", password(fixture.github));
        try (Password previous = fixture.vault.previousPassword(fixture.github, 0)) {
            assertEquals("github-password", new String(previous.characters()), "the history is intact");
        }
        BridgeService.ConfirmationView asked = waiting();
        assertEquals(1, fixture.service.uiState().confirmations().size(), "one request, however often asked");
        assertEquals("write", asked.kind());
        assertEquals("update", asked.action());
        assertEquals("entryDaily", asked.reason());
        assertEquals("GitHub", asked.entry(), "names the login whose password would be replaced");
        allowLast();
        next();
        String token = token(extension.save("github.com", "octo", "p7"));
        assertNull(extension.confirmWrite(token, "github.com").error(), "allowed once");
        assertEquals("p7", password(fixture.github));
        next();
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token(extension.save("github.com", "octo", "p8")),
                "github.com").error(), "once only");
        // the next day: one replacement again
        fixture.advance(Duration.ofDays(1));
        assertNull(extension.confirmWrite(token(extension.save("github.com", "octo", "p9")), "github.com").error());
    }

    @Test
    void generateOnAKnownLoginIsLimitedTheSameWay() throws Exception {
        grantWrite();
        assertNull(extension.confirmWrite(token(extension.generate("github.com", "octo", "")), "github.com").error());
        next();
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token(extension.generate("github.com", "octo", "")),
                "github.com").error());
        assertEquals("generate", waiting().what());
    }

    @Test
    void aReplacementThatWouldDropTheOldestPreviousPasswordNeedsTheApp() throws Exception {
        grantWrite();
        for (int i = 1; i <= app.hatchlock.vault.Entry.MAX_HISTORY; i++) {
            fixture.vault.setStoredPassword(fixture.github, ("in-app-" + i).toCharArray());
        }
        String token = token(extension.save("github.com", "octo", "from-browser"));
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token, "github.com").error());
        assertEquals("historyFull", waiting().reason());
        assertEquals("in-app-5", password(fixture.github));
        allowLast();
        assertNull(extension.confirmWrite(token, "github.com").error());
        assertEquals("from-browser", password(fixture.github));
    }

    @Test
    void anUnreadableRecordOfReplacementsFailsClosed() throws Exception {
        grantWrite();
        fixture.files.files.put(PairingStore.REPLACED, "garbage".getBytes(StandardCharsets.US_ASCII));
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token(extension.save("github.com", "octo", "x")),
                "github.com").error());
        next();
        assertNull(extension.confirmWrite(token(extension.save("new.example", "ann", "x")), "new.example").error(),
                "a new login replaces nothing");
        // it heals like the day counts: today every replacement needs the app, the next day all is normal again
        assertEquals("date=2026-12-10\n*\n", new String(fixture.files.files.get(PairingStore.REPLACED),
                StandardCharsets.US_ASCII), "rewritten as every login replaced today");
        fixture.advance(Duration.ofDays(1));
        assertNull(extension.confirmWrite(token(extension.save("github.com", "octo", "next-day")), "github.com")
                .error(), "the next day: normal again");
        next();
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token(extension.save("github.com", "octo", "again")),
                "github.com").error(), "and one replacement a day again");
        // a record that cannot be written: the login counts as replaced for the rest of the day
        fixture.advance(Duration.ofDays(1));
        fixture.files.files.remove(PairingStore.REPLACED);
        fixture.files.failing.add(PairingStore.REPLACED);
        next();
        assertNull(extension.confirmWrite(token(extension.save("github.com", "octo", "y")), "github.com").error());
        next();
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token(extension.save("github.com", "octo", "z")),
                "github.com").error());
    }

    @Test
    void anAllowanceIsBoundToSaveOrGenerateAndToCreateOrUpdate() throws Exception {
        grantWrite();
        assertNull(extension.confirmWrite(token(extension.save("github.com", "octo", "p1")), "github.com").error());
        next();
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token(extension.save("github.com", "octo", "p2")),
                "github.com").error());
        allowLast(); // allows one save of GitHub, not a generate
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token(extension.generate("github.com", "octo", "")),
                "github.com").error());
        assertEquals("p1", password(fixture.github));
    }

    @Test
    void anAllowanceIsUsedOnlyOnceEveryCheckPassed() throws Exception {
        grantWrite();
        assertNull(extension.confirmWrite(token(extension.save("github.com", "octo", "p1")), "github.com").error());
        next();
        String token = token(extension.save("github.com", "octo", "p2"));
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token, "github.com").error());
        allowLast();
        // room for a request (256 KiB), not for a write (1 MiB and more)
        app.hatchlock.vault.HeapCheck.setForTest(() -> 0L, () -> 4L * 1024 * 1024);
        try {
            assertEquals("MEMORY_LOW", extension.confirmWrite(token, "github.com").error());
        } finally {
            app.hatchlock.vault.HeapCheck.resetForTest();
        }
        assertNull(extension.confirmWrite(token, "github.com").error(), "the allowance is still there");
        assertEquals("p2", password(fixture.github));
    }

    @Test
    void theTargetIsCheckedAgainAtTheConfirmation() throws Exception {
        grantWrite();
        // protected after the proposal
        String token = token(extension.save("github.com", "octo", "changed"));
        app.hatchlock.vault.EntryDetails details = fixture.vault.details(fixture.github);
        fixture.vault.editEntry(fixture.github, app.hatchlock.vault.EntryContent.of(details).withReprompt(true));
        assertEquals("REPROMPT", extension.confirmWrite(token, "github.com").error());
        assertTrue(fixture.service.activity().isEmpty(), "nothing written");
        // generated after the proposal
        UUID shop = fixture.shop;
        token = token(extension.save("accounts.shop.example", "joe", "typed"));
        fixture.vault.rotate(shop, app.hatchlock.password.PasswordPolicy.DEFAULT);
        assertEquals("GENERATED_ENTRY", extension.confirmWrite(token, "accounts.shop.example").error());
        assertEquals(Entry.Kind.GENERATED, fixture.vault.entries().stream().filter(e -> e.id().equals(shop))
                .findFirst().orElseThrow().kind());
    }

    @Test
    void aLookalikeOrAnotherOriginNeverReachesASavedLogin() throws Exception {
        grantWrite();
        // a phishing host that imitates github.com: refused, nothing created, the real login untouched
        TestExtension.Answer lookalike = extension.save("github.com.evil.example", "octo", "stolen");
        assertEquals("LOOKALIKE", lookalike.error());
        assertEquals("github.com", lookalike.json().path("host").asText());
        // another host of the same site: a new login for that host, never an update of the other one
        TestExtension.Answer sister = extension.save("www.shop.example", "joe", "other");
        assertEquals("create", sister.json().path("action").asText());
        // another port is another origin
        assertEquals("create", extension.save("https", "github.com", 8443, "octo", "x").json().path("action").asText());
        assertEquals("github-password", password(fixture.github));
        assertEquals("shop-password", password(fixture.shop));
        // a confirmation for another origin than the proposal's
        String token = token(extension.save("github.com", "octo", "changed"));
        assertEquals("NOT_FOUND", extension.confirmWrite(token, "evil.example").error());
        assertEquals("github-password", password(fixture.github));
    }

    @Test
    void anHttpPageMayOnlyUpdateItsOwnHttpLogin() throws Exception {
        grantWrite();
        assertEquals("NOT_SECURE", extension.save("http", "new.example", 80, "ann", "x").error());
        assertEquals("NOT_SECURE", extension.generate("http", "new.example", 80, "ann", "").error());
        // the https login of github.com is not this http page's
        assertEquals("NOT_SECURE", extension.save("http", "github.com", 80, "octo", "x").error());
        UUID plain = fixture.login("Old router", "admin", "router-1", false, List.of("http://router.example"),
                List.of());
        String token = token(extension.save("http", "router.example", 80, "admin", "router-2"));
        assertEquals("updated", extension.confirmWrite(token, "http", "router.example", 80).json().path("action")
                .asText());
        assertEquals("router-2", password(plain));
    }

    @Test
    void aProtectedOrGeneratedOrAmbiguousLoginIsChangedInTheAppOnly() throws Exception {
        grantWrite();
        assertEquals("REPROMPT", extension.save("bank.example", "jane", "x").error());
        UUID generated = fixture.vault.createLogin(new app.hatchlock.vault.EntryContent("login", "Mail", "max",
                List.of("https://mail.example"), "", List.of(), false, null), List.of(),
                app.hatchlock.password.PasswordPolicy.DEFAULT).id();
        assertEquals("GENERATED_ENTRY", extension.save("mail.example", "max", "typed").error());
        assertEquals("GENERATED_ENTRY", extension.generate("mail.example", "max", ",\"words\":6").error());
        fixture.login("GitHub 2", "octo", "other", false, List.of("https://github.com"), List.of());
        assertEquals("AMBIGUOUS", extension.save("github.com", "octo", "x").error());
        assertNotNull(generated);
    }

    @Test
    void aProposalIsRefusedIfTheVaultChangedMeanwhile() throws Exception {
        grantWrite();
        String token = token(extension.save("new.example", "ann", "secret-1"));
        fixture.login("Other", "ann", "p", false, List.of("https://new.example"), List.of());
        assertEquals("NOT_FOUND", extension.confirmWrite(token, "new.example").error());
        assertNull(entry("new.example", "ann"));
    }

    @Test
    void aProposalExpiresAfterTwoMinutesAndEndsWithTheSession() throws Exception {
        grantWrite();
        String token = token(extension.save("new.example", "ann", "secret-1"));
        fixture.advance(Duration.ofMinutes(3));
        assertEquals("NOT_FOUND", extension.confirmWrite(token, "new.example").error());
        token = token(extension.save("new.example", "ann", "secret-1"));
        assertEquals("ok", extension.request("{\"type\":\"write.cancel\",\"token\":\"" + token + "\"}").json()
                .path("type").asText());
        assertEquals("NOT_FOUND", extension.confirmWrite(token, "new.example").error());
        token = token(extension.save("new.example", "ann", "secret-1"));
        fixture.relock();
        extension.hello(BridgeFixture.INSTANCE);
        assertEquals("NOT_FOUND", extension.confirmWrite(token, "new.example").error());
        assertNull(entry("new.example", "ann"));
    }

    // ------------------------------------------------------------------ values are plain text

    @Test
    void valuesFromThePageArePlainText() throws Exception {
        grantWrite();
        assertEquals("INVALID_VALUE", extension.save("new.example", "{REF:P@I:46C9B1FFBD4ABC4BBB260C6190BAD20C}",
                "x").error());
        assertEquals("INVALID_VALUE", extension.save("new.example", "ann", "{REF:P@T:Bank}").error());
        assertEquals("INVALID_VALUE", extension.save("new.example", "ann", "a{USERNAME}b").error());
        assertEquals("INVALID_VALUE", extension.save("new.example", "ann\u0000", "x").error());
        assertEquals("INVALID_VALUE", extension.save("new.example", "ann‮", "x").error());
        assertEquals("INVALID_VALUE", extension.save("new.example", "ann", "line\nbreak").error());
        assertEquals("INVALID_VALUE", extension.save("new.example", "ann", "").error());
        assertEquals("INVALID_VALUE", extension.save("new.example", "a".repeat(257), "x").error());
        assertEquals("INVALID_VALUE", extension.save("new.example", "ann", "p".repeat(1025)).error());
        assertEquals("INVALID_VALUE", extension.requestBytes(TestExtension.requestFrame(
                "{\"type\":\"save\",\"scheme\":\"https\",\"host\":\"new.example\",\"port\":443,\"username\":\"a\"}",
                new byte[]{(byte) 0xc3, 0x28})).error(), "not UTF-8");
        // braces alone, Unicode and symbols are fine
        assertEquals("create", extension.save("new.example", "änn@example.org", "p{}ß€😀 !").json()
                .path("action").asText());
        assertTrue(BridgeService.plainText("{}".toCharArray(), 5));
        assertFalse(BridgeService.plainText("\ud800".toCharArray(), 5));
    }

    @Test
    void malformedRequestFramesAreRefused() throws Exception {
        grantWrite();
        String head = "{\"type\":\"save\",\"scheme\":\"https\",\"host\":\"new.example\",\"port\":443,\"username\":\"a\"}";
        byte[] frame = TestExtension.requestFrame(head, "pw".getBytes(StandardCharsets.UTF_8));
        assertEquals("BAD_REQUEST", extension.requestBytes(java.util.Arrays.copyOf(frame, frame.length - 1)).error());
        assertEquals("BAD_REQUEST", extension.requestBytes(java.util.Arrays.copyOf(frame, frame.length + 1)).error());
        assertEquals("BAD_REQUEST", extension.requestBytes(TestExtension.requestFrame(
                head.replace("save", "candidates"), new byte[]{1})).error(), "only save is a frame");
        assertEquals("BAD_REQUEST", extension.request(head).error(), "save carries its password in a frame only");
        assertEquals("BAD_REQUEST", extension.requestBytes(new byte[]{0, 0, 0}).error());
        assertNull(entry("new.example", "a"));
    }

    // ------------------------------------------------------------------ generate

    @Test
    void generateCreatesTheLoginBeforeThePasswordLeavesTheApp() throws Exception {
        grantWrite();
        TestExtension.Answer proposal = extension.generate("signup.example", "ann", "");
        assertEquals("generate", proposal.json().path("kind").asText());
        assertEquals("create", proposal.json().path("action").asText());
        TestExtension.Answer answer = extension.confirmWrite(token(proposal), "signup.example");
        assertEquals("password", answer.what());
        Entry created = entry("signup.example", "ann");
        assertNotNull(created, "the entry exists");
        assertEquals(Entry.Kind.GENERATED, created.kind(), "a token, the default kind");
        String filled = new String(answer.secret(), StandardCharsets.UTF_8);
        assertEquals(password(created.id()), filled);
        assertEquals(32, filled.length(), "the app's default");
        assertEquals("generated", fixture.service.activity().getFirst().what());
        assertEquals(1, fixture.store.dayCount(extension.pairingId, java.time.LocalDate.of(2026, 12, 10)) , "a secret");
    }

    @Test
    void generateTakesOptionsAndPassphrases() throws Exception {
        grantWrite();
        TestExtension.Answer chars = extension.confirmWrite(token(extension.generate("a.example", "ann",
                ",\"length\":20,\"classes\":\"ld\"")), "a.example");
        String value = new String(chars.secret(), StandardCharsets.UTF_8);
        assertTrue(value.matches("[a-z0-9]{20}"), value);
        next();
        TestExtension.Answer words = extension.confirmWrite(token(extension.generate("b.example", "ann",
                ",\"words\":5")), "b.example");
        assertEquals(5, wordCount(new String(words.secret(), StandardCharsets.UTF_8)));
        assertEquals(Entry.Kind.STORED, entry("b.example", "ann").kind());
        assertEquals("INVALID_VALUE", extension.generate("c.example", "ann", ",\"length\":8,\"classes\":\"d\"").error(),
                "too weak");
        assertEquals("INVALID_VALUE", extension.generate("c.example", "ann", ",\"words\":4").error());
        assertEquals("INVALID_VALUE", extension.generate("c.example", "ann", ",\"words\":6,\"length\":20").error());
    }

    @Test
    void generateOnAKnownLoginReplacesItsPasswordAndKeepsThePreviousOne() throws Exception {
        grantWrite();
        TestExtension.Answer proposal = extension.generate("github.com", "octo", "");
        assertEquals("update", proposal.json().path("action").asText());
        TestExtension.Answer answer = extension.confirmWrite(token(proposal), "github.com");
        assertEquals(password(fixture.github), new String(answer.secret(), StandardCharsets.UTF_8));
        try (Password previous = fixture.vault.previousPassword(fixture.github, 0)) {
            assertEquals("github-password", new String(previous.characters()));
        }
        assertEquals("regenerated", fixture.service.activity().getFirst().what());
    }

    // ------------------------------------------------------------------ budgets

    @Test
    void writesHaveTheirOwnBudgetPerUnlock() throws Exception {
        grantWrite();
        for (int i = 0; i < BridgeService.WRITES_PER_UNLOCK; i++) {
            next();
            fixture.advance(Duration.ofSeconds(4)); // proposals are lookups: 10 a minute
            String token = token(extension.save("s" + i + ".example", "ann", "p" + i));
            assertNull(extension.confirmWrite(token, "s" + i + ".example").error());
        }
        next();
        fixture.advance(Duration.ofSeconds(4));
        String token = token(extension.save("over.example", "ann", "p"));
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token, "over.example").error());
        assertNull(entry("over.example", "ann"));
        BridgeService.ConfirmationView asked = fixture.service.uiState().confirmations().getFirst();
        assertEquals("write", asked.kind());
        assertEquals("save", asked.what());
        fixture.advance(Duration.ofSeconds(2));
        assertEquals(BridgeService.Decision.DONE, fixture.service.allow(asked.id()));
        assertNull(extension.confirmWrite(token, "over.example").error(), "allowed once");
        assertNotNull(entry("over.example", "ann"));
        next();
        token = token(extension.save("over2.example", "ann", "p"));
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token, "over2.example").error(), "once only");
        fixture.relock();
        extension.hello(BridgeFixture.INSTANCE);
        next();
        token = token(extension.save("over2.example", "ann", "p"));
        assertNull(extension.confirmWrite(token, "over2.example").error(), "a new unlock, a new budget");
    }

    @Test
    void writesHaveADailyCapPerPairing() throws Exception {
        grantWrite();
        fixture.files.files.put(extension.pairingId + PairingStore.WRITES_SUFFIX,
                ("date=2026-12-10\ncount=" + BridgeService.WRITES_PER_DAY + "\n").getBytes(StandardCharsets.US_ASCII));
        String token = token(extension.save("day.example", "ann", "p"));
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token, "day.example").error());
        assertTrue(fixture.service.uiState().confirmations().getFirst().daily());
        // a count that cannot be read counts as reached
        fixture.files.files.put(extension.pairingId + PairingStore.WRITES_SUFFIX, "garbage".getBytes());
        fixture.advance(Duration.ofDays(1));
        next();
        token = token(extension.save("day.example", "ann", "p"));
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token, "day.example").error());
    }

    @Test
    void writesAreRateLimited() throws Exception {
        grantWrite();
        assertNull(extension.confirmWrite(token(extension.save("r1.example", "ann", "p")), "r1.example").error());
        String token = token(extension.save("r2.example", "ann", "p"));
        assertEquals("RATE_LIMITED", extension.confirmWrite(token, "r2.example").error());
        next();
        assertNull(extension.confirmWrite(token, "r2.example").error(), "the proposal waits");
    }

    @Test
    void generateCountsAgainstTheSecretBudget() throws Exception {
        grantWrite();
        fixture.files.files.put(extension.pairingId + PairingStore.DAY_SUFFIX,
                ("date=2026-12-10\ncount=" + BridgeService.SECRETS_PER_DAY + "\n").getBytes(StandardCharsets.US_ASCII));
        String token = token(extension.generate("g.example", "ann", ""));
        assertEquals("CONFIRM_IN_APP", extension.confirmWrite(token, "g.example").error());
        assertNull(entry("g.example", "ann"), "nothing created without the click in the app");
        // save is not a secret: it still goes through
        assertNull(extension.confirmWrite(token(extension.save("s.example", "ann", "p")), "s.example").error());
    }

    @Test
    void proposalsCountAsLookups() throws Exception {
        grantWrite();
        for (int i = 0; i < BridgeService.LOOKUPS_PER_MINUTE; i++) {
            assertNull(extension.save("l" + i + ".example", "ann", "p").error());
        }
        assertEquals("RATE_LIMITED", extension.save("l.example", "ann", "p").error());
    }

    @Test
    void removingThePairingRemovesItsWriteCount() throws Exception {
        grantWrite();
        assertNull(extension.confirmWrite(token(extension.save("w.example", "ann", "p")), "w.example").error());
        assertTrue(fixture.files.files.containsKey(extension.pairingId + PairingStore.WRITES_SUFFIX));
        fixture.service.removePairing(extension.pairingId);
        assertFalse(fixture.files.files.containsKey(extension.pairingId + PairingStore.WRITES_SUFFIX));
    }
}
