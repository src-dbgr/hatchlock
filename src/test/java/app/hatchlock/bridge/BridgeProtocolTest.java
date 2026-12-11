package app.hatchlock.bridge;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.Cipher;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import static app.hatchlock.bridge.BridgeFixture.CHROME;
import static app.hatchlock.bridge.BridgeFixture.FIREFOX;
import static app.hatchlock.bridge.BridgeFixture.INSTANCE;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The session protocol (docs/concepts/browser-extension.md 4.2, 4.3; docs/API.md "Browser bridge"): the handshake
 * against an independent implementation, and every way a sealed message can be wrong ending the session.
 */
class BridgeProtocolTest {

    @TempDir
    Path dir;

    private BridgeFixture fixture;

    @BeforeEach
    void setUp() {
        fixture = new BridgeFixture(dir);
    }

    @AfterEach
    void tearDown() throws Exception {
        fixture.close();
    }

    @Test
    void statusSaysOnlyTheHandleAndWhetherTheVaultIsUnlocked() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        JsonNode status = extension.clear("{\"type\":\"status\"}");
        assertEquals("{\"type\":\"status\",\"instance\":\"" + INSTANCE + "\",\"state\":\"UNLOCKED\"}", status.toString());
        fixture.vault.lockVault();
        assertEquals("LOCKED", extension.clear("{\"type\":\"status\"}").path("state").asText());
    }

    @Test
    void aPairedExtensionOpensASessionAndGetsTheCandidatesOfItsOrigin() {
        TestExtension extension = fixture.paired(CHROME); // the MAC of hello is checked against JCE
        TestExtension.Answer answer = extension.candidates("https", "github.com", 443);
        assertNull(answer.error());
        JsonNode json = answer.json();
        assertEquals("work", json.path("vault").asText());
        assertEquals(1, json.path("candidates").size());
        JsonNode candidate = json.path("candidates").path(0);
        assertEquals("GitHub", candidate.path("title").asText());
        assertEquals("octo", candidate.path("username").asText());
        assertEquals("github.com", candidate.path("matchedHost").asText(), "the host, never the stored URL");
        assertEquals("exact", candidate.path("match").asText());
        assertFalse(candidate.path("reprompt").asBoolean());
        assertFalse(candidate.path("hasTotp").asBoolean());
        assertFalse(answer.json().toString().contains("/login"), "no path of a stored website");

        TestExtension.Answer secret = extension.secret(candidate.path("ref").asText(), "github.com", "password");
        assertEquals("password", secret.what());
        assertEquals("github-password", new String(secret.secret(), StandardCharsets.UTF_8));
        TestExtension.Answer username = extension.secret(candidate.path("ref").asText(), "github.com", "username");
        assertEquals("octo", new String(username.secret(), StandardCharsets.UTF_8));
    }

    @Test
    void siteMatchesAreMarkedAndNamedByTheirHost() {
        TestExtension extension = fixture.paired(CHROME);
        JsonNode candidate = extension.candidates("https", "shop.example", 443).json().path("candidates").path(0);
        assertEquals("site", candidate.path("match").asText());
        assertEquals("accounts.shop.example", candidate.path("matchedHost").asText());
        assertEquals(0, extension.candidates("http", "github.com", 80).json().path("candidates").size(),
                "never an https login on an http page");
        assertEquals(0, extension.candidates("https", "github.com.evil.example", 443).json().path("candidates").size());
    }

    @Test
    void aPageWithoutCandidatesThatImitatesASavedSiteNamesThatSiteOnly() {
        TestExtension extension = fixture.paired(CHROME);
        String[][] pages = {{"g1thub.com", "strong"}, {"githb.com", "weak"}, {"github.co", "weak"}, {"github.com.evil.example", "strong"},
                {"github-login.example", "weak"}, {"login.github.evil.com", "strong"}, {"xn--gthub-n2e.com", "strong"},
                {"a-.xn--gthub-n2e.com", "strong"}};
        for (String[] page : pages) {
            JsonNode json = extension.candidates("https", page[0], 443).json();
            assertEquals(0, json.path("candidates").size(), page[0]);
            assertEquals("{\"host\":\"github.com\",\"kind\":\"" + page[1] + "\"}", json.path("lookalike").toString(),
                    page[0]);
            assertFalse(json.toString().contains("octo") || json.toString().contains("GitHub"),
                    "never a title or username of the imitated site: " + json);
            java.util.Set<String> names = new java.util.HashSet<>();
            json.fieldNames().forEachRemaining(names::add);
            assertEquals(java.util.Set.of("type", "vault", "candidates", "lookalike"), names, page[0]);
        }
        for (String[] page : new String[][]{{"https", "github.com"}, {"https", "gist.github.com"},
                {"http", "github.com"}, {"https", "example.org"}, {"https", "127.0.0.1"}}) {
            JsonNode json = extension.candidates(page[0], page[1], page[0].equals("https") ? 443 : 80).json();
            assertTrue(json.path("lookalike").isMissingNode(), page[1] + ": " + json);
        }
    }

    @Test
    void aPageWithCandidatesNeverGetsALookalike() {
        TestExtension extension = fixture.paired(CHROME);
        fixture.login("Lookalike itself", "me", "pw", false, List.of("https://g1thub.com"), List.of());
        JsonNode json = extension.candidates("https", "g1thub.com", 443).json();
        assertEquals(1, json.path("candidates").size());
        assertTrue(json.path("lookalike").isMissingNode(), json.toString());
        fixture.login("Sub", "me", "pw", false, List.of("https://www.github-login.example:8443"), List.of());
        JsonNode site = extension.candidates("https", "github-login.example", 8443).json();
        assertEquals(1, site.path("candidates").size(), site.toString());
        assertTrue(site.path("lookalike").isMissingNode(), site.toString());
    }

    @Test
    void aRefIsValidForItsOwnOriginAndSessionOnly() {
        TestExtension extension = fixture.paired(CHROME);
        String ref = extension.firstRef("github.com");
        extension.firstRef("shop.example");
        assertEquals("NOT_FOUND", extension.secret(ref, "shop.example", "password").error(), "another origin");
        String altered = (ref.charAt(0) == 'x' ? "y" : "x") + ref.substring(1); // always another ref
        assertEquals("NOT_FOUND", extension.secret(altered, "github.com", "password").error());

        TestExtension other = new TestExtension(fixture.service, CHROME);
        other.pairingId = extension.pairingId;
        other.pairingKey = extension.pairingKey;
        other.hello(INSTANCE);
        fixture.advance(java.time.Duration.ofSeconds(2));
        assertEquals("NOT_FOUND", other.secret(ref, "github.com", "password").error(), "another session");
    }

    @Test
    void aRefNoLongerMatchesWhenTheEntryChanged() throws Exception {
        TestExtension extension = fixture.paired(CHROME);
        String ref = extension.firstRef("github.com");
        app.hatchlock.vault.EntryDetails d = fixture.vault.details(fixture.github);
        fixture.vault.editEntry(fixture.github, new app.hatchlock.vault.EntryContent(d.kind(), d.title(), d.username(),
                java.util.List.of("https://gitlab.com"), d.notes(), d.tags(), d.favorite(), d.expires()));
        assertEquals("NOT_FOUND", extension.secret(ref, "github.com", "password").error());
    }

    @Test
    void aWrongPairingKeyGivesAMacTheExtensionRefusesAndMessagesTheAppCannotOpen() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        extension.pair("Chrome", "x");
        byte[] real = extension.pairingKey;
        extension.pairingKey = BridgeFixture.withByte(real, 0, 1);
        assertThrows(AssertionError.class, () -> extension.hello(INSTANCE), "the hello MAC does not verify");

        extension.pairingKey = real;
        extension.hello(INSTANCE);
        byte[] wrongKey = BridgeFixture.withByte(extension.sessionKey, 5, 1);
        byte[] answer = extension.raw(extension.envelope(wrongKey, 1, "{\"type\":\"candidates\"}"));
        assertEquals("SESSION_ENDED", TestExtension.error(extension.read(answer).json()));
        assertEquals("NO_SESSION", extension.read(extension.raw(extension.envelope(extension.sessionKey, 1,
                "{\"type\":\"candidates\"}"))).error(), "the session is gone");
    }

    @Test
    void aReplayedMessageEndsTheSession() {
        TestExtension extension = fixture.paired(CHROME);
        byte[] request = extension.next("{\"type\":\"candidates\",\"scheme\":\"https\",\"host\":\"github.com\",\"port\":443}");
        assertNull(extension.read(extension.raw(request)).error());
        assertEquals("SESSION_ENDED", extension.read(extension.raw(request)).error());
        extension.hello(INSTANCE);
        assertNull(extension.candidates("https", "github.com", 443).error(), "a new hello opens a new session");
    }

    @Test
    void aReorderedOrDroppedMessageEndsTheSession() {
        TestExtension extension = fixture.paired(CHROME);
        String plain = "{\"type\":\"candidates\",\"scheme\":\"https\",\"host\":\"github.com\",\"port\":443}";
        byte[] first = extension.next(plain);
        byte[] second = extension.next(plain);
        assertEquals("SESSION_ENDED", extension.read(extension.raw(second)).error(), "2 before 1");
        assertEquals("NO_SESSION", extension.read(extension.raw(first)).error());

        extension.hello(INSTANCE);
        extension.next(plain); // dropped on the way
        assertEquals("SESSION_ENDED", extension.request(plain).error());
    }

    @Test
    void aSealedMessageUnderTheWrongDirectionOrSequenceIsRefused() {
        TestExtension extension = fixture.paired(CHROME);
        byte[] sealed = TestExtension.gcm(Cipher.ENCRYPT_MODE, extension.sessionKey, TestExtension.nonce(2, 1),
                "{\"type\":\"candidates\"}".getBytes(StandardCharsets.UTF_8));
        byte[] message = ("{\"s\":1,\"c\":\"" + Base64.getEncoder().encodeToString(sealed) + "\"}")
                .getBytes(StandardCharsets.US_ASCII);
        assertEquals("SESSION_ENDED", extension.read(extension.raw(message)).error(), "a nonce of the app's direction");
    }

    @Test
    void aTruncatedOrAlteredMessageEndsTheSession() {
        TestExtension extension = fixture.paired(CHROME);
        String plain = "{\"type\":\"candidates\",\"scheme\":\"https\",\"host\":\"github.com\",\"port\":443}";
        byte[] sealed = sealedBytes(extension.next(plain));
        byte[] truncated = Arrays.copyOf(sealed, sealed.length - 1);
        assertEquals("SESSION_ENDED", extension.read(extension.raw(envelope(1, truncated))).error());

        extension.hello(INSTANCE);
        byte[] altered = sealedBytes(extension.next(plain));
        altered[3] ^= 1;
        assertEquals("SESSION_ENDED", extension.read(extension.raw(envelope(1, altered))).error());

        extension.hello(INSTANCE);
        assertEquals("SESSION_ENDED", extension.read(extension.raw(envelope(1, new byte[3]))).error(),
                "shorter than a tag");
        extension.hello(INSTANCE);
        assertEquals("SESSION_ENDED", extension.read(extension.raw("{\"s\":1,\"c\":\"not base64!\"}".getBytes(
                StandardCharsets.US_ASCII))).error());
        assertEquals("BAD_REQUEST", extension.clear("{\"type\":\"hello\"").path("error").asText(), "cut JSON");
    }

    private static byte[] sealedBytes(byte[] envelope) {
        return Base64.getDecoder().decode(readTree(envelope).path("c").asText());
    }

    private static byte[] envelope(long s, byte[] sealed) {
        return ("{\"s\":" + s + ",\"c\":\"" + Base64.getEncoder().encodeToString(sealed) + "\"}")
                .getBytes(StandardCharsets.US_ASCII);
    }

    @Test
    void messagesAreLimitedTo64KiB() {
        TestExtension extension = fixture.paired(CHROME);
        byte[] large = new byte[BridgeService.MAX_MESSAGE + 1];
        Arrays.fill(large, (byte) ' ');
        assertEquals("TOO_LARGE", extension.read(extension.raw(large)).error());
        byte[] limit = new byte[BridgeService.MAX_MESSAGE];
        Arrays.fill(limit, (byte) ' ');
        limit[0] = '{';
        limit[limit.length - 1] = '}';
        assertEquals("BAD_REQUEST", extension.read(extension.raw(limit)).error(), "64 KiB are read (and refused)");
    }

    @Test
    void aHelloForAnotherInstanceIsRefused() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        extension.pair("Chrome", "x");
        assertEquals("WRONG_INSTANCE", TestExtension.error(extension.hello("fedcba9876543210")));
    }

    @Test
    void aPairingIsBoundToItsCaller() {
        TestExtension chrome = new TestExtension(fixture.service, CHROME);
        chrome.pair("Chrome", "x");
        TestExtension firefox = new TestExtension(fixture.service, FIREFOX);
        firefox.pairingId = chrome.pairingId;
        firefox.pairingKey = chrome.pairingKey;
        assertEquals("UNPAIRED", TestExtension.error(firefox.hello(INSTANCE)), "the same pairing from another caller");
    }

    @Test
    void unpairDeletesThePairing() {
        TestExtension extension = fixture.paired(CHROME);
        assertEquals(1, fixture.service.pairings().size());
        assertEquals("ok", extension.request("{\"type\":\"unpair\"}").json().path("type").asText());
        assertEquals(0, fixture.service.pairings().size());
        assertEquals("UNPAIRED", TestExtension.error(extension.hello(INSTANCE)));
    }

    @Test
    void openIsLimitedToOneIn10Seconds() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        assertEquals("ok", extension.clear("{\"type\":\"open\"}").path("type").asText());
        assertEquals("RATE_LIMITED", extension.clear("{\"type\":\"open\"}").path("error").asText());
        fixture.advance(java.time.Duration.ofSeconds(10));
        assertEquals("ok", extension.clear("{\"type\":\"open\"}").path("type").asText());
        assertEquals(2, fixture.hooks.opened);
    }

    @Test
    void unknownMessagesAreRefused() {
        TestExtension extension = fixture.paired(CHROME);
        assertEquals("BAD_REQUEST", extension.clear("{\"type\":\"export\"}").path("error").asText());
        assertEquals("BAD_REQUEST", extension.clear("[]").path("error").asText());
        assertEquals("BAD_REQUEST", extension.request("{\"type\":\"list\"}").error());
        assertEquals("BAD_REQUEST", extension.request("{\"type\":\"candidates\",\"scheme\":\"file\",\"host\":\"x\",\"port\":1}")
                .error());
        assertEquals("BAD_REQUEST", extension.request("{\"type\":\"secret\",\"ref\":\"a\",\"scheme\":\"https\","
                + "\"host\":\"github.com\",\"port\":443,\"what\":\"notes\"}").error());
    }

    private static JsonNode readTree(byte[] bytes) {
        try {
            return TestExtension.JSON.readTree(bytes);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }
}
