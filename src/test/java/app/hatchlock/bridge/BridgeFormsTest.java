package app.hatchlock.bridge;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static app.hatchlock.bridge.BridgeFixture.CHROME;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Cards and identities for payment and address forms (docs/API.md "Cards and identities", docs/concepts/
 * browser-extension.md 5.7): {@code items} lists display data only, {@code values} gives exactly the parts asked for
 * as one secret of the budgets, with the re-prompt rule, never a PIN or a document number, never a card on an
 * {@code http} page and nothing on a page that imitates a saved site.
 */
class BridgeFormsTest {

    private static final String SHOP = "shop.example";
    private static final String CARD_NUMBER = "4111 1111 1111 1111";

    @TempDir
    Path dir;

    private BridgeFixture fixture;
    private TestExtension extension;
    private UUID visa;

    @BeforeEach
    void setUp() {
        fixture = new BridgeFixture(dir);
        visa = fixture.card("Visa private", "Ann Example", CARD_NUMBER, "2029-03", "123", "9876", "Visa", false);
        fixture.identity("Home", false, "id.name", "Ann Marie Example", "id.email", "ann@example.org",
                "id.phone", "+41 44 000 00 00", "id.company", "Example AG", "id.birthdate", "1990-07-04",
                "id.address", "Hauptstrasse 1\nPostfach 12\n8001 Zürich\nSchweiz", "id.document", "X1234567");
        extension = fixture.paired(CHROME);
        allowIdentities();
    }

    /** "May fill identities" for every pairing so far (as the user's switch under Browsers). */
    private void allowIdentities() {
        for (BridgeService.PairingView pairing : fixture.service.pairings()) {
            try {
                assertTrue(fixture.service.setIdentityScope(pairing.id(), true));
            } catch (java.io.IOException e) {
                throw new AssertionError(e);
            }
        }
    }

    /** The user's "Allow once" on the first request waiting in the app (shown, then a second later). */
    private BridgeService.ConfirmationView allowFirst() {
        BridgeService.ConfirmationView request = fixture.service.uiState().confirmations().getFirst();
        fixture.advance(Duration.ofSeconds(1));
        assertEquals(BridgeService.Decision.DONE, fixture.service.allow(request.id()));
        return request;
    }

    @AfterEach
    void tearDown() throws Exception {
        fixture.close();
    }

    private JsonNode items(String kinds) {
        TestExtension.Answer answer = extension.items("https", SHOP, 443, kinds);
        assertNull(answer.error(), () -> String.valueOf(answer.json()));
        return answer.json();
    }

    private String cardRef() {
        return items("\"card\"").get("cards").get(0).get("ref").asText();
    }

    private String identityRef() {
        return items("\"identity\"").get("identities").get(0).get("ref").asText();
    }

    /** The values of a ref; a card's first answer is the click in the app it needs, which the user gives here. */
    private Map<String, String> values(String ref, String parts, String what) {
        TestExtension.Answer first = extension.values(ref, "https", SHOP, 443, parts);
        if ("CONFIRM_IN_APP".equals(first.error()) && what.equals("card")) {
            allowFirst();
            first = extension.values(ref, "https", SHOP, 443, parts);
        }
        TestExtension.Answer answer = first;
        assertNull(answer.json(), () -> String.valueOf(answer.json()));
        assertEquals(what, answer.what());
        return TestExtension.parts(answer.secret());
    }

    private void secondLater() {
        fixture.advance(Duration.ofSeconds(1));
    }

    @Test
    void itemsListDisplayDataOnly() {
        JsonNode answer = items("\"card\",\"identity\"");
        assertEquals("items", answer.get("type").asText());
        assertEquals("work", answer.get("vault").asText());
        JsonNode card = answer.get("cards").get(0);
        assertEquals("Visa private", card.get("title").asText());
        assertEquals("Visa", card.get("brand").asText());
        assertEquals("1111", card.get("last4").asText(), "the card number hint, as the app's lists show it");
        assertFalse(card.get("reprompt").asBoolean());
        assertEquals(List.of("ref", "title", "brand", "last4", "reprompt"), names(card));
        JsonNode identity = answer.get("identities").get(0);
        assertEquals(List.of("ref", "title", "reprompt"), names(identity), "a title, never a name or an address");
        for (String secret : List.of("4111111111111111", CARD_NUMBER, "Hauptstrasse", "X1234567")) {
            assertFalse(answer.toString().contains(secret), secret); // also not in a ref
        }
        for (JsonNode item : List.of(card, identity)) {
            assertTrue(item.get("ref").asText().matches("[A-Za-z0-9_-]{22}"), "16 random bytes");
        }
        // which by chance hold any three letters
        String text = answer.toString().replace(card.get("ref").asText(), "").replace(identity.get("ref").asText(), "");
        for (String secret : List.of("4111111111111111", CARD_NUMBER, "123", "9876", "Ann", "Hauptstrasse", "ann@",
                "X1234567", "2029")) {
            assertFalse(text.contains(secret), secret);
        }
        assertFalse(answer.has("candidates"), "no logins in it");
    }

    @Test
    void onlyTheKindsAskedForAreListed() {
        JsonNode answer = items("\"identity\"");
        assertFalse(answer.has("cards"));
        assertEquals(1, answer.get("identities").size());
    }

    @Test
    void itemsAreALookup() {
        for (int i = 0; i < BridgeService.LOOKUPS_PER_MINUTE; i++) {
            items("\"card\"");
        }
        assertEquals("RATE_LIMITED", extension.items("https", SHOP, 443, "\"card\"").error());
    }

    @Test
    void atMostTenOfAKind() {
        for (int i = 0; i < 11; i++) {
            fixture.card("Card " + i, null, "5555 4444 3333 " + (1000 + i), null, null, null, null, false);
        }
        JsonNode answer = items("\"card\"");
        assertEquals(BridgeService.MAX_ITEMS, answer.get("cards").size());
        assertTrue(answer.get("cardsTruncated").asBoolean());
    }

    @Test
    void malformedItemsRequestsAreRefused() {
        for (String kinds : List.of("", "\"login\"", "\"card\",\"card\"", "1", "\"card\",\"identity\",\"card\"")) {
            assertEquals("BAD_REQUEST", extension.items("https", SHOP, 443, kinds).error(), kinds);
        }
        assertEquals("BAD_REQUEST", extension.request("{\"type\":\"items\",\"scheme\":\"https\",\"host\":\"" + SHOP
                + "\",\"port\":443,\"kinds\":[\"card\"],\"query\":\"Visa\"}").error(), "no search ever comes this way");
    }

    @Test
    void noCardOnAnHttpPageButIdentities() {
        assertEquals("NOT_SECURE", extension.items("http", SHOP, 80, "\"card\"").error());
        assertEquals("NOT_SECURE", extension.items("http", SHOP, 80, "\"card\",\"identity\"").error());
        TestExtension.Answer identities = extension.items("http", SHOP, 80, "\"identity\"");
        assertNull(identities.error());
        String ref = identities.json().get("identities").get(0).get("ref").asText();
        TestExtension.Answer answer = extension.values(ref, "http", SHOP, 80, "\"email\"");
        assertEquals("identity", answer.what());
    }

    @Test
    void nothingOnAPageThatImitatesASavedSite() {
        assertEquals("LOOKALIKE", extension.items("https", "github.com.evil.example", 443, "\"identity\"").error());
        assertEquals("LOOKALIKE", extension.items("https", "github.com.evil.example", 443, "\"card\"").error());
    }

    @Test
    void valuesGiveExactlyThePartsAskedFor() {
        Map<String, String> parts = values(cardRef(), "\"cc-number\",\"cc-exp-month\",\"cc-exp-year\"", "card");
        assertEquals(Map.of("cc-number", "4111111111111111", "cc-exp-month", "03", "cc-exp-year", "2029"), parts);
        assertEquals(List.of("cc-number", "cc-exp-month", "cc-exp-year"), List.copyOf(parts.keySet()));
    }

    @Test
    void theSecurityCodeOnlyWhenAskedFor() {
        String ref = cardRef();
        Map<String, String> parts = values(ref, "\"cc-name\",\"cc-exp\"", "card");
        assertEquals(Map.of("cc-name", "Ann Example", "cc-exp", "2029-03"), parts);
        secondLater();
        assertEquals("123", values(ref, "\"cc-csc\"", "card").get("cc-csc"));
    }

    @Test
    void neverAPinOrADocumentNumber() {
        String card = cardRef();
        for (String part : List.of("\"cc-pin\"", "\"pin\"", "\"card.pin\"", "\"email\"", "\"cc-number\",\"cc-number\"")) {
            assertEquals("BAD_REQUEST", extension.values(card, "https", SHOP, 443, part).error(), part);
        }
        String identity = identityRef();
        for (String part : List.of("\"id.document\"", "\"document\"", "\"passport\"", "\"cc-number\"")) {
            assertEquals("BAD_REQUEST", extension.values(identity, "https", SHOP, 443, part).error(), part);
        }
        Map<String, String> all = values(identity, String.join(",", FormParts.IDENTITY_PARTS.keySet().stream()
                .map(p -> "\"" + p + "\"").toList()), "identity");
        assertFalse(all.containsValue("X1234567"));
        assertEquals("BAD_REQUEST", extension.request("{\"type\":\"values\",\"ref\":\"" + card
                + "\",\"scheme\":\"https\",\"host\":\"" + SHOP + "\",\"port\":443,\"parts\":[\"cc-number\"],"
                + "\"what\":\"pin\"}").error());
    }

    @Test
    void theIdentitysPartsAreSplitAsThePageAsks() {
        Map<String, String> parts = values(identityRef(), "\"given-name\",\"family-name\",\"postal-code\","
                + "\"address-level2\",\"address-line1\",\"address-line2\",\"country-name\",\"bday-month\",\"tel\"",
                "identity");
        assertEquals("Ann Marie", parts.get("given-name"));
        assertEquals("Example", parts.get("family-name"));
        assertEquals("8001", parts.get("postal-code"));
        assertEquals("Zürich", parts.get("address-level2"));
        assertEquals("Hauptstrasse 1", parts.get("address-line1"));
        assertEquals("Postfach 12", parts.get("address-line2"));
        assertEquals("Schweiz", parts.get("country-name"));
        assertEquals("07", parts.get("bday-month"));
        assertEquals("+41 44 000 00 00", parts.get("tel"));
        assertEquals(9, parts.size());
    }

    @Test
    void aPostalCodeAloneGivesNothingOfTheStreet() {
        Map<String, String> parts = values(identityRef(), "\"postal-code\"", "identity");
        assertEquals(Map.of("postal-code", "8001"), parts);
    }

    @Test
    void anEntryWithoutTheValuesGivesNoneReleasesNothingAndCountsALookup() {
        fixture.identity("Empty", false, "id.email", "e@example.org");
        JsonNode list = items("\"identity\"").get("identities");
        String empty = null;
        for (JsonNode item : list) {
            if (item.get("title").asText().equals("Empty")) {
                empty = item.get("ref").asText();
            }
        }
        assertEquals("NO_VALUE", extension.values(empty, "https", SHOP, 443, "\"postal-code\"").error());
        assertTrue(fixture.service.uiState().notices().isEmpty(), "nothing released");
        assertEquals("RATE_LIMITED", extension.values(empty, "https", SHOP, 443, "\"email\"").error(),
                "no free oracle: the one-a-second limit applies");
        secondLater();
        assertEquals("identity", extension.values(empty, "https", SHOP, 443, "\"email\"").what());
        for (int i = 0; i < BridgeService.LOOKUPS_PER_MINUTE - 2; i++) { // items once, NO_VALUE once
            secondLater();
            assertEquals("NO_VALUE", extension.values(empty, "https", SHOP, 443, "\"postal-code\"").error());
        }
        secondLater();
        assertEquals("RATE_LIMITED", extension.values(empty, "https", SHOP, 443, "\"postal-code\"").error(),
                "each NO_VALUE is a lookup");
    }

    @Test
    void valuesAreASecretOfTheBudgets() {
        String ref = identityRef();
        values(ref, "\"email\"", "identity");
        assertEquals("RATE_LIMITED", extension.values(ref, "https", SHOP, 443, "\"email\"").error(),
                "one secret a second");
        for (int i = 1; i < BridgeService.SECRETS_PER_UNLOCK; i++) {
            secondLater();
            values(ref, "\"email\"", "identity");
        }
        secondLater();
        assertEquals("CONFIRM_IN_APP", extension.values(ref, "https", SHOP, 443, "\"email\"").error());
        BridgeService.ConfirmationView request = allowFirst();
        assertEquals("secret", request.kind());
        assertEquals("identity", request.what());
        assertEquals("Home", request.entry());
        assertNull(request.reason(), "the budget, not the card rule");
        assertEquals("identity", extension.values(ref, "https", SHOP, 443, "\"email\"").what(), "allowed once");
        secondLater();
        assertEquals("CONFIRM_IN_APP", extension.values(ref, "https", SHOP, 443, "\"email\"").error());
    }

    @Test
    void everyCardFillNeedsAClickInTheAppNamingTheCardAndThePage() {
        String ref = cardRef();
        assertEquals("CONFIRM_IN_APP", extension.values(ref, "https", SHOP, 443, "\"cc-number\"").error(),
                "a card without the re-prompt flag (made before, imported, or turned off) all the same");
        assertTrue(fixture.service.uiState().notices().isEmpty(), "nothing released");
        BridgeService.ConfirmationView request = allowFirst();
        assertEquals("secret", request.kind());
        assertEquals("card", request.what());
        assertEquals("card", request.reason());
        assertEquals("Visa private", request.entry());
        assertEquals(SHOP, request.host());
        assertEquals("card", extension.values(ref, "https", SHOP, 443, "\"cc-number\"").what());
        secondLater();
        assertEquals("CONFIRM_IN_APP", extension.values(ref, "https", SHOP, 443, "\"cc-number\"").error(),
                "one click, one fill");
        allowFirst(); // for shop.example only
        String other = refOf(extension.items("https", "other.example", 443, "\"card\"").json(), "Visa private");
        assertEquals("CONFIRM_IN_APP", extension.values(other, "https", "other.example", 443, "\"cc-number\"")
                .error(), "an allowance is for its page only");
    }

    @Test
    void identitiesNeedThePairingsScopeAskedOnceInTheApp() throws Exception {
        String pairing = fixture.service.pairings().getFirst().id();
        fixture.service.setIdentityScope(pairing, false);
        String ref = identityRef();
        assertEquals("NO_IDENTITIES", extension.values(ref, "https", SHOP, 443, "\"email\"").error());
        BridgeService.ConfirmationView request = fixture.service.uiState().confirmations().getFirst();
        assertEquals("identityScope", request.kind());
        assertEquals(BridgeService.Decision.DONE, fixture.service.refuse(request.id()));
        assertEquals("NO_IDENTITIES", extension.values(ref, "https", SHOP, 443, "\"email\"").error());
        assertTrue(fixture.service.uiState().confirmations().isEmpty(), "refused: not asked again in this unlock");
        assertFalse(fixture.service.pairings().getFirst().identities());
        fixture.service.setIdentityScope(pairing, true);
        assertTrue(fixture.service.pairings().getFirst().identities(), "kept in the pairing's file");
        assertEquals("identity", extension.values(ref, "https", SHOP, 443, "\"email\"").what());
        fixture.service.setIdentityScope(pairing, false);
        secondLater();
        assertEquals("NO_IDENTITIES", extension.values(ref, "https", SHOP, 443, "\"email\"").error());
        assertTrue(fixture.service.uiState().confirmations().stream().anyMatch(c -> c.kind().equals("identityScope")),
                "turned off by the user: asked again at the next fill");
        allowFirst();
        assertTrue(fixture.service.pairings().getFirst().identities());
    }

    @Test
    void everyFillIsANotice() {
        values(cardRef(), "\"cc-number\"", "card");
        secondLater();
        values(identityRef(), "\"email\"", "identity");
        List<BridgeService.NoticeView> notices = fixture.service.uiState().notices();
        assertEquals(List.of("card", "identity"), notices.stream().map(BridgeService.NoticeView::what).toList());
        assertEquals(List.of("Visa private", "Home"), notices.stream().map(BridgeService.NoticeView::entry).toList());
        assertEquals(SHOP, notices.getFirst().host());
    }

    @Test
    void aProtectedCardNeedsTheMasterInTheAppForEachFill() {
        fixture.card("Corporate", "Ann Example", "5555 4444 3333 2222", "2030-01", "999", null, "Mastercard", true);
        JsonNode cards = items("\"card\"").get("cards");
        String ref = null;
        for (JsonNode card : cards) {
            if (card.get("title").asText().equals("Corporate")) {
                ref = card.get("ref").asText();
                assertTrue(card.get("reprompt").asBoolean());
            }
        }
        assertEquals("REPROMPT", extension.values(ref, "https", SHOP, 443, "\"cc-number\"").error());
        BridgeService.ConfirmationView request = fixture.service.uiState().confirmations().getFirst();
        assertEquals("reprompt", request.kind());
        assertEquals("card", request.what());
        assertEquals(BridgeService.Decision.DONE, fixture.service.grantReprompt(request.id()));
        assertEquals("5555444433332222", values(ref, "\"cc-number\"", "card").get("cc-number"));
        secondLater();
        assertEquals("REPROMPT", extension.values(ref, "https", SHOP, 443, "\"cc-number\"").error(),
                "a grant is one fill");
    }

    @Test
    void aGrantForACardIsNotOneForAnotherOrigin() {
        fixture.card("Corporate", null, "5555 4444 3333 2222", null, null, null, null, true);
        String ref = refOf(extension.items("https", SHOP, 443, "\"card\"").json(), "Corporate");
        extension.values(ref, "https", SHOP, 443, "\"cc-number\"");
        fixture.service.grantReprompt(fixture.service.uiState().confirmations().getFirst().id());
        String other = refOf(extension.items("https", "other.example", 443, "\"card\"").json(), "Corporate");
        assertEquals("REPROMPT", extension.values(other, "https", "other.example", 443, "\"cc-number\"").error());
    }

    private static String refOf(JsonNode items, String title) {
        for (JsonNode item : items.get("cards")) {
            if (item.get("title").asText().equals(title)) {
                return item.get("ref").asText();
            }
        }
        throw new AssertionError(title);
    }

    @Test
    void refsAreOfTheirKindSessionAndOrigin() {
        String card = cardRef();
        assertEquals("NOT_FOUND", extension.secret(card, SHOP, "password").error(), "no password of a card");
        assertEquals("NOT_FOUND", extension.values(card, "https", "other.example", 443, "\"cc-number\"").error());
        String login = extension.firstRef("github.com");
        assertEquals("NOT_FOUND", extension.values(login, "https", "github.com", 443, "\"cc-number\"").error(),
                "a login's ref gives no card");
        TestExtension other = fixture.paired(BridgeFixture.FIREFOX);
        assertEquals("NOT_FOUND", other.values(card, "https", SHOP, 443, "\"cc-number\"").error());
    }

    @Test
    void aLookupOfLoginsKeepsTheItemsAndTheOtherWayRound() {
        String card = cardRef();
        TestExtension.Answer candidates = extension.candidates("https", SHOP, 443);
        assertNull(candidates.error());
        assertEquals("CONFIRM_IN_APP", extension.values(card, "https", SHOP, 443, "\"cc-number\"").error(),
                "the card's ref is still known: it only waits for the click in the app");
        String login = extension.firstRef("github.com");
        fixture.advance(Duration.ofMinutes(1));
        extension.items("https", "github.com", 443, "\"identity\"");
        assertNull(extension.secret(login, "github.com", "username").error());
    }

    @Test
    void aTrashedCardIsGone() {
        String ref = cardRef();
        fixture.vault.moveToTrash(visa);
        assertEquals("NOT_FOUND", extension.values(ref, "https", SHOP, 443, "\"cc-number\"").error());
        assertEquals(0, items("\"card\"").get("cards").size());
    }

    @Test
    void theFrameHoldsNothingButTheParts() {
        String ref = cardRef();
        extension.values(ref, "https", SHOP, 443, "\"cc-exp\"");
        allowFirst();
        TestExtension.Answer answer = extension.values(ref, "https", SHOP, 443, "\"cc-exp\"");
        String raw = new String(answer.secret(), StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains("4111"));
        assertFalse(raw.contains("123"));
        assertFalse(raw.contains("Ann"));
    }

    @Test
    void noAccessRefusesItems() {
        fixture.vault.setBrowserAccess(false);
        assertEquals("NO_ACCESS", extension.items("https", SHOP, 443, "\"card\"").error());
    }

    private static List<String> names(JsonNode node) {
        List<String> names = new java.util.ArrayList<>();
        node.fieldNames().forEachRemaining(names::add);
        return names;
    }
}
