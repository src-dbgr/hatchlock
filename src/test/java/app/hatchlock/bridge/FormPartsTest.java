package app.hatchlock.bridge;

import app.hatchlock.vault.BridgeFields;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** How the parts a page's form asks for come from a card's or an identity's fields (FormParts). */
class FormPartsTest {

    private static Map<String, String> compute(String kind, Map<String, String> roles, String... parts) {
        Map<String, char[]> values = new LinkedHashMap<>();
        roles.forEach((role, value) -> values.put(role, value.toCharArray()));
        try (BridgeFields fields = BridgeFields.of(values)) {
            LinkedHashMap<String, char[]> computed = FormParts.compute(kind, fields, List.of(parts));
            Map<String, String> out = new LinkedHashMap<>();
            computed.forEach((part, value) -> out.put(part, new String(value)));
            return out;
        }
    }

    private static Map<String, String> address(String text, String... parts) {
        return compute(FormParts.IDENTITY, Map.of("id.address", text), parts);
    }

    @Test
    void theNumberIsItsDigitsAndTheCodeIsTrimmed() {
        assertEquals(Map.of("cc-number", "4111111111111111", "cc-csc", "123"), compute(FormParts.CARD,
                Map.of("card.number", "4111-1111 1111 1111", "card.cvv", " 123 "), "cc-number", "cc-csc"));
    }

    @Test
    void theExpiryInEachForm() {
        assertEquals(Map.of("cc-exp", "2029-03", "cc-exp-month", "03", "cc-exp-year", "2029"),
                compute(FormParts.CARD, Map.of("card.expiry", "2029-03"), "cc-exp", "cc-exp-month", "cc-exp-year"));
        assertEquals(Map.of(), compute(FormParts.CARD, Map.of("card.expiry", "03/29"), "cc-exp", "cc-exp-month"),
                "a text the app did not store as a date: nothing");
        assertEquals(Map.of(), compute(FormParts.CARD, Map.of("card.expiry", "2029-13"), "cc-exp"));
    }

    @Test
    void namesSplitAtTheLastSpaceOnlyWithTwoWords() {
        assertEquals(Map.of("cc-given-name", "Ann Marie", "cc-family-name", "Example"), compute(FormParts.CARD,
                Map.of("card.holder", " Ann Marie  Example "), "cc-given-name", "cc-family-name"));
        assertEquals(Map.of("name", "Cher"), compute(FormParts.IDENTITY, Map.of("id.name", "Cher"), "name",
                "given-name", "family-name"));
    }

    @Test
    void theBirthDate() {
        assertEquals(Map.of("bday", "1990-07-04", "bday-day", "04", "bday-month", "07", "bday-year", "1990"),
                compute(FormParts.IDENTITY, Map.of("id.birthdate", "1990-07-04"), "bday", "bday-day", "bday-month",
                        "bday-year"));
        assertEquals(Map.of("bday-year", "1990"), compute(FormParts.IDENTITY, Map.of("id.birthdate", "1990-07"),
                "bday", "bday-day", "bday-year"));
    }

    @Test
    void aEuropeanAddress() {
        assertEquals(Map.of("street-address", "Hauptstrasse 1\nc/o Muster", "address-line1", "Hauptstrasse 1",
                "address-line2", "c/o Muster", "postal-code", "8001", "address-level2", "Zürich",
                "country-name", "Schweiz"), address("Hauptstrasse 1\nc/o Muster\n8001 Zürich\nSchweiz",
                "street-address", "address-line1", "address-line2", "address-line3", "postal-code", "address-level2",
                "address-level1", "country-name"));
        assertEquals(Map.of("postal-code", "10115", "address-level2", "Berlin"),
                address("Invalidenstr. 7\nD-10115 Berlin", "postal-code", "address-level2", "country-name"));
    }

    @Test
    void anAmericanAddress() {
        assertEquals(Map.of("address-line1", "1600 Pennsylvania Avenue NW", "address-level2", "Washington",
                "address-level1", "DC", "postal-code", "20500", "country-name", "USA"),
                address("1600 Pennsylvania Avenue NW\nWashington, DC 20500\nUSA", "address-line1", "address-level2",
                        "address-level1", "postal-code", "country-name"));
    }

    @Test
    void anAddressWithoutAPostalLineIsNotSplit() {
        assertEquals(Map.of(), address("Somewhere\nnear the lake", "street-address", "address-line1", "postal-code"));
        assertEquals(Map.of(), address("8001 Zürich", "address-line1", "postal-code"), "a postal line needs a street");
    }

    @Test
    void aValueTooLongIsLeftOut() {
        assertEquals(Map.of(), compute(FormParts.IDENTITY, Map.of("id.email", "a".repeat(FormParts.MAX_VALUE + 1)),
                "email"));
    }

    @Test
    void thePartsNeedOnlyTheirRoles() {
        assertEquals(java.util.Set.of("card.number"), FormParts.rolesFor(FormParts.CARD, List.of("cc-number")));
        assertEquals(java.util.Set.of("id.address"), FormParts.rolesFor(FormParts.IDENTITY,
                List.of("postal-code", "address-level2")));
        assertFalse(FormParts.CARD_PARTS.containsValue("card.pin"));
        assertFalse(FormParts.IDENTITY_PARTS.containsValue("id.document"));
    }
}
