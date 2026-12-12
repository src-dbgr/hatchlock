package app.hatchlock.bridge;

import app.hatchlock.vault.BridgeFields;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The parts of a card or an identity that a page's form asks for (docs/concepts/browser-extension.md 5.7), named
 * after the autocomplete tokens of the HTML standard ({@code cc-number}, {@code postal-code} …), and how each is
 * computed from the entry's fields (docs/vault-format-7.md 9.6). The browser asks for the parts its page has and gets
 * exactly those, never a whole entry: a page with a postal-code field alone gets the postal code, not the street.
 * <p>
 * Never a part: the card's PIN ({@code card.pin}) and an identity's document number ({@code id.document}); no
 * autocomplete token names them, and no request can ask for them.
 * <p>
 * The card number and the security code stay in {@code char[]}; the other parts come from text and date fields, which
 * the vault keeps as text already.
 */
final class FormParts {

    static final String CARD = "card";
    static final String IDENTITY = "identity";

    /** The longest value of one part, in UTF-16 code units: a longer one is left out (one answer fits one frame). */
    static final int MAX_VALUE = 500;

    /** The parts of a card, and the role each is computed from. */
    static final Map<String, String> CARD_PARTS = ordered(
            "cc-name", "card.holder",
            "cc-given-name", "card.holder",
            "cc-family-name", "card.holder",
            "cc-number", "card.number",
            "cc-exp", "card.expiry",
            "cc-exp-month", "card.expiry",
            "cc-exp-year", "card.expiry",
            "cc-csc", "card.cvv",
            "cc-type", "card.brand");

    /** The parts of an identity, and the role each is computed from. */
    static final Map<String, String> IDENTITY_PARTS = ordered(
            "name", "id.name",
            "given-name", "id.name",
            "family-name", "id.name",
            "email", "id.email",
            "tel", "id.phone",
            "organization", "id.company",
            "street-address", "id.address",
            "address-line1", "id.address",
            "address-line2", "id.address",
            "address-line3", "id.address",
            "address-level2", "id.address",
            "address-level1", "id.address",
            "postal-code", "id.address",
            "country-name", "id.address",
            "bday", "id.birthdate",
            "bday-day", "id.birthdate",
            "bday-month", "id.birthdate",
            "bday-year", "id.birthdate");

    private static final Pattern MONTH = Pattern.compile("([0-9]{4})-([0-9]{2})(?:-[0-9]{2})?");
    private static final Pattern DAY = Pattern.compile("([0-9]{4})-([0-9]{2})-([0-9]{2})");
    /** A postal line of most of Europe: "8001 Zürich", "D-10115 Berlin", "75001 Paris". */
    private static final Pattern POSTAL_FIRST = Pattern.compile("(?:[A-Z]{1,2}-)?([0-9]{4,5})\\s+(\\S.*)");
    /** A postal line of the United States: "Springfield, IL 62701", "Austin TX 73301-1234". */
    private static final Pattern POSTAL_US = Pattern.compile("(\\S.*?),?\\s+([A-Z]{2})\\s+([0-9]{5}(?:-[0-9]{4})?)");

    private FormParts() {
    }

    private static Map<String, String> ordered(String... pairs) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            map.put(pairs[i], pairs[i + 1]);
        }
        return java.util.Collections.unmodifiableMap(map);
    }

    /** The parts of a kind ({@code card} or {@code identity}). */
    static Map<String, String> partsOf(String kind) {
        return kind.equals(CARD) ? CARD_PARTS : IDENTITY_PARTS;
    }

    /** The roles the parts need: the vault opens only these. */
    static Set<String> rolesFor(String kind, List<String> parts) {
        Set<String> roles = new LinkedHashSet<>();
        for (String part : parts) {
            roles.add(partsOf(kind).get(part));
        }
        return roles;
    }

    /**
     * The value of each part asked for that the entry has, in the order asked; a part without a value is left out.
     * The caller wipes every array of the result.
     */
    static LinkedHashMap<String, char[]> compute(String kind, BridgeFields fields, List<String> parts) {
        LinkedHashMap<String, char[]> out = new LinkedHashMap<>();
        Address address = null;
        try {
            for (String part : parts) {
                char[] value = switch (part) {
                    case "cc-number" -> digits(fields.get("card.number"));
                    case "cc-csc" -> stripped(fields.get("card.cvv"));
                    case "cc-name" -> text(fields.get("card.holder"));
                    case "cc-given-name" -> given(fields.get("card.holder"));
                    case "cc-family-name" -> family(fields.get("card.holder"));
                    case "cc-exp" -> month(fields.get("card.expiry"), 0);
                    case "cc-exp-month" -> month(fields.get("card.expiry"), 2);
                    case "cc-exp-year" -> month(fields.get("card.expiry"), 1);
                    case "cc-type" -> text(fields.get("card.brand"));
                    case "name" -> text(fields.get("id.name"));
                    case "given-name" -> given(fields.get("id.name"));
                    case "family-name" -> family(fields.get("id.name"));
                    case "email" -> text(fields.get("id.email"));
                    case "tel" -> text(fields.get("id.phone"));
                    case "organization" -> text(fields.get("id.company"));
                    case "bday" -> day(fields.get("id.birthdate"), 0);
                    case "bday-year" -> day(fields.get("id.birthdate"), 1);
                    case "bday-month" -> day(fields.get("id.birthdate"), 2);
                    case "bday-day" -> day(fields.get("id.birthdate"), 3);
                    default -> {
                        if (address == null) {
                            address = Address.parse(fields.get("id.address"));
                        }
                        yield chars(address.part(part));
                    }
                };
                if (value == null) {
                    continue;
                }
                if (value.length == 0 || value.length > MAX_VALUE) {
                    Arrays.fill(value, '\0');
                    continue;
                }
                out.put(part, value);
            }
            return out;
        } catch (RuntimeException e) {
            out.values().forEach(v -> Arrays.fill(v, '\0'));
            throw e;
        }
    }

    private static char[] chars(String text) {
        return text == null || text.isEmpty() ? null : text.toCharArray();
    }

    private static String string(char[] value) {
        return value == null ? null : new String(value).strip();
    }

    private static char[] text(char[] value) {
        return chars(string(value));
    }

    /** A hidden value without the white space around it, in a new array. */
    private static char[] stripped(char[] value) {
        if (value == null) {
            return null;
        }
        int from = 0;
        int to = value.length;
        while (from < to && Character.isWhitespace(value[from])) {
            from++;
        }
        while (to > from && Character.isWhitespace(value[to - 1])) {
            to--;
        }
        return Arrays.copyOfRange(value, from, to);
    }

    /** The ASCII digits of a card number, in order (spaces and dashes left out), in a new array. */
    private static char[] digits(char[] value) {
        if (value == null) {
            return null;
        }
        int count = 0;
        for (char c : value) {
            if (c >= '0' && c <= '9') {
                count++;
            }
        }
        char[] out = new char[count];
        int at = 0;
        for (char c : value) {
            if (c >= '0' && c <= '9') {
                out[at++] = c;
            }
        }
        return out;
    }

    /** Words of a name, split at white space; a given name needs at least two. */
    private static char[] given(char[] value) {
        String name = string(value);
        if (name == null) {
            return null;
        }
        int last = lastSpace(name);
        return last < 0 ? null : chars(name.substring(0, last).strip());
    }

    private static char[] family(char[] value) {
        String name = string(value);
        if (name == null) {
            return null;
        }
        int last = lastSpace(name);
        return last < 0 ? null : chars(name.substring(last + 1));
    }

    private static int lastSpace(String name) {
        for (int i = name.length() - 1; i >= 0; i--) {
            if (Character.isWhitespace(name.charAt(i))) {
                return i;
            }
        }
        return -1;
    }

    /** From an expiry {@code YYYY-MM} (or a full date): 0 the month {@code YYYY-MM}, 1 the year, 2 the month {@code MM}. */
    private static char[] month(char[] value, int which) {
        String text = string(value);
        if (text == null) {
            return null;
        }
        Matcher m = MONTH.matcher(text);
        if (!m.matches() || Integer.parseInt(m.group(2)) < 1 || Integer.parseInt(m.group(2)) > 12) {
            return null;
        }
        return chars(switch (which) {
            case 0 -> m.group(1) + "-" + m.group(2);
            case 1 -> m.group(1);
            default -> m.group(2);
        });
    }

    /** From a birth date: 0 the date {@code YYYY-MM-DD}, 1 the year, 2 the month {@code MM}, 3 the day {@code DD}. */
    private static char[] day(char[] value, int which) {
        String text = string(value);
        if (text == null) {
            return null;
        }
        Matcher full = DAY.matcher(text);
        if (full.matches()) {
            return chars(switch (which) {
                case 0 -> text;
                case 1 -> full.group(1);
                case 2 -> full.group(2);
                default -> full.group(3);
            });
        }
        Matcher month = MONTH.matcher(text);
        if (month.matches() && (which == 1 || which == 2)) {
            return chars(which == 1 ? month.group(1) : month.group(2)); // a date without a day gives no day
        }
        return null;
    }

    /**
     * The parts of an identity's address ({@code id.address}: one text, a line each, as the importers and the app's
     * form write it: street lines, then the postal line, then perhaps a region and a country). Conservative: without a
     * recognised postal line ("8001 Zürich", "D-10115 Berlin", "Springfield, IL 62701") after at least one street
     * line, no part of the address is filled at all, since its lines cannot be told apart.
     */
    record Address(List<String> street, String postalCode, String city, String region, String country) {

        static final Address NONE = new Address(List.of(), null, null, null, null);

        static Address parse(char[] value) {
            String text = string(value);
            if (text == null) {
                return NONE;
            }
            List<String> lines = text.lines().map(String::strip).filter(l -> !l.isEmpty()).toList();
            for (int i = lines.size() - 1; i >= 1; i--) { // a postal line after at least one street line
                Matcher first = POSTAL_FIRST.matcher(lines.get(i));
                Matcher us = POSTAL_US.matcher(lines.get(i));
                String postal;
                String city;
                String region = null;
                if (us.matches()) {
                    city = us.group(1);
                    region = us.group(2);
                    postal = us.group(3);
                } else if (first.matches()) {
                    postal = first.group(1);
                    city = first.group(2).strip();
                } else {
                    continue;
                }
                List<String> after = lines.subList(i + 1, lines.size());
                // after the postal line: perhaps a region (state, county), and last the country
                String country = after.isEmpty() ? null : after.getLast();
                if (region == null && after.size() >= 2) {
                    region = after.get(after.size() - 2);
                }
                return new Address(lines.subList(0, i), postal, city, region, country);
            }
            return NONE;
        }

        String part(String part) {
            return switch (part) {
                case "street-address" -> street.isEmpty() ? null : String.join("\n", street);
                case "address-line1" -> street.isEmpty() ? null : street.getFirst();
                case "address-line2" -> street.size() < 2 ? null : street.get(1);
                case "address-line3" -> street.size() < 3 ? null : String.join(", ", street.subList(2, street.size()));
                case "postal-code" -> postalCode;
                case "address-level2" -> city;
                case "address-level1" -> region;
                case "country-name" -> country;
                default -> null;
            };
        }
    }
}
