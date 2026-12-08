package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The entry JSON version 2 of format 7 (docs/vault-format-7.md, sections 8, 9 and 12). */
class EntryV2CodecTest {

    private static final UUID ENTRY = UUID.fromString("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d");
    private static final String TOKEN = TokenCodec.encode(new Token(KdfParameters.DEFAULT, new byte[Token.SALT_LENGTH],
            new byte[Token.SEED_LENGTH], PasswordPolicy.DEFAULT));
    private static final Instant CREATED = Instant.parse("2026-12-06T10:00:00.123456Z");
    private static final Instant UPDATED = Instant.parse("2026-12-07T08:30:00Z");

    private static UUID id(int n) {
        return UUID.fromString(String.format("5f0c1a2b-0000-4000-8000-%012x", n));
    }

    /** A mutable copy of an entry, for tests. */
    private static final class B {
        String kind = EntryV2.LOGIN;
        String title = "GitHub";
        String username = "octo";
        List<EntryV2.Url> urls = new ArrayList<>(List.of(new EntryV2.Url("https://github.com/login")));
        String token = TOKEN;
        UUID secret;
        List<EntryV2.PasswordRef> history = new ArrayList<>();
        String notes = "";
        List<EntryV2.Field> fields = new ArrayList<>();
        List<UUID> attachments = new ArrayList<>();
        List<String> tags = new ArrayList<>(List.of("work"));
        boolean favorite;
        String expires;
        boolean reprompt;
        Instant trashed;
        long rev = 1;
        Instant created = CREATED;
        Instant updated = UPDATED;
        JsonValue.Obj ext = JsonValue.Obj.EMPTY;
        List<String> crit = new ArrayList<>();

        B() {
        }

        B(EntryV2 e) {
            kind = e.kind();
            title = e.title();
            username = e.username();
            urls = new ArrayList<>(e.urls());
            token = e.token();
            secret = e.secret();
            history = new ArrayList<>(e.history());
            notes = e.notes();
            fields = new ArrayList<>(e.fields());
            attachments = new ArrayList<>(e.attachments());
            tags = new ArrayList<>(e.tags());
            favorite = e.favorite();
            expires = e.expires();
            reprompt = e.reprompt();
            trashed = e.trashed();
            rev = e.rev();
            created = e.created();
            updated = e.updated();
            ext = e.ext();
            crit = new ArrayList<>(e.crit());
        }

        B with(Consumer<B> change) {
            change.accept(this);
            return this;
        }

        /** A kind without a password: no username, token, secret or history. */
        B noPassword(String kind) {
            this.kind = kind;
            username = "";
            token = null;
            secret = null;
            history.clear();
            return this;
        }

        EntryV2 build() {
            return new EntryV2(kind, title, username, urls, token, secret, history, notes, fields, attachments, tags,
                    favorite, expires, reprompt, trashed, rev, created, updated, ext, crit);
        }
    }

    private static EntryV2 roundTrip(EntryV2 entry) {
        byte[] json = EntryV2Codec.encode(entry);
        assertArrayEquals(EntryV2Codec.encodeAsTree(entry), json, "the direct writer gives the bytes of the tree");
        assertTrue(EntryV2Codec.upperBound(entry) >= json.length, "the upper bound is one");
        assertTrue(EntryV2Codec.upperBound(entry) >= EntryV2Codec.byteCount(entry), "also of the byte count");
        EntryV2 decoded = EntryV2Codec.decode(ENTRY, json);
        assertEquals(entry, decoded);
        assertArrayEquals(json, EntryV2Codec.encode(decoded));
        return decoded;
    }

    private static EntryV2 decode(String json) {
        return EntryV2Codec.decode(ENTRY, json.getBytes(UTF_8));
    }

    private static String encode(EntryV2 entry) {
        return new String(EntryV2Codec.encode(entry), UTF_8);
    }

    private static JsonValue.Obj ext(String json) {
        return JsonValue.parse(json.getBytes(UTF_8), 64);
    }

    // ---- round trips ----

    @Test
    void theExampleOfSection9Point1HasItsCanonicalForm() {
        EntryV2 entry = new B().with(b -> {
            b.history.add(EntryV2.PasswordRef.secret(id(1)));
            b.rev = 3;
        }).build();
        assertEquals("{\"kind\":\"login\",\"title\":\"GitHub\",\"username\":\"octo\","
                + "\"urls\":[{\"url\":\"https://github.com/login\"}],"
                + "\"token\":\"" + TOKEN + "\",\"secret\":null,\"history\":[{\"token\":null,\"secret\":\"" + id(1) + "\"}],"
                + "\"notes\":\"\",\"fields\":[],\"attachments\":[],\"tags\":[\"work\"],\"favorite\":false,"
                + "\"expires\":null,\"reprompt\":false,\"trashed\":null,\"rev\":3,"
                + "\"created\":\"2026-12-06T10:00:00.123456Z\",\"updated\":\"2026-12-07T08:30:00Z\","
                + "\"ext\":{},\"crit\":[]}", encode(entry));
        assertFalse(roundTrip(entry).readOnly());
    }

    @Test
    void everyKnownKindAndFieldKindSurvivesARoundTrip() {
        EntryV2 login = new B().with(b -> {
            b.token = null;
            b.secret = id(1);
            b.history.addAll(List.of(EntryV2.PasswordRef.token(TOKEN), EntryV2.PasswordRef.secret(id(2))));
            b.urls.add(new EntryV2.Url("https://example.org/ä?x=\"y\""));
            b.notes = "line 1\nline 2\t\"quoted\" \\ 😀 \u0001";
            b.fields.add(EntryV2.Field.text(id(10), "Customer no.", "", "A-1234"));
            b.fields.add(EntryV2.Field.hidden(id(11), "PIN", "", id(3), ""));
            b.fields.add(EntryV2.Field.totp(id(12), "One-time code", "", id(4)));
            b.fields.add(EntryV2.Field.date(id(13), "Valid until", "", "2029-03"));
            b.attachments.addAll(List.of(id(20), id(21)));
            b.tags.add("Privat");
            b.favorite = true;
            b.expires = "2027-02-28";
            b.reprompt = true;
            b.trashed = Instant.parse("2027-01-01T00:00:00.000000001Z");
            b.rev = EntryV2Codec.MAX_REV;
        }).build();
        roundTrip(login);
        assertEquals(List.of(id(1), id(2), id(3), id(4)), login.secretRefs());

        roundTrip(new B().noPassword(EntryV2.NOTE).with(b -> b.notes = "Text").build());
        roundTrip(new B().noPassword(EntryV2.NOTE).with(b ->
                b.fields.add(EntryV2.Field.hidden(id(10), "Note", "note.body", id(1), ""))).build());
        EntryV2 card = roundTrip(new B().noPassword(EntryV2.CARD).with(b -> b.fields.addAll(List.of(
                EntryV2.Field.text(id(10), "Holder", "card.holder", "A. Person"),
                EntryV2.Field.hidden(id(11), "Number", "card.number", id(1), "4242"),
                EntryV2.Field.date(id(12), "Expiry", "card.expiry", "2029-03"),
                EntryV2.Field.hidden(id(13), "CVV", "card.cvv", id(2), ""),
                EntryV2.Field.hidden(id(14), "PIN", "card.pin", id(3), ""),
                EntryV2.Field.text(id(15), "Brand", "card.brand", "Visa")))).build());
        assertTrue(encode(card).contains("{\"id\":\"" + id(11) + "\",\"kind\":\"hidden\",\"label\":\"Number\","
                + "\"role\":\"card.number\",\"secret\":\"" + id(1) + "\",\"hint\":\"4242\",\"ext\":{},\"crit\":[]}"));
        roundTrip(new B().noPassword(EntryV2.IDENTITY).with(b -> b.fields.addAll(List.of(
                EntryV2.Field.text(id(10), "Name", "id.name", "A. Person"),
                EntryV2.Field.date(id(11), "Born", "id.birthdate", "1990-01-31"),
                EntryV2.Field.hidden(id(12), "Passport", "id.document", id(1), "")))).build());
        roundTrip(new B().noPassword(EntryV2.OTHER).with(b -> b.urls.clear()).build());
    }

    @Test
    void anUnknownKindIsValidKeptAndReadOnly() {
        EntryV2 entry = roundTrip(new B().with(b -> {
            b.kind = "passkey";
            b.secret = id(1); // both set: allowed for an unknown kind
            b.history.add(EntryV2.PasswordRef.token(TOKEN));
        }).build());
        assertFalse(entry.knownKind());
        assertTrue(entry.readOnly());
        roundTrip(new B().with(b -> {
            b.kind = "x9";
            b.token = null;
        }).build());
    }

    @Test
    void anUnknownFieldKindKeepsItsKeysAndAnUnknownRoleIsValid() {
        String field = "{\"id\":\"" + id(10) + "\",\"kind\":\"passkey\",\"label\":\"Key\",\"role\":\"app.thing\","
                + "\"value\":\"v\",\"secret\":\"" + id(1) + "\",\"secrets\":[\"" + id(2) + "\",\"" + id(3) + "\"],"
                + "\"ext\":{\"rpId\":\"example.org\"},\"crit\":[]}";
        String json = encode(new B().build()).replace("\"fields\":[]", "\"fields\":[" + field + "]");
        EntryV2 entry = decode(json);
        EntryV2.Field decoded = entry.fields().getFirst();
        assertFalse(decoded.knownKind());
        assertEquals(List.of(id(2), id(3)), decoded.secrets());
        assertEquals(List.of(id(1), id(2), id(3)), entry.secretRefs());
        assertFalse(entry.readOnly());
        assertEquals(json, encode(entry));

        // optional keys: none, or only secrets (empty), in any order on input
        String bare = "{\"id\":\"" + id(10) + "\",\"kind\":\"later\",\"label\":\"\",\"role\":\"\",\"ext\":{},\"crit\":[]}";
        roundTrip(decode(encode(new B().build()).replace("\"fields\":[]", "\"fields\":[" + bare + "]")));
        String unordered = "{\"crit\":[],\"secrets\":[],\"ext\":{},\"role\":\"\",\"label\":\"\",\"kind\":\"later\",\"id\":\"" + id(10) + "\"}";
        EntryV2 reordered = decode(encode(new B().build()).replace("\"fields\":[]", "\"fields\":[" + unordered + "]"));
        assertTrue(encode(reordered).contains("\"role\":\"\",\"secrets\":[],\"ext\":{}"));
        // a known role on another field kind and on another entry kind is valid
        roundTrip(new B().with(b -> b.fields.add(EntryV2.Field.text(id(10), "PIN", "card.pin", "1234"))).build());
    }

    @Test
    void extKeepsItsNumberLiteralsAndOrderByteForByte() {
        String ext = "{\"zeta\":1e2,\"alpha\":1.50,\"big\":123456789012345678901234567890,"
                + "\"nested\":{\"Z\":[-0,2E-3,{\"\":null}],\"a\":\"\\u001F\\uD83D\\uDE00\"}}";
        String json = encode(new B().build()).replace("\"ext\":{},\"crit\":[]}", "\"ext\":" + ext + ",\"crit\":[]}")
                .replace("{\"url\":\"https://github.com/login\"}",
                        "{\"url\":\"https://github.com/login\",\"ext\":{\"match\":1.0}}");
        EntryV2 entry = decode(json);
        assertEquals(json, encode(entry));
        assertEquals(new JsonValue.Num("1.50"), entry.ext().get("alpha"));
        assertEquals(List.of("zeta", "alpha", "big", "nested"), entry.ext().keys());
    }

    @Test
    void critOnTheEntryAFieldOrAUrlMakesTheEntryReadOnly() {
        EntryV2 plain = new B().with(b -> b.fields.add(EntryV2.Field.text(id(10), "a", "", "b"))).build();
        assertFalse(plain.readOnly());
        EntryV2 onEntry = roundTrip(new B(plain).with(b -> {
            b.ext = ext("{\"later\":true}");
            b.crit.add("later");
        }).build());
        assertTrue(onEntry.readOnly());
        EntryV2 onField = roundTrip(new B(plain).with(b -> b.fields.set(0, new EntryV2.Field(id(10), "text", "a", "",
                "b", null, null, null, ext("{\"later\":1}"), List.of("later")))).build());
        assertTrue(onField.readOnly());
        EntryV2 onUrl = roundTrip(new B(plain).with(b -> b.urls.set(0,
                new EntryV2.Url("https://github.com", ext("{\"match\":\"exact\"}"), List.of("match")))).build());
        assertTrue(onUrl.readOnly());
        assertTrue(encode(onUrl).contains("{\"url\":\"https://github.com\",\"ext\":{\"match\":\"exact\"},\"crit\":[\"match\"]}"));
        // an ext without crit does not
        assertFalse(roundTrip(new B(plain).with(b -> b.ext = ext("{\"later\":true}")).build()).readOnly());
    }

    @Test
    void emptyExtAndCritOfAUrlAreAcceptedAndDroppedOnRewrite() {
        String json = encode(new B().build()).replace("{\"url\":\"https://github.com/login\"}",
                "{\"crit\":[],\"url\":\"https://github.com/login\",\"ext\":{}}");
        assertEquals(encode(new B().build()), encode(decode(json)));
    }

    @Test
    void readersAcceptAnyKeyOrderAndAnyEscaping() {
        String json = "{\"crit\":[],\"ext\":{},\"updated\":\"2026-12-07T08:30:00Z\",\"created\":\"2026-12-06T10:00:00.123456Z\","
                + "\"rev\":1,\"trashed\":null,\"reprompt\":false,\"expires\":null,\"favorite\":false,\"tags\":[\"\\u0077ork\"],"
                + "\"attachments\":[],\"fields\":[],\"notes\":\"\",\"history\":[],\"secret\":null,\"token\":\"" + TOKEN + "\","
                + "\"urls\":[{\"url\":\"https:\\/\\/github.com\\/login\"}],\"username\":\"octo\",\"title\":\"GitHub\",\"kind\":\"login\"}";
        assertEquals(encode(new B().build()), encode(decode(json)));
    }

    @Test
    void readersAcceptOneToNineFractionDigitsAndWritersKeepTheInstant() {
        EntryV2 entry = decode(encode(new B().build()).replace("2026-12-07T08:30:00Z", "2026-12-07T08:30:00.1Z"));
        assertEquals(Instant.parse("2026-12-07T08:30:00.100Z"), entry.updated());
        decode(encode(new B().build()).replace("2026-12-07T08:30:00Z", "2026-12-07T08:30:00.123456789Z"));
        decode(encode(new B().build()).replace("2026-12-07T08:30:00Z", "0001-01-01T00:00:00Z"));
        decode(encode(new B().build()).replace("2026-12-07T08:30:00Z", "9999-12-31T23:59:59.999999999Z"));
        decode(encode(new B().build()).replace("\"expires\":null", "\"expires\":\"2024-02-29\""));
        decode(encode(new B().build()).replace("\"expires\":null", "\"expires\":\"2000-02-29\""));
        decode(encode(new B().build()).replace("\"expires\":null", "\"expires\":\"0001-12\""));
    }

    // ---- invalid entries (section 21) ----

    private static String valid() {
        return encode(new B().with(b -> {
            b.fields.add(EntryV2.Field.hidden(id(10), "PIN", "card.pin", id(1), ""));
            b.attachments.add(id(20));
        }).build());
    }

    private static void refused(String json) {
        assertThrows(VaultCorruptedException.class, () -> decode(json), json);
    }

    private static void refused(String target, String replacement) {
        String json = valid();
        assertTrue(json.contains(target), target);
        refused(json.replace(target, replacement));
    }

    @Test
    void theValidBaseIsValid() {
        decode(valid());
    }

    @Test
    void duplicateKeysAreRefused() {
        refused("\"kind\":\"login\",", "\"kind\":\"login\",\"kind\":\"login\",");
        refused("\"kind\":\"login\",", "\"kind\":\"login\",\"\\u006bind\":\"login\",");
        refused("\"label\":\"PIN\",", "\"label\":\"PIN\",\"label\":\"PIN\",");
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":{\"a\":1,\"a\":2},\"crit\":[]}");
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":{\"a\":1,\"\\u0061\":2},\"crit\":[]}");
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":{\"a\":{\"b\":[{\"x\":1,\"x\":1}]}},\"crit\":[]}");
    }

    @Test
    void missingAndUnknownKeysAreRefused() {
        refused("\"favorite\":false,", "");
        refused("\"crit\":[]}", "\"crit\":[],\"extra\":1}");
        refused("\"label\":\"PIN\",", "");
        refused("\"hint\":\"\",", "\"hint\":\"\",\"value\":\"x\",");
        refused("\"hint\":\"\",", "");
        refused("\"hint\":\"\",", "\"hint\":\"\",\"secrets\":[],");
        refused("{\"id\":\"" + id(20) + "\"}", "{\"id\":\"" + id(20) + "\",\"name\":\"a\"}");
        refused("{\"url\":\"https://github.com/login\"}", "{\"url\":\"https://github.com/login\",\"match\":1}");
        refused("{\"url\":\"https://github.com/login\"}", "{\"ext\":{}}");
        refused("\"history\":[]", "\"history\":[{\"token\":\"" + TOKEN + "\"}]");
        refused("\"history\":[]", "\"history\":[{\"token\":\"" + TOKEN + "\",\"secret\":null,\"x\":1}]");
    }

    @Test
    void aTokenNotInItsExactTextFormIsRefused() {
        // TokenCodec.decode forgives what a user types; a stored token is exactly its text form (section 17)
        refused("\"token\":\"" + TOKEN + "\"", "\"token\":\"" + TOKEN.substring(0, 50) + " " + TOKEN.substring(50) + "\"");
        refused("\"token\":\"" + TOKEN + "\"", "\"token\":\"" + TOKEN + "\\n\"");
        refused("\"token\":\"" + TOKEN + "\"", "\"token\":\"" + TOKEN + "=\"");
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        char last = TOKEN.charAt(TOKEN.length() - 1);
        refused("\"token\":\"" + TOKEN + "\"", "\"token\":\"" + TOKEN.substring(0, TOKEN.length() - 1)
                + alphabet.charAt(alphabet.indexOf(last) ^ 1) + "\""); // an unused bit set
    }

    @Test
    void extAndCritOfTheWrongFormAreRefused() {
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":{},\"crit\":[\"a\"]}");
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":{\"a\":1},\"crit\":[\"a\",\"a\"]}");
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":{\"a\":1},\"crit\":[\"a\",\"\\u0061\"]}");
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":{\"a\":1},\"crit\":[1]}");
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":[],\"crit\":[]}");
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":null,\"crit\":[]}");
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":{\"A\":1},\"crit\":[]}");
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":{\"1a\":1},\"crit\":[]}");
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":{\"a" + "b".repeat(40) + "\":1},\"crit\":[]}");
        decode(valid().replace("\"ext\":{},\"crit\":[]}", "\"ext\":{\"a" + "B9".repeat(19) + "c\":{\"Any key\":1}},\"crit\":[]}"));
        // a crit of a field naming a key of the entry's ext
        refused(valid().replace("\"ext\":{},\"crit\":[]}]", "\"ext\":{},\"crit\":[\"a\"]}]")
                .replace("\"ext\":{},\"crit\":[]}", "\"ext\":{\"a\":1},\"crit\":[]}"));
        refused("{\"url\":\"https://github.com/login\"}", "{\"url\":\"https://github.com/login\",\"crit\":[\"a\"]}");
    }

    @Test
    void extDeeperThan32AndNumberLiteralsLongerThan100AreRefused() {
        String depth32 = "{\"a\":" + "[".repeat(31) + "]".repeat(31) + "}"; // ext itself is depth 1
        String depth33 = "{\"a\":" + "[".repeat(32) + "]".repeat(32) + "}";
        decode(valid().replace("\"ext\":{},\"crit\":[]}", "\"ext\":" + depth32 + ",\"crit\":[]}"));
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":" + depth33 + ",\"crit\":[]}");
        // in a field and a URL object, where ext lies deeper in the entry
        String field = "\"ext\":{},\"crit\":[]}]";
        decode(valid().replace(field, "\"ext\":" + depth32 + ",\"crit\":[]}]"));
        refused(field, "\"ext\":" + depth33 + ",\"crit\":[]}]");
        String url = "{\"url\":\"https://github.com/login\"}";
        decode(valid().replace(url, "{\"url\":\"https://github.com/login\",\"ext\":" + depth32 + "}"));
        refused(url, "{\"url\":\"https://github.com/login\",\"ext\":" + depth33 + "}");

        String literal100 = "-" + "1".repeat(50) + "." + "2".repeat(46) + "e1";
        assertEquals(100, literal100.length());
        decode(valid().replace("\"ext\":{},\"crit\":[]}", "\"ext\":{\"n\":" + literal100 + "},\"crit\":[]}"));
        refused("\"ext\":{},\"crit\":[]}", "\"ext\":{\"n\":" + literal100 + "0},\"crit\":[]}");
    }

    @Test
    void unpairedSurrogatesAndInvalidJsonAreRefused() {
        refused("\"notes\":\"\"", "\"notes\":\"\\uD800\"");
        refused("\"notes\":\"\"", "\"notes\":\"\\uDE00\\uD83D\"");
        refused("\"tags\":[\"work\"]", "\"tags\":[\"\\uDFFF\"]");
        refused(valid() + " x");
        refused(valid().replace("\"rev\":1", "\"rev\":1 /* c */"));
        refused("[" + valid() + "]");
        assertThrows(VaultCorruptedException.class, () -> EntryV2Codec.decode(ENTRY, new byte[RecordCipher.MAX_PLAINTEXT_LENGTH + 1]));
    }

    @ParameterizedTest
    @ValueSource(strings = {"2026-02-30", "2025-02-29", "1900-02-29", "2026-13", "2026-00", "2026-04-31", "0000-01-01",
            "0000-01", "2026-1-01", "2026-01-1", "26-01-01", "2026-01-01T00:00:00Z", "2026/01/01", "２０２６-01-01", "",
            "2026", "10000-01-01"})
    void invalidDatesAreRefused(String date) {
        refused("\"expires\":null", "\"expires\":\"" + date + "\"");
        refused(valid().replace("\"fields\":[{", "\"fields\":[{\"id\":\"" + id(11) + "\",\"kind\":\"date\",\"label\":\"\","
                + "\"role\":\"\",\"value\":\"" + date + "\",\"ext\":{},\"crit\":[]},{"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"2026-12-07T08:30:00.1234567890Z", "2026-12-07T08:30:00.Z", "2026-12-07T24:00:00Z",
            "2026-12-07T08:60:00Z", "2026-12-07T08:30:60Z", "2026-02-30T08:30:00Z", "2026-12-07t08:30:00Z",
            "2026-12-07T08:30:00z", "2026-12-07T08:30:00+00:00", "2026-12-07T08:30:00", "2026-12-07T08:30Z",
            "2026-12-07 08:30:00Z", "+2026-12-07T08:30:00Z", "0000-12-31T23:59:59Z", "10000-01-01T00:00:00Z",
            "2026-12-07"})
    void invalidInstantsAreRefused(String instant) {
        refused("\"updated\":\"2026-12-07T08:30:00Z\"", "\"updated\":\"" + instant + "\"");
        refused("\"trashed\":null", "\"trashed\":\"" + instant + "\"");
    }

    @Test
    void wrongTypesBoundsAndGrammarsAreRefused() {
        refused("\"kind\":\"login\"", "\"kind\":\"Login\"");
        refused("\"kind\":\"login\"", "\"kind\":\"1login\"");
        refused("\"kind\":\"login\"", "\"kind\":\"a" + "b".repeat(20) + "\"");
        refused("\"title\":\"GitHub\"", "\"title\":\"\"");
        refused("\"title\":\"GitHub\"", "\"title\":\"" + "x".repeat(201) + "\"");
        refused("\"username\":\"octo\"", "\"username\":\"" + "x".repeat(201) + "\"");
        refused("\"username\":\"octo\"", "\"username\":null");
        refused("\"notes\":\"\"", "\"notes\":\"" + "x".repeat(4001) + "\"");
        refused("{\"url\":\"https://github.com/login\"}", "{\"url\":\"\"}");
        refused("{\"url\":\"https://github.com/login\"}", "{\"url\":\"" + "x".repeat(2001) + "\"}");
        refused("\"favorite\":false", "\"favorite\":0");
        refused("\"reprompt\":false", "\"reprompt\":null");
        refused("\"rev\":1", "\"rev\":0");
        refused("\"rev\":1", "\"rev\":1.0");
        refused("\"rev\":1", "\"rev\":1e0");
        refused("\"rev\":1", "\"rev\":-0");
        refused("\"rev\":1", "\"rev\":01");
        refused("\"rev\":1", "\"rev\":\"1\"");
        refused("\"rev\":1", "\"rev\":9007199254740992");
        refused("\"rev\":1", "\"rev\":" + "9".repeat(30));
        decode(valid().replace("\"rev\":1", "\"rev\":9007199254740991"));
        refused("\"token\":\"" + TOKEN + "\"", "\"token\":\"spm1:AAAA\"");
        String typo = TOKEN.substring(0, 10) + (TOKEN.charAt(10) == 'A' ? 'B' : 'A') + TOKEN.substring(11);
        refused("\"token\":\"" + TOKEN + "\"", "\"token\":\"" + typo + "\"");
        refused("\"label\":\"PIN\"", "\"label\":\"" + "x".repeat(101) + "\"");
        refused("\"role\":\"card.pin\"", "\"role\":\"card.pin2\"");
        refused("\"role\":\"card.pin\"", "\"role\":\"Card.pin\"");
        refused("\"role\":\"card.pin\"", "\"role\":\"card\"");
        refused("\"role\":\"card.pin\"", "\"role\":\"a" + "b".repeat(15) + ".pin\"");
        refused("\"role\":\"card.pin\"", "\"role\":\"card." + "p".repeat(25) + "\"");
        decode(valid().replace("\"role\":\"card.pin\"", "\"role\":\"" + "a".repeat(15) + "." + "b".repeat(24) + "\""));
        refused("\"hint\":\"\"", "\"hint\":\"12345\"");
        refused("\"hint\":\"\"", "\"hint\":null");
        refused("\"secret\":\"" + id(1) + "\"", "\"secret\":null");
        refused("\"secret\":\"" + id(1) + "\"", "\"secret\":\"" + id(1).toString().toUpperCase() + "\"");
        refused("\"secret\":\"" + id(1) + "\"", "\"secret\":\"{" + id(1) + "}\"");
        refused("\"kind\":\"hidden\"", "\"kind\":\"Hidden\"");
        refused("\"tags\":[\"work\"]", "\"tags\":[\"\"]");
        refused("\"tags\":[\"work\"]", "\"tags\":[\"a,b\"]");
        refused("\"tags\":[\"work\"]", "\"tags\":[\"a\\u0085\"]");
        refused("\"tags\":[\"work\"]", "\"tags\":[\"a\\u007f\"]");
        refused("\"tags\":[\"work\"]", "\"tags\":[\"" + "x".repeat(51) + "\"]");
        refused("\"tags\":[\"work\"]", "\"tags\":[1]");
        decode(valid().replace("\"tags\":[\"work\"]", "\"tags\":[\"" + "😀".repeat(25) + "\",\"Work\",\"work\",\" a \"]"));
        // a text field's value, an unknown kind's value
        String text = "{\"id\":\"" + id(11) + "\",\"kind\":\"text\",\"label\":\"\",\"role\":\"\",\"value\":\"%s\",\"ext\":{},\"crit\":[]}";
        decode(valid().replace("\"fields\":[", "\"fields\":[" + text.formatted("x".repeat(1000)) + ","));
        refused(valid().replace("\"fields\":[", "\"fields\":[" + text.formatted("x".repeat(1001)) + ","));
        String later = "{\"id\":\"" + id(11) + "\",\"kind\":\"later\",\"label\":\"\",\"role\":\"\",%s\"ext\":{},\"crit\":[]}";
        decode(valid().replace("\"fields\":[", "\"fields\":[" + later.formatted("\"value\":\"" + "x".repeat(4000) + "\",") + ","));
        refused(valid().replace("\"fields\":[", "\"fields\":[" + later.formatted("\"value\":\"" + "x".repeat(4001) + "\",") + ","));
        refused(valid().replace("\"fields\":[", "\"fields\":[" + later.formatted("\"value\":null,") + ","));
        refused(valid().replace("\"fields\":[", "\"fields\":[" + later.formatted("\"secret\":null,") + ","));
        refused(valid().replace("\"fields\":[", "\"fields\":[" + later.formatted("\"secrets\":null,") + ","));
        refused(valid().replace("\"fields\":[", "\"fields\":[" + later.formatted("\"hint\":\"\",") + ","));
        refused(valid().replace("\"fields\":[", "\"fields\":[" + later.formatted("\"secrets\":[\"" + id(2) + "\",null],") + ","));
        StringBuilder nine = new StringBuilder();
        for (int i = 0; i < 9; i++) {
            nine.append(i == 0 ? "" : ",").append('"').append(id(30 + i)).append('"');
        }
        refused(valid().replace("\"fields\":[", "\"fields\":[" + later.formatted("\"secrets\":[" + nine + "],") + ","));
    }

    @Test
    void passwordRulesByKindAreChecked() {
        refused("\"token\":\"" + TOKEN + "\"", "\"token\":null"); // a login without password
        refused("\"secret\":null,\"history\"", "\"secret\":\"" + id(2) + "\",\"history\""); // both
        refused("\"history\":[]", "\"history\":[{\"token\":null,\"secret\":null}]");
        refused("\"history\":[]", "\"history\":[{\"token\":\"" + TOKEN + "\",\"secret\":\"" + id(2) + "\"}]");
        String note = encode(new B().noPassword(EntryV2.NOTE).build());
        decode(note);
        refused(note.replace("\"username\":\"\"", "\"username\":\"octo\""));
        refused(note.replace("\"token\":null", "\"token\":\"" + TOKEN + "\""));
        refused(note.replace("\"secret\":null,\"history\"", "\"secret\":\"" + id(2) + "\",\"history\""));
        refused(note.replace("\"history\":[]", "\"history\":[{\"token\":\"" + TOKEN + "\",\"secret\":null}]"));
        // an unknown kind may have neither, either or both, and a history
        String later = note.replace("\"kind\":\"note\"", "\"kind\":\"later\"");
        decode(later.replace("\"username\":\"\"", "\"username\":\"octo\""));
        decode(later.replace("\"history\":[]", "\"history\":[{\"token\":\"" + TOKEN + "\",\"secret\":null}]"));
        refused(later.replace("\"token\":null", "\"token\":\"spm1:x\""));
    }

    @Test
    void idsAndSecretReferencesAreDistinct() {
        refused("\"history\":[]", "\"history\":[{\"token\":null,\"secret\":\"" + id(1) + "\"}]"); // also in a field
        refused("\"attachments\":[{\"id\":\"" + id(20) + "\"}]",
                "\"attachments\":[{\"id\":\"" + id(20) + "\"},{\"id\":\"" + id(20) + "\"}]");
        refused("\"attachments\":[{\"id\":\"" + id(20) + "\"}]", "\"attachments\":[\"" + id(20) + "\"]");
        String field = "{\"id\":\"" + id(10) + "\",\"kind\":\"text\",\"label\":\"\",\"role\":\"\",\"value\":\"\",\"ext\":{},\"crit\":[]}";
        refused("\"fields\":[", "\"fields\":[" + field + ",");
    }

    @Test
    void tooManyItemsAreRefused() {
        assertCountLimit(EntryV2Codec.MAX_FIELDS, (b, i) -> b.fields.add(EntryV2.Field.text(id(100 + i), "", "", "")));
        assertCountLimit(EntryV2Codec.MAX_URLS, (b, i) -> b.urls.add(new EntryV2.Url("u" + i)));
        assertCountLimit(EntryV2Codec.MAX_TAGS, (b, i) -> b.tags.add("t" + i));
        assertCountLimit(EntryV2Codec.MAX_ATTACHMENTS, (b, i) -> b.attachments.add(id(100 + i)));
        assertCountLimit(EntryV2Codec.MAX_HISTORY, (b, i) -> b.history.add(EntryV2.PasswordRef.token(TOKEN)));
    }

    private interface Adder {
        void add(B b, int i);
    }

    private static void assertCountLimit(int max, Adder adder) {
        B b = new B().with(x -> {
            x.urls.clear();
            x.tags.clear();
        });
        for (int i = 0; i < max; i++) {
            adder.add(b, i);
        }
        EntryV2 full = b.build();
        decode(encode(full));
        adder.add(b, max);
        String json = encode(b.build()); // the model does not refuse it, the reader does
        refused(json);
        assertThrows(IllegalArgumentException.class, () -> EntryV2Codec.checkReaderRules(b.build()));
    }

    // ---- the byte count and the byte limit (9.9) ----

    /** One character of every escaping cost of 8.4: 1, 2 ("), 2 (\n), 6, 2, 3 and 12 bytes; 8 code units, 28 bytes. */
    private static final String EVERY_COST = "a\"\n\u0001é€😀";

    /** A note whose byte count is exactly {@code count}, with characters of every escaping cost in its notes and title. */
    private static EntryV2 noteOfByteCount(int count) {
        B b = new B().noPassword(EntryV2.NOTE).with(x -> {
            x.title = "T" + EVERY_COST.replace("\n", "\t");
            x.tags.add("ü\\");
            x.notes = "";
        });
        int remaining = count - EntryV2Codec.byteCount(b.build()) - 28;
        b.notes = EVERY_COST + "😀".repeat(remaining / 12) + "a".repeat(remaining % 12);
        EntryV2 entry = b.build();
        assertEquals(count, EntryV2Codec.byteCount(entry));
        assertEquals(count, EntryV2Codec.encode(entry).length); // no password references
        return entry;
    }

    @Test
    void anEntryOfExactly14000BytesIsWrittenAndOneOf14001IsNot() {
        EntryV2 at = noteOfByteCount(14_000);
        EntryV2Codec.checkWrite(null, at);
        assertTrue(at.notes().length() <= EntryV2Codec.MAX_NOTES);
        EntryV2 above = noteOfByteCount(14_001);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> EntryV2Codec.checkWrite(null, above));
        assertTrue(e.getMessage().contains("14001 bytes, at most 14000") && e.getMessage().contains("the notes"),
                e.getMessage());
        roundTrip(above); // readers do not check the byte limit
        // a growing edit is refused, whatever was before
        EntryV2 grown = new B(above).with(b -> b.rev = at.rev() + 1).build();
        assertThrows(IllegalArgumentException.class, () -> EntryV2Codec.checkWrite(at, grown));
    }

    @Test
    void theByteCountLeavesOutOnlyTheTopLevelPasswordReferences() {
        EntryV2 plain = new B().with(b -> b.fields.add(EntryV2.Field.hidden(id(10), "PIN", "", id(1), ""))).build();
        EntryV2 withHistory = new B(plain).with(b -> {
            b.token = null;
            b.secret = id(2);
            for (int i = 0; i < 5; i++) {
                b.history.add(EntryV2.PasswordRef.token(TOKEN));
            }
        }).build();
        assertEquals(EntryV2Codec.byteCount(plain), EntryV2Codec.byteCount(withHistory));
        String forCount = encode(new B(plain).with(b -> b.token = null).build());
        assertEquals(forCount.getBytes(UTF_8).length, EntryV2Codec.byteCount(plain));
        assertTrue(forCount.contains("\"secret\":\"" + id(1) + "\""), "a field's secret counts");
        // 780 bytes for the password references and a full history of tokens (9.9)
        assertEquals(780, EntryV2Codec.encode(new B(plain).with(b -> {
            for (int i = 0; i < 5; i++) {
                b.history.add(EntryV2.PasswordRef.token(TOKEN));
            }
        }).build()).length - EntryV2Codec.byteCount(plain));
    }

    @Test
    void anEntryAboveTheLimitCanBeShrunkTrashedAndGetANewPassword() {
        B big = new B().with(b -> {
            b.notes = "😀".repeat(700);
            b.fields.add(EntryV2.Field.text(id(10), "x", "", "😀".repeat(450)));
            b.title = "€".repeat(200);
        });
        EntryV2 above = big.build(); // as the update from format 6 may leave it
        assertTrue(EntryV2Codec.byteCount(above) > EntryV2Codec.MAX_BYTE_COUNT);
        EntryV2Codec.checkWrite(above, new B(above).with(b -> {
            b.trashed = Instant.parse("2027-01-08T09:00:00.123456789Z");
            b.rev = 2;
            b.updated = b.trashed;
        }).build());
        EntryV2Codec.checkWrite(above, new B(above).with(b -> {
            b.token = null;
            b.secret = id(1);
            b.history.add(EntryV2.PasswordRef.token(TOKEN));
            b.rev = 2;
        }).build());
        EntryV2Codec.checkWrite(above, new B(above).with(b -> {
            b.notes = "😀".repeat(699);
            b.rev = 2;
        }).build());
        // same count: unchanged size is allowed, larger is not
        EntryV2Codec.checkWrite(above, new B(above).with(b -> {
            b.notes = "😁".repeat(700);
            b.rev = 2;
        }).build());
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> EntryV2Codec.checkWrite(above,
                new B(above).with(b -> {
                    b.tags.add("x");
                    b.rev = 2;
                }).build()));
        assertTrue(e.getMessage().contains("the notes ("), e.getMessage());
        // the largest part is named
        IllegalArgumentException fields = assertThrows(IllegalArgumentException.class, () -> EntryV2Codec.checkWrite(null,
                new B().with(b -> {
                    for (int i = 0; i < 5; i++) {
                        b.fields.add(EntryV2.Field.text(id(100 + i), "x", "", "€".repeat(1000)));
                    }
                }).build()));
        assertTrue(fields.getMessage().contains("the fields ("), fields.getMessage());
    }

    // ---- writer rules ----

    private static void writeRefused(EntryV2 before, Consumer<B> change) {
        EntryV2 after = new B(before == null ? new B().build() : before).with(b -> {
            if (before != null) {
                b.rev = before.rev() + 1;
            }
        }).with(change).build();
        assertThrows(IllegalArgumentException.class, () -> EntryV2Codec.checkWrite(before, after));
    }

    private static void writeAllowed(EntryV2 before, Consumer<B> change) {
        EntryV2 after = new B(before == null ? new B().build() : before).with(b -> {
            if (before != null) {
                b.rev = before.rev() + 1;
            }
        }).with(change).build();
        EntryV2Codec.checkWrite(before, after);
    }

    @Test
    void writersTrimAndCheckTags() {
        writeAllowed(null, b -> b.tags.addAll(List.of("Privat", "ÄÖ", "Σ")));
        writeRefused(null, b -> b.title = " GitHub");
        writeRefused(null, b -> b.username = "octo\u2003");
        writeRefused(null, b -> b.urls.set(0, new EntryV2.Url("https://x\n")));
        writeRefused(null, b -> b.fields.add(EntryV2.Field.text(id(10), "PIN ", "", "")));
        writeAllowed(null, b -> b.fields.add(EntryV2.Field.text(id(10), "PIN", "", "  kept as typed ")));
        writeAllowed(null, b -> b.notes = "  kept as typed\n");
        writeRefused(null, b -> b.tags.add(" a"));
        writeRefused(null, b -> b.tags.add("Work"));
        writeRefused(null, b -> b.tags.addAll(List.of("ΣΑΣ", "σας"))); // final sigma: the full lower-case mapping
        writeRefused(null, b -> b.tags.add("e\u0301")); // not NFC
        writeAllowed(null, b -> b.tags.add("\u00e9"));
        writeRefused(null, b -> b.tags.add("a\u200bb")); // Cf
        writeRefused(null, b -> b.tags.add("a\u202eb")); // a bidirectional override
        writeRefused(null, b -> b.tags.add("a,b")); // a reader rule as well
    }

    @Test
    void writersWriteKnownKindsAndKeepALoginALogin() {
        writeRefused(null, b -> b.kind = "later");
        EntryV2 note = new B().noPassword(EntryV2.NOTE).build();
        writeAllowed(note, b -> b.kind = EntryV2.CARD);
        writeAllowed(note, b -> b.kind = EntryV2.OTHER);
        writeRefused(note, b -> {
            b.kind = EntryV2.LOGIN;
            b.token = TOKEN;
        });
        writeRefused(new B().build(), b -> {
            b.noPassword(EntryV2.OTHER);
        });
    }

    @Test
    void hintsAndRolesFollowTheWriterRules() {
        EntryV2 card = new B().noPassword(EntryV2.CARD).build();
        writeAllowed(card, b -> b.fields.add(EntryV2.Field.hidden(id(10), "Number", "card.number", id(1), "4242")));
        writeAllowed(card, b -> b.fields.add(EntryV2.Field.hidden(id(10), "Number", "card.number", id(1), "")));
        writeRefused(card, b -> b.fields.add(EntryV2.Field.hidden(id(10), "Number", "card.number", id(1), "424")));
        writeRefused(card, b -> b.fields.add(EntryV2.Field.hidden(id(10), "Number", "card.number", id(1), "42a2")));
        writeRefused(card, b -> b.fields.add(EntryV2.Field.hidden(id(10), "CVV", "card.cvv", id(1), "1234")));
        writeRefused(card, b -> b.fields.add(EntryV2.Field.hidden(id(10), "x", "", id(1), "1234")));
        writeRefused(card, b -> b.fields.add(EntryV2.Field.text(id(10), "Number", "card.number", "4242")));
        writeRefused(card, b -> b.fields.addAll(List.of(EntryV2.Field.hidden(id(10), "PIN", "card.pin", id(1), ""),
                EntryV2.Field.hidden(id(11), "PIN", "card.pin", id(2), ""))));
        writeAllowed(card, b -> b.fields.add(EntryV2.Field.text(id(10), "x", "app.custom", "unknown roles are free")));
        // a field kept as a buggy or later writer left it stays allowed
        EntryV2 odd = new B(card).with(b -> b.fields.addAll(List.of(EntryV2.Field.text(id(10), "PIN", "card.pin", "1"),
                EntryV2.Field.text(id(11), "PIN", "card.pin", "2")))).build();
        writeAllowed(odd, b -> b.title = "Renamed");
        assertEquals("1234", EntryV2Codec.cardNumberHint("4242 4242-4242 1234"));
        assertEquals("1234", EntryV2Codec.cardNumberHint("x1y2z3w4"));
        assertEquals("", EntryV2Codec.cardNumberHint("12 3"));
        assertEquals("", EntryV2Codec.cardNumberHint("١٢٣٤٥")); // only ASCII digits count
    }

    @Test
    void unknownFieldKindsAndExtensionsAreKeptUnchanged() {
        EntryV2.Field later = new EntryV2.Field(id(10), "later", "Key", "", "v", id(1), List.of(id(2)), null,
                ext("{\"a\":1.50}"), List.of());
        EntryV2 before = new B().with(b -> {
            b.fields.add(later);
            b.fields.add(new EntryV2.Field(id(11), "text", "x", "", "", null, null, null, ext("{\"b\":1}"), List.of()));
            b.ext = ext("{\"c\":1e2}");
            b.urls.set(0, new EntryV2.Url("https://a", ext("{\"m\":1}"), List.of()));
        }).build();
        writeAllowed(before, b -> b.title = "Renamed");
        writeAllowed(before, b -> b.fields.remove(later));
        writeAllowed(before, b -> b.fields.add(0, b.fields.remove(1))); // reordered
        writeAllowed(before, b -> b.urls.set(0, new EntryV2.Url("https://b", ext("{\"m\":1}"), List.of())));
        writeAllowed(before, b -> b.urls.add(new EntryV2.Url("https://c")));
        writeRefused(before, b -> b.fields.set(0, new EntryV2.Field(id(10), "later", "Renamed", "", "v", id(1),
                List.of(id(2)), null, later.ext(), List.of())));
        writeRefused(before, b -> b.fields.add(new EntryV2.Field(id(12), "later", "", "", null, null, null, null,
                JsonValue.Obj.EMPTY, List.of())));
        writeRefused(before, b -> b.ext = ext("{\"c\":100}"));
        writeRefused(before, b -> b.ext = JsonValue.Obj.EMPTY);
        writeRefused(before, b -> b.fields.set(1, EntryV2.Field.text(id(11), "x", "", "")));
        writeRefused(before, b -> b.fields.add(new EntryV2.Field(id(12), "text", "x", "", "", null, null, null,
                ext("{\"b\":1}"), List.of())));
        writeRefused(before, b -> b.urls.add(new EntryV2.Url("https://d", ext("{\"m\":1}"), List.of())));
        writeRefused(null, b -> b.ext = ext("{\"c\":1}"));
    }

    @Test
    void theRevisionGrowsByOneWithEveryChange() {
        EntryV2 entry = new B().with(b -> b.rev = 7).build();
        writeRefused(null, b -> b.rev = 2);
        EntryV2Codec.checkWrite(entry, entry);
        EntryV2Codec.checkWrite(entry, new B(entry).with(b -> b.favorite = true).with(b -> b.rev = 8).build());
        assertThrows(IllegalArgumentException.class,
                () -> EntryV2Codec.checkWrite(entry, new B(entry).with(b -> b.favorite = true).build()));
        assertThrows(IllegalArgumentException.class,
                () -> EntryV2Codec.checkWrite(entry, new B(entry).with(b -> b.rev = 8).build()));
        EntryV2 max = new B().with(b -> b.rev = EntryV2Codec.MAX_REV).build();
        assertThrows(IllegalArgumentException.class, () -> EntryV2Codec.checkWrite(max, new B(max).with(b -> {
            b.favorite = true;
            b.rev = EntryV2Codec.MAX_REV + 1;
        }).build()));
    }

    @Test
    void writesCheckTheReaderRulesAndTheRecordLimit() {
        writeRefused(null, b -> b.title = "");
        writeRefused(null, b -> b.token = null);
        writeRefused(null, b -> b.created = Instant.parse("+10000-01-01T00:00:00Z"));
        writeRefused(null, b -> b.expires = "2026-02-30");
        writeRefused(null, b -> b.notes = "\uD800");
        // above the record limit even without the byte limit: a full history and huge ext
        String big = "{\"x\":\"" + "😀".repeat(1500) + "\"}";
        EntryV2 huge = new B().with(b -> b.ext = ext(big)).build();
        assertTrue(EntryV2Codec.encode(huge).length > RecordCipher.MAX_PLAINTEXT_LENGTH);
        assertThrows(IllegalArgumentException.class, () -> EntryV2Codec.checkWrite(huge, huge));
        assertThrows(VaultCorruptedException.class, () -> EntryV2Codec.decode(ENTRY, EntryV2Codec.encode(huge)));
        assertEquals(Collections.emptyList(), new B().noPassword(EntryV2.NOTE).build().secretRefs());
    }
}
