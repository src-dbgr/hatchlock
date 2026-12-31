package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.vault.VaultService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Entry kinds, fields and one-time codes over HTTP (docs/API.md, "Entry kinds and fields"), on a real vault
 * (fast test KDF): hidden values only on an explicit POST as raw bytes, never in GET /api/entries or the
 * details; asking for a code does not count as activity; the card number hint setting.
 */
class FieldsApiTest {

    private static final String MASTER = "a long master passphrase";
    /** RFC 6238 seed "12345678901234567890" in base32. */
    private static final String KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    private static final String CARD_NUMBER = "4111 1111 1111 4242";
    private static final java.util.function.BooleanSupplier NO_BUDGET = () -> false;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int IDLE_SECONDS = 2;

    @TempDir
    Path dir;

    private final HttpClient client = HttpClient.newHttpClient();
    private final AtomicLong nanos = new AtomicLong();
    private final AtomicLong millis = new AtomicLong(1_700_000_000_000L);
    private SwitchableVault vaults;
    private WebServer server;
    private String base;
    private String token;

    @BeforeEach
    void start() throws Exception {
        vaults = new SwitchableVault(new VaultDirectory(dir), "vault", new FastTestKdf(), new SecureRandom());
        server = WebServer.start(vaults, new SecureRandom(), IDLE_SECONDS, "/web-test", null, NO_BUDGET, nanos::get, millis::get);
        base = "http://localhost:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
        HttpResponse<String> offer = send("POST", "/api/slots/recovery/new", null, null);
        String[] numbers = offer.headers().firstValue("X-Recovery-Groups").orElseThrow().split(",");
        String[] groups = offer.body().substring("spmr1:".length()).split("-");
        HttpResponse<String> created = send("POST", "/api/vault", "application/octet-stream", frame("", MASTER,
                groups[Integer.parseInt(numbers[0]) - 1], groups[Integer.parseInt(numbers[1]) - 1]));
        assertEquals(204, created.statusCode(), created.body());
    }

    @AfterEach
    void stop() {
        server.close();
        vaults.close();
    }

    private HttpResponse<String> send(String method, String path, String contentType, byte[] body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path)).header("Authorization", "Bearer " + token);
        if (contentType != null) {
            request.header("Content-Type", contentType);
        }
        return client.send(request.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> json(String method, String path, String body) throws Exception {
        return send(method, path, "application/json", body.getBytes(UTF_8));
    }

    private HttpResponse<String> framed(String method, String path, String... fields) throws Exception {
        return send(method, path, "application/octet-stream", frame(fields));
    }

    private HttpResponse<String> get(String path) throws Exception {
        return send("GET", path, null, null);
    }

    private static byte[] frame(String... fields) {
        byte[][] bytes = new byte[fields.length][];
        for (int i = 0; i < fields.length; i++) {
            bytes[i] = fields[i].getBytes(UTF_8);
        }
        return SecretFrameTest.frame(bytes);
    }

    private static JsonNode read(HttpResponse<String> response) throws IOException {
        return JSON.readTree(response.body());
    }

    private static JsonNode field(JsonNode details, String label) {
        for (JsonNode field : details.get("fields")) {
            if (field.get("label").asText().equals(label)) {
                return field;
            }
        }
        throw new AssertionError("no field " + label + " in " + details);
    }

    /** A card with a holder, a hidden number and a CVV, created in one request. */
    private JsonNode createCard() throws Exception {
        HttpResponse<String> created = framed("POST", "/api/entries/kinds",
                "{\"kind\":\"card\",\"title\":\"Visa\",\"urls\":[],\"notes\":\"\",\"tags\":[\"bank\"],\"favorite\":true,"
                        + "\"expires\":\"2029-03\",\"fields\":[{\"kind\":\"text\",\"label\":\"Holder\",\"role\":\"card.holder\","
                        + "\"value\":\"Jane\"},{\"kind\":\"hidden\",\"label\":\"Number\",\"role\":\"card.number\"},"
                        + "{\"kind\":\"hidden\",\"label\":\"CVV\",\"role\":\"card.cvv\"}]}",
                CARD_NUMBER, "321");
        assertEquals(201, created.statusCode(), created.body());
        return read(created);
    }

    @Test
    void aCardIsCreatedAndItsHiddenValuesLeaveOnlyOnAPost() throws Exception {
        JsonNode card = createCard();
        String id = card.get("id").asText();
        assertEquals("card", card.get("kind").asText());
        assertEquals("4242", field(card, "Number").get("hint").asText());
        assertTrue(field(card, "Number").get("value").isNull());
        assertEquals("Jane", field(card, "Holder").get("value").asText());
        // Quoted, as JSON strings: bare digits could also turn up by chance in an id or a time.
        assertFalse(card.toString().contains("\"" + CARD_NUMBER + "\""), card.toString());
        assertFalse(card.toString().contains("\"321\""), card.toString());

        HttpResponse<String> list = get("/api/entries");
        assertEquals(200, list.statusCode());
        assertEquals("card", read(list).get(0).get("entryKind").asText());
        assertFalse(list.body().contains("\"" + CARD_NUMBER + "\"") || list.body().contains("\"321\""), "never a hidden value in the list");
        HttpResponse<String> details = get("/api/entries/" + id);
        assertEquals(200, details.statusCode());
        assertFalse(details.body().contains("4111 1111"), details.body());
        assertEquals(1, read(details).get("rev").asLong());

        String number = field(card, "Number").get("id").asText();
        HttpResponse<String> value = send("POST", "/api/entries/" + id + "/fields/" + number + "/value", null, null);
        assertEquals(200, value.statusCode());
        assertEquals(CARD_NUMBER, value.body());
        assertEquals("text/plain; charset=utf-8", value.headers().firstValue("Content-Type").orElseThrow());
        assertEquals("no-store", value.headers().firstValue("Cache-Control").orElseThrow());
        assertEquals(405, get("/api/entries/" + id + "/fields/" + number + "/value").statusCode(), "never on a GET");
        assertEquals(400, send("POST", "/api/entries/" + id + "/fields/" + field(card, "Holder").get("id").asText()
                + "/value", null, null).statusCode(), "a text field has no hidden value");

        // edit the content: card to note keeps the fields
        HttpResponse<String> edited = json("PUT", "/api/entries/" + id + "/content", "{\"kind\":\"other\",\"title\":\"Visa"
                + " old\",\"username\":\"\",\"urls\":[\"https://bank.example\"],\"notes\":\"n\",\"tags\":[],\"favorite\":false,"
                + "\"expires\":null}");
        assertEquals(200, edited.statusCode(), edited.body());
        assertEquals("other", read(edited).get("kind").asText());
        assertEquals(3, read(edited).get("fields").size());
        assertEquals(2, read(edited).get("rev").asLong());
        assertEquals(400, json("PUT", "/api/entries/" + id + "/content", "{\"kind\":\"login\",\"title\":\"x\"}").statusCode(),
                "only a login is a login");
        assertEquals(400, json("PUT", "/api/entries/" + id + "/content", "{\"kind\":\"note\",\"title\":\"x\",\"evil\":1}")
                .statusCode(), "unknown keys refused");

        // malformed creation requests
        assertEquals(400, framed("POST", "/api/entries/kinds", "{\"kind\":\"note\",\"title\":\"x\",\"fields\":[{\"kind\":"
                + "\"hidden\",\"label\":\"a\"}]}").statusCode(), "a hidden value is missing from the frame");
        assertEquals(400, framed("POST", "/api/entries/kinds", "{\"kind\":\"note\",\"title\":\"x\"}", "extra").statusCode());
        assertEquals(400, framed("POST", "/api/entries/kinds", "{\"kind\":\"note\",\"title\":\"x\",\"fields\":[{\"kind\":"
                + "\"hidden\",\"label\":\"a\",\"value\":\"in json\"}]}", "x").statusCode(), "a hidden value never in JSON");
        assertEquals(400, framed("POST", "/api/entries/kinds", "{\"kind\":\"login\",\"title\":\"x\"}").statusCode());
        assertEquals(415, json("POST", "/api/entries/kinds", "{}").statusCode());
    }

    @Test
    void anEditDoesNotUndoAChangeMadeElsewhereMeanwhile() throws Exception {
        String id = read(framed("POST", "/api/entries/kinds", "{\"kind\":\"note\",\"title\":\"Plan\",\"notes\":\"one\","
                + "\"tags\":[\"a\"],\"fields\":[]}")).get("id").asText();
        String path = "/api/entries/" + id + "/content";
        String began = "{\"kind\":\"note\",\"title\":\"Plan\",\"username\":\"\",\"urls\":[],\"notes\":\"one\",\"tags\":[\"a\"],"
                + "\"favorite\":false,\"expires\":null,\"reprompt\":false";
        String elsewhere = began.replace("one", "elsewhere");
        // a field added since is no reason: an edit of the content keeps it
        assertEquals(201, framed("POST", "/api/entries/" + id + "/fields", "{\"kind\":\"text\",\"label\":\"x\",\"value\":"
                + "\"y\"}", "").statusCode());
        assertEquals(200, json("PUT", path, elsewhere + ",\"was\":" + began + "}}").statusCode());

        for (String stale : java.util.List.of(began, elsewhere.replace("Plan", "Other"), elsewhere.replace("[\"a\"]", "[]"),
                elsewhere.replace("\"favorite\":false", "\"favorite\":true"), elsewhere.replace("\"expires\":null",
                        "\"expires\":\"2027-01-01\""), elsewhere.replace("\"reprompt\":false", "\"reprompt\":null"))) {
            HttpResponse<String> refused = json("PUT", path, began.replace("one", "mine") + ",\"was\":" + stale + "}}");
            assertEquals(409, refused.statusCode(), stale);
            assertEquals("ENTRY_CHANGED", read(refused).get("reason").asText());
            assertEquals("Plan", read(refused).get("title").asText());
        }
        JsonNode now = read(get("/api/entries/" + id));
        assertEquals("elsewhere", now.get("notes").asText());
        assertEquals(3, now.get("rev").asLong(), "nothing was written");
        assertEquals(1, now.get("fields").size());

        // the same request again, whose first answer was lost: nothing is undone
        assertEquals(200, json("PUT", path, elsewhere + ",\"was\":" + began + "}}").statusCode());

        // the same for the four fields of a login
        String login = read(json("POST", "/api/entries", "{\"site\":\"a.example\",\"url\":\"\",\"username\":\"u\",\"notes\":\"\","
                + "\"policy\":{\"length\":20,\"classes\":\"luds\"}}")).get("id").asText();
        String fields = "\"site\":\"a.example\",\"url\":\"\",\"username\":\"%s\",\"notes\":\"\"";
        String first = "{" + fields.formatted("v") + ",\"was\":{" + fields.formatted("u") + "}}";
        assertEquals(200, json("PUT", "/api/entries/" + login, first).statusCode());
        assertEquals(200, json("PUT", "/api/entries/" + login, first).statusCode(), "the same again");
        HttpResponse<String> second = json("PUT", "/api/entries/" + login, first.replace("\"v\"", "\"w\""));
        assertEquals(409, second.statusCode());
        assertEquals("ENTRY_CHANGED", read(second).get("reason").asText());
    }

    /** A field as the details answered it: what an edit of it sends as {@code was}. */
    private static String state(JsonNode field) {
        com.fasterxml.jackson.databind.node.ObjectNode state = JSON.createObjectNode();
        for (String key : java.util.List.of("kind", "label", "role", "value", "secretId")) {
            state.set(key, field.get(key));
        }
        return state.toString();
    }

    private static String edit(String kind, String label, String value, String was) {
        return "{\"kind\":\"" + kind + "\",\"label\":\"" + label + "\",\"role\":\"\",\"value\":"
                + (value == null ? "null" : "\"" + value + "\"") + (was == null ? "" : ",\"was\":" + was) + "}";
    }

    private JsonNode addField(String entry, String kind, String label, String value, String secret) throws Exception {
        HttpResponse<String> added = framed("POST", "/api/entries/" + entry + "/fields", edit(kind, label, value, null), secret);
        assertEquals(201, added.statusCode(), added.body());
        return field(read(added), label);
    }

    private String value(String fieldPath) throws Exception {
        return send("POST", fieldPath + "/value", null, null).body();
    }

    private static void assertChanged(HttpResponse<String> refused, String title) throws Exception {
        assertEquals(409, refused.statusCode(), refused.body());
        assertEquals("ENTRY_CHANGED", read(refused).get("reason").asText());
        assertEquals(title, read(refused).get("title").asText());
    }

    private String note(String title) throws Exception {
        return read(framed("POST", "/api/entries/kinds", "{\"kind\":\"note\",\"title\":\"" + title + "\",\"fields\":[]}"))
                .get("id").asText();
    }

    @Test
    void anEditOfAFieldDoesNotUndoAChangeMadeElsewhereMeanwhile() throws Exception {
        String id = note("Plan");
        JsonNode began = addField(id, "text", "Room", "one", "");
        assertTrue(began.get("secretId").isNull(), "a text field has no secret");
        String path = "/api/entries/" + id + "/fields/" + began.get("id").asText();
        String elsewhere = edit("text", "Room", "elsewhere", state(began));
        assertEquals(200, framed("PUT", path, elsewhere, "").statusCode());
        assertEquals(200, framed("PUT", path, elsewhere, "").statusCode(), "the same again: nothing is undone");

        String now = state(field(read(get("/api/entries/" + id)), "Room"));
        for (String stale : java.util.List.of(state(began), now.replace("Room", "Other"), now.replace("\"text\"", "\"date\""),
                now.replace("\"role\":\"\"", "\"role\":\"card.holder\""))) {
            HttpResponse<String> refused = framed("PUT", path, edit("text", "Room", "mine", stale), "");
            assertChanged(refused, "Plan");
        }
        JsonNode after = read(get("/api/entries/" + id));
        assertEquals("elsewhere", field(after, "Room").get("value").asText());
        assertEquals(3, after.get("rev").asLong(), "nothing was written");

        // removed meanwhile: what was typed is not lost with a 404
        assertChanged(framed("PUT", "/api/entries/" + id + "/fields/" + java.util.UUID.randomUUID(),
                edit("text", "Room", "mine", now), ""), "Plan");
        assertEquals(404, framed("PUT", "/api/entries/" + java.util.UUID.randomUUID() + "/fields/" + began.get("id").asText(),
                edit("text", "Room", "mine", now), "").statusCode(), "no such entry");
        assertEquals(200, framed("PUT", path, edit("text", "Room", "mine", null), "").statusCode(), "without was, as before");
        assertEquals(400, framed("POST", "/api/entries/" + id + "/fields", edit("text", "New", "x", now), "").statusCode(),
                "adding takes no was");
    }

    @Test
    void aSecretChangedElsewhereIsNotReplacedOrDroppedButKeptByARename() throws Exception {
        String id = note("Keys");
        for (String[] kind : new String[][]{{"hidden", "first", "second", "third"}, {"totp", KEY, KEY.replace("GEZ", "MEZ"),
                KEY.replace("GEZ", "NEZ")}}) {
            JsonNode began = addField(id, kind[0], kind[0], null, kind[1]);
            String path = "/api/entries/" + id + "/fields/" + began.get("id").asText();
            HttpResponse<String> changed = framed("PUT", path, edit(kind[0], kind[0], null, state(began)), kind[2]);
            assertEquals(200, changed.statusCode(), changed.body());
            assertFalse(changed.body().contains(kind[2]), "the answer has no secret");
            assertNotEquals(began.get("secretId"), field(read(changed), kind[0]).get("secretId"));
            String stored = value(path);

            HttpResponse<String> refused = framed("PUT", path, edit(kind[0], kind[0], null, state(began)), kind[3]);
            assertChanged(refused, "Keys");
            assertFalse(refused.body().contains(kind[3]) || refused.body().contains(began.get("secretId").asText()));
            // also what is stored already: the answer must not tell whether a typed value is the right one
            assertChanged(framed("PUT", path, edit(kind[0], kind[0], null, state(began)), kind[2]), "Keys");
            assertChanged(framed("PUT", path, edit("text", kind[0], "shown", state(began)), ""), "Keys");
            assertEquals(stored, value(path));

            HttpResponse<String> renamed = framed("PUT", path, edit(kind[0], "new " + kind[0], null, state(began)), "");
            assertEquals(200, renamed.statusCode(), "a rename keeps the secret, whichever it is");
            assertEquals(stored, value(path));
        }
    }

    @Test
    void aStaleEditOfAFieldIsRefusedBeforeTheRePromptAsks() throws Exception {
        String id = note("Guarded");
        JsonNode began = addField(id, "hidden", "PIN", null, "1111");
        String path = "/api/entries/" + id + "/fields/" + began.get("id").asText();
        JsonNode now = field(read(framed("PUT", path, edit("hidden", "PIN", null, null), "2222")), "PIN");
        assertEquals(200, json("PUT", "/api/entries/" + id + "/content",
                "{\"kind\":\"note\",\"title\":\"Guarded\",\"username\":\"\",\"urls\":[],\"notes\":\"\",\"tags\":[],\"reprompt\":true}").statusCode());
        assertChanged(framed("PUT", path, edit("text", "PIN", "x", state(began)), ""), "Guarded");
        HttpResponse<String> asks = framed("PUT", path, edit("text", "PIN", "x", state(now)), "");
        assertEquals("RE_ENTRY_REQUIRED", read(asks).get("reason").asText());
    }

    private HttpResponse<String> remove(String path, String was) throws Exception {
        return json("DELETE", path, "{\"was\":" + was + "}");
    }

    @Test
    void aFieldChangedElsewhereMeanwhileIsNotRemoved() throws Exception {
        String id = note("Plan");
        JsonNode text = addField(id, "text", "Room", "one", "");
        JsonNode hidden = addField(id, "hidden", "PIN", null, "1111");
        String textPath = "/api/entries/" + id + "/fields/" + text.get("id").asText();
        String hiddenPath = "/api/entries/" + id + "/fields/" + hidden.get("id").asText();
        assertEquals(200, framed("PUT", textPath, edit("text", "Room", "two", null), "").statusCode());
        JsonNode now = read(framed("PUT", hiddenPath, edit("hidden", "PIN", null, null), "2222"));

        assertChanged(remove(textPath, state(text)), "Plan");
        assertChanged(remove(hiddenPath, state(hidden)), "Plan");
        assertEquals("2222", value(hiddenPath));
        assertEquals(415, send("DELETE", hiddenPath, "text/plain", "x".getBytes(UTF_8)).statusCode());
        assertEquals(400, json("DELETE", hiddenPath, "{\"evil\":1}").statusCode());
        for (String type : new String[]{"application/json", "text/plain"}) { // a body is announced, but nothing comes
            HttpRequest empty = HttpRequest.newBuilder(URI.create(base + hiddenPath)).header("Authorization", "Bearer " + token)
                    .header("Content-Type", type).method("DELETE", HttpRequest.BodyPublishers.ofInputStream(
                            java.io.InputStream::nullInputStream)).build();
            assertEquals(type.equals("text/plain") ? 415 : 400,
                    client.send(empty, HttpResponse.BodyHandlers.ofString()).statusCode(), type);
        }
        assertEquals(now.get("rev"), read(get("/api/entries/" + id)).get("rev"), "nothing was written");

        // the state it has: also with a body of unknown length
        HttpRequest chunked = HttpRequest.newBuilder(URI.create(base + hiddenPath)).header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json").method("DELETE", HttpRequest.BodyPublishers.ofInputStream(() ->
                        new java.io.ByteArrayInputStream(("{\"was\":" + state(hidden) + "}").getBytes(UTF_8)))).build();
        assertChanged(client.send(chunked, HttpResponse.BodyHandlers.ofString()), "Plan");
        assertEquals(200, remove(hiddenPath, state(field(now, "PIN"))).statusCode());
        HttpResponse<String> again = remove(hiddenPath, state(field(now, "PIN")));
        assertEquals(200, again.statusCode(), "removed already: a repeated request");
        assertEquals(now.get("rev").asLong() + 1, read(again).get("rev").asLong(), "nothing was written");
        assertEquals(404, send("DELETE", hiddenPath, null, null).statusCode(), "without was, as before");
        assertEquals(404, remove("/api/entries/" + java.util.UUID.randomUUID() + "/fields/" + hidden.get("id").asText(),
                state(hidden)).statusCode(), "no such entry");
        assertEquals(200, send("DELETE", textPath, null, null).statusCode(), "without was, as before");

        assertEquals(200, send("POST", "/api/entries/" + id + "/trash", null, null).statusCode());
        assertEquals("ENTRY_IN_TRASH", read(remove(textPath, state(text))).get("reason").asText(), "also if it is gone already");
    }

    @Test
    void anOrderSetElsewhereMeanwhileIsNotUndone() throws Exception {
        String id = note("Plan");
        String path = "/api/entries/" + id + "/fields";
        String a = addField(id, "text", "a", "1", "").get("id").asText();
        String b = addField(id, "text", "b", "2", "").get("id").asText();
        String c = addField(id, "text", "c", "3", "").get("id").asText();
        String began = order(a, b, c);
        String bac = "{\"order\":" + order(b, a, c) + ",\"was\":" + began + "}";
        assertEquals(200, json("PUT", path, bac).statusCode());
        assertEquals(200, json("PUT", path, bac).statusCode(), "the same again");
        assertChanged(json("PUT", path, "{\"order\":" + order(a, c, b) + ",\"was\":" + began + "}"), "Plan");
        JsonNode now = read(get("/api/entries/" + id));
        assertEquals("b", now.get("fields").get(0).get("label").asText());
        assertEquals(5, now.get("rev").asLong(), "nothing was written");

        // a field added or removed meanwhile: the same answer, not one about a wrong order
        String d = addField(id, "text", "d", "4", "").get("id").asText();
        assertChanged(json("PUT", path, "{\"order\":" + order(a, b, c) + ",\"was\":" + order(b, a, c) + "}"), "Plan");
        assertEquals(200, json("PUT", path, "{\"order\":" + order(d, c, b, a) + "}").statusCode(), "without was, as before");
        assertEquals(400, json("PUT", path, "{\"order\":" + order(a, b) + "}").statusCode());
    }

    private static String order(String... ids) {
        return "[\"" + String.join("\",\"", ids) + "\"]";
    }

    private static final String LOGIN_FIELDS = "\"fields\":[{\"kind\":\"text\",\"label\":\"Customer\",\"role\":\"\","
            + "\"value\":\"4711\"},{\"kind\":\"hidden\",\"label\":\"PIN\",\"role\":\"\"},"
            + "{\"kind\":\"totp\",\"label\":\"Code\",\"role\":\"\"},{\"kind\":\"date\",\"label\":\"Since\","
            + "\"role\":\"\",\"value\":\"2021-05\"}]";

    private static String login(String policy) {
        return "{\"title\":\"Example\",\"username\":\"me\",\"urls\":[\"https://example.com\",\"https://m.example.com\"],"
                + "\"notes\":\"n\",\"tags\":[\"work\"],\"favorite\":true,\"expires\":\"2030-01\",\"reprompt\":false,"
                + "\"policy\":" + policy + "," + LOGIN_FIELDS + "}";
    }

    @Test
    void aLoginIsCreatedWithItsFieldsTagsFavouriteAndExpiryInOneRequest() throws Exception {
        HttpResponse<String> generated = framed("POST", "/api/entries/login", login("{\"length\":24,\"classes\":\"luds\"}"),
                "", "8642", KEY);
        assertEquals(201, generated.statusCode(), generated.body());
        JsonNode entry = read(generated);
        assertEquals("GENERATED", entry.get("kind").asText());
        assertEquals("Example", entry.get("site").asText());
        assertEquals("https://example.com", entry.get("url").asText());
        assertEquals("me", entry.get("username").asText());
        assertEquals(24, entry.get("policy").get("length").asInt());
        assertEquals("login", entry.get("entryKind").asText());
        assertFalse(generated.body().contains("\"8642\""), generated.body());
        assertFalse(generated.body().contains(KEY), generated.body());
        String id = entry.get("id").asText();

        JsonNode details = read(get("/api/entries/" + id));
        assertEquals(java.util.List.of("work"), JSON.convertValue(details.get("tags"), java.util.List.class));
        assertTrue(details.get("favorite").asBoolean());
        assertEquals("2030-01", details.get("expires").asText());
        assertEquals(2, details.get("urls").size());
        assertEquals(4, details.get("fields").size());
        assertEquals("4711", field(details, "Customer").get("value").asText());
        assertEquals("2021-05", field(details, "Since").get("value").asText());
        assertTrue(field(details, "PIN").get("value").isNull());
        HttpResponse<String> pin = send("POST", "/api/entries/" + id + "/fields/" + field(details, "PIN").get("id").asText()
                + "/value", null, null);
        assertEquals("8642", pin.body());

        HttpResponse<String> saved = framed("POST", "/api/entries/login", login("null"), "t7#Kq9!zR2@mW4", "8642", KEY);
        assertEquals(201, saved.statusCode(), saved.body());
        JsonNode stored = read(saved);
        assertEquals("STORED", stored.get("kind").asText());
        assertFalse(saved.body().contains("t7#Kq9!zR2@mW4"), "the password is never echoed");
        assertEquals("t7#Kq9!zR2@mW4", send("POST", "/api/entries/" + stored.get("id").asText() + "/password", null, null)
                .body());
    }

    @Test
    void aMalformedOrRefusedLoginWritesNothing() throws Exception {
        String plain = "{\"title\":\"Plain\",\"policy\":null}";
        String policy = "{\"length\":24,\"classes\":\"luds\"}";
        String generated = login(policy);
        // one secret too few, one too many, no password field, a password and a policy together
        assertEquals(400, framed("POST", "/api/entries/login", generated, "", "8642").statusCode());
        assertEquals(400, framed("POST", "/api/entries/login", generated, "", "8642", KEY, "extra").statusCode());
        assertEquals(400, framed("POST", "/api/entries/login", plain).statusCode());
        HttpResponse<String> both = framed("POST", "/api/entries/login", generated, "a password", "8642", KEY);
        assertEquals(400, both.statusCode());
        assertTrue(both.body().contains("Malformed request"), both.body());
        // a truncated frame, JSON instead of a frame
        byte[] truncated = frame(plain, "secret");
        assertEquals(400, send("POST", "/api/entries/login", "application/octet-stream",
                java.util.Arrays.copyOf(truncated, truncated.length - 2)).statusCode());
        assertEquals(415, json("POST", "/api/entries/login", plain).statusCode());
        // refused by the vault: an empty saved password, an invalid TOTP key, an unknown JSON property, no title
        HttpResponse<String> empty = framed("POST", "/api/entries/login", plain, "");
        assertEquals(400, empty.statusCode());
        assertTrue(empty.body().contains("The password must not be empty"), empty.body());
        HttpResponse<String> badKey = framed("POST", "/api/entries/login", login("null"), "pw-not-echoed", "8642", "ABC");
        assertEquals(400, badKey.statusCode());
        assertFalse(badKey.body().contains("pw-not-echoed") || badKey.body().contains("8642"), badKey.body());
        assertEquals(400, framed("POST", "/api/entries/login", "{\"title\":\"x\",\"evil\":1}", "pw").statusCode());
        assertEquals(400, framed("POST", "/api/entries/login", "{\"title\":\" \"}", "pw").statusCode());
        assertEquals("[]", get("/api/entries").body(), "nothing was written");
    }

    @Test
    void fieldsAreAddedChangedReorderedAndRemoved() throws Exception {
        JsonNode card = createCard();
        String id = card.get("id").asText();
        String base = "/api/entries/" + id + "/fields";

        HttpResponse<String> added = framed("POST", base, "{\"kind\":\"date\",\"label\":\"Expiry\",\"role\":\"card.expiry\","
                + "\"value\":\"2029-03\"}", "");
        assertEquals(201, added.statusCode(), added.body());
        assertEquals(4, read(added).get("fields").size());

        String number = field(card, "Number").get("id").asText();
        HttpResponse<String> relabelled = framed("PUT", base + "/" + number, "{\"kind\":\"hidden\",\"label\":\"Card number\","
                + "\"role\":\"card.number\"}", "");
        assertEquals(200, relabelled.statusCode(), relabelled.body());
        assertEquals("4242", field(read(relabelled), "Card number").get("hint").asText(), "value kept");
        HttpResponse<String> changed = framed("PUT", base + "/" + number, "{\"kind\":\"hidden\",\"label\":\"Card number\","
                + "\"role\":\"card.number\"}", "5500 0000 0000 0004");
        assertEquals("0004", field(read(changed), "Card number").get("hint").asText());
        assertEquals("5500 0000 0000 0004", send("POST", base + "/" + number + "/value", null, null).body());
        // the whole number, not a part of it: ids and revisions are random and may contain "5500"
        assertFalse(changed.body().contains("5500 0000 0000 0004"));
        assertFalse(changed.body().contains("5500000000000004"));

        JsonNode fields = read(changed).get("fields");
        String order = "{\"order\":[\"" + fields.get(3).get("id").asText() + "\",\"" + fields.get(2).get("id").asText()
                + "\",\"" + fields.get(1).get("id").asText() + "\",\"" + fields.get(0).get("id").asText() + "\"]}";
        HttpResponse<String> reordered = json("PUT", base, order);
        assertEquals(200, reordered.statusCode(), reordered.body());
        assertEquals("Expiry", read(reordered).get("fields").get(0).get("label").asText());
        assertEquals(400, json("PUT", base, "{\"order\":[]}").statusCode());

        HttpResponse<String> removed = send("DELETE", base + "/" + number, null, null);
        assertEquals(200, removed.statusCode(), removed.body());
        assertEquals(3, read(removed).get("fields").size());
        assertEquals(404, send("DELETE", base + "/" + number, null, null).statusCode());
        assertEquals(400, framed("POST", base, "{\"kind\":\"date\",\"label\":\"Bad\",\"value\":\"2029-13\"}", "").statusCode());
        assertEquals(400, framed("POST", base, "{\"kind\":\"text\",\"label\":\"x\",\"value\":\"a\"}", "secret").statusCode(),
                "a text value never in the frame");
        assertEquals(400, framed("POST", base, "{\"kind\":\"passkey\",\"label\":\"x\"}", "").statusCode());
        assertEquals(404, framed("POST", "/api/entries/00000000-0000-4000-8000-000000000000/fields",
                "{\"kind\":\"text\",\"label\":\"x\",\"value\":\"a\"}", "").statusCode());

        send("POST", "/api/lock", null, null);
        assertEquals(423, framed("POST", base, "{\"kind\":\"text\",\"label\":\"x\",\"value\":\"a\"}", "").statusCode());
        assertEquals(423, get("/api/entries/" + id).statusCode());
    }

    @Test
    void aOneTimeCodeIsComputedInTheBackendAndItsSecretShownOnlyOnRequest() throws Exception {
        HttpResponse<String> login = json("POST", "/api/entries", "{\"site\":\"github\",\"url\":\"\",\"username\":\"octo\","
                + "\"notes\":\"\",\"policy\":{\"length\":20,\"classes\":\"luds\"}}");
        String id = read(login).get("id").asText();
        HttpResponse<String> added = framed("POST", "/api/entries/" + id + "/fields",
                "{\"kind\":\"totp\",\"label\":\"2FA\",\"role\":\"\"}", "otpauth://totp/GitHub:octo?secret=" + KEY + "&issuer=GitHub");
        assertEquals(201, added.statusCode(), added.body());
        assertFalse(added.body().contains(KEY));
        String field = read(added).get("fields").get(0).get("id").asText();
        String path = "/api/entries/" + id + "/fields/" + field;

        HttpResponse<String> code = get(path + "/code");
        assertEquals(200, code.statusCode(), code.body());
        JsonNode body = read(code);
        assertTrue(body.get("code").asText().matches("\\d{6}"), code.body());
        assertTrue(body.get("remaining").asInt() >= 1 && body.get("remaining").asInt() <= 30);
        assertEquals(2, body.size(), "code and remaining only (11.3)");
        assertFalse(code.body().contains(KEY));
        assertEquals("no-store", code.headers().firstValue("Cache-Control").orElseThrow());
        assertFalse(get("/api/entries").body().contains(KEY));
        assertFalse(get("/api/entries/" + id).body().contains(KEY));

        HttpResponse<String> secret = send("POST", path + "/value", null, null);
        assertEquals("otpauth://totp/GitHub%3Aocto?secret=" + KEY + "&issuer=GitHub&algorithm=SHA1&digits=6&period=30",
                secret.body(), "show secret: the stored, normalised URI");

        HttpResponse<String> refused = framed("POST", "/api/entries/" + id + "/fields",
                "{\"kind\":\"totp\",\"label\":\"x\",\"role\":\"\"}", "otpauth://hotp/x?secret=" + KEY);
        assertEquals(400, refused.statusCode());
        assertTrue(read(refused).get("error").asText().startsWith("Counter-based codes"), refused.body());
        assertFalse(refused.body().contains(KEY));
        String plainField = read(framed("POST", "/api/entries/" + id + "/fields", "{\"kind\":\"text\",\"label\":\"t\","
                + "\"value\":\"v\"}", "")).get("fields").get(1).get("id").asText();
        assertEquals(400, get("/api/entries/" + id + "/fields/" + plainField + "/code").statusCode());
        assertEquals(405, send("POST", path + "/code", null, null).statusCode());
    }

    @Test
    void askingForACodeDoesNotKeepTheVaultUnlocked() throws Exception {
        HttpResponse<String> created = framed("POST", "/api/entries/kinds", "{\"kind\":\"other\",\"title\":\"Codes\","
                + "\"fields\":[{\"kind\":\"totp\",\"label\":\"Code\",\"role\":\"\"}]}", KEY);
        assertEquals(201, created.statusCode(), created.body());
        String path = "/api/entries/" + read(created).get("id").asText() + "/fields/"
                + read(created).get("fields").get(0).get("id").asText() + "/code";
        for (int i = 0; i < 4; i++) { // twice the idle time in all, a code every second
            nanos.addAndGet(TimeUnit.MILLISECONDS.toNanos(1_000));
            HttpResponse<String> code = get(path);
            if (i < 2) {
                assertEquals(200, code.statusCode(), code.body());
            }
            server.lockIfIdle();
        }
        assertEquals(VaultService.State.LOCKED, vaults.state(), "an open code view does not keep the vault unlocked");
        assertEquals(423, get(path).statusCode());
        assertFalse(ApiHandler.passive("GET", "/api/entries/" + read(created).get("id").asText()), "other requests count");
        assertFalse(ApiHandler.passive("POST", path));
        assertTrue(ApiHandler.passive("GET", "/api/state"));
    }

    @Test
    void theCardNumberHintCanBeTurnedOffAndOnAgain() throws Exception {
        String id = createCard().get("id").asText();
        assertTrue(read(get("/api/settings")).get("cardNumberHint").asBoolean(), "on by default");
        HttpResponse<String> off = json("PUT", "/api/settings/card-number-hint", "{\"enabled\":false}");
        assertEquals(200, off.statusCode(), off.body());
        assertFalse(read(off).get("cardNumberHint").asBoolean());
        assertEquals(1, read(off).get("changed").asInt());
        assertEquals(0, read(off).get("skipped").size());
        assertEquals("", field(read(get("/api/entries/" + id)), "Number").get("hint").asText());
        assertFalse(read(get("/api/settings")).get("cardNumberHint").asBoolean());
        HttpResponse<String> on = json("PUT", "/api/settings/card-number-hint", "{\"enabled\":true}");
        assertEquals("4242", field(read(get("/api/entries/" + id)), "Number").get("hint").asText());
        assertTrue(read(on).get("cardNumberHint").asBoolean());
        assertEquals(400, json("PUT", "/api/settings/card-number-hint", "{}").statusCode());
    }

    @Test
    void thePasswordReportNamesEntriesNeverPasswords() throws Exception {
        vaults.addStored(new app.hatchlock.vault.EntryDraft("Shop", "", "ann", ""), "Summer2024!".toCharArray());
        vaults.addStored(new app.hatchlock.vault.EntryDraft("Forum", "", "", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray());
        vaults.addStored(new app.hatchlock.vault.EntryDraft("News", "", "", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray());
        HttpResponse<String> response = get("/api/health");
        assertEquals(200, response.statusCode(), response.body());
        JsonNode health = read(response);
        assertEquals(3, health.get("checked").asInt());
        JsonNode first = health.get("issues").get(0);
        assertEquals("Shop", first.get("title").asText());
        assertTrue(first.get("weak").asBoolean());
        assertEquals(0, first.get("reuseGroup").asInt());
        assertEquals(1, health.get("issues").get(1).get("reuseGroup").asInt());
        assertEquals(2, health.get("issues").get(2).get("reuseCount").asInt());
        assertFalse(response.body().contains("Summer") || response.body().contains("t7#Kq9"), response.body());
    }

    @Test
    void thePasswordReportListsPossibleDuplicatesWithoutAPassword() throws Exception {
        java.util.UUID first = vaults.addStored(new app.hatchlock.vault.EntryDraft("GitHub", "https://github.com", "ann", ""),
                "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
        java.util.UUID second = vaults.addStored(
                new app.hatchlock.vault.EntryDraft("github.com", "https://www.github.com/login", "Ann", ""),
                "t7#Kq9!zR2@mW4$xLp".toCharArray()).id();
        vaults.addStored(new app.hatchlock.vault.EntryDraft("GitHub", "", "bob", ""), "Vb8$qN3!xZ6@pL1#".toCharArray());
        HttpResponse<String> response = get("/api/health");
        assertEquals(200, response.statusCode(), response.body());
        JsonNode duplicates = read(response).get("duplicates");
        assertEquals(1, duplicates.size(), response.body());
        JsonNode group = duplicates.get(0);
        assertTrue(group.get("samePassword").asBoolean());
        assertEquals(java.util.Set.of(first.toString(), second.toString()), java.util.Set.of(
                group.get("entries").get(0).get("id").asText(), group.get("entries").get(1).get("id").asText()));
        JsonNode entry = group.get("entries").get(0);
        assertEquals("STORED", entry.get("kind").asText());
        assertTrue(entry.has("updated") && entry.has("url") && entry.has("title") && entry.has("username"));
        assertFalse(response.body().contains("t7#Kq9") || response.body().contains("Vb8$"), response.body());
        assertFalse(entry.has("password") || entry.has("hash") || group.has("hash"), response.body());

        assertEquals(200, send("POST", "/api/entries/" + second + "/trash", null, null).statusCode());
        assertEquals(0, read(get("/api/health")).get("duplicates").size(), "the trash never counts");
    }

    @Test
    void aTagIsRenamedOnEveryEntry() throws Exception {
        String id = createCard().get("id").asText();
        HttpResponse<String> renamed = json("POST", "/api/tags/rename", "{\"from\":\"BANK\",\"to\":\" finance \"}");
        assertEquals(200, renamed.statusCode(), renamed.body());
        assertEquals("finance", read(renamed).get("tag").asText());
        assertEquals(1, read(renamed).get("changed").asInt());
        assertEquals(0, read(renamed).get("skipped").size());
        assertEquals("finance", read(get("/api/entries/" + id)).get("tags").get(0).asText());
        assertEquals(400, json("POST", "/api/tags/rename", "{\"from\":\"finance\",\"to\":\"a,b\"}").statusCode());
        assertEquals(400, json("POST", "/api/tags/rename", "{\"from\":\"finance\"}").statusCode());
    }

    @Test
    void theListCarriesTheDetailsWithoutAHiddenValue() throws Exception {
        createCard();
        JsonNode listed = read(get("/api/entries")).get(0);
        JsonNode details = listed.get("details");
        assertEquals("card", details.get("kind").asText());
        assertEquals("bank", details.get("tags").get(0).asText());
        assertTrue(details.get("favorite").asBoolean());
        assertEquals("2029-03", details.get("expires").asText());
        assertEquals("4242", field(details, "Number").get("hint").asText());
        assertTrue(field(details, "Number").get("value").isNull());
        assertEquals("Jane", field(details, "Holder").get("value").asText());
        for (String duplicate : java.util.List.of("id", "title", "username", "notes", "created", "updated")) {
            assertFalse(details.has(duplicate), "the entry of the list has " + duplicate + " already");
        }
        assertEquals("Visa", listed.get("site").asText());
    }

    @Test
    void theListNeverCarriesATotpKeyANoteBodyOrASecretId() throws Exception {
        HttpResponse<String> created = framed("POST", "/api/entries/kinds",
                "{\"kind\":\"note\",\"title\":\"Diary\",\"urls\":[],\"notes\":\"\",\"tags\":[],\"favorite\":false,"
                        + "\"expires\":null,\"fields\":[{\"kind\":\"hidden\",\"label\":\"Body\",\"role\":\"note.body\"},"
                        + "{\"kind\":\"totp\",\"label\":\"2FA\",\"role\":\"\"}]}",
                "dear diary, the secret body", KEY);
        assertEquals(201, created.statusCode(), created.body());
        String list = get("/api/entries").body();
        assertFalse(list.contains("dear diary"), list);
        assertFalse(list.contains(KEY), list);
        assertFalse(list.contains("\"secret"), "no secret ids: " + list);
        JsonNode details = read(get("/api/entries")).get(0).get("details");
        for (JsonNode field : details.get("fields")) {
            assertTrue(field.get("value").isNull(), field.toString());
            java.util.Set<String> names = new java.util.HashSet<>();
            field.fieldNames().forEachRemaining(names::add);
            assertEquals(java.util.Set.of("id", "kind", "label", "role", "value", "hint", "known"), names, field.toString());
        }
    }

    @Test
    void theListIsRefusedBeforeItIsBuiltWhenTheHeapIsShort() throws Exception {
        createCard();
        app.hatchlock.vault.HeapCheck.setForTest(() -> 80, () -> 100);
        try {
            HttpResponse<String> list = get("/api/entries");
            assertEquals(409, list.statusCode());
            assertEquals("MEMORY_LOW", read(list).get("reason").asText());
        } finally {
            app.hatchlock.vault.HeapCheck.resetForTest();
        }
        assertEquals(200, get("/api/entries").statusCode());
    }

    @Test
    void anEntryMovesToTheTrashIsListedThereAndComesBackOrIsDeletedForGood() throws Exception {
        String id = createCard().get("id").asText();
        HttpResponse<String> trashed = send("POST", "/api/entries/" + id + "/trash", null, null);
        assertEquals(200, trashed.statusCode(), trashed.body());
        assertFalse(read(trashed).get("details").get("trashed").isNull());
        assertEquals(0, read(get("/api/entries")).size());
        JsonNode trash = read(get("/api/trash"));
        assertEquals(1, trash.size());
        assertEquals(id, trash.get(0).get("id").asText());
        assertEquals(409, send("POST", "/api/entries/" + id + "/trash", null, null).statusCode(), "in the trash already");

        HttpResponse<String> restored = send("POST", "/api/entries/" + id + "/restore", null, null);
        assertEquals(200, restored.statusCode(), restored.body());
        assertTrue(read(restored).get("details").get("trashed").isNull());
        assertEquals(1, read(get("/api/entries")).size());
        assertEquals(0, read(get("/api/trash")).size());
        assertEquals(409, send("POST", "/api/entries/" + id + "/restore", null, null).statusCode(), "not in the trash");

        assertEquals(200, send("POST", "/api/entries/" + id + "/trash", null, null).statusCode());
        assertEquals(204, send("DELETE", "/api/entries/" + id, null, null).statusCode());
        assertEquals(0, read(get("/api/trash")).size());
        assertEquals(404, send("POST", "/api/entries/" + id + "/restore", null, null).statusCode());
        assertEquals(405, send("GET", "/api/entries/" + id + "/trash", null, null).statusCode());
    }
}
