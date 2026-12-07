package app.hatchlock.vault;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The plaintext of the state record: everything the vault remembers besides its entries and
 * slots, as one JSON object, sealed under the record key with aad {@code "vault-state"} and covered
 * by the manifest (docs/vault-format-7.md, section 16; docs/vault-format-6.md, section 11). Keys:
 * <pre>
 *   migratedFrom      integer   the format the vault had before it was updated to 6 (2..5); absent for a vault created as 6 or 7
 *   migratedAt        string    when that update ran (instant, UTC)
 *   recoveryCode      object    {"requiredSince": instant}: the mandatory recovery code is due (since the update)
 *   preUpdateBackups  array     [{"file": string, "fromFormat": integer, "created": instant}]: copies saved before an update
 *   rotation          object    {"since": instant, "entries": [entry id, ...]}: open rotation list of a re-key
 *   formatUpdates     array     [{"from": integer, "to": integer, "at": instant}]: updates of the format since 6 (format 7)
 *   cardNumberHint    boolean   the vault setting for the card number hint; absent means true (format 7)
 * </pre>
 * Every key is optional. Keys this version does not know (written by a later version of the
 * same format) are kept unchanged when the record is rewritten, with their position and the literal
 * text of their numbers (section 16, rule 3 of 19): the record is held as a {@link JsonValue},
 * which keeps both. A known key with a value of the wrong type is a damaged record. Instances are
 * immutable.
 * <p>
 * {@link #parse} reads by the rules of format 7 (8.1: strict JSON, undefined values at most 32
 * deep, number literals of at most 100 characters; instants of 8.2). {@link #parseFormat6} reads a
 * format 6 record by the rules of format 6; such a record is never written back: the update to
 * format 7 parses its bytes again with {@link #parse}, so that a record that format 7 cannot keep
 * refuses the update instead of losing anything.
 */
final class VaultState {

    static final byte[] AAD = "vault-state".getBytes(US_ASCII);

    static final String MIGRATED_FROM = "migratedFrom";
    static final String MIGRATED_AT = "migratedAt";
    static final String RECOVERY_CODE = "recoveryCode";
    static final String PRE_UPDATE_BACKUPS = "preUpdateBackups";
    static final String ROTATION = "rotation";
    static final String FORMAT_UPDATES = "formatUpdates";
    static final String CARD_NUMBER_HINT = "cardNumberHint";
    private static final Set<String> KNOWN = Set.of(MIGRATED_FROM, MIGRATED_AT, RECOVERY_CODE, PRE_UPDATE_BACKUPS,
            ROTATION, FORMAT_UPDATES, CARD_NUMBER_HINT);
    /** the keys of format 6; a format 6 record may hold the two others as keys of a later version of format 6 */
    private static final Set<String> KNOWN_6 = Set.of(MIGRATED_FROM, MIGRATED_AT, RECOVERY_CODE, PRE_UPDATE_BACKUPS,
            ROTATION);

    /** root (1), preUpdateBackups (2), an item (3), an undefined value in it (4) with 31 more levels */
    private static final int MAX_PARSE_DEPTH = 3 + EntryV2Codec.MAX_EXT_DEPTH;
    private static final long MAX_FORMAT = Integer.MAX_VALUE;

    /** Format 6 reading only (docs/vault-format-6.md, section 11). */
    private static final ObjectMapper MAPPER_6 = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
            .enable(DeserializationFeature.USE_BIG_INTEGER_FOR_INTS)
            .disable(JsonParser.Feature.ALLOW_COMMENTS)
            .build();

    /** A copy of the vault saved before an update of its format. */
    record Backup(String file, int fromFormat, Instant created) {
    }

    /** An update of the format (format 7, section 16). */
    record FormatChange(int from, int to, Instant at) {
    }

    private final JsonValue.Obj json;

    private VaultState(JsonValue.Obj json) {
        this.json = json;
    }

    static VaultState empty() {
        return new VaultState(JsonValue.Obj.EMPTY);
    }

    /**
     * Reads a state record of format 7.
     *
     * @throws IllegalArgumentException if it breaks a rule of 8.1 or 16
     */
    static VaultState parse(byte[] utf8) {
        VaultState state = new VaultState(JsonValue.parse(utf8, MAX_PARSE_DEPTH));
        state.validate();
        return state;
    }

    /**
     * Reads a state record of format 6 by its rules (Jackson, as format 6 did). Unknown keys whose
     * values format 7 cannot hold (a number literal of more than 100 characters, deeper nesting)
     * are not kept in memory; this is harmless, as the record is never written back from here.
     *
     * @throws IllegalArgumentException if it is not a JSON object, has a duplicate key, or a known
     *                                  key of format 6 has a value of the wrong type
     */
    static VaultState parseFormat6(byte[] utf8) {
        JsonNode node;
        try {
            node = MAPPER_6.readTree(utf8);
        } catch (IOException e) {
            throw new IllegalArgumentException("The vault state is not valid JSON", e);
        }
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("The vault state is not a JSON object");
        }
        validate6(node);
        JsonValue.Obj json;
        try {
            json = JsonValue.parse(utf8, 1000);
        } catch (IllegalArgumentException e) {
            List<JsonValue.Member> known = new ArrayList<>();
            for (Iterator<Map.Entry<String, JsonNode>> fields = node.fields(); fields.hasNext(); ) {
                Map.Entry<String, JsonNode> field = fields.next();
                if (KNOWN_6.contains(field.getKey())) {
                    known.add(new JsonValue.Member(field.getKey(), fromJackson(field.getValue())));
                }
            }
            json = new JsonValue.Obj(known);
        }
        return new VaultState(json);
    }

    private static JsonValue fromJackson(JsonNode node) {
        if (node.isObject()) {
            List<JsonValue.Member> members = new ArrayList<>();
            node.fields().forEachRemaining(field -> members.add(new JsonValue.Member(field.getKey(),
                    fromJackson(field.getValue()))));
            return new JsonValue.Obj(members);
        }
        if (node.isArray()) {
            List<JsonValue> items = new ArrayList<>();
            node.forEach(item -> items.add(fromJackson(item)));
            return new JsonValue.Arr(items);
        }
        if (node.isTextual()) {
            return new JsonValue.Str(node.textValue());
        }
        if (node.isBoolean()) {
            return JsonValue.Bool.of(node.booleanValue());
        }
        if (node.isNumber()) {
            return new JsonValue.Num(node.asText());
        }
        return JsonValue.Null.NULL;
    }

    /** The canonical form (8.4): known keys where they were set, unknown ones where they were read. */
    byte[] encode() {
        return json.canonical();
    }

    // ---- format 7 rules ----

    private void validate() {
        for (JsonValue.Member member : json.members()) {
            JsonValue value = member.value();
            switch (member.key()) {
                case MIGRATED_FROM -> Format7Json.integer(value, 2, 5, MIGRATED_FROM);
                case MIGRATED_AT -> Format7Json.instant(value, MIGRATED_AT);
                case RECOVERY_CODE -> {
                    JsonValue.Obj object = object(value, RECOVERY_CODE);
                    optionalInstant(object, "requiredSince");
                }
                case PRE_UPDATE_BACKUPS -> {
                    for (JsonValue item : array(value, PRE_UPDATE_BACKUPS)) {
                        JsonValue.Obj backup = object(item, "an item of " + PRE_UPDATE_BACKUPS);
                        Format7Json.string(required(backup, "file"), "file");
                        Format7Json.integer(required(backup, "fromFormat"), 0, MAX_FORMAT, "fromFormat");
                        Format7Json.instant(required(backup, "created"), "created");
                        undefinedMembers(backup, Set.of("file", "fromFormat", "created"));
                    }
                }
                case ROTATION -> {
                    JsonValue.Obj rotation = object(value, ROTATION);
                    optionalInstant(rotation, "since");
                    for (JsonValue id : array(required(rotation, "entries"), "the rotation list")) {
                        if (!Format7Json.canonicalId(Format7Json.string(id, "an entry id"))) {
                            throw new IllegalArgumentException("Invalid entry id in the rotation list");
                        }
                    }
                }
                case FORMAT_UPDATES -> {
                    for (JsonValue item : array(value, FORMAT_UPDATES)) {
                        JsonValue.Obj update = object(item, "an item of " + FORMAT_UPDATES);
                        long from = Format7Json.integer(required(update, "from"), 2, MAX_FORMAT, "from");
                        long to = Format7Json.integer(required(update, "to"), 2, MAX_FORMAT, "to");
                        if (from >= to) {
                            throw new IllegalArgumentException("A format update must go to a later format");
                        }
                        Format7Json.instant(required(update, "at"), "at");
                        undefinedMembers(update, Set.of("from", "to", "at"));
                    }
                }
                case CARD_NUMBER_HINT -> Format7Json.bool(value, CARD_NUMBER_HINT);
                default -> Format7Json.undefined(value, "The state key " + member.key());
            }
        }
    }

    private static void undefinedMembers(JsonValue.Obj item, Set<String> known) {
        for (JsonValue.Member member : item.members()) {
            if (!known.contains(member.key())) {
                Format7Json.undefined(member.value(), "a key of an item");
            }
        }
    }

    private static JsonValue required(JsonValue.Obj object, String key) {
        JsonValue value = object.get(key);
        if (value == null) {
            throw new IllegalArgumentException("Missing " + key);
        }
        return value;
    }

    private static JsonValue.Obj object(JsonValue value, String what) {
        if (!(value instanceof JsonValue.Obj object)) {
            throw new IllegalArgumentException("Invalid " + what);
        }
        return object;
    }

    private static List<JsonValue> array(JsonValue value, String what) {
        if (!(value instanceof JsonValue.Arr(List<JsonValue> items))) {
            throw new IllegalArgumentException("Invalid " + what);
        }
        return items;
    }

    private static Optional<Instant> optionalInstant(JsonValue.Obj object, String key) {
        JsonValue value = object.get(key);
        return value == null ? Optional.empty() : Optional.of(Format7Json.instant(value, key));
    }

    // ---- format 6 rules (as format 6 read them) ----

    private static void validate6(JsonNode json) {
        if (json.has(MIGRATED_FROM)) {
            JsonNode from = json.get(MIGRATED_FROM);
            if (!from.isIntegralNumber() || !from.canConvertToInt() || from.intValue() < 2 || from.intValue() > 5) {
                throw new IllegalArgumentException("Invalid " + MIGRATED_FROM);
            }
        }
        instant6(json, MIGRATED_AT);
        if (json.has(RECOVERY_CODE)) {
            instant6(object6(json, RECOVERY_CODE), "requiredSince");
        }
        JsonNode backups = json.get(PRE_UPDATE_BACKUPS);
        if (backups != null) {
            if (!backups.isArray()) {
                throw new IllegalArgumentException("Invalid " + PRE_UPDATE_BACKUPS);
            }
            for (JsonNode backup : backups) {
                JsonNode file = backup.get("file");
                JsonNode from = backup.get("fromFormat");
                if (!backup.isObject() || file == null || !file.isTextual() || from == null || !from.isIntegralNumber()
                        || !from.canConvertToInt() || instant6(backup, "created").isEmpty()) {
                    throw new IllegalArgumentException("Invalid entry of " + PRE_UPDATE_BACKUPS);
                }
            }
        }
        if (json.has(ROTATION)) {
            JsonNode rotation = object6(json, ROTATION);
            instant6(rotation, "since");
            JsonNode entries = rotation.get("entries");
            if (entries == null || !entries.isArray()) {
                throw new IllegalArgumentException("Invalid rotation list");
            }
            for (JsonNode id : entries) {
                if (!id.isTextual() || !UUID.fromString(id.textValue()).toString().equals(id.textValue())) {
                    throw new IllegalArgumentException("Invalid entry id in the rotation list");
                }
            }
        }
    }

    private static JsonNode object6(JsonNode parent, String key) {
        JsonNode node = parent.get(key);
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("Invalid " + key);
        }
        return node;
    }

    private static Optional<Instant> instant6(JsonNode parent, String key) {
        JsonNode node = parent.get(key);
        if (node == null) {
            return Optional.empty();
        }
        if (!node.isTextual()) {
            throw new IllegalArgumentException("Invalid " + key);
        }
        try {
            return Optional.of(Instant.parse(node.textValue()));
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("Invalid " + key, e);
        }
    }

    // ---- reading (on a record that was validated by either rule set) ----

    private static Optional<Instant> instantOf(JsonValue.Obj object, String key) {
        return object.get(key) instanceof JsonValue.Str(String text) ? Optional.of(Instant.parse(text)) : Optional.empty();
    }

    Optional<Integer> migratedFrom() {
        return json.get(MIGRATED_FROM) instanceof JsonValue.Num(String literal)
                ? Optional.of(new java.math.BigDecimal(literal).intValueExact()) : Optional.empty();
    }

    Optional<Instant> migratedAt() {
        return instantOf(json, MIGRATED_AT);
    }

    /** Since when the mandatory recovery code is due; empty if it is not (phase 2 of the concept). */
    Optional<Instant> recoveryCodeRequiredSince() {
        return json.get(RECOVERY_CODE) instanceof JsonValue.Obj code ? instantOf(code, "requiredSince") : Optional.empty();
    }

    List<Backup> preUpdateBackups() {
        List<Backup> backups = new ArrayList<>();
        if (json.get(PRE_UPDATE_BACKUPS) instanceof JsonValue.Arr(List<JsonValue> items)) {
            for (JsonValue item : items) {
                JsonValue.Obj backup = (JsonValue.Obj) item;
                backups.add(new Backup(((JsonValue.Str) backup.get("file")).value(),
                        new java.math.BigDecimal(((JsonValue.Num) backup.get("fromFormat")).literal()).intValueExact(),
                        instantOf(backup, "created").orElseThrow()));
            }
        }
        return backups;
    }

    /** The updates of the format since format 6, oldest first (format 7). */
    List<FormatChange> formatUpdates() {
        List<FormatChange> updates = new ArrayList<>();
        if (json.get(FORMAT_UPDATES) instanceof JsonValue.Arr(List<JsonValue> items)) {
            for (JsonValue item : items) {
                JsonValue.Obj update = (JsonValue.Obj) item;
                updates.add(new FormatChange(Integer.parseInt(((JsonValue.Num) update.get("from")).literal()),
                        Integer.parseInt(((JsonValue.Num) update.get("to")).literal()),
                        instantOf(update, "at").orElseThrow()));
            }
        }
        return updates;
    }

    /** The card number hint setting (9.3.1): absent means true. */
    boolean cardNumberHint() {
        return !(json.get(CARD_NUMBER_HINT) instanceof JsonValue.Bool(boolean value)) || value;
    }

    // ---- writing ----

    /** This object with {@code key} set: in place if present, else appended. */
    private static JsonValue.Obj with(JsonValue.Obj object, String key, JsonValue value) {
        List<JsonValue.Member> members = new ArrayList<>();
        boolean replaced = false;
        for (JsonValue.Member member : object.members()) {
            if (member.key().equals(key)) {
                members.add(new JsonValue.Member(key, value));
                replaced = true;
            } else {
                members.add(member);
            }
        }
        if (!replaced) {
            members.add(new JsonValue.Member(key, value));
        }
        return new JsonValue.Obj(members);
    }

    private static JsonValue.Obj without(JsonValue.Obj object, String key) {
        return new JsonValue.Obj(object.members().stream().filter(member -> !member.key().equals(key)).toList());
    }

    /** {@code key}'s array with {@code item} appended (created if absent). */
    private JsonValue.Obj appended(JsonValue.Obj object, String key, JsonValue item) {
        List<JsonValue> items = new ArrayList<>();
        if (object.get(key) instanceof JsonValue.Arr(List<JsonValue> existing)) {
            items.addAll(existing);
        }
        items.add(item);
        return with(object, key, new JsonValue.Arr(items));
    }

    private static JsonValue.Obj object(String k1, JsonValue v1, String k2, JsonValue v2, String k3, JsonValue v3) {
        return new JsonValue.Obj(List.of(new JsonValue.Member(k1, v1), new JsonValue.Member(k2, v2),
                new JsonValue.Member(k3, v3)));
    }

    private static JsonValue.Obj backupItem(Backup backup) {
        return object("file", new JsonValue.Str(backup.file()), "fromFormat", JsonValue.Num.of(backup.fromFormat()),
                "created", new JsonValue.Str(backup.created().toString()));
    }

    /**
     * The state after an update from {@code fromFormat} to format 6: the update's time, the recovery
     * code due from then on, and the backup written before it (if any) appended to the list.
     */
    VaultState migrated(int fromFormat, Instant at, Backup backup) {
        JsonValue.Obj next = with(json, MIGRATED_FROM, JsonValue.Num.of(fromFormat));
        next = with(next, MIGRATED_AT, new JsonValue.Str(at.toString()));
        next = with(next, RECOVERY_CODE, requiredSince(at));
        if (backup != null) {
            next = appended(next, PRE_UPDATE_BACKUPS, backupItem(backup));
        }
        return new VaultState(next);
    }

    /**
     * The state after the update from format {@code from} to {@code to} (format 7, section 20, step 5):
     * every key kept, the backup appended to {@code preUpdateBackups} and the update to
     * {@code formatUpdates} (created if absent).
     */
    VaultState formatUpdated(int from, int to, Instant at, Backup backup) {
        JsonValue.Obj next = json;
        if (backup != null) {
            next = appended(next, PRE_UPDATE_BACKUPS, backupItem(backup));
        }
        next = appended(next, FORMAT_UPDATES, object("from", JsonValue.Num.of(from), "to", JsonValue.Num.of(to),
                "at", new JsonValue.Str(at.toString())));
        return new VaultState(next);
    }

    private static JsonValue.Obj requiredSince(Instant since) {
        return new JsonValue.Obj(List.of(new JsonValue.Member("requiredSince", new JsonValue.Str(since.toString()))));
    }

    /**
     * The state of a vault that has no recovery slot: the recovery code is due from {@code since}
     * on. Vaults created by the first builds of format 6, before recovery codes existed, have it;
     * new vaults are created with a recovery slot instead, and committing one removes the key
     * ({@link #recoveryCodeCommitted}).
     */
    VaultState recoveryCodeDue(Instant since) {
        return new VaultState(with(json, RECOVERY_CODE, requiredSince(since)));
    }

    /** The state with the card number hint setting (section 16), in place if present, else appended. */
    VaultState withCardNumberHint(boolean enabled) {
        return new VaultState(with(json, CARD_NUMBER_HINT, new JsonValue.Bool(enabled)));
    }

    /** The state once the recovery slot is written: the mandatory recovery code is no longer due. */
    VaultState recoveryCodeCommitted() {
        return new VaultState(without(json, RECOVERY_CODE));
    }

    /** The keys this version does not know, in their order; they are kept on every rewrite. */
    Set<String> unknownKeys() {
        Set<String> unknown = new LinkedHashSet<>();
        for (String name : json.keys()) {
            if (!KNOWN.contains(name)) {
                unknown.add(name);
            }
        }
        return unknown;
    }

    /** The JSON value of a key, for tests; null if absent. */
    JsonValue get(String key) {
        return json.get(key);
    }
}
