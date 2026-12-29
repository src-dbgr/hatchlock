package app.hatchlock.vault;


import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The plaintext of the state record: everything the vault remembers besides its entries and
 * slots, as one JSON object, sealed under the record key with aad {@code "vault-state"} and covered
 * by the manifest (docs/vault-format-7.md, section 16). Keys:
 * <pre>
 *   migratedFrom      integer   reserved (2..5): written by updates of earlier formats, never by this version
 *   migratedAt        string    reserved (instant, UTC)
 *   recoveryCode      object    reserved: {"requiredSince": instant}
 *   preUpdateBackups  array     reserved: [{"file": string, "fromFormat": integer, "created": instant}]
 *   rotation          object    {"since": instant, "entries": [entry id, ...]}: open rotation list of a re-key
 *   formatUpdates     array     reserved: [{"from": integer, "to": integer, "at": instant}]
 *   cardNumberHint    boolean   the vault setting for the card number hint; absent means true
 *   browserAccess     boolean   the vault setting "browser access" of the browser bridge; absent means true
 * </pre>
 * Every key is optional. The reserved keys were set by the updates of earlier formats, which this
 * version no longer does: they are checked for their type and kept as they are, never set. Keys this version does not know (written by a later version of the
 * same format) are kept unchanged when the record is rewritten, with their position and the literal
 * text of their numbers (section 16, rule 3 of 19): the record is held as a {@link JsonValue},
 * which keeps both. A known key with a value of the wrong type is a damaged record. Instances are
 * immutable.
 * <p>
 * {@link #parse} reads by the rules of 8.1 (strict JSON, undefined values at most 32 deep, number
 * literals of at most 100 characters; instants of 8.2).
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
    static final String BROWSER_ACCESS = "browserAccess";
    private static final Set<String> KNOWN = Set.of(MIGRATED_FROM, MIGRATED_AT, RECOVERY_CODE, PRE_UPDATE_BACKUPS,
            ROTATION, FORMAT_UPDATES, CARD_NUMBER_HINT, BROWSER_ACCESS);

    /** root (1), preUpdateBackups (2), an item (3), an undefined value in it (4) with 31 more levels */
    private static final int MAX_PARSE_DEPTH = 3 + EntryV2Codec.MAX_EXT_DEPTH;
    private static final long MAX_FORMAT = Integer.MAX_VALUE;

    private final JsonValue.Obj json;

    private VaultState(JsonValue.Obj json) {
        this.json = json;
    }

    static VaultState empty() {
        return new VaultState(JsonValue.Obj.EMPTY);
    }

    /**
     * Reads a state record.
     *
     * @throws IllegalArgumentException if it breaks a rule of 8.1 or 16
     */
    static VaultState parse(byte[] utf8) {
        VaultState state = new VaultState(JsonValue.parse(utf8, MAX_PARSE_DEPTH));
        state.validate();
        return state;
    }

    /** The canonical form (8.4): known keys where they were set, unknown ones where they were read. */
    byte[] encode() {
        return json.canonical();
    }

    /** The whole record, also the keys this class does not know. */
    JsonValue.Obj json() {
        return json;
    }

    // ---- rules ----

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
                case BROWSER_ACCESS -> Format7Json.bool(value, BROWSER_ACCESS);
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

    // ---- reading ----

    /** The card number hint setting (9.3.1): absent means true. */
    boolean cardNumberHint() {
        return !(json.get(CARD_NUMBER_HINT) instanceof JsonValue.Bool(boolean value)) || value;
    }

    /** The browser access setting of the bridge (section 16): absent means true. */
    boolean browserAccess() {
        return !(json.get(BROWSER_ACCESS) instanceof JsonValue.Bool(boolean value)) || value;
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

    /** The state with the card number hint setting (section 16), in place if present, else appended. */
    VaultState withCardNumberHint(boolean enabled) {
        return new VaultState(with(json, CARD_NUMBER_HINT, new JsonValue.Bool(enabled)));
    }

    /** The state with the browser access setting (section 16), in place if present, else appended. */
    VaultState withBrowserAccess(boolean enabled) {
        return new VaultState(with(json, BROWSER_ACCESS, new JsonValue.Bool(enabled)));
    }

    /**
     * The open re-key ({@code rotation}, section 16): when it was made, and the ids its {@code entries} names. This
     * version writes {@code entries} empty and derives the open list (see {@link SqliteVault#rotation}); ids that
     * a later writer put there count as open as well. Empty if there is none, or if it has no {@code since}.
     */
    Optional<Rotation> rotation() {
        if (!(json.get(ROTATION) instanceof JsonValue.Obj rotation)) {
            return Optional.empty();
        }
        Optional<Instant> since = optionalInstant(rotation, "since");
        if (since.isEmpty()) {
            return Optional.empty();
        }
        Set<String> ids = new LinkedHashSet<>();
        for (JsonValue id : array(required(rotation, "entries"), "the rotation list")) {
            ids.add(((JsonValue.Str) id).value());
        }
        return Optional.of(new Rotation(since.get(), Set.copyOf(ids)));
    }

    /** An open re-key: its time and the entry ids its list names explicitly (none from this version). */
    record Rotation(Instant since, Set<String> listed) {
    }

    /**
     * The state after a re-key at {@code since}: {@code rotation} set to {@code {"since": since, "entries": []}}, in
     * place if present (an earlier re-key's), else appended.
     */
    VaultState withRotation(Instant since) {
        return new VaultState(with(json, ROTATION, new JsonValue.Obj(List.of(
                new JsonValue.Member("since", new JsonValue.Str(since.toString())),
                new JsonValue.Member("entries", new JsonValue.Arr(List.of()))))));
    }

    /** The state without {@code rotation} (the forget step of a re-key); every other key as it was. */
    VaultState withoutRotation() {
        List<JsonValue.Member> members = new ArrayList<>();
        for (JsonValue.Member member : json.members()) {
            if (!member.key().equals(ROTATION)) {
                members.add(member);
            }
        }
        return new VaultState(new JsonValue.Obj(members));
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
