package app.hatchlock.vault;

import app.hatchlock.token.InvalidTokenException;
import app.hatchlock.token.TokenCodec;

import java.text.Normalizer;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The entry JSON version 2 of vault format 7 (docs/vault-format-7.md, sections 8 and 9): decodes
 * it by every reader rule, writes its canonical form, and checks a write by the reader and the
 * writer rules, the byte limit included. The id is not part of the JSON: it is the row id and the
 * record's associated data.
 * <pre>
 *   { kind, title, username, urls: [{url, ext?, crit?}],
 *     token, secret, history: [{token, secret}],          current and previous passwords (references)
 *     notes, fields: [{id, kind, label, role, value?, secret?, secrets?, hint?, ext, crit}],
 *     attachments: [{id}], tags, favorite, expires, reprompt, trashed, rev, created, updated, ext, crit }
 * </pre>
 * Every top-level key is present, in this order in the canonical form (8.4); readers accept any
 * order.
 */
final class EntryV2Codec {

    static final int MAX_TITLE = 200;
    static final int MAX_USERNAME = 200;
    static final int MAX_URLS = 20;
    static final int MAX_URL = 2000;
    static final int MAX_HISTORY = 5;
    static final int MAX_NOTES = 4000;
    static final int MAX_FIELDS = 50;
    static final int MAX_LABEL = 100;
    static final int MAX_TEXT_VALUE = 1000;
    /** Longest {@code value} of a field of an unknown kind (9.3). */
    static final int MAX_UNKNOWN_VALUE = 4000;
    static final int MAX_FIELD_SECRETS = 8;
    static final int MAX_HINT = 4;
    static final int MAX_ATTACHMENTS = 10;
    static final int MAX_TAGS = 20;
    static final int MAX_TAG = 50;
    /** 2^53 − 1 (9.8). */
    static final long MAX_REV = (1L << 53) - 1;
    /** Depth of an undefined value such as {@code ext}, counted from the value itself (8.1). */
    static final int MAX_EXT_DEPTH = 32;
    /** The byte limit of writers (9.9). */
    static final int MAX_BYTE_COUNT = 14_000;

    /**
     * The deepest array or object the parser accepts, from the entry (depth 1): the {@code ext} of
     * a URL object or field is at depth 4 and may itself hold 31 more levels. Deeper JSON breaks
     * the rule of 8.1 anyway; the exact rule, counted from each {@code ext}, is checked later.
     */
    private static final int MAX_PARSE_DEPTH = 3 + MAX_EXT_DEPTH;

    private static final List<String> ENTRY_KEYS = List.of("kind", "title", "username", "urls", "token", "secret",
            "history", "notes", "fields", "attachments", "tags", "favorite", "expires", "reprompt", "trashed", "rev",
            "created", "updated", "ext", "crit");
    private static final Set<String> URL_KEYS = Set.of("url", "ext", "crit");
    private static final Set<String> FIELD_REQUIRED = Set.of("id", "kind", "label", "role", "ext", "crit");
    private static final Set<String> FIELD_OPTIONAL = Set.of("value", "secret", "secrets");
    private static final Map<String, Set<String>> FIELD_KEYS = Map.of(
            EntryV2.Field.TEXT, Set.of("id", "kind", "label", "role", "value", "ext", "crit"),
            EntryV2.Field.HIDDEN, Set.of("id", "kind", "label", "role", "secret", "hint", "ext", "crit"),
            EntryV2.Field.TOTP, Set.of("id", "kind", "label", "role", "secret", "ext", "crit"),
            EntryV2.Field.DATE, Set.of("id", "kind", "label", "role", "value", "ext", "crit"));

    /** Known roles and the field kind a writer uses them with (9.6). */
    static final Map<String, String> ROLES = Map.ofEntries(
            Map.entry("note.body", EntryV2.Field.HIDDEN),
            Map.entry("card.holder", EntryV2.Field.TEXT),
            Map.entry("card.number", EntryV2.Field.HIDDEN),
            Map.entry("card.expiry", EntryV2.Field.DATE),
            Map.entry("card.cvv", EntryV2.Field.HIDDEN),
            Map.entry("card.pin", EntryV2.Field.HIDDEN),
            Map.entry("card.brand", EntryV2.Field.TEXT),
            Map.entry("id.name", EntryV2.Field.TEXT),
            Map.entry("id.email", EntryV2.Field.TEXT),
            Map.entry("id.phone", EntryV2.Field.TEXT),
            Map.entry("id.address", EntryV2.Field.TEXT),
            Map.entry("id.company", EntryV2.Field.TEXT),
            Map.entry("id.birthdate", EntryV2.Field.DATE),
            Map.entry("id.document", EntryV2.Field.HIDDEN));
    static final String CARD_NUMBER = "card.number";
    /** Kinds a writer may change an entry between (9.6); a {@code login} keeps its kind. */
    private static final Set<String> CHANGEABLE_KINDS = Set.of(EntryV2.NOTE, EntryV2.CARD, EntryV2.IDENTITY,
            EntryV2.OTHER);

    private static final Pattern KIND = Pattern.compile("[a-z][a-z0-9]{0,19}");
    private static final Pattern ROLE = Pattern.compile("[a-z]{1,15}\\.[a-z]{1,24}");
    private static final Pattern EXT_KEY = Pattern.compile("[a-z][a-zA-Z0-9]{0,39}");
    private static final Pattern UUID_TEXT = Pattern.compile(
            "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern INTEGER = Pattern.compile("0|[1-9][0-9]*");
    private static final Pattern DATE = Pattern.compile("([0-9]{4})-([0-9]{2})(?:-([0-9]{2}))?");
    private static final Pattern INSTANT = Pattern.compile(
            "([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\\.[0-9]{1,9})?Z");

    private EntryV2Codec() {
    }

    // ---- reading ----

    /**
     * Decodes and checks an entry by every reader rule of sections 8 and 9: the JSON rules of
     * 8.1 (duplicate keys, depth and number literals of {@code ext}, valid UTF-8 and UTF-16),
     * every key present and no other, the types, bounds and grammars of 8.2 and 9.1–9.7, the
     * password rules by kind, the form of {@code ext} and {@code crit} (8.3), distinct field ids,
     * attachment ids and secret references, and the record limit. It does not check the byte
     * limit (a writer rule) nor anything that needs the rest of the vault (that every reference
     * names a record, that every token's key is in the keyring).
     *
     * @throws VaultCorruptedException if any rule is broken
     */
    static EntryV2 decode(UUID id, byte[] json) {
        try {
            if (json.length > RecordCipher.MAX_PLAINTEXT_LENGTH) {
                throw new IllegalArgumentException("larger than the record limit");
            }
            EntryV2 entry = fromJson(JsonValue.parse(json, MAX_PARSE_DEPTH));
            checkReaderRules(entry);
            return entry;
        } catch (IllegalArgumentException e) {
            throw new VaultCorruptedException("Entry " + id + " cannot be read: " + e.getMessage(), e);
        }
    }

    private static EntryV2 fromJson(JsonValue.Obj json) {
        requireKeys(json, Set.copyOf(ENTRY_KEYS), Set.of(), "the entry");
        List<EntryV2.Url> urls = new ArrayList<>();
        for (JsonValue url : array(json, "urls")) {
            urls.add(url(object(url, "a URL")));
        }
        List<EntryV2.PasswordRef> history = new ArrayList<>();
        for (JsonValue item : array(json, "history")) {
            JsonValue.Obj ref = object(item, "a history item");
            requireKeys(ref, Set.of("token", "secret"), Set.of(), "a history item");
            String token = nullableString(ref, "token");
            UUID secret = nullableId(ref.get("secret"), "secret");
            if ((token == null) == (secret == null)) {
                throw new IllegalArgumentException("a history item needs exactly one of token and secret");
            }
            history.add(new EntryV2.PasswordRef(token, secret));
        }
        List<EntryV2.Field> fields = new ArrayList<>();
        for (JsonValue field : array(json, "fields")) {
            fields.add(field(object(field, "a field")));
        }
        List<UUID> attachments = new ArrayList<>();
        for (JsonValue item : array(json, "attachments")) {
            JsonValue.Obj ref = object(item, "an attachment reference");
            requireKeys(ref, Set.of("id"), Set.of(), "an attachment reference");
            attachments.add(id(ref.get("id"), "attachment id"));
        }
        List<String> tags = new ArrayList<>();
        for (JsonValue tag : array(json, "tags")) {
            tags.add(string(tag, "a tag"));
        }
        String expires = nullableString(json, "expires");
        JsonValue trashed = json.get("trashed");
        return new EntryV2(string(json, "kind"), string(json, "title"), string(json, "username"), urls,
                nullableString(json, "token"), nullableId(json.get("secret"), "secret"), history,
                string(json, "notes"), fields, attachments, tags, bool(json, "favorite"), expires,
                bool(json, "reprompt"), trashed == JsonValue.Null.NULL ? null : instant(trashed, "trashed"),
                integer(json.get("rev"), "rev"), instant(json.get("created"), "created"),
                instant(json.get("updated"), "updated"), object(json.get("ext"), "ext"), crit(json.get("crit")));
    }

    private static EntryV2.Url url(JsonValue.Obj json) {
        requireKeys(json, Set.of("url"), Set.of("ext", "crit"), "a URL object");
        JsonValue ext = json.get("ext");
        JsonValue crit = json.get("crit");
        return new EntryV2.Url(string(json, "url"), ext == null ? null : object(ext, "ext"),
                crit == null ? null : crit(crit));
    }

    private static EntryV2.Field field(JsonValue.Obj json) {
        String kind = string(json, "kind");
        Set<String> keys = FIELD_KEYS.get(kind);
        if (keys != null) {
            requireKeys(json, keys, Set.of(), "a " + kind + " field");
        } else {
            requireKeys(json, FIELD_REQUIRED, FIELD_OPTIONAL, "a field of an unknown kind");
        }
        JsonValue value = json.get("value");
        JsonValue secret = json.get("secret");
        JsonValue secrets = json.get("secrets");
        List<UUID> secretList = null;
        if (secrets != null) {
            if (!(secrets instanceof JsonValue.Arr(List<JsonValue> items))) {
                throw new IllegalArgumentException("secrets of a field is not an array");
            }
            secretList = new ArrayList<>();
            for (JsonValue item : items) {
                secretList.add(id(item, "secrets"));
            }
        }
        return new EntryV2.Field(id(json.get("id"), "field id"), kind, string(json, "label"), string(json, "role"),
                value == null ? null : string(value, "value"), secret == null ? null : id(secret, "secret"),
                secretList, json.has("hint") ? string(json, "hint") : null, object(json.get("ext"), "ext"),
                crit(json.get("crit")));
    }

    /** Exactly the required keys and none but the optional ones. */
    private static void requireKeys(JsonValue.Obj json, Set<String> required, Set<String> optional, String what) {
        for (String key : required) {
            if (!json.has(key)) {
                throw new IllegalArgumentException(what + " lacks the key \"" + key + "\"");
            }
        }
        for (String key : json.keys()) {
            if (!required.contains(key) && !optional.contains(key)) {
                throw new IllegalArgumentException(what + " has an unknown key \"" + key + "\"");
            }
        }
    }

    private static String string(JsonValue.Obj json, String key) {
        return string(json.get(key), key);
    }

    private static String string(JsonValue value, String what) {
        if (!(value instanceof JsonValue.Str(String text))) {
            throw new IllegalArgumentException(what + " is not a string");
        }
        return text;
    }

    private static String nullableString(JsonValue.Obj json, String key) {
        JsonValue value = json.get(key);
        return value == JsonValue.Null.NULL ? null : string(value, key);
    }

    private static boolean bool(JsonValue.Obj json, String key) {
        if (!(json.get(key) instanceof JsonValue.Bool(boolean value))) {
            throw new IllegalArgumentException(key + " is not a boolean");
        }
        return value;
    }

    private static List<JsonValue> array(JsonValue.Obj json, String key) {
        if (!(json.get(key) instanceof JsonValue.Arr(List<JsonValue> items))) {
            throw new IllegalArgumentException(key + " is not an array");
        }
        return items;
    }

    private static JsonValue.Obj object(JsonValue value, String what) {
        if (!(value instanceof JsonValue.Obj obj)) {
            throw new IllegalArgumentException(what + " is not an object");
        }
        return obj;
    }

    private static List<String> crit(JsonValue value) {
        if (!(value instanceof JsonValue.Arr(List<JsonValue> items))) {
            throw new IllegalArgumentException("crit is not an array");
        }
        List<String> names = new ArrayList<>();
        for (JsonValue item : items) {
            names.add(string(item, "an item of crit"));
        }
        return names;
    }

    /** An id (8.2): a canonical UUID, lower-case hex digits only. */
    private static UUID id(JsonValue value, String what) {
        String text = string(value, what);
        if (!UUID_TEXT.matcher(text).matches()) {
            throw new IllegalArgumentException(what + " is not a canonical UUID");
        }
        return UUID.fromString(text);
    }

    private static UUID nullableId(JsonValue value, String what) {
        return value == JsonValue.Null.NULL ? null : id(value, what);
    }

    /** An integer (8.2): written {@code 0} or {@code [1-9][0-9]*}, no sign, fraction or exponent. */
    private static long integer(JsonValue value, String what) {
        if (!(value instanceof JsonValue.Num(String literal)) || !INTEGER.matcher(literal).matches()) {
            throw new IllegalArgumentException(what + " is not an integer");
        }
        if (literal.length() > 16) { // larger than 2^53 - 1 in any case
            throw new IllegalArgumentException(what + " is out of range");
        }
        return Long.parseLong(literal);
    }

    /** An instant (8.2) as a reader accepts it: 1 to 9 fraction digits, years 0001 to 9999, UTC. */
    private static Instant instant(JsonValue value, String what) {
        String text = string(value, what);
        if (!validInstant(text)) {
            throw new IllegalArgumentException(what + " is not a valid instant");
        }
        return Instant.parse(text);
    }

    /**
     * The same as {@link #validInstant(String)} of the instant's text form, without making it: {@link Instant#toString}
     * always has the form of 8.2, so only the year (0001 to 9999) can make it invalid.
     */
    static boolean validInstant(Instant instant) {
        long seconds = instant.getEpochSecond();
        return seconds >= -62_135_596_800L && seconds <= 253_402_300_799L;
    }

    static boolean validInstant(String text) {
        Matcher m = INSTANT.matcher(text);
        if (!m.matches()) {
            return false;
        }
        // the digits read in place: no substring per group (checks run for every entry of an import)
        int year = digits(text, 0, 4);
        return year >= 1 && validDay(year, digits(text, 5, 7), digits(text, 8, 10))
                && digits(text, 11, 13) <= 23 && digits(text, 14, 16) <= 59 && digits(text, 17, 19) <= 59;
    }

    /** The ASCII digits of {@code text} from {@code from} to {@code to} as a number (the pattern matched them). */
    private static int digits(String text, int from, int to) {
        int value = 0;
        for (int i = from; i < to; i++) {
            value = value * 10 + (text.charAt(i) - '0');
        }
        return value;
    }

    /** A date (8.2): {@code YYYY-MM-DD}, a valid day of the proleptic Gregorian calendar, or {@code YYYY-MM}. */
    static boolean validDate(String text) {
        Matcher m = DATE.matcher(text);
        if (!m.matches()) {
            return false;
        }
        int year = Integer.parseInt(m.group(1));
        int month = Integer.parseInt(m.group(2));
        if (year < 1 || month < 1 || month > 12) {
            return false;
        }
        return m.group(3) == null || validDay(year, month, Integer.parseInt(m.group(3)));
    }

    private static boolean validDay(int year, int month, int day) {
        if (month < 1 || month > 12 || day < 1) {
            return false;
        }
        return day <= java.time.YearMonth.of(year, month).lengthOfMonth();
    }

    // ---- the reader rules on the model ----

    /**
     * The reader rules of section 9 that concern values, on an entry however it was made: what
     * {@link #decode} checks after the JSON structure, and the first part of {@link #checkWrite}.
     *
     * @throws IllegalArgumentException naming the first rule that is broken
     */
    static void checkReaderRules(EntryV2 entry) {
        require(KIND.matcher(entry.kind()).matches(), "the kind is invalid");
        length(entry.title(), 1, MAX_TITLE, "the title");
        length(entry.username(), 0, MAX_USERNAME, "the username");
        if (entry.knownKind() && !entry.kind().equals(EntryV2.LOGIN)) {
            if (!entry.username().isEmpty()) {
                throw new IllegalArgumentException("a " + entry.kind() + " has a username");
            }
        }
        requireAtMost(entry.urls().size(), MAX_URLS, "urls", "more than " + MAX_URLS + " websites");
        for (EntryV2.Url url : entry.urls()) {
            length(url.url(), 1, MAX_URL, "a URL");
            checkExt(url.ext(), url.crit());
        }
        // password rules by kind (9.1)
        if (entry.token() != null) {
            token(entry.token());
        }
        requireAtMost(entry.history().size(), MAX_HISTORY, "history", "more than " + MAX_HISTORY + " previous passwords");
        for (EntryV2.PasswordRef ref : entry.history()) {
            if (ref.token() != null) {
                token(ref.token());
            }
        }
        if (entry.kind().equals(EntryV2.LOGIN)) {
            require((entry.token() == null) != (entry.secret() == null),
                    "a login needs exactly one of token and secret");
        } else if (entry.knownKind()) {
            if (entry.token() != null || entry.secret() != null || !entry.history().isEmpty()) {
                throw new IllegalArgumentException("a " + entry.kind() + " has a password");
            }
        }
        length(entry.notes(), 0, MAX_NOTES, "the notes");
        requireAtMost(entry.fields().size(), MAX_FIELDS, "fields", "more than " + MAX_FIELDS + " fields");
        List<EntryV2.Field> fields = entry.fields();
        for (int i = 0; i < fields.size(); i++) {
            for (int j = 0; j < i; j++) { // at most 50 fields: pairwise, no set per entry
                require(!fields.get(i).id().equals(fields.get(j).id()), "two fields have the same id");
            }
            checkField(fields.get(i));
        }
        requireAtMost(entry.attachments().size(), MAX_ATTACHMENTS, "attachments", "more than " + MAX_ATTACHMENTS
                + " attachments");
        require(distinct(entry.attachments()), "an attachment is referenced twice");
        requireAtMost(entry.tags().size(), MAX_TAGS, "tags", "more than " + MAX_TAGS + " tags");
        for (String tag : entry.tags()) {
            length(tag, 1, MAX_TAG, "a tag");
            if (tag.indexOf(',') >= 0 || tag.chars().anyMatch(EntryV2Codec::control)) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.TAG_INVALID_CHARACTER,
                        "a tag contains a comma or a control character");
            }
        }
        if (entry.expires() != null && !validDate(entry.expires())) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.DATE_INVALID,
                    "the expiry is not a valid date", Map.of("what", "expiry"));
        }
        require(entry.trashed() == null || validInstant(entry.trashed()), "the trash time is out of range");
        require(entry.rev() >= 1 && entry.rev() <= MAX_REV, "the revision is out of range");
        require(validInstant(entry.created()) && validInstant(entry.updated()), "a time is out of range");
        checkExt(entry.ext(), entry.crit());
        List<UUID> refs = entry.secretRefs();
        require(distinct(refs), "a secret is referenced twice");
        require(upperBound(entry) <= RecordCipher.MAX_PLAINTEXT_LENGTH
                || encode(entry).length <= RecordCipher.MAX_PLAINTEXT_LENGTH, "the entry is larger than the record limit");
    }

    /**
     * A cheap upper bound of the canonical length of the entry (with its real password references, so also of
     * the byte count of 3.5): every character of a string costs at most 6 bytes (a control character escaped;
     * a surrogate pair is two characters of 12 bytes together), every member or item at most 64 bytes of key,
     * quotes and punctuation besides its string. {@link Integer#MAX_VALUE} for an entry with anything in
     * {@code ext} or {@code crit}, whose size is not estimated. Lets the write checks skip serialising an entry
     * that is far below the limits (an import checks thousands; under the Epsilon GC every serialisation stays
     * on the heap).
     */
    static int upperBound(EntryV2 entry) {
        if (!withoutSync(entry.ext()).isEmpty() || !entry.crit().isEmpty()) {
            return Integer.MAX_VALUE;
        }
        long chars = entry.kind().length() + entry.title().length() + entry.username().length() + entry.notes().length()
                + (entry.token() == null ? 0 : entry.token().length()) + 36 + (entry.expires() == null ? 0 : 10) + 3 * 40;
        long members = 24;
        for (EntryV2.Url url : entry.urls()) {
            if (!url.ext().isEmpty() || !url.crit().isEmpty()) {
                return Integer.MAX_VALUE;
            }
            chars += url.url().length();
            members += 4;
        }
        for (EntryV2.PasswordRef ref : entry.history()) {
            chars += ref.token() == null ? 36 : ref.token().length();
            members += 3;
        }
        for (EntryV2.Field field : entry.fields()) {
            if (!field.ext().isEmpty() || !field.crit().isEmpty() || field.secrets() != null) {
                return Integer.MAX_VALUE;
            }
            chars += 36 + field.kind().length() + field.label().length() + field.role().length() + 36
                    + (field.value() == null ? 0 : field.value().length()) + (field.hint() == null ? 0 : field.hint().length());
            members += 12;
        }
        for (String tag : entry.tags()) {
            chars += tag.length();
            members++;
        }
        chars += 36L * entry.attachments().size();
        members += entry.attachments().size();
        long bound = 6 * chars + 64 * members;
        if (entry.ext().has("sync")) { // ext.sync as it is: its canonical form, its key and separators
            bound += entry.ext().get("sync").canonical().length + 16L;
        }
        if (!validUtf16(entry.kind()) || !validUtf16(entry.title()) || !validUtf16(entry.username())
                || !validUtf16(entry.notes()) || !validUtf16(entry.token()) || !validUtf16(entry.expires())) {
            return Integer.MAX_VALUE; // the full serialisation names the problem
        }
        for (EntryV2.Url url : entry.urls()) {
            if (!validUtf16(url.url())) {
                return Integer.MAX_VALUE;
            }
        }
        for (String tag : entry.tags()) {
            if (!validUtf16(tag)) {
                return Integer.MAX_VALUE;
            }
        }
        for (EntryV2.Field f : entry.fields()) {
            if (!validUtf16(f.kind()) || !validUtf16(f.label()) || !validUtf16(f.role()) || !validUtf16(f.value())
                    || !validUtf16(f.hint())) {
                return Integer.MAX_VALUE;
            }
        }
        return bound > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) bound;
    }

    /** Whether the text is null or valid UTF-16 (no unpaired surrogate), without allocating. */
    private static boolean validUtf16(String text) {
        if (text == null) {
            return true;
        }
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c) && i + 1 < text.length() && Character.isLowSurrogate(text.charAt(i + 1))) {
                i++;
            } else if (Character.isSurrogate(c)) {
                return false;
            }
        }
        return true;
    }

    private static void checkField(EntryV2.Field field) {
        require(KIND.matcher(field.kind()).matches(), "the kind of a field is invalid");
        length(field.label(), 0, MAX_LABEL, "a field label");
        require(field.role().isEmpty() || ROLE.matcher(field.role()).matches(), "the role of a field is invalid");
        boolean hasValue = field.value() != null;
        boolean hasSecret = field.secret() != null;
        boolean hasHint = field.hint() != null;
        switch (field.kind()) {
            case EntryV2.Field.TEXT -> {
                require(hasValue && !hasSecret && field.secrets() == null && !hasHint, "a text field has the wrong keys");
                length(field.value(), 0, MAX_TEXT_VALUE, "the value of a text field");
            }
            case EntryV2.Field.DATE -> {
                require(hasValue && !hasSecret && field.secrets() == null && !hasHint, "a date field has the wrong keys");
                if (!validDate(field.value())) {
                    throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.DATE_INVALID,
                            "the value of a date field is not a valid date", Map.of("what", "field"));
                }
            }
            case EntryV2.Field.HIDDEN -> {
                require(!hasValue && hasSecret && field.secrets() == null && hasHint, "a hidden field has the wrong keys");
                length(field.hint(), 0, MAX_HINT, "a hint");
            }
            case EntryV2.Field.TOTP ->
                    require(!hasValue && hasSecret && field.secrets() == null && !hasHint, "a TOTP field has the wrong keys");
            default -> {
                require(!hasHint, "a field of an unknown kind has a hint");
                if (hasValue) {
                    length(field.value(), 0, MAX_UNKNOWN_VALUE, "the value of a field");
                }
                require(field.secrets() == null || field.secrets().size() <= MAX_FIELD_SECRETS,
                        "a field has more than " + MAX_FIELD_SECRETS + " secrets");
            }
        }
        checkExt(field.ext(), field.crit());
    }

    /**
     * The form of {@code ext} and {@code crit} (8.3): keys of {@code ext} match
     * {@code [a-z][a-zA-Z0-9]{0,39}}, {@code ext} is at most 32 deep (counting itself as 1), and
     * {@code crit} names distinct keys of the {@code ext} of the same object.
     */
    private static void checkExt(JsonValue.Obj ext, List<String> crit) {
        if (ext.isEmpty() && crit.isEmpty()) {
            return; // the common case, without allocating
        }
        for (String key : ext.keys()) {
            require(EXT_KEY.matcher(key).matches(), "a key of ext is invalid");
        }
        require(ext.depth() <= MAX_EXT_DEPTH, "ext is nested deeper than " + MAX_EXT_DEPTH);
        require(new HashSet<>(crit).size() == crit.size(), "crit names a key twice");
        for (String name : crit) {
            require(ext.has(name), "crit names a key that is not in ext");
        }
    }

    /**
     * A token in its text form (section 17): prefix, checksum, version, parameters, length, classes,
     * and exactly the text form, {@code "spm1:"} and base64url without padding. {@link TokenCodec#decode}
     * is lenient for what a user types (white space, padding, unused bits); a stored token is not.
     */
    private static void token(String text) {
        try {
            if (!TokenCodec.encode(TokenCodec.decode(text)).equals(text)) {
                throw new IllegalArgumentException("a token is not in its text form");
            }
        } catch (InvalidTokenException e) {
            throw new IllegalArgumentException("invalid token: " + e.getMessage(), e);
        }
    }

    /** Control characters, category Cc (section 1). */
    private static boolean control(int c) {
        return c <= 0x1f || (c >= 0x7f && c <= 0x9f);
    }

    private static void length(String text, int min, int max, String what) {
        if (text.length() < min || text.length() > max) { // the message only on failure: checks run per entry
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.TEXT_LENGTH,
                    what + " must have " + min + " to " + max + " characters",
                    Map.of("what", WHAT_KEYS.getOrDefault(what, "value"), "min", min, "max", max));
        }
    }

    /** The {@code what} of {@code TEXT_LENGTH} and {@code TOO_MANY} (docs/API.md) for the names of the rules. */
    private static final Map<String, String> WHAT_KEYS = Map.ofEntries(Map.entry("the title", "title"),
            Map.entry("the username", "username"), Map.entry("a URL", "url"), Map.entry("the notes", "notes"),
            Map.entry("a field label", "label"), Map.entry("the value of a text field", "textValue"),
            Map.entry("a hint", "hint"), Map.entry("the value of a field", "value"), Map.entry("a tag", "tag"));

    /** At most {@code max} of a kind ({@code urls}, {@code history}, {@code fields}, {@code attachments}, {@code tags}). */
    private static void requireAtMost(int count, int max, String what, String message) {
        if (count > max) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.TOO_MANY, message,
                    Map.of("what", what, "max", max));
        }
    }

    /** A title, username, website or tag as typed must be trimmed ({@code WHITE_SPACE_AROUND}, docs/API.md). */
    private static void requireTrimmed(String text, String what, String message) {
        if (!trimmed(text)) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.WHITE_SPACE_AROUND, message,
                    Map.of("what", what));
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalArgumentException(message);
        }
    }

    // ---- writing ----

    /**
     * The canonical form (8.4): keys in the order of the tables of 9.1, 9.3 and 9.4, no white space. Written
     * straight into one buffer, member by member, the same bytes as {@code toJson(entry, false).canonical()}
     * (EntryV2CodecTest compares them): a vault encodes every entry it seals, an import thousands, and under the
     * Epsilon GC a tree of JSON values per entry would stay on the heap.
     */
    static byte[] encode(EntryV2 entry) {
        Canonical out = new Canonical();
        out.begin('{');
        out.key("kind").str(entry.kind());
        out.key("title").str(entry.title());
        out.key("username").str(entry.username());
        out.key("urls").begin('[');
        for (EntryV2.Url url : entry.urls()) {
            out.item().begin('{');
            out.key("url").str(url.url());
            if (!url.ext().isEmpty()) {
                out.key("ext").value(url.ext());
            }
            if (!url.crit().isEmpty()) {
                out.key("crit").strings(url.crit());
            }
            out.end('}');
        }
        out.end(']');
        out.key("token").str(entry.token());
        out.key("secret").id(entry.secret());
        out.key("history").begin('[');
        for (EntryV2.PasswordRef ref : entry.history()) {
            out.item().begin('{');
            out.key("token").str(ref.token());
            out.key("secret").id(ref.secret());
            out.end('}');
        }
        out.end(']');
        out.key("notes").str(entry.notes());
        out.key("fields").begin('[');
        for (EntryV2.Field field : entry.fields()) {
            out.item().begin('{');
            out.key("id").id(field.id());
            out.key("kind").str(field.kind());
            out.key("label").str(field.label());
            out.key("role").str(field.role());
            switch (field.kind()) {
                case EntryV2.Field.TEXT, EntryV2.Field.DATE -> out.key("value").str(field.value());
                case EntryV2.Field.HIDDEN -> {
                    out.key("secret").id(field.secret());
                    out.key("hint").str(field.hint());
                }
                case EntryV2.Field.TOTP -> out.key("secret").id(field.secret());
                default -> {
                    if (field.value() != null) {
                        out.key("value").str(field.value());
                    }
                    if (field.secret() != null) {
                        out.key("secret").id(field.secret());
                    }
                    if (field.secrets() != null) {
                        out.key("secrets").begin('[');
                        for (UUID secret : field.secrets()) {
                            out.item().id(secret);
                        }
                        out.end(']');
                    }
                }
            }
            out.key("ext").value(field.ext());
            out.key("crit").strings(field.crit());
            out.end('}');
        }
        out.end(']');
        out.key("attachments").begin('[');
        for (UUID id : entry.attachments()) {
            out.item().begin('{');
            out.key("id").id(id);
            out.end('}');
        }
        out.end(']');
        out.key("tags").strings(entry.tags());
        out.key("favorite").bool(entry.favorite());
        out.key("expires").str(entry.expires());
        out.key("reprompt").bool(entry.reprompt());
        out.key("trashed").str(entry.trashed() == null ? null : entry.trashed().toString());
        out.key("rev").value(JsonValue.Num.of(entry.rev()));
        out.key("created").str(entry.created().toString());
        out.key("updated").str(entry.updated().toString());
        out.key("ext").value(entry.ext());
        out.key("crit").strings(entry.crit());
        out.end('}');
        return out.bytes();
    }

    /** The tree form of {@link #encode}, kept as its reference (tests). */
    static byte[] encodeAsTree(EntryV2 entry) {
        return toJson(entry, false).canonical();
    }

    /** A {@link java.io.ByteArrayOutputStream} that zeroes its content on {@link #reset} and before it grows. */
    static final class WipingBuffer extends java.io.ByteArrayOutputStream {
        WipingBuffer(int size) {
            super(size);
        }

        private void room(int more) {
            if (count + more > buf.length) {
                byte[] bigger = java.util.Arrays.copyOf(buf, Math.max(buf.length * 2, count + more));
                java.util.Arrays.fill(buf, (byte) 0);
                buf = bigger;
            }
        }

        @Override
        public synchronized void write(int b) {
            room(1);
            super.write(b);
        }

        @Override
        public synchronized void write(byte[] b, int off, int len) {
            java.util.Objects.checkFromIndexSize(off, len, b.length);
            room(len);
            super.write(b, off, len);
        }

        @Override
        public synchronized void reset() {
            java.util.Arrays.fill(buf, 0, count, (byte) 0);
            super.reset();
        }

        /** Test hook: the array the content lives in. */
        byte[] arrayForTest() {
            return buf;
        }
    }

    /**
     * A canonical JSON writer: members and items separated by commas as they come. Writes into a buffer of the
     * thread that it reuses, so that an entry costs one array of its exact length. Entry JSON holds no secret
     * (only references to secret records), but it is the plaintext of a record: the buffer is overwritten with
     * zeros after every use and before it grows, so no copy of it stays in the heap (DESIGN.md section 7).
     */
    private static final class Canonical {
        private static final ThreadLocal<WipingBuffer> BUFFER = ThreadLocal.withInitial(() -> new WipingBuffer(4096));
        private final WipingBuffer out;
        /** Whether the object or array just begun has no member or item yet, one flag per open level. */
        private final boolean[] empty = new boolean[MAX_PARSE_DEPTH + 2];
        private int depth = -1;

        Canonical() {
            out = BUFFER.get();
            out.reset();
        }

        Canonical begin(char bracket) {
            out.write(bracket);
            empty[++depth] = true;
            return this;
        }

        Canonical end(char bracket) {
            out.write(bracket);
            depth--;
            return this;
        }

        private void separate() {
            if (!empty[depth]) {
                out.write(',');
            }
            empty[depth] = false;
        }

        Canonical key(String key) {
            separate();
            JsonValue.writeString(key, out);
            out.write(':');
            return this;
        }

        /** The next item of an array. */
        Canonical item() {
            separate();
            return this;
        }

        void str(String text) {
            if (text == null) {
                out.writeBytes(NULL);
            } else {
                JsonValue.writeString(text, out);
            }
        }

        void id(UUID id) {
            str(id == null ? null : id.toString());
        }

        void bool(boolean value) {
            out.writeBytes(value ? TRUE : FALSE);
        }

        void value(JsonValue value) {
            JsonValue.write(value, out);
        }

        void strings(List<String> values) {
            begin('[');
            for (String value : values) {
                item().str(value);
            }
            end(']');
        }

        byte[] bytes() {
            try {
                return out.toByteArray();
            } finally {
                out.reset();
            }
        }

        private static final byte[] NULL = {'n', 'u', 'l', 'l'};
        private static final byte[] TRUE = {'t', 'r', 'u', 'e'};
        private static final byte[] FALSE = {'f', 'a', 'l', 's', 'e'};
    }

    /**
     * The byte count of 9.9: the canonical form with the top-level {@code token} and
     * {@code secret} replaced by {@code null} and the top-level {@code history} by {@code []};
     * everything else (the {@code secret} and {@code secrets} of fields, {@code ext} and
     * {@code crit} at every level, {@code trashed}) counts as it is.
     */
    static int byteCount(EntryV2 entry) {
        return toJson(entry, true).canonical().length;
    }

    /**
     * The {@code ext} without its member {@code sync}, which the byte count leaves out (concept
     * folder-sync 4.1; it takes at most 1 210 bytes, so an entry within the byte limit still fits into
     * one record).
     */
    static JsonValue.Obj withoutSync(JsonValue.Obj ext) {
        if (!ext.has("sync")) {
            return ext;
        }
        List<JsonValue.Member> members = new ArrayList<>();
        for (JsonValue.Member member : ext.members()) {
            if (!member.key().equals("sync")) {
                members.add(member);
            }
        }
        return new JsonValue.Obj(members);
    }

    private static JsonValue.Obj toJson(EntryV2 entry, boolean forByteCount) {
        Members json = new Members();
        json.put("kind", str(entry.kind()));
        json.put("title", str(entry.title()));
        json.put("username", str(entry.username()));
        json.put("urls", urls(entry.urls()));
        if (forByteCount) {
            json.put("token", JsonValue.Null.NULL);
            json.put("secret", JsonValue.Null.NULL);
            json.put("history", JsonValue.Arr.EMPTY);
        } else {
            json.put("token", str(entry.token()));
            json.put("secret", id(entry.secret()));
            List<JsonValue> history = new ArrayList<>();
            for (EntryV2.PasswordRef ref : entry.history()) {
                Members item = new Members();
                item.put("token", str(ref.token()));
                item.put("secret", id(ref.secret()));
                history.add(item.build());
            }
            json.put("history", new JsonValue.Arr(history));
        }
        json.put("notes", str(entry.notes()));
        json.put("fields", fields(entry.fields()));
        json.put("attachments", attachments(entry.attachments()));
        json.put("tags", strings(entry.tags()));
        json.put("favorite", JsonValue.Bool.of(entry.favorite()));
        json.put("expires", str(entry.expires()));
        json.put("reprompt", JsonValue.Bool.of(entry.reprompt()));
        json.put("trashed", entry.trashed() == null ? JsonValue.Null.NULL : str(entry.trashed().toString()));
        json.put("rev", JsonValue.Num.of(entry.rev()));
        json.put("created", str(entry.created().toString()));
        json.put("updated", str(entry.updated().toString()));
        json.put("ext", forByteCount ? withoutSync(entry.ext()) : entry.ext());
        json.put("crit", strings(entry.crit()));
        return json.build();
    }

    /** URL objects; {@code ext} and {@code crit} only when not empty (9.4). */
    private static JsonValue.Arr urls(List<EntryV2.Url> urls) {
        List<JsonValue> items = new ArrayList<>();
        for (EntryV2.Url url : urls) {
            Members json = new Members();
            json.put("url", str(url.url()));
            if (!url.ext().isEmpty()) {
                json.put("ext", url.ext());
            }
            if (!url.crit().isEmpty()) {
                json.put("crit", strings(url.crit()));
            }
            items.add(json.build());
        }
        return new JsonValue.Arr(items);
    }

    /**
     * Fields with the keys of their kind in the order of 9.3; a field of an unknown kind with the
     * optional keys it has, in the order {@code value}, {@code secret}, {@code secrets} (12).
     */
    private static JsonValue.Arr fields(List<EntryV2.Field> fields) {
        List<JsonValue> items = new ArrayList<>();
        for (EntryV2.Field field : fields) {
            Members json = new Members();
            json.put("id", id(field.id()));
            json.put("kind", str(field.kind()));
            json.put("label", str(field.label()));
            json.put("role", str(field.role()));
            switch (field.kind()) {
                case EntryV2.Field.TEXT, EntryV2.Field.DATE -> json.put("value", str(field.value()));
                case EntryV2.Field.HIDDEN -> {
                    json.put("secret", id(field.secret()));
                    json.put("hint", str(field.hint()));
                }
                case EntryV2.Field.TOTP -> json.put("secret", id(field.secret()));
                default -> {
                    if (field.value() != null) {
                        json.put("value", str(field.value()));
                    }
                    if (field.secret() != null) {
                        json.put("secret", id(field.secret()));
                    }
                    if (field.secrets() != null) {
                        json.put("secrets", new JsonValue.Arr(field.secrets().stream().map(EntryV2Codec::id).toList()));
                    }
                }
            }
            json.put("ext", field.ext());
            json.put("crit", strings(field.crit()));
            items.add(json.build());
        }
        return new JsonValue.Arr(items);
    }

    private static JsonValue.Arr attachments(List<UUID> ids) {
        List<JsonValue> items = new ArrayList<>();
        for (UUID id : ids) {
            Members json = new Members();
            json.put("id", id(id));
            items.add(json.build());
        }
        return new JsonValue.Arr(items);
    }

    private static JsonValue.Arr strings(List<String> values) {
        return new JsonValue.Arr(values.stream().map(EntryV2Codec::str).toList());
    }

    private static JsonValue str(String text) {
        return text == null ? JsonValue.Null.NULL : new JsonValue.Str(text);
    }

    private static JsonValue id(UUID id) {
        return id == null ? JsonValue.Null.NULL : new JsonValue.Str(id.toString());
    }

    /** Members of an object in the order they are put. */
    private static final class Members {
        private final List<JsonValue.Member> members = new ArrayList<>();

        void put(String key, JsonValue value) {
            members.add(new JsonValue.Member(key, value));
        }

        JsonValue.Obj build() {
            return new JsonValue.Obj(members);
        }
    }

    // ---- the checks of a write ----

    /**
     * Checks a write of an entry (section 19, "Entry records"): the reader rules of section 9 and
     * the writer rules of 9.1–9.9 that the entry JSON alone decides:
     * <ul>
     *   <li>the kind is one of the five known kinds; a {@code login} keeps its kind, other kinds
     *       change only among {@code note}, {@code card}, {@code identity} and {@code other} (9.6);</li>
     *   <li>title, username, URLs, field labels and tags are trimmed (section 1);</li>
     *   <li>tags are in NFC, without a character of category Cf, and distinct after
     *       {@code toLowerCase(Locale.ROOT)} (9.7);</li>
     *   <li>a non-empty {@code hint} only on a {@code hidden} field with role {@code card.number},
     *       and then four ASCII digits (9.3.1); whether the vault setting allows it and whether
     *       the digits are those of the value is the caller's, which has the value;</li>
     *   <li>a known role only with its field kind and at most once per entry (9.6), for fields that
     *       are new or whose kind or role changed (a field kept as it is stays allowed);</li>
     *   <li>fields of unknown kinds are kept unchanged, and every {@code ext} and {@code crit}
     *       stays as it was: empty on a new entry and a new field, the same on a kept entry or
     *       field (same id), and a URL object's only taken from a URL object of the entry before
     *       (section 12, rules 1 and 5);</li>
     *   <li>{@code rev} is 1 for a new entry, and one more than before if anything but
     *       {@code rev} and {@code updated} changed (9.8);</li>
     *   <li>the byte limit (9.9): a write that changes {@code title}, {@code username},
     *       {@code urls}, {@code notes}, {@code fields}, {@code attachments}, {@code tags},
     *       {@code expires} or the top-level {@code ext} or {@code crit} is refused if the byte
     *       count after it is greater than {@value #MAX_BYTE_COUNT} and greater than before;
     *       the message names the largest part;</li>
     *   <li>the record limit, on every write.</li>
     * </ul>
     * Read-only entries (section 12, rule 3) are
     * the caller's to refuse.
     *
     * @param before the entry as stored, null for a new entry
     * @param after  the entry to be written
     * @throws IllegalArgumentException with a message for the user if the write is refused
     */
    static void checkWrite(EntryV2 before, EntryV2 after) {
        Objects.requireNonNull(after, "after");
        checkByteLimit(before, after); // first: a user's text that is far too large gets the message naming its largest part
        checkReaderRules(after);
        if (!after.knownKind()) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.UNKNOWN_KIND,
                    "An entry of kind \"" + after.kind() + "\" cannot be written by this version", Map.of("kind", after.kind()));
        }
        if (before != null && !before.kind().equals(after.kind())) {
            if (!CHANGEABLE_KINDS.contains(before.kind()) || !CHANGEABLE_KINDS.contains(after.kind())) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KIND_NOT_CHANGEABLE,
                        "The kind of a " + before.kind() + " entry cannot be changed to " + after.kind(),
                        Map.of("from", before.kind(), "to", after.kind()));
            }
        }
        requireTrimmed(after.title(), "title", "The title must not begin or end with white space");
        requireTrimmed(after.username(), "username", "The username must not begin or end with white space");
        for (EntryV2.Url url : after.urls()) {
            requireTrimmed(url.url(), "url", "A website must not begin or end with white space");
        }
        checkTags(after.tags());
        checkWrittenFields(before, after);
        checkKeptExtensions(before, after);
        if (before == null) {
            require(after.rev() == 1, "A new entry has revision 1");
        } else if (sameContent(before, after)) {
            require(after.rev() == before.rev(), "An unchanged entry keeps its revision");
        } else {
            if (before.rev() >= MAX_REV) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.ENTRY_CHANGED_TOO_OFTEN,
                        "The entry has been changed too often to be changed again");
            }
            require(after.rev() == before.rev() + 1, "A changed entry has the next revision");
        }
    }

    private static boolean trimmed(String text) {
        return text.equals(text.strip());
    }

    private static void checkTags(List<String> tags) {
        if (tags.isEmpty()) {
            return;
        }
        Set<String> seen = new HashSet<>();
        for (String tag : tags) {
            requireTrimmed(tag, "tag", "A tag must not begin or end with white space");
            if (!Normalizer.isNormalized(tag, Normalizer.Form.NFC)
                    || tag.codePoints().anyMatch(c -> Character.getType(c) == Character.FORMAT)) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.TAG_INVALID_CHARACTER,
                        "A tag must be in Unicode normalisation form C, without invisible format characters");
            }
            if (!seen.add(tag.toLowerCase(Locale.ROOT))) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.TAG_TWICE,
                        "The tag \"" + tag + "\" is there twice", Map.of("tag", tag));
            }
        }
    }

    private static void checkWrittenFields(EntryV2 before, EntryV2 after) {
        Map<UUID, EntryV2.Field> old = fieldsById(before);
        Map<String, Integer> rolesBefore = knownRoleCounts(before);
        Map<String, Integer> rolesAfter = knownRoleCounts(after);
        for (EntryV2.Field field : after.fields()) {
            EntryV2.Field previous = old.get(field.id());
            if (!field.knownKind()) {
                require(field.equals(previous), "A field of a newer Hatchlock cannot be changed or added");
                continue;
            }
            require(trimmed(field.label()), "A field label must not begin or end with white space");
            boolean hint = field.hint() != null && !field.hint().isEmpty();
            require(!hint || (field.kind().equals(EntryV2.Field.HIDDEN) && field.role().equals(CARD_NUMBER)
                            && field.hint().matches("[0-9]{4}")),
                    "Only a card number has a hint, and it is four digits");
            String roleKind = ROLES.get(field.role());
            boolean kept = previous != null && previous.kind().equals(field.kind()) && previous.role().equals(field.role());
            if (roleKind != null && !kept) {
                require(roleKind.equals(field.kind()), "The role " + field.role() + " needs a " + roleKind + " field");
                require(rolesAfter.get(field.role()) <= Math.max(1, rolesBefore.getOrDefault(field.role(), 0)),
                        "The role " + field.role() + " is there twice");
            }
        }
    }

    /** Whether the ids are distinct: pairwise for the few of an entry, with a set for many. */
    private static boolean distinct(List<UUID> ids) {
        if (ids.size() > 64) {
            return new HashSet<>(ids).size() == ids.size();
        }
        for (int i = 0; i < ids.size(); i++) {
            for (int j = 0; j < i; j++) {
                if (ids.get(i).equals(ids.get(j))) {
                    return false;
                }
            }
        }
        return true;
    }

    private static Map<UUID, EntryV2.Field> fieldsById(EntryV2 entry) {
        if (entry == null) {
            return Map.of(); // a new entry: nothing to compare with
        }
        Map<UUID, EntryV2.Field> byId = new HashMap<>();
        {
            entry.fields().forEach(field -> byId.put(field.id(), field));
        }
        return byId;
    }

    private static Map<String, Integer> knownRoleCounts(EntryV2 entry) {
        if (entry == null || entry.fields().isEmpty()) {
            return Map.of();
        }
        Map<String, Integer> counts = new HashMap<>();
        {
            for (EntryV2.Field field : entry.fields()) {
                if (ROLES.containsKey(field.role())) {
                    counts.merge(field.role(), 1, Integer::sum);
                }
            }
        }
        return counts;
    }

    /**
     * Section 12, rules 1 and 5: this version understands two keys of the entry's {@code ext},
     * {@code passwordSet} (12.1, {@link PasswordAge}) and {@code rotationDone} (12.2, {@link RotationDone}); it never
     * changes any other, and never a {@code crit}.
     */
    private static void checkKeptExtensions(EntryV2 before, EntryV2 after) {
        String message = "Properties of a newer Hatchlock (ext, crit) cannot be changed";
        JsonValue.Obj afterExt = RotationDone.without(PasswordAge.without(after)).ext();
        if (before == null) {
            require(afterExt.isEmpty() && after.crit().isEmpty(), message);
        } else {
            require(afterExt.equals(RotationDone.without(PasswordAge.without(before)).ext())
                    && after.crit().equals(before.crit()), message);
        }
        Map<UUID, EntryV2.Field> old = fieldsById(before);
        for (EntryV2.Field field : after.fields()) {
            EntryV2.Field previous = old.get(field.id());
            if (previous == null) {
                require(field.ext().isEmpty() && field.crit().isEmpty(), message);
            } else {
                require(field.ext().equals(previous.ext()) && field.crit().equals(previous.crit()), message);
            }
        }
        List<EntryV2.Url> available = new ArrayList<>(before == null ? List.of() : before.urls());
        for (EntryV2.Url url : after.urls()) {
            if (!url.ext().isEmpty() || !url.crit().isEmpty()) {
                int at = indexOfExtension(available, url);
                require(at >= 0, message);
                available.remove(at);
            }
        }
    }

    private static int indexOfExtension(List<EntryV2.Url> urls, EntryV2.Url url) {
        for (int i = 0; i < urls.size(); i++) {
            if (urls.get(i).ext().equals(url.ext()) && urls.get(i).crit().equals(url.crit())) {
                return i;
            }
        }
        return -1;
    }

    /** Equal but for {@code rev} and {@code updated}. */
    private static boolean sameContent(EntryV2 a, EntryV2 b) {
        return toJson(a, false).equals(toJson(withRevision(b, a.rev(), a.updated()), false));
    }

    private static EntryV2 withRevision(EntryV2 e, long rev, Instant updated) {
        return new EntryV2(e.kind(), e.title(), e.username(), e.urls(), e.token(), e.secret(), e.history(), e.notes(),
                e.fields(), e.attachments(), e.tags(), e.favorite(), e.expires(), e.reprompt(), e.trashed(), rev,
                e.created(), updated, e.ext(), e.crit());
    }

    private static void checkByteLimit(EntryV2 before, EntryV2 after) {
        boolean limited = before == null || !before.title().equals(after.title())
                || !before.username().equals(after.username()) || !before.urls().equals(after.urls())
                || !before.notes().equals(after.notes()) || !before.fields().equals(after.fields())
                || !before.attachments().equals(after.attachments()) || !before.tags().equals(after.tags())
                || !Objects.equals(before.expires(), after.expires()) || !before.ext().equals(after.ext())
                || !before.crit().equals(after.crit());
        if (!limited) {
            return;
        }
        if (upperBound(after) <= MAX_BYTE_COUNT) {
            return; // far below the limit: not serialised
        }
        int count = byteCount(after);
        if (count > MAX_BYTE_COUNT && (before == null || count > byteCount(before))) {
            Map.Entry<String, Integer> largest = largestPart(after);
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.ENTRY_TOO_LARGE,
                    "The entry is too large to be stored (" + count + " bytes, at most " + MAX_BYTE_COUNT
                    + "; emoji take 12 bytes, other special characters up to 6): the largest part is "
                    + largest.getKey() + " (" + largest.getValue() + " bytes)", Map.of("bytes", count, "max", MAX_BYTE_COUNT,
                    "part", PART_KEYS.get(largest.getKey()), "partBytes", largest.getValue()));
        }
    }

    /** The parts of {@link #largestPart} as named in {@code ENTRY_TOO_LARGE} (docs/API.md). */
    private static final Map<String, String> PART_KEYS = Map.of("the notes", "notes", "the fields", "fields",
            "the websites", "urls", "the tags", "tags", "the title", "title", "the username", "username",
            "the attachments", "attachments", "the properties of a newer Hatchlock (ext)", "ext");

    /** The part of the byte count a user can shorten that takes the most bytes. */
    private static Map.Entry<String, Integer> largestPart(EntryV2 entry) {
        Map<String, Integer> parts = new LinkedHashMap<>();
        parts.put("the notes", JsonValue.canonicalLength(entry.notes()));
        parts.put("the fields", fields(entry.fields()).canonical().length);
        parts.put("the websites", urls(entry.urls()).canonical().length);
        parts.put("the tags", strings(entry.tags()).canonical().length);
        parts.put("the title", JsonValue.canonicalLength(entry.title()));
        parts.put("the username", JsonValue.canonicalLength(entry.username()));
        parts.put("the attachments", attachments(entry.attachments()).canonical().length);
        parts.put("the properties of a newer Hatchlock (ext)",
                entry.ext().canonical().length + strings(entry.crit()).canonical().length);
        return parts.entrySet().stream().max(Map.Entry.comparingByValue()).orElseThrow();
    }

    /**
     * The card number hint of 9.3.1: the last four ASCII digits of the value, taken in order
     * from its digits (other characters skipped), or {@code ""} if it has fewer than four. Takes
     * a {@link CharSequence} so that the caller can pass the value without making a String of it.
     */
    static String cardNumberHint(CharSequence value) {
        char[] last = new char[MAX_HINT];
        int digits = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c >= '0' && c <= '9') {
                last[digits % MAX_HINT] = c;
                digits++;
            }
        }
        if (digits < MAX_HINT) {
            return "";
        }
        StringBuilder hint = new StringBuilder(MAX_HINT);
        for (int i = 0; i < MAX_HINT; i++) {
            hint.append(last[(digits + i) % MAX_HINT]);
        }
        Arrays.fill(last, '\0');
        return hint.toString();
    }
}
