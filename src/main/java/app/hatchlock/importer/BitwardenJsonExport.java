package app.hatchlock.importer;

import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import app.hatchlock.password.Password;
import app.hatchlock.token.TokenCodec;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.EntryExport;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.VaultCorruptedException;
import app.hatchlock.vault.VaultService;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * The complete export: every entry that is not in the trash, of every kind, as Bitwarden's unencrypted JSON
 * export ({@code {"encrypted": false, "folders": [...], "items": [...]}}), which Bitwarden imports and which
 * {@link BitwardenJson} reads back into the same entries.
 * <p>
 * <b>Mapping.</b> login → type 1 (username, every website in {@code login.uris}, the current password, the
 * previous passwords in {@code passwordHistory}, the first one-time code in {@code login.totp}); note → type
 * 2; card → type 3 and identity → type 4 with the values of their roles in Bitwarden's card and identity
 * fields where Bitwarden has a place that keeps them exactly (number, holder, security code, brand, expiry
 * {@code YYYY-MM}; name, e-mail, phone, address, company, document number as passport number); other → type
 * 2 (secure note). Every other field is a Bitwarden custom field: text and dates as text (type 0), hidden
 * values and further one-time codes as hidden (type 1). The first tag is the item's folder.
 * <p>
 * Custom fields of this app (read by {@link BitwardenJson}, ignored or shown as text by others):
 * {@code hatchlock-token} (the token of a generated entry, as in the CSV export), {@code hatchlock-tags}
 * (every tag, comma separated: tags have no comma), {@code hatchlock-expires}, {@code hatchlock-kind},
 * {@code hatchlock-urls} (websites of an entry that is not a login, one per line) and {@code hatchlock-fields}
 * (a JSON array with the kind, label and role of every field in order and where its value is: so the entry
 * comes back exactly, also where Bitwarden has no field kind for it).
 * <p>
 * Not exported, as in the CSV export: entries in the trash, attachments, and values the vault cannot open
 * (a damaged secret record), which are named in {@code skipped}. Re-prompt entries need the export's re-entry first.
 * Passwords and hidden values never become Strings: the JSON is built in a {@code byte[]} that the caller
 * wipes, and every intermediate buffer is wiped.
 */
public final class BitwardenJsonExport {

    static final String URLS_FIELD = BitwardenJson.URLS_FIELD;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Pattern MONTH = Pattern.compile("([0-9]{4})-([0-9]{2})");
    /** Roles that a Bitwarden card or identity has a place for. */
    private static final Set<String> CARD_ROLES = Set.of("card.holder", "card.number", "card.expiry", "card.cvv",
            "card.brand");
    private static final Set<String> IDENTITY_ROLES = Set.of("id.name", "id.email", "id.phone", "id.address",
            "id.company", "id.document");

    private BitwardenJsonExport() {
    }

    /**
     * Builds the export of {@code entries} of an unlocked vault. The caller wipes the result. A value that cannot
     * be opened is left out and the export goes on; {@code skipped} gets {@code "<title>: <label>"} for each.
     */
    public static byte[] build(VaultService vault, List<Entry> entries, List<String> skipped) {
        return build(vault, entries, skipped, new ArrayList<>());
    }

    /**
     * {@link #build(VaultService, List, List)}, and {@code warnings} gets what Bitwarden will refuse ("<title>: …":
     * a value longer than Bitwarden takes that cannot be split, a password above all) and a note if the file is
     * larger than this app's import reads ({@link BitwardenJson#MAX_OWN_EXPORT_BYTES}).
     */
    public static byte[] build(VaultService vault, List<Entry> entries, List<String> skipped, List<Notice> warnings) {
        byte[] file = buildFile(vault, entries, skipped, warnings);
        if (file.length > BitwardenJson.MAX_OWN_EXPORT_BYTES) {
            warnings.add(Notice.of(Code.EXPORT_TOO_LARGE_TO_IMPORT, "The export has " + (file.length >> 20)
                    + " MiB, more than Hatchlock imports (" + (BitwardenJson.MAX_OWN_EXPORT_BYTES >> 20) + " MiB): it cannot"
                    + " be imported into Hatchlock as one file. Keep a backup of the vault file to restore it.",
                    Map.of("size", file.length >> 20, "max", BitwardenJson.MAX_OWN_EXPORT_BYTES >> 20)));
        }
        return file;
    }

    private static byte[] buildFile(VaultService vault, List<Entry> entries, List<String> skipped, List<Notice> warnings) {
        try (JsonBuffer out = new JsonBuffer()) {
            Map<String, String> folders = new LinkedHashMap<>();
            List<EntryDetails> details = new ArrayList<>(entries.size());
            for (Entry entry : entries) {
                EntryDetails d = detailsOf(vault, entry);
                details.add(d);
                if (!d.tags().isEmpty()) {
                    folders.computeIfAbsent(d.tags().getFirst(), BitwardenJsonExport::folderId);
                }
            }
            out.ascii("{\"encrypted\":false,\"folders\":[");
            boolean first = true;
            for (Map.Entry<String, String> folder : folders.entrySet()) {
                out.ascii(first ? "\n" : ",\n");
                first = false;
                out.ascii("{\"id\":");
                out.string(folder.getValue());
                out.ascii(",\"name\":");
                out.string(folder.getKey());
                out.ascii("}");
            }
            out.ascii("],\"items\":[");
            for (int i = 0; i < entries.size(); i++) {
                out.ascii(i == 0 ? "\n" : ",\n");
                Entry entry = entries.get(i);
                try (EntryExport export = vault.exportOf(entry.id())) {
                    export.skipped().forEach(label -> skipped.add(entry.draft().site() + ": " + label));
                    item(out, vault, entry, details.get(i), export, folders, skipped, warnings);
                }
            }
            out.ascii("\n]}\n");
            return out.toByteArray();
        }
    }

    private static String folderId(String tag) {
        return UUID.nameUUIDFromBytes(("hatchlock-tag:" + tag).getBytes(UTF_8)).toString();
    }

    private static EntryDetails detailsOf(VaultService vault, Entry entry) {
        try {
            return vault.details(entry.id());
        } catch (UnsupportedOperationException e) { // a vault without kinds (a test double): logins only
            var draft = entry.draft();
            return new EntryDetails(entry.id(), EntryContent.LOGIN, draft.site(), draft.username(),
                    draft.url().isEmpty() ? List.of() : List.of(draft.url()), draft.notes(), List.of(), List.of(), false,
                    null, false, true, false, null, 0, entry.created(), entry.updated());
        }
    }

    /** One value of a field, with where its value goes and in how many custom fields (Bitwarden's limits). */
    private record Placed(EntryExport.Field field, String from, int parts) {
        Placed(EntryExport.Field field, String from) {
            this(field, from, 1);
        }
    }

    // ---- Bitwarden's limits: its server refuses a whole import if one encrypted value is longer ----

    /** Characters of an encrypted value (EncString of type 2) Bitwarden's server accepts, by property. */
    static final int BW_NAME = 1000;
    static final int BW_NOTES = 10_000;
    static final int BW_FIELD_VALUE = 5000;
    static final int BW_PASSWORD = 5000;
    static final int BW_TOTP = 1000;
    static final int BW_VALUE = 1000; // username, card and identity values

    /** Length of the EncString of type 2 of {@code bytes} bytes: "2." iv "|" ciphertext "|" mac, base64. */
    static int encryptedLength(int bytes) {
        int ciphertext = (bytes / 16 + 1) * 16;
        return 2 + 24 + 1 + (ciphertext + 2) / 3 * 4 + 1 + 44;
    }

    /** The most UTF-8 bytes whose EncString fits {@code limit} characters. */
    static int plainBytes(int limit) {
        int bytes = limit;
        while (encryptedLength(bytes) > limit) {
            bytes--;
        }
        return bytes;
    }

    /** {@code value} in pieces of at most {@code maxBytes} bytes of UTF-8, split between code points. */
    static List<char[]> pieces(char[] value, int maxBytes) {
        List<char[]> pieces = new ArrayList<>();
        int from = 0;
        int bytes = 0;
        for (int i = 0; i < value.length; ) {
            char c = value[i];
            boolean pair = Character.isHighSurrogate(c) && i + 1 < value.length && Character.isLowSurrogate(value[i + 1]);
            int size = pair ? 4 : c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
            if (bytes + size > maxBytes) {
                pieces.add(Arrays.copyOfRange(value, from, i));
                from = i;
                bytes = 0;
            }
            bytes += size;
            i += pair ? 2 : 1;
        }
        pieces.add(Arrays.copyOfRange(value, from, value.length));
        return pieces;
    }

    /** Writes {@code value} as one custom field, or as several ({@code name (2)} …) if Bitwarden limits it; their count. */
    private static int splitField(JsonBuffer out, boolean[] first, String name, int type, char[] value) {
        if (BitwardenJson.utf8Length(value) <= plainBytes(BW_FIELD_VALUE)) {
            first[0] = customField(out, first[0], name, type, value);
            return 1;
        }
        List<char[]> pieces = pieces(value, plainBytes(BW_FIELD_VALUE));
        try {
            for (int i = 0; i < pieces.size(); i++) {
                first[0] = customField(out, first[0], i == 0 ? name : name + " (" + (i + 1) + ")", type, pieces.get(i));
            }
            return pieces.size();
        } finally {
            pieces.forEach(piece -> Arrays.fill(piece, '\0'));
        }
    }

    private static void item(JsonBuffer out, VaultService vault, Entry entry, EntryDetails d, EntryExport export,
                             Map<String, String> folders, List<String> skipped, List<Notice> warnings) {
        String kind = export.kind();
        int type = switch (kind) {
            case EntryContent.LOGIN -> 1;
            case EntryContent.CARD -> 3;
            case EntryContent.IDENTITY -> 4;
            default -> 2; // note, other and kinds of later versions: a secure note
        };
        // where each field goes: a native slot of Bitwarden (by role), login.totp, or a custom field
        Map<String, EntryExport.Field> natives = new LinkedHashMap<>();
        List<Placed> placed = new ArrayList<>();
        List<EntryExport.Field> customs = new ArrayList<>();
        EntryExport.Field totp = null;
        for (EntryExport.Field field : export.fields()) {
            String role = field.role();
            if (type == 1 && totp == null && field.kind().equals(FieldDraft.TOTP)
                    && BitwardenJson.utf8Length(field.value().characters()) <= plainBytes(BW_TOTP)) {
                totp = field;
                placed.add(new Placed(field, "totp"));
            } else if (!natives.containsKey(role) && fitsNative(type, field)) {
                natives.put(role, field);
                placed.add(new Placed(field, role));
            } else {
                customs.add(field);
                placed.add(new Placed(field, "field"));
            }
        }

        out.ascii("{\"passwordHistory\":");
        history(out, vault, entry, d, skipped, warnings);
        out.ascii(",\"revisionDate\":");
        out.string(d.updated() == null ? null : d.updated().toString());
        out.ascii(",\"creationDate\":");
        out.string(d.created() == null ? null : d.created().toString());
        out.ascii(",\"deletedDate\":null,\"id\":");
        out.string(entry.id().toString());
        out.ascii(",\"organizationId\":null,\"folderId\":");
        out.string(d.tags().isEmpty() ? null : folders.get(d.tags().getFirst()));
        out.ascii(",\"type\":" + type + ",\"reprompt\":" + (d.reprompt() ? 1 : 0) + ",\"name\":");
        out.string(d.title());
        // notes longer than Bitwarden takes go into custom fields that the layout names as the notes
        boolean notesInFields = d.notes().getBytes(UTF_8).length > plainBytes(BW_NOTES);
        out.ascii(",\"notes\":");
        out.string(d.notes().isEmpty() || notesInFields ? null : d.notes());
        out.ascii(",\"favorite\":" + d.favorite() + ",\"fields\":[");
        boolean[] first = {true};
        java.util.Map<EntryExport.Field, Integer> parts = new java.util.IdentityHashMap<>();
        for (EntryExport.Field field : customs) {
            parts.put(field, splitField(out, first, field.label(), isText(field) ? 0 : 1, field.value().characters()));
        }
        List<Placed> layout = new ArrayList<>();
        for (Placed p : placed) {
            layout.add(p.from().equals("field") ? new Placed(p.field(), "field", parts.get(p.field())) : p);
        }
        if (notesInFields) {
            char[] notes = d.notes().toCharArray();
            int n = splitField(out, first, "Notes", 0, notes);
            layout.add(new Placed(new EntryExport.Field("Notes", BitwardenJson.NOTES_ELEMENT, "",
                    new Password(notes)), "field", n));
        }
        if (d.title().getBytes(UTF_8).length > plainBytes(BW_NAME)) {
            warnings.add(Notice.of(Code.EXPORT_TITLE_TOO_LONG, BitwardenJson.shown(d.title(), 60)
                    + ": the title is longer than Bitwarden imports", Map.of("title", BitwardenJson.shown(d.title(), 60))));
        }
        if (entry.token() != null) {
            first[0] = customField(out, first[0], BitwardenJson.TOKEN_FIELD, 0, TokenCodec.encode(entry.token()));
        }
        if (!d.tags().isEmpty()) {
            first[0] = customField(out, first[0], BitwardenJson.TAGS_FIELD, 0, String.join(",", d.tags()));
        }
        if (d.expires() != null) {
            first[0] = customField(out, first[0], BitwardenJson.EXPIRES_FIELD, 0, d.expires());
        }
        if (type != 1 && !d.urls().isEmpty()) { // split like any long value: the import joins fields of this name
            splitOwn(out, first, URLS_FIELD, String.join("\n", d.urls()));
        }
        first[0] = customField(out, first[0], BitwardenJson.KIND_FIELD, 0, kind);
        if (!layout.isEmpty()) {
            splitOwn(out, first, BitwardenJson.LAYOUT_FIELD, layout(layout));
        }
        out.ascii("]");
        switch (type) {
            case 1 -> login(out, vault, entry, d, export, totp, skipped, warnings);
            case 3 -> card(out, natives);
            case 4 -> identity(out, natives);
            default -> out.ascii(",\"secureNote\":{\"type\":0}");
        }
        out.ascii(",\"collectionIds\":null}");
    }

    private static boolean isText(EntryExport.Field field) {
        return field.kind().equals(FieldDraft.TEXT) || field.kind().equals(FieldDraft.DATE);
    }

    /** Whether Bitwarden's card or identity keeps this field's value exactly in a place of its own. */
    private static boolean fitsNative(int type, EntryExport.Field field) {
        String role = field.role();
        char[] value = field.value().characters();
        if (value.length == 0 || BitwardenJson.utf8Length(value) > plainBytes(BW_VALUE)) { // else a custom field, split if need be
            return false;
        }
        boolean secretKind = field.kind().equals(FieldDraft.HIDDEN);
        if (type == 3 && CARD_ROLES.contains(role)) {
            return switch (role) {
                case "card.number", "card.cvv" -> secretKind;
                case "card.expiry" -> field.kind().equals(FieldDraft.DATE) && MONTH.matcher(new String(value)).matches();
                default -> field.kind().equals(FieldDraft.TEXT) && stripped(value);
            };
        }
        if (type == 4 && IDENTITY_ROLES.contains(role)) {
            if (role.equals("id.document")) {
                return secretKind;
            }
            if (!field.kind().equals(FieldDraft.TEXT) || !stripped(value)) {
                return false;
            }
            if (role.equals("id.name")) {
                String name = new String(value);
                int space = name.indexOf(' ');
                return space < 0 || (name.substring(0, space).strip() + " " + name.substring(space + 1).strip()).equals(name)
                        && !name.substring(space + 1).strip().isEmpty();
            }
            return true;
        }
        return false;
    }

    private static boolean stripped(char[] value) {
        return value.length > 0 && !Character.isWhitespace(value[0]) && !Character.isWhitespace(value[value.length - 1]);
    }

    private static String layout(List<Placed> placed) {
        List<Map<String, String>> elements = new ArrayList<>();
        for (Placed p : placed) {
            Map<String, String> element = new LinkedHashMap<>();
            String kind = FieldDraft.KINDS.contains(p.field().kind()) ? p.field().kind() : FieldDraft.HIDDEN;
            element.put("kind", kind);
            element.put("label", p.field().label());
            element.put("role", FieldDraft.KINDS.contains(p.field().kind()) ? p.field().role() : "");
            element.put("from", p.from());
            if (p.field().kind().equals(BitwardenJson.NOTES_ELEMENT)) {
                element.put("kind", BitwardenJson.NOTES_ELEMENT);
            }
            if (p.parts() > 1) {
                element.put("parts", Integer.toString(p.parts()));
            }
            elements.add(element);
        }
        try {
            return JSON.writeValueAsString(elements);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Adds a warning if a value that cannot be split is longer than Bitwarden's server takes. */
    private static void tooLongForBitwarden(char[] value, int limit, EntryDetails d, String what, List<Notice> warnings) {
        if (BitwardenJson.utf8Length(value) > plainBytes(limit)) {
            warnings.add(Notice.of(Code.EXPORT_VALUE_TOO_LONG, BitwardenJson.shown(d.title(), 60) + ": " + what
                    + " is longer than Bitwarden imports (" + plainBytes(limit) + " bytes); Bitwarden refuses the whole"
                    + " file, Hatchlock imports it", Map.of("title", BitwardenJson.shown(d.title(), 60),
                    "what", what.equals("the password") ? "password" : "previousPassword", "max", plainBytes(limit))));
        }
    }

    /** One of this app's own fields, in several fields of the same name if Bitwarden limits it (the import joins them). */
    private static void splitOwn(JsonBuffer out, boolean[] first, String name, String value) {
        for (char[] piece : pieces(value.toCharArray(), plainBytes(BW_FIELD_VALUE))) {
            first[0] = customField(out, first[0], name, 0, piece);
        }
    }

    private static boolean customField(JsonBuffer out, boolean first, String name, int type, String value) {
        return customField(out, first, name, type, value.toCharArray());
    }

    private static boolean customField(JsonBuffer out, boolean first, String name, int type, char[] value) {
        out.ascii(first ? "" : ",");
        out.ascii("{\"name\":");
        out.string(name);
        out.ascii(",\"value\":");
        out.chars(value);
        out.ascii(",\"type\":" + type + ",\"linkedId\":null}");
        return false;
    }

    private static void history(JsonBuffer out, VaultService vault, Entry entry, EntryDetails d, List<String> skipped,
                                List<Notice> warnings) {
        if (entry.history().isEmpty()) {
            out.ascii("null");
            return;
        }
        out.ascii("[");
        boolean first = true;
        for (int i = 0; i < entry.history().size(); i++) {
            Password previous;
            try {
                previous = vault.previousPassword(entry.id(), i);
            } catch (VaultCorruptedException | IllegalStateException e) {
                if (vault.state() != VaultService.State.UNLOCKED) {
                    throw e;
                }
                skipped.add(entry.draft().site() + ": previous password " + (i + 1));
                continue;
            }
            try (previous) {
                out.ascii(first ? "" : ",");
                first = false;
                out.ascii("{\"lastUsedDate\":");
                out.string(d.updated() == null ? null : d.updated().toString());
                out.ascii(",\"password\":");
                tooLongForBitwarden(previous.characters(), BW_PASSWORD, d, "a previous password", warnings);
                out.chars(previous.characters());
                out.ascii("}");
            }
        }
        out.ascii("]");
    }

    private static void login(JsonBuffer out, VaultService vault, Entry entry, EntryDetails d, EntryExport export,
                              EntryExport.Field totp, List<String> skipped, List<Notice> warnings) {
        out.ascii(",\"login\":{\"fido2Credentials\":[],\"uris\":[");
        for (int i = 0; i < d.urls().size(); i++) {
            out.ascii(i == 0 ? "{\"match\":null,\"uri\":" : ",{\"match\":null,\"uri\":");
            out.string(d.urls().get(i));
            out.ascii("}");
        }
        out.ascii("],\"username\":");
        out.string(d.username().isEmpty() ? null : d.username());
        out.ascii(",\"password\":");
        Password password = export.hasPassword() ? CsvExport.passwordOrSkip(vault, entry, skipped) : null;
        if (password != null) {
            try (password) {
                tooLongForBitwarden(password.characters(), BW_PASSWORD, d, "the password", warnings);
                out.chars(password.characters());
            }
        } else {
            out.ascii("null");
        }
        out.ascii(",\"totp\":");
        if (totp != null) {
            out.chars(totp.value().characters());
        } else {
            out.ascii("null");
        }
        out.ascii("}");
    }

    private static void card(JsonBuffer out, Map<String, EntryExport.Field> natives) {
        out.ascii(",\"card\":{\"cardholderName\":");
        nativeValue(out, natives.get("card.holder"));
        out.ascii(",\"brand\":");
        nativeValue(out, natives.get("card.brand"));
        out.ascii(",\"number\":");
        nativeValue(out, natives.get("card.number"));
        EntryExport.Field expiry = natives.get("card.expiry");
        String month = null;
        String year = null;
        if (expiry != null) {
            var m = MONTH.matcher(new String(expiry.value().characters()));
            if (m.matches()) {
                year = m.group(1);
                month = Integer.toString(Integer.parseInt(m.group(2)));
            }
        }
        out.ascii(",\"expMonth\":");
        out.string(month);
        out.ascii(",\"expYear\":");
        out.string(year);
        out.ascii(",\"code\":");
        nativeValue(out, natives.get("card.cvv"));
        out.ascii("}");
    }

    private static void identity(JsonBuffer out, Map<String, EntryExport.Field> natives) {
        String first = null;
        String last = null;
        EntryExport.Field name = natives.get("id.name");
        if (name != null) {
            String full = new String(name.value().characters());
            int space = full.indexOf(' ');
            first = space < 0 ? full : full.substring(0, space);
            last = space < 0 ? null : full.substring(space + 1);
        }
        out.ascii(",\"identity\":{\"title\":null,\"firstName\":");
        out.string(first);
        out.ascii(",\"middleName\":null,\"lastName\":");
        out.string(last);
        out.ascii(",\"address1\":");
        nativeValue(out, natives.get("id.address"));
        out.ascii(",\"address2\":null,\"address3\":null,\"city\":null,\"state\":null,\"postalCode\":null,"
                + "\"country\":null,\"company\":");
        nativeValue(out, natives.get("id.company"));
        out.ascii(",\"email\":");
        nativeValue(out, natives.get("id.email"));
        out.ascii(",\"phone\":");
        nativeValue(out, natives.get("id.phone"));
        out.ascii(",\"ssn\":null,\"username\":null,\"passportNumber\":");
        nativeValue(out, natives.get("id.document"));
        out.ascii(",\"licenseNumber\":null}");
    }

    private static void nativeValue(JsonBuffer out, EntryExport.Field field) {
        if (field == null) {
            out.ascii("null");
        } else {
            out.chars(field.value().characters());
        }
    }

    // ------------------------------------------------------------------ the JSON bytes

    /** A growing byte buffer for JSON that wipes every array it discards, and itself on close. */
    static final class JsonBuffer implements AutoCloseable {
        private byte[] bytes = new byte[8192];
        private int length;

        void ascii(String text) {
            for (int i = 0; i < text.length(); i++) {
                put((byte) text.charAt(i));
            }
        }

        /** A JSON string, or {@code null}. */
        void string(String text) {
            if (text == null) {
                ascii("null");
            } else {
                chars(text.toCharArray());
            }
        }

        /** {@code value} as a JSON string in UTF-8, escaped, without a String or an unwiped copy. */
        void chars(char[] value) {
            put((byte) '"');
            for (int i = 0; i < value.length; i++) {
                char c = value[i];
                if (c == '"' || c == '\\') {
                    put((byte) '\\');
                    put((byte) c);
                } else if (c < 0x20) {
                    switch (c) {
                        case '\n' -> ascii("\\n");
                        case '\r' -> ascii("\\r");
                        case '\t' -> ascii("\\t");
                        default -> escape(c);
                    }
                } else if (c < 0x80) {
                    put((byte) c);
                } else if (c < 0x800) {
                    put((byte) (0xc0 | c >> 6));
                    put((byte) (0x80 | c & 0x3f));
                } else if (Character.isHighSurrogate(c) && i + 1 < value.length && Character.isLowSurrogate(value[i + 1])) {
                    int cp = Character.toCodePoint(c, value[++i]);
                    put((byte) (0xf0 | cp >> 18));
                    put((byte) (0x80 | cp >> 12 & 0x3f));
                    put((byte) (0x80 | cp >> 6 & 0x3f));
                    put((byte) (0x80 | cp & 0x3f));
                } else if (Character.isSurrogate(c)) {
                    escape(c); // never in a vault; kept as an escape rather than replaced
                } else {
                    put((byte) (0xe0 | c >> 12));
                    put((byte) (0x80 | c >> 6 & 0x3f));
                    put((byte) (0x80 | c & 0x3f));
                }
            }
            put((byte) '"');
        }

        private void escape(char c) {
            ascii(String.format("\\u%04x", (int) c));
        }

        private void put(byte b) {
            if (length == bytes.length) {
                byte[] larger = Arrays.copyOf(bytes, bytes.length * 2);
                Arrays.fill(bytes, (byte) 0);
                bytes = larger;
            }
            bytes[length++] = b;
        }

        byte[] toByteArray() {
            return Arrays.copyOf(bytes, length);
        }

        @Override
        public void close() {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    static String utf8(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }
}
