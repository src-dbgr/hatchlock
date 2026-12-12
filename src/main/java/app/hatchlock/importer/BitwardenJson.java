package app.hatchlock.importer;

import app.hatchlock.importer.NotImported.What;
import app.hatchlock.importer.SecretJson.Arr;
import app.hatchlock.importer.SecretJson.Bool;
import app.hatchlock.importer.SecretJson.Node;
import app.hatchlock.importer.SecretJson.Num;
import app.hatchlock.importer.SecretJson.Obj;
import app.hatchlock.importer.SecretJson.Str;
import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.message.Notice;
import app.hatchlock.otp.InvalidOtpException;
import app.hatchlock.otp.OtpUri;
import app.hatchlock.token.InvalidTokenException;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.Hosts;
import app.hatchlock.vault.ImportItem;
import app.hatchlock.crypto.Utf8;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Reads a JSON export of Bitwarden (unencrypted, or the decrypted content of a password-protected one,
 * see {@link BitwardenEncrypted}), and this app's own complete export ({@link BitwardenJsonExport}, the
 * same format), into full import items ({@link ImportItem#entry}): every item type becomes an entry of
 * a kind of format 7, with its fields.
 * <p>
 * <b>Mapping.</b>
 * <ul>
 *   <li>type 1 (login) → {@code login}: username, websites ({@code login.uris}), password, previous passwords
 *       ({@code passwordHistory}, the newest five), {@code login.totp} as a one-time code field. A login without
 *       a password becomes {@code other} (format 7 has no login without one), its username a text field.</li>
 *   <li>type 2 (secure note) → {@code note}; type 3 (card) → {@code card} with the card fields and their roles;
 *       type 4 (identity) → {@code identity} (name, e-mail, phone, address, company, passport number with
 *       roles; social security and licence numbers hidden, username as text); type 5 (SSH key) →
 *       {@code other} with the private key hidden and public key and fingerprint as text.</li>
 *   <li>custom fields: text (0) → text, hidden (1) → hidden, boolean (2) and linked (3) → text. A text value
 *       longer than 1000 characters becomes hidden; values longer than a hidden value may be are split into
 *       several fields ("label (2)"), so nothing is lost. Notes longer than 4000 characters go into hidden
 *       fields the same way (a secure note: its secret body, {@code note.body}).</li>
 *   <li>the folder and the collections → tags; {@code favorite}; {@code reprompt} 1 → re-prompt.</li>
 *   <li>the custom fields of this app's export: {@code hatchlock-token} (the token, used under the rule of
 *       {@code VaultService.importAll}: only if it derives exactly the password), {@code hatchlock-tags},
 *       {@code hatchlock-expires}, {@code hatchlock-kind} and {@code hatchlock-fields} (the order, labels,
 *       kinds and roles of the fields, so that an entry comes back exactly as it was exported).</li>
 * </ul>
 * The attachments of this app's encrypted complete export ({@value BitwardenJsonExport#ATTACHMENTS_KEY}) are read
 * by {@link ExportAttachments}, after the items and without putting their base64 into the tree.
 * Never imported: ids (every entry gets new ones), {@code ext} and {@code crit} (concept entry-model-2,
 * 8.2), the attachments of Bitwarden's items and passkeys (named in the warnings), items in the trash, item types this version does
 * not know. An invalid one-time code is left out with a warning; an item that would break a rule of the
 * vault (e.g. the byte limit of an entry) is left out with a warning naming the rule, so that the import
 * never fails after the preview. Warnings name the item by its position and title, never a value.
 */
public final class BitwardenJson {

    public static final String FORMAT = "Bitwarden JSON";
    public static final String HATCHLOCK_FORMAT = "Hatchlock (complete export)";
    static final String TOKEN_FIELD = CsvExport.TOKEN_FIELD;
    static final String TAGS_FIELD = "hatchlock-tags";
    static final String EXPIRES_FIELD = "hatchlock-expires";
    static final String KIND_FIELD = "hatchlock-kind";
    static final String LAYOUT_FIELD = "hatchlock-fields";
    /** The custom fields this app writes and reads itself. */
    static final String URLS_FIELD = "hatchlock-urls";
    static final Set<String> OWN_FIELDS = Set.of(TOKEN_FIELD, TAGS_FIELD, EXPIRES_FIELD, KIND_FIELD, LAYOUT_FIELD,
            URLS_FIELD);

    /** Most items of a file. */
    static final int MAX_ITEMS = 50_000;
    /** Items between two heap checks while a file is read. */
    static final int BUDGET_INTERVAL = 256;
    /**
     * Heap a parse allocates per byte of JSON, measured (ImportMemoryTest: a 5 MiB Bitwarden export of logins,
     * about 12 bytes per byte for the tree, the items and their checks) with a margin. Under the Epsilon GC
     * it all stays: the heap check before a parse asks for this much room.
     */
    static final int PARSE_BYTES_PER_BYTE = 16;
    static final int MAX_TITLE = 200;
    static final int MAX_USERNAME = 200;
    static final int MAX_URL = 2000;
    static final int MAX_URLS = 20;
    static final int MAX_NOTES = 4000;
    static final int MAX_FIELDS = 50;
    static final int MAX_LABEL = 100;
    static final int MAX_TEXT = 1000;
    static final int MAX_HIDDEN = 4096;
    static final int MAX_NOTE_BODY_BYTES = 16_000;
    static final int MAX_TAGS = 20;
    static final int MAX_TAG = 50;

    static final String TOTP_LABEL = "One-time code";

    // what the summary of the preview names (NotImported), per item
    static final What NOT_AN_OBJECT = What.of(Code.LOST_NOT_AN_OBJECT, "Items that are not a JSON object");
    static final What IN_TRASH = What.of(Code.LOST_IN_TRASH, "Items in the Bitwarden trash");
    static final What UNKNOWN_TYPE = What.of(Code.LOST_UNKNOWN_TYPE, "Items of a type this version does not know");
    static final What BREAKS_RULE = What.of(Code.LOST_BREAKS_RULE, "Items that break a rule of the vault (e.g. too large)");
    static final What ATTACHMENTS = What.of(Code.LOST_ATTACHMENTS, "Attachments (not part of an export file)");
    static final What PASSKEYS = What.of(Code.LOST_PASSKEYS, "Passkeys");
    static final What HISTORY_NOT_LOGIN = What.of(Code.LOST_HISTORY_NOT_LOGIN,
            "Previous passwords of entries that are not logins");
    static final What OLD_HISTORY = What.of(Code.LOST_OLD_HISTORY, "Previous passwords beyond the newest "
            + app.hatchlock.vault.Entry.MAX_HISTORY, Map.of("max", app.hatchlock.vault.Entry.MAX_HISTORY));
    static final What MANY_FIELDS = What.of(Code.LOST_MANY_FIELDS, "Fields beyond " + MAX_FIELDS + " per entry",
            Map.of("max", MAX_FIELDS));
    static final What LONG_URL = What.of(Code.LOST_LONG_URL, "Websites longer than " + MAX_URL + " characters",
            Map.of("max", MAX_URL));
    static final What MANY_URLS = What.of(Code.LOST_MANY_URLS, "Websites beyond " + MAX_URLS + " per entry",
            Map.of("max", MAX_URLS));
    static final What MANY_TAGS = What.of(Code.LOST_TAGS_BEYOND, "Tags beyond " + MAX_TAGS + " per entry",
            Map.of("max", MAX_TAGS));
    static final What SHORTENED = What.of(Code.LOST_SHORTENED_ITEM,
            "Text shortened to fit the vault (title, username, tag or field label)");
    static final What INVALID_TOTP = What.of(Code.LOST_INVALID_OTP, "One-time codes that are not valid");
    static final What BAD_TOKEN = What.of(Code.LOST_BAD_TOKEN,
            "Hatchlock tokens that are not valid (imported as saved passwords)");
    static final What BAD_EXPIRY = What.of(Code.LOST_BAD_EXPIRY, "Expiry dates that are not dates (" + EXPIRES_FIELD + ")",
            Map.of("field", EXPIRES_FIELD));
    static final What DATES = What.of(Code.LOST_DATES, "Creation and change dates");
    static final What MATCH_RULES = What.of(Code.LOST_MATCH_RULES, "Website match rules");

    private static final Pattern DATE = Pattern.compile("[0-9]{4}-[0-9]{2}(-[0-9]{2})?");
    private static final Pattern MONTH = Pattern.compile("[0-9]{1,2}");
    private static final Pattern YEAR = Pattern.compile("[0-9]{2}|[0-9]{4}");
    private static final Set<String> KINDS = Set.of(EntryContent.LOGIN, EntryContent.NOTE, EntryContent.CARD,
            EntryContent.IDENTITY, EntryContent.OTHER);
    private static final ObjectMapper LAYOUT_JSON = new ObjectMapper();

    private BitwardenJson() {
    }

    /** What a JSON file is. */
    public enum Type {
        /** an unencrypted export */
        PLAIN,
        /** encrypted with a password ({@link BitwardenEncrypted}) */
        PASSWORD_PROTECTED
    }

    /**
     * Whether the file is JSON (an object) rather than CSV: its first character other than white space
     * (after a byte order mark) is <code>{</code>. A CSV file never starts so.
     */
    public static boolean looksLikeJson(byte[] file) {
        int i = 0;
        if (file.length >= 3 && (file[0] & 0xff) == 0xef && (file[1] & 0xff) == 0xbb && (file[2] & 0xff) == 0xbf) {
            i = 3;
        }
        while (i < file.length && (file[i] == ' ' || file[i] == '\t' || file[i] == '\r' || file[i] == '\n')) {
            i++;
        }
        return i < file.length && file[i] == '{';
    }

    /**
     * Which kind of Bitwarden JSON the file is.
     *
     * @throws IllegalArgumentException for an account-restricted encrypted export (only Bitwarden itself can
     *                                  open it), invalid JSON or a file that is no Bitwarden export
     */
    public static Type type(byte[] file) {
        requireSize(file, Math.max(BitwardenEncrypted.MAX_FILE_BYTES, MAX_OWN_EXPORT_FILE_BYTES));
        return type(TopLevel.scan(file)); // streamed: neither the items nor a large string are read into memory
    }

    static Type type(TopLevel top) {
        if (top.encrypted()) {
            if (top.passwordProtected()) {
                return Type.PASSWORD_PROTECTED;
            }
            throw new InvalidInputException(Code.BITWARDEN_ACCOUNT_RESTRICTED, "This Bitwarden export is encrypted with the key of your Bitwarden"
                    + " account (\"account restricted\"): only Bitwarden can open it. Export again in Bitwarden as"
                    + " \"JSON (Encrypted)\" with the type \"Password protected\", or as \"JSON\".");
        }
        if (!top.items()) {
            throw new InvalidInputException(Code.NOT_A_BITWARDEN_EXPORT,
                    "This JSON file is not a Bitwarden export (it has no \"items\")");
        }
        return Type.PLAIN;
    }

    private static void requireSize(byte[] file, int max) {
        if (file.length > max) {
            throw fileTooLarge(max / (1024 * 1024));
        }
    }

    /**
     * Parses an unencrypted export.
     *
     * @param json not modified; the caller wipes it
     * @return the items; the caller closes the result
     * @throws IllegalArgumentException      for invalid JSON, a broken limit, or an encrypted file
     * @throws HeapCheck.Refused             if the app has too little memory to read it now
     */
    public static EntryImportResult parse(byte[] json) {
        return parse(json, ImportItem.MAX_VAULT_ATTACHMENT_BYTES, null);
    }

    /**
     * Parses an unencrypted export, with the attachments of this app's complete export ({@link ExportAttachments}).
     *
     * @param json           not modified; the caller wipes it
     * @param attachmentRoom bytes of attachments the vault can still take: attachments beyond it are left out and
     *                       named
     * @param duplicates     the entries an import skips as duplicates (their attachments are not read), or null
     * @return the items; the caller closes the result
     * @throws IllegalArgumentException      for invalid JSON, a broken limit, or an encrypted file
     * @throws HeapCheck.Refused             if the app has too little memory to read it now
     */
    public static EntryImportResult parse(byte[] json, long attachmentRoom, app.hatchlock.vault.ImportDuplicates duplicates) {
        return parse(json, null, attachmentRoom, duplicates, true);
    }

    /**
     * {@link #parse(byte[], long, app.hatchlock.vault.ImportDuplicates)} with the attachments read from {@code source}
     * (an encrypted export decrypted again: {@code json} is then its content with the attachments replaced by
     * {@code []}, {@link ExportJsonStream#withoutAttachments}); null reads them from {@code json} itself. Without
     * {@code keepAttachments} (a preview) they are checked and named as for an import, but no item gets them.
     */
    static EntryImportResult parse(byte[] json, ExportAttachments.Source source, long attachmentRoom,
                                   app.hatchlock.vault.ImportDuplicates duplicates, boolean keepAttachments) {
        requireSize(json, maxInputBytes(json));
        TopLevel top = TopLevel.scan(json);
        if (type(top) != Type.PLAIN) { // first, without reading the items
            throw new InvalidInputException(Code.EXPORT_NEEDS_PASSWORD, "This export is password-protected: give its password");
        }
        int section = top.attachments() == null ? 0 : top.attachments().length();
        if (section > MAX_ATTACHMENTS_SECTION_BYTES || json.length - section > Math.min(maxInputBytes(json), MAX_OWN_EXPORT_BYTES)) {
            throw fileTooLarge(section > MAX_ATTACHMENTS_SECTION_BYTES ? MAX_OWN_EXPORT_FILE_BYTES >> 20
                    : Math.min(maxInputBytes(json), MAX_OWN_EXPORT_BYTES) >> 20);
        }
        // the tree of the entries; each attachment kept has its own heap check when it is decoded
        HeapCheck.require((long) (json.length - section) * PARSE_BYTES_PER_BYTE / HeapCheck.COST_FACTOR);
        try (SecretJson.Document document = SecretJson.parse(json, SecretJson.MAX_DEPTH, BitwardenJsonExport.ATTACHMENTS_KEY)) {
            Reader reader = new Reader(document.root());
            if (top.attachments() != null) {
                reader.attachments = new ExportAttachments(source != null ? source
                        : () -> new java.io.ByteArrayInputStream(json), attachmentRoom, duplicates, keepAttachments);
            }
            return reader.read();
        }
    }

    /** {@code IMPORT_FILE_TOO_LARGE}: a file of more than {@code mib} MiB. */
    static InvalidInputException fileTooLarge(int mib) {
        return new InvalidInputException(Code.IMPORT_FILE_TOO_LARGE, "The file is larger than " + mib + " MiB",
                Map.of("max", mib));
    }

    // ------------------------------------------------------------------ reading

    private static final class Reader {
        private final Obj root;
        private final Map<String, String> folders = new HashMap<>();
        private final Map<String, String> collections = new HashMap<>();
        private final List<Notice> warnings = new ArrayList<>();
        private final List<ImportItem> items = new ArrayList<>();
        private final NotImported.Counter skippedItems = new NotImported.Counter();
        private final NotImported.Counter values = new NotImported.Counter();
        private int skipped;
        private boolean hatchlock;
        /** The attachments of this app's export, if it has any; read after the items. */
        private ExportAttachments attachments;

        Reader(Obj root) {
            this.root = root;
        }

        EntryImportResult read() {
            names(root.get("folders"), folders);
            names(root.get("collections"), collections);
            List<Node> list = ((Arr) root.get("items")).items();
            if (list.size() > MAX_ITEMS) {
                throw new InvalidInputException(Code.IMPORT_TOO_MANY_ITEMS, "The file has more than " + MAX_ITEMS + " items",
                        Map.of("max", MAX_ITEMS));
            }
            boolean done = false;
            try {
                for (int i = 0; i < list.size(); i++) {
                    if (i % BUDGET_INTERVAL == BUDGET_INTERVAL - 1) {
                        HeapCheck.require(0); // still below 80 % of the heap: else stop before the next items
                    }
                    if (attachments != null && list.get(i) instanceof Obj any) {
                        attachments.seen(text(any.get("id")));
                    }
                    if (!(list.get(i) instanceof Obj item)) {
                        warnings.add(Notice.of(Code.ITEM_NOT_AN_OBJECT, "Item " + (i + 1) + ": not an object, skipped",
                                Map.of("item", i + 1)));
                        skippedItems.add(NOT_AN_OBJECT);
                        skipped++;
                        continue;
                    }
                    ItemReader reader = new ItemReader(this, item, i + 1);
                    ImportItem imported = reader.read();
                    if (imported == null) {
                        skippedItems.add(reader.skippedAs);
                        skipped++;
                        continue;
                    }
                    try {
                        imported.check();
                        items.add(imported);
                        values.addAll(reader.lost);
                        if (attachments != null) {
                            attachments.item(text(item.get("id")), items.size() - 1, i + 1);
                        }
                    } catch (IllegalArgumentException e) {
                        imported.close();
                        Map<String, Object> data = new java.util.LinkedHashMap<>(whereData(i + 1, imported.draft().site()));
                        Coded.of(e).ifPresent(coded -> data.put("cause", Coded.nested(coded)));
                        warnings.add(Notice.of(Code.ITEM_BREAKS_RULE, where(i + 1, imported.draft().site())
                                + ": not imported, " + lower(shown(e.getMessage(), 200)), data));
                        skippedItems.add(BREAKS_RULE);
                        skipped++;
                    }
                }
                if (attachments != null) {
                    attachments.read(items, warnings, values);
                }
                done = true;
                NotImported.Counter all = new NotImported.Counter();
                all.addAll(skippedItems);
                all.addAll(values);
                return new EntryImportResult(hatchlock ? HATCHLOCK_FORMAT : FORMAT, items, warnings, skipped,
                        all.list(NotImported.ITEM));
            } finally {
                if (!done) {
                    items.forEach(ImportItem::close);
                }
            }
        }

        private void names(Node node, Map<String, String> into) {
            if (node instanceof Arr(List<Node> list)) {
                for (Node element : list) {
                    if (element instanceof Obj folder && text(folder.get("id")) != null && text(folder.get("name")) != null) {
                        into.put(text(folder.get("id")), text(folder.get("name")));
                    }
                }
            }
        }
    }

    private static String lower(String message) {
        return message.isEmpty() ? message : Character.toLowerCase(message.charAt(0)) + message.substring(1);
    }

    /**
     * A name (a folder, collection or vault) as the text of a tag, not yet shortened: control and format characters
     * and commas (which separate tags) become spaces, runs of spaces one space, trimmed.
     */
    static String tagText(String name) {
        StringBuilder tag = new StringBuilder();
        name.codePoints().forEach(c -> {
            if (c == ',' || Character.isISOControl(c)) {
                tag.append(' ');
            } else if (Character.getType(c) != Character.FORMAT) {
                tag.appendCodePoint(c);
            }
        });
        String result = tag.toString().strip();
        return result.contains("  ") ? result.replaceAll(" {2,}", " ") : result;
    }

    static String where(int index, String title) {
        return "Item " + index + (title == null || title.isEmpty() ? "" : " (" + shown(title, 60) + ")");
    }

    /** What {@link #where} names, as data of a notice: {@code item}, and {@code title} if the item has one. */
    static Map<String, Object> whereData(int index, String title) {
        return title == null || title.isEmpty() ? Map.of("item", index) : Map.of("item", index, "title", shown(title, 60));
    }

    /**
     * Text of the file as a warning may show it (a title, a label): without control and format characters and
     * clipped to {@code max} characters. Values (passwords, hidden values, keys) are never shown at all.
     */
    static String shown(String text, int max) {
        StringBuilder out = new StringBuilder(Math.min(text.length(), max + 1));
        for (int i = 0; i < text.length() && out.length() < max; ) {
            int c = text.codePointAt(i);
            i += Character.charCount(c);
            if (Character.isISOControl(c) || Character.getType(c) == Character.FORMAT) {
                out.append(' ');
            } else {
                out.appendCodePoint(c);
            }
        }
        return out.length() < text.length() && out.length() >= max ? out + "…" : out.toString();
    }

    /** One item: builds its full import item, or returns null (and a warning) if it is skipped. */
    private static final class ItemReader {
        private final Reader file;
        private final Obj item;
        private final int index;
        private String title = "";
        /** owned secret arrays of the item in progress; wiped unless the item takes them */
        private final List<char[]> owned = new ArrayList<>();
        private final List<FieldDraft> fields = new ArrayList<>();
        private final List<Notice> warnings;
        /** Notes that this app's export moved into hidden fields because Bitwarden limits notes; null if none. */
        private char[] layoutNotes;
        /** What the import summary counts the item as if it is skipped. */
        private What skippedAs;
        /** What of the item is not taken over (for the summary), each kind once. */
        private final Set<What> lost = new java.util.LinkedHashSet<>();

        ItemReader(Reader file, Obj item, int index) {
            this.file = file;
            this.item = item;
            this.index = index;
            this.warnings = file.warnings;
        }

        private void warn(Code code, String what) {
            warn(code, what, Map.of());
        }

        /** A warning about this item: {@code item} and {@code title} (see {@link #whereData}) and {@code data}. */
        private void warn(Code code, String what, Map<String, Object> data) {
            Map<String, Object> all = new java.util.LinkedHashMap<>(whereData(index, title));
            all.putAll(data);
            warnings.add(Notice.of(code, where(index, title) + ": " + what, all));
        }

        ImportItem read() {
            ImportItem result = null;
            try {
                result = build();
                return result;
            } finally {
                // every copy the item does not own (raw one-time code keys, values turned into text, dropped values)
                for (char[] chars : owned) {
                    if (!takenBy(result, chars)) {
                        Arrays.fill(chars, '\0');
                    }
                }
            }
        }

        private ImportItem build() {
            title = clip(stripped(text(item.get("name"))), MAX_TITLE, "the title");
            int type = integer(item.get("type"));
            if (item.get("deletedDate") instanceof Str) {
                warn(Code.ITEM_IN_TRASH, "in the Bitwarden trash, skipped");
                skippedAs = IN_TRASH;
                return null;
            }
            if (type < 1 || type > 8) {
                warn(Code.ITEM_UNKNOWN_TYPE, "an item type this version does not know (" + type + "), skipped",
                        Map.of("type", type));
                skippedAs = UNKNOWN_TYPE;
                return null;
            }
            Obj login = object(item.get("login"));
            List<Custom> custom = customFields();
            Map<String, String> own = ownFields(custom);
            if (!own.isEmpty()) {
                file.hatchlock = true;
            }
            if (item.get("attachments") instanceof Arr(List<Node> attachments) && !attachments.isEmpty()) {
                warn(Code.ITEM_ATTACHMENTS, attachments.size() + " attachment(s) not imported (a JSON export does not contain"
                        + " them)", Map.of("count", attachments.size()));
                lost.add(ATTACHMENTS);
            }
            if (login != null && login.get("fido2Credentials") instanceof Arr(List<Node> passkeys) && !passkeys.isEmpty()) {
                warn(Code.ITEM_PASSKEY, "passkey not imported (Hatchlock does not keep passkeys yet)");
                lost.add(PASSKEYS);
            }
            if (item.get("creationDate") instanceof Str || item.get("revisionDate") instanceof Str) {
                lost.add(DATES); // every entry gets the time of the import
            }
            if (login != null && login.get("uris") instanceof Arr(List<Node> uris)
                    && uris.stream().anyMatch(uri -> uri instanceof Obj o && o.get("match") instanceof Num)) {
                lost.add(MATCH_RULES);
            }

            char[] password = type == 1 && login != null ? secret(login.get("password")) : null;
            if (password != null && password.length == 0) {
                password = null;
            }
            String kind = switch (type) {
                case 1 -> password != null ? EntryContent.LOGIN : EntryContent.OTHER;
                case 2 -> EntryContent.NOTE;
                case 3 -> EntryContent.CARD;
                case 4, 7, 8 -> EntryContent.IDENTITY; // identity, driver's licence, passport
                default -> EntryContent.OTHER; // SSH key, bank account
            };
            String ownKind = own.get(KIND_FIELD);
            if (ownKind != null && !ownKind.equals(kind)) {
                if (KINDS.contains(ownKind) && !ownKind.equals(EntryContent.LOGIN) && !kind.equals(EntryContent.LOGIN)) {
                    kind = ownKind;
                } else {
                    warn(Code.ITEM_KIND_MISMATCH, "the kind given in " + KIND_FIELD + " does not fit the item, imported as "
                            + kind, Map.of("field", KIND_FIELD, "kind", kind));
                }
            }
            if (type == 1 && password == null) {
                warn(Code.ITEM_LOGIN_WITHOUT_PASSWORD, "a login without a password, imported as an entry of the kind other");
            }
            String username = "";
            String loginName = login == null ? "" : stripped(text(login.get("username")));
            if (kind.equals(EntryContent.LOGIN)) {
                username = clip(loginName, MAX_USERNAME, "the username");
            }

            List<String> urls = urls(login, own.get(URLS_FIELD));
            if (title.isEmpty() && !urls.isEmpty()) {
                title = clip(Hosts.siteOf(urls.getFirst()), MAX_TITLE, "the title");
            }

            // fields: the template of the kind (or the layout of this app's export), then the custom fields
            Map<String, Native> natives = natives(type, login, kind, loginName);
            List<Custom> customs = new ArrayList<>(custom.size());
            for (Custom c : custom) {
                if (!OWN_FIELDS.contains(c.name)) {
                    customs.add(c);
                }
            }
            String layout = own.get(LAYOUT_FIELD);
            if (layout == null || !layoutFields(layout, natives, customs)) {
                if (layout != null) {
                    warn(Code.ITEM_LAYOUT_MISMATCH, "the field layout of " + LAYOUT_FIELD + " does not fit the item, fields"
                            + " imported in Bitwarden's order", Map.of("field", LAYOUT_FIELD));
                    wipeFields();
                }
                defaultFields(natives, customs);
            }

            String notes = "";
            if (item.get("notes") instanceof Str(char[] raw) && raw.length > 0) {
                if (raw.length <= MAX_NOTES) {
                    notes = new String(raw); // plain notes of an entry are text, not a secret record
                } else {
                    longNotes(secret(item.get("notes")), kind); // read from the char[]: never a String
                }
            } else if (layoutNotes != null) { // notes this app's export moved into hidden fields for Bitwarden
                if (layoutNotes.length <= MAX_NOTES) {
                    notes = new String(layoutNotes);
                } else {
                    longNotes(layoutNotes, kind);
                }
            }

            List<char[]> history = kind.equals(EntryContent.LOGIN) ? history() : List.of();
            if (!kind.equals(EntryContent.LOGIN) && item.get("passwordHistory") instanceof Arr(List<Node> old) && !old.isEmpty()) {
                warn(Code.ITEM_HISTORY_NOT_LOGIN, old.size() + " previous password(s) not imported (only a login keeps them)",
                        Map.of("count", old.size()));
                lost.add(HISTORY_NOT_LOGIN);
            }

            Token token = null;
            String tokenText = own.get(TOKEN_FIELD);
            if (tokenText != null) {
                if (!kind.equals(EntryContent.LOGIN)) {
                    warn(Code.ITEM_TOKEN_IGNORED, TOKEN_FIELD + " ignored: the entry has no password", Map.of("field", TOKEN_FIELD));
                } else {
                    try {
                        token = TokenCodec.decode(tokenText.strip());
                    } catch (InvalidTokenException | IllegalArgumentException e) {
                        warn(Code.ITEM_TOKEN_INVALID, TOKEN_FIELD + " is not a valid token, the password is imported as a saved one",
                                Map.of("field", TOKEN_FIELD));
                        lost.add(BAD_TOKEN);
                    }
                }
            }
            String expires = expires(own.get(EXPIRES_FIELD));
            List<String> tags = tags(own.get(TAGS_FIELD));
            boolean favorite = item.get("favorite") instanceof Bool(boolean value) && value;
            boolean reprompt = integer(item.get("reprompt")) == 1;

            if (fields.size() > MAX_FIELDS) {
                warn(Code.ITEM_FIELDS_BEYOND, (fields.size() - MAX_FIELDS) + " field(s) beyond the " + MAX_FIELDS
                        + " an entry may have not imported", Map.of("count", fields.size() - MAX_FIELDS, "max", MAX_FIELDS));
                lost.add(MANY_FIELDS);
                for (FieldDraft dropped : fields.subList(MAX_FIELDS, fields.size())) {
                    if (dropped.secret() != null) {
                        Arrays.fill(dropped.secret(), '\0');
                    }
                }
                fields.subList(MAX_FIELDS, fields.size()).clear();
            }
            EntryContent content = new EntryContent(kind, title, username, urls, notes, tags, favorite, expires,
                    // a card from another manager asks for the master first, as a new one; this app's own export
                    // (with its own fields) keeps the flag it carries
                    reprompt || EntryContent.CARD.equals(kind) && own.isEmpty());
            if (password != null && !kind.equals(EntryContent.LOGIN)) {
                // a password of a login imported as another kind cannot happen (kind is login if there is one)
                Arrays.fill(password, '\0');
                password = null;
            }
            return ImportItem.entry(content, password, token, history, fields, index);
        }

        // ---- values

        /** Whether {@code item} owns {@code chars} (the same array, not equal content); false if there is no item. */
        private static boolean takenBy(ImportItem item, char[] chars) {
            if (item == null) {
                return false;
            }
            if (item.password() == chars) {
                return true;
            }
            for (char[] previous : item.history()) {
                if (previous == chars) {
                    return true;
                }
            }
            for (FieldDraft field : item.fields()) {
                if (field.secret() == chars) {
                    return true;
                }
            }
            return false;
        }

        /** An owned copy of a string value, wiped with the item unless the item takes it; null if absent. */
        private char[] secret(Node node) {
            if (node instanceof Str(char[] chars)) {
                char[] copy = chars.clone();
                owned.add(copy);
                return copy;
            }
            return null;
        }

        private String clip(String value, int max, String what) {
            if (value.length() <= max) {
                return value;
            }
            warn(Code.ITEM_SHORTENED, what + " shortened to " + max + " characters",
                    Map.of("what", what.equals("the title") ? "title" : "username", "max", max));
            lost.add(SHORTENED);
            return truncate(value, max).strip();
        }

        private List<String> urls(Obj login, String own) {
            List<String> candidates = new ArrayList<>();
            if (login != null && login.get("uris") instanceof Arr(List<Node> list)) {
                for (Node node : list) {
                    candidates.add(node instanceof Obj object ? stripped(text(object.get("uri"))) : "");
                }
            }
            if (candidates.isEmpty() && own != null) { // websites of an entry that is not a login
                candidates.addAll(Arrays.asList(own.split("\n", -1)));
            }
            List<String> urls = new ArrayList<>();
            {
                for (String candidate : candidates) {
                    String uri = candidate.strip();
                    if (uri.isEmpty()) {
                        continue;
                    }
                    if (uri.length() > MAX_URL) {
                        warn(Code.ITEM_URL_TOO_LONG, "a website longer than " + MAX_URL + " characters not imported",
                                Map.of("max", MAX_URL));
                        lost.add(LONG_URL);
                    } else if (urls.size() == MAX_URLS) {
                        warn(Code.ITEM_URLS_BEYOND, "websites beyond " + MAX_URLS + " not imported", Map.of("max", MAX_URLS));
                        lost.add(MANY_URLS);
                        break;
                    } else {
                        urls.add(uri);
                    }
                }
            }
            return urls;
        }

        private List<char[]> history() {
            List<char[]> history = new ArrayList<>();
            if (item.get("passwordHistory") instanceof Arr(List<Node> list)) {
                for (Node node : list) {
                    char[] previous = node instanceof Obj object ? secret(object.get("password")) : null;
                    if (previous == null || previous.length == 0) {
                        continue;
                    }
                    if (history.size() == app.hatchlock.vault.Entry.MAX_HISTORY) {
                        warn(Code.ITEM_HISTORY_BEYOND, "previous passwords beyond the newest " + app.hatchlock.vault.Entry.MAX_HISTORY
                                + " not imported", Map.of("max", app.hatchlock.vault.Entry.MAX_HISTORY));
                        lost.add(OLD_HISTORY);
                        break;
                    }
                    history.add(previous);
                }
            }
            return history;
        }

        private String expires(String value) {
            if (value == null || value.isBlank()) {
                return null;
            }
            String date = value.strip();
            if (validDate(date)) {
                return date;
            }
            warn(Code.ITEM_EXPIRY_INVALID, EXPIRES_FIELD + " is not a date (YYYY-MM-DD or YYYY-MM), ignored",
                    Map.of("field", EXPIRES_FIELD));
            lost.add(BAD_EXPIRY);
            return null;
        }

        private List<String> tags(String own) {
            List<String> names = new ArrayList<>();
            if (own != null) {
                names.addAll(Arrays.asList(own.split(",", -1)));
            } else {
                String folder = file.folders.get(text(item.get("folderId")));
                if (folder != null) {
                    names.add(folder);
                }
                if (item.get("collectionIds") instanceof Arr(List<Node> ids)) {
                    for (Node id : ids) {
                        String collection = file.collections.get(text(id));
                        if (collection != null) {
                            names.add(collection);
                        }
                    }
                }
            }
            Set<String> seen = new java.util.HashSet<>();
            List<String> tags = new ArrayList<>();
            for (String name : names) {
                String tag = tag(name);
                if (tag.isEmpty() || !seen.add(java.text.Normalizer.normalize(tag, java.text.Normalizer.Form.NFC)
                        .toLowerCase(Locale.ROOT))) {
                    continue;
                }
                if (tags.size() == MAX_TAGS) {
                    warn(Code.ITEM_TAGS_BEYOND, "tags beyond " + MAX_TAGS + " not imported", Map.of("max", MAX_TAGS));
                    lost.add(MANY_TAGS);
                    break;
                }
                tags.add(tag);
            }
            return tags;
        }

        /** A folder or collection name as a tag: no control or format characters, no comma, at most 50 characters. */
        private String tag(String name) {
            String result = tagText(name);
            if (!result.equals(name.strip())) {
                warn(Code.ITEM_TAG_CHANGED, "a tag was changed to fit the rules of a tag");
            }
            if (result.length() > MAX_TAG) {
                warn(Code.ITEM_TAG_SHORTENED, "a tag shortened to " + MAX_TAG + " characters", Map.of("max", MAX_TAG));
                lost.add(SHORTENED);
                result = truncate(result, MAX_TAG).strip();
            }
            return result;
        }

        // ---- fields

        /** A custom field of the item. */
        private record Custom(String name, int type, Node value, int linkedId) {
        }

        private List<Custom> customFields() {
            List<Custom> list = new ArrayList<>();
            if (item.get("fields") instanceof Arr(List<Node> nodes)) {
                for (Node node : nodes) {
                    if (node instanceof Obj field) {
                        String name = text(field.get("name"));
                        list.add(new Custom(name == null ? "" : name, integer(field.get("type")), field.get("value"),
                                integer(field.get("linkedId"))));
                    }
                }
            }
            return list;
        }

        /** The values of this app's own custom fields ({@code hatchlock-...}), each once. */
        private Map<String, String> ownFields(List<Custom> custom) {
            Map<String, String> own = new LinkedHashMap<>();
            for (Custom field : custom) {
                if (!OWN_FIELDS.contains(field.name)) {
                    continue; // any other field, also one named hatchlock-..., is imported as a custom field
                }
                if (own.containsKey(field.name) && (field.name.equals(LAYOUT_FIELD) || field.name.equals(URLS_FIELD))
                        && field.value instanceof Str(char[] chars)) {
                    own.put(field.name, own.get(field.name) + new String(chars)); // split for Bitwarden's limits
                } else if (own.containsKey(field.name)) {
                    warn(Code.ITEM_FIELD_TWICE, "the field " + field.name + " is there twice, the second ignored",
                            Map.of("field", field.name)); // one of OWN_FIELDS
                } else if (field.value instanceof Str(char[] chars)) {
                    own.put(field.name, new String(chars));
                }
            }
            return own;
        }

        /** A value of the item outside its custom fields, with the role and label it gets. */
        private record Native(String role, String kind, String label, char[] secret, String text) {
        }

        /** The values of the item's type in the order of the template of the kind (labels of the web app). */
        private Map<String, Native> natives(int type, Obj login, String kind, String loginName) {
            Map<String, Native> natives = new LinkedHashMap<>();
            switch (type) {
                case 1 -> {
                    if (!kind.equals(EntryContent.LOGIN) && !loginName.isEmpty()) {
                        natives.put("username", new Native("", FieldDraft.TEXT, "Username", null, loginName));
                    }
                    char[] totp = login == null ? null : secret(login.get("totp"));
                    if (totp != null && totp.length > 0) {
                        natives.put("totp", new Native("", FieldDraft.TOTP, TOTP_LABEL, totp, null));
                    }
                }
                case 3 -> {
                    Obj card = object(item.get("card"));
                    if (card != null) {
                        textNative(natives, "card.holder", "Cardholder", text(card.get("cardholderName")));
                        hiddenNative(natives, "card.number", "Number", card.get("number"));
                        String month = stripped(text(card.get("expMonth")));
                        String year = stripped(text(card.get("expYear")));
                        String expiry = expiry(month, year);
                        if (expiry != null) {
                            natives.put("card.expiry", new Native("card.expiry", FieldDraft.DATE, "Expiry", null, expiry));
                        } else if (!month.isEmpty() || !year.isEmpty()) {
                            natives.put("card.expiry", new Native("", FieldDraft.TEXT, "Expiry", null,
                                    (month + "/" + year)));
                        }
                        hiddenNative(natives, "card.cvv", "Security code (CVV)", card.get("code"));
                        textNative(natives, "card.brand", "Brand", text(card.get("brand")));
                    }
                }
                case 4 -> {
                    Obj identity = object(item.get("identity"));
                    if (identity != null) {
                        textNative(natives, "id.name", "Full name", joined(" ", identity, "title", "firstName",
                                "middleName", "lastName"));
                        textNative(natives, "id.email", "E-mail", text(identity.get("email")));
                        textNative(natives, "id.phone", "Phone", text(identity.get("phone")));
                        String place = joined(" ", identity, "postalCode", "city");
                        String address = String.join("\n", nonEmpty(text(identity.get("address1")),
                                text(identity.get("address2")), text(identity.get("address3")), place,
                                text(identity.get("state")), text(identity.get("country"))));
                        textNative(natives, "id.address", "Address", address);
                        textNative(natives, "id.company", "Company", text(identity.get("company")));
                        hiddenNative(natives, "id.document", "Passport number", identity.get("passportNumber"));
                        hiddenField(natives, "ssn", "Social security number", identity.get("ssn"));
                        hiddenField(natives, "licenseNumber", "License number", identity.get("licenseNumber"));
                        String user = stripped(text(identity.get("username")));
                        if (!user.isEmpty()) {
                            natives.put("username", new Native("", FieldDraft.TEXT, "Username", null, user));
                        }
                    }
                }
                case 6 -> {
                    Obj bank = object(item.get("bankAccount"));
                    if (bank != null) {
                        textField(natives, "bankName", "Bank", text(bank.get("bankName")));
                        textField(natives, "nameOnAccount", "Account holder", text(bank.get("nameOnAccount")));
                        textField(natives, "accountType", "Account type", text(bank.get("accountType")));
                        hiddenField(natives, "accountNumber", "Account number", bank.get("accountNumber"));
                        hiddenField(natives, "routingNumber", "Routing number", bank.get("routingNumber"));
                        textField(natives, "branchNumber", "Branch number", text(bank.get("branchNumber")));
                        hiddenField(natives, "iban", "IBAN", bank.get("iban"));
                        textField(natives, "swiftCode", "SWIFT/BIC", text(bank.get("swiftCode")));
                        hiddenField(natives, "pin", "PIN", bank.get("pin"));
                        textField(natives, "bankContactPhone", "Bank phone", text(bank.get("bankContactPhone")));
                    }
                }
                case 7 -> {
                    Obj licence = object(item.get("driversLicense"));
                    if (licence != null) {
                        textNative(natives, "id.name", "Full name", joined(" ", licence, "firstName", "middleName",
                                "lastName"));
                        dateNative(natives, "id.birthdate", "Date of birth", text(licence.get("dateOfBirth")));
                        hiddenNative(natives, "id.document", "Licence number", licence.get("licenseNumber"));
                        textField(natives, "licenseClass", "Licence class", text(licence.get("licenseClass")));
                        textField(natives, "issuingCountry", "Issuing country", text(licence.get("issuingCountry")));
                        textField(natives, "issuingState", "Issuing state", text(licence.get("issuingState")));
                        textField(natives, "issuingAuthority", "Issuing authority", text(licence.get("issuingAuthority")));
                        dateNative(natives, "issueDate", "Issue date", text(licence.get("issueDate")));
                        dateNative(natives, "expirationDate", "Expiry date", text(licence.get("expirationDate")));
                    }
                }
                case 8 -> {
                    Obj passport = object(item.get("passport"));
                    if (passport != null) {
                        textNative(natives, "id.name", "Full name", joined(" ", passport, "givenName", "surname"));
                        dateNative(natives, "id.birthdate", "Date of birth", text(passport.get("dateOfBirth")));
                        hiddenNative(natives, "id.document", "Passport number", passport.get("passportNumber"));
                        hiddenField(natives, "nationalIdentificationNumber", "National ID number",
                                passport.get("nationalIdentificationNumber"));
                        textField(natives, "sex", "Sex", text(passport.get("sex")));
                        textField(natives, "birthPlace", "Place of birth", text(passport.get("birthPlace")));
                        textField(natives, "nationality", "Nationality", text(passport.get("nationality")));
                        textField(natives, "passportType", "Passport type", text(passport.get("passportType")));
                        textField(natives, "issuingCountry", "Issuing country", text(passport.get("issuingCountry")));
                        textField(natives, "issuingAuthority", "Issuing authority", text(passport.get("issuingAuthority")));
                        dateNative(natives, "issueDate", "Issue date", text(passport.get("issueDate")));
                        dateNative(natives, "expirationDate", "Expiry date", text(passport.get("expirationDate")));
                    }
                }
                case 5 -> {
                    Obj ssh = object(item.get("sshKey"));
                    if (ssh != null) {
                        hiddenField(natives, "privateKey", "Private key", ssh.get("privateKey"));
                        String publicKey = text(ssh.get("publicKey"));
                        if (publicKey != null && !publicKey.isEmpty()) {
                            natives.put("publicKey", new Native("", FieldDraft.TEXT, "Public key", null, publicKey));
                        }
                        String fingerprint = text(ssh.get("keyFingerprint"));
                        if (fingerprint != null && !fingerprint.isEmpty()) {
                            natives.put("keyFingerprint", new Native("", FieldDraft.TEXT, "Fingerprint", null, fingerprint));
                        }
                    }
                }
                default -> {
                }
            }
            return natives;
        }

        private void textNative(Map<String, Native> natives, String role, String label, String value) {
            if (value != null && !value.isBlank()) {
                natives.put(role, new Native(role, FieldDraft.TEXT, label, null, value.strip()));
            }
        }

        private void hiddenNative(Map<String, Native> natives, String role, String label, Node value) {
            char[] secret = secret(value);
            if (secret != null && secret.length > 0) {
                natives.put(role, new Native(role, FieldDraft.HIDDEN, label, secret, null));
            }
        }

        /** A text value of the item without a role. */
        private void textField(Map<String, Native> natives, String key, String label, String value) {
            if (value != null && !value.isBlank()) {
                natives.put(key, new Native("", FieldDraft.TEXT, label, null, value.strip()));
            }
        }

        /**
         * A date of the item (Bitwarden writes ISO dates, also with a time: the day is taken), with {@code role} if it
         * is a known role, as text if it is no date.
         */
        private void dateNative(Map<String, Native> natives, String key, String label, String value) {
            if (value == null || value.isBlank()) {
                return;
            }
            String text = value.strip();
            String day = text.length() >= 10 && validDate(text.substring(0, 10)) ? text.substring(0, 10) : null;
            String role = key.contains(".") ? key : "";
            natives.put(key, day != null ? new Native(role, FieldDraft.DATE, label, null, day)
                    : new Native("", FieldDraft.TEXT, label, null, text));
        }

        private void hiddenField(Map<String, Native> natives, String key, String label, Node value) {
            char[] secret = secret(value);
            if (secret != null && secret.length > 0) {
                natives.put(key, new Native("", FieldDraft.HIDDEN, label, secret, null));
            }
        }

        private void defaultFields(Map<String, Native> natives, List<Custom> customs) {
            for (Native value : natives.values()) {
                addNative(value, value.label, value.role, value.kind);
            }
            for (Custom field : customs) {
                addCustom(field, field.name.strip(), null);
            }
        }

        private void addNative(Native value, String label, String role, String kind) {
            if (value.secret != null) {
                if (kind.equals(FieldDraft.TOTP)) {
                    addTotp(label, role, value.secret);
                } else if (kind.equals(FieldDraft.TEXT) || kind.equals(FieldDraft.DATE)) {
                    addText(label, role, new String(value.secret), kind);
                } else {
                    addHidden(label, role, value.secret);
                }
            } else {
                addText(label, role, value.text, kind);
            }
        }

        /**
         * A custom field as its Bitwarden type says ({@code kind} null), or with the kind the layout of this
         * app's export gives it.
         */
        private void addCustom(Custom field, String label, String kind) {
            String effective = kind;
            if (effective == null) {
                effective = switch (field.type) {
                    case 1 -> FieldDraft.HIDDEN;
                    default -> FieldDraft.TEXT;
                };
            }
            if (field.type == 3) {
                addText(label, "", linked(field.linkedId), FieldDraft.TEXT);
                return;
            }
            String role = "";
            switch (effective) {
                case FieldDraft.HIDDEN, FieldDraft.TOTP -> {
                    char[] secret = field.value instanceof Bool(boolean b) ? Boolean.toString(b).toCharArray()
                            : secret(field.value);
                    if (secret == null || secret.length == 0) {
                        addText(label, role, "", FieldDraft.TEXT); // a hidden value is never empty in Hatchlock
                    } else if (effective.equals(FieldDraft.TOTP)) {
                        addTotp(label, role, secret);
                    } else {
                        addHidden(label, role, secret);
                    }
                }
                default -> {
                    String value = switch (field.value) {
                        case Str(char[] chars) -> new String(chars);
                        case Bool(boolean b) -> Boolean.toString(b);
                        case Num(String literal) -> literal;
                        case null, default -> "";
                    };
                    addText(label, role, value, effective);
                }
            }
        }

        private static String linked(int linkedId) {
            String target = switch (linkedId) {
                case 100 -> "username";
                case 101 -> "password";
                case 300 -> "cardholder name";
                case 301 -> "expiry month";
                case 302 -> "expiry year";
                case 303 -> "security code";
                case 304 -> "brand";
                case 305 -> "number";
                default -> linkedId >= 400 && linkedId < 500 ? "an identity value" : "another value";
            };
            return "(linked to the " + target + ")";
        }

        private String label(String label) {
            String stripped = label == null ? "" : label.strip();
            if (stripped.length() > MAX_LABEL) {
                warn(Code.ITEM_LABEL_SHORTENED, "a field label shortened to " + MAX_LABEL + " characters",
                        Map.of("max", MAX_LABEL));
                lost.add(SHORTENED);
                return truncate(stripped, MAX_LABEL).strip();
            }
            return stripped;
        }

        private void addText(String label, String role, String value, String kind) {
            String name = label(label);
            if (kind.equals(FieldDraft.DATE)) {
                if (validDate(value.strip())) {
                    fields.add(FieldDraft.date(name, role, value.strip()));
                    return;
                }
                kind = FieldDraft.TEXT;
                role = "";
            }
            if (value.length() <= MAX_TEXT) {
                fields.add(FieldDraft.text(name, role, value));
                return;
            }
            warn(Code.ITEM_TEXT_AS_HIDDEN, "the value of the field \"" + shown(name, 40) + "\" is longer than "
                    + MAX_TEXT + " characters, imported as hidden", Map.of("label", shown(name, 40), "max", MAX_TEXT));
            char[] chars = value.toCharArray();
            owned.add(chars);
            addHidden(name, "", chars);
        }

        /** A hidden value; one longer than a hidden value may be is split into several fields, nothing lost. */
        private void addHidden(String label, String role, char[] value) {
            String name = label(label);
            if (role.equals("note.body") ? utf8Length(value) <= MAX_NOTE_BODY_BYTES : value.length <= MAX_HIDDEN) {
                fields.add(FieldDraft.hidden(name, role, value));
                return;
            }
            warn(Code.ITEM_HIDDEN_SPLIT, "the value of the field \"" + shown(name, 40) + "\" is longer than "
                    + MAX_HIDDEN + " characters, split into several hidden fields",
                    Map.of("label", shown(name, 40), "max", MAX_HIDDEN));
            split(name, value);
        }

        private void split(String name, char[] value) {
            int part = 1;
            for (int from = 0; from < value.length; part++) {
                int to = Math.min(value.length, from + MAX_HIDDEN);
                if (to < value.length && Character.isHighSurrogate(value[to - 1])) {
                    to--;
                }
                char[] piece = Arrays.copyOfRange(value, from, to);
                owned.add(piece);
                String partLabel = part == 1 ? name : truncate(name, MAX_LABEL - 6).strip() + " (" + part + ")";
                fields.add(FieldDraft.hidden(partLabel, "", piece));
                from = to;
            }
        }

        private void addTotp(String label, String role, char[] value) {
            String name = label(label);
            byte[] utf8 = app.hatchlock.crypto.Secret.encodeUtf8(value);
            byte[] uri = null;
            try {
                uri = OtpUri.normalise(utf8);
                char[] chars = Utf8.decode(uri);
                owned.add(chars);
                fields.add(FieldDraft.totp(name, role, chars));
            } catch (InvalidOtpException e) {
                warn(Code.ITEM_OTP_INVALID, "the one-time code \"" + shown(name, 40) + "\" not imported: "
                        + lower(e.getMessage()), Map.of("label", shown(name, 40), "cause", Coded.nested(e)));
                lost.add(INVALID_TOTP);
            } catch (Utf8.InvalidUtf8Exception e) {
                warn(Code.ITEM_OTP_INVALID, "the one-time code \"" + shown(name, 40) + "\" not imported",
                        Map.of("label", shown(name, 40)));
                lost.add(INVALID_TOTP);
            } finally {
                Arrays.fill(utf8, (byte) 0);
                if (uri != null) {
                    Arrays.fill(uri, (byte) 0);
                }
            }
        }

        /** Notes longer than the notes of an entry may be (an owned array): a secret body of a secure note, or hidden fields. */
        private void longNotes(char[] chars, String kind) {
            if (kind.equals(EntryContent.NOTE) && utf8Length(chars) <= MAX_NOTE_BODY_BYTES
                    && fields.stream().noneMatch(f -> f.role().equals("note.body"))) {
                warn(Code.ITEM_NOTES_AS_BODY, "the notes are longer than " + MAX_NOTES + " characters, imported as the"
                        + " secret body of the note", Map.of("max", MAX_NOTES));
                fields.addFirst(FieldDraft.hidden("Note", "note.body", chars));
                return;
            }
            warn(Code.ITEM_NOTES_AS_FIELDS, "the notes are longer than " + MAX_NOTES + " characters, imported as hidden"
                    + " fields \"Notes\"", Map.of("max", MAX_NOTES));
            split("Notes", chars);
        }

        private void wipeFields() {
            fields.clear(); // the secrets are in owned and are wiped with it, or taken by the item
        }

        /**
         * The fields as the layout of this app's export lists them: their order, kinds, labels and roles, the
         * values from the native slots of the item or from its custom fields in order. False (and nothing added)
         * if the layout does not fit the item exactly: then the default order applies.
         */
        private boolean layoutFields(String layout, Map<String, Native> natives, List<Custom> customs) {
            List<Map<String, String>> elements;
            try {
                if (layout.length() > 64 * 1024) {
                    return false;
                }
                elements = LAYOUT_JSON.readValue(layout, new TypeReference<>() {
                });
            } catch (Exception e) {
                return false;
            }
            if (elements == null || elements.size() > 2 * MAX_FIELDS) {
                return false;
            }
            int next = 0;
            Set<String> used = new java.util.HashSet<>();
            List<Runnable> adds = new ArrayList<>();
            for (Map<String, String> element : elements) {
                if (element == null) {
                    return false;
                }
                String kind = element.get("kind");
                String label = element.getOrDefault("label", "");
                String role = element.getOrDefault("role", "");
                String from = element.get("from");
                int parts = parts(element.get("parts"));
                boolean notes = NOTES_ELEMENT.equals(kind);
                if (kind == null || !(FieldDraft.KINDS.contains(kind) || notes) || from == null || label == null
                        || role == null || parts < 1 || (notes && (!from.equals("field") || !role.isEmpty()))
                        || (!role.isEmpty() && !role.matches("[a-z]{1,15}\\.[a-z]{1,24}"))) {
                    return false;
                }
                if (from.equals("field")) {
                    if (next + parts > customs.size()) {
                        return false;
                    }
                    Custom field = joinedParts(customs.subList(next, next + parts));
                    next += parts;
                    if (field == null) {
                        return false;
                    }
                    if (notes) {
                        adds.add(() -> layoutNotes = field.value instanceof Str(char[] chars) ? chars : null);
                        continue;
                    }
                    adds.add(() -> {
                        if (role.isEmpty()) {
                            addCustom(field, label, kind);
                        } else {
                            addRoleCustom(field, label, role, kind);
                        }
                    });
                } else {
                    Native value = natives.get(from);
                    if (value == null || !used.add(from)) {
                        return false;
                    }
                    adds.add(() -> addNative(value, label, role, kind));
                }
            }
            if (next != customs.size() || used.size() != natives.size()) {
                return false;
            }
            adds.forEach(Runnable::run);
            return true;
        }

        /**
         * The value of a field that this app's export split into several custom fields for Bitwarden's limits,
         * joined again (an owned array); the field itself if there is one part; null if a part has no text value.
         */
        private Custom joinedParts(List<Custom> parts) {
            if (parts.size() == 1) {
                return parts.getFirst();
            }
            int length = 0;
            for (Custom part : parts) {
                if (!(part.value instanceof Str(char[] chars))) {
                    return null;
                }
                length += chars.length;
            }
            char[] all = new char[length];
            owned.add(all);
            int at = 0;
            for (Custom part : parts) {
                char[] chars = ((Str) part.value).chars();
                System.arraycopy(chars, 0, all, at, chars.length);
                at += chars.length;
            }
            Custom first = parts.getFirst();
            return new Custom(first.name, first.type, new Str(all), first.linkedId);
        }

        private void addRoleCustom(Custom field, String label, String role, String kind) {
            if (kind.equals(FieldDraft.HIDDEN) || kind.equals(FieldDraft.TOTP)) {
                char[] secret = secret(field.value);
                if (secret == null || secret.length == 0) {
                    addText(label, "", "", FieldDraft.TEXT);
                } else if (kind.equals(FieldDraft.TOTP)) {
                    addTotp(label, role, secret);
                } else {
                    addHidden(label, role, secret);
                }
            } else {
                addText(label, role, field.value instanceof Str(char[] chars) ? new String(chars) : "", kind);
            }
        }
    }

    // ------------------------------------------------------------------ helpers

    /** The layout element of notes that the export moved into hidden fields (Bitwarden limits notes). */
    static final String NOTES_ELEMENT = "notes";

    /** {@code "parts"} of a layout element: 1 if absent, 0 if invalid. */
    private static int parts(String text) {
        if (text == null) {
            return 1;
        }
        if (!text.matches("[1-9][0-9]?")) {
            return 0;
        }
        return Integer.parseInt(text);
    }

    /** Bytes of the UTF-8 encoding of {@code chars} (a surrogate pair 4), without encoding them. */
    static int utf8Length(char[] chars) {
        int bytes = 0;
        for (int i = 0; i < chars.length; i++) {
            char c = chars[i];
            if (Character.isHighSurrogate(c) && i + 1 < chars.length && Character.isLowSurrogate(chars[i + 1])) {
                bytes += 4;
                i++;
            } else {
                bytes += c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
            }
        }
        return bytes;
    }

    /**
     * The largest JSON file an import reads: 5 MiB as for every import, and up to {@link #MAX_OWN_EXPORT_FILE_BYTES}
     * for this app's complete export (recognised by its field {@code hatchlock-kind} near the start), which a large
     * vault can exceed: {@link #MAX_OWN_EXPORT_BYTES} of entries and {@link #MAX_ATTACHMENTS_SECTION_BYTES} of
     * attachments, each checked by {@link #parse}.
     */
    static int maxInputBytes(byte[] json) {
        return isOwnExport(json) ? MAX_OWN_EXPORT_FILE_BYTES : CsvReader.MAX_INPUT_BYTES;
    }

    /**
     * Largest complete export of this app that an import reads, without its attachments (a vault of about 25 000
     * logins). Also the limit of a ZIP archive and of the JSON of the other apps' exports that share it.
     */
    public static final int MAX_OWN_EXPORT_BYTES = 16 * 1024 * 1024;
    /**
     * Largest member {@value BitwardenJsonExport#ATTACHMENTS_KEY} of a complete export that an import reads: the 32 MiB
     * of attachments a vault may hold are 42.7 MiB of base64; the rest leaves room for the names, sizes and SHA-512 of
     * thousands of them.
     */
    public static final int MAX_ATTACHMENTS_SECTION_BYTES = 48 * 1024 * 1024;
    /** Largest complete export of this app that an import reads, with its attachments. */
    public static final int MAX_OWN_EXPORT_FILE_BYTES = MAX_OWN_EXPORT_BYTES + MAX_ATTACHMENTS_SECTION_BYTES;

    private static final byte[] OWN_MARKER = ("\"" + "hatchlock-kind" + "\"").getBytes(java.nio.charset.StandardCharsets.US_ASCII);

    /** Whether the first 64 KiB of the file name the field {@code hatchlock-kind} (every item of the export has it). */
    static boolean isOwnExport(byte[] json) {
        int end = Math.min(json.length, 64 * 1024) - OWN_MARKER.length;
        outer:
        for (int i = 0; i <= end; i++) {
            for (int j = 0; j < OWN_MARKER.length; j++) {
                if (json[i + j] != OWN_MARKER[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    static String text(Node node) {
        return node instanceof Str(char[] chars) ? new String(chars) : null;
    }

    private static String stripped(String text) {
        return text == null ? "" : text.strip();
    }

    private static Obj object(Node node) {
        return node instanceof Obj object ? object : null;
    }

    /** An integer value (a number or a string of digits), -1 if absent or not one; no regex, no copy. */
    private static int integer(Node node) {
        CharSequence digits = switch (node) {
            case Num(String l) -> l;
            case Str(char[] chars) -> java.nio.CharBuffer.wrap(chars);
            case null, default -> null;
        };
        if (digits == null) {
            return -1;
        }
        int from = 0;
        int to = digits.length();
        while (from < to && digits.charAt(from) == ' ') {
            from++;
        }
        while (to > from && digits.charAt(to - 1) == ' ') {
            to--;
        }
        if (to == from || to - from > 9) {
            return -1;
        }
        int value = 0;
        for (int i = from; i < to; i++) {
            char c = digits.charAt(i);
            if (c < '0' || c > '9') {
                return -1;
            }
            value = value * 10 + (c - '0');
        }
        return value;
    }

    private static String joined(String separator, Obj object, String... keys) {
        List<String> parts = new ArrayList<>();
        for (String key : keys) {
            String value = stripped(text(object.get(key)));
            if (!value.isEmpty()) {
                parts.add(value);
            }
        }
        return String.join(separator, parts);
    }

    private static List<String> nonEmpty(String... values) {
        List<String> parts = new ArrayList<>();
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                parts.add(value.strip());
            }
        }
        return parts;
    }

    /** {@code YYYY-MM} from Bitwarden's month ("1" to "12") and year ("2029" or "29"); null if not both valid. */
    static String expiry(String month, String year) {
        if (!MONTH.matcher(month).matches() || !YEAR.matcher(year).matches()) {
            return null;
        }
        int m = Integer.parseInt(month);
        int y = Integer.parseInt(year);
        if (m < 1 || m > 12) {
            return null;
        }
        if (year.length() == 2) {
            y += 2000;
        }
        if (y < 1) {
            return null;
        }
        return String.format(Locale.ROOT, "%04d-%02d", y, m);
    }

    static boolean validDate(String text) {
        if (!DATE.matcher(text).matches()) {
            return false;
        }
        try {
            LocalDate.parse(text.length() == 7 ? text + "-01" : text);
            return !text.startsWith("0000");
        } catch (DateTimeParseException e) {
            return false;
        }
    }

    /** The first {@code max} code units, without splitting a surrogate pair. */
    static String truncate(String value, int max) {
        if (value.length() <= max) {
            return value;
        }
        int end = max;
        if (Character.isHighSurrogate(value.charAt(end - 1))) {
            end--;
        }
        return value.substring(0, end);
    }

    /** Distinct values in order. */
    static List<String> distinct(List<String> values) {
        return new ArrayList<>(new LinkedHashSet<>(values));
    }
}
