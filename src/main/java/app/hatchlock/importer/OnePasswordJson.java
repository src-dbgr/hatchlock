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
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.Hosts;
import app.hatchlock.vault.ImportDuplicates;
import app.hatchlock.vault.ImportItem;

import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Reads {@code export.data}, the JSON of a 1Password 1PUX export ({@link OnePasswordExport}), into full import items
 * with their attachments. 1Password documents the format only in outline and its examples disagree with the prose;
 * this follows the support page "About the 1Password Unencrypted Export (.1pux) format" and the open-source
 * importers of Bitwarden ({@code onepassword-1pux-importer.ts} and its types) and KeePassXC ({@code OPUXReader.cpp}):
 * <pre>
 * { "accounts": [ { "attrs": { "accountName", … },
 *     "vaults": [ { "attrs": { "uuid", "name", "type", … },
 *       "items": [ { "uuid", "favIndex", "createdAt", "updatedAt", "state": "active" | "archived", "categoryUuid",
 *         "overview": { "title", "subtitle", "url", "urls": [ {"label", "url"} ], "tags": [ … ] },
 *         "details": { "loginFields": [ {"value", "name", "fieldType", "designation"} ], "notesPlain", "password",
 *           "sections": [ { "title", "name", "fields": [ { "title", "id", "value": { "&lt;type&gt;": … } } ] } ],
 *           "passwordHistory": [ {"value", "time"} ],
 *           "documentAttributes": {"fileName", "documentId", "decryptedSize"} } } ] } ] } ] }
 * </pre>
 * <b>Mapping</b> (by {@code categoryUuid}):
 * <ul>
 *   <li>001 Login and 005 Password → {@code login}: the {@code loginFields} with the designation username and
 *       password (005: {@code details.password}); other form fields as text, or hidden for a password field. Without
 *       a password → {@code other}, the username a text field.</li>
 *   <li>002 Credit Card → {@code card}: holder, number, expiry ({@code monthYear}), CVV, PIN and type (the brand)
 *       with their roles.</li>
 *   <li>003 Secure Note → {@code note}: the text becomes the secret body of the note.</li>
 *   <li>004 Identity → {@code identity}: first name, initial and last name together as the name, e-mail, the
 *       default phone, birth date, address and company with their roles; 106 Passport and 103 Driver License →
 *       {@code identity} with name, birth date, address and the document number (hidden) with their roles;
 *       108 Social Security Number → {@code identity}, the name with its role, the number hidden.</li>
 *   <li>every other category (006 Document, 100 Software License, 101 Bank Account, 102 Database, 104 Outdoor
 *       License, 105 Membership, 107 Reward Program, 109 Wireless Router, 110 Server, 111 Email Account,
 *       112 API Credential, 113 Medical Record, 114 SSH Key, 115 Crypto Wallet) and a category this version does
 *       not know (with a warning) → {@code other} with their fields.</li>
 *   <li>fields of sections by the type of their value: {@code string}, {@code url}, {@code phone}, {@code menu},
 *       {@code gender}, {@code reference}, {@code email} and {@code address} as text; {@code concealed} and
 *       {@code creditCardNumber} hidden (also a few values 1Password keeps as plain text that are secrets: account
 *       and routing number, IBAN, licence key, membership number, the number of a passport, licence or social
 *       security card);
 *       {@code totp} a one-time code; {@code date} (Unix time) and {@code monthYear} ({@code YYYYMM}) dates;
 *       {@code sshKey} the private key hidden, public key, fingerprint and key type as text; {@code file} an
 *       attachment; a string of an unknown type hidden. A field of a section of the user's own (not one of the
 *       category's) is labelled "section: field". Empty values are not imported.</li>
 *   <li>{@code passwordHistory} → previous passwords of a login, the newest five.</li>
 *   <li>attachments ({@code file} fields, and the file of a Document) → attachments of the entry, read from
 *       {@code files/}, as far as the limits of the vault allow: 1 MiB per file, 10 per entry, and the room left in
 *       the vault's 32 MiB, in the order of the file; the files of a duplicate the import skips are not read.</li>
 *   <li>the vault name and the tags → tags; an archived item gets the tag {@code archived} as well;
 *       {@code favIndex} → favourite; the websites of {@code overview.url} and {@code overview.urls}.</li>
 * </ul>
 * Never imported, each named in the summary of the preview (and in a warning naming the item by its position and
 * title, never a value): items in the trash (skipped), passkeys, previous passwords beyond five or of an entry that
 * is no login, attachments beyond the limits or missing from the archive, field values of an unknown kind that are
 * no string, creation and change times. Not kept either, as they hold nothing of the user's: the labels of
 * websites, the password strength 1Password computed, icons and Watchtower settings. Limits and the handling of long
 * values follow {@link BitwardenJson}.
 */
public final class OnePasswordJson {

    public static final String FORMAT = "1Password (1PUX)";
    /** Deepest nesting: the metadata of an SSH key in a field of a section of an item is fifteen levels down. */
    static final int MAX_DEPTH = 16;
    /** Largest JSON read, as this app's own complete export. */
    static final int MAX_JSON_BYTES = BitwardenJson.MAX_OWN_EXPORT_BYTES;

    /** The value of the data field {@code app} that picks the 1Password text of a shared code. */
    static final Map<String, Object> ONE_PASSWORD = Map.of("app", "onePassword");

    /** Longest name of an attachment (docs/vault-format-7.md, 14.1). */
    private static final int MAX_ATTACHMENT_NAME = 255;

    /** The tag of an archived item. */
    static final String ARCHIVED_TAG = "archived";

    // what the summary of the preview names (NotImported), per item
    static final What NOT_AN_OBJECT = BitwardenJson.NOT_AN_OBJECT;
    static final What IN_TRASH = What.of(Code.LOST_IN_TRASH, "Items in the 1Password trash", ONE_PASSWORD);
    static final What BREAKS_RULE = BitwardenJson.BREAKS_RULE;
    static final What PASSKEYS = BitwardenJson.PASSKEYS;
    static final What OLD_HISTORY = BitwardenJson.OLD_HISTORY;
    static final What HISTORY_NOT_LOGIN = BitwardenJson.HISTORY_NOT_LOGIN;
    static final What DATES = BitwardenJson.DATES;
    static final What UNKNOWN_FIELD = ProtonPassJson.UNKNOWN_FIELD;
    static final What ATTACHMENT_MISSING = What.of(Code.LOST_ATTACHMENT_FILES,
            "Attachments missing from the export file", Map.of("problem", "missing"));
    static final What ATTACHMENT_TOO_LARGE = What.of(Code.LOST_ATTACHMENT_FILES,
            "Attachments larger than 1 MiB", Map.of("problem", "tooLarge"));
    static final What ATTACHMENT_BEYOND = What.of(Code.LOST_ATTACHMENT_FILES,
            "Attachments beyond " + ImportItem.MAX_ATTACHMENTS + " per entry", Map.of("problem", "beyond"));
    static final What ATTACHMENT_VAULT_FULL = What.of(Code.LOST_ATTACHMENT_FILES,
            "Attachments beyond the 32 MiB a vault may hold", Map.of("problem", "vaultFull"));

    /** The categories of 1Password ({@code categoryUuid}) and their names. */
    static final Map<String, String> CATEGORIES = Map.ofEntries(
            Map.entry("001", "Login"), Map.entry("002", "Credit Card"), Map.entry("003", "Secure Note"),
            Map.entry("004", "Identity"), Map.entry("005", "Password"), Map.entry("006", "Document"),
            Map.entry("100", "Software License"), Map.entry("101", "Bank Account"), Map.entry("102", "Database"),
            Map.entry("103", "Driver License"), Map.entry("104", "Outdoor License"), Map.entry("105", "Membership"),
            Map.entry("106", "Passport"), Map.entry("107", "Reward Program"),
            Map.entry("108", "Social Security Number"), Map.entry("109", "Wireless Router"),
            Map.entry("110", "Server"), Map.entry("111", "Email Account"), Map.entry("112", "API Credential"),
            Map.entry("113", "Medical Record"), Map.entry("114", "SSH Key"), Map.entry("115", "Crypto Wallet"));

    /** Field ids of a category whose value becomes a field with a role (if its kind fits the role). */
    private static final Map<String, Map<String, String>> ROLES = Map.of(
            "002", Map.of("cardholder", "card.holder", "ccnum", "card.number", "expiry", "card.expiry",
                    "cvv", "card.cvv", "pin", "card.pin", "type", "card.brand"),
            "004", Map.of("email", "id.email", "defphone", "id.phone", "birthdate", "id.birthdate",
                    "address", "id.address", "company", "id.company"),
            "103", Map.of("fullname", "id.name", "number", "id.document", "birthdate", "id.birthdate",
                    "address", "id.address"),
            "106", Map.of("fullname", "id.name", "number", "id.document", "birthdate", "id.birthdate"),
            "108", Map.of("name", "id.name"));

    /** The kind of field a role needs (EntryV2Codec.ROLES). */
    private static final Map<String, String> ROLE_KINDS = Map.ofEntries(
            Map.entry("card.holder", FieldDraft.TEXT), Map.entry("card.number", FieldDraft.HIDDEN),
            Map.entry("card.expiry", FieldDraft.DATE), Map.entry("card.cvv", FieldDraft.HIDDEN),
            Map.entry("card.pin", FieldDraft.HIDDEN), Map.entry("card.brand", FieldDraft.TEXT),
            Map.entry("id.name", FieldDraft.TEXT), Map.entry("id.email", FieldDraft.TEXT),
            Map.entry("id.phone", FieldDraft.TEXT), Map.entry("id.address", FieldDraft.TEXT),
            Map.entry("id.company", FieldDraft.TEXT), Map.entry("id.birthdate", FieldDraft.DATE),
            Map.entry("id.document", FieldDraft.HIDDEN));

    /** Field ids whose plain-text value is a secret: imported hidden. */
    private static final Map<String, Set<String>> SECRET_IDS = Map.of(
            "100", Set.of("reg_code"),
            "101", Set.of("accountNo", "routingNo", "iban"),
            "103", Set.of("number"),
            "104", Set.of("number"),
            "105", Set.of("membership_no"),
            "106", Set.of("number"),
            "108", Set.of("number"));

    /** The parts of an identity's name, joined into its name. */
    private static final List<String> NAME_PARTS = List.of("firstname", "initial", "lastname");

    /** The brands of {@code creditCardType}. */
    private static final Map<String, String> BRANDS = Map.ofEntries(
            Map.entry("visa", "Visa"), Map.entry("mc", "Mastercard"), Map.entry("mastercard", "Mastercard"),
            Map.entry("amex", "American Express"), Map.entry("discover", "Discover"),
            Map.entry("diners", "Diners Club"), Map.entry("jcb", "JCB"), Map.entry("unionpay", "UnionPay"),
            Map.entry("maestro", "Maestro"), Map.entry("carteblanche", "Carte Blanche"),
            Map.entry("laser", "Laser"), Map.entry("solo", "Solo"), Map.entry("switch", "Switch"),
            Map.entry("visaelectron", "Visa Electron"));

    private OnePasswordJson() {
    }

    /** The files of the archive an item's attachments are read from. */
    interface Files {
        /** The file of an attachment; null if the archive has none. */
        ZipArchive.Entry find(String documentId, String fileName);

        /** Its size, as the archive declares it (checked when it is read). */
        long size(ZipArchive.Entry entry);

        /** Its content, at most 1 MiB; the caller wipes it. */
        byte[] read(ZipArchive.Entry entry);
    }

    /**
     * Parses the JSON of a 1PUX export.
     *
     * @param json           not modified; the caller wipes it
     * @param files          the attachments of the archive
     * @param attachmentRoom bytes of attachments the vault can still take
     * @param skipped        the accounts of the vault whose duplicates the import skips (null: duplicates are
     *                       added): the attachments of such an item are not read and use none of the room
     * @return the items; the caller closes the result
     * @throws IllegalArgumentException for invalid JSON, a broken limit or JSON that is no 1PUX export
     * @throws HeapCheck.Refused        if the app has too little memory to read it now
     */
    static EntryImportResult parse(byte[] json, Files files, long attachmentRoom, ImportDuplicates skipped) {
        if (json.length > MAX_JSON_BYTES) {
            throw BitwardenJson.fileTooLarge(MAX_JSON_BYTES / (1024 * 1024));
        }
        HeapCheck.require((long) json.length * BitwardenJson.PARSE_BYTES_PER_BYTE / HeapCheck.COST_FACTOR);
        try (SecretJson.Document document = SecretJson.parse(json, MAX_DEPTH)) {
            if (!(document.root().get("accounts") instanceof Arr)) {
                throw OnePasswordExport.notAnExport("The " + OnePasswordExport.DATA
                        + " of this ZIP file is not a 1Password export (it has no \"accounts\")");
            }
            return new Reader(document.root(), files, attachmentRoom, skipped).read();
        }
    }

    // ------------------------------------------------------------------ the file

    private static final class Reader {
        private final Obj root;
        private final Files files;
        private final long attachmentRoom;
        private final ImportDuplicates skippedDuplicates;
        private long attachmentBytes;
        private final List<Notice> warnings = new ArrayList<>();
        private final List<ImportItem> items = new ArrayList<>();
        private final NotImported.Counter skippedItems = new NotImported.Counter();
        private final NotImported.Counter values = new NotImported.Counter();
        private int skipped;
        private int index;

        Reader(Obj root, Files files, long attachmentRoom, ImportDuplicates skippedDuplicates) {
            this.skippedDuplicates = skippedDuplicates;
            this.root = root;
            this.files = files;
            this.attachmentRoom = Math.max(0, attachmentRoom);
        }

        EntryImportResult read() {
            List<Obj> vaults = new ArrayList<>();
            int total = 0;
            for (Node account : ((Arr) root.get("accounts")).items()) {
                if (account instanceof Obj a && a.get("vaults") instanceof Arr(List<Node> list)) {
                    for (Node vault : list) {
                        if (vault instanceof Obj v) {
                            vaults.add(v);
                            if (v.get("items") instanceof Arr(List<Node> vaultItems)) {
                                total += vaultItems.size();
                            }
                        }
                    }
                }
            }
            if (total > BitwardenJson.MAX_ITEMS) {
                throw new InvalidInputException(Code.IMPORT_TOO_MANY_ITEMS, "The file has more than "
                        + BitwardenJson.MAX_ITEMS + " items", Map.of("max", BitwardenJson.MAX_ITEMS));
            }
            boolean done = false;
            try {
                for (Obj vault : vaults) {
                    vault(vault);
                }
                done = true;
                NotImported.Counter all = new NotImported.Counter();
                all.addAll(skippedItems);
                all.addAll(values);
                return new EntryImportResult(FORMAT, items, warnings, skipped, all.list(NotImported.ITEM));
            } finally {
                if (!done) {
                    items.forEach(ImportItem::close);
                }
            }
        }

        private void vault(Obj vault) {
            Obj attrs = object(vault.get("attrs"));
            String vaultName = ItemBuilder.stripped(attrs == null ? null : BitwardenJson.text(attrs.get("name")));
            if (!(vault.get("items") instanceof Arr(List<Node> list))) {
                return;
            }
            for (Node node : list) {
                index++;
                if (index % BitwardenJson.BUDGET_INTERVAL == 0) {
                    HeapCheck.require(0);
                }
                if (!(node instanceof Obj item)) {
                    warnings.add(Notice.of(Code.ITEM_NOT_AN_OBJECT, "Item " + index + ": not an object, skipped",
                            Map.of("item", index)));
                    skippedItems.add(NOT_AN_OBJECT);
                    skipped++;
                    continue;
                }
                ItemReader reader = new ItemReader(this, item, index, vaultName);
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
                } catch (IllegalArgumentException e) {
                    attachmentBytes -= imported.attachmentBytes(); // its room is free again
                    imported.close();
                    Map<String, Object> data = new LinkedHashMap<>(BitwardenJson.whereData(index, imported.draft().site()));
                    Coded.of(e).ifPresent(coded -> data.put("cause", Coded.nested(coded)));
                    warnings.add(Notice.of(Code.ITEM_BREAKS_RULE, BitwardenJson.where(index, imported.draft().site())
                            + ": not imported, " + ItemBuilder.lower(BitwardenJson.shown(e.getMessage(), 200)), data));
                    skippedItems.add(BREAKS_RULE);
                    skipped++;
                }
            }
        }
    }

    // ------------------------------------------------------------------ one item

    /** One item: builds its full import item, or returns null (and a warning) if it is skipped. */
    private static final class ItemReader extends ItemBuilder {
        private final Reader file;
        private final Obj item;
        private final String vaultName;
        private String category = "";
        private What skippedAs;
        private final Set<String> rolesUsed = new HashSet<>();
        private final List<ImportItem.Attachment> attachments = new ArrayList<>();
        private final Set<String> attachmentNames = new HashSet<>();
        /** the attachments of the item, read once it is known whether the import skips it as a duplicate */
        private final List<Obj> pendingFiles = new ArrayList<>();

        ItemReader(Reader file, Obj item, int index, String vaultName) {
            super(file.warnings, index);
            this.file = file;
            this.item = item;
            this.vaultName = vaultName;
        }

        ImportItem read() {
            ImportItem result = null;
            try {
                result = build();
                return result;
            } finally {
                wipeUnless(result);
                if (result == null) {
                    attachments.forEach(attachment -> Arrays.fill(attachment.content(), (byte) 0));
                    for (ImportItem.Attachment attachment : attachments) {
                        file.attachmentBytes -= attachment.content().length;
                    }
                }
            }
        }

        private ImportItem build() {
            Obj overview = object(item.get("overview"));
            Obj details = object(item.get("details"));
            if (details == null) {
                details = new Obj(new String[0], new Node[0], 0);
            }
            title = clip(stripped(overview == null ? null : BitwardenJson.text(overview.get("title"))),
                    BitwardenJson.MAX_TITLE, "the title");
            String state = stripped(BitwardenJson.text(item.get("state")));
            if (item.get("trashed") instanceof Bool(boolean trashed) && trashed
                    || state.equals("trashed") || state.equals("deleted")) {
                warn(Code.ITEM_IN_TRASH, "in the 1Password trash, skipped", ONE_PASSWORD);
                skippedAs = IN_TRASH;
                return null;
            }
            boolean archived = state.equals("archived");
            category = stripped(BitwardenJson.text(item.get("categoryUuid")));
            String kind = switch (category) {
                case "001", "005" -> EntryContent.LOGIN; // or other without a password, below
                case "002" -> EntryContent.CARD;
                case "003" -> EntryContent.NOTE;
                case "004", "103", "106", "108" -> EntryContent.IDENTITY;
                default -> EntryContent.OTHER;
            };
            if (!CATEGORIES.containsKey(category)) {
                String shown = category.isEmpty() ? "none" : BitwardenJson.shown(category, 30);
                warn(Code.ITEM_UNKNOWN_CATEGORY, "a 1Password category this version does not know (" + shown
                        + "), imported as an entry of the kind other", Map.of("type", shown));
            }
            if (archived) {
                warn(Code.ITEM_ARCHIVED, "archived in 1Password, imported with the tag \"" + ARCHIVED_TAG + "\"");
            }
            if (item.get("createdAt") instanceof Num || item.get("updatedAt") instanceof Num) {
                lost.add(DATES); // every entry gets the time of the import
            }

            // the login: username and password
            String username = "";
            char[] password = null;
            if (details.get("loginFields") instanceof Arr(List<Node> loginFields)) {
                for (Node node : loginFields) {
                    if (!(node instanceof Obj field)) {
                        continue;
                    }
                    String designation = stripped(BitwardenJson.text(field.get("designation"))).toLowerCase(Locale.ROOT);
                    if (designation.equals("username") && username.isEmpty()) {
                        username = stripped(BitwardenJson.text(field.get("value")));
                        continue;
                    }
                    if (designation.equals("password") && password == null) {
                        password = nonEmpty(secret(field.get("value")));
                        continue;
                    }
                    loginField(field);
                }
            }
            if (password == null && category.equals("005")) {
                password = nonEmpty(secret(details.get("password")));
            }
            if (kind.equals(EntryContent.LOGIN)) {
                if (password == null) {
                    kind = EntryContent.OTHER;
                    warn(Code.ITEM_LOGIN_WITHOUT_PASSWORD, "a login without a password, imported as an entry of"
                            + " the kind other");
                    text("Username", "", username);
                    username = "";
                } else {
                    username = clip(username, BitwardenJson.MAX_USERNAME, "the username");
                }
            } else {
                text("Username", "", username); // a username or password of another category is one of its fields
                username = "";
                if (password != null) {
                    addHidden("Password", "", password);
                    password = null;
                }
            }

            sections(details.get("sections"));
            Obj document = object(details.get("documentAttributes"));
            if (document != null) {
                pendingFiles.add(document);
            }

            List<String> urls = List.of();
            if (overview != null) {
                List<String> candidates = new ArrayList<>();
                candidates.add(stripped(BitwardenJson.text(overview.get("url"))));
                if (overview.get("urls") instanceof Arr(List<Node> list)) {
                    for (Node node : list) {
                        if (node instanceof Obj url) {
                            candidates.add(stripped(BitwardenJson.text(url.get("url"))));
                        }
                    }
                }
                urls = urls(candidates);
            }
            if (title.isEmpty() && !urls.isEmpty()) {
                title = clip(Hosts.siteOf(urls.getFirst()), BitwardenJson.MAX_TITLE, "the title");
            }

            String notes = "";
            if (details.get("notesPlain") instanceof Str(char[] raw) && !isBlank(raw)) {
                if (kind.equals(EntryContent.NOTE)) {
                    secretNote(secret(details.get("notesPlain"))); // a secure note: its text is a secret
                } else if (raw.length <= BitwardenJson.MAX_NOTES) {
                    notes = new String(raw); // plain notes of an entry are text, not a secret record
                } else {
                    longNotes(secret(details.get("notesPlain")), kind);
                }
            }

            List<char[]> history = history(details.get("passwordHistory"), kind.equals(EntryContent.LOGIN));
            limitFields();

            List<String> names = new ArrayList<>();
            names.add(vaultName);
            if (archived) {
                names.add(ARCHIVED_TAG);
            }
            if (overview != null && overview.get("tags") instanceof Arr(List<Node> tags)) {
                for (Node tag : tags) {
                    String text = BitwardenJson.text(tag);
                    if (text != null) {
                        names.add(text);
                    }
                }
            }
            boolean favorite = item.get("favIndex") instanceof Num(String literal) && !literal.startsWith("-")
                    && !literal.matches("0+(\\.0*)?");
            EntryContent entry = new EntryContent(kind, title, username, urls, notes, tags(names), favorite, null,
                    EntryContent.CARD.equals(kind)); // an imported card asks for the master first, as a new one
            if (!pendingFiles.isEmpty() && (file.skippedDuplicates == null
                    || !file.skippedDuplicates.matches(ImportItem.draftOf(entry)))) {
                pendingFiles.forEach(this::attachment); // a duplicate the import skips: its files are never read
            }
            return ImportItem.entry(entry, kind.equals(EntryContent.LOGIN) ? password : null, null, history, fields,
                    attachments, index);
        }

        // ---- fields

        /**
         * A form field of a login other than the username and the password: hidden if it is a password field (type
         * {@code P}, designation password, or named password without a type), else text.
         */
        private void loginField(Obj field) {
            String label = stripped(BitwardenJson.text(field.get("name")));
            if (label.isEmpty()) {
                label = stripped(BitwardenJson.text(field.get("id")));
            }
            if (label.isEmpty()) {
                label = "Form field";
            }
            String type = stripped(BitwardenJson.text(field.get("fieldType")));
            String designation = stripped(BitwardenJson.text(field.get("designation")));
            if (type.equals("P") || designation.equalsIgnoreCase("password")
                    || type.isEmpty() && label.equalsIgnoreCase("password")) {
                hidden(label, "", field.get("value"));
            } else {
                text(label, "", BitwardenJson.text(field.get("value")));
            }
        }

        private void sections(Node node) {
            if (!(node instanceof Arr(List<Node> sections))) {
                return;
            }
            String name = category.equals("004") ? identityName(sections) : null;
            boolean nameDone = false;
            for (Node element : sections) {
                if (!(element instanceof Obj section) || !(section.get("fields") instanceof Arr(List<Node> list))) {
                    continue;
                }
                String sectionTitle = stripped(BitwardenJson.text(section.get("title")));
                String sectionName = stripped(BitwardenJson.text(section.get("name")));
                boolean own = sectionName.isEmpty() || sectionName.startsWith("Section_");
                String prefix = own && !sectionTitle.isEmpty() ? sectionTitle + ": " : "";
                for (Node f : list) {
                    if (!(f instanceof Obj field)) {
                        continue;
                    }
                    String id = stripped(BitwardenJson.text(field.get("id")));
                    if (name != null && NAME_PARTS.contains(id)) {
                        if (!nameDone) {
                            role(FieldDraft.TEXT, "id.name", "Name", name);
                            nameDone = true;
                        }
                        continue;
                    }
                    field(field, id, prefix);
                }
            }
        }

        /** The first name, initial and last name of an identity, joined; null if it has none. */
        private static String identityName(List<Node> sections) {
            Map<String, String> parts = new LinkedHashMap<>();
            for (Node element : sections) {
                if (element instanceof Obj section && section.get("fields") instanceof Arr(List<Node> list)) {
                    for (Node f : list) {
                        if (f instanceof Obj field && NAME_PARTS.contains(BitwardenJson.text(field.get("id")))
                                && object(field.get("value")) instanceof Obj value && value.size() > 0) {
                            String text = BitwardenJson.text(value.values()[0]);
                            if (text != null && !text.isBlank()) {
                                parts.putIfAbsent(BitwardenJson.text(field.get("id")), text.strip());
                            }
                        }
                    }
                }
            }
            if (parts.isEmpty()) {
                return null;
            }
            List<String> ordered = new ArrayList<>();
            for (String part : NAME_PARTS) {
                if (parts.containsKey(part)) {
                    ordered.add(parts.get(part));
                }
            }
            return String.join(" ", ordered);
        }

        /** One field of a section, by the type of its value (the one key of {@code value}). */
        private void field(Obj field, String id, String prefix) {
            String title = stripped(BitwardenJson.text(field.get("title")));
            String label = prefix + (!title.isEmpty() ? title : !id.isEmpty() ? id : "Field");
            Obj value = object(field.get("value"));
            if (value == null || value.size() == 0) {
                return;
            }
            String type = value.keys()[0];
            Node content = value.values()[0];
            String role = ROLES.getOrDefault(category, Map.of()).get(id);
            boolean secretId = SECRET_IDS.getOrDefault(category, Set.of()).contains(id);
            switch (type) {
                case "string", "menu", "gender", "phone", "url", "reference", "creditCardType" -> {
                    if ((secretId || "id.document".equals(role)) && content instanceof Str) {
                        roleHidden(role, label, secret(content)); // a secret kept as text: never a String
                        return;
                    }
                    String text = scalar(content);
                    if (text == null || text.isBlank()) {
                        return;
                    }
                    if (type.equals("creditCardType")) {
                        text = BRANDS.getOrDefault(text.strip().toLowerCase(Locale.ROOT), text.strip());
                    }
                    if (secretId || "id.document".equals(role)) {
                        roleHidden(role, label, text.toCharArray()); // a number literal
                    } else {
                        role(FieldDraft.TEXT, role, label, text.strip());
                    }
                }
                case "concealed", "creditCardNumber" -> roleHidden(role, label, secret(content));
                case "totp" -> totp(label, content);
                case "date" -> {
                    String date = unixDate(content);
                    if (date != null) {
                        role(FieldDraft.DATE, role, label, date);
                    }
                }
                case "monthYear" -> {
                    String date = monthYear(content);
                    if (date != null) {
                        role(FieldDraft.DATE, role, label, date);
                    }
                }
                case "email" -> {
                    if (content instanceof Obj email) {
                        role(FieldDraft.TEXT, role, label, BitwardenJson.text(email.get("email_address")));
                        String provider = BitwardenJson.text(email.get("provider"));
                        if (provider != null && !provider.isBlank()) {
                            text(label + " (provider)", "", provider);
                        }
                    } else {
                        role(FieldDraft.TEXT, role, label, scalar(content));
                    }
                }
                case "address" -> {
                    if (content instanceof Obj address) {
                        String place = String.join(" ", nonEmptyParts(BitwardenJson.text(address.get("zip")),
                                BitwardenJson.text(address.get("city"))));
                        role(FieldDraft.TEXT, role, label, String.join("\n", nonEmptyParts(
                                BitwardenJson.text(address.get("street")), place, BitwardenJson.text(address.get("state")),
                                BitwardenJson.text(address.get("country")))));
                    } else {
                        role(FieldDraft.TEXT, role, label, scalar(content));
                    }
                }
                case "sshKey" -> {
                    if (content instanceof Obj key) {
                        Obj metadata = object(key.get("metadata"));
                        Node privateKey = key.get("privateKey") instanceof Str(char[] chars) && !isBlank(chars)
                                ? key.get("privateKey") : metadata == null ? null : metadata.get("privateKey");
                        hidden(label, "", privateKey);
                        if (metadata != null) {
                            text("Public key", "", BitwardenJson.text(metadata.get("publicKey")));
                            text("Fingerprint", "", BitwardenJson.text(metadata.get("fingerprint")));
                            text("Key type", "", BitwardenJson.text(metadata.get("keyType")));
                        }
                    } else {
                        hidden(label, "", content);
                    }
                }
                case "file" -> {
                    if (content instanceof Obj attachment) {
                        pendingFiles.add(attachment);
                    }
                }
                case "passkey" -> {
                    if (!(content instanceof SecretJson.Null) && lost.add(PASSKEYS)) {
                        warn(Code.ITEM_PASSKEY, "passkey not imported (Hatchlock does not keep passkeys yet)");
                    }
                }
                default -> {
                    if (content instanceof Str(char[] chars)) {
                        if (!isBlank(chars)) {
                            hidden(label, "", content); // a value of a kind this version does not know: kept, hidden
                        }
                    } else if (content != null && !(content instanceof SecretJson.Null)) {
                        warn(Code.ITEM_UNKNOWN_FIELD_TYPE, "a custom field of a type this version does not know not"
                                + " imported");
                        lost.add(UNKNOWN_FIELD);
                    }
                }
            }
        }

        /** A text or date field, with its role if the item has none of it yet and the kind fits. */
        private void role(String kind, String role, String label, String value) {
            if (value == null || value.isBlank()) {
                return;
            }
            String use = role != null && kind.equals(ROLE_KINDS.get(role)) && !rolesUsed.contains(role) ? role : "";
            int before = fields.size();
            addText(label, use, value.strip(), kind);
            if (!use.isEmpty() && fields.size() == before + 1 && fields.getLast().role().equals(use)) {
                rolesUsed.add(use);
            }
        }

        /** A hidden field, with its role if the item has none of it yet and the role is one of a hidden value. */
        private void roleHidden(String role, String label, char[] value) {
            if (value == null || isBlank(value)) {
                return;
            }
            if (!owned.contains(value)) {
                owned.add(value);
            }
            String use = role != null && FieldDraft.HIDDEN.equals(ROLE_KINDS.get(role)) && !rolesUsed.contains(role)
                    && value.length <= BitwardenJson.MAX_HIDDEN ? role : "";
            addHidden(label, use, value);
            if (!use.isEmpty()) {
                rolesUsed.add(use);
            }
        }

        // ---- previous passwords

        /** The previous passwords, newest first: of a login the newest five, the others reported. */
        private List<char[]> history(Node node, boolean login) {
            if (!(node instanceof Arr(List<Node> list))) {
                return List.of();
            }
            record Previous(char[] value, long time) {
            }
            List<Previous> all = new ArrayList<>();
            for (Node element : list) {
                if (element instanceof Obj previous && previous.get("value") instanceof Str(char[] chars)
                        && chars.length > 0) {
                    all.add(new Previous(secret(previous.get("value")), number(previous.get("time"))));
                }
            }
            if (all.isEmpty()) {
                return List.of();
            }
            if (!login) {
                warn(Code.ITEM_HISTORY_NOT_LOGIN, all.size() + " previous password(s) not imported (only a login"
                        + " keeps them)", Map.of("count", all.size()));
                lost.add(HISTORY_NOT_LOGIN);
                return List.of();
            }
            all.sort(Comparator.comparingLong(Previous::time).reversed()); // stable: equal times keep their order
            if (all.size() > app.hatchlock.vault.Entry.MAX_HISTORY) {
                warn(Code.ITEM_HISTORY_BEYOND, "previous passwords beyond the newest "
                        + app.hatchlock.vault.Entry.MAX_HISTORY + " not imported",
                        Map.of("max", app.hatchlock.vault.Entry.MAX_HISTORY));
                lost.add(OLD_HISTORY);
            }
            List<char[]> history = new ArrayList<>();
            for (int i = 0; i < Math.min(all.size(), app.hatchlock.vault.Entry.MAX_HISTORY); i++) {
                history.add(all.get(i).value());
            }
            return history;
        }

        // ---- attachments

        /**
         * An attachment ({@code fileName}, {@code documentId}), read from the archive if it fits the limits of the
         * vault; otherwise left out with a warning.
         */
        private void attachment(Obj file) {
            String documentId = BitwardenJson.text(file.get("documentId"));
            String fileName = BitwardenJson.text(file.get("fileName"));
            if (documentId == null && fileName == null) {
                return;
            }
            ZipArchive.Entry entry = documentId == null || documentId.isBlank() ? null
                    : this.file.files.find(documentId.strip(), fileName);
            if (entry == null) {
                leftOut("missing", "an attachment missing from the export file not imported", ATTACHMENT_MISSING);
                return;
            }
            long size = this.file.files.size(entry);
            if (attachments.size() == ImportItem.MAX_ATTACHMENTS) {
                leftOut("beyond", "an attachment beyond the " + ImportItem.MAX_ATTACHMENTS + " an entry may have not"
                        + " imported", ATTACHMENT_BEYOND);
                return;
            }
            if (size > ImportItem.MAX_ATTACHMENT_BYTES) {
                leftOut("tooLarge", "an attachment larger than 1 MiB not imported", ATTACHMENT_TOO_LARGE);
                return;
            }
            if (this.file.attachmentBytes + size > this.file.attachmentRoom) {
                leftOut("vaultFull", "an attachment beyond the 32 MiB a vault may hold not imported",
                        ATTACHMENT_VAULT_FULL);
                return;
            }
            String fromArchive = entry.name().substring(OnePasswordExport.FILES.length() + documentId.strip().length())
                    .replaceFirst("^_+", "");
            String name = uniqueName(ImportItem.attachmentName(fileName != null && !fileName.isBlank()
                    ? fileName : fromArchive));
            byte[] content = this.file.files.read(entry);
            attachments.add(new ImportItem.Attachment(name, content));
            this.file.attachmentBytes += content.length;
        }

        private void leftOut(String problem, String what, What summary) {
            warn(Code.ITEM_ATTACHMENT_LEFT_OUT, what, Map.of("problem", problem));
            lost.add(summary);
        }

        /** The name, or with " (2)", " (3)" … before its extension if the entry has an attachment of that name. */
        private String uniqueName(String name) {
            String unique = name;
            for (int n = 2; !attachmentNames.add(unique); n++) {
                int dot = name.lastIndexOf('.');
                String extension = dot > 0 ? name.substring(dot) : "";
                String number = " (" + n + ")";
                if (number.length() + extension.length() > MAX_ATTACHMENT_NAME - 1) {
                    extension = ""; // an extension too long to keep beside the number: dropped
                }
                String stem = extension.isEmpty() ? name : name.substring(0, dot);
                int room = Math.max(1, MAX_ATTACHMENT_NAME - number.length() - extension.length());
                unique = ImportItem.attachmentName(BitwardenJson.truncate(stem, room).strip() + number + extension);
            }
            return unique;
        }
    }

    // ------------------------------------------------------------------ helpers

    private static Obj object(Node node) {
        return node instanceof Obj object ? object : null;
    }

    private static char[] nonEmpty(char[] chars) {
        return chars == null || chars.length == 0 ? null : chars;
    }

    private static boolean isBlank(char[] chars) {
        for (char c : chars) {
            if (!Character.isWhitespace(c)) {
                return false;
            }
        }
        return true;
    }

    /** A string, or the literal of a number or boolean; null otherwise. */
    private static String scalar(Node node) {
        return switch (node) {
            case Str(char[] chars) -> new String(chars);
            case Num(String literal) -> literal;
            case Bool(boolean value) -> Boolean.toString(value);
            case null, default -> null;
        };
    }

    /** An integer number (or a string of digits), 0 if there is none. */
    private static long number(Node node) {
        String literal = node instanceof Num(String text) ? text : BitwardenJson.text(node);
        if (literal != null && literal.matches("-?[0-9]{1,15}")) {
            return Long.parseLong(literal);
        }
        return 0;
    }

    /** A Unix time in seconds (or, 13 digits or more, milliseconds) as the day in UTC; null if it is none. */
    static String unixDate(Node node) {
        String literal = node instanceof Num(String text) ? text : BitwardenJson.text(node);
        if (literal == null || !literal.strip().matches("-?[0-9]{1,15}")) {
            return literal == null || literal.isBlank() ? null : literal.strip();
        }
        long value = Long.parseLong(literal.strip());
        long seconds = Math.abs(value) >= 100_000_000_000L ? value / 1000 : value;
        if (seconds < -62_135_596_800L || seconds > 253_402_300_799L) { // years 1 to 9999
            return literal.strip();
        }
        return Instant.ofEpochSecond(seconds).atZone(ZoneOffset.UTC).toLocalDate().toString();
    }

    /** {@code YYYYMM} as {@code YYYY-MM}; another value as it is (a text field), null if there is none. */
    static String monthYear(Node node) {
        String literal = node instanceof Num(String text) ? text : BitwardenJson.text(node);
        if (literal == null || literal.isBlank()) {
            return null;
        }
        String digits = literal.strip();
        if (digits.matches("[0-9]{6}")) {
            int month = Integer.parseInt(digits.substring(4));
            if (month >= 1 && month <= 12) {
                return digits.substring(0, 4) + "-" + digits.substring(4);
            }
        }
        return digits;
    }

    private static List<String> nonEmptyParts(String... values) {
        List<String> parts = new ArrayList<>();
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                parts.add(value.strip());
            }
        }
        return parts;
    }
}
