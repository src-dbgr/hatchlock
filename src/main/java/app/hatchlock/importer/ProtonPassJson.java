package app.hatchlock.importer;

import app.hatchlock.crypto.Utf8;
import app.hatchlock.importer.SecretJson.Arr;
import app.hatchlock.importer.SecretJson.Bool;
import app.hatchlock.importer.SecretJson.Node;
import app.hatchlock.importer.SecretJson.Num;
import app.hatchlock.importer.SecretJson.Obj;
import app.hatchlock.importer.SecretJson.Str;
import app.hatchlock.importer.NotImported.What;
import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.message.Notice;
import app.hatchlock.otp.InvalidOtpException;
import app.hatchlock.otp.OtpUri;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.Hosts;
import app.hatchlock.vault.ImportItem;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Reads the JSON of a Proton Pass export ({@code Proton Pass/data.json} in its ZIP archive, see
 * {@link ProtonPassExport}) into full import items. Proton does not document the format; it follows Proton's
 * open-source clients (ProtonMail/WebClients, GPL-3.0: {@code packages/pass/lib/export/types.ts},
 * {@code store/selectors/export.ts}, {@code types/protobuf/item-v1.ts} and the Proton Pass importer
 * {@code lib/import/providers/protonpass}):
 * <pre>
 * { "version": "1.x", "userId": "…", "encrypted": false,
 *   "vaults": { "&lt;shareId&gt;": { "name": "…", "folders": [ {"folderId", "parentFolderId", "name"} ],
 *     "items": [ { "itemId", "shareId", "folderId", "state": 1 (active) | 2 (trashed), "aliasEmail",
 *       "createTime", "modifyTime", "pinned", "files": [ … ],
 *       "data": { "type": "login" | "note" | "alias" | "creditCard" | "identity" | "sshKey" | "wifi" | "custom",
 *                 "metadata": { "name", "note", "itemUuid" }, "content": { … },
 *                 "extraFields": [ { "fieldName", "type": "text" | "hidden" | "totp" | "timestamp",
 *                                    "data": { "content" | "totpUri" | "timestamp" } } ] } } ] } } }
 * </pre>
 * <b>Mapping.</b>
 * <ul>
 *   <li>{@code login} → {@code login}: the username ({@code itemUsername}, else the e-mail {@code itemEmail}; exports
 *       before 1.18 have {@code username}, which holds the e-mail), the password, the websites
 *       ({@code autofillUrls}, else {@code urls}), the one-time code ({@code totpUri}). With both a username and an
 *       e-mail, the e-mail becomes a text field. A login without a password becomes {@code other} (format 7 has no
 *       login without one), its username and e-mail text fields. Passkeys are not imported and named.</li>
 *   <li>{@code note} → {@code note}; {@code creditCard} → {@code card} (holder, number, expiry, security code and
 *       PIN with their roles, the card type as the brand); {@code identity} → {@code identity} (name, e-mail,
 *       phone, address, company, birth date and passport number with their roles; every other value a text field,
 *       social security and licence numbers hidden).</li>
 *   <li>{@code alias} → {@code note} with the alias address as a text field: the alias itself (forwarding,
 *       mailboxes) is a service of Proton and stays there; the summary says so.</li>
 *   <li>{@code sshKey}, {@code wifi}, {@code custom} → {@code other}: the private key and the Wi-Fi password
 *       hidden, the public key, network name and security as text, the sections' fields.</li>
 *   <li>custom fields ({@code extraFields} and the fields of sections): text → text, hidden → hidden, totp → one-time
 *       code, timestamp → date. A field of a section is labelled "section: field".</li>
 *   <li>the vault name and the folder → tags; {@code pinned} → favourite.</li>
 * </ul>
 * Never imported: items in the trash (state 2), item types this version does not know, passkeys, attachments,
 * creation and change times and the autofill modes of websites; each is named in the summary of the preview, and
 * the warnings name the item by its position and title, never a value. Limits and the handling of long values
 * follow {@link BitwardenJson}.
 */
public final class ProtonPassJson {

    public static final String FORMAT = "Proton Pass (JSON)";
    /** Deepest nesting: a field of a custom section of an identity is twelve levels down. */
    static final int MAX_DEPTH = 14;
    /** Largest JSON read, as this app's own complete export. */
    static final int MAX_JSON_BYTES = BitwardenJson.MAX_OWN_EXPORT_BYTES;

    /** The value of the data field {@code app} that picks the Proton Pass text of a shared code. */
    static final Map<String, Object> PROTON = Map.of("app", "protonPass");

    // what the summary of the preview names (NotImported), per item
    static final What NOT_AN_OBJECT = BitwardenJson.NOT_AN_OBJECT;
    static final What IN_TRASH = What.of(Code.LOST_IN_TRASH, "Items in the Proton Pass trash", PROTON);
    static final What UNKNOWN_TYPE = BitwardenJson.UNKNOWN_TYPE;
    static final What BREAKS_RULE = BitwardenJson.BREAKS_RULE;
    static final What ATTACHMENTS = What.of(Code.LOST_ATTACHMENTS,
            "Attachments (Proton Pass exports them as separate files, not imported)", PROTON);
    static final What PASSKEYS = BitwardenJson.PASSKEYS;
    static final What ALIASES = What.of(Code.LOST_ALIASES,
            "Alias settings (only the alias address is kept; the alias stays at Proton)");
    static final What DATES = BitwardenJson.DATES;
    static final What AUTOFILL_MODES = BitwardenJson.MATCH_RULES;
    static final What ANDROID_APPS = What.of(Code.LOST_ANDROID_APPS, "Linked Android apps");
    static final What UNKNOWN_FIELD = What.of(Code.LOST_UNKNOWN_FIELD_TYPE,
            "Custom fields of a type this version does not know");
    static final What MANY_FIELDS = BitwardenJson.MANY_FIELDS;
    static final What LONG_URL = BitwardenJson.LONG_URL;
    static final What MANY_URLS = BitwardenJson.MANY_URLS;
    static final What MANY_TAGS = BitwardenJson.MANY_TAGS;
    static final What SHORTENED = BitwardenJson.SHORTENED;
    static final What INVALID_TOTP = BitwardenJson.INVALID_TOTP;

    private ProtonPassJson() {
    }

    /** Whether the bytes are the JSON of a Proton Pass export: an object with {@code vaults} and no {@code items}. */
    static boolean isProtonPass(byte[] json) {
        if (!BitwardenJson.looksLikeJson(json) || json.length > MAX_JSON_BYTES) {
            return false;
        }
        TopLevel top = TopLevel.scan(json);
        return top.vaults() && !top.items();
    }

    /**
     * Parses the JSON of an unencrypted Proton Pass export.
     *
     * @param json not modified; the caller wipes it
     * @return the items; the caller closes the result
     * @throws IllegalArgumentException for invalid JSON, a broken limit or JSON that is no Proton Pass export
     * @throws HeapCheck.Refused        if the app has too little memory to read it now
     */
    public static EntryImportResult parse(byte[] json) {
        if (json.length > MAX_JSON_BYTES) {
            throw BitwardenJson.fileTooLarge(MAX_JSON_BYTES / (1024 * 1024));
        }
        if (!isProtonPass(json)) {
            throw ProtonPassExport.notAnExport("This JSON file is not a Proton Pass export (it has no \"vaults\")");
        }
        HeapCheck.require((long) json.length * BitwardenJson.PARSE_BYTES_PER_BYTE / HeapCheck.COST_FACTOR);
        try (SecretJson.Document document = SecretJson.parse(json, MAX_DEPTH)) {
            return new Reader(document.root()).read();
        }
    }

    // ------------------------------------------------------------------ the file

    private static final class Reader {
        private final Obj root;
        private final List<Notice> warnings = new ArrayList<>();
        private final List<ImportItem> items = new ArrayList<>();
        private final NotImported.Counter skippedItems = new NotImported.Counter();
        private final NotImported.Counter values = new NotImported.Counter();
        private int skipped;
        private int index;

        Reader(Obj root) {
            this.root = root;
        }

        EntryImportResult read() {
            Obj vaults = (Obj) root.get("vaults");
            int total = 0;
            for (int v = 0; v < vaults.size(); v++) {
                if (vaults.values()[v] instanceof Obj vault && vault.get("items") instanceof Arr(List<Node> list)) {
                    total += list.size();
                }
            }
            if (total > BitwardenJson.MAX_ITEMS) {
                throw new InvalidInputException(Code.IMPORT_TOO_MANY_ITEMS, "The file has more than "
                        + BitwardenJson.MAX_ITEMS + " items", Map.of("max", BitwardenJson.MAX_ITEMS));
            }
            boolean done = false;
            try {
                for (int v = 0; v < vaults.size(); v++) {
                    if (vaults.values()[v] instanceof Obj vault) {
                        vault(vault);
                    }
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
            String vaultName = ItemBuilder.stripped(BitwardenJson.text(vault.get("name")));
            Map<String, String> folders = new HashMap<>();
            if (vault.get("folders") instanceof Arr(List<Node> list)) {
                for (Node node : list) {
                    if (node instanceof Obj folder && BitwardenJson.text(folder.get("folderId")) != null
                            && BitwardenJson.text(folder.get("name")) != null) {
                        folders.put(BitwardenJson.text(folder.get("folderId")), BitwardenJson.text(folder.get("name")));
                    }
                }
            }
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
                ItemReader reader = new ItemReader(this, item, index, vaultName, folders);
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
        private final Obj item;
        private final String vaultName;
        private final Map<String, String> folders;
        private What skippedAs;

        ItemReader(Reader file, Obj item, int index, String vaultName, Map<String, String> folders) {
            super(file.warnings, index);
            this.item = item;
            this.vaultName = vaultName;
            this.folders = folders;
        }

        ImportItem read() {
            ImportItem result = null;
            try {
                result = build();
                return result;
            } finally {
                wipeUnless(result);
            }
        }

        private ImportItem build() {
            Obj data = object(item.get("data"));
            Obj metadata = data == null ? null : object(data.get("metadata"));
            title = clip(stripped(metadata == null ? null : BitwardenJson.text(metadata.get("name"))),
                    BitwardenJson.MAX_TITLE, "the title");
            String type = data == null ? null : BitwardenJson.text(data.get("type"));
            if (integer(item.get("state")) == 2) {
                warn(Code.ITEM_IN_TRASH, "in the Proton Pass trash, skipped", PROTON);
                skippedAs = IN_TRASH;
                return null;
            }
            String kind = type == null ? null : switch (type) {
                case "login" -> EntryContent.LOGIN; // or other without a password, below
                case "note", "alias" -> EntryContent.NOTE;
                case "creditCard" -> EntryContent.CARD;
                case "identity" -> EntryContent.IDENTITY;
                case "sshKey", "wifi", "custom" -> EntryContent.OTHER;
                default -> null;
            };
            if (kind == null) {
                String shownType = type == null ? "none" : BitwardenJson.shown(type, 30);
                warn(Code.ITEM_UNKNOWN_TYPE, "an item type this version does not know (" + shownType + "), skipped",
                        Map.of("type", shownType));
                skippedAs = UNKNOWN_TYPE;
                return null;
            }
            Obj content = object(data.get("content"));
            if (content == null) {
                content = new Obj(new String[0], new Node[0], 0);
            }
            if (item.get("files") instanceof Arr(List<Node> files) && !files.isEmpty()) {
                warn(Code.ITEM_ATTACHMENTS, files.size() + " attachment(s) not imported",
                        Map.of("count", files.size(), "app", "protonPass"));
                lost.add(ATTACHMENTS);
            }
            if (item.get("createTime") instanceof Num || item.get("modifyTime") instanceof Num) {
                lost.add(DATES); // every entry gets the time of the import
            }
            if (object(data.get("platformSpecific")) instanceof Obj platform
                    && object(platform.get("android")) instanceof Obj android
                    && android.get("allowedApps") instanceof Arr(List<Node> apps) && !apps.isEmpty()) {
                lost.add(ANDROID_APPS);
            }

            char[] password = null;
            String username = "";
            List<String> urls = List.of();
            switch (type) {
                case "login" -> {
                    password = secret(content.get("password"));
                    if (password != null && password.length == 0) {
                        password = null;
                    }
                    String email = stripped(BitwardenJson.text(content.get("itemEmail")));
                    String user = stripped(BitwardenJson.text(content.get("itemUsername")));
                    if (email.isEmpty() && user.isEmpty()) { // exports before 1.18: "username" holds the e-mail
                        email = stripped(BitwardenJson.text(content.get("username")));
                    }
                    if (password == null) {
                        kind = EntryContent.OTHER;
                        warn(Code.ITEM_LOGIN_WITHOUT_PASSWORD, "a login without a password, imported as an entry of"
                                + " the kind other");
                        text("Username", "", user);
                        text("E-mail", "", email);
                    } else {
                        username = clip(user.isEmpty() ? email : user, BitwardenJson.MAX_USERNAME, "the username");
                        if (!user.isEmpty()) {
                            text("E-mail", "", email);
                        }
                    }
                    urls = urls(content);
                    totp(BitwardenJson.TOTP_LABEL, content.get("totpUri"));
                    if (content.get("passkeys") instanceof Arr(List<Node> passkeys) && !passkeys.isEmpty()) {
                        warn(Code.ITEM_PASSKEY, "passkey not imported (Hatchlock does not keep passkeys yet)");
                        lost.add(PASSKEYS);
                    }
                }
                case "alias" -> {
                    text("Alias address", "", BitwardenJson.text(item.get("aliasEmail")));
                    lost.add(ALIASES);
                }
                case "creditCard" -> card(content);
                case "identity" -> identity(content);
                case "sshKey" -> {
                    hidden("Private key", "", content.get("privateKey"));
                    text("Public key", "", BitwardenJson.text(content.get("publicKey")));
                    sections(content.get("sections"));
                }
                case "wifi" -> {
                    text("Network name (SSID)", "", BitwardenJson.text(content.get("ssid")));
                    hidden("Password", "", content.get("password"));
                    text("Security", "", switch (integer(content.get("security"))) {
                        case 1 -> "WPA";
                        case 2 -> "WPA2";
                        case 3 -> "WPA3";
                        case 4 -> "WEP";
                        default -> null;
                    });
                    sections(content.get("sections"));
                }
                case "custom" -> sections(content.get("sections"));
                default -> {
                }
            }
            extraFields(data.get("extraFields"), "");
            if (title.isEmpty() && !urls.isEmpty()) {
                title = clip(Hosts.siteOf(urls.getFirst()), BitwardenJson.MAX_TITLE, "the title");
            }

            String notes = "";
            if (type.equals("note") && metadata != null && metadata.get("note") instanceof Str(char[] raw)
                    && raw.length > 0) {
                secretNote(secret(metadata.get("note"))); // a secure note: its text is a secret, whatever its length
            } else if (metadata != null && metadata.get("note") instanceof Str(char[] raw) && raw.length > 0) {
                if (raw.length <= BitwardenJson.MAX_NOTES) {
                    notes = new String(raw); // plain notes of an entry are text, not a secret record
                } else {
                    longNotes(secret(metadata.get("note")), kind);
                }
            }

            limitFields();
            boolean favorite = item.get("pinned") instanceof Bool(boolean value) && value;
            EntryContent entry = new EntryContent(kind, title, username, urls, notes, itemTags(), favorite, null,
                    EntryContent.CARD.equals(kind)); // an imported card asks for the master first, as a new one
            return ImportItem.entry(entry, kind.equals(EntryContent.LOGIN) ? password : null, null, List.of(), fields,
                    index);
        }

        // ---- kinds

        private void card(Obj card) {
            text("Cardholder", "card.holder", BitwardenJson.text(card.get("cardholderName")));
            hidden("Number", "card.number", card.get("number"));
            date("Expiry", "card.expiry", BitwardenJson.text(card.get("expirationDate")));
            hidden("Security code (CVV)", "card.cvv", card.get("verificationNumber"));
            hidden("PIN", "card.pin", card.get("pin"));
            text("Brand", "card.brand", switch (integer(card.get("cardType"))) {
                case 2 -> "Visa";
                case 3 -> "Mastercard";
                case 4 -> "American Express";
                default -> null;
            });
        }

        private void identity(Obj id) {
            String full = stripped(BitwardenJson.text(id.get("fullName")));
            String parts = joined(id, "firstName", "middleName", "lastName");
            text("Full name", "id.name", full.isEmpty() ? parts : full);
            if (!full.isEmpty()) { // the parts only if the full name does not stand for them
                text("First name", "", BitwardenJson.text(id.get("firstName")));
                text("Middle name", "", BitwardenJson.text(id.get("middleName")));
                text("Last name", "", BitwardenJson.text(id.get("lastName")));
            }
            text("E-mail", "id.email", BitwardenJson.text(id.get("email")));
            text("Phone", "id.phone", BitwardenJson.text(id.get("phoneNumber")));
            date("Date of birth", "id.birthdate", BitwardenJson.text(id.get("birthdate")));
            text("Gender", "", BitwardenJson.text(id.get("gender")));
            extraFields(id.get("extraPersonalDetails"), "");
            String place = String.join(" ", nonEmpty(BitwardenJson.text(id.get("zipOrPostalCode")),
                    BitwardenJson.text(id.get("city"))));
            text("Address", "id.address", String.join("\n", nonEmpty(BitwardenJson.text(id.get("streetAddress")),
                    BitwardenJson.text(id.get("floor")), place, BitwardenJson.text(id.get("county")),
                    BitwardenJson.text(id.get("stateOrProvince")), BitwardenJson.text(id.get("countryOrRegion")))));
            extraFields(id.get("extraAddressDetails"), "");
            hidden("Passport number", "id.document", id.get("passportNumber"));
            hidden("Social security number", "", id.get("socialSecurityNumber"));
            hidden("Licence number", "", id.get("licenseNumber"));
            text("Website", "", BitwardenJson.text(id.get("website")));
            text("X handle", "", BitwardenJson.text(id.get("xHandle")));
            text("Second phone", "", BitwardenJson.text(id.get("secondPhoneNumber")));
            text("LinkedIn", "", BitwardenJson.text(id.get("linkedin")));
            text("Reddit", "", BitwardenJson.text(id.get("reddit")));
            text("Facebook", "", BitwardenJson.text(id.get("facebook")));
            text("Yahoo", "", BitwardenJson.text(id.get("yahoo")));
            text("Instagram", "", BitwardenJson.text(id.get("instagram")));
            extraFields(id.get("extraContactDetails"), "");
            String company = stripped(BitwardenJson.text(id.get("company")));
            String organization = stripped(BitwardenJson.text(id.get("organization")));
            text("Company", "id.company", company.isEmpty() ? organization : company);
            if (!company.isEmpty()) {
                text("Organization", "", organization);
            }
            text("Job title", "", BitwardenJson.text(id.get("jobTitle")));
            text("Personal website", "", BitwardenJson.text(id.get("personalWebsite")));
            text("Work phone", "", BitwardenJson.text(id.get("workPhoneNumber")));
            text("Work e-mail", "", BitwardenJson.text(id.get("workEmail")));
            extraFields(id.get("extraWorkDetails"), "");
            sections(id.get("extraSections"));
        }

        /** The custom sections of an item: each field labelled "section: field". */
        private void sections(Node node) {
            if (node instanceof Arr(List<Node> sections)) {
                for (Node section : sections) {
                    if (section instanceof Obj s) {
                        String name = stripped(BitwardenJson.text(s.get("sectionName")));
                        extraFields(s.get("sectionFields"), name.isEmpty() ? "" : name + ": ");
                    }
                }
            }
        }

        private void extraFields(Node node, String prefix) {
            if (!(node instanceof Arr(List<Node> list))) {
                return;
            }
            for (Node element : list) {
                if (!(element instanceof Obj field)) {
                    continue;
                }
                String label = prefix + stripped(BitwardenJson.text(field.get("fieldName")));
                String type = BitwardenJson.text(field.get("type"));
                Obj value = object(field.get("data"));
                Node content = value == null ? null : value.get("content");
                switch (type == null ? "" : type) {
                    case "text" -> {
                        String text = BitwardenJson.text(content);
                        addText(label, "", text == null ? "" : text, FieldDraft.TEXT);
                    }
                    case "hidden" -> {
                        char[] secret = secret(content);
                        if (secret == null || secret.length == 0) {
                            addText(label, "", "", FieldDraft.TEXT); // a hidden value is never empty in Hatchlock
                        } else {
                            addHidden(label, "", secret);
                        }
                    }
                    case "totp" -> {
                        if (!totp(label, value == null ? null : value.get("totpUri"))) {
                            addText(label, "", "", FieldDraft.TEXT);
                        }
                    }
                    case "timestamp" -> {
                        String timestamp = value == null ? null : BitwardenJson.text(value.get("timestamp"));
                        addText(label, "", timestamp == null ? "" : timestamp.strip(), FieldDraft.DATE);
                    }
                    default -> {
                        warn(Code.ITEM_UNKNOWN_FIELD_TYPE, "a custom field of a type this version does not know not"
                                + " imported");
                        lost.add(UNKNOWN_FIELD);
                    }
                }
            }
        }

        // ---- values

        private List<String> urls(Obj login) {
            List<String> candidates = new ArrayList<>();
            if (login.get("autofillUrls") instanceof Arr(List<Node> list) && !list.isEmpty()) {
                for (Node node : list) {
                    if (node instanceof Obj url) {
                        candidates.add(stripped(BitwardenJson.text(url.get("url"))));
                        if (integer(url.get("mode")) > 0) {
                            lost.add(AUTOFILL_MODES);
                        }
                    }
                }
            } else if (login.get("urls") instanceof Arr(List<Node> list)) {
                for (Node node : list) {
                    candidates.add(stripped(BitwardenJson.text(node)));
                }
            }
            return urls(candidates);
        }

        /** The vault and the folder as tags. */
        private List<String> itemTags() {
            List<String> names = new ArrayList<>();
            names.add(vaultName);
            String folder = folders.get(BitwardenJson.text(item.get("folderId")));
            if (folder != null) {
                names.add(folder);
            }
            return tags(names);
        }
    }

    // ------------------------------------------------------------------ helpers

    private static Obj object(Node node) {
        return node instanceof Obj object ? object : null;
    }

    /** A small non-negative integer (a number literal), -1 if absent or not one. */
    private static int integer(Node node) {
        if (node instanceof Num(String literal) && literal.matches("[0-9]{1,9}")) {
            return Integer.parseInt(literal);
        }
        return -1;
    }

    private static String joined(Obj object, String... keys) {
        return String.join(" ", nonEmpty(Arrays.stream(keys).map(key -> BitwardenJson.text(object.get(key)))
                .toArray(String[]::new)));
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
}
