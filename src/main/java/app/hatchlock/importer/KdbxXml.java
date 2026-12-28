package app.hatchlock.importer;

import app.hatchlock.crypto.Utf8;
import app.hatchlock.importer.NotImported.What;
import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.message.Notice;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.ImportDuplicates;
import app.hatchlock.vault.ImportItem;

import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import java.io.InputStream;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Reads the XML of a KeePass database (KDBX 4, {@link KdbxFile}) into full import items, streaming with the JDK's
 * StAX parser: DTDs and external entities off, no entity replacement, no resolver, and a DTD or an entity reference
 * refuses the file (nothing is expanded, no file is read). Depth, element, entry, string and history counts are
 * capped, every text value too. The mapping (docs/concepts/kdbx-import.md, section 9):
 * <ul>
 *   <li>an entry with a password → {@code login} ({@code Title}, {@code UserName}, {@code Password}, {@code URL},
 *       {@code Notes}); without one → {@code other} (the username a text field); with only notes → {@code note} (the
 *       notes its secret body); the KeePassXC websites {@code KP2A_URL}, {@code KP2A_URL_1} … → further
 *       websites;</li>
 *   <li>custom strings: protected → hidden, unprotected → text (long text hidden, long hidden values split);</li>
 *   <li>one-time codes from {@code otp} (KeePassXC), {@code TimeOtp-*} (KeePass 2.47+) or {@code TOTP Seed} and
 *       {@code TOTP Settings} (older KeePassXC, KeeOtp); {@code HmacOtp-*} (HOTP) → hidden fields and a warning;</li>
 *   <li>{@code Tags} and the group path below the root (one tag, {@code Work/Mail}); {@code Expires} → expiry;
 *       the history → the five newest previous passwords that differ from the current one and each other;
 *       {@code <Binary Ref>} → attachments, within the vault's limits;</li>
 *   <li>the recycle bin (and its subgroups) is skipped and counted; its protected values are still processed to keep
 *       the inner stream in step;</li>
 *   <li>references and placeholders ({@code {REF:…}}, {@code {USERNAME}} …) are kept as literal text and named.</li>
 * </ul>
 * A protected value is read as Base64 into an owned {@code char[]}, decoded into an owned {@code byte[]}, XORed with
 * the inner stream and decoded as UTF-8 into the field's {@code char[]}; every intermediate is wiped. Unprotected text
 * passes through the parser's buffers (DESIGN.md 7.3).
 */
final class KdbxXml {

    static final String FORMAT = "KeePass (KDBX 4)";
    static final int MAX_DEPTH = 64;
    static final int MAX_ELEMENTS = 2_000_000;
    static final int MAX_STRINGS = 1000;
    static final int MAX_HISTORY = 1000;
    static final int MAX_ATTRIBUTES = 16;
    /** Warnings of one file kept one by one; the number of the others is one last {@code IMPORT_MORE_WARNINGS}. */
    static final int MAX_WARNINGS = 5000;
    /**
     * Longest text value kept, in characters: an entry of format 7 holds at most about 14 000 bytes, so a longer value
     * can never be stored; it is read past (a protected one still advances the inner stream) and its entry left out.
     */
    static final int MAX_VALUE_CHARS = 64 * 1024;
    /** Longest start or end tag with its attributes, in bytes, as the guard in front of the parser counts it. */
    static final int MAX_TAG_BYTES = 64 * 1024;
    /** Longest text between two tags, in bytes (a value of {@link #MAX_VALUE_CHARS} as Base64 is far below). */
    static final int MAX_TEXT_BYTES = 2 * 1024 * 1024;
    /**
     * Characters of a group's name, and of a group path, from which on nothing is added to it: the path becomes one tag
     * of at most {@link BitwardenJson#MAX_TAG} characters, so more would only be cut off again.
     */
    static final int MAX_GROUP_CHARS = 200;
    /** Tags of an entry looked at, repeated ones included (it keeps {@link BitwardenJson#MAX_TAGS}). */
    static final int MAX_TAG_PIECES = 3 * BitwardenJson.MAX_TAGS;
    /** Characters of an attachment's name read: more than a name may have after it is made valid. */
    private static final int MAX_FILE_NAME = 1024;
    /** Elements between two looks at the cancel flag and the heap. */
    private static final int CHECK_INTERVAL = 1000;
    private static final String ZERO_UUID = "AAAAAAAAAAAAAAAAAAAAAA==";
    /** Longest XML declaration, in bytes. */
    static final int MAX_DECLARATION_BYTES = 256;
    /** The byte limit of an entry (docs/vault-format-7.md 9.9), named when a value alone passes it. */
    private static final int ENTRY_BYTES = 14_000;
    /**
     * Characters of values an entry may keep while it is read: twice what an entry of format 7 can store (every
     * character takes at least one byte), so an entry beyond it is left out before its values are even copied.
     */
    static final int ENTRY_CHARS = 2 * ENTRY_BYTES;
    /** Bytes of values copied in one pass (the drafts of every entry): far above any real database. */
    static final long MAX_RETAINED_BYTES = 96L * 1024 * 1024;
    /** Longest previous password kept (a stored password of format 7 has at most 4 096 characters). */
    private static final int MAX_PREVIOUS_PASSWORD = 4096;
    private static final String NO_NAME = "(no name)";

    static final Map<String, Object> KEEPASS = Map.of("app", "keepass");
    private static final java.util.regex.Pattern KP2A_URL = java.util.regex.Pattern.compile("KP2A_URL_[0-9]{1,4}");

    static final What IN_TRASH = What.of(Code.LOST_IN_TRASH, "Entries in the KeePass recycle bin", KEEPASS);
    static final What COLORS = keepass("colors", "Entry colours");
    static final What OVERRIDE_URL = keepass("overrideUrl", "Override URLs");
    static final What AUTO_TYPE = keepass("autoType", "Auto-Type settings");
    static final What ICONS = keepass("icons", "Icons");
    static final What QUALITY = keepass("qualityCheck", "Password quality check settings");
    static final What CUSTOM_DATA = keepass("customData", "Plugin and browser settings (CustomData)");
    static final What HISTORY = keepass("history", "Older versions of entries (their previous passwords are kept)");
    static final What PLACEHOLDERS = keepass("placeholders", "References and placeholders (kept as text)");
    static final What HOTP = keepass("hotp", "Counter-based one-time codes (HOTP, kept as hidden fields)");

    private static What keepass(String kind, String text) {
        return What.of(Code.LOST_KEEPASS, text, Map.of("kind", kind));
    }

    /** The beginnings of KeePass placeholders and references after "{" (case does not matter in KeePass). */
    private static final String[] PLACEHOLDERS_START = {"REF:", "CMD:", "S:", "T-REPLACE-RX:", "T-CONV:", "PICKCHARS",
            "PICKFIELD", "USERNAME}", "PASSWORD}", "PASSWORD_ENC}", "TITLE}", "URL}", "URL:", "NOTES}", "UUID}",
            "GROUP", "DB_", "DT_", "ENV_", "HMACOTP}", "TIMEOTP}", "TOTP}", "C:", "BASE}", "BASE:", "CLIPBOARD",
            "APPDIR}", "NEWPASSWORD", "FIREFOX}", "GOOGLECHROME}", "INTERNETEXPLORER}", "OPERA}", "SAFARI}",
            "PASSWORD_", "USERNAME_", "DOCDIR}", "ENV_DIRSEP}", "ENV_PROGRAMFILES_X86}"};

    private KdbxXml() {
    }

    /** The hardened StAX factory, also for XML key files ({@link KeePassKey}). */
    static XMLInputFactory factory() {
        XMLInputFactory factory = XMLInputFactory.newDefaultFactory();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        factory.setProperty(XMLInputFactory.IS_REPLACING_ENTITY_REFERENCES, false);
        factory.setProperty(XMLInputFactory.IS_COALESCING, false);
        factory.setProperty(XMLInputFactory.IS_NAMESPACE_AWARE, false);
        factory.setXMLResolver((publicId, systemId, base, namespace) -> {
            throw new XMLStreamException("External entities are not read");
        });
        return factory;
    }

    /**
     * Reads the XML.
     *
     * @param skipped the accounts whose duplicates the import skips (null: duplicates are added): their attachments
     *                are not copied and use none of the room
     * @return the items; the caller closes the result
     */
    static EntryImportResult read(InputStream xml, KdbxFile file, long attachmentRoom, ImportDuplicates skipped,
                                  ImportProgress progress) {
        XMLStreamReader reader;
        try {
            reader = factory().createXMLStreamReader(new Guard(xml), "UTF-8"); // UTF-8 only: the guard reads bytes
        } catch (XMLStreamException e) {
            throw malformed();
        }
        Reader r = new Reader(reader, file, attachmentRoom, skipped, progress);
        try {
            return r.read();
        } catch (XMLStreamException e) {
            throw malformed();
        } finally {
            r.wipe();
            try {
                reader.close();
            } catch (XMLStreamException ignored) {
                // nothing to release
            }
        }
    }

    private static InvalidInputException malformed() {
        return KdbxFile.invalid("xml", "The content of the KeePass database is not valid XML");
    }

    private static InvalidInputException limit(String what, int max) {
        return new InvalidInputException(Code.KDBX_INVALID, "The KeePass database is beyond a limit of Hatchlock ("
                + what + ", at most " + max + ")", Map.of("problem", "limit", "what", what, "max", max));
    }

    // ------------------------------------------------------------------ the document

    /** One entry as read: its strings (owned arrays), binaries, tags, times and history. */
    private static final class Draft {
        final LinkedHashMap<String, char[]> strings = new LinkedHashMap<>();
        final Set<String> protectedKeys = new HashSet<>();
        final List<String[]> binaries = new ArrayList<>();
        final List<Old> history = new ArrayList<>();
        final Set<What> lost = new HashSet<>();
        String tags = "";
        boolean expires;
        long expiryTime = Long.MIN_VALUE;
        long modified = Long.MIN_VALUE;
        /** a value longer than {@link #MAX_VALUE_CHARS}, or values beyond {@link #ENTRY_CHARS}: it cannot be stored */
        long tooLong;
        /** characters of the values kept so far */
        long chars;

        char[] take(String key) {
            return strings.remove(key);
        }

        void wipe() {
            strings.values().forEach(chars -> Arrays.fill(chars, '\0'));
            strings.clear();
            history.forEach(old -> Arrays.fill(old.password(), '\0'));
        }
    }

    /** An older version of an entry: only its password and its time are kept. */
    private record Old(char[] password, long modified) {
    }

    private static final class Reader {
        private final XMLStreamReader xml;
        private final KdbxFile file;
        private final ImportProgress progress;
        private final long attachmentRoom;
        private final ImportDuplicates skippedDuplicates;
        private final List<Notice> warnings = new ArrayList<>();
        private final List<ImportItem> items = new ArrayList<>();
        private final NotImported.Counter skippedItems = new NotImported.Counter();
        private final NotImported.Counter values = new NotImported.Counter();
        private int skipped;
        /** warnings beyond {@link #MAX_WARNINGS}: counted, not kept */
        private int moreWarnings;
        private int index;
        private int depth;
        private int elements;
        private int entries;
        private long attachmentBytes;
        /** characters of values kept so far in this pass, in bytes (for the heap check) */
        private long retained;
        private boolean recycleBinEnabled = true;
        private String recycleBin;
        /** the reused text buffer and what it holds */
        private char[] text = new char[256];
        private int textLength;
        private long textCount;
        private int padding;
        /** where a value of an older version too long to keep is noted (such a password is simply not kept) */
        private final Draft oldDraft = new Draft();

        Reader(XMLStreamReader xml, KdbxFile file, long attachmentRoom, ImportDuplicates skippedDuplicates,
               ImportProgress progress) {
            this.xml = xml;
            this.file = file;
            this.attachmentRoom = Math.max(0, attachmentRoom);
            this.skippedDuplicates = skippedDuplicates;
            this.progress = progress;
        }

        void wipe() {
            Arrays.fill(text, '\0');
        }

        /** Counts bytes of values copied in this pass; beyond {@link #MAX_RETAINED_BYTES} the file is refused. */
        private void charge(long bytes) {
            retained += bytes;
            if (retained > MAX_RETAINED_BYTES) {
                throw limit("values", (int) (MAX_RETAINED_BYTES >> 20));
            }
        }

        /** Whether another warning is kept; else it is counted. */
        private boolean takesWarning() {
            if (warnings.size() < MAX_WARNINGS) {
                return true;
            }
            moreWarnings++;
            return false;
        }

        EntryImportResult read() throws XMLStreamException {
            boolean done = false;
            try {
                int event;
                do {
                    event = next();
                } while (event != XMLStreamConstants.START_ELEMENT && event != XMLStreamConstants.END_DOCUMENT);
                if (event != XMLStreamConstants.START_ELEMENT || !xml.getLocalName().equals("KeePassFile")) {
                    throw KdbxFile.invalid("xml", "The content of the KeePass database is no KeePass XML");
                }
                while (child()) {
                    switch (xml.getLocalName()) {
                        case "Meta" -> meta();
                        case "Root" -> root();
                        default -> skip();
                    }
                }
                while (xml.hasNext()) {
                    next(); // the rest: comments and white space only, or the parser refuses it
                }
                if (moreWarnings > 0) {
                    warnings.add(Notice.of(Code.IMPORT_MORE_WARNINGS, moreWarnings + " more warning(s) not listed",
                            Map.of("count", moreWarnings)));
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

        private void meta() throws XMLStreamException {
            while (child()) {
                switch (xml.getLocalName()) {
                    case "RecycleBinEnabled" -> recycleBinEnabled = !textIsAnyCase("False");
                    case "RecycleBinUUID" -> recycleBin = shortText();
                    default -> skip(); // custom icons, memory protection, custom data, …: not stored
                }
            }
        }

        private void root() throws XMLStreamException {
            boolean first = true;
            while (child()) {
                if (xml.getLocalName().equals("Group") && first) {
                    first = false;
                    group(null, false);
                } else {
                    skip(); // DeletedObjects, a second root group (KeePass writes one)
                }
            }
        }

        /** A group: {@code path} null for the root group, whose entries get no group tag. */
        private void group(String path, boolean inBin) throws XMLStreamException {
            String name = null;
            String own = null; // the path of this group, made once, for the first entry or group in it
            boolean bin = inBin;
            while (child()) {
                switch (xml.getLocalName()) {
                    case "UUID" -> {
                        String bins = recycleBin == null ? "" : recycleBin;
                        if (textIs(bins) && recycleBinEnabled && !bins.isEmpty() && !bins.equals(ZERO_UUID)) {
                            bin = true;
                        }
                    }
                    case "Name" -> {
                        if (name == null) {
                            name = clippedText(MAX_GROUP_CHARS);
                        } else {
                            skip(); // a second name (KeePass writes one)
                        }
                    }
                    case "Entry" -> {
                        own = own != null ? own : own(path, name);
                        entry(own, bin);
                    }
                    case "Group" -> {
                        own = own != null ? own : own(path, name);
                        group(own, bin);
                    }
                    default -> skip(); // notes, icons, times, auto-type, searching: groups only give tags
                }
            }
        }

        /** The path of a group below the root ("" for the root group itself). */
        private static String own(String parent, String name) {
            if (parent == null) {
                return "";
            }
            if (parent.length() > MAX_GROUP_CHARS) {
                return parent; // already longer than a tag: the rest would only be cut off
            }
            String last = name == null ? "" : name;
            return parent.isEmpty() ? last : parent + "/" + last;
        }

        // ---- entries

        private void entry(String path, boolean inBin) throws XMLStreamException {
            entries++;
            if (entries > BitwardenJson.MAX_ITEMS) {
                throw new InvalidInputException(Code.IMPORT_TOO_MANY_ITEMS, "The file has more than "
                        + BitwardenJson.MAX_ITEMS + " items", Map.of("max", BitwardenJson.MAX_ITEMS));
            }
            Draft draft = new Draft();
            try {
                readEntry(draft);
            } catch (RuntimeException | XMLStreamException | Error e) {
                draft.wipe();
                throw e;
            }
            index++;
            try {
                HeapCheck.require(retained); // every value copied so far, at every entry (not every few hundred)
            } catch (HeapCheck.Refused e) {
                draft.wipe();
                throw e;
            }
            EntryReader reader = new EntryReader(this, draft, index, path);
            if (inBin) {
                String title = draft.strings.containsKey("Title") ? new String(draft.strings.get("Title")).strip() : "";
                reader.title = title;
                reader.warn(Code.ITEM_IN_TRASH, "in the KeePass recycle bin, skipped", KEEPASS);
                draft.wipe();
                skippedItems.add(IN_TRASH);
                skipped++;
                return;
            }
            ImportItem imported = reader.read();
            if (imported == null) {
                skippedItems.add(reader.skippedAs);
                skipped++;
                return;
            }
            try {
                imported.check();
                items.add(imported);
                values.addAll(reader.lost);
            } catch (IllegalArgumentException e) {
                reader.releaseRoom();
                imported.close();
                breaksRule(imported.draft().site(), e);
                skippedItems.add(BitwardenJson.BREAKS_RULE);
                skipped++;
            }
        }

        /** The warning of an entry left out because it breaks a rule of the vault (the caller counts it). */
        void breaksRule(String title, IllegalArgumentException e) {
            if (!takesWarning()) {
                return;
            }
            Map<String, Object> data = new LinkedHashMap<>(BitwardenJson.whereData(index, title));
            Coded.of(e).ifPresent(coded -> data.put("cause", Coded.nested(coded)));
            warnings.add(Notice.of(Code.ITEM_BREAKS_RULE, BitwardenJson.where(index, title) + ": not imported, "
                    + ItemBuilder.lower(BitwardenJson.shown(e.getMessage(), 200)), data));
        }

        private void readEntry(Draft draft) throws XMLStreamException {
            int strings = 0;
            int attached = 0;
            int versions = 0;
            while (child()) {
                switch (xml.getLocalName()) {
                    case "String" -> {
                        if (++strings > MAX_STRINGS) {
                            throw limit("strings", MAX_STRINGS);
                        }
                        string(draft);
                    }
                    case "Binary" -> {
                        if (++attached > KdbxFile.MAX_BINARIES) {
                            throw limit("binaries", KdbxFile.MAX_BINARIES);
                        }
                        binary(draft);
                    }
                    case "Tags" -> {
                        String tags = entryText(draft);
                        draft.tags = tags == null ? "" : tags;
                    }
                    case "Times" -> times(draft);
                    case "History" -> {
                        while (child()) {
                            if (!xml.getLocalName().equals("Entry")) {
                                skip();
                                continue;
                            }
                            if (++versions > MAX_HISTORY) {
                                throw limit("history", MAX_HISTORY);
                            }
                            Old old = readOld();
                            if (old != null) {
                                draft.history.add(old);
                            }
                        }
                    }
                    case "ForegroundColor", "BackgroundColor" -> {
                        if (!textIs("")) {
                            draft.lost.add(COLORS);
                        }
                    }
                    case "OverrideURL" -> {
                        if (!textIs("")) {
                            draft.lost.add(OVERRIDE_URL);
                        }
                    }
                    case "IconID" -> {
                        if (!textIs("0", "")) {
                            draft.lost.add(ICONS);
                        }
                    }
                    case "CustomIconUUID" -> {
                        if (!textIs("", ZERO_UUID)) {
                            draft.lost.add(ICONS);
                        }
                    }
                    case "QualityCheck" -> {
                        if (textIsAnyCase("False")) {
                            draft.lost.add(QUALITY);
                        }
                    }
                    case "AutoType" -> {
                        if (autoTypeSet()) {
                            draft.lost.add(AUTO_TYPE);
                        }
                    }
                    case "CustomData" -> {
                        if (hasChildren()) {
                            draft.lost.add(CUSTOM_DATA);
                        }
                    }
                    default -> skip(); // UUID, PreviousParentGroup, …
                }
            }
        }

        /**
         * An older version of an entry: its password and its time; every other protected value only advances the inner
         * stream, nothing else of it is kept. Null if it has no password.
         */
        private Old readOld() throws XMLStreamException {
            char[] password = null;
            long modified = Long.MIN_VALUE;
            int strings = 0;
            try {
                while (child()) {
                    switch (xml.getLocalName()) {
                        case "String" -> {
                            if (++strings > MAX_STRINGS) {
                                throw limit("strings", MAX_STRINGS);
                            }
                            char[] value = oldString();
                            if (value != null) {
                                if (password != null) {
                                    Arrays.fill(password, '\0');
                                }
                                password = value;
                            }
                        }
                        case "Times" -> {
                            while (child()) {
                                if (xml.getLocalName().equals("LastModificationTime")) {
                                    modified = secondsOfText();
                                } else {
                                    skip();
                                }
                            }
                        }
                        default -> skip(); // no history in history (KeePass writes none): not read
                    }
                }
                if (password == null || password.length == 0) {
                    return null;
                }
                Old old = new Old(password, modified);
                password = null;
                return old;
            } finally {
                if (password != null) {
                    Arrays.fill(password, '\0');
                }
            }
        }

        /** The password of an older version, or null for another string (its value is read past, not kept). */
        private char[] oldString() throws XMLStreamException {
            boolean isPassword = false;
            boolean keyRead = false;
            char[] value = null;
            try {
                while (child()) {
                    switch (xml.getLocalName()) {
                        case "Key" -> {
                            isPassword = textIs("Password");
                            keyRead = true;
                        }
                        case "Value" -> {
                            boolean isProtected = isProtected();
                            if (value != null) {
                                Arrays.fill(value, '\0');
                                value = null;
                            }
                            if (keyRead && !isPassword) {
                                readText(isProtected);
                                if (isProtected) {
                                    file.skipProtected(protectedLength());
                                }
                                Arrays.fill(text, 0, textLength, '\0');
                            } else {
                                oldDraft.chars = ENTRY_CHARS - MAX_PREVIOUS_PASSWORD; // room for one password
                                oldDraft.tooLong = 0;
                                value = isProtected ? protectedValue(oldDraft) : plainValue(oldDraft);
                                if (oldDraft.tooLong > 0) {
                                    value = null; // longer than a previous password may be: not kept
                                }
                            }
                        }
                        default -> skip();
                    }
                }
                if (!isPassword || value == null) {
                    return null;
                }
                char[] password = value;
                value = null;
                return password;
            } finally {
                if (value != null) {
                    Arrays.fill(value, '\0');
                }
            }
        }

        /** The bytes the protected value in {@link #text} stands for. */
        private long protectedLength() {
            return protectedLength(textCount, padding);
        }

        /** The bytes a protected value of {@code count} Base64 characters, {@code padding} of them "=", stands for. */
        private static long protectedLength(long count, int padding) {
            if (count % 4 != 0) {
                throw badProtectedValue();
            }
            return count / 4 * 3 - padding;
        }

        private void string(Draft draft) throws XMLStreamException {
            String key = null;
            char[] value = null;
            boolean isProtected = false;
            try {
                while (child()) {
                    switch (xml.getLocalName()) {
                        case "Key" -> key = entryText(draft);
                        case "Value" -> {
                            if (value != null) {
                                Arrays.fill(value, '\0');
                            }
                            isProtected = isProtected();
                            String memory = xml.getAttributeValue(null, "ProtectInMemory");
                            value = isProtected ? protectedValue(draft) : plainValue(draft);
                            isProtected |= memory != null && memory.equalsIgnoreCase("True");
                        }
                        default -> skip();
                    }
                }
                if (key == null || value == null || draft.strings.containsKey(key)) {
                    return; // a string without key, or a key twice: the first one counts
                }
                draft.strings.put(key, value);
                if (isProtected) {
                    draft.protectedKeys.add(key);
                }
                value = null;
            } finally {
                if (value != null) {
                    Arrays.fill(value, '\0');
                }
            }
        }

        private void binary(Draft draft) throws XMLStreamException {
            String key = null;
            String ref = null;
            while (child()) {
                switch (xml.getLocalName()) {
                    case "Key" -> key = clippedText(MAX_FILE_NAME);
                    case "Value" -> {
                        ref = xml.getAttributeValue(null, "Ref");
                        skip();
                    }
                    default -> skip();
                }
            }
            if (key != null) {
                draft.binaries.add(new String[]{key, ref});
            }
        }

        private void times(Draft draft) throws XMLStreamException {
            while (child()) {
                switch (xml.getLocalName()) {
                    case "Expires" -> draft.expires = textIsAnyCase("True");
                    case "ExpiryTime" -> draft.expiryTime = secondsOfText();
                    case "LastModificationTime" -> draft.modified = secondsOfText();
                    default -> skip();
                }
            }
        }

        /** Whether the auto-type settings hold more than KeePass writes for every entry. */
        private boolean autoTypeSet() throws XMLStreamException {
            boolean set = false;
            while (child()) {
                switch (xml.getLocalName()) {
                    case "DefaultSequence" -> set |= !textIs("");
                    case "Association" -> {
                        set = true;
                        skip();
                    }
                    case "Enabled" -> set |= textIs("False", "false");
                    default -> skip();
                }
            }
            return set;
        }

        private boolean hasChildren() throws XMLStreamException {
            boolean any = false;
            while (child()) {
                any = true;
                skip();
            }
            return any;
        }

        // ---- values

        /** An unprotected value into an owned array; null (and the entry marked) if it is too long. */
        private char[] plainValue(Draft draft) throws XMLStreamException {
            readText(false);
            try {
                if (textCount > MAX_VALUE_CHARS || draft.chars + textCount > ENTRY_CHARS) {
                    draft.tooLong = Math.max(draft.tooLong, draft.chars + textCount);
                    return new char[0]; // never copied
                }
                charge(2L * textLength);
                draft.chars += textLength;
                return Arrays.copyOf(text, textLength);
            } finally {
                Arrays.fill(text, 0, textLength, '\0');
            }
        }

        /**
         * A protected value: Base64 of inner-stream ciphertext, decoded, XORed with the inner stream and decoded as
         * UTF-8 into an owned array. A value too long to keep still advances the stream.
         */
        private char[] protectedValue(Draft draft) throws XMLStreamException {
            readText(true);
            byte[] raw = null;
            try {
                long length = protectedLength();
                if (textCount > MAX_VALUE_CHARS || draft.chars + length > ENTRY_CHARS) {
                    file.skipProtected(length); // the inner stream stays in step
                    draft.tooLong = Math.max(draft.tooLong, draft.chars + length);
                    return new char[0];
                }
                charge(3L * length);
                draft.chars += length;
                raw = base64(text, textLength);
                file.unprotect(raw, raw.length);
                return utf8(raw);
            } finally {
                Arrays.fill(text, 0, textLength, '\0');
                if (raw != null) {
                    Arrays.fill(raw, (byte) 0);
                }
            }
        }

        /** The time of a leaf element in Unix seconds ({@link KdbxXml#seconds}), read without a string. */
        private long secondsOfText() throws XMLStreamException {
            readText(false);
            try {
                int from = textFrom();
                return textCount > MAX_VALUE_CHARS ? Long.MIN_VALUE : seconds(text, from, textTo(from));
            } finally {
                Arrays.fill(text, 0, textLength, '\0');
            }
        }

        /** The first character of {@link #text} that is no white space, or its length. */
        private int textFrom() {
            int from = 0;
            while (from < textLength && Character.isWhitespace(text[from])) {
                from++;
            }
            return from;
        }

        /** The end of {@link #text} without the white space after it, at least {@code from}. */
        private int textTo(int from) {
            int to = textLength;
            while (to > from && Character.isWhitespace(text[to - 1])) {
                to--;
            }
            return to;
        }

        /** Whether the text of a leaf element is one of {@code values} (after white space), without a string. */
        private boolean textIs(String... values) throws XMLStreamException {
            return textIs(false, values);
        }

        private boolean textIsAnyCase(String value) throws XMLStreamException {
            return textIs(true, value);
        }

        private boolean textIs(boolean anyCase, String... values) throws XMLStreamException {
            readText(false);
            try {
                int from = textFrom();
                int length = textTo(from) - from;
                for (String value : values) {
                    if (length == value.length() && textCount <= MAX_VALUE_CHARS) {
                        int same = 0;
                        while (same < length && (text[from + same] == value.charAt(same) || anyCase
                                && Character.toLowerCase(text[from + same]) == Character.toLowerCase(value.charAt(same)))) {
                            same++;
                        }
                        if (same == length) {
                            return true;
                        }
                    }
                }
                return false;
            } finally {
                Arrays.fill(text, 0, textLength, '\0');
            }
        }

        /** The start of the text of a leaf element, stripped, at most {@code max} characters: a name, no secret. */
        private String clippedText(int max) throws XMLStreamException {
            readText(false);
            try {
                int from = textFrom();
                int to = Math.min(textTo(from), from + max);
                if (to > from && to < textLength && Character.isHighSurrogate(text[to - 1])) {
                    to--;
                }
                return new String(text, from, to - from).strip();
            } finally {
                Arrays.fill(text, 0, textLength, '\0');
            }
        }

        /** The text of a leaf element, stripped, or "" if it is longer than any id KeePass writes. */
        private String shortText() throws XMLStreamException {
            String start = clippedText(MAX_GROUP_CHARS);
            return start.length() == MAX_GROUP_CHARS ? "" : start;
        }

        /**
         * A text an entry keeps besides its values (a string's name, its tags), stripped; it counts towards the
         * characters an entry may keep. Null (and the entry marked) if that is too much.
         */
        private String entryText(Draft draft) throws XMLStreamException {
            readText(false);
            try {
                int from = textFrom();
                int length = textTo(from) - from;
                if (textCount > MAX_VALUE_CHARS || draft.chars + length > ENTRY_CHARS) {
                    draft.tooLong = Math.max(draft.tooLong, draft.chars + textCount);
                    return null;
                }
                charge(2L * length);
                draft.chars += length;
                return new String(text, from, length);
            } finally {
                Arrays.fill(text, 0, textLength, '\0');
            }
        }

        /**
         * Reads the text of the current element into {@link #text} (at most {@link #MAX_VALUE_CHARS} characters kept;
         * {@link #textCount} counts all), up to its end; child elements are skipped. For Base64 ({@code base64}),
         * white space is dropped and characters are checked, and {@link #padding} counts the {@code =} at the end.
         * A protected value where plain text is expected refuses the file.
         */
        private void readText(boolean base64) throws XMLStreamException {
            if (!base64 && isProtected()) {
                throw badProtectedValue();
            }
            textLength = 0;
            textCount = 0;
            padding = 0;
            int start = depth;
            while (true) {
                int event = next();
                if (event == XMLStreamConstants.END_ELEMENT && depth < start) {
                    return;
                }
                if (event == XMLStreamConstants.START_ELEMENT) {
                    skip();
                    continue;
                }
                if (event != XMLStreamConstants.CHARACTERS && event != XMLStreamConstants.CDATA
                        && event != XMLStreamConstants.SPACE) {
                    continue;
                }
                char[] chars = xml.getTextCharacters();
                int from = xml.getTextStart();
                int length = xml.getTextLength();
                for (int i = from; i < from + length; i++) {
                    char c = chars[i];
                    if (base64) {
                        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
                            continue;
                        }
                        padding = padding(c, padding);
                    }
                    textCount++;
                    if (textCount > MAX_VALUE_CHARS) {
                        continue;
                    }
                    if (textLength == text.length) {
                        char[] larger = Arrays.copyOf(text, Math.min(MAX_VALUE_CHARS, text.length * 2));
                        Arrays.fill(text, '\0');
                        text = larger;
                    }
                    text[textLength++] = c;
                }
            }
        }

        /** The {@code =} read so far of a Base64 text after its next character; one that cannot follow is refused. */
        private static int padding(char c, int padding) {
            if (c == '=' ? padding == 2 : padding > 0 || c > 0x7F || BASE64[c] < 0) {
                throw badProtectedValue();
            }
            return c == '=' ? padding + 1 : padding;
        }

        /** Whether the current element (at its start) holds a protected value: inner-stream ciphertext in Base64. */
        private boolean isProtected() {
            if (xml.getAttributeCount() == 0) {
                return false;
            }
            String flag = xml.getAttributeValue(null, "Protected");
            return flag != null && flag.equalsIgnoreCase("True");
        }

        /**
         * Reads past the protected value of the current element (at its start) and advances the inner stream by it.
         * {@link #text} is not touched: this may be an element inside one whose text is being read.
         */
        private void skipProtectedValue() throws XMLStreamException {
            int start = depth;
            long count = 0;
            int pad = 0;
            while (true) {
                int event = next();
                if (event == XMLStreamConstants.END_ELEMENT && depth < start) {
                    break;
                }
                if (event == XMLStreamConstants.START_ELEMENT) {
                    skip();
                } else if (event == XMLStreamConstants.CHARACTERS || event == XMLStreamConstants.SPACE) {
                    char[] chars = xml.getTextCharacters();
                    int from = xml.getTextStart();
                    for (int i = from; i < from + xml.getTextLength(); i++) {
                        char c = chars[i];
                        if (c != ' ' && c != '\n' && c != '\r' && c != '\t') {
                            pad = padding(c, pad);
                            count++;
                        }
                    }
                } else if (event == XMLStreamConstants.END_DOCUMENT) {
                    throw malformed();
                }
            }
            file.skipProtected(protectedLength(count, pad));
        }

        // ---- the parser, with its limits

        /** The next event; a DTD or an entity reference refuses the file, the limits are checked per element. */
        private int next() throws XMLStreamException {
            int event = xml.next();
            switch (event) {
                case XMLStreamConstants.DTD, XMLStreamConstants.ENTITY_REFERENCE,
                     XMLStreamConstants.ENTITY_DECLARATION, XMLStreamConstants.NOTATION_DECLARATION ->
                        throw KdbxFile.invalid("dtd", "The KeePass database holds a document type or an entity, which"
                                + " Hatchlock refuses");
                case XMLStreamConstants.START_ELEMENT -> {
                    depth++;
                    elements++;
                    if (depth > MAX_DEPTH) {
                        throw limit("depth", MAX_DEPTH);
                    }
                    if (elements > MAX_ELEMENTS) {
                        throw limit("elements", MAX_ELEMENTS);
                    }
                    if (xml.getAttributeCount() > MAX_ATTRIBUTES) {
                        throw limit("attributes", MAX_ATTRIBUTES);
                    }
                    if (elements % CHECK_INTERVAL == 0) {
                        progress.check();
                        HeapCheck.require(0); // whatever the elements cost: refused before the heap is full
                    }
                }
                case XMLStreamConstants.END_ELEMENT -> depth--;
                default -> {
                }
            }
            return event;
        }

        /** Moves to the next child element of the current one; false at the current one's end. */
        private boolean child() throws XMLStreamException {
            int start = depth;
            while (true) {
                int event = next();
                if (event == XMLStreamConstants.START_ELEMENT) {
                    return true;
                }
                if (event == XMLStreamConstants.END_ELEMENT && depth < start) {
                    return false;
                }
                if (event == XMLStreamConstants.END_DOCUMENT) {
                    throw malformed();
                }
            }
        }

        /**
         * Skips the current element (at its start) with everything in it. The inner stream runs over every protected
         * value of the document, read or not, so those in it still advance it: otherwise every later password would
         * be decrypted with the wrong part of the stream.
         */
        private void skip() throws XMLStreamException {
            if (isProtected()) {
                skipProtectedValue();
                return;
            }
            while (child()) {
                skip();
            }
        }
    }

    // ------------------------------------------------------------------ one entry

    /** Builds the import item of one entry, or returns null (with a warning) if it is skipped. */
    private static final class EntryReader extends ItemBuilder {
        private final Reader file;
        private final Draft draft;
        private final String path;
        private What skippedAs;
        private final List<ImportItem.Attachment> attachments = new ArrayList<>();
        /** attachments the entry takes and their bytes (in a preview they are only counted) */
        private int taken;
        private long takenBytes;
        private final Set<String> attachmentNames = new HashSet<>();

        EntryReader(Reader file, Draft draft, int index, String path) {
            super(file.warnings, index);
            this.file = file;
            this.draft = draft;
            this.path = path;
        }

        @Override
        protected boolean takesWarning() {
            return file.takesWarning();
        }

        ImportItem read() {
            ImportItem result = null;
            try {
                result = build();
                return result;
            } finally {
                for (char[] chars : draft.strings.values()) {
                    owned.add(chars);
                }
                for (Old old : draft.history) {
                    owned.add(old.password());
                }
                wipeUnless(result);
                if (result == null) {
                    for (ImportItem.Attachment attachment : attachments) {
                        Arrays.fill(attachment.content(), (byte) 0);
                    }
                    releaseRoom();
                }
            }
        }

        /** The entry is left out: the room its attachments took is free again. */
        void releaseRoom() {
            file.attachmentBytes -= takenBytes;
            takenBytes = 0;
        }

        private String string(String key) {
            char[] chars = draft.take(key);
            if (chars == null) {
                return "";
            }
            try {
                return new String(chars).strip();
            } finally {
                Arrays.fill(chars, '\0');
            }
        }

        private ImportItem build() {
            String rawTitle = string("Title");
            title = rawTitle;
            if (draft.tooLong > 0) {
                file.breaksRule(rawTitle, new InvalidInputException(Code.ENTRY_TOO_LARGE, "a value of the entry is"
                        + " longer than an entry may be", Map.of("bytes", draft.tooLong, "max", ENTRY_BYTES)));
                skippedAs = BitwardenJson.BREAKS_RULE;
                return null;
            }
            title = clip(rawTitle.isEmpty() ? NO_NAME : rawTitle, BitwardenJson.MAX_TITLE, "the title");
            String username = string("UserName");
            String url = string("URL");
            char[] password = nonEmpty(own(draft.take("Password")));
            char[] notes = own(draft.take("Notes"));
            lost.addAll(draft.lost);
            lost.add(BitwardenJson.DATES);
            boolean placeholder = hasPlaceholder(rawTitle) || hasPlaceholder(username) || hasPlaceholder(url)
                    || hasPlaceholder(password) || hasPlaceholder(notes);

            // one-time codes, websites, passkeys and custom strings, in their order
            List<String> candidates = new ArrayList<>();
            candidates.add(url);
            Map<String, char[]> timeOtp = new LinkedHashMap<>();
            Map<String, char[]> hmacOtp = new LinkedHashMap<>();
            char[] otp = null;
            char[] totpSeed = null;
            char[] totpSettings = null;
            boolean passkey = false;
            List<String> customKeys = new ArrayList<>();
            for (Map.Entry<String, char[]> string : draft.strings.entrySet()) {
                String key = string.getKey();
                char[] value = string.getValue();
                if (key.equals("KP2A_URL") || KP2A_URL.matcher(key).matches()) {
                    candidates.add(new String(value).strip());
                } else if (key.equals("otp")) {
                    otp = value;
                } else if (key.startsWith("TimeOtp-")) {
                    timeOtp.put(key, value);
                } else if (key.startsWith("HmacOtp-")) {
                    hmacOtp.put(key, value);
                } else if (key.equals("TOTP Seed")) {
                    totpSeed = value;
                } else if (key.equals("TOTP Settings")) {
                    totpSettings = value;
                } else if (key.startsWith("KPEX_PASSKEY_")) {
                    passkey = true;
                } else {
                    customKeys.add(key);
                    placeholder |= hasPlaceholder(value);
                }
            }
            if (passkey) {
                warn(Code.ITEM_PASSKEY, "passkey not imported (Hatchlock does not keep passkeys yet)");
                lost.add(BitwardenJson.PASSKEYS);
            }
            oneTimeCode(otp, timeOtp, totpSeed, totpSettings);
            for (String key : customKeys) {
                char[] value = draft.strings.get(key);
                if (value.length == 0 || isBlank(value)) {
                    continue;
                }
                if (draft.protectedKeys.contains(key)) {
                    addHidden(label(key.isBlank() ? "Field" : key), "", value);
                } else {
                    text(key.isBlank() ? "Field" : key, "", new String(value));
                }
            }
            if (!hmacOtp.isEmpty()) {
                hotp(hmacOtp);
            }
            if (otp != null && isHotpUri(otp)) {
                addHidden(label("otp"), "", otp);
                hotpWarning();
            }

            List<String> urls = urls(candidates.stream().map(String::strip).toList());
            boolean onlyNotes = password == null && username.isEmpty() && urls.isEmpty() && fields.isEmpty()
                    && notes != null && !isBlank(notes);
            String kind = password != null ? EntryContent.LOGIN : onlyNotes ? EntryContent.NOTE : EntryContent.OTHER;
            if (kind.equals(EntryContent.LOGIN)) {
                username = clip(username, BitwardenJson.MAX_USERNAME, "the username");
            } else if (!username.isEmpty()) {
                text("Username", "", username); // an entry of another kind keeps it as a field
                username = "";
            }

            String notesText = "";
            if (notes != null && !isBlank(notes)) {
                if (kind.equals(EntryContent.NOTE)) {
                    secretNote(notes);
                } else if (draft.protectedKeys.contains("Notes")) {
                    addHidden("Notes", "", notes); // protected in KeePass: a secret, never plain notes
                } else if (notes.length <= BitwardenJson.MAX_NOTES) {
                    notesText = new String(notes); // plain notes of an entry are text, as in every import
                } else {
                    longNotes(notes, kind);
                }
            }

            List<char[]> history = history(password, kind.equals(EntryContent.LOGIN));
            limitFields();

            if (placeholder) {
                warn(Code.ITEM_PLACEHOLDER, "contains a KeePass reference or placeholder, kept as text: replace it");
                lost.add(PLACEHOLDERS);
            }

            List<String> names = new ArrayList<>();
            if (!path.isEmpty()) {
                names.add(path);
            }
            boolean allTags = splitTags(draft.tags, names);
            List<String> tags = tags(names);
            if (!allTags && lost.add(BitwardenJson.MANY_TAGS)) {
                warn(Code.ITEM_TAGS_BEYOND, "tags beyond " + BitwardenJson.MAX_TAGS + " not imported",
                        Map.of("max", BitwardenJson.MAX_TAGS));
            }
            String expires = draft.expires ? expiry(draft.expiryTime) : null;
            EntryContent entry = new EntryContent(kind, title, username, urls, notesText, tags, false, expires,
                    null);
            if (!draft.binaries.isEmpty() && (file.skippedDuplicates == null
                    || !file.skippedDuplicates.matches(ImportItem.draftOf(entry)))) {
                for (String[] binary : draft.binaries) { // a duplicate the import skips: no copy, no room
                    attachment(binary[0], binary[1]);
                }
            }
            return ImportItem.entry(entry, kind.equals(EntryContent.LOGIN) ? password : null, null, history, fields,
                    attachments, index);
        }

        /** Adds the tags of {@code text} (between ";" or ","); false if it has more than {@link #MAX_TAG_PIECES}. */
        private static boolean splitTags(String text, List<String> names) {
            int pieces = 0;
            int from = 0;
            for (int i = 0; i <= text.length(); i++) {
                if (i < text.length() && text.charAt(i) != ';' && text.charAt(i) != ',') {
                    continue;
                }
                int start = from;
                while (start < i && Character.isWhitespace(text.charAt(start))) {
                    start++;
                }
                from = i + 1;
                if (start == i) {
                    continue;
                }
                if (++pieces > MAX_TAG_PIECES) {
                    return false;
                }
                names.add(text.substring(start, i).strip());
            }
            return true;
        }

        private char[] own(char[] chars) {
            if (chars != null) {
                owned.add(chars);
            }
            return chars;
        }

        // ---- one-time codes

        private void oneTimeCode(char[] otp, Map<String, char[]> timeOtp, char[] seed, char[] settings) {
            char[] uri = null;
            try {
                if (otp != null && !isBlank(otp) && !isHotpUri(otp)) {
                    uri = startsWithIgnoreCase(otp, "otpauth:") ? otp.clone() : keeOtp(otp);
                } else if (hasSecret(timeOtp, "TimeOtp-Secret")) {
                    uri = timeOtp(timeOtp);
                } else if (seed != null && !isBlank(seed)) {
                    uri = startsWithIgnoreCase(seed, "otpauth:") ? seed.clone() : totpSettings(seed, settings);
                }
                if (uri == null) {
                    return;
                }
                if (isHotpUri(uri)) {
                    addHidden(label("otp"), "", own(uri.clone()));
                    hotpWarning();
                    return;
                }
                totp(BitwardenJson.TOTP_LABEL, uri);
            } finally {
                if (uri != null) {
                    Arrays.fill(uri, '\0');
                }
            }
        }

        /** {@code TimeOtp-*} of KeePass 2.47 and later as an otpauth URI. */
        private char[] timeOtp(Map<String, char[]> values) {
            char[] key = secretOf(values, "TimeOtp-Secret");
            if (key == null) { // hex or Base64 that is none
                warn(Code.ITEM_OTP_INVALID, "the one-time code \"" + BitwardenJson.TOTP_LABEL + "\" not imported",
                        Map.of("label", BitwardenJson.TOTP_LABEL));
                lost.add(BitwardenJson.INVALID_TOTP);
                return null;
            }
            String algorithm = switch (plain(values.get("TimeOtp-Algorithm")).toUpperCase(Locale.ROOT)) {
                case "", "HMAC-SHA-1" -> "SHA1";
                case "HMAC-SHA-256" -> "SHA256";
                case "HMAC-SHA-512" -> "SHA512";
                default -> "UNKNOWN";
            };
            try {
                return uri(key, algorithm, number(values.get("TimeOtp-Length")), number(values.get("TimeOtp-Period")),
                        false);
            } finally {
                Arrays.fill(key, '\0');
            }
        }

        /** {@code TOTP Seed} with {@code TOTP Settings} ({@code period;digits}, digits {@code S} for Steam). */
        private char[] totpSettings(char[] seed, char[] settings) {
            String[] parts = plain(settings).split(";");
            String period = parts.length > 0 && parts[0].strip().matches("[0-9]{1,4}") ? parts[0].strip() : "";
            String digits = parts.length > 1 ? parts[1].strip() : "";
            boolean steam = digits.equalsIgnoreCase("S");
            String algorithm = parts.length > 2 ? parts[2].strip().toUpperCase(Locale.ROOT).replace("-", "") : "SHA1";
            if (!algorithm.matches("SHA(1|256|512)")) {
                algorithm = "UNKNOWN";
            }
            return uri(seed, algorithm, digits.matches("[0-9]{1,2}") ? digits : "", period, steam);
        }

        /** KeeOtp's {@code key=…&size=…&step=…&otpHashMode=…} as an otpauth URI. */
        private char[] keeOtp(char[] value) {
            if (!startsWithIgnoreCase(value, "key=")) {
                return value.clone(); // a bare key (never split into strings), or something OtpUri names as invalid
            }
            // only the names KeeOtp writes are read, compared on the characters: no part of the value becomes a string
            Map<String, int[]> parameters = new LinkedHashMap<>();
            int start = 0;
            for (int i = 0; i <= value.length; i++) {
                if (i == value.length || value[i] == '&') {
                    for (String name : KEE_OTP_NAMES) {
                        if (i - start > name.length() && value[start + name.length()] == '='
                                && regionMatchesLower(value, start, name)) {
                            parameters.putIfAbsent(name, new int[]{start + name.length() + 1, i});
                        }
                    }
                    start = i + 1;
                }
            }
            int[] key = parameters.get("key");
            if (key == null) {
                return value.clone(); // a bare key, or something OtpUri names as invalid
            }
            String type = text(value, parameters.get("type")).toLowerCase(Locale.ROOT);
            char[] secret = Arrays.copyOfRange(value, key[0], key[1]);
            try {
                if (type.equals("hotp")) {
                    addHidden(label("otp"), "", own(value.clone()));
                    hotpWarning();
                    return null;
                }
                String algorithm = text(value, parameters.get("otphashmode")).toUpperCase(Locale.ROOT);
                String size = text(value, parameters.get("size"));
                String step = text(value, parameters.get("step"));
                return uri(secret, algorithm.isEmpty() ? "SHA1" : algorithm.matches("SHA(1|256|512)") ? algorithm
                        : "UNKNOWN", size.matches("[0-9]{1,2}") ? size : "", step.matches("[0-9]{1,4}") ? step : "",
                        false);
            } finally {
                Arrays.fill(secret, '\0');
            }
        }

        private static String text(char[] value, int[] range) {
            return range == null ? "" : new String(value, range[0], range[1] - range[0]).strip();
        }

        /** {@code otpauth://totp/?secret=…} with the parameters given; the key is copied and not modified. */
        private static char[] uri(char[] base32, String algorithm, String digits, String period, boolean steam) {
            String tail = "&algorithm=" + algorithm + (digits.isEmpty() ? "" : "&digits=" + digits)
                    + (period.isEmpty() ? "" : "&period=" + period) + (steam ? "&encoder=steam" : "");
            char[] head = "otpauth://totp/?secret=".toCharArray();
            char[] uri = new char[head.length + base32.length + tail.length()];
            System.arraycopy(head, 0, uri, 0, head.length);
            for (int i = 0; i < base32.length; i++) {
                char c = base32[i];
                uri[head.length + i] = c == '&' || c == '#' || c == '?' ? '!' : c; // never a parameter of its own
            }
            tail.getChars(0, tail.length(), uri, head.length + base32.length);
            return uri;
        }

        /**
         * The key of {@code TimeOtp-Secret*} or {@code HmacOtp-Secret*} as base32 characters: of {@code -Secret} (its
         * UTF-8), {@code -Secret-Hex}, {@code -Secret-Base32} or {@code -Secret-Base64}; null if there is none.
         */
        private static char[] secretOf(Map<String, char[]> values, String prefix) {
            char[] base32 = values.get(prefix + "-Base32");
            if (base32 != null && !isBlank(base32)) {
                return base32.clone();
            }
            byte[] key = null;
            try {
                char[] text = values.get(prefix);
                char[] hex = values.get(prefix + "-Hex");
                char[] b64 = values.get(prefix + "-Base64");
                if (text != null && text.length > 0) {
                    key = Utf8.encode(text);
                } else if (hex != null && !isBlank(hex)) {
                    key = hexKey(hex);
                } else if (b64 != null && !isBlank(b64)) {
                    key = base64Key(b64);
                }
                return key == null ? null : base32(key);
            } finally {
                if (key != null) {
                    Arrays.fill(key, (byte) 0);
                }
            }
        }

        private static boolean hasSecret(Map<String, char[]> values, String prefix) {
            for (String suffix : new String[]{"", "-Hex", "-Base32", "-Base64"}) {
                char[] value = values.get(prefix + suffix);
                if (value != null && !isBlank(value)) {
                    return true;
                }
            }
            return false;
        }

        private void hotp(Map<String, char[]> values) {
            for (Map.Entry<String, char[]> value : values.entrySet()) {
                if (isBlank(value.getValue())) {
                    continue;
                }
                if (value.getKey().equals("HmacOtp-Counter")) {
                    text(value.getKey(), "", new String(value.getValue()));
                } else {
                    addHidden(label(value.getKey()), "", value.getValue());
                }
            }
            hotpWarning();
        }

        private void hotpWarning() {
            if (lost.add(HOTP)) {
                warn(Code.ITEM_HOTP, "a counter-based one-time code (HOTP) imported as hidden fields: Hatchlock"
                        + " computes time-based codes only");
            }
        }

        private static boolean isHotpUri(char[] value) {
            return startsWithIgnoreCase(value, "otpauth://hotp");
        }

        // ---- previous passwords

        /** The five newest previous passwords that differ from the current one and from each other. */
        private List<char[]> history(char[] current, boolean login) {
            if (draft.history.isEmpty()) {
                return List.of();
            }
            lost.add(HISTORY);
            List<Old> versions = new ArrayList<>(draft.history);
            versions.sort((a, b) -> Long.compare(b.modified(), a.modified())); // newest first; stable
            List<char[]> distinct = new ArrayList<>();
            for (Old version : versions) {
                char[] previous = version.password();
                if (previous == null || previous.length == 0 || current != null && Arrays.equals(previous, current)) {
                    continue;
                }
                boolean seen = false;
                for (char[] other : distinct) {
                    seen |= Arrays.equals(other, previous);
                }
                if (!seen) {
                    distinct.add(previous);
                }
            }
            if (distinct.isEmpty()) {
                return List.of();
            }
            if (!login) {
                warn(Code.ITEM_HISTORY_NOT_LOGIN, distinct.size() + " previous password(s) not imported (only a login"
                        + " keeps them)", Map.of("count", distinct.size()));
                lost.add(BitwardenJson.HISTORY_NOT_LOGIN);
                return List.of();
            }
            int max = app.hatchlock.vault.Entry.MAX_HISTORY;
            if (distinct.size() > max) {
                warn(Code.ITEM_HISTORY_BEYOND, "previous passwords beyond the newest " + max + " not imported",
                        Map.of("max", max));
                lost.add(BitwardenJson.OLD_HISTORY);
            }
            return new ArrayList<>(distinct.subList(0, Math.min(max, distinct.size())));
        }

        // ---- attachments

        private void attachment(String name, String ref) {
            List<KdbxFile.Binary> binaries = file.file.binaries();
            int at = ref != null && ref.strip().matches("[0-9]{1,4}") ? Integer.parseInt(ref.strip()) : -1;
            if (at < 0 || at >= binaries.size()) {
                leftOut("missing", "an attachment missing from the database not imported",
                        OnePasswordJson.ATTACHMENT_MISSING);
                return;
            }
            KdbxFile.Binary binary = binaries.get(at);
            if (taken == ImportItem.MAX_ATTACHMENTS) {
                leftOut("beyond", "an attachment beyond the " + ImportItem.MAX_ATTACHMENTS + " an entry may have not"
                        + " imported", OnePasswordJson.ATTACHMENT_BEYOND);
                return;
            }
            if (binary.size() > ImportItem.MAX_ATTACHMENT_BYTES || "tooLarge".equals(binary.leftOut())) {
                leftOut("tooLarge", "an attachment larger than 1 MiB not imported", OnePasswordJson.ATTACHMENT_TOO_LARGE);
                return;
            }
            if (binary.leftOut() != null || file.attachmentBytes + binary.size() > file.attachmentRoom) {
                leftOut("vaultFull", "an attachment beyond the 32 MiB a vault may hold not imported",
                        OnePasswordJson.ATTACHMENT_VAULT_FULL);
                return;
            }
            taken++;
            takenBytes += binary.size();
            file.attachmentBytes += binary.size();
            if (binary.content() == null) {
                return; // a preview: counted, nothing kept
            }
            HeapCheck.require(binary.size());
            String unique = uniqueName(ImportItem.attachmentName(name.isBlank() ? "attachment" : name.strip()));
            byte[] content = binary.content().clone();
            attachments.add(new ImportItem.Attachment(unique, content));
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
                if (number.length() + extension.length() > 254) {
                    extension = "";
                }
                String stem = extension.isEmpty() ? name : name.substring(0, dot);
                int room = Math.max(1, 255 - number.length() - extension.length());
                unique = ImportItem.attachmentName(BitwardenJson.truncate(stem, room).strip() + number + extension);
            }
            return unique;
        }

        private String expiry(long seconds) {
            if (seconds < -62_135_596_800L || seconds > 253_402_300_799L) {
                return null; // no time, or one KeePass never writes
            }
            String day = Instant.ofEpochSecond(seconds).atZone(ZoneOffset.UTC).toLocalDate().toString();
            return BitwardenJson.validDate(day) ? day : null;
        }
    }

    // ------------------------------------------------------------------ the guard in front of the parser

    /**
     * Checks the bytes of the XML before StAX sees them, so that no single token can make the parser's buffers grow:
     * a tag with its attributes is at most {@link #MAX_TAG_BYTES}, a text between tags at most
     * {@link #MAX_TEXT_BYTES}; comments, CDATA sections, processing instructions and document types are refused
     * (KeePass and KeePassXC write none), except the XML declaration at the very start. Quotes are followed inside a
     * tag, so a {@code >} in an attribute value does not end it.
     */
    static final class Guard extends InputStream {
        private static final int TEXT = 0;
        private static final int OPEN = 1;
        private static final int TAG = 2;
        private static final int DECLARATION = 3;
        private static final int BANG = 4;

        private final InputStream in;
        private int state = TEXT;
        private int quote;
        private int length;
        private long position;
        private boolean declarationAllowed = true;
        private int previous;
        private final StringBuilder declaration = new StringBuilder();

        Guard(InputStream in) {
            this.in = in;
        }

        @Override
        public int read() throws java.io.IOException {
            int b = in.read();
            if (b >= 0) {
                check(b);
            }
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws java.io.IOException {
            int n = in.read(b, off, len);
            for (int i = 0; i < n; i++) {
                check(b[off + i] & 0xFF);
            }
            return n;
        }

        private void check(int b) {
            position++;
            // UTF-8 only (KeePass writes nothing else): in UTF-16 or ISO-2022-JP the byte checks below would not see
            // the characters, so NUL, ESC and the bytes of another byte order mark refuse the file
            if (b == 0x00 || b == 0x1B || b == 0xFE || b == 0xFF) {
                throw KdbxFile.invalid("xml", "The content of the KeePass database is not UTF-8");
            }
            switch (state) {
                case TEXT -> {
                    if (b == '<') {
                        state = OPEN;
                        length = 1;
                    } else if (++length > MAX_TEXT_BYTES) {
                        throw limit("text", MAX_TEXT_BYTES);
                    } else if (position > 3 || b != 0xEF && b != 0xBB && b != 0xBF) {
                        declarationAllowed = false; // only a byte order mark may come before the declaration
                    }
                }
                case OPEN -> {
                    if (b == '!') {
                        state = BANG;
                    } else if (b == '?') {
                        if (!declarationAllowed) {
                            throw KdbxFile.invalid("xml", "The KeePass database holds a processing instruction, which"
                                    + " KeePass never writes");
                        }
                        state = DECLARATION;
                        length = 2;
                    } else {
                        state = TAG;
                        length = 2;
                        quote = 0;
                        tag(b);
                    }
                    declarationAllowed = false;
                }
                case BANG -> {
                    if (b == 'D' || b == 'd') {
                        throw KdbxFile.invalid("dtd", "The KeePass database holds a document type, which Hatchlock"
                                + " refuses");
                    }
                    throw KdbxFile.invalid("xml", "The KeePass database holds a comment or CDATA section, which KeePass"
                            + " never writes");
                }
                case DECLARATION -> {
                    if (++length > MAX_DECLARATION_BYTES) {
                        throw limit("tag", MAX_DECLARATION_BYTES);
                    }
                    declaration.append((char) b);
                    if (b == '>' && previous == '?') {
                        requireUtf8(declaration.toString());
                        state = TEXT;
                        length = 0;
                    }
                }
                default -> {
                    if (++length > MAX_TAG_BYTES) {
                        throw limit("tag", MAX_TAG_BYTES);
                    }
                    tag(b);
                }
            }
            previous = b;
        }

        /** The XML declaration names no encoding, or UTF-8. */
        private static void requireUtf8(String declaration) {
            java.util.regex.Matcher encoding = java.util.regex.Pattern
                    .compile("encoding\\s*=\\s*[\"']([^\"']*)[\"']").matcher(declaration);
            if (encoding.find() && !encoding.group(1).strip().equalsIgnoreCase("UTF-8")
                    && !encoding.group(1).strip().equalsIgnoreCase("UTF8")) {
                throw KdbxFile.invalid("xml", "The content of the KeePass database is not UTF-8");
            }
            if (!encoding.find(0) && declaration.contains("encoding")) {
                throw KdbxFile.invalid("xml", "The XML declaration of the KeePass database is malformed");
            }
        }

        private void tag(int b) {
            if (quote != 0) {
                if (b == quote) {
                    quote = 0;
                }
            } else if (b == '"' || b == '\'') {
                quote = b;
            } else if (b == '>') {
                state = TEXT;
                length = 0;
            }
        }

        @Override
        public void close() throws java.io.IOException {
            in.close();
        }
    }

    // ------------------------------------------------------------------ helpers

    /**
     * A time of the file ({@code text} from {@code from} to {@code to}) in Unix seconds: KDBX 4 writes Base64 of the
     * seconds since 0001-01-01 (little-endian int64), an XML export ISO 8601 with {@code Z} or an offset;
     * {@link Long#MIN_VALUE} if it is neither. Without an exception or a string for text that is no time: a file may
     * hold a million of them.
     */
    static long seconds(char[] text, int from, int to) {
        if (to - from == 12 && text[to - 1] == '=') {
            long value = 0;
            int buffer = 0;
            int bits = 0;
            int shift = 0;
            for (int i = from; i < to - 1; i++) {
                int digit = text[i] < 128 ? BASE64[text[i]] : -1;
                if (digit < 0) {
                    return Long.MIN_VALUE;
                }
                buffer = buffer << 6 | digit;
                bits += 6;
                if (bits >= 8) {
                    bits -= 8;
                    value |= (buffer >> bits & 0xFFL) << shift;
                    shift += 8;
                }
            }
            return value - 62_135_596_800L;
        }
        if (to - from < 20 || text[from + 4] != '-' || text[from + 7] != '-' || (text[from + 10] | 0x20) != 't'
                || text[from + 13] != ':' || text[from + 16] != ':') {
            return Long.MIN_VALUE;
        }
        int year = digits(text, from, 4);
        int month = digits(text, from + 5, 2);
        int day = digits(text, from + 8, 2);
        int hour = digits(text, from + 11, 2);
        int minute = digits(text, from + 14, 2);
        int second = digits(text, from + 17, 2);
        if (year < 0 || month < 1 || month > 12 || day < 1
                || day > java.time.Month.of(month).length(java.time.Year.isLeap(year))
                || hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
            return Long.MIN_VALUE;
        }
        int at = from + 19;
        if (text[at] == '.') {
            int start = ++at;
            while (at < to && text[at] >= '0' && text[at] <= '9') {
                at++;
            }
            if (at == start || at == to) {
                return Long.MIN_VALUE;
            }
        }
        long offset = 0;
        if (to - at == 6 && (text[at] == '+' || text[at] == '-') && text[at + 3] == ':') {
            int hours = digits(text, at + 1, 2);
            int minutes = digits(text, at + 4, 2);
            if (hours < 0 || hours > 18 || minutes < 0 || minutes > 59) {
                return Long.MIN_VALUE;
            }
            offset = (text[at] == '-' ? -60L : 60L) * (hours * 60L + minutes);
        } else if (to - at != 1 || (text[at] | 0x20) != 'z') {
            return Long.MIN_VALUE;
        }
        return java.time.LocalDate.of(year, month, day).toEpochDay() * 86_400 + hour * 3600L + minute * 60L + second
                - offset;
    }

    /** The number of {@code count} decimal digits at {@code at}, or -1 if one is no digit. */
    private static int digits(char[] text, int at, int count) {
        int value = 0;
        for (int i = at; i < at + count; i++) {
            if (text[i] < '0' || text[i] > '9') {
                return -1;
            }
            value = value * 10 + text[i] - '0';
        }
        return value;
    }

    private static final byte[] BASE64 = new byte[128];

    static {
        Arrays.fill(BASE64, (byte) -1);
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (int i = 0; i < alphabet.length(); i++) {
            BASE64[alphabet.charAt(i)] = (byte) i;
        }
    }

    /** Base64 characters (checked, no white space, a multiple of 4) into an owned array. */
    static byte[] base64(char[] chars, int length) {
        int pad = length > 0 && chars[length - 1] == '=' ? length > 1 && chars[length - 2] == '=' ? 2 : 1 : 0;
        byte[] out = new byte[length / 4 * 3 - pad];
        int o = 0;
        for (int i = 0; i < length; i += 4) {
            int a = BASE64[chars[i]];
            int b = BASE64[chars[i + 1]];
            int c = chars[i + 2] == '=' ? 0 : BASE64[chars[i + 2]];
            int d = chars[i + 3] == '=' ? 0 : BASE64[chars[i + 3]];
            int n = a << 18 | b << 12 | c << 6 | d;
            if (a < 0 || b < 0 || c < 0 || d < 0) {
                Arrays.fill(out, (byte) 0);
                throw badProtectedValue();
            }
            if (o < out.length) {
                out[o++] = (byte) (n >> 16);
            }
            if (o < out.length) {
                out[o++] = (byte) (n >> 8);
            }
            if (o < out.length) {
                out[o++] = (byte) n;
            }
        }
        return out;
    }

    private static byte[] base64Key(char[] chars) {
        char[] compact = new char[chars.length];
        int n = 0;
        try {
            for (char c : chars) {
                if (!Character.isWhitespace(c)) {
                    if (c > 0x7F || c != '=' && BASE64[c] < 0) {
                        return null;
                    }
                    compact[n++] = c;
                }
            }
            if (n % 4 != 0) {
                return null;
            }
            try {
                return base64(compact, n);
            } catch (InvalidInputException e) {
                return null;
            }
        } finally {
            Arrays.fill(compact, '\0');
        }
    }

    private static byte[] hexKey(char[] chars) {
        byte[] ascii = new byte[chars.length];
        int n = 0;
        try {
            for (char c : chars) {
                if (!Character.isWhitespace(c)) {
                    ascii[n++] = (byte) (c > 0x7F ? '?' : c);
                }
            }
            return KeePassKey.hex(ascii, 0, n);
        } finally {
            Arrays.fill(ascii, (byte) 0);
        }
    }

    /**
     * Strict UTF-8 into an owned array of the exact length, without a decoder object or a copy (one pass to check and
     * count, one to decode): overlong forms, surrogates, code points above U+10FFFF and truncated sequences refuse
     * the file.
     */
    static char[] utf8(byte[] bytes) {
        int chars = 0;
        for (int i = 0; i < bytes.length; ) {
            int n = sequence(bytes, i);
            chars += n == 4 ? 2 : 1;
            i += n;
        }
        char[] out = new char[chars];
        int o = 0;
        for (int i = 0; i < bytes.length; ) {
            int b = bytes[i] & 0xFF;
            int n = sequence(bytes, i);
            int c = switch (n) {
                case 1 -> b;
                case 2 -> (b & 0x1F) << 6 | bytes[i + 1] & 0x3F;
                case 3 -> (b & 0x0F) << 12 | (bytes[i + 1] & 0x3F) << 6 | bytes[i + 2] & 0x3F;
                default -> (b & 0x07) << 18 | (bytes[i + 1] & 0x3F) << 12 | (bytes[i + 2] & 0x3F) << 6
                        | bytes[i + 3] & 0x3F;
            };
            if (n == 4) {
                out[o++] = Character.highSurrogate(c);
                out[o++] = Character.lowSurrogate(c);
            } else {
                out[o++] = (char) c;
            }
            i += n;
        }
        return out;
    }

    /** The length of the valid UTF-8 sequence at {@code i}. */
    private static int sequence(byte[] bytes, int i) {
        int b = bytes[i] & 0xFF;
        int n = b < 0x80 ? 1 : b >= 0xC2 && b <= 0xDF ? 2 : b >= 0xE0 && b <= 0xEF ? 3 : b >= 0xF0 && b <= 0xF4 ? 4 : 0;
        if (n == 0 || i + n > bytes.length) {
            throw badProtectedValue();
        }
        for (int k = 1; k < n; k++) {
            if ((bytes[i + k] & 0xC0) != 0x80) {
                throw badProtectedValue();
            }
        }
        if (n == 3) {
            int second = bytes[i + 1] & 0xFF;
            if (b == 0xE0 && second < 0xA0 || b == 0xED && second > 0x9F) {
                throw badProtectedValue(); // overlong, or a surrogate
            }
        } else if (n == 4) {
            int second = bytes[i + 1] & 0xFF;
            if (b == 0xF0 && second < 0x90 || b == 0xF4 && second > 0x8F) {
                throw badProtectedValue(); // overlong, or above U+10FFFF
            }
        }
        return n;
    }

    private static InvalidInputException badProtectedValue() {
        return KdbxFile.invalid("protectedValue", "A protected value of the KeePass database is malformed");
    }

    /** RFC 4648 base32 without padding. */
    static char[] base32(byte[] key) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        char[] out = new char[(key.length * 8 + 4) / 5];
        int buffer = 0;
        int bits = 0;
        int o = 0;
        for (byte b : key) {
            buffer = buffer << 8 | (b & 0xFF);
            bits += 8;
            while (bits >= 5) {
                out[o++] = alphabet.charAt(buffer >> (bits - 5) & 31);
                bits -= 5;
            }
        }
        if (bits > 0) {
            out[o++] = alphabet.charAt(buffer << (5 - bits) & 31);
        }
        return out;
    }

    /** Whether a value contains a KeePass reference or placeholder ({@code {REF:…}}, {@code {USERNAME}} …). */
    static boolean hasPlaceholder(char[] value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length; i++) {
            if (value[i] != '{') {
                continue;
            }
            for (String start : PLACEHOLDERS_START) {
                if (regionMatches(value, i + 1, start)) {
                    return true;
                }
            }
        }
        return false;
    }

    static boolean hasPlaceholder(String value) {
        return value != null && value.indexOf('{') >= 0 && hasPlaceholder(value.toCharArray());
    }

    /** The parameter names of KeeOtp's {@code otp} value, in lower case. */
    private static final String[] KEE_OTP_NAMES = {"key", "type", "size", "step", "otphashmode", "counter"};

    private static boolean regionMatchesLower(char[] value, int at, String name) {
        for (int i = 0; i < name.length(); i++) {
            if (Character.toLowerCase(value[at + i]) != name.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    private static boolean regionMatches(char[] value, int at, String start) {
        if (value.length - at < start.length()) {
            return false;
        }
        for (int i = 0; i < start.length(); i++) {
            if (Character.toUpperCase(value[at + i]) != start.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    private static boolean startsWithIgnoreCase(char[] value, String prefix) {
        int from = 0;
        while (from < value.length && Character.isWhitespace(value[from])) {
            from++;
        }
        if (value.length - from < prefix.length()) {
            return false;
        }
        for (int i = 0; i < prefix.length(); i++) {
            if (Character.toLowerCase(value[from + i]) != prefix.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isBlank(char[] chars) {
        for (char c : chars) {
            if (!Character.isWhitespace(c)) {
                return false;
            }
        }
        return true;
    }

    private static char[] nonEmpty(char[] chars) {
        return chars == null || chars.length == 0 ? null : chars;
    }

    private static String plain(char[] chars) {
        return chars == null ? "" : new String(chars).strip();
    }

    private static String number(char[] chars) {
        String text = plain(chars);
        return text.matches("[0-9]{1,4}") ? text : "";
    }
}
