package app.hatchlock.importer;

import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import app.hatchlock.password.Password;
import app.hatchlock.token.TokenCodec;
import app.hatchlock.vault.AttachmentDamagedException;
import app.hatchlock.vault.AttachmentInfo;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.EntryExport;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.VaultCorruptedException;
import app.hatchlock.vault.VaultService;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import app.hatchlock.vault.ImportItem;

import java.io.IOException;
import java.io.OutputStream;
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
 * 2 (secure note). An entry of a kind of a later version → type 1 if it has a password or a username (so that
 * neither is lost: Bitwarden's secure note has no place for them), else type 2. Every other field is a Bitwarden
 * custom field: text and dates as text (type 0), hidden values and further one-time codes as hidden (type 1). A
 * field of a kind of a later version is not exported (neither its value nor its secret records: only that version
 * knows what they hold); it is named in the warnings ({@code EXPORT_FIELD_OF_NEWER_VERSION}). The first tag is the
 * item's folder.
 * <p>
 * Custom fields of this app (read by {@link BitwardenJson}, ignored or shown as text by others):
 * {@code hatchlock-token} (the token of a generated entry, as in the CSV export), {@code hatchlock-tags}
 * (every tag, comma separated: tags have no comma), {@code hatchlock-expires}, {@code hatchlock-kind},
 * {@code hatchlock-urls} (websites of an entry that is not a login, one per line) and {@code hatchlock-fields}
 * (a JSON array with the kind, label and role of every field in order and where its value is: so the entry
 * comes back exactly, also where Bitwarden has no field kind for it).
 * <p>
 * <b>Attachments</b> ({@code withAttachments}: the encrypted exports only) follow the items in a top-level member of
 * this app, {@value #ATTACHMENTS_KEY}: one object per attachment, in the order of the entries and of their
 * attachments, {@code {"item": <the id of its item>, "name": …, "size": <bytes>, "sha512": <128 lower-case hex
 * digits of the content>, "data": <the content in base64 with padding (RFC 4648, section 4), no line breaks>}}.
 * Bitwarden reads only {@code folders} and {@code items} and ignores the member, so the Bitwarden part of the file
 * stays as it was; without attachments the member is absent and the file is byte for byte the one of earlier
 * versions. The plain export never has it: files on disk in plain text are not where attachments belong.
 * <p>
 * Not exported, as in the CSV export: entries in the trash, and values the vault cannot open (a damaged secret
 * record or attachment), which are named in {@code skipped}. Re-prompt entries need the export's re-entry first.
 * Passwords, hidden values and attachments never become Strings: the JSON is built in a {@code byte[]} that the
 * caller wipes, and every intermediate buffer is wiped.
 */
public final class BitwardenJsonExport {

    static final String URLS_FIELD = BitwardenJson.URLS_FIELD;
    /** The top-level member with the attachments (see the class description). */
    public static final String ATTACHMENTS_KEY = "hatchlock-attachments";
    /**
     * Heap a streamed export allocates per byte of attachment, measured (ImportMemoryTest: the sealed chunk records
     * SQLite hands out, one array per chunk; the content, its base64 and the age chunks go through reused buffers)
     * with a margin; the heap check before an export with attachments asks for this much room and
     * {@link #EXPORT_BUFFER_BYTES}.
     */
    static final int EXPORT_BYTES_PER_ATTACHMENT_BYTE = 2;
    /** The buffers of a streamed export with attachments: one attachment, its base64 piece, the metadata, age. */
    static final long EXPORT_BUFFER_BYTES = 4L * 1024 * 1024;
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
        return build(vault, entries, skipped, warnings, false);
    }

    /**
     * {@link #build(VaultService, List, List, List)}, with {@code withAttachments} also the attachments of the entries
     * ({@value #ATTACHMENTS_KEY}), in one array: for tests and small callers. The exports themselves stream
     * ({@link #stream}). An attachment the vault cannot open is left out and named in {@code skipped}
     * ({@code "<title>: attachment <name>"}).
     */
    public static byte[] build(VaultService vault, List<Entry> entries, List<String> skipped, List<Notice> warnings,
                               boolean withAttachments) {
        try (Streamed streamed = stream(vault, entries, skipped, warnings, withAttachments);
             JsonBuffer out = new JsonBuffer()) {
            out.reserve((int) Math.min(streamed.length(), Integer.MAX_VALUE - 1024L));
            try {
                streamed.writeTo(out.stream(), true, skipped);
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e); // never: the buffer does not fail
            }
            return out.toByteArray();
        }
    }

    /**
     * The complete export, ready to be streamed ({@link Streamed#writeTo}): the entries are built now, in a wiping
     * buffer (they are at most 16 MiB for an import, usually kilobytes, and their warnings and skipped values must be
     * known before an HTTP response starts), the attachments ({@code withAttachments}) are only listed: each is read,
     * encoded and written when the stream gets to it, through one buffer of at most 1 MiB. The length of the file is
     * known now ({@link Streamed#length()}), so an HTTP response can declare it.
     *
     * @throws app.hatchlock.vault.HeapCheck.Refused if the app has too little memory for the attachments right now;
     *                                               nothing was read
     */
    public static Streamed stream(VaultService vault, List<Entry> entries, List<String> skipped, List<Notice> warnings,
                                  boolean withAttachments) {
        List<Attached> attached = withAttachments ? attachedTo(vault, entries) : List.of();
        JsonBuffer out = new JsonBuffer();
        boolean done = false;
        try {
            entriesPart(out, vault, entries, skipped, warnings);
            long section = sectionLength(attached);
            if (out.length() + 2 > BitwardenJson.MAX_OWN_EXPORT_BYTES) {
                warnings.add(tooLargeToImport(out.length() + 2, BitwardenJson.MAX_OWN_EXPORT_BYTES));
            } else if (section > BitwardenJson.MAX_ATTACHMENTS_SECTION_BYTES) {
                warnings.add(tooLargeToImport(out.length() + section + 2, BitwardenJson.MAX_OWN_EXPORT_FILE_BYTES));
            }
            done = true;
            return new Streamed(vault, out, attached, section);
        } finally {
            if (!done) {
                out.close();
            }
        }
    }

    /**
     * A complete export whose entries are built and whose attachments are read while it is written. {@link #close()}
     * wipes the entries.
     */
    public static final class Streamed implements AutoCloseable {
        private final VaultService vault;
        private final JsonBuffer entries;
        private final List<Attached> attached;
        private final long section;

        private Streamed(VaultService vault, JsonBuffer entries, List<Attached> attached, long section) {
            this.vault = vault;
            this.entries = entries;
            this.attached = attached;
            this.section = section;
        }

        /** Bytes of the file, if every attachment opens. */
        public long length() {
            return entries.length() + section + 2;
        }

        /**
         * Writes the file. Each attachment is read into one reused buffer (checked by the vault: chunks and digest),
         * its SHA-512 and base64 written, and the buffer wiped. An attachment that does not open is left out and named
         * in {@code skipped} with {@code skipDamaged} (the file is then shorter than {@link #length()}); without it
         * the write stops with {@link AttachmentDamagedException} (a response whose length is declared cannot leave
         * it out).
         */
        public void writeTo(OutputStream out, boolean skipDamaged, List<String> skipped) throws IOException {
            entries.writeTo(out);
            int largest = 0;
            for (Attached a : attached) {
                largest = (int) Math.max(largest, Math.min(a.info().size(), ImportItem.MAX_ATTACHMENT_BYTES));
            }
            byte[] content = new byte[largest];
            byte[] encoded = new byte[BASE64_CHUNK / 3 * 4];
            boolean first = true;
            try (JsonBuffer meta = new JsonBuffer()) {
                for (Attached a : attached) {
                    int length;
                    try {
                        length = vault.attachmentInto(a.entry().id(), a.info().id(), content);
                    } catch (AttachmentDamagedException | VaultCorruptedException | IllegalArgumentException e) {
                        if (!skipDamaged || vault.state() != VaultService.State.UNLOCKED) {
                            throw e instanceof IllegalArgumentException
                                    ? new AttachmentDamagedException(a.info().name(), e) : e;
                        }
                        skipped.add(a.entry().draft().site() + ": attachment " + a.info().name());
                        continue;
                    }
                    meta.clear();
                    meta.ascii(first ? HEADER : ",\n");
                    first = false;
                    metadata(meta, a, length);
                    meta.hex(sha512(content, length));
                    meta.ascii("\",\"data\":\"");
                    meta.writeTo(out);
                    for (int from = 0; from < length; from += BASE64_CHUNK) {
                        int n = base64(content, from, Math.min(BASE64_CHUNK, length - from), encoded);
                        out.write(encoded, 0, n);
                    }
                    out.write(QUOTE_BRACE);
                    Arrays.fill(content, 0, length, (byte) 0);
                }
            } finally {
                Arrays.fill(content, (byte) 0);
                Arrays.fill(encoded, (byte) 0);
            }
            if (!first) {
                out.write(CLOSE_ARRAY);
            }
            out.write(CLOSE_FILE);
        }

        @Override
        public void close() {
            entries.close();
        }
    }

    private static final byte[] QUOTE_BRACE = {'"', '}'};
    private static final byte[] CLOSE_ARRAY = {'\n', ']'};
    private static final byte[] CLOSE_FILE = {'}', '\n'};
    /** Bytes of content encoded at a time (a multiple of 3: only the last piece has padding). */
    private static final int BASE64_CHUNK = 48 * 1024;

    private static Notice tooLargeToImport(long size, int max) {
        return Notice.of(Code.EXPORT_TOO_LARGE_TO_IMPORT, "The export has " + (size >> 20)
                + " MiB, more than Hatchlock imports (" + (max >> 20) + " MiB): it cannot"
                + " be imported into Hatchlock as one file. Keep a backup of the vault file to restore it.",
                Map.of("size", (int) (size >> 20), "max", max >> 20));
    }

    /** The file up to the end of {@code items}: {@code {"encrypted":false,"folders":[…],"items":[…\n]}. */
    private static void entriesPart(JsonBuffer out, VaultService vault, List<Entry> entries, List<String> skipped,
                                    List<Notice> warnings) {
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
                ExportWarnings.newerFields(entry, export, warnings);
                item(out, vault, entry, details.get(i), export, folders, skipped, warnings);
            }
        }
        out.ascii("\n]");
    }

    // ---- attachments

    /** An attachment to export, with its entry. */
    private record Attached(Entry entry, AttachmentInfo info) {
    }

    /**
     * The attachments of the entries, in their order, after the heap check for what exporting them costs (the chunk
     * records SQLite hands out, about their size, and the buffers): nothing of them is read yet.
     */
    private static List<Attached> attachedTo(VaultService vault, List<Entry> entries) {
        List<Attached> attached = new ArrayList<>();
        long bytes = 0;
        for (Entry entry : entries) {
            for (AttachmentInfo info : vault.attachments(entry.id())) {
                attached.add(new Attached(entry, info));
                bytes += info.size();
            }
        }
        if (bytes > 0) {
            HeapCheck.require((bytes * EXPORT_BYTES_PER_ATTACHMENT_BYTE + EXPORT_BUFFER_BYTES) / HeapCheck.COST_FACTOR);
        }
        return attached;
    }

    /** Bytes of {@code ,"hatchlock-attachments":[…]} if every attachment opens; 0 without attachments. */
    private static long sectionLength(List<Attached> attached) {
        if (attached.isEmpty()) {
            return 0;
        }
        long length = HEADER.length() + CLOSE_ARRAY.length;
        try (JsonBuffer meta = new JsonBuffer(1024)) {
            for (int i = 0; i < attached.size(); i++) {
                meta.clear();
                metadata(meta, attached.get(i), attached.get(i).info().size());
                length += (i == 0 ? 0 : 2) + meta.length() + base64Length(attached.get(i).info().size())
                        + QUOTE_BRACE.length;
            }
        }
        return length;
    }

    private static final String HEADER = ",\"" + ATTACHMENTS_KEY + "\":[\n";

    /**
     * The start of an attachment, up to its digest: {@code {"item":…,"name":…,"size":…,"sha512":"}; a counting buffer
     * also counts the 128 digits of the digest and {@code ","data":"}.
     */
    private static void metadata(JsonBuffer out, Attached a, long size) {
        out.ascii("{\"item\":");
        out.string(a.entry().id().toString());
        out.ascii(",\"name\":");
        out.string(a.info().name());
        out.ascii(",\"size\":" + size + ",\"sha512\":\"");
        if (out.counting) {
            out.length += 128 + "\",\"data\":\"".length();
        }
    }

    /** Characters of the base64 of {@code bytes} bytes, with padding. */
    static long base64Length(long bytes) {
        return (bytes + 2) / 3 * 4;
    }

    /** {@code content[from, from + length)} in base64 into {@code out} (padding only for a piece not a multiple of 3); its length. */
    static int base64(byte[] content, int from, int length, byte[] out) {
        int o = 0;
        int i = from;
        int end = from + length;
        for (; i + 3 <= end; i += 3) {
            int n = (content[i] & 0xff) << 16 | (content[i + 1] & 0xff) << 8 | (content[i + 2] & 0xff);
            out[o++] = (byte) JsonBuffer.BASE64[n >>> 18];
            out[o++] = (byte) JsonBuffer.BASE64[n >>> 12 & 0x3f];
            out[o++] = (byte) JsonBuffer.BASE64[n >>> 6 & 0x3f];
            out[o++] = (byte) JsonBuffer.BASE64[n & 0x3f];
        }
        int left = end - i;
        if (left > 0) {
            int n = (content[i] & 0xff) << 16 | (left == 2 ? (content[i + 1] & 0xff) << 8 : 0);
            out[o++] = (byte) JsonBuffer.BASE64[n >>> 18];
            out[o++] = (byte) JsonBuffer.BASE64[n >>> 12 & 0x3f];
            out[o++] = (byte) (left == 2 ? JsonBuffer.BASE64[n >>> 6 & 0x3f] : '=');
            out[o++] = (byte) '=';
        }
        return o;
    }

    static byte[] sha512(byte[] content, int length) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-512");
            digest.update(content, 0, length);
            return digest.digest();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] sha512(byte[] content) {
        try {
            return java.security.MessageDigest.getInstance("SHA-512").digest(content);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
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
            case EntryContent.NOTE, EntryContent.OTHER -> 2; // a secure note
            // a kind of a later version: a login if it has a password or a username (a secure note has no place for
            // them), else a secure note
            default -> export.hasPassword() || !d.username().isEmpty() ? 1 : 2;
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
        private static final char[] HEX = "0123456789abcdef".toCharArray();
        static final char[] BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();
        private byte[] bytes;
        private int length;
        /** Set once {@link #toByteArray()} gave out the buffer itself: the caller wipes it. */
        private boolean handedOver;
        /** Only counts what the size of the metadata of an attachment would be ({@link #metadata}). */
        private final boolean counting;

        JsonBuffer() {
            this.bytes = new byte[8192];
            this.counting = false;
        }

        /** A buffer that only counts: what {@link #metadata} writes into it is measured, then {@link #clear}ed. */
        private JsonBuffer(int capacity) {
            this.bytes = new byte[capacity];
            this.counting = true;
        }

        void clear() {
            Arrays.fill(bytes, 0, Math.min(length, bytes.length), (byte) 0);
            length = 0;
        }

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

        /** {@code bytes} as lower-case hex digits (not quoted). */
        void hex(byte[] bytes) {
            for (byte b : bytes) {
                put((byte) HEX[(b >> 4) & 0xf]);
                put((byte) HEX[b & 0xf]);
            }
        }

        /** {@code content} in base64 with padding (RFC 4648, section 4), not quoted; no copy of it is made. */
        void base64(byte[] content) {
            int i = 0;
            for (; i + 3 <= content.length; i += 3) {
                int n = (content[i] & 0xff) << 16 | (content[i + 1] & 0xff) << 8 | (content[i + 2] & 0xff);
                put((byte) BASE64[n >>> 18]);
                put((byte) BASE64[n >>> 12 & 0x3f]);
                put((byte) BASE64[n >>> 6 & 0x3f]);
                put((byte) BASE64[n & 0x3f]);
            }
            int left = content.length - i;
            if (left > 0) {
                int n = (content[i] & 0xff) << 16 | (left == 2 ? (content[i + 1] & 0xff) << 8 : 0);
                put((byte) BASE64[n >>> 18]);
                put((byte) BASE64[n >>> 12 & 0x3f]);
                put((byte) (left == 2 ? BASE64[n >>> 6 & 0x3f] : '='));
                put((byte) '=');
            }
        }

        int length() {
            return length;
        }

        void writeTo(OutputStream out) throws IOException {
            out.write(bytes, 0, length);
        }

        /** This buffer as a stream (what is written goes in as it is). */
        OutputStream stream() {
            return new OutputStream() {
                @Override
                public void write(int b) {
                    put((byte) b);
                }

                @Override
                public void write(byte[] data, int offset, int count) {
                    if (length + count > bytes.length) {
                        reserve(Math.max(count, bytes.length)); // geometric: never a copy per write
                    }
                    for (int i = 0; i < count; i++) {
                        put(data[offset + i]);
                    }
                }
            };
        }

        /** Makes room for {@code extra} more bytes at once (a large export: one allocation, not a series of doublings). */
        void reserve(int extra) {
            long needed = (long) length + extra;
            if (needed > bytes.length && needed < Integer.MAX_VALUE - 16) {
                byte[] larger = Arrays.copyOf(bytes, (int) needed);
                Arrays.fill(bytes, (byte) 0);
                bytes = larger;
            }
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

        /** The bytes written: the buffer itself if it is exactly full (then {@link #close()} leaves it), else a copy. */
        byte[] toByteArray() {
            if (length == bytes.length) {
                handedOver = true;
                return bytes;
            }
            return Arrays.copyOf(bytes, length);
        }

        @Override
        public void close() {
            if (!handedOver) {
                Arrays.fill(bytes, (byte) 0);
            }
        }
    }

    static String utf8(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }
}
