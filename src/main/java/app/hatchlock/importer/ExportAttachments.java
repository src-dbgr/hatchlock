package app.hatchlock.importer;

import app.hatchlock.importer.NotImported.What;
import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.ImportDuplicates;
import app.hatchlock.vault.ImportItem;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;

import java.io.IOException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads the attachments of this app's complete export, the member {@value BitwardenJsonExport#ATTACHMENTS_KEY} (see
 * {@link BitwardenJsonExport}), after {@link BitwardenJson} has read the items, and gives each to the item of its
 * {@code item} id.
 * <p>
 * <b>Memory.</b> The member never enters the tree of the import ({@link SecretJson} skips it): a second, streaming
 * pass reads the names, sizes and digests of the attachments, and for the content only where its base64 is in the
 * file's bytes. Only an attachment that will be imported is decoded, straight from those bytes into one array of
 * its size, after the heap check for it: the import costs about the decoded size, not the 16 bytes per byte of a
 * tree.
 * <p>
 * <b>Checks, in this order, before anything is kept:</b> the attachment is an object with a string {@code item}, a
 * {@code name} of at most 1 KiB as written, a {@code size}, a {@code sha512} of 128 hex digits and a {@code data}
 * without escapes (base64 needs none); at most 10 per entry; at most 1 MiB; within the room left in the vault
 * (the attachments of the duplicates the import skips are not read and take none); a name the entry does not have
 * yet; then the base64 is decoded strictly (canonical, with padding, exactly the length of {@code size} bytes) and
 * the SHA-512 of the content compared with {@code sha512} in constant time. An attachment that fails is left out
 * and named in the warnings ({@code ITEM_ATTACHMENT_LEFT_OUT}) and in what is not taken over; its item is imported
 * without it. Attachments of an item that is not in the file are named once ({@code ATTACHMENTS_WITHOUT_ITEM}).
 * Within an age file the content cannot have changed (age authenticates every chunk); the digest catches a damaged
 * or edited plain file.
 */
final class ExportAttachments {

    static final What DAMAGED = What.of(Code.LOST_ATTACHMENT_FILES,
            "Attachments whose content does not match its size or SHA-512", Map.of("problem", "damaged"));

    /** Longest name, in bytes of UTF-8: 255 code units are at most 765 bytes. */
    private static final int MAX_NAME_BYTES = 1024;
    /** Longest id of an item that is looked for. */
    private static final int MAX_ID_BYTES = 200;
    private static final int SHA512_HEX = 128;

    private final byte[] json;
    private final long room;
    private final ImportDuplicates duplicates;
    /** id → index in the items of the import (the first item with that id) */
    private final Map<String, Integer> itemById = new HashMap<>();
    /** index in the items → position of the item in the file */
    private final Map<Integer, Integer> positions = new HashMap<>();
    /** the ids of every item of the file, imported or not */
    private final Set<String> seen = new HashSet<>();

    /**
     * @param json       the whole file; not modified
     * @param room       bytes of attachments the vault can still take
     * @param duplicates the entries the import skips as duplicates, or null if it skips none
     */
    ExportAttachments(byte[] json, long room, ImportDuplicates duplicates) {
        this.json = json;
        this.room = Math.max(0, room);
        this.duplicates = duplicates;
    }

    /** An item of the file, by its {@code id} (null if it has none). */
    void seen(String id) {
        if (id != null) {
            seen.add(id);
        }
    }

    /** An item that is imported: its {@code id}, its index among the imported items and its position in the file. */
    void item(String id, int index, int position) {
        if (id != null) {
            itemById.putIfAbsent(id, index);
        }
        positions.put(index, position);
    }

    /** What the file says of one attachment; the content only as where it is. */
    private record Meta(String item, String name, long size, byte[] sha512, TopLevel.Range data, boolean malformed) {
    }

    /**
     * Reads the attachments and replaces each item that gets some by the same item with them
     * ({@link ImportItem#withAttachments}); adds to {@code warnings} and {@code lost} what is left out.
     *
     * @param items the imported items, in file order; changed in place
     * @throws HeapCheck.Refused if the app has too little memory for an attachment; nothing decoded is left unwiped
     */
    void read(List<ImportItem> items, List<Notice> warnings, NotImported.Counter lost) {
        Map<Integer, List<ImportItem.Attachment>> found = new LinkedHashMap<>();
        Map<Integer, Set<String>> names = new HashMap<>();
        Map<Integer, Set<What>> lostOf = new LinkedHashMap<>();
        long bytes = 0;
        int orphans = 0;
        boolean done = false;
        try (JsonParser parser = factory(json.length).createParser(json)) {
            parser.nextToken(); // the root object: TopLevel read it already
            while (parser.nextToken() == JsonToken.FIELD_NAME) {
                String key = parser.currentName();
                parser.nextToken();
                if (!key.equals(BitwardenJsonExport.ATTACHMENTS_KEY)) {
                    parser.skipChildren(); // the items and every string in them: skipped, not buffered
                    continue;
                }
                int count = 0;
                while (parser.nextToken() != JsonToken.END_ARRAY) {
                    if (++count % BitwardenJson.BUDGET_INTERVAL == 0) {
                        HeapCheck.require(0);
                    }
                    Meta meta = meta(parser);
                    Integer index = meta.item() == null ? null : itemById.get(meta.item());
                    if (index == null) {
                        if (meta.item() == null || !seen.contains(meta.item())) {
                            orphans++;
                        } // else: the item itself is left out and named
                        continue;
                    }
                    ImportItem item = items.get(index);
                    if (duplicates != null && duplicates.matches(item.draft())) {
                        continue; // the import skips the entry: its attachments are not read
                    }
                    List<ImportItem.Attachment> list = found.computeIfAbsent(index, k -> new ArrayList<>());
                    String problem = null;
                    if (meta.malformed()) {
                        problem = "damaged";
                    } else if (list.size() == ImportItem.MAX_ATTACHMENTS) {
                        problem = "beyond";
                    } else if (meta.size() > ImportItem.MAX_ATTACHMENT_BYTES) {
                        problem = "tooLarge";
                    } else if (bytes + meta.size() > room) {
                        problem = "vaultFull";
                    } else {
                        String name = ImportItem.attachmentName(meta.name());
                        if (!names.computeIfAbsent(index, k -> new HashSet<>()).add(name)) {
                            problem = "damaged"; // the vault never has two of one name in an entry
                        } else {
                            HeapCheck.require(meta.size());
                            byte[] content = decode(json, meta.data(), meta.size(), meta.sha512());
                            if (content == null) {
                                problem = "damaged";
                            } else {
                                list.add(new ImportItem.Attachment(name, content));
                                bytes += content.length;
                            }
                        }
                    }
                    if (problem != null) {
                        leftOut(warnings, item, positions.getOrDefault(index, index + 1), problem);
                        lostOf.computeIfAbsent(index, k -> new LinkedHashSet<>()).add(what(problem));
                    }
                }
            }
            for (Map.Entry<Integer, List<ImportItem.Attachment>> entry : found.entrySet()) {
                if (entry.getValue().isEmpty()) {
                    continue;
                }
                int index = entry.getKey();
                ImportItem with = items.get(index).withAttachments(entry.getValue());
                try {
                    with.check();
                    items.set(index, with); // the new item owns everything now
                } catch (IllegalArgumentException e) {
                    // only the byte limit of an entry is left to break: its references do not fit
                    entry.getValue().forEach(a -> Arrays.fill(a.content(), (byte) 0));
                    for (int i = 0; i < entry.getValue().size(); i++) {
                        leftOut(warnings, items.get(index), positions.getOrDefault(index, index + 1), "beyond");
                    }
                    lostOf.computeIfAbsent(index, k -> new LinkedHashSet<>()).add(what("beyond"));
                }
            }
            lostOf.values().forEach(lost::addAll);
            if (orphans > 0) {
                warnings.add(Notice.of(Code.ATTACHMENTS_WITHOUT_ITEM, orphans + " attachment(s) of no item in the file"
                        + " not imported", Map.of("count", orphans)));
            }
            done = true;
        } catch (IOException e) {
            throw SecretJson.invalidJson(e);
        } finally {
            if (!done) {
                found.values().forEach(list -> list.forEach(a -> Arrays.fill(a.content(), (byte) 0)));
            }
        }
    }

    private static What what(String problem) {
        return switch (problem) {
            case "beyond" -> OnePasswordJson.ATTACHMENT_BEYOND;
            case "tooLarge" -> OnePasswordJson.ATTACHMENT_TOO_LARGE;
            case "vaultFull" -> OnePasswordJson.ATTACHMENT_VAULT_FULL;
            default -> DAMAGED;
        };
    }

    private static void leftOut(List<Notice> warnings, ImportItem item, int position, String problem) {
        String text = switch (problem) {
            case "beyond" -> "an attachment beyond the " + ImportItem.MAX_ATTACHMENTS + " an entry may have not imported";
            case "tooLarge" -> "an attachment larger than 1 MiB not imported";
            case "vaultFull" -> "an attachment beyond the 32 MiB a vault may hold not imported";
            default -> "an attachment whose content does not match its size or SHA-512 not imported";
        };
        String title = item.draft().site();
        Map<String, Object> data = new LinkedHashMap<>(BitwardenJson.whereData(position, title));
        data.put("problem", problem);
        warnings.add(Notice.of(Code.ITEM_ATTACHMENT_LEFT_OUT, BitwardenJson.where(position, title) + ": " + text, data));
    }

    // ------------------------------------------------------------------ reading

    private static JsonFactory factory(int length) {
        return JsonFactory.builder()
                .streamReadConstraints(StreamReadConstraints.builder()
                        .maxNestingDepth(SecretJson.MAX_DEPTH)
                        .maxNumberLength(30)
                        .maxStringLength(length + 1)
                        .build())
                .build();
    }

    /** Reads one element of the array (the parser on its first token) up to its last token. */
    private Meta meta(JsonParser parser) throws IOException {
        if (parser.currentToken() != JsonToken.START_OBJECT) {
            parser.skipChildren();
            return new Meta(null, null, 0, null, null, true);
        }
        String item = null;
        String name = null;
        long size = -1;
        byte[] sha512 = null;
        TopLevel.Range data = null;
        boolean malformed = false;
        Set<String> keys = new HashSet<>();
        while (parser.nextToken() == JsonToken.FIELD_NAME) {
            String key = parser.currentName();
            JsonToken token = parser.nextToken();
            if (!keys.add(key)) {
                malformed = true;
                parser.skipChildren();
                continue;
            }
            switch (key) {
                case "item" -> item = token == JsonToken.VALUE_STRING ? text(parser, MAX_ID_BYTES) : null;
                case "name" -> name = token == JsonToken.VALUE_STRING ? text(parser, MAX_NAME_BYTES) : null;
                case "size" -> {
                    String literal = token == JsonToken.VALUE_NUMBER_INT ? parser.getText() : "";
                    size = literal.matches("[0-9]{1,10}") ? Long.parseLong(literal) : -1;
                }
                case "sha512" -> {
                    String hex = token == JsonToken.VALUE_STRING ? text(parser, SHA512_HEX) : null;
                    sha512 = hex != null && hex.length() == SHA512_HEX && hex.matches("[0-9a-f]+")
                            ? java.util.HexFormat.of().parseHex(hex) : null;
                }
                case "data" -> data = token == JsonToken.VALUE_STRING ? plain(parser, json) : null; // never decoded here
                default -> parser.skipChildren();
            }
        }
        malformed |= name == null || size < 0 || sha512 == null || data == null;
        return new Meta(item, name, Math.max(size, 0), sha512, data, malformed);
    }

    /**
     * A short string of the file, or null if it is longer than {@code maxBytes} as written: measured in the file's
     * bytes before Jackson decodes it, so that a huge name costs nothing. Escapes are allowed (another JSON writer may
     * write an emoji as {@code \\uD83D\\uDE00}).
     */
    private String text(JsonParser parser, int maxBytes) throws IOException {
        long offset = parser.currentTokenLocation().getByteOffset();
        if (offset < 0 || offset >= json.length || json[(int) offset] != '"') {
            return null;
        }
        int from = (int) offset + 1;
        for (int i = from; i < json.length && i - from <= maxBytes; i++) {
            if (json[i] == '\\') {
                i++; // the escaped character (of a \\uXXXX the rest are hex digits)
            } else if (json[i] == '"') {
                return parser.getText();
            }
        }
        return null;
    }

    /**
     * Where the current string token is in the file's bytes, found without decoding it; null if it has an escape
     * (this app writes none in these values).
     */
    private static TopLevel.Range plain(JsonParser parser, byte[] file) {
        long offset = parser.currentTokenLocation().getByteOffset();
        if (offset < 0 || offset >= file.length || file[(int) offset] != '"') {
            return null;
        }
        int from = (int) offset + 1;
        for (int i = from; i < file.length; i++) {
            if (file[i] == '"') {
                return new TopLevel.Range(from, i);
            }
            if (file[i] == '\\') {
                return null;
            }
        }
        return null;
    }

    // ------------------------------------------------------------------ the content

    private static final byte[] DECODE = new byte[128];

    static {
        Arrays.fill(DECODE, (byte) -1);
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (int i = 0; i < alphabet.length(); i++) {
            DECODE[alphabet.charAt(i)] = (byte) i;
        }
    }

    /**
     * The content of {@code size} bytes from its base64 at {@code range} of {@code file}, if the base64 is canonical
     * (RFC 4648, section 4, with padding, unused bits zero) and exactly that long, and its SHA-512 is {@code sha512};
     * else null, with nothing left unwiped.
     */
    static byte[] decode(byte[] file, TopLevel.Range range, long size, byte[] sha512) {
        if (size > Integer.MAX_VALUE - 16 || range.length() != BitwardenJsonExport.base64Length(size)) {
            return null;
        }
        byte[] content = new byte[(int) size];
        boolean kept = false;
        try {
            int out = 0;
            for (int i = range.from(); i < range.to(); i += 4) {
                int a = value(file[i]);
                int b = value(file[i + 1]);
                boolean last = i + 4 == range.to();
                int c = last && file[i + 2] == '=' && file[i + 3] == '=' ? -2 : value(file[i + 2]);
                int d = last && file[i + 3] == '=' ? -2 : value(file[i + 3]);
                if (a < 0 || b < 0 || c == -1 || d == -1 || (c == -2 && d != -2)) {
                    return null;
                }
                int n = a << 18 | b << 12 | (c < 0 ? 0 : c << 6) | (d < 0 ? 0 : d);
                int produced = c < 0 ? 1 : d < 0 ? 2 : 3;
                if (c < 0 && (b & 0xf) != 0 || c >= 0 && d < 0 && (c & 0x3) != 0) {
                    return null; // unused bits not zero: not canonical
                }
                if (produced != Math.min(3, content.length - out)) {
                    return null; // padding where the size wants more bytes, or none where it wants fewer
                }
                content[out++] = (byte) (n >>> 16);
                if (produced > 1) {
                    content[out++] = (byte) (n >>> 8);
                }
                if (produced > 2) {
                    content[out++] = (byte) n;
                }
            }
            if (out != content.length || !MessageDigest.isEqual(BitwardenJsonExport.sha512(content), sha512)) {
                return null;
            }
            kept = true;
            return content;
        } finally {
            if (!kept) {
                Arrays.fill(content, (byte) 0);
            }
        }
    }

    private static int value(byte b) {
        return b < 0 ? -1 : DECODE[b];
    }
}
