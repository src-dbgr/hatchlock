package app.hatchlock.vault;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The header of an attachment (docs/vault-format-7.md, 14.2): row id = the attachment id, record =
 * {@code seal(RK, "attachment/" || entry id || "/" || attachment id, JSON)}, the entry being the one
 * whose {@code attachments} names it:
 * <pre>
 *   {"name": string, "size": 0 .. 1 048 576, "chunks": ceil(size / 16 000), "digest": hex(SHA-512(content)),
 *    "created": instant, "ext": {}}
 * </pre>
 * The content lies in {@code chunks} rows (14.3): id = attachment id {@code ":"} four hex digits of
 * {@code n}, record = {@code seal(RK, "chunk/" || attachment id || "/" || dec(n) || "/" || dec(chunks), bytes)}.
 * Chunks are not read on unlock; only their ids are checked.
 */
record AttachmentHeader(String name, long size, int chunks, String digest, Instant created, JsonValue.Obj ext) {

    /** Format limits (14.1). */
    static final long MAX_SIZE = 1_048_576;
    static final long MAX_VAULT_SIZE = 33_554_432;
    static final int CHUNK_SIZE = 16_000;
    static final int MAX_CHUNKS = 66;
    static final int MAX_NAME = 255;
    /** {@code <canonical UUID>:[0-9a-f]{4}}, 41 characters */
    static final Pattern CHUNK_ID = Pattern.compile(
            "([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}):([0-9a-f]{4})");
    private static final Set<String> KEYS = Set.of("name", "size", "chunks", "digest", "created", "ext");
    private static final Pattern DIGEST = Pattern.compile("[0-9a-f]{128}");

    AttachmentHeader {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(digest, "digest");
        Objects.requireNonNull(created, "created");
        Objects.requireNonNull(ext, "ext");
    }

    static byte[] aad(UUID entryId, String attachmentId) {
        return ("attachment/" + entryId + "/" + attachmentId).getBytes(US_ASCII);
    }

    static byte[] chunkAad(String attachmentId, int n, int chunks) {
        return ("chunk/" + attachmentId + "/" + n + "/" + chunks).getBytes(US_ASCII);
    }

    static String chunkId(String attachmentId, int n) {
        return attachmentId + ":" + String.format("%04x", n);
    }

    /** Number of chunks of a file of {@code size} bytes. */
    static int chunksFor(long size) {
        return (int) ((size + CHUNK_SIZE - 1) / CHUNK_SIZE);
    }

    /** The canonical form (8.4). */
    byte[] encode() {
        return new JsonValue.Obj(List.of(
                new JsonValue.Member("name", new JsonValue.Str(name)),
                new JsonValue.Member("size", JsonValue.Num.of(size)),
                new JsonValue.Member("chunks", JsonValue.Num.of(chunks)),
                new JsonValue.Member("digest", new JsonValue.Str(digest)),
                new JsonValue.Member("created", new JsonValue.Str(created.toString())),
                new JsonValue.Member("ext", ext))).canonical();
    }

    /**
     * Decodes a header by the reader rules of 8.1 and 14.2.
     *
     * @throws IllegalArgumentException if any rule is broken
     */
    static AttachmentHeader parse(byte[] utf8) {
        JsonValue.Obj json = JsonValue.parse(utf8, 1 + EntryV2Codec.MAX_EXT_DEPTH);
        Format7Json.requireKeys(json, KEYS, "an attachment header");
        String name = Format7Json.string(json.get("name"), "name");
        requireValidName(name);
        long size = Format7Json.integer(json.get("size"), 0, MAX_SIZE, "size");
        int chunks = (int) Format7Json.integer(json.get("chunks"), 0, MAX_CHUNKS, "chunks");
        if (chunks != chunksFor(size)) {
            throw new IllegalArgumentException("chunks does not fit the size");
        }
        String digest = Format7Json.string(json.get("digest"), "digest");
        if (!DIGEST.matcher(digest).matches()) {
            throw new IllegalArgumentException("digest is not 128 lower-case hex digits");
        }
        Instant created = Format7Json.instant(json.get("created"), "created");
        return new AttachmentHeader(name, size, chunks, digest, created, Format7Json.ext(json.get("ext")));
    }

    /**
     * The name a writer writes (14.2): {@code name} trimmed (section 1), then the reader rules, valid
     * UTF-16 and no character of category Cf (format characters, bidirectional overrides included).
     *
     * @throws IllegalArgumentException with a message for the user if a rule is broken
     */
    static String writerName(String name) {
        String trimmed = name == null ? "" : name.strip();
        if (trimmed.isEmpty()) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.ATTACHMENT_NAME_REQUIRED, "An attachment needs a name");
        }
        if (trimmed.length() > MAX_NAME) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.ATTACHMENT_NAME_TOO_LONG,
                    "The name of an attachment may have at most " + MAX_NAME + " characters", java.util.Map.of("max", MAX_NAME));
        }
        if (trimmed.equals(".") || trimmed.equals("..")) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.ATTACHMENT_NAME_INVALID,
                    "An attachment cannot be named \".\" or \"..\"", java.util.Map.of("problem", "dots"));
        }
        for (int i = 0; i < trimmed.length(); ) {
            int c = trimmed.codePointAt(i);
            if (Character.isSurrogate((char) c) && Character.charCount(c) == 1) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.ATTACHMENT_NAME_INVALID,
                        "The name of an attachment contains an invalid character", java.util.Map.of("problem", "character"));
            }
            if (Character.getType(c) == Character.CONTROL || Character.getType(c) == Character.FORMAT) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.ATTACHMENT_NAME_INVALID,
                        "The name of an attachment may not contain control or format characters",
                        java.util.Map.of("problem", "control"));
            }
            if (c < 0x80 && "/\\:\"*?<>|".indexOf(c) >= 0) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.ATTACHMENT_NAME_INVALID,
                        "The name of an attachment may not contain any of / \\ : \" * ? < > |", java.util.Map.of("problem", "reserved"));
            }
            i += Character.charCount(c);
        }
        requireValidName(trimmed);
        return trimmed;
    }

    /**
     * The name a reader offers for saving (14.2): every control character and every character of
     * category Cf replaced by {@code _}.
     */
    static String saveName(String name) {
        StringBuilder safe = new StringBuilder(name.length());
        for (int i = 0; i < name.length(); ) {
            int c = name.codePointAt(i);
            int type = Character.getType(c);
            if (type == Character.CONTROL || type == Character.FORMAT) {
                safe.append('_');
            } else {
                safe.appendCodePoint(c);
            }
            i += Character.charCount(c);
        }
        return safe.toString();
    }

    /** Reader rules of the name: 1 to 255 code units, not {@code .} or {@code ..}, no Cc, none of {@code / \ : " * ? < > |}. */
    static void requireValidName(String name) {
        if (name.isEmpty() || name.length() > MAX_NAME || name.equals(".") || name.equals("..")) {
            throw new IllegalArgumentException("invalid attachment name");
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c <= 0x1f || (c >= 0x7f && c <= 0x9f) || "/\\:\"*?<>|".indexOf(c) >= 0) {
                throw new IllegalArgumentException("invalid character in an attachment name");
            }
        }
    }
}
