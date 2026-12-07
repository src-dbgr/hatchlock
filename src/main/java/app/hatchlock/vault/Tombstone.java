package app.hatchlock.vault;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The tombstone of a purged entry (docs/vault-format-7.md, 13.3): row id = the entry id, record =
 * {@code seal(RK, "tombstone/" || entry id, JSON)} with
 * <pre>
 *   {"deleted": instant, "rev": integer 1 .. 2^53 − 1, "ext": {}}
 * </pre>
 * Every key present, no other (no {@code crit}); canonical order as above. Tombstones are never
 * removed and never rewritten except by re-sealing.
 *
 * @param deleted when the entry was purged
 * @param rev     the entry's last revision + 1
 * @param ext     properties of later versions, kept unchanged
 */
record Tombstone(Instant deleted, long rev, JsonValue.Obj ext) {

    static final String AAD_PREFIX = "tombstone/";
    private static final Set<String> KEYS = Set.of("deleted", "rev", "ext");

    Tombstone {
        Objects.requireNonNull(deleted, "deleted");
        Objects.requireNonNull(ext, "ext");
    }

    static byte[] aad(String entryId) {
        return (AAD_PREFIX + entryId).getBytes(US_ASCII);
    }

    static byte[] aad(UUID entryId) {
        return aad(entryId.toString());
    }

    /** The canonical form (8.4). */
    byte[] encode() {
        return new JsonValue.Obj(List.of(
                new JsonValue.Member("deleted", new JsonValue.Str(deleted.toString())),
                new JsonValue.Member("rev", JsonValue.Num.of(rev)),
                new JsonValue.Member("ext", ext))).canonical();
    }

    /**
     * Decodes a tombstone by the reader rules of 8.1 and 13.3.
     *
     * @throws IllegalArgumentException if any rule is broken
     */
    static Tombstone parse(byte[] utf8) {
        JsonValue.Obj json = JsonValue.parse(utf8, 1 + EntryV2Codec.MAX_EXT_DEPTH);
        Format7Json.requireKeys(json, KEYS, "a tombstone");
        Instant deleted = Format7Json.instant(json.get("deleted"), "deleted");
        long rev = Format7Json.integer(json.get("rev"), 1, EntryV2Codec.MAX_REV, "rev");
        JsonValue.Obj ext = Format7Json.ext(json.get("ext"));
        return new Tombstone(deleted, rev, ext);
    }
}
