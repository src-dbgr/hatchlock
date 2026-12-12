package app.hatchlock.vault;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import org.bouncycastle.crypto.digests.SHA256Digest;

/**
 * When the current password of an entry was set: the optional key {@code passwordSet} in the entry's
 * {@code ext} (docs/vault-format-7.md, 12.1). Its value is {@code {"at": instant, "ref": 16 hex digits}}:
 * {@code ref} names the password reference it was written for, so that a value an older writer kept while it
 * changed the password (section 12, rule 2) is recognised as stale and read as unknown.
 */
final class PasswordAge {

    static final String KEY = "passwordSet";

    private PasswordAge() {
    }

    /**
     * The first 8 bytes of SHA-256 over {@code t:<token>} or {@code s:<secret id>}, as lower-case hex; null if
     * the entry has no current password. It names a reference, not a password: the token and the id are in
     * the same record anyway.
     */
    static String ref(EntryV2 entry) {
        String text = entry.token() != null ? "t:" + entry.token()
                : entry.secret() != null ? "s:" + entry.secret() : null;
        if (text == null) {
            return null;
        }
        byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
        SHA256Digest sha = new SHA256Digest();
        sha.update(utf8, 0, utf8.length);
        byte[] digest = new byte[sha.getDigestSize()];
        sha.doFinal(digest, 0);
        return HexFormat.of().formatHex(digest, 0, 8);
    }

    /** When the current password was set; null if not recorded, written for another password, or malformed. */
    static Instant setAt(EntryV2 entry) {
        if (!(entry.ext().get(KEY) instanceof JsonValue.Obj value)
                || !(value.get("at") instanceof JsonValue.Str at)
                || !(value.get("ref") instanceof JsonValue.Str ref)) {
            return null;
        }
        String current = ref(entry);
        if (current == null || !current.equals(ref.value())) {
            return null; // stale: the password changed without this key being written
        }
        try {
            return Instant.parse(at.value());
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /**
     * The entry with {@code passwordSet} for its current password at {@code at} (in place of an earlier value,
     * at the same position), or without the key if it has no current password.
     */
    static EntryV2 stamped(EntryV2 entry, Instant at) {
        String ref = ref(entry);
        JsonValue value = ref == null ? null : new JsonValue.Obj(List.of(
                new JsonValue.Member("at", new JsonValue.Str(at.toString())),
                new JsonValue.Member("ref", new JsonValue.Str(ref))));
        return withValue(entry, value);
    }

    /** The entry without {@code passwordSet}. */
    static EntryV2 without(EntryV2 entry) {
        return withValue(entry, null);
    }

    private static EntryV2 withValue(EntryV2 entry, JsonValue value) {
        return withExtKey(entry, KEY, value);
    }

    /**
     * The entry with the key {@code key} of its {@code ext} set to {@code value} (in place of an earlier value, at the
     * same position, else at the end), or without it for null; every other key as it was (section 12, rules 1 and 5).
     */
    static EntryV2 withExtKey(EntryV2 entry, String key, JsonValue value) {
        List<JsonValue.Member> members = new ArrayList<>();
        boolean placed = false;
        for (JsonValue.Member member : entry.ext().members()) {
            if (!member.key().equals(key)) {
                members.add(member);
            } else if (value != null) {
                members.add(new JsonValue.Member(key, value));
                placed = true;
            }
        }
        if (value != null && !placed) {
            members.add(new JsonValue.Member(key, value));
        }
        JsonValue.Obj ext = new JsonValue.Obj(members);
        if (ext.equals(entry.ext())) {
            return entry;
        }
        return new EntryV2(entry.kind(), entry.title(), entry.username(), entry.urls(), entry.token(), entry.secret(),
                entry.history(), entry.notes(), entry.fields(), entry.attachments(), entry.tags(), entry.favorite(),
                entry.expires(), entry.reprompt(), entry.trashed(), entry.rev(), entry.created(), entry.updated(), ext,
                entry.crit());
    }

    /**
     * The entry as a write that set its password leaves it: stamped at its {@code updated}, unless the key
     * would make the write break the byte limit (9.9), which a password change must never do; then without
     * the key (unknown age), so that no stale value is left either.
     */
    static EntryV2 afterPasswordChange(EntryV2 before, EntryV2 next) {
        EntryV2 stamped = stamped(next, next.updated());
        int count = EntryV2Codec.byteCount(stamped);
        if (count <= EntryV2Codec.MAX_BYTE_COUNT || (before != null && count <= EntryV2Codec.byteCount(before))) {
            return stamped;
        }
        return without(next);
    }
}
