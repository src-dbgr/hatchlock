package app.hatchlock.vault;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * An entry of vault format 7: the decrypted entry JSON version 2 (docs/vault-format-7.md,
 * section 9; concept docs/concepts/entry-model-2.md, section 3), everything but the id, which is
 * the row id and the record's associated data. It holds no password and no hidden value, only
 * references to secret records ({@code secret}, history items, {@code fields[].secret} and
 * {@code fields[].secrets}) and to attachment headers.
 * <p>
 * The records are plain values: their constructors only copy lists and reject nulls where a key
 * can never be null; the rules of the format are checked by {@link EntryV2Codec#decode} (reader
 * rules) and {@link EntryV2Codec#checkWrite} (reader and writer rules). An entry of an
 * {@linkplain #knownKind() unknown kind} or with a non-empty {@code crit} anywhere is
 * {@linkplain #readOnly() read-only} for this version (section 12, rule 3); this type only says
 * so, the caller enforces it.
 *
 * @param kind        {@code login}, {@code note}, {@code card}, {@code identity}, {@code other} or a kind of a later version
 * @param token       current password as a token in its text form, or null
 * @param secret      current password as a secret record, or null
 * @param history     previous passwords, newest first
 * @param attachments ids of attachment headers, in the order the user arranged them
 * @param expires     a date {@code YYYY-MM-DD} or {@code YYYY-MM}, or null
 * @param trashed     when the entry was moved to the trash, or null
 * @param ext         properties of later versions, kept unchanged (section 12)
 * @param crit        keys of {@code ext} a reader must understand to change the entry
 */
record EntryV2(String kind, String title, String username, List<Url> urls, String token, UUID secret,
               List<PasswordRef> history, String notes, List<Field> fields, List<UUID> attachments, List<String> tags,
               boolean favorite, String expires, boolean reprompt, Instant trashed, long rev, Instant created,
               Instant updated, JsonValue.Obj ext, List<String> crit) {

    static final String LOGIN = "login";
    static final String NOTE = "note";
    static final String CARD = "card";
    static final String IDENTITY = "identity";
    static final String OTHER = "other";
    /** The entry kinds format 7 knows (9.1). */
    static final Set<String> KINDS = Set.of(LOGIN, NOTE, CARD, IDENTITY, OTHER);

    EntryV2 {
        Objects.requireNonNull(kind, "kind");
        Objects.requireNonNull(title, "title");
        Objects.requireNonNull(username, "username");
        urls = List.copyOf(urls);
        history = List.copyOf(history);
        Objects.requireNonNull(notes, "notes");
        fields = List.copyOf(fields);
        attachments = List.copyOf(attachments);
        tags = List.copyOf(tags);
        Objects.requireNonNull(created, "created");
        Objects.requireNonNull(updated, "updated");
        Objects.requireNonNull(ext, "ext");
        crit = List.copyOf(crit);
    }

    /** Whether format 7 knows the entry's kind; an entry of another kind is read-only (9.6). */
    /** This entry with another {@code ext} (e.g. {@code ext.sync} written, which is not content). */
    EntryV2 withExt(JsonValue.Obj newExt) {
        return new EntryV2(kind, title, username, urls, token, secret, history, notes, fields, attachments, tags,
                favorite, expires, reprompt, trashed, rev, created, updated, newExt, crit);
    }

    boolean knownKind() {
        return KINDS.contains(kind);
    }

    /**
     * Read-only for this version (section 12, rule 3): the kind is unknown, or the {@code crit}
     * of the entry, of a field or of a URL object names a key, as format 7 understands no key of
     * {@code ext}. Such an entry is shown and copied, but not edited, trashed, restored or
     * purged; re-sealing it unchanged is allowed.
     */
    boolean readOnly() {
        return !knownKind() || !crit.isEmpty() || urls.stream().anyMatch(url -> !url.crit().isEmpty())
                || fields.stream().anyMatch(field -> !field.crit().isEmpty());
    }

    /**
     * Every secret reference of the entry (section 10.1), in the order of the JSON: the current
     * password, the history, then the fields ({@code secret}, then {@code secrets}).
     */
    List<UUID> secretRefs() {
        List<UUID> refs = new ArrayList<>();
        if (secret != null) {
            refs.add(secret);
        }
        for (PasswordRef ref : history) {
            if (ref.secret() != null) {
                refs.add(ref.secret());
            }
        }
        for (Field field : fields) {
            if (field.secret() != null) {
                refs.add(field.secret());
            }
            if (field.secrets() != null) {
                refs.addAll(field.secrets());
            }
        }
        return refs;
    }

    /**
     * A password reference (9.2): exactly one of a token in its text form
     * (section 17) and the id of a secret record.
     */
    record PasswordRef(String token, UUID secret) {

        PasswordRef {
            if ((token == null) == (secret == null)) {
                throw new IllegalArgumentException("A password reference needs exactly one of token and secret");
            }
        }

        static PasswordRef token(String token) {
            return new PasswordRef(token, null);
        }

        static PasswordRef secret(UUID secret) {
            return new PasswordRef(null, secret);
        }
    }

    /**
     * A website (9.4). Format 7 neither parses nor normalises the URL. An absent {@code ext}
     * is empty, an absent {@code crit} too; both are written only when not empty.
     */
    record Url(String url, JsonValue.Obj ext, List<String> crit) {

        Url {
            Objects.requireNonNull(url, "url");
            ext = ext == null ? JsonValue.Obj.EMPTY : ext;
            crit = List.copyOf(crit == null ? List.of() : crit);
        }

        Url(String url) {
            this(url, JsonValue.Obj.EMPTY, List.of());
        }
    }

    /**
     * A field (9.3). Which of the optional components are set depends on the field kind:
     * {@code text} and {@code date} have {@code value}; {@code hidden} has {@code secret} and
     * {@code hint}; {@code totp} has {@code secret}; a field of a later kind may have
     * {@code value}, {@code secret} and {@code secrets} and is kept unchanged (section 12).
     * Hidden and TOTP values are never here: they are secret records.
     *
     * @param role    {@code ""} or a role such as {@code card.number} (9.6)
     * @param value   the value of a text or date field, null where the key is absent
     * @param secret  the secret record of a hidden or TOTP field, null where the key is absent
     * @param secrets secret records of a field of a later kind, null where the key is absent
     * @param hint    what lists show of a hidden value ("4242"), null for every kind but hidden
     */
    record Field(UUID id, String kind, String label, String role, String value, UUID secret, List<UUID> secrets,
                 String hint, JsonValue.Obj ext, List<String> crit) {

        static final String TEXT = "text";
        static final String HIDDEN = "hidden";
        static final String TOTP = "totp";
        static final String DATE = "date";
        /** The field kinds format 7 knows (9.3). */
        static final Set<String> KINDS = Set.of(TEXT, HIDDEN, TOTP, DATE);

        Field {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(kind, "kind");
            Objects.requireNonNull(label, "label");
            Objects.requireNonNull(role, "role");
            secrets = secrets == null ? null : List.copyOf(secrets);
            Objects.requireNonNull(ext, "ext");
            crit = List.copyOf(crit);
        }

        static Field text(UUID id, String label, String role, String value) {
            return new Field(id, TEXT, label, role, value, null, null, null, JsonValue.Obj.EMPTY, List.of());
        }

        static Field date(UUID id, String label, String role, String value) {
            return new Field(id, DATE, label, role, value, null, null, null, JsonValue.Obj.EMPTY, List.of());
        }

        static Field hidden(UUID id, String label, String role, UUID secret, String hint) {
            return new Field(id, HIDDEN, label, role, null, secret, null, hint, JsonValue.Obj.EMPTY, List.of());
        }

        static Field totp(UUID id, String label, String role, UUID secret) {
            return new Field(id, TOTP, label, role, null, secret, null, null, JsonValue.Obj.EMPTY, List.of());
        }

        /** Whether format 7 knows the field's kind; a field of another kind is kept unchanged (12). */
        boolean knownKind() {
            return KINDS.contains(kind);
        }
    }
}
