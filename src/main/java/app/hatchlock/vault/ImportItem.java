package app.hatchlock.vault;

import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;

import java.nio.CharBuffer;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * One entry of a batch import ({@link VaultService#importAll}): descriptive fields plus a
 * password, and optionally the token the password was generated from (a Hatchlock export
 * carries it). Takes ownership of the password array; {@link #close()} wipes it.
 * <p>
 * A <b>full</b> item ({@link #entry}) is an entry of any kind of format 7 with everything an import
 * file can carry: its {@link EntryContent} (kind, title, username, websites, notes, tags, favourite,
 * expiry, re-prompt), its fields, a password for a login, its previous passwords and its attachments
 * (docs/vault-format-7.md, section 14). It never carries {@code ext}, {@code crit} or an id (concept
 * entry-model-2, 8.2): the vault gives new ids. The item owns the password, every previous password, the
 * secret value of every hidden and TOTP field and the content of every attachment; {@link #close()} wipes
 * them all.
 */
public final class ImportItem implements AutoCloseable {

    private final EntryDraft draft;
    private final char[] password;
    private final int line;
    private final Token token;
    private final EntryContent content;
    private final List<FieldDraft> fields;
    private final List<char[]> history;
    private final List<Attachment> attachments;
    /** Set once {@link #check()} passed: the item does not change, so the vault need not check it again. */
    private boolean checked;

    /** Takes ownership of {@code password}. */
    public ImportItem(EntryDraft draft, char[] password) {
        this(draft, password, 0);
    }

    /**
     * Takes ownership of {@code password}.
     *
     * @param line line of the source file the item comes from (named in error messages), 0 if unknown
     */
    public ImportItem(EntryDraft draft, char[] password, int line) {
        this(draft, password, line, null);
    }

    /**
     * Takes ownership of {@code password}.
     *
     * @param line  line of the source file the item comes from (named in error messages), 0 if unknown
     * @param token the token the password was generated from, or null; the vault uses it only if it
     *              derives exactly this password (see {@link VaultService#importAll})
     */
    public ImportItem(EntryDraft draft, char[] password, int line, Token token) {
        this.draft = Objects.requireNonNull(draft, "draft");
        this.password = Objects.requireNonNull(password, "password");
        this.line = line;
        this.token = token;
        this.content = null;
        this.fields = List.of();
        this.history = List.of();
        this.attachments = List.of();
    }

    private ImportItem(EntryContent content, char[] password, Token token, List<char[]> history,
                       List<FieldDraft> fields, List<Attachment> attachments, int line) {
        this.content = Objects.requireNonNull(content, "content");
        this.password = password;
        this.token = token;
        this.history = List.copyOf(history);
        this.fields = List.copyOf(fields);
        this.attachments = List.copyOf(attachments);
        this.line = line;
        this.draft = draftOf(content);
    }

    /**
     * A full item: an entry of any kind. Takes ownership of {@code password}, every array of {@code history}
     * and the secret value of every field in {@code fields}; {@link #close()} wipes them.
     *
     * @param password the current password of a login, null for every other kind
     * @param token    the token the password was generated from, or null (used as for a login item)
     * @param history  previous passwords of a login, newest first, at most {@link Entry#MAX_HISTORY}
     * @param fields   the fields in their order; never with an id, {@code ext} or {@code crit}
     * @param line     where the item is in its file (named in error messages), 0 if unknown
     */
    public static ImportItem entry(EntryContent content, char[] password, Token token, List<char[]> history,
                                   List<FieldDraft> fields, int line) {
        return new ImportItem(content, password, token, history, fields, List.of(), line);
    }

    /**
     * A full item with attachments: as {@link #entry(EntryContent, char[], Token, List, List, int)}, and it also
     * takes ownership of the content of every attachment ({@link #close()} wipes it). The vault writes them in the
     * import's transaction, within the limits of the format (14.1): {@link #check()} checks those of the entry,
     * {@link VaultService#importAll} the room left in the vault.
     */
    public static ImportItem entry(EntryContent content, char[] password, Token token, List<char[]> history,
                                   List<FieldDraft> fields, List<Attachment> attachments, int line) {
        return new ImportItem(content, password, token, history, fields, attachments, line);
    }

    /**
     * This full item with {@code more} attachments after its own: a new item that takes over everything this one owns
     * (its password, previous passwords, secret values and attachments) and the content of {@code more}. Afterwards
     * only the new item is closed, never this one. It is not checked yet ({@link #check()}).
     *
     * @throws IllegalStateException for a login item of the CSV import (it has no attachments)
     */
    public ImportItem withAttachments(List<Attachment> more) {
        if (content == null) {
            throw new IllegalStateException("A login item of the CSV import has no attachments");
        }
        List<Attachment> all = new ArrayList<>(attachments);
        all.addAll(more);
        return new ImportItem(content, password, token, history, fields, all, line);
    }

    /**
     * A file to attach to the imported entry. The item owns {@code content}.
     *
     * @param name a name that passes the writer rules of 14.2 ({@link #attachmentName} makes one)
     */
    public record Attachment(String name, byte[] content) {

        public Attachment {
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(content, "content");
        }

        /** Never print the content by accident. */
        @Override
        public String toString() {
            return "Attachment[name=" + name + ", " + content.length + " bytes]";
        }
    }

    /** Largest attachment (14.1), in bytes. */
    public static final long MAX_ATTACHMENT_BYTES = AttachmentHeader.MAX_SIZE;
    /** Most attachments of an entry (14.1). */
    public static final int MAX_ATTACHMENTS = EntryV2Codec.MAX_ATTACHMENTS;
    /** Most bytes of the attachments of a vault together, those in the trash included (14.1). */
    public static final long MAX_VAULT_ATTACHMENT_BYTES = AttachmentHeader.MAX_VAULT_SIZE;

    /**
     * A file name of another app as a name an attachment may have (14.2): control and format characters, lone
     * surrogates and {@code / \ : " * ? < > |} become {@code _}, trimmed, at most 255 code units (never cutting a
     * pair); an empty name or {@code .} or {@code ..} becomes {@code "attachment"}.
     */
    public static String attachmentName(String name) {
        StringBuilder safe = new StringBuilder(name == null ? 0 : name.length());
        if (name != null) {
            for (int i = 0; i < name.length(); ) {
                int c = name.codePointAt(i);
                int type = Character.getType(c);
                boolean lone = Character.charCount(c) == 1 && Character.isSurrogate((char) c);
                if (lone || type == Character.CONTROL || type == Character.FORMAT
                        || c < 0x80 && "/\\:\"*?<>|".indexOf(c) >= 0) {
                    safe.append('_');
                } else {
                    safe.appendCodePoint(c);
                }
                i += Character.charCount(c);
            }
        }
        String trimmed = safe.toString().strip();
        if (trimmed.length() > AttachmentHeader.MAX_NAME) {
            int end = AttachmentHeader.MAX_NAME;
            if (Character.isHighSurrogate(trimmed.charAt(end - 1))) {
                end--;
            }
            trimmed = trimmed.substring(0, end).strip();
        }
        return trimmed.isEmpty() || trimmed.equals(".") || trimmed.equals("..") ? "attachment" : trimmed;
    }

    /** High bits of the ids {@link #check()} makes up for the entry it checks. */
    private static final long PLACEHOLDER = 0x6861746368636b31L;

    /**
     * The login view an item with this content has ({@link #draft()}): what the duplicate check compares, known
     * before the item is made (an importer leaves out the attachments of a duplicate it skips).
     */
    public static EntryDraft draftOf(EntryContent content) {
        return EntryDraft.stored(titleOf(content), content.urls().isEmpty() ? "" : content.urls().getFirst(),
                content.username(), "");
    }

    static String titleOf(EntryContent content) {
        return content.title().isEmpty() ? LoginView.UNTITLED : content.title();
    }

    /** The login view of the item: what the duplicate check compares. */
    public EntryDraft draft() {
        return draft;
    }

    /** Direct access, without a copy; null for a full item of a kind without password. Callers must not keep a reference. */
    public char[] password() {
        return password;
    }

    /** The token the password was generated from, null if none is known. */
    public Token token() {
        return token;
    }

    /** Source line, 0 if unknown. */
    public int line() {
        return line;
    }

    /** The content of a full item; null for a login item of the CSV import. */
    public EntryContent content() {
        return content;
    }

    /** The fields of a full item (empty for a login item). */
    public List<FieldDraft> fields() {
        return fields;
    }

    /** Previous passwords of a full item, newest first, without a copy. */
    public List<char[]> history() {
        return history;
    }

    /** The attachments of a full item, in their order, without a copy of their content. */
    public List<Attachment> attachments() {
        return attachments;
    }

    /** The bytes of all attachments of the item. */
    public long attachmentBytes() {
        long total = 0;
        for (Attachment attachment : attachments) {
            total += attachment.content().length;
        }
        return total;
    }

    /**
     * Checks that the item fits the rules of format 7 as the vault would write it (kind, counts, lengths,
     * roles, tags, the byte limit of an entry, password and hidden value lengths), so that an importer can
     * leave out what would fail the import's one transaction and say so in its preview. TOTP values are
     * normalised by the importer, which checks them that way.
     *
     * @throws IllegalArgumentException naming the first rule that is broken (never a value)
     */
    public void check() {
        if (content == null) {
            SqliteVault.requireValidStoredPassword(password);
            return;
        }
        SqliteVault.requireWritableKind(content);
        boolean login = content.kind().equals(EntryContent.LOGIN);
        if (login != (password != null)) {
            throw new IllegalArgumentException(login ? "A login needs a password" : "Only a login has a password");
        }
        if (!login && !history.isEmpty()) {
            throw new IllegalArgumentException("Only a login has previous passwords");
        }
        if (history.size() > Entry.MAX_HISTORY) {
            throw new IllegalArgumentException("At most " + Entry.MAX_HISTORY + " previous passwords");
        }
        if (password != null) {
            SqliteVault.requireValidStoredPassword(password);
        }
        history.forEach(SqliteVault::requireValidStoredPassword);
        List<EntryV2.Field> written = new ArrayList<>();
        long ids = 0;
        for (FieldDraft field : fields) {
            UUID id = new UUID(PLACEHOLDER, ++ids); // ids only for the check: distinct, no random numbers needed
            switch (field.kind()) {
                case FieldDraft.HIDDEN -> {
                    SqliteVault.requireValidHiddenValue(field.secret(), field.role());
                    String hint = field.role().equals(EntryV2Codec.CARD_NUMBER)
                            ? EntryV2Codec.cardNumberHint(CharBuffer.wrap(field.secret())) : "";
                    written.add(EntryV2.Field.hidden(id, field.label(), field.role(), new UUID(PLACEHOLDER, ++ids), hint));
                }
                case FieldDraft.TOTP -> {
                    SqliteVault.requireValidHiddenValue(field.secret(), "");
                    written.add(EntryV2.Field.totp(id, field.label(), field.role(), new UUID(PLACEHOLDER, ++ids)));
                }
                case FieldDraft.DATE -> written.add(EntryV2.Field.date(id, field.label(), field.role(), field.value()));
                default -> written.add(EntryV2.Field.text(id, field.label(), field.role(), field.value()));
            }
        }
        List<EntryV2.PasswordRef> refs = new ArrayList<>(history.size());
        for (int i = 0; i < history.size(); i++) {
            refs.add(EntryV2.PasswordRef.secret(new UUID(PLACEHOLDER, ++ids)));
        }
        if (attachments.size() > EntryV2Codec.MAX_ATTACHMENTS) {
            throw new IllegalArgumentException("At most " + EntryV2Codec.MAX_ATTACHMENTS + " attachments");
        }
        List<UUID> attachmentRefs = new ArrayList<>(attachments.size());
        java.util.Set<String> names = new java.util.HashSet<>();
        for (Attachment attachment : attachments) {
            if (attachment.content().length > AttachmentHeader.MAX_SIZE) {
                throw new IllegalArgumentException("An attachment may have at most " + AttachmentHeader.MAX_SIZE + " bytes");
            }
            if (!names.add(AttachmentHeader.writerName(attachment.name()))) {
                throw new IllegalArgumentException("Two attachments of the entry have the same name");
            }
            attachmentRefs.add(new UUID(PLACEHOLDER, ++ids));
        }
        List<EntryV2.Url> urls = new ArrayList<>(content.urls().size());
        for (String url : content.urls()) {
            urls.add(new EntryV2.Url(url));
        }
        Instant now = Instant.now();
        EntryV2 v2 = new EntryV2(content.kind(), titleOf(content), content.username(), urls,
                login && token != null ? TokenCodec.encode(token) : null,
                login && token == null ? new UUID(PLACEHOLDER, ++ids) : null, refs, content.notes(), written,
                attachmentRefs, content.tags(), content.favorite(), content.expires(), Boolean.TRUE.equals(content.reprompt()), null, 1,
                now, now, JsonValue.Obj.EMPTY, List.of());
        EntryV2Codec.checkWrite(null, v2);
        checked = true;
    }

    /** Whether {@link #check()} passed already (an importer checks every item for its preview). */
    boolean checked() {
        return checked;
    }

    @Override
    public void close() {
        if (password != null) {
            Arrays.fill(password, '\0');
        }
        history.forEach(previous -> Arrays.fill(previous, '\0'));
        for (FieldDraft field : fields) {
            if (field.secret() != null) {
                Arrays.fill(field.secret(), '\0');
            }
        }
        attachments.forEach(attachment -> Arrays.fill(attachment.content(), (byte) 0));
    }

    /** Never print the password by accident. */
    @Override
    public String toString() {
        return "ImportItem[site=" + draft.site() + ", password=***]";
    }
}
