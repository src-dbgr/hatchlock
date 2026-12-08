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
 * expiry, re-prompt), its fields, a password for a login and its previous passwords. It never carries
 * {@code ext}, {@code crit} or an id (concept entry-model-2, 8.2): the vault gives new ids. The item
 * owns the password, every previous password and the secret value of every hidden and TOTP field;
 * {@link #close()} wipes them all.
 */
public final class ImportItem implements AutoCloseable {

    private final EntryDraft draft;
    private final char[] password;
    private final int line;
    private final Token token;
    private final EntryContent content;
    private final List<FieldDraft> fields;
    private final List<char[]> history;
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
    }

    private ImportItem(EntryContent content, char[] password, Token token, List<char[]> history,
                       List<FieldDraft> fields, int line) {
        this.content = Objects.requireNonNull(content, "content");
        this.password = password;
        this.token = token;
        this.history = List.copyOf(history);
        this.fields = List.copyOf(fields);
        this.line = line;
        this.draft = EntryDraft.stored(titleOf(content), content.urls().isEmpty() ? "" : content.urls().getFirst(),
                content.username(), "");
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
        return new ImportItem(content, password, token, history, fields, line);
    }

    /** High bits of the ids {@link #check()} makes up for the entry it checks. */
    private static final long PLACEHOLDER = 0x6861746368636b31L;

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
        List<EntryV2.Url> urls = new ArrayList<>(content.urls().size());
        for (String url : content.urls()) {
            urls.add(new EntryV2.Url(url));
        }
        Instant now = Instant.now();
        EntryV2 v2 = new EntryV2(content.kind(), titleOf(content), content.username(), urls,
                login && token != null ? TokenCodec.encode(token) : null,
                login && token == null ? new UUID(PLACEHOLDER, ++ids) : null, refs, content.notes(), written, List.of(),
                content.tags(), content.favorite(), content.expires(), Boolean.TRUE.equals(content.reprompt()), null, 1,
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
    }

    /** Never print the password by accident. */
    @Override
    public String toString() {
        return "ImportItem[site=" + draft.site() + ", password=***]";
    }
}
