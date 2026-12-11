package app.hatchlock.importer;

import app.hatchlock.crypto.Secret;
import app.hatchlock.crypto.Utf8;
import app.hatchlock.importer.NotImported.What;
import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import app.hatchlock.otp.InvalidOtpException;
import app.hatchlock.otp.OtpUri;
import app.hatchlock.token.InvalidTokenException;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.Hosts;
import app.hatchlock.vault.ImportItem;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Turns data rows into {@link ImportedLogin}s according to a {@link ColumnMapping}.
 * Problems are added to the warning list with the line number, never with a value.
 * <p>
 * Every login it returns fits into the vault: fields longer than the vault allows are
 * truncated with a warning instead of failing the whole import later. First each field is
 * cut to its character limit; if the four fields together still exceed
 * {@link EntryDraft#MAX_ENCODED_LENGTH} bytes (many emoji or special characters), the
 * notes, then the URL, the username and the site are shortened further.
 * <p>
 * Decisions: a Bitwarden or Proton Pass login with several URLs gets the first one as URL and
 * the others appended to the notes; a Proton Pass login with a username and a different email
 * keeps the username and gets the email in the notes; a 1Password item marked as archived is
 * skipped with a warning, as it is in the 1Password app.
 * <p>
 * Besides the warnings it counts what is not taken over ({@link #notImported()}): skipped rows by their
 * reason (a secure note, a card, ... by the type column, never by its value), then, of the imported rows,
 * those with a value in a column the import does not read (named by its header), then values that are
 * left out or shortened.
 */
final class LoginMapper {

    static final String NO_NAME = "(no name)";
    static final String OTHER_URLS = "Other URLs:";
    static final String EMAIL = "Email:";

    static final What EXTRA_FIELDS = What.of(Code.LOST_EXTRA_FIELDS, "Rows with more fields than the header");
    static final What ARCHIVED = What.of(Code.LOST_ARCHIVED, "Archived items");
    static final What NO_PASSWORD = What.of(Code.LOST_NO_PASSWORD, "Rows without a password");
    static final What INVALID_TOTP = What.of(Code.LOST_INVALID_OTP, "One-time codes that are not valid");
    static final What TOTP_TOO_LARGE = What.of(Code.LOST_OTP_TOO_LARGE, "One-time codes (the entry would be too large)");
    static final What TAGS_TOO_LARGE = What.of(Code.LOST_TAGS_TOO_LARGE, "Tags (the entry would be too large)");
    static final What TOO_MANY_TAGS = What.of(Code.LOST_TAGS_BEYOND, "Tags beyond " + BitwardenJson.MAX_TAGS + " per entry",
            Map.of("max", BitwardenJson.MAX_TAGS));
    static final What SHORTENED = What.of(Code.LOST_SHORTENED_ROW,
            "Text shortened to fit the vault (name, website, username, notes or tag)");
    static final What BAD_TOKEN = What.of(Code.LOST_BAD_TOKEN,
            "Hatchlock tokens that are not readable (imported as saved passwords)");

    private final ColumnMapping columns;
    private final int headerSize;
    private final List<Notice> warnings;
    /** per column: what it holds if the import does not read it, null if it does (or it is not reported) */
    private final What[] dropped;
    /** what the custom fields of the {@code fields} column are called in the summary */
    private final What customFields;
    private final NotImported.Counter skippedRows = new NotImported.Counter();
    private final NotImported.Counter columnValues = new NotImported.Counter();
    private final NotImported.Counter values = new NotImported.Counter();
    /** what the current row loses, each kind once */
    private final Set<What> lost = new LinkedHashSet<>();

    /** @param headerSize the number of fields of the header row */
    LoginMapper(ColumnMapping columns, int headerSize, List<Notice> warnings) {
        this(columns, headerSize, warnings, new What[0], CsvImport.customFields(null));
    }

    /**
     * @param dropped      per column of the header: how the summary names it if the import does not read it, null
     *                     for a column that is read or not reported
     * @param customFields how the summary names the custom fields of the {@code fields} column (Bitwarden)
     */
    LoginMapper(ColumnMapping columns, int headerSize, List<Notice> warnings, What[] dropped, What customFields) {
        this.columns = columns;
        this.headerSize = headerSize;
        this.warnings = warnings;
        this.dropped = dropped.clone();
        this.customFields = customFields;
        columnValues.declare(customFields);
        for (What what : this.dropped) {
            if (what != null) {
                columnValues.declare(what);
            }
        }
    }

    /**
     * What the rows mapped so far do not take over: skipped rows by reason, then column values of imported rows
     * that are not read, then values left out or shortened.
     */
    List<NotImported> notImported() {
        NotImported.Counter all = new NotImported.Counter();
        all.addAll(skippedRows);
        all.addAll(columnValues);
        all.addAll(values);
        return all.list(NotImported.ROW);
    }

    /** The login, or empty if the row is skipped (a warning has then been recorded). */
    Optional<ImportedLogin> map(CsvRow row) {
        lost.clear();
        Optional<ImportedLogin> login = login(row);
        if (login.isPresent()) {
            for (int i = 0; i < dropped.length && i < row.size(); i++) {
                if (dropped[i] != null && !isBlank(row.field(i))) {
                    lost.add(dropped[i]);
                }
            }
            for (What what : lost) {
                (isColumn(what) ? columnValues : values).add(what);
            }
        }
        return login;
    }

    private boolean isColumn(What what) {
        return what.equals(customFields) || Arrays.asList(dropped).contains(what);
    }

    private Optional<ImportedLogin> login(CsvRow row) {
        int line = row.line();
        if (hasExtraFields(row)) {
            // e.g. an unquoted separator inside a value: every field after it would be shifted,
            // and a username or note could end up as the password
            warn(Code.ROW_EXTRA_FIELDS, "Line " + line + ": skipped, " + row.size() + " fields but the header has "
                    + headerSize + " (a separator inside a value that is not quoted?)",
                    Map.of("line", line, "fields", row.size(), "header", headerSize));
            skippedRows.add(EXTRA_FIELDS);
            return Optional.empty();
        }
        if (columns.type() >= 0 && !"login".equalsIgnoreCase(text(row, columns.type()))) {
            warn(Code.ROW_NOT_LOGIN, "Line " + line + ": skipped, not a login item", Map.of("line", line));
            skippedRows.add(itemType(text(row, columns.type())));
            return Optional.empty();
        }
        if (columns.archived() >= 0 && isTrue(text(row, columns.archived()))) {
            warn(Code.ROW_ARCHIVED, "Line " + line + ": skipped, archived item", Map.of("line", line));
            skippedRows.add(ARCHIVED);
            return Optional.empty();
        }
        char[] password = row.field(columns.password());
        if (password.length == 0) {
            warn(Code.ROW_NO_PASSWORD, "Line " + line + ": skipped, no password", Map.of("line", line));
            skippedRows.add(NO_PASSWORD);
            return Optional.empty();
        }
        if (row.size() < headerSize) {
            warn(Code.ROW_FEW_FIELDS, "Line " + line + ": " + row.size() + " fields but the header has " + headerSize
                    + "; the missing ones are taken as empty", Map.of("line", line, "fields", row.size(), "header", headerSize));
        }
        String notes = text(row, columns.notes());
        String url = text(row, columns.url());
        if (columns.multipleUrls()) {
            List<String> urls = splitUrls(url);
            url = urls.isEmpty() ? "" : urls.getFirst();
            if (urls.size() > 1) {
                String others = OTHER_URLS + "\n" + String.join("\n", urls.subList(1, urls.size()));
                notes = notes.isEmpty() ? others : notes + "\n\n" + others;
                warn(Code.ROW_URLS_TO_NOTES, "Line " + line + ": " + (urls.size() - 1) + " further URL(s) moved to the notes",
                        Map.of("line", line, "count", urls.size() - 1));
            }
        }
        String username = text(row, columns.username());
        String email = text(row, columns.email());
        if (username.isEmpty()) {
            username = email;
        } else if (!email.isEmpty() && !email.equalsIgnoreCase(username)) {
            String emailLine = EMAIL + " " + email;
            notes = notes.isEmpty() ? emailLine : notes + "\n\n" + emailLine;
        }
        String site = text(row, columns.site());
        if (site.isEmpty()) {
            site = Hosts.siteOf(url);
        }
        if (site.isEmpty()) {
            site = NO_NAME;
        }
        char[] totp = columns.totp() >= 0 && !isBlank(row.field(columns.totp())) ? totp(row.field(columns.totp()), line)
                : null;
        Fields fields = new Fields(line,
                limit(site, EntryDraft.MAX_SITE_LENGTH, "site", line),
                limit(url, EntryDraft.MAX_URL_LENGTH, "URL", line),
                limit(username, EntryDraft.MAX_USERNAME_LENGTH, "username", line),
                limit(notes, EntryDraft.MAX_NOTES_LENGTH, "notes", line));
        fields.fitIntoBudget();
        Token token = token(row, line);
        List<String> tags = tags(row, line);
        boolean favorite = columns.favorite() >= 0 && isTrue(text(row, columns.favorite()));
        boolean reprompt = columns.reprompt() >= 0 && text(row, columns.reprompt()).equals("1");
        if (totp != null && !fits(fields, password, token, totp, tags, favorite, reprompt)) {
            Arrays.fill(totp, '\0');
            totp = null;
            warn(Code.ROW_OTP_TOO_LARGE, "Line " + line + ": one-time code not imported, the entry would be too large",
                    Map.of("line", line));
            lost.add(TOTP_TOO_LARGE);
        }
        if (!tags.isEmpty() && !fits(fields, password, token, totp, tags, favorite, reprompt)) {
            tags = List.of();
            warn(Code.ROW_TAGS_TOO_LARGE, "Line " + line + ": tags not imported, the entry would be too large",
                    Map.of("line", line));
            lost.add(TAGS_TOO_LARGE);
        }
        return Optional.of(new ImportedLogin(line, fields.site, fields.url, fields.username, fields.notes,
                Arrays.copyOf(password, password.length), token, totp, tags, favorite, reprompt));
    }

    /** What the summary calls a skipped row of a type other than login; never the value itself. */
    static What itemType(String type) {
        String kind = switch (type.toLowerCase(Locale.ROOT).replaceAll("[ _-]", "")) {
            case "note", "securenote" -> "note";
            case "card", "creditcard" -> "card";
            case "identity" -> "identity";
            case "alias" -> "alias";
            case "sshkey" -> "sshKey";
            case "wifi" -> "wifi";
            default -> "other";
        };
        String what = switch (kind) {
            case "note" -> "Secure notes";
            case "card" -> "Cards";
            case "identity" -> "Identities";
            case "alias" -> "Email aliases";
            case "sshKey" -> "SSH keys";
            case "wifi" -> "Wi-Fi networks";
            default -> "Other items";
        };
        return What.of(Code.LOST_ITEM_TYPE, what + " (not a login)", Map.of("type", kind));
    }

    /**
     * The tags of a row: the folder or vault name as one tag, or 1Password's list of tags, each as the text of a
     * tag (no comma or control characters, at most {@value BitwardenJson#MAX_TAG} characters), at most
     * {@value BitwardenJson#MAX_TAGS}, each once.
     */
    private List<String> tags(CsvRow row, int line) {
        if (columns.tags() < 0) {
            return List.of();
        }
        String value = text(row, columns.tags());
        List<String> names = columns.tagList() ? Arrays.asList(value.split("[,;\\n\\r]")) : List.of(value);
        List<String> tags = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String name : names) {
            String tag = BitwardenJson.tagText(name);
            if (tag.length() > BitwardenJson.MAX_TAG) {
                warn(Code.ROW_TAG_SHORTENED, "Line " + line + ": a tag shortened to " + BitwardenJson.MAX_TAG + " characters",
                        Map.of("line", line, "max", BitwardenJson.MAX_TAG));
                lost.add(SHORTENED);
                tag = BitwardenJson.truncate(tag, BitwardenJson.MAX_TAG).strip();
            }
            if (tag.isEmpty() || !seen.add(Normalizer.normalize(tag, Normalizer.Form.NFC).toLowerCase(Locale.ROOT))) {
                continue;
            }
            if (tags.size() == BitwardenJson.MAX_TAGS) {
                warn(Code.ROW_TAGS_BEYOND, "Line " + line + ": tags beyond " + BitwardenJson.MAX_TAGS + " not imported",
                        Map.of("line", line, "max", BitwardenJson.MAX_TAGS));
                lost.add(TOO_MANY_TAGS);
                break;
            }
            tags.add(tag);
        }
        return List.copyOf(tags);
    }

    /**
     * The one-time code of a row as the vault keeps it (an {@code otpauth://totp/} URI, also made
     * from a bare base32 key), or null with a warning if it is refused. Never becomes a String.
     */
    private char[] totp(char[] value, int line) {
        byte[] utf8 = Secret.encodeUtf8(value);
        byte[] uri = null;
        try {
            uri = OtpUri.normalise(utf8);
            return Utf8.decode(uri);
        } catch (InvalidOtpException e) {
            warn(Code.ROW_OTP_INVALID, "Line " + line + ": one-time code not imported: " + lower(e.getMessage()),
                    Map.of("line", line, "cause", app.hatchlock.message.Coded.nested(e)));
            lost.add(INVALID_TOTP);
            return null;
        } catch (Utf8.InvalidUtf8Exception e) {
            warn(Code.ROW_OTP_INVALID, "Line " + line + ": one-time code not imported", Map.of("line", line));
            lost.add(INVALID_TOTP);
            return null;
        } finally {
            Arrays.fill(utf8, (byte) 0);
            if (uri != null) {
                Arrays.fill(uri, (byte) 0);
            }
        }
    }

    /**
     * Whether the login with its one-time code (null if none), tags and flags fits an entry of the vault (the byte
     * limit of format 7).
     */
    private static boolean fits(Fields fields, char[] password, Token token, char[] totp, List<String> tags,
                                boolean favorite, boolean reprompt) {
        try (ImportItem item = ImportPlan.item(fields.site, fields.url, fields.username, fields.notes,
                Arrays.copyOf(password, password.length), token, totp == null ? null : Arrays.copyOf(totp, totp.length),
                tags, favorite, reprompt, 0)) {
            item.check();
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private void warn(Code code, String message, Map<String, Object> data) {
        warnings.add(Notice.of(code, message, data));
    }

    /** The part of a login a warning names: {@code site}, {@code url}, {@code username} or {@code notes}. */
    private static String partKey(String label) {
        return label.equals("URL") ? "url" : label;
    }

    private static String lower(String message) {
        return message.isEmpty() ? message : Character.toLowerCase(message.charAt(0)) + message.substring(1);
    }

    /**
     * The token of a generated entry, from the line {@code hatchlock-token: spm1:...} of the
     * custom fields of a Hatchlock export; null if there is none. An unreadable token is
     * reported and ignored: the login is then imported with its password as a saved one.
     */
    private Token token(CsvRow row, int line) {
        if (columns.fields() < 0) {
            return null;
        }
        // The cell may hold secret custom fields ("pin: 1234"): it is read on its char[] and never becomes a
        // String; only the token, which is not secret, does.
        char[] cell = row.field(columns.fields());
        char[] prefix = (CsvExport.TOKEN_FIELD + ": ").toCharArray();
        Token token = null;
        boolean seen = false;
        int start = 0;
        while (start <= cell.length) {
            int end = start;
            while (end < cell.length && !isLineBreak(cell[end])) {
                end++;
            }
            if (!seen && startsWith(cell, start, end, prefix)) {
                seen = true;
                try {
                    token = TokenCodec.decode(new String(cell, start + prefix.length, end - start - prefix.length).strip());
                } catch (InvalidTokenException | RuntimeException e) {
                    warn(Code.ROW_BAD_TOKEN, "Line " + line + ": the Hatchlock token is not readable; imported as a saved"
                            + " password", Map.of("line", line));
                    lost.add(BAD_TOKEN);
                }
            } else if (!isBlank(cell, start, end)) {
                lost.add(customFields); // any other custom field is not imported
            }
            start = end + 1;
        }
        return token;
    }

    /** The line breaks of {@code \\R} that a cell can hold. */
    private static boolean isLineBreak(char c) {
        return c == '\n' || c == '\r' || c == '\u000B' || c == '\f' || c == '\u0085' || c == '\u2028' || c == '\u2029';
    }

    private static boolean startsWith(char[] cell, int start, int end, char[] prefix) {
        if (end - start < prefix.length) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            if (cell[start + i] != prefix[i]) {
                return false;
            }
        }
        return true;
    }

    private static boolean isBlank(char[] cell, int start, int end) {
        for (int i = start; i < end; i++) {
            if (!Character.isWhitespace(cell[i])) {
                return false;
            }
        }
        return true;
    }

    /** More fields than the header, not counting empty ones at the end (a trailing separator). */
    private boolean hasExtraFields(CsvRow row) {
        for (int i = headerSize; i < row.size(); i++) {
            if (row.field(i).length > 0) {
                return true;
            }
        }
        return false;
    }

    /** Metadata only (never the password or the one-time code column): trimmed String, "" for an absent column. */
    private static String text(CsvRow row, int column) {
        return column < 0 ? "" : new String(row.field(column)).strip();
    }

    /** Checked on the char[] directly, so that a one-time password secret never becomes a String. */
    private static boolean isBlank(char[] field) {
        for (char c : field) {
            if (!Character.isWhitespace(c)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isTrue(String value) {
        return value.equalsIgnoreCase("true") || value.equals("1") || value.equalsIgnoreCase("yes");
    }

    /**
     * Bitwarden separates several URIs of one login with commas, Proton Pass with a comma and a
     * space (newlines are tolerated too).
     */
    private static List<String> splitUrls(String urls) {
        List<String> result = new ArrayList<>();
        for (String part : urls.split("[,\\n\\r]")) {
            if (!part.isBlank()) {
                result.add(part.strip());
            }
        }
        return result;
    }

    private String limit(String value, int max, String label, int line) {
        if (value.length() <= max) {
            return value;
        }
        warn(Code.ROW_TRUNCATED, "Line " + line + ": " + label + " truncated to " + max + " characters",
                Map.of("line", line, "what", partKey(label), "max", max));
        lost.add(SHORTENED);
        return cut(value, max).strip();
    }

    /** The longest prefix of at most {@code max} chars that does not split a surrogate pair. */
    private static String cut(String value, int max) {
        int end = Character.isHighSurrogate(value.charAt(max - 1)) ? max - 1 : max;
        return value.substring(0, end);
    }

    /** The four metadata fields of one login, shortened until they fit the vault's byte budget. */
    private final class Fields {
        private final int line;
        private String site;
        private String url;
        private String username;
        private String notes;

        Fields(int line, String site, String url, String username, String notes) {
            this.line = line;
            // strict UTF-8 decoding and surrogate-aware cutting: no unpaired surrogates here
            this.site = site;
            this.url = url;
            this.username = username;
            this.notes = notes;
        }

        void fitIntoBudget() {
            int excess = EntryDraft.encodedLength(site, url, username, notes) - EntryDraft.MAX_ENCODED_LENGTH;
            if (excess <= 0) {
                return;
            }
            // longest and least important first; the site stays non-empty
            notes = shorten(notes, excess, "notes");
            excess = EntryDraft.encodedLength(site, url, username, notes) - EntryDraft.MAX_ENCODED_LENGTH;
            url = shorten(url, excess, "URL");
            excess = EntryDraft.encodedLength(site, url, username, notes) - EntryDraft.MAX_ENCODED_LENGTH;
            username = shorten(username, excess, "username");
            excess = EntryDraft.encodedLength(site, url, username, notes) - EntryDraft.MAX_ENCODED_LENGTH;
            site = shorten(site, excess, "site");
            if (site.isEmpty()) {
                site = NO_NAME;
            }
        }

        /** Drops whole code points from the end until {@code excess} bytes are freed (or nothing is left). */
        private String shorten(String value, int excess, String label) {
            if (excess <= 0 || value.isEmpty()) {
                return value;
            }
            int end = value.length();
            int freed = 0;
            while (end > 0 && freed < excess) {
                int codePoint = value.codePointBefore(end);
                freed += EntryDraft.encodedLength(codePoint);
                end -= Character.charCount(codePoint);
            }
            warn(Code.ROW_SHORTENED, "Line " + line + ": " + label + " shortened to fit the vault (too many special"
                    + " characters)", Map.of("line", line, "what", partKey(label)));
            lost.add(SHORTENED);
            return value.substring(0, end).strip();
        }
    }
}
