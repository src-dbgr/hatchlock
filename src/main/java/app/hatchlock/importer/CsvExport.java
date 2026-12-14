package app.hatchlock.importer;

import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import app.hatchlock.password.Password;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryExport;
import app.hatchlock.vault.VaultCorruptedException;
import app.hatchlock.vault.VaultService;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Writes all entries with their current passwords as a CSV file in Bitwarden's format, so
 * Bitwarden (and this app's own CSV import) can read it:
 * <pre>
 * folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
 * </pre>
 * {@code type} is {@code note} for an entry of the kind note and {@code login} for every other entry
 * (Bitwarden's CSV knows no other types); {@code name} is the site (the title), {@code login_uri} the
 * URL. {@code folder}, {@code favorite} and {@code login_totp} stay empty, {@code reprompt} is 0.
 * {@code login_password} is the current password, derived for a generated entry, and empty for an entry
 * without a password (a note, a card, ...): such an entry never fails the export.
 * <p>
 * {@code notes} holds the notes. {@code fields} holds Bitwarden custom fields, one {@code name: value} per line: for a
 * generated entry {@code hatchlock-token: spm1:...} ({@link #TOKEN_FIELD}), the entry's token, then every
 * field of the entry (text, hidden - with its value, like the password -, date, one-time code) as label and value.
 * A field of a kind of a later version is not exported (neither its value nor its secret records: only that version
 * knows what they hold); it is named in the warnings. A field that this line format cannot carry intact (a line break in its
 * label or value, or {@code ": "} in its value, where Bitwarden splits a line) is appended to the notes
 * instead, as its label, a colon and a line break, then the value, so nothing is lost.
 * <p>
 * Tokens are not secret (DESIGN.md, section 1). Bitwarden imports the token as a text field, other
 * managers ignore the column; this app's import uses it to recreate the entry as a generated one, but only
 * if the vault derives exactly the exported password from it (the same vault, or a token whose key the
 * vault has; see {@code VaultService.importAll}). Otherwise the password is imported as a saved one.
 * Previous passwords are not exported: Bitwarden's CSV format has no column for them. Every field is quoted
 * (RFC 4180, quotes doubled), lines end with CRLF, the encoding is UTF-8 without byte
 * order mark. Values are written as they are; the file is meant for import into a password
 * manager, not for a spreadsheet (which might interpret values starting with {@code =}).
 * <p>
 * Passwords and hidden values never become {@link String}s: the CSV is built in a {@code byte[]} that is
 * wiped after writing, and every intermediate buffer is wiped as well.
 */
public final class CsvExport {

    public static final String HEADER =
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp";

    /** Name of the Bitwarden custom field that carries the token of a generated entry. */
    public static final String TOKEN_FIELD = "hatchlock-token";

    private CsvExport() {
    }

    /**
     * Builds the CSV for {@code entries} of an unlocked vault. The caller wipes the result. A value that cannot be
     * opened (a damaged secret record) is left out and the export goes on; {@code skipped} gets
     * {@code "<title>: <label>"} for each, {@code "<title>: password"} for a password. A field of a kind of a later
     * version is left out and named in {@code warnings} ({@link Code#EXPORT_FIELD_OF_NEWER_VERSION}).
     */
    public static byte[] build(VaultService vault, List<Entry> entries, List<String> skipped, List<Notice> warnings) {
        try (WipingBuffer out = new WipingBuffer()) {
            out.append(HEADER.getBytes(UTF_8));
            out.append(CRLF);
            for (Entry entry : entries) {
                try (EntryExport export = vault.exportOf(entry.id())) {
                    export.skipped().forEach(label -> skipped.add(entry.draft().site() + ": " + label));
                    newerFields(entry, export, warnings);
                    row(out, vault, entry, export, skipped);
                }
            }
            return out.toByteArray();
        }
    }

    /**
     * Adds a warning ({@link Code#EXPORT_FIELD_OF_NEWER_VERSION}) for each field of a kind of a later version: the
     * export leaves out its value, which only that version can interpret.
     */
    static void newerFields(Entry entry, EntryExport export, List<Notice> warnings) {
        String title = BitwardenJson.shown(entry.draft().site(), 60);
        for (String newer : export.newer()) {
            String label = BitwardenJson.shown(newer, 60);
            warnings.add(Notice.of(Code.EXPORT_FIELD_OF_NEWER_VERSION, title + ": the field \"" + label
                    + "\" is of a newer Hatchlock version and is not exported", Map.of("title", title, "label", label)));
        }
    }

    /** The current password, or null (and the entry named in {@code skipped}) if it cannot be opened or derived. */
    static Password passwordOrSkip(VaultService vault, Entry entry, List<String> skipped) {
        try {
            return vault.password(entry.id());
        } catch (VaultCorruptedException e) {
            skipped.add(entry.draft().site() + ": password");
            return null;
        } catch (IllegalStateException e) {
            if (vault.state() != VaultService.State.UNLOCKED) {
                throw e; // locked meanwhile: the export fails rather than leave out every password
            }
            skipped.add(entry.draft().site() + ": password"); // no key for its token
            return null;
        }
    }

    private static void row(WipingBuffer out, VaultService vault, Entry entry, EntryExport export, List<String> skipped) {
        out.field("", true);                                                    // folder
        out.field("", true);                                                    // favorite
        out.field(NOTE_KIND.equals(export.kind()) ? "note" : "login", true);   // type
        out.field(entry.draft().site(), true);                                  // name
        try (WipingBuffer notes = new WipingBuffer(); WipingBuffer fields = new WipingBuffer()) {
            notes.append(entry.draft().notes().getBytes(UTF_8));
            Token token = entry.token();
            if (token != null) {
                fields.append((TOKEN_FIELD + ": " + TokenCodec.encode(token)).getBytes(UTF_8));
            }
            for (EntryExport.Field field : export.fields()) {
                char[] value = field.value().characters();
                if (fitsOneLine(field.label(), value)) {
                    if (fields.length > 0) {
                        fields.append(LF);
                    }
                    fields.append((field.label() + ": ").getBytes(UTF_8));
                    fields.chars(value);
                } else { // kept whole in the notes
                    notes.paragraph();
                    notes.append((field.label() + ":").getBytes(UTF_8));
                    notes.append(LF);
                    notes.chars(value);
                }
            }
            out.quoted(notes.bytes, notes.length);                              // notes
            out.append(COMMA);
            out.quoted(fields.bytes, fields.length);                            // fields
            out.append(COMMA);
        }
        out.field("0", true);                                                   // reprompt
        out.field(entry.draft().url(), true);                                   // login_uri
        out.field(entry.draft().username(), true);                              // login_username
        Password password = export.hasPassword() ? passwordOrSkip(vault, entry, skipped) : null;
        if (password != null) {
            try (password) {
                out.chars(password.characters(), true);                         // login_password
            }
        } else {
            out.quoted(new byte[0], 0);                                         // login_password: none
        }
        out.append(COMMA);
        out.field("", false);                                                   // login_totp
        out.append(CRLF);
    }

    /** The entry kind written as Bitwarden's type {@code note}. */
    private static final String NOTE_KIND = "note";

    /**
     * Whether {@code label: value} survives as one line of Bitwarden's {@code fields} column: no line break
     * anywhere, and no {@code ": "} in the value (Bitwarden splits the line at the last one).
     */
    private static boolean fitsOneLine(String label, char[] value) {
        if (label.indexOf('\n') >= 0 || label.indexOf('\r') >= 0) {
            return false;
        }
        for (int i = 0; i < value.length; i++) {
            char c = value[i];
            if (c == '\n' || c == '\r' || c == '\u2028' || c == '\u2029' || c == '\u0085'
                    || (c == ':' && i + 1 < value.length && value[i + 1] == ' ')) {
                return false;
            }
        }
        return true;
    }

    /**
     * Writes {@code csv} to a new file that only the owner can read and write (600 where the
     * file system supports it). Never overwrites.
     *
     * @throws IllegalArgumentException if the file exists already
     * @throws IOException              if it cannot be written
     */
    /** Writes the content of a new file as a stream. */
    @FunctionalInterface
    public interface Content {
        void writeTo(java.io.OutputStream out) throws IOException;
    }

    /**
     * {@link #writeNewFile(Path, byte[])} for a content written as a stream (permissions 600, never overwriting);
     * if writing fails, the partial file is deleted.
     */
    public static void writeNewFile(Path file, Content content) throws IOException {
        boolean posix = file.toAbsolutePath().getFileSystem().supportedFileAttributeViews().contains("posix");
        FileAttribute<?>[] attributes = posix
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))}
                : new FileAttribute<?>[0];
        FileChannel channel;
        try {
            channel = FileChannel.open(file, java.util.Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                    attributes);
        } catch (FileAlreadyExistsException e) {
            throw new IllegalArgumentException("The file " + file + " exists already; an export never overwrites a file", e);
        }
        boolean done = false;
        try (channel; java.io.OutputStream out = new java.io.BufferedOutputStream(
                java.nio.channels.Channels.newOutputStream(channel), 64 * 1024)) {
            content.writeTo(out);
            out.flush();
            channel.force(true);
            done = true;
        } finally {
            if (!done) {
                java.nio.file.Files.deleteIfExists(file);
            }
        }
    }

    public static void writeNewFile(Path file, byte[] csv) throws IOException {
        boolean posix = file.toAbsolutePath().getFileSystem().supportedFileAttributeViews().contains("posix");
        FileAttribute<?>[] attributes = posix
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))}
                : new FileAttribute<?>[0];
        try (FileChannel channel = FileChannel.open(file,
                java.util.Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE), attributes)) {
            ByteBuffer buffer = ByteBuffer.wrap(csv);
            while (buffer.hasRemaining()) {
                channel.write(buffer);
            }
            channel.force(true);
        } catch (FileAlreadyExistsException e) {
            throw new IllegalArgumentException("The file " + file + " exists already; an export never overwrites a file", e);
        }
    }

    private static final byte[] CRLF = {'\r', '\n'};
    private static final byte[] LF = {'\n'};
    private static final byte[] COMMA = {','};

    /** A growing byte buffer that wipes every array it discards, and itself on close. */
    private static final class WipingBuffer implements AutoCloseable {

        private byte[] bytes = new byte[4096];
        private int length = 0;

        void append(byte[] data) {
            append(data, 0, data.length);
        }

        void append(byte[] data, int offset, int count) {
            ensure(count);
            System.arraycopy(data, offset, bytes, length, count);
            length += count;
        }

        void append(byte b) {
            ensure(1);
            bytes[length++] = b;
        }

        /** A quoted field, followed by a comma unless it is the last one. */
        void field(String value, boolean comma) {
            quoted(value.getBytes(UTF_8));
            if (comma) {
                append(COMMA);
            }
        }

        /** {@code "value"} with every quote doubled. */
        void quoted(byte[] value) {
            quoted(value, value.length);
        }

        /** The first {@code count} bytes of {@code value}, quoted. */
        void quoted(byte[] value, int count) {
            append((byte) '"');
            for (int i = 0; i < count; i++) {
                byte b = value[i];
                if (b == '"') {
                    append((byte) '"');
                }
                append(b);
            }
            append((byte) '"');
        }

        /** The UTF-8 of {@code value} (a password or a hidden value), every intermediate buffer wiped. */
        void chars(char[] value) {
            byte[] utf8 = Secret.encodeUtf8(value);
            try {
                append(utf8);
            } finally {
                Arrays.fill(utf8, (byte) 0);
            }
        }

        /** {@link #chars(char[])}, quoted. */
        void chars(char[] value, boolean quote) {
            byte[] utf8 = Secret.encodeUtf8(value);
            try {
                if (quote) {
                    quoted(utf8);
                } else {
                    append(utf8);
                }
            } finally {
                Arrays.fill(utf8, (byte) 0);
            }
        }

        /** A blank line before what follows, unless nothing is there yet. */
        void paragraph() {
            if (length > 0) {
                append(LF);
                append(LF);
            }
        }

        private void ensure(int extra) {
            if (length + extra <= bytes.length) {
                return;
            }
            byte[] larger = Arrays.copyOf(bytes, Math.max(bytes.length * 2, length + extra));
            Arrays.fill(bytes, (byte) 0);
            bytes = larger;
        }

        byte[] toByteArray() {
            return Arrays.copyOf(bytes, length);
        }

        @Override
        public void close() {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
