package app.hatchlock.importer;

import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import app.hatchlock.vault.Entry;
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

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Writes all entries with their current passwords as a CSV file in Bitwarden's format, so
 * Bitwarden (and this app's own CSV import) can read it:
 * <pre>
 * folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
 * </pre>
 * Every row is a {@code login}; {@code name} is the site, {@code login_uri} the URL.
 * {@code folder}, {@code favorite} and {@code login_totp} stay empty, {@code reprompt} is 0.
 * {@code login_password} is the current password, derived for a generated entry.
 * <p>
 * For a generated entry, {@code fields} holds one Bitwarden custom field,
 * {@code hatchlock-token: spm1:...} ({@link #TOKEN_FIELD}), the entry's token. Tokens are not
 * secret (DESIGN.md, section 1). Bitwarden imports it as a text field, other managers ignore the
 * column; this app's import uses it to recreate the entry as a generated one, but only if the
 * vault derives exactly the exported password from it (the same vault, or a token whose key the
 * vault has; see {@code VaultService.importAll}). Otherwise the password is imported as a saved
 * one. Previous passwords are not exported: Bitwarden's CSV format has no column for them. Every field is quoted
 * (RFC 4180, quotes doubled), lines end with CRLF, the encoding is UTF-8 without byte
 * order mark. Values are written as they are; the file is meant for import into a password
 * manager, not for a spreadsheet (which might interpret values starting with {@code =}).
 * <p>
 * Passwords never become {@link String}s: the CSV is built in a {@code byte[]} that is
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
     * Builds the CSV for {@code entries} of an unlocked vault. The caller wipes the result.
     */
    public static byte[] build(VaultService vault, List<Entry> entries) {
        try (WipingBuffer out = new WipingBuffer()) {
            out.append(HEADER.getBytes(UTF_8));
            out.append(CRLF);
            for (Entry entry : entries) {
                out.field("", true);                        // folder
                out.field("", true);                        // favorite
                out.field("login", true);                   // type
                out.field(entry.draft().site(), true);      // name
                out.field(entry.draft().notes(), true);     // notes
                Token token = entry.token();                // fields
                out.field(token == null ? "" : TOKEN_FIELD + ": " + TokenCodec.encode(token), true);
                out.field("0", true);                       // reprompt
                out.field(entry.draft().url(), true);       // login_uri
                out.field(entry.draft().username(), true);  // login_username
                try (Password password = vault.password(entry.id())) {
                    byte[] utf8 = Secret.encodeUtf8(password.characters());
                    try {
                        out.quoted(utf8);                   // login_password
                    } finally {
                        Arrays.fill(utf8, (byte) 0);
                    }
                }
                out.append(COMMA);
                out.field("", false);                       // login_totp
                out.append(CRLF);
            }
            return out.toByteArray();
        }
    }

    /**
     * Writes {@code csv} to a new file that only the owner can read and write (600 where the
     * file system supports it). Never overwrites.
     *
     * @throws IllegalArgumentException if the file exists already
     * @throws IOException              if it cannot be written
     */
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
            append((byte) '"');
            for (byte b : value) {
                if (b == '"') {
                    append((byte) '"');
                }
                append(b);
            }
            append((byte) '"');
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
