package app.hatchlock.importer;

import app.hatchlock.token.Token;

import java.util.Arrays;
import java.util.Objects;

/**
 * One login read from an export. The metadata is not secret and kept as trimmed
 * {@link String}s within the vault's length limits; the password is an owned
 * {@code char[]}, exactly as exported (not trimmed), and is wiped by {@link #close()}.
 *
 * @param line     line of the file on which the row starts
 * @param site     never empty: the entry name, else the URL host, else {@code "(no name)"}
 * @param url      "" if absent
 * @param username "" if absent
 * @param notes    "" if absent
 * @param password never empty; callers must not keep a reference after {@link #close()}
 * @param token    the token of a generated entry in a Hatchlock export, null otherwise
 * @param totp     the one-time code as a normalised {@code otpauth://totp/} URI, null if none; owned
 *                 like the password and wiped by {@link #close()}
 */
public record ImportedLogin(int line, String site, String url, String username, String notes, char[] password,
                            Token token, char[] totp) implements AutoCloseable {

    public ImportedLogin(int line, String site, String url, String username, String notes, char[] password) {
        this(line, site, url, username, notes, password, null, null);
    }

    public ImportedLogin(int line, String site, String url, String username, String notes, char[] password,
                         Token token) {
        this(line, site, url, username, notes, password, token, null);
    }

    public ImportedLogin {
        Objects.requireNonNull(site, "site");
        Objects.requireNonNull(url, "url");
        Objects.requireNonNull(username, "username");
        Objects.requireNonNull(notes, "notes");
        Objects.requireNonNull(password, "password");
    }

    @Override
    public void close() {
        Arrays.fill(password, '\0');
        if (totp != null) {
            Arrays.fill(totp, '\0');
        }
    }

    /** Never prints the password. */
    @Override
    public String toString() {
        return "ImportedLogin[line=" + line + ", site=" + site + ", url=" + url + ", username=" + username + ", password=***" + (totp == null ? "" : ", totp=***") + "]";
    }
}
