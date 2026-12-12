package app.hatchlock.importer;

import java.util.Map;
import java.util.Set;

/**
 * Recognises the exporting password manager from the header row. Names are compared
 * case-insensitively after trimming; column order does not matter. Formats are tried
 * from the most to the least specific. Every known password manager and browser exports with
 * commas, so a semicolon-separated file (a spreadsheet) is always a generic CSV.
 */
final class FormatDetector {

    static final String BITWARDEN = "Bitwarden";
    static final String ONE_PASSWORD = "1Password";
    static final String CHROMIUM = "Chrome/Edge/Brave";
    static final String FIREFOX = "Firefox";
    static final String APPLE = "Apple Passwords/Safari";
    static final String PROTON_PASS = "Proton Pass";
    static final String GENERIC = "Generic CSV";

    private static final String[] SITE_SYNONYMS = {"name", "title", "site", "account", "service"};
    private static final String[] URL_SYNONYMS = {"url", "website", "web site", "uri", "login_uri"};
    private static final String[] USERNAME_SYNONYMS =
            {"username", "user name", "login_username", "user", "login", "login name", "email", "e-mail"};
    private static final String[] PASSWORD_SYNONYMS = {"password", "login_password", "pass", "passwd", "pwd"};
    private static final String[] NOTES_SYNONYMS = {"notes", "note", "comments", "comment", "extra"};

    private FormatDetector() {
    }

    /**
     * @throws IllegalArgumentException if no format fits; the message never repeats header
     *                                  cells, in case the first row is data rather than a header
     */
    static ColumnMapping detect(HeaderColumns header, char delimiter) {
        if (delimiter != ',') {
            return generic(header);
        }
        if (isBitwarden(header)) {
            return bitwarden(header);
        }
        if (isProtonPass(header)) {
            return protonPass(header);
        }
        if (isFirefox(header)) {
            return firefox(header);
        }
        if (isApple(header)) {
            return apple(header);
        }
        if (isOnePassword(header)) {
            return onePassword(header);
        }
        if (isChromium(header)) {
            return chromium(header);
        }
        return generic(header);
    }

    /**
     * Bitwarden: {@code folder,favorite,type,name,notes,fields,reprompt,login_uri,
     * login_username,login_password,login_totp}. One row per vault item; only rows with
     * type {@code login} are passwords (others are notes, cards, identities). The site is
     * the item name; {@code login_uri} may list several URLs separated by commas: the first
     * becomes the URL, the others are appended to the notes. The folder becomes a tag, {@code favorite}
     * the favourite flag and {@code reprompt} 1 the re-prompt flag. Custom fields are not imported (the
     * preview reports them), except the custom field {@code hatchlock-token} of a Hatchlock export (see
     * {@link CsvExport}).
     */
    private static boolean isBitwarden(HeaderColumns h) {
        return h.containsAll("type", "name", "login_uri", "login_username", "login_password");
    }

    private static ColumnMapping bitwarden(HeaderColumns h) {
        return new ColumnMapping(BITWARDEN, h.indexOf("name"), h.indexOf("login_uri"), h.indexOf("login_username"),
                h.indexOf("login_password"), h.indexOf("notes"), h.indexOf("login_totp"), h.indexOf("type"), -1, true,
                h.indexOf("fields"))
                .withExtras(h.indexOf("favorite"), h.indexOf("folder"), false, h.indexOf("reprompt"));
    }

    /**
     * Proton Pass: {@code type,name,url,autofillUrls,email,username,password,note,totp,createTime,
     * modifyTime,vault}; exports before mid-2026 lack {@code autofillUrls}, older ones {@code email}
     * (their {@code username} holds the email) and the oldest {@code vault}. One row per item; only
     * {@code login} rows are passwords (others are notes, aliases, cards, identities, SSH keys,
     * Wi-Fi). The site is the item name; {@code url} lists URLs separated by {@code ", "}: the
     * first becomes the URL, the others are appended to the notes ({@code autofillUrls} repeats
     * them with their autofill mode and is not read). A login with both a username and an email
     * gets the username, and the email in the notes. The one-time code becomes a TOTP field, the
     * vault name a tag; the times and {@code autofillUrls} are not imported (the preview reports them).
     */
    private static boolean isProtonPass(HeaderColumns h) {
        return h.containsAll("type", "name", "url", "username", "password", "note", "totp");
    }

    private static ColumnMapping protonPass(HeaderColumns h) {
        return new ColumnMapping(PROTON_PASS, h.indexOf("name"), h.indexOf("url"), h.indexOf("username"),
                h.indexOf("password"), h.indexOf("note"), h.indexOf("totp"), h.indexOf("type"), -1, true, -1,
                h.indexOf("email"))
                .withExtras(-1, h.indexOf("vault"), false, -1)
                .withDropped(Map.of(
                        "autofillurls", "Autofill settings of websites",
                        "createtime", "Creation and change times",
                        "modifytime", "Creation and change times"), Set.of());
    }

    /**
     * Apple Passwords (macOS 15, iOS 18) and Safari from version 15: exactly {@code Title,URL,
     * Username,Password,Notes,OTPAuth}; older Safari wrote {@code Title,Url,Username,Password}.
     * The title is Apple's display name, usually {@code host (username)}, and becomes the site
     * as it is. The one-time code ({@code OTPAuth}) becomes a TOTP field.
     */
    private static boolean isApple(HeaderColumns h) {
        boolean base = h.containsAll("title", "url", "username", "password");
        return base && (h.size() == 4 || h.size() == 6 && h.containsAll("notes", "otpauth"));
    }

    private static ColumnMapping apple(HeaderColumns h) {
        return new ColumnMapping(APPLE, h.indexOf("title"), h.indexOf("url"), h.indexOf("username"),
                h.indexOf("password"), h.indexOf("notes"), h.indexOf("otpauth"), -1, -1, false);
    }

    /**
     * Firefox: {@code url,username,password,httpRealm,formActionOrigin,guid,timeCreated,
     * timeLastUsed,timePasswordChanged}, every cell quoted. There is no name column: the
     * site is the host of the URL. Realm, form origin and timestamps are not imported (the
     * preview reports them); the GUID is Firefox's own id and ignored.
     */
    private static boolean isFirefox(HeaderColumns h) {
        return h.containsAll("url", "username", "password", "httprealm", "formactionorigin");
    }

    private static ColumnMapping firefox(HeaderColumns h) {
        return new ColumnMapping(FIREFOX, -1, h.indexOf("url"), h.indexOf("username"),
                h.indexOf("password"), -1, -1, -1, -1, false)
                .withDropped(Map.of(
                        "httprealm", "HTTP authentication realms",
                        "formactionorigin", "Form addresses",
                        "timecreated", "Creation, use and change times",
                        "timelastused", "Creation, use and change times",
                        "timepasswordchanged", "Creation, use and change times"), Set.of("guid"));
    }

    /**
     * 1Password (CSV; its complete export, the 1PUX file, is a ZIP archive that {@link ImportFile} recognises by
     * its content and {@link OnePasswordExport} reads): the current CSV export is {@code Title,Url,Username,Password,OTPAuth,Favorite,
     * Archived,Tags,Notes}; older versions write {@code Title,Website,Username,Password,Notes}.
     * The site is the title. Items with {@code Archived = true} are skipped with a warning (they
     * are hidden in 1Password as well). The one-time code becomes a TOTP field, the tags (separated by
     * commas, semicolons or line breaks) tags of the entry, {@code Favorite} the favourite flag.
     */
    private static boolean isOnePassword(HeaderColumns h) {
        return h.containsAll("title", "username", "password") && h.indexOf("url", "website") >= 0;
    }

    private static ColumnMapping onePassword(HeaderColumns h) {
        return new ColumnMapping(ONE_PASSWORD, h.indexOf("title"), h.indexOf("url", "website"),
                h.indexOf("username"), h.indexOf("password"), h.indexOf("notes"), h.indexOf("otpauth"), -1,
                h.indexOf("archived"), false)
                .withExtras(h.indexOf("favorite"), h.indexOf("tags"), true, -1);
    }

    /**
     * Chrome, Edge, Brave (and other Chromium browsers): exactly {@code name,url,username,
     * password,note}; versions before 2023 omit {@code note}. The name is usually the host.
     */
    private static boolean isChromium(HeaderColumns h) {
        boolean base = h.containsAll("name", "url", "username", "password");
        return base && (h.size() == 4 || (h.size() == 5 && h.containsAll("note")));
    }

    private static ColumnMapping chromium(HeaderColumns h) {
        return new ColumnMapping(CHROMIUM, h.indexOf("name"), h.indexOf("url"), h.indexOf("username"),
                h.indexOf("password"), h.indexOf("note"), -1, -1, -1, false);
    }

    /**
     * Any other spreadsheet: a password column (password, pass, passwd, pwd) and a name
     * (name, title, site, account, service) or URL (url, website, uri) column; username
     * (username, user, login, email, ...) and notes (notes, note, comment, ...) are optional.
     * Where several synonyms are present, the first in these lists wins. Every other column is
     * reported by its header as not imported.
     */
    private static ColumnMapping generic(HeaderColumns h) {
        if (h.indexOf(PASSWORD_SYNONYMS) < 0 || h.indexOf(SITE_SYNONYMS) < 0 && h.indexOf(URL_SYNONYMS) < 0) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.CSV_UNKNOWN_FORMAT, "Unrecognised CSV format: the first line must be a header with a "
                    + "password column and a name, title, site, URL or website column");
        }
        return new ColumnMapping(GENERIC, h.indexOf(SITE_SYNONYMS), h.indexOf(URL_SYNONYMS),
                h.indexOf(USERNAME_SYNONYMS), h.indexOf(PASSWORD_SYNONYMS), h.indexOf(NOTES_SYNONYMS),
                h.indexOf("otpauth", "login_totp"), -1, -1, false);
    }
}
