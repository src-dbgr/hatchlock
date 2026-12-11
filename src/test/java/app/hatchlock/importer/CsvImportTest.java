package app.hatchlock.importer;

import app.hatchlock.vault.Hosts;
import org.junit.jupiter.api.Test;

import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class CsvImportTest {

    private static ImportResult parse(String csv) {
        return CsvImport.parse(csv.getBytes(UTF_8));
    }

    private static void assertLogin(ImportedLogin login, String site, String url, String username, String notes,
                                    String password) {
        assertEquals(site, login.site());
        assertEquals(url, login.url());
        assertEquals(username, login.username());
        assertEquals(notes, login.notes());
        assertArrayEquals(password.toCharArray(), login.password());
    }

    @Test
    void theTokenOfAHatchlockExportIsReadFromTheCustomFields() throws Exception {
        String token = "spm1:AQABAAADBFpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpapaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaUgD-k1cQI";
        String csv = CsvExport.HEADER + "\r\n"
                + "\"\",\"\",\"login\",\"a.org\",\"\",\"other: x\nhatchlock-token: " + token + "\",\"0\",\"\",\"\",\"pw1\",\"\"\r\n"
                + "\"\",\"\",\"login\",\"b.org\",\"\",\"hatchlock-token: spm1:broken\",\"0\",\"\",\"\",\"pw2\",\"\"\r\n"
                + "\"\",\"\",\"login\",\"c.org\",\"\",\"\",\"0\",\"\",\"\",\"pw3\",\"\"\r\n";
        try (ImportResult result = parse(csv)) {
            assertEquals(app.hatchlock.token.TokenCodec.decode(token), result.logins().get(0).token());
            assertNull(result.logins().get(1).token());
            assertNull(result.logins().get(2).token());
            assertEquals(List.of("Line 4: the Hatchlock token is not readable; imported as a saved password"),
                    messages(result.warnings()));
        }
        // lines of the cell separated by CRLF; a secret custom field next to it is not imported
        try (ImportResult result = parse(CsvExport.HEADER + "\r\n"
                + "\"\",\"\",\"login\",\"d.org\",\"\",\"pin: 1234\r\nhatchlock-token: " + token + "\r\n\",\"0\",\"\",\"\",\"pw4\",\"\"\r\n")) {
            assertEquals(app.hatchlock.token.TokenCodec.decode(token), result.logins().getFirst().token());
            assertTrue(result.warnings().stream().noneMatch(w -> w.message().contains("1234")));
        }
        // other formats have no custom fields
        try (ImportResult result = parse("name,url,username,password\nx,,,hatchlock-token: " + token + "\n")) {
            assertNull(result.logins().getFirst().token());
        }
    }

    @Test
    void bitwarden() {
        String csv = """
                folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
                Social,1,login,Twitter,,,0,https://twitter.com,me@example.com,"pa,ss""word",
                ,,note,My secure note,"Body of the
                note",,0,,,,
                Work,,login,  GitLab  ,"VPN first",custom: x,0,"https://gitlab.example.com/users/sign_in,https://gitlab.example.com",alice, spaced ,otpauth://totp/x?secret=ABC
                ,,login,,,,0,https://www.github.com/login,bob,gh-secret,
                ,,card,Visa,,,0,,,,
                """;
        try (ImportResult result = parse(csv)) {
            assertEquals("Bitwarden", result.format());
            assertEquals(3, result.logins().size());
            assertEquals(2, result.skipped());
            assertLogin(result.logins().get(0), "Twitter", "https://twitter.com", "me@example.com", "", "pa,ss\"word");
            assertLogin(result.logins().get(1), "GitLab", "https://gitlab.example.com/users/sign_in", "alice",
                    "VPN first\n\nOther URLs:\nhttps://gitlab.example.com", " spaced ");
            assertLogin(result.logins().get(2), "github.com", "https://www.github.com/login", "bob", "", "gh-secret");
            assertEquals(List.of(
                    "Line 3: skipped, not a login item",
                    "Line 5: 1 further URL(s) moved to the notes",
                    "Line 5: one-time code not imported: the key must have 16 to 128 base32 characters (A-Z, 2-7), not 3",
                    "Line 7: skipped, not a login item"), messages(result.warnings()));
            assertNull(result.logins().get(1).totp(), "a refused code is left out, the login is imported");
        }
    }

    @Test
    void onePasswordCurrentExport() {
        String csv = """
                Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes
                Amazon,https://www.amazon.de/ap/signin,shopper@example.com,Amaz0n!,,true,false,shopping,"Prime
                renews in May"
                Bank,https://bank.example,12345678,s3cr3t,,false,false,,
                """;
        try (ImportResult result = parse(csv)) {
            assertEquals("1Password", result.format());
            assertLogin(result.logins().get(0), "Amazon", "https://www.amazon.de/ap/signin", "shopper@example.com",
                    "Prime\nrenews in May", "Amaz0n!");
            assertLogin(result.logins().get(1), "Bank", "https://bank.example", "12345678", "", "s3cr3t");
            assertEquals(List.of(), messages(result.warnings()));
        }
    }

    @Test
    void onePasswordOlderExport() {
        String csv = "Title,Website,Username,Password,Notes\r\nWiki,wiki.example.org,admin,adm1n,\r\n";
        try (ImportResult result = parse(csv)) {
            assertEquals("1Password", result.format());
            assertLogin(result.logins().getFirst(), "Wiki", "wiki.example.org", "admin", "", "adm1n");
        }
    }

    @Test
    void applePasswordsAndSafari() {
        // the header of the Passwords app (macOS 15, iOS 18) and of Safari from version 15
        String csv = "Title,URL,Username,Password,Notes,OTPAuth\r\n"
                + "example.com (alice),https://example.com/,alice,\"pa,ss\",\"two\nlines\","
                + "otpauth://totp/example.com:alice?secret=JBSWY3DPEHPK3PXP&issuer=example.com\r\n"
                + "shop.example (bob@example.org),https://shop.example/login,bob@example.org,s3cr3t,,\r\n";
        try (ImportResult result = parse(csv)) {
            assertEquals("Apple Passwords/Safari", result.format());
            assertLogin(result.logins().get(0), "example.com (alice)", "https://example.com/", "alice", "two\nlines", "pa,ss");
            assertLogin(result.logins().get(1), "shop.example (bob@example.org)", "https://shop.example/login",
                    "bob@example.org", "", "s3cr3t");
            assertEquals(List.of(), messages(result.warnings()));
            assertArrayEquals("otpauth://totp/example.com%3Aalice?secret=JBSWY3DPEHPK3PXP&issuer=example.com&algorithm=SHA1&digits=6&period=30"
                    .toCharArray(), result.logins().get(0).totp(), "the code, normalised as the vault keeps it");
            assertNull(result.logins().get(1).totp());
        }
        // older Safari
        try (ImportResult result = parse("Title,Url,Username,Password\nwiki.example (admin),https://wiki.example/,admin,adm1n\n")) {
            assertEquals("Apple Passwords/Safari", result.format());
            assertLogin(result.logins().getFirst(), "wiki.example (admin)", "https://wiki.example/", "admin", "", "adm1n");
        }
    }

    @Test
    void protonPass() {
        // current header (with autofillUrls); one row per item, only logins carry passwords
        String csv = "type,name,url,autofillUrls,email,username,password,note,totp,createTime,modifyTime,vault\r\n"
                + "login,Example,\"https://example.com/, https://login.example.com/\",\"[{\"\"url\"\":\"\"https://example.com/\"\",\"\"mode\"\":0}]\","
                + "me@example.com,me,pa55,\"remember\nthis\",otpauth://totp/Example:me?secret=JBSWY3DPEHPK3PXP,1707735320,1707735320,Personal\r\n"
                + "login,Mail,https://mail.example/,,mail@example.com,,ma1l,,,1707735320,1707735320,Personal\r\n"
                + "login,Same,https://same.example/,,same@example.com,same@example.com,s4me,,,1707735320,1707735320,Personal\r\n"
                + "note,A note,,,,,,Body,,1707735320,1707735320,Personal\r\n"
                + "alias,An alias,,,alias@example.net,,,,,1707735320,1707735320,Personal\r\n"
                + "creditCard,Visa,,,,,,\"{\"\"number\"\":\"\"4111\"\"}\",,1707735320,1707735320,Personal\r\n";
        try (ImportResult result = parse(csv)) {
            assertEquals("Proton Pass", result.format());
            assertEquals(3, result.logins().size());
            assertEquals(3, result.skipped());
            assertLogin(result.logins().get(0), "Example", "https://example.com/", "me",
                    "remember\nthis\n\nOther URLs:\nhttps://login.example.com/\n\nEmail: me@example.com", "pa55");
            assertLogin(result.logins().get(1), "Mail", "https://mail.example/", "mail@example.com", "", "ma1l");
            assertLogin(result.logins().get(2), "Same", "https://same.example/", "same@example.com", "", "s4me");
            assertEquals(List.of(
                    "Line 2: 1 further URL(s) moved to the notes",
                    "Line 6: skipped, not a login item", // the note of line 2 spans two lines
                    "Line 7: skipped, not a login item",
                    "Line 8: skipped, not a login item"), messages(result.warnings()));
        }
        assertNotNull(parse(csv).logins().getFirst().totp());
        // an old export: no email column, the username column holds the email
        try (ImportResult result = parse("type,name,url,username,password,note,totp,createTime,modifyTime\n"
                + "login,Old,https://old.example/,old@example.com,0ld,,,1650000000,1650000000\n")) {
            assertEquals("Proton Pass", result.format());
            assertLogin(result.logins().getFirst(), "Old", "https://old.example/", "old@example.com", "", "0ld");
        }
    }

    @Test
    void aSpreadsheetWithAppleLikeColumnsAndMoreIsNotLabelledApple() {
        try (ImportResult result = parse("Title,URL,Username,Password,Notes,OTPAuth,Folder\nx,https://x.example,u,p,,,\n")) {
            assertNotEquals("Apple Passwords/Safari", result.format());
        }
    }

    @Test
    void aBareBase32KeyBecomesAnOtpauthUriAndNeverAppearsInAWarning() {
        String csv = "Title,URL,Username,Password,Notes,OTPAuth\n"
                + "a.example (a),https://a.example/,a,pw,, gezd gnbv gy3t qojq gezd gnbv gy3t qojq \n"
                + "b.example (b),https://b.example/,b,pw,,otpauth://hotp/b?secret=GEZDGNBVGY3TQOJQ&counter=1\n";
        try (ImportResult result = parse(csv)) {
            assertArrayEquals("otpauth://totp/?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30"
                    .toCharArray(), result.logins().get(0).totp());
            assertNull(result.logins().get(1).totp());
            assertEquals(1, result.warnings().size());
            assertTrue(result.warnings().getFirst().message().startsWith("Line 3: one-time code not imported: "),
                    result.warnings().getFirst().message());
            assertFalse(result.warnings().getFirst().toString().contains("GEZDGNBVGY3TQOJQ"), "never the key");
            assertFalse(result.logins().get(0).toString().contains("GEZD"), "toString hides the code");
            result.close();
            assertArrayEquals(new char[result.logins().get(0).totp().length], result.logins().get(0).totp(), "close wipes the code");
        }
    }

    @Test
    void chromeWithNote() {
        String csv = """
                name,url,username,password,note
                accounts.google.com,https://accounts.google.com/signin,me@gmail.com,G00gle#,
                ,https://www.example.com:8443/login,user,pw,remember me
                """;
        try (ImportResult result = parse(csv)) {
            assertEquals("Chrome/Edge/Brave", result.format());
            assertLogin(result.logins().get(0), "accounts.google.com", "https://accounts.google.com/signin",
                    "me@gmail.com", "", "G00gle#");
            assertLogin(result.logins().get(1), "example.com", "https://www.example.com:8443/login", "user",
                    "remember me", "pw");
        }
    }

    @Test
    void chromeOlderWithoutNote() {
        try (ImportResult result = parse("name,url,username,password\nfoo.com,https://foo.com/,u,p")) {
            assertEquals("Chrome/Edge/Brave", result.format());
            assertLogin(result.logins().getFirst(), "foo.com", "https://foo.com/", "u", "", "p");
        }
    }

    @Test
    void firefox() {
        String csv = """
                "url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"
                "https://www.mozilla.org","fox","F1re""fox","","https://www.mozilla.org","{0e1b2c3d-1111-2222-3333-444455556666}","1700000000000","1700000000000","1700000000000"
                "https://intranet.example:8080","admin","basic-auth","Intranet","","{aa}","1","1","1"
                """;
        try (ImportResult result = parse(csv)) {
            assertEquals("Firefox", result.format());
            assertLogin(result.logins().get(0), "mozilla.org", "https://www.mozilla.org", "fox", "", "F1re\"fox");
            assertLogin(result.logins().get(1), "intranet.example", "https://intranet.example:8080", "admin", "",
                    "basic-auth");
        }
    }

    @Test
    void genericBySynonymsCaseInsensitiveAndTrimmed() {
        String csv = "﻿ Account , E-Mail ,PWD,Website,Comments,Account\n"
                + "Mail,me@example.com,m4il,https://mail.example,old account,ignored\n";
        try (ImportResult result = parse(csv)) {
            assertEquals("Generic CSV", result.format());
            assertLogin(result.logins().getFirst(), "Mail", "https://mail.example", "me@example.com", "old account",
                    "m4il");
        }
    }

    @Test
    void genericWithoutNameOrUrlValueGetsPlaceholder() {
        try (ImportResult result = parse("site,password\n,pw\n")) {
            assertEquals(LoginMapper.NO_NAME, result.logins().getFirst().site());
        }
    }

    @Test
    void rowsWithoutPasswordAreSkippedWithWarning() {
        try (ImportResult result = parse("name,url,username,password\na.com,,u,\nb.com,,u,p\nc.com\n")) {
            assertEquals(1, result.logins().size());
            assertEquals(2, result.skipped());
            assertEquals(List.of("Line 2: skipped, no password", "Line 4: skipped, no password"), messages(result.warnings()));
        }
    }

    @Test
    void longMetadataIsTruncatedWithWarning() {
        String csv = "name,url,username,password,note\n" + "s".repeat(250) + ",https://x.example/" + "p".repeat(3000)
                + ",u,pw," + "n".repeat(5000) + "\n";
        try (ImportResult result = parse(csv)) {
            ImportedLogin login = result.logins().getFirst();
            assertEquals(200, login.site().length());
            assertEquals(2000, login.url().length());
            assertEquals(4000, login.notes().length());
            assertEquals(List.of("Line 2: site truncated to 200 characters", "Line 2: URL truncated to 2000 characters",
                    "Line 2: notes truncated to 4000 characters"), messages(result.warnings()));
        }
    }

    @Test
    void fieldsFullOfEmojiAreShortenedToFitTheVault() {
        String emoji = "😀".repeat(2000); // 4000 chars, within the character limit, 24000 bytes stored
        String csv = "name,url,username,password,note\nsite,https://x.example,u,pw," + emoji + "\n";
        try (ImportResult result = parse(csv)) {
            ImportedLogin login = result.logins().getFirst();
            int encoded = app.hatchlock.vault.EntryDraft.encodedLength(login.site(), login.url(), login.username(), login.notes());
            assertTrue(encoded <= app.hatchlock.vault.EntryDraft.MAX_ENCODED_LENGTH, "fits: " + encoded);
            assertTrue(login.notes().length() > 2000, "only as much as needed is cut");
            assertFalse(Character.isHighSurrogate(login.notes().charAt(login.notes().length() - 1)), "no split emoji");
            assertDoesNotThrow(() -> new app.hatchlock.vault.EntryDraft(login.site(), login.url(), login.username(), login.notes()));
            assertEquals(List.of("Line 2: notes shortened to fit the vault (too many special characters)"), messages(result.warnings()));
        }
    }

    @Test
    void onePasswordArchivedItemsAreSkipped() {
        String csv = """
                Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes
                Old,https://old.example,me,old-pw,,false,true,,
                New,https://new.example,me,new-pw,,false,false,,
                """;
        try (ImportResult result = parse(csv)) {
            assertEquals(1, result.logins().size());
            assertEquals("New", result.logins().getFirst().site());
            assertEquals(1, result.skipped());
            assertEquals(List.of("Line 2: skipped, archived item"), messages(result.warnings()));
        }
    }

    @Test
    void semicolonSeparatedSpreadsheet() {
        String csv = "Name;URL;User;Password;Notes\nShop;https://shop.example;me;p,w;one, two\n";
        try (ImportResult result = parse(csv)) {
            assertEquals("Generic CSV", result.format());
            assertLogin(result.logins().getFirst(), "Shop", "https://shop.example", "me", "one, two", "p,w");
        }
    }

    /** An unquoted separator in a value would shift every later field: such a row is skipped. */
    @Test
    void rowsWithMoreFieldsThanTheHeaderAreSkipped() {
        String csv = "Name;URL;User;Password;Notes\nShop;https://shop.example;me;pw;a; b\n"
                + "Bank;https://bank.example;me;pw;\n" // a trailing separator is harmless
                + "Club;https://club.example;me;pw2\n"; // fewer fields: the notes are empty
        try (ImportResult result = parse(csv)) {
            assertEquals(List.of("Bank", "Club"), result.logins().stream().map(ImportedLogin::site).toList());
            assertEquals(1, result.skipped());
            assertEquals(List.of(
                    "Line 2: skipped, 6 fields but the header has 5 (a separator inside a value that is not quoted?)",
                    "Line 4: 4 fields but the header has 5; the missing ones are taken as empty"), messages(result.warnings()));
        }
    }

    /** Browsers and password managers export with commas: with semicolons it is a spreadsheet. */
    @Test
    void aSemicolonFileIsNeverLabelledAsABrowserExport() {
        try (ImportResult result = parse("name;url;username;password\nShop;https://shop.example;me;pw\n")) {
            assertEquals("Generic CSV", result.format());
            assertLogin(result.logins().getFirst(), "Shop", "https://shop.example", "me", "", "pw");
        }
        try (ImportResult result = parse("name,url,username,password\nShop,https://shop.example,me,pw\n")) {
            assertEquals("Chrome/Edge/Brave", result.format());
        }
        assertThrows(IllegalArgumentException.class, () -> parse("a;b;c\n1;2;3\n"));
    }

    @Test
    void aBlankOneTimeSecretIsNoWarning() {
        String csv = "name,url,username,password,otpauth\na,https://a.example,u,pw,   \n";
        try (ImportResult result = parse(csv)) {
            assertEquals(List.of(), messages(result.warnings()));
        }
    }

    @Test
    void headerOnlyGivesEmptyResult() {
        try (ImportResult result = parse("name,url,username,password\n")) {
            assertEquals(List.of(), result.logins());
            assertEquals(0, result.skipped());
        }
    }

    @Test
    void emptyAndUnknownFilesAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> parse(""));
        assertThrows(IllegalArgumentException.class, () -> parse("a,b,c\n1,2,3\n"));
    }

    @Test
    void errorMessagesNeverContainThePassword() {
        String secret = "Tr0ub4dor&3";
        // file without header: the first line is data
        IllegalArgumentException noHeader = assertThrows(IllegalArgumentException.class,
                () -> parse("example.com,https://example.com," + secret + "\n"));
        assertFalse(noHeader.getMessage().contains(secret), noHeader.getMessage());
        // malformed quoting directly around the password
        IllegalArgumentException malformed = assertThrows(IllegalArgumentException.class,
                () -> parse("name,url,username,password\na,b,c,\"" + secret + "\"" + secret + "\n"));
        assertFalse(malformed.getMessage().contains(secret), malformed.getMessage());
        IllegalArgumentException unterminated = assertThrows(IllegalArgumentException.class,
                () -> parse("name,url,username,password\na,b,c,\"" + secret + "\n"));
        assertFalse(unterminated.getMessage().contains(secret), unterminated.getMessage());
    }

    @Test
    void warningsAndToStringNeverContainThePassword() {
        String secret = "correct-horse";
        try (ImportResult result = parse("type,name,login_uri,login_username,login_password,login_totp\n"
                + "login,a,,u," + secret + ",TOTPSECRET\nnote,b,,u," + secret + ",\n")) {
            String text = result.warnings().stream().map(w -> w.message() + w.data()).toList() + "" + result + result.logins().getFirst();
            assertFalse(text.contains(secret), text);
            assertFalse(text.contains("TOTPSECRET"), text);
        }
    }

    @Test
    void closeZeroesThePasswords() {
        ImportResult result = parse("name,url,username,password\na,,,first\nb,,,second\n");
        List<char[]> passwords = result.logins().stream().map(ImportedLogin::password).toList();
        result.close();
        for (char[] password : passwords) {
            assertTrue(password.length > 0);
            for (char c : password) {
                assertEquals('\0', c);
            }
        }
    }

    @Test
    void inputIsNotModified() {
        byte[] csv = "name,url,username,password\na,,,p\n".getBytes(UTF_8);
        byte[] copy = csv.clone();
        CsvImport.parse(csv).close();
        assertArrayEquals(copy, csv);
    }

    @Test
    void hostDerivation() {
        assertEquals("example.com", Hosts.siteOf("https://user:pw@WWW.Example.com:443/path?q#f"));
        assertEquals("example.com", Hosts.siteOf("example.com/login"));
        assertEquals("com.app", Hosts.siteOf("android://hash@com.app/"));
        assertEquals("[::1]", Hosts.siteOf("http://[::1]:8080/"));
        assertEquals("", Hosts.siteOf(""));
    }

    private static List<String> messages(List<app.hatchlock.message.Notice> notices) {
        return notices.stream().map(app.hatchlock.message.Notice::message).toList();
    }
}
