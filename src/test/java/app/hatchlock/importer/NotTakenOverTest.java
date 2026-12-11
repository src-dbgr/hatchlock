package app.hatchlock.importer;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.TestVaults;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The summary of what an import does not take over ({@link ImportPreview#notImported()}), per format, with
 * hand-written files (no real data): the exact lines, never a value of the file in them, and what the import
 * now takes over (folders and tags as tags, favourites, re-prompt) arriving in the vault.
 */
class NotTakenOverTest {

    /** A value that marks every cell that must never appear in a summary. */
    private static final String SECRET = "TOPSECRET";

    @TempDir
    Path dir;

    private SqliteVault vault() {
        SqliteVault vault = new SqliteVault(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
        try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            TestVaults.create(vault, master);
        }
        return vault;
    }

    private static List<String> summary(ImportPreview plan) {
        List<String> lines = plan.notImported().stream().map(NotImported::toString).toList();
        for (String line : lines) {
            assertFalse(line.contains(SECRET), "a value in the summary: " + line);
        }
        return lines;
    }

    private static List<String> summary(String file) {
        try (ImportPreview plan = ImportFile.plan(file.getBytes(UTF_8), List.of(), DuplicateMode.SKIP)) {
            return summary(plan);
        }
    }

    private static EntryDetails details(SqliteVault vault, String title) {
        Entry entry = vault.entries().stream().filter(e -> e.draft().site().equals(title)).findFirst().orElseThrow();
        return vault.details(entry.id());
    }

    @Test
    void bitwardenCsvTakesOverFolderFavouriteAndRepromptAndReportsCustomFieldsAndNotes() {
        String csv = """
                folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
                Work,1,login,Mail,,"PIN: TOPSECRET-1",1,https://mail.example,alice,pw-mail,
                ,,login,Shop,,,0,https://shop.example,bob,pw-shop,
                "Private, old",,login,Forum,,"hatchlock-token: not-a-token
                Answer: TOPSECRET-2",,https://forum.example,carol,pw-forum,
                Work,,note,Shopping list,TOPSECRET-3,,,,,,
                """;
        SqliteVault vault = vault();
        try (ImportPreview plan = ImportFile.plan(csv.getBytes(UTF_8), vault.entries(), DuplicateMode.SKIP)) {
            assertEquals(FormatDetector.BITWARDEN, plan.format());
            assertEquals(List.of(
                    "Secure notes (not a login): 1 row",
                    "Custom fields (column fields): 2 rows",
                    "Hatchlock tokens that are not readable (imported as saved passwords): 1 row"), summary(plan));
            assertEquals(3, plan.importInto(vault).imported());
        }
        EntryDetails mail = details(vault, "Mail");
        assertEquals(List.of("Work"), mail.tags());
        assertTrue(mail.favorite());
        assertTrue(mail.reprompt());
        EntryDetails shop = details(vault, "Shop");
        try (Password password = vault.password(shop.id())) {
            assertArrayEquals("pw-shop".toCharArray(), password.characters());
        }
        assertEquals(List.of(), shop.tags());
        assertFalse(shop.favorite());
        assertFalse(shop.reprompt());
        assertEquals(List.of("Private old"), details(vault, "Forum").tags(), "a comma separates tags: it becomes a space");
    }

    @Test
    void onePasswordTakesOverTagsAndFavouritesAndCountsArchivedItems() {
        String csv = """
                Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes
                Bank,https://bank.example,alice,pw-bank,,true,false,"finance, Finance;family",
                Old,https://old.example,bob,TOPSECRET,,false,true,,
                Blog,https://blog.example,carol,pw-blog,,false,false,,
                """;
        SqliteVault vault = vault();
        try (ImportPreview plan = ImportFile.plan(csv.getBytes(UTF_8), vault.entries(), DuplicateMode.SKIP)) {
            assertEquals(FormatDetector.ONE_PASSWORD, plan.format());
            assertEquals(List.of("Archived items: 1 row"), summary(plan));
            assertEquals(2, plan.importInto(vault).imported());
        }
        EntryDetails bank = details(vault, "Bank");
        assertEquals(List.of("finance", "family"), bank.tags(), "each tag once, case-insensitively");
        assertTrue(bank.favorite());
        assertFalse(details(vault, "Blog").favorite());
    }

    @Test
    void protonPassTakesOverTheVaultAndReportsTimesAutofillAndOtherItemTypes() {
        String csv = """
                type,name,url,autofillUrls,email,username,password,note,totp,createTime,modifyTime,vault
                login,Mail,https://mail.example,https://mail.example (TOPSECRET),,alice,pw-mail,,,1700000000,1700000001,Personal
                login,Shop,https://shop.example,,,bob,pw-shop,,,1700000000,,Personal
                alias,TOPSECRET alias,,,a@alias.example,,,,,1700000000,,Personal
                creditCard,Card,,,,,,TOPSECRET,,,,Personal
                wifi,Home,,,,,,,,,,Personal
                """;
        SqliteVault vault = vault();
        try (ImportPreview plan = ImportFile.plan(csv.getBytes(UTF_8), vault.entries(), DuplicateMode.SKIP)) {
            assertEquals(FormatDetector.PROTON_PASS, plan.format());
            assertEquals(List.of(
                    "Email aliases (not a login): 1 row",
                    "Cards (not a login): 1 row",
                    "Wi-Fi networks (not a login): 1 row",
                    "Autofill settings of websites (column autofillUrls): 1 row",
                    "Creation and change times (columns createTime, modifyTime): 2 rows"), summary(plan));
            assertEquals(2, plan.importInto(vault).imported());
        }
        assertEquals(List.of("Personal"), details(vault, "Mail").tags());
        assertEquals(List.of("Personal"), details(vault, "Shop").tags());
    }

    @Test
    void firefoxReportsRealmFormAddressAndTimesButNotItsGuid() {
        String csv = """
                "url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"
                "https://a.example","alice","pw-a","","https://a.example","{1}","1700000000000","1700000000000","1700000000000"
                "https://b.example","bob","pw-b","TOPSECRET realm","","{2}","1700000000000","",""
                "https://c.example","carol","pw-c","","","{3}","","",""
                """;
        assertEquals(List.of(
                "HTTP authentication realms (column httpRealm): 1 row",
                "Form addresses (column formActionOrigin): 1 row",
                "Creation, use and change times (columns timeCreated, timeLastUsed, timePasswordChanged): 2 rows"),
                summary(csv));
    }

    @Test
    void aGenericCsvNamesEveryColumnItDoesNotReadByItsHeader() {
        String csv = """
                Title;User;Password;Folder;Secret question;tags;;Title
                Forum;me;pw-1;Work;TOPSECRET-1;a;;TOPSECRET-2
                Shop;me;pw-2;;;;TOPSECRET-3;
                Bank;me;;Money;TOPSECRET-4;;;
                """;
        assertEquals(List.of(
                "Rows without a password: 1 row",
                "Column \"Folder\": 1 row",
                "Column \"Secret question\": 1 row",
                "Column \"tags\": 1 row",
                "Column 7 (no header): 1 row",
                "Column \"Title\": 1 row"), summary(csv), "the second Title column is not read either");
    }

    @Test
    void browsersAndApplePasswordsLoseNothing() {
        assertEquals(List.of(), summary("""
                name,url,username,password,note
                Forum,https://forum.example,me,pw,a note
                """));
        assertEquals(List.of(), summary("""
                Title,URL,Username,Password,Notes,OTPAuth
                forum.example (me),https://forum.example/,me,pw,note,
                """));
    }

    @Test
    void valuesThatAreLeftOutOrShortenedAreCounted() {
        String csv = "name,url,username,password,otpauth\n"
                + "A,,me,pw-a,otpauth://totp/x?secret=TOPSECRET!!\n"
                + "B,," + "u".repeat(300) + ",pw-b,\n";
        assertEquals(List.of(
                "One-time codes that are not valid: 1 row",
                "Text shortened to fit the vault (name, website, username, notes or tag): 1 row"), summary(csv));
    }

    @Test
    void bitwardenJsonReportsAttachmentsPasskeysDatesAndSkippedItems() {
        String json = """
                {"encrypted": false, "folders": [], "items": [
                  {"type": 1, "name": "Mail", "creationDate": "2024-01-01T00:00:00Z", "revisionDate": "2024-02-01T00:00:00Z",
                   "attachments": [{"fileName": "TOPSECRET.pdf"}],
                   "login": {"username": "alice", "password": "pw-mail",
                             "uris": [{"match": 3, "uri": "https://mail.example"}],
                             "fido2Credentials": [{"keyValue": "TOPSECRET"}]}},
                  {"type": 2, "name": "Note", "notes": "text", "passwordHistory": [{"password": "TOPSECRET"}]},
                  {"type": 1, "name": "Trash", "deletedDate": "2024-03-01T00:00:00Z",
                   "login": {"username": "x", "password": "TOPSECRET"}},
                  {"type": 99, "name": "Future"},
                  "not an item",
                  {"type": 1, "name": "Codes", "login": {"username": "bob", "password": "pw", "totp": "TOPSECRET!!",
                   "uris": [{"match": null, "uri": "https://codes.example"}]}}
                ]}
                """;
        try (ImportPreview plan = ImportFile.plan(json.getBytes(UTF_8), List.of(), DuplicateMode.SKIP)) {
            assertEquals(BitwardenJson.FORMAT, plan.format());
            assertEquals(List.of(
                    "Items in the Bitwarden trash: 1 item",
                    "Items of a type this version does not know: 1 item",
                    "Items that are not a JSON object: 1 item",
                    "Attachments (not part of an export file): 1 item",
                    "Passkeys: 1 item",
                    "Creation and change dates: 1 item",
                    "Website match rules: 1 item",
                    "Previous passwords of entries that are not logins: 1 item",
                    "One-time codes that are not valid: 1 item"), summary(plan));
            assertEquals(3, plan.count());
            assertEquals(3, plan.skipped());
        }
    }

    @Test
    void theSummaryLineNamesTheUnit() {
        assertEquals("Passkeys: 1 item", new NotImported(BitwardenJson.PASSKEYS, 1, NotImported.ITEM).toString());
        assertEquals("Column \"A\": 2 rows", new NotImported(NotImported.What.of(app.hatchlock.message.Code.LOST_COLUMN, "Column \"A\"",
                java.util.Map.of("column", "A")), 2, NotImported.ROW).toString());
    }
}
