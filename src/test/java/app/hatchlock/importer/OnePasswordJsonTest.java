package app.hatchlock.importer;

import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.ImportItem;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The 1PUX import: every category of the hand-written export {@code onepassword/export.data} (fake data only, in the
 * shape of 1Password's documentation and the open-source importers of Bitwarden and KeePassXC) mapped to its kind,
 * roles and typed fields; previous passwords, archived and trashed items, unknown categories and field types, and
 * what is not taken over named in the summary and the warnings, never with a value.
 */
class OnePasswordJsonTest {

    private static String field(ImportItem item, int index) {
        FieldDraft field = item.fields().get(index);
        String value = field.secret() != null ? new String(field.secret()) : field.value();
        return field.kind() + "|" + field.label() + "|" + field.role() + "|" + value;
    }

    private static List<String> fields(ImportItem item) {
        return IntStream.range(0, item.fields().size()).mapToObj(i -> field(item, i)).toList();
    }

    private static EntryImportPlan plan(byte[] zip) {
        return (EntryImportPlan) ImportFile.plan(zip, List.of(), DuplicateMode.SKIP);
    }

    private static ImportItem titled(EntryImportPlan plan, String title) {
        return plan.items().stream().filter(item -> item.content().title().equals(title)).findFirst().orElseThrow();
    }

    private static String kindOf(EntryImportPlan plan, String title) {
        return titled(plan, title).content().kind();
    }

    @Test
    void everyCategoryBecomesAnEntryOfItsKind() throws Exception {
        try (EntryImportPlan plan = plan(OnePasswordFixtures.export())) {
            assertEquals(OnePasswordJson.FORMAT, plan.format());
            assertEquals(26, plan.count());
            assertEquals(1, plan.skipped(), "the trashed item");
            Map<String, String> kinds = Map.ofEntries(
                    Map.entry("Example Mail", EntryContent.LOGIN), // 001 Login
                    Map.entry("Router admin password", EntryContent.LOGIN), // 005 Password
                    Map.entry("Guest network note", EntryContent.NOTE), // 003 Secure Note
                    Map.entry("Test Visa", EntryContent.CARD), // 002 Credit Card
                    Map.entry("Alice Example", EntryContent.IDENTITY), // 004 Identity
                    Map.entry("Example Bank account", EntryContent.OTHER), // 101 Bank Account
                    Map.entry("Test database", EntryContent.OTHER), // 102 Database
                    Map.entry("Driver licence", EntryContent.IDENTITY), // 103 Driver License
                    Map.entry("Mail server account", EntryContent.OTHER), // 111 Email Account
                    Map.entry("Example Club", EntryContent.OTHER), // 105 Membership
                    Map.entry("Fishing licence", EntryContent.OTHER), // 104 Outdoor License
                    Map.entry("Passport", EntryContent.IDENTITY), // 106 Passport
                    Map.entry("Example Miles", EntryContent.OTHER), // 107 Reward Program
                    Map.entry("Build server", EntryContent.OTHER), // 110 Server
                    Map.entry("Social security", EntryContent.IDENTITY), // 108 Social Security Number
                    Map.entry("Example Editor", EntryContent.OTHER), // 100 Software License
                    Map.entry("Home router", EntryContent.OTHER), // 109 Wireless Router
                    Map.entry("Scanned contract", EntryContent.OTHER), // 006 Document
                    Map.entry("Example API", EntryContent.OTHER), // 112 API Credential
                    Map.entry("Test wallet", EntryContent.OTHER), // 115 Crypto Wallet
                    Map.entry("Check-up", EntryContent.OTHER), // 113 Medical Record
                    Map.entry("Deploy key", EntryContent.OTHER), // 114 SSH Key
                    Map.entry("Mystery item", EntryContent.OTHER)); // unknown
            kinds.forEach((title, kind) -> assertEquals(kind, kindOf(plan, title), title));
            plan.items().forEach(ImportItem::check);
        }
    }

    @Test
    void aLoginWithEverything() throws Exception {
        try (EntryImportPlan plan = plan(OnePasswordFixtures.export())) {
            ImportItem mail = titled(plan, "Example Mail");
            EntryContent c = mail.content();
            assertEquals("alice@example.org", c.username());
            assertArrayEquals("correct horse battery staple".toCharArray(), mail.password());
            assertEquals(List.of("https://mail.example.org/", "https://login.example.org/"), c.urls(),
                    "overview.url and overview.urls, each once");
            assertEquals("Mail account notes", c.notes());
            assertEquals(List.of("Personal", "email"), c.tags(), "the vault, then the tags; the tag Personal once");
            assertTrue(c.favorite(), "favIndex 1");
            assertEquals(List.of(
                    "text|remember||✓",
                    "hidden|Security: PIN||1234",
                    "totp|Security: one-time password||otpauth://totp/Example%3Aalice?secret=JBSWY3DPEHPK3PXP"
                            + "&issuer=Example&algorithm=SHA1&digits=6&period=30"), fields(mail),
                    "other form fields, and the fields of the user's own section labelled with it");
            assertEquals(List.of("old-password-1", "old-password-2", "old-password-3", "old-password-4",
                    "old-password-5"), mail.history().stream().map(String::new).toList(), "the newest five, newest first");
            assertEquals(1, mail.attachments().size());
            assertEquals("recovery-codes.txt", mail.attachments().getFirst().name());
            assertArrayEquals(OnePasswordFixtures.RECOVERY_CODES, mail.attachments().getFirst().content());

            ImportItem password = titled(plan, "Router admin password");
            assertArrayEquals("router-admin-fake".toCharArray(), password.password(), "details.password");
            assertEquals(List.of("router-old-fake"), password.history().stream().map(String::new).toList());

            ImportItem noPassword = titled(plan, "No password login");
            assertNull(noPassword.password());
            assertEquals(List.of("text|Username||carol"), fields(noPassword));
            assertEquals(List.of("https://nopass.example.test"), noPassword.content().urls());
        }
    }

    @Test
    void cardsAndIdentitiesKeepTheirRoles() throws Exception {
        try (EntryImportPlan plan = plan(OnePasswordFixtures.export())) {
            assertEquals(Boolean.TRUE, titled(plan, "Test Visa").content().reprompt(),
                    "an imported card asks for the master first");
            assertEquals(List.of(
                    "text|cardholder name|card.holder|Alice Example",
                    "text|type|card.brand|Visa",
                    "hidden|number|card.number|4111111111111111",
                    "hidden|verification number|card.cvv|123",
                    "date|expiry date|card.expiry|2028-12",
                    "date|valid from||2023-12",
                    "hidden|PIN|card.pin|9876",
                    "text|issuing bank||Example Bank",
                    "text|phone (toll free)||0800 000 000"), fields(titled(plan, "Test Visa")),
                    "built-in sections are not named; empty values are left out");
            assertEquals(List.of(
                    "text|Name|id.name|Alice Q Example",
                    "text|sex||female",
                    "date|birth date|id.birthdate|1990-01-01",
                    "text|occupation||Tester",
                    "text|company|id.company|Example AG",
                    "text|job title||QA",
                    "text|address|id.address|1 Example Street\n8000 Exampletown\nZH\nch",
                    "text|default phone|id.phone|+41 00 000 00 00",
                    "text|mobile||+41 00 000 00 01",
                    "text|username||alice",
                    "text|email|id.email|alice@example.org",
                    "text|email (provider)||example",
                    "text|reminder question||Pet?",
                    "hidden|reminder answer||fake-answer"), fields(titled(plan, "Alice Example")));
            assertTrue(fields(titled(plan, "Passport")).containsAll(List.of("hidden|number|id.document|X0000000",
                    "text|full name|id.name|Alice Example", "date|date of birth|id.birthdate|1990-01-01",
                    "date|expiry date||2030-01-01")));
            assertTrue(fields(titled(plan, "Driver licence")).containsAll(List.of("hidden|number|id.document|DL-000-111",
                    "date|expiry date||2030-01", "text|address|id.address|1 Example Street, Exampletown")));
            assertEquals(List.of("text|name|id.name|Alice Example", "hidden|number||000-00-0000"),
                    fields(titled(plan, "Social security")));
        }
    }

    @Test
    void otherCategoriesKeepTheirFieldsTyped() throws Exception {
        try (EntryImportPlan plan = plan(OnePasswordFixtures.export())) {
            assertTrue(fields(titled(plan, "Example Bank account")).containsAll(List.of(
                    "hidden|routing number||000000000", "hidden|account number||1234567890",
                    "hidden|IBAN||CH00 0000 0000 0000 0000 0", "hidden|PIN||4321", "text|SWIFT||EXAMPLEXXX")),
                    "account numbers are secrets even where 1Password keeps them as text");
            assertTrue(fields(titled(plan, "Example Editor")).contains("hidden|license key||AAAA-BBBB-CCCC-DDDD"));
            assertTrue(fields(titled(plan, "Home router")).contains("hidden|wireless network password||wifi-secret-fake"));
            assertTrue(fields(titled(plan, "Example Club")).containsAll(List.of("date|member since||2019-01",
                    "text|website||https://club.example.test")));
            assertTrue(fields(titled(plan, "Fishing licence")).contains("date|expires||2023-12-31"),
                    "a Unix time as its day in UTC");
            assertEquals(List.of(
                    "hidden|private key||-----BEGIN PRIVATE KEY-----\nFAKEKEYDATA\n-----END PRIVATE KEY-----\n",
                    "text|Public key||ssh-ed25519 AAAAC3FAKE test@example",
                    "text|Fingerprint||SHA256:fakefingerprint",
                    "text|Key type||ed25519"), fields(titled(plan, "Deploy key")));
            assertEquals(List.of("hidden|Note|note.body|The guest network is fake-guest."),
                    fields(titled(plan, "Guest network note")), "the text of a secure note is its secret body");
            ImportItem contract = titled(plan, "Scanned contract");
            assertEquals("Signed copy", contract.content().notes());
            assertEquals("contract.pdf", contract.attachments().getFirst().name(), "three underscores in the archive");
            assertArrayEquals(OnePasswordFixtures.CONTRACT, contract.attachments().getFirst().content());
            assertEquals(List.of("text|Mystery: plain||visible value", "hidden|Mystery: new kind||kept hidden"),
                    fields(titled(plan, "Mystery item")), "a string of an unknown kind is kept, hidden");
        }
    }

    @Test
    void archivedTrashedAndWhatIsNotTakenOver() throws Exception {
        try (EntryImportPlan plan = plan(OnePasswordFixtures.export())) {
            ImportItem archived = titled(plan, "Old portal");
            assertEquals(List.of("Work", "archived", "legacy"), archived.content().tags());
            assertTrue(plan.items().stream().noneMatch(item -> item.content().title().equals("Deleted login")));
            List<String> codes = plan.warnings().stream().map(w -> w.code().name()).toList();
            assertEquals(List.of("ITEM_HISTORY_BEYOND", "ITEM_HISTORY_NOT_LOGIN", "ITEM_UNKNOWN_CATEGORY",
                    "ITEM_UNKNOWN_FIELD_TYPE", "ITEM_ARCHIVED", "ITEM_IN_TRASH", "ITEM_PASSKEY",
                    "ITEM_LOGIN_WITHOUT_PASSWORD"), codes);
            Notice trash = plan.warnings().get(5);
            assertEquals(Map.of("item", 25, "title", "Deleted login", "app", "onePassword"), trash.data());
            assertEquals(List.of(
                    "Items in the 1Password trash: 1 item",
                    "Creation and change dates: 26 items",
                    "Previous passwords beyond the newest 5: 1 item",
                    "Previous passwords of entries that are not logins: 1 item",
                    "Custom fields of a type this version does not know: 1 item",
                    "Passkeys: 1 item"), plan.notImported().stream().map(NotImported::toString).toList());
            assertEquals(Code.LOST_IN_TRASH, plan.notImported().getFirst().what().code());
            assertEquals(Map.of("app", "onePassword"), plan.notImported().getFirst().what().data());
        }
    }

    @Test
    void warningsNeverHoldAValue() throws Exception {
        String json = new String(OnePasswordFixtures.json(), UTF_8);
        try (EntryImportPlan plan = plan(OnePasswordFixtures.export())) {
            for (String secret : List.of("correct horse", "old-password", "router-admin-fake", "4111111111111111",
                    "fake-answer", "1234567890", "db-old-fake", "deleted-secret-fake", "fake-credential",
                    "FAKEKEYDATA", "kept hidden", "recovery-codes", "contract.pdf")) {
                assertTrue(json.contains(secret), secret); // the test looks for values the file has
                for (Notice warning : plan.warnings()) {
                    assertFalse(warning.message().contains(secret), warning.message());
                    assertFalse(warning.data().toString().contains(secret), warning.data().toString());
                }
            }
        }
    }

    @Test
    void anUnknownStateOrMissingPartsAreTolerated() throws Exception {
        byte[] json = OnePasswordFixtures.oneVault(
                "{\"categoryUuid\":\"001\",\"overview\":{\"url\":\"https://bare.example.test\"},"
                        + "\"details\":{\"loginFields\":[{\"value\":\"pw\",\"designation\":\"password\"}]}}",
                "{\"categoryUuid\":\"003\",\"state\":\"somethingNew\",\"overview\":{\"title\":\"N\"}}",
                "[]",
                "{\"categoryUuid\":\"001\",\"state\":\"deleted\",\"overview\":{\"title\":\"Gone\"}}");
        try (EntryImportPlan plan = plan(OnePasswordFixtures.zip(Map.of(OnePasswordExport.DATA, json)))) {
            assertEquals(2, plan.count());
            assertEquals(2, plan.skipped(), "not an object, and deleted");
            assertEquals("bare.example.test", plan.items().getFirst().content().title(), "no title: the host");
            assertEquals(List.of("Test"), plan.items().getFirst().content().tags());
            assertEquals(EntryContent.NOTE, plan.items().get(1).content().kind());
        }
    }

    @Test
    void everyPasswordFormFieldStaysHidden() throws Exception {
        byte[] json = OnePasswordFixtures.oneVault("{\"categoryUuid\":\"001\",\"overview\":{\"title\":\"Form\"},"
                + "\"details\":{\"loginFields\":["
                + "{\"value\":\"first-secret\",\"name\":\"pw\",\"fieldType\":\"P\",\"designation\":\"password\"},"
                + "{\"value\":\"second-secret\",\"name\":\"pw2\",\"fieldType\":\"T\",\"designation\":\"password\"},"
                + "{\"value\":\"third-secret\",\"name\":\"Password\"},"
                + "{\"value\":\"plain\",\"name\":\"code\",\"fieldType\":\"T\"}]}}");
        try (EntryImportPlan plan = plan(OnePasswordFixtures.zip(Map.of(OnePasswordExport.DATA, json)))) {
            ImportItem form = plan.items().getFirst();
            assertArrayEquals("first-secret".toCharArray(), form.password());
            assertEquals(List.of("hidden|pw2||second-secret", "hidden|Password||third-secret", "text|code||plain"),
                    fields(form));
        }
    }

    @Test
    void datesAndMonths() {
        assertEquals("1990-01-01", OnePasswordJson.unixDate(new SecretJson.Num("631152000")));
        assertEquals("1990-01-01", OnePasswordJson.unixDate(new SecretJson.Num("631152000000")), "milliseconds");
        assertEquals("1969-12-31", OnePasswordJson.unixDate(new SecretJson.Num("-1")));
        assertEquals("2028-12", OnePasswordJson.monthYear(new SecretJson.Num("202812")));
        assertEquals("202813", OnePasswordJson.monthYear(new SecretJson.Num("202813")), "no month: kept as text");
        assertNull(OnePasswordJson.monthYear(null));
    }

    @Test
    void jsonThatIsNoOnePasswordExportIsRefused() throws Exception {
        byte[] zip = OnePasswordFixtures.zip(Map.of(OnePasswordExport.DATA, "{\"items\":[]}".getBytes(UTF_8)));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> plan(zip));
        assertEquals(Code.NOT_A_ONE_PASSWORD_EXPORT, ((app.hatchlock.message.Coded) e).code());
        byte[] notJson = OnePasswordFixtures.zip(Map.of(OnePasswordExport.DATA, "PK\3\4".getBytes(UTF_8)));
        e = assertThrows(IllegalArgumentException.class, () -> plan(notJson));
        assertEquals(Code.NOT_A_ONE_PASSWORD_EXPORT, ((app.hatchlock.message.Coded) e).code());
        StringBuilder deep = new StringBuilder("{\"accounts\":");
        deep.append("[".repeat(OnePasswordJson.MAX_DEPTH)).append("]".repeat(OnePasswordJson.MAX_DEPTH)).append('}');
        byte[] tooDeep = OnePasswordFixtures.zip(Map.of(OnePasswordExport.DATA, deep.toString().getBytes(UTF_8)));
        e = assertThrows(IllegalArgumentException.class, () -> plan(tooDeep));
        assertEquals(Code.JSON_INVALID, ((app.hatchlock.message.Coded) e).code());
    }
}
