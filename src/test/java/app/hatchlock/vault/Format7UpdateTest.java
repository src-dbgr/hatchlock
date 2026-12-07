package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The update of a format 6 vault to format 7 (docs/vault-format-7.md, section 20): only an interactive
 * unlock of a writable vault updates it, after a verified backup, in one transaction; every password
 * stays the same; the notes of an entry too large for later changes move into a hidden field (both sides
 * of the threshold); the state record keeps everything, the literal text of unknown numbers included;
 * on every failure the file stays byte-identical and opens read-only in format 6.
 */
class Format7UpdateTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    private static final Instant CREATED = Instant.parse("2026-01-02T03:04:05.123456Z");
    private static final Instant UPDATED = Instant.parse("2026-02-03T04:05:06Z");
    private static final String UNKNOWN_STATE = "{\"n\":1e2,\"m\":1.50,\"big\":123456789012345678901234567890}";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private Path file() {
        return dir.resolve("vault.db");
    }

    private static Secret master() {
        return Secret.fromPassphrase(MASTER.toCharArray());
    }

    private SqliteVault unlocked(Path file, boolean interactive) throws Exception {
        SqliteVault vault = SqliteVault.open(file, kdf, RANDOM, interactive);
        try (Secret master = master()) {
            vault.unlockVault(master);
        }
        return vault;
    }

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    /** Every password and previous password, by site. */
    private static Map<String, List<String>> passwords(SqliteVault vault) {
        Map<String, List<String>> all = new HashMap<>();
        for (Entry entry : vault.entries()) {
            List<String> values = new ArrayList<>();
            values.add(reveal(vault.password(entry.id())));
            for (int i = 0; i < entry.history().size(); i++) {
                values.add(reveal(vault.previousPassword(entry.id(), i)));
            }
            all.put(entry.draft().site(), values);
        }
        return all;
    }

    /** A format 6 vault with a generated entry (a previous token and a previous stored password) and a stored one. */
    private Format6Vaults.Builder ordinary() {
        Format6Vaults.Builder content = new Format6Vaults.Builder(RANDOM);
        content.state = "{\"recoveryCode\":{\"requiredSince\":\"2026-12-01T10:00:00Z\"},\"zFuture\":" + UNKNOWN_STATE
                + ",\"preUpdateBackups\":[{\"file\":\"/old/v.db\",\"fromFormat\":5,\"created\":\"2026-12-01T10:00:00Z\","
                + "\"extra\":1.0}]}";
        Token current = content.ownToken();
        Token previous = content.ownToken();
        UUID github = UUID.randomUUID();
        UUID previousSecret = UUID.randomUUID();
        content.secrets.put(previousSecret.toString(), new String[] {github.toString(), "an older stored one"});
        content.entryJson.put(github.toString(), Format6Vaults.json("github.com", "https://github.com/login", "octo",
                "line 1\nline 2", TokenCodec.encode(current), null,
                List.of(new String[] {TokenCodec.encode(previous), null}, new String[] {null, previousSecret.toString()}),
                CREATED, UPDATED).getBytes(UTF_8));
        UUID shop = UUID.randomUUID();
        UUID secret = UUID.randomUUID();
        content.secrets.put(secret.toString(), new String[] {shop.toString(), "a stored Pässword"});
        content.entryJson.put(shop.toString(), Format6Vaults.json("shop.example", "", "", "", null, secret, List.of(),
                CREATED, CREATED).getBytes(UTF_8));
        return content;
    }

    @Test
    void anInteractiveUnlockUpdatesWithEveryPasswordAndValueKept() throws Exception {
        Format6Vaults.write(file(), kdf, MASTER, ordinary(), RANDOM);
        Map<String, List<String>> before;
        try (SqliteVault vault = unlocked(file(), false)) {
            assertEquals(6, vault.format());
            assertEquals(ReadOnly.Reason.NOT_INTERACTIVE, vault.readOnly().orElseThrow().reason());
            before = passwords(vault);
        }
        assertEquals(List.of("password of github is a token", "an older stored one").size(), before.get("github.com").size() - 1);
        assertEquals(List.of("a stored Pässword"), before.get("shop.example"));

        try (SqliteVault vault = unlocked(file(), true)) {
            assertEquals(7, vault.format());
            assertTrue(vault.readOnly().isEmpty());
            assertEquals(before, passwords(vault), "every password unchanged");
            assertEquals(4, vault.generationForTest(), "the generation of format 6 + 1");
            FormatUpdate update = vault.formatUpdate().orElseThrow();
            assertEquals(6, update.fromFormat());
            assertTrue(update.backup().getFileName().toString().matches("vault-before-format-7-g3-[0-9a-f]{8}\\.db"),
                    update.backup().toString());
            assertEquals(6, NewerFormats.format(update.backup()));
            assertEquals(List.of(), update.movedNotes());
            for (Entry entry : vault.entries()) {
                EntryV2 v2 = vault.entryV2ForTest(entry.id());
                assertEquals(EntryV2.LOGIN, v2.kind());
                assertEquals(1, v2.rev());
                assertEquals(entry.draft().site(), v2.title());
                assertEquals(entry.draft().url().isEmpty() ? List.of() : List.of(new EntryV2.Url(entry.draft().url())),
                        v2.urls());
                assertEquals(CREATED, v2.created());
                assertTrue(v2.fields().isEmpty() && v2.tags().isEmpty() && v2.attachments().isEmpty());
            }
            Entry github = vault.entries().stream().filter(e -> e.draft().site().equals("github.com")).findFirst().orElseThrow();
            assertEquals(UPDATED, github.updated());
            assertEquals("line 1\nline 2", github.draft().notes());
            VaultState state = vault.stateForTest();
            assertEquals(UNKNOWN_STATE, new String(state.get("zFuture").canonical(), UTF_8), "number literals kept");
            assertTrue(new String(state.encode(), UTF_8).contains("\"extra\":1.0"), "unknown keys of items kept");
            assertEquals(List.of("/old/v.db", update.backup().toString()),
                    state.preUpdateBackups().stream().map(VaultState.Backup::file).toList());
            assertEquals(6, state.preUpdateBackups().get(1).fromFormat());
            assertEquals(List.of(6), state.formatUpdates().stream().map(VaultState.FormatChange::from).toList());
            assertEquals(List.of(7), state.formatUpdates().stream().map(VaultState.FormatChange::to).toList());
            assertEquals(Instant.parse("2026-12-01T10:00:00Z"), state.recoveryCodeRequiredSince().orElseThrow(),
                    "the update neither sets nor removes the recovery code");
            vault.add(new EntryDraft("new.example", "", "", ""), PasswordPolicy.DEFAULT); // writable
        }
        try (SqliteVault vault = unlocked(file(), false)) {
            assertTrue(vault.formatUpdate().isEmpty(), "told once");
            assertTrue(vault.readOnly().isEmpty(), "format 7 needs no terminal");
            Map<String, List<String>> after = passwords(vault);
            after.remove("new.example");
            assertEquals(before, after);
        }
    }

    /** A format 6 entry whose notes cost {@code bytes} in the canonical form, without quotes. */
    private static String notesOf(int bytes) {
        return "\u0001".repeat(bytes / 6) + "n".repeat(bytes % 6); // a control character costs 6 bytes (8.4)
    }

    @Test
    void notesMoveExactlyAboveTheThreshold() throws Exception {
        Format6Vaults.Builder content = new Format6Vaults.Builder(RANDOM);
        Token token = content.ownToken();
        String token6 = TokenCodec.encode(token);
        Instant time = Instant.parse("2026-12-06T10:00:00.123456789Z");
        // the worst case of the update without notes: the rest of the byte count with every limit of format 6
        StoredEntry bare = LoginView.view(UUID.randomUUID(), new EntryV2(EntryV2.LOGIN, "t", "", List.of(), token6, null,
                List.of(), "", List.of(), List.of(), List.of(), false, null, false, null, 1, time, time, JsonValue.Obj.EMPTY,
                List.of()));
        int base = SqliteVault.worstCaseLength(SqliteVault.format7Entry(bare)) - 2; // the empty notes "" cost 2
        int kept = SqliteVault.MAX_UPDATED_LENGTH - base;
        assertEquals(16_195, SqliteVault.MAX_UPDATED_LENGTH);
        UUID atLimit = content.entry(Format6Vaults.json("t", "", "", notesOf(kept - 2), token6, null, List.of(), time, time));
        UUID above = content.entry(Format6Vaults.json("u", "", "", notesOf(kept - 1), token6, null, List.of(), time, time));
        String moved = notesOf(kept - 1);
        Format6Vaults.write(file(), kdf, MASTER, content, RANDOM);
        try (SqliteVault vault = unlocked(file(), true)) {
            assertEquals(7, vault.format());
            EntryV2 keptEntry = vault.entryV2ForTest(atLimit);
            assertEquals(16_195, SqliteVault.worstCaseLength(keptEntry), "exactly at the threshold: notes kept");
            assertEquals(notesOf(kept - 2), keptEntry.notes());
            assertTrue(keptEntry.fields().isEmpty());

            EntryV2 movedEntry = vault.entryV2ForTest(above);
            assertEquals("", movedEntry.notes(), "one byte above: notes moved");
            assertEquals(1, movedEntry.fields().size());
            EntryV2.Field field = movedEntry.fields().getFirst();
            assertEquals(EntryV2.Field.HIDDEN, field.kind());
            assertEquals("Notes", field.label());
            assertEquals("", field.role());
            assertEquals("", field.hint());
            assertArrayEquals(moved.getBytes(UTF_8), vault.openSecretForTest(above, field.secret()));
            assertEquals(1, movedEntry.rev(), "moving is no change of the content");
            assertEquals(List.of("u"), vault.formatUpdate().orElseThrow().movedNotes());
            assertEquals("", vault.entries().stream().filter(e -> e.id().equals(above)).findFirst().orElseThrow()
                    .draft().notes());
            // the moved entry can still get a new password and keeps its notes field
            vault.rotate(above, PasswordPolicy.DEFAULT);
            assertEquals(List.of(field), vault.entryV2ForTest(above).fields());
        }
        try (SqliteVault vault = unlocked(file(), true)) { // the moved secret is a reference like every other
            assertEquals(2, vault.entries().size());
        }
    }

    @Test
    void theWorstMovedCaseFitsAsTheSpecificationComputes() throws Exception {
        String sixBytes = "\u0001";
        Format6Vaults.Builder content = new Format6Vaults.Builder(RANDOM);
        Instant time = Instant.parse("2026-12-06T10:00:00.123456789Z");
        // every descriptive value at its limit of format 6 in characters of 6 bytes; notes as many as still fit
        // into a record of format 6 and are enough to move (their size does not count once they moved)
        UUID worst = content.entry(Format6Vaults.json(sixBytes.repeat(200), sixBytes.repeat(2000), sixBytes.repeat(200),
                "n".repeat(1000), TokenCodec.encode(content.ownToken()), null, List.of(), time, time));
        Format6Vaults.write(file(), kdf, MASTER, content, RANDOM);
        try (SqliteVault vault = unlocked(file(), true)) {
            EntryV2 v2 = vault.entryV2ForTest(worst);
            assertEquals(1, v2.fields().size(), "moved");
            assertEquals(15_672, SqliteVault.worstCaseLength(v2), "docs/vault-format-7.md, section 20, step 3");
            vault.rotate(worst, PasswordPolicy.DEFAULT); // a password change is not refused for the byte limit
        }
    }

    /** How an update may not or cannot happen; each leaves the file as it was. */
    @ParameterizedTest
    @ValueSource(strings = {"not interactive", "backup copy", "folder not writable", "newer slot", "bad entry",
            "bad state", "bad formatUpdates", "crash"})
    void aVaultThatIsNotUpdatedStaysByteIdenticalAndReadOnlyInFormat6(String reason) throws Exception {
        Format6Vaults.Builder content = ordinary();
        Path file = file();
        boolean interactive = !reason.equals("not interactive");
        switch (reason) {
            case "backup copy" -> file = dir.resolve(VaultDirectory.BACKUP_FOLDER).resolve("vault-20261206T101500Z.db");
            case "folder not writable" -> file = dir.resolve("readonly").resolve("vault.db");
            case "newer slot" -> {
                byte[] id = new byte[16];
                RANDOM.nextBytes(id);
                content.extraSlots.add(new Slot(id, 9, new byte[] {1, 2, 3}, Format6VectorsTest.bytes("a newer wrap", 161),
                        new byte[0]));
            }
            case "bad entry" -> content.entry(Format6Vaults.json("bad.example", "", "", "", TokenCodec.encode(content.ownToken()),
                    null, List.of(), Instant.parse("+10000-01-01T00:00:00Z"), CREATED)); // format 6 reads it, 7 refuses it
            case "bad state" -> content.state = "{\"cardNumberHint\":\"yes\"}"; // a key of format 7 with another type
            case "bad formatUpdates" -> content.state = "{\"formatUpdates\":{\"from\":6,\"to\":7}}"; // an object, not an array
            default -> {
            }
        }
        Format6Vaults.write(file, kdf, MASTER, content, RANDOM);
        if (reason.equals("folder not writable")) {
            assumeTrue(file.getFileSystem().supportedFileAttributeViews().contains("posix"), "POSIX permissions");
            Files.setPosixFilePermissions(file.getParent(), PosixFilePermissions.fromString("r-x------"));
            assumeTrue(!Files.isWritable(file.getParent()), "not running as root");
        }
        String hash = NewerFormats.sha256(file);
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM, interactive)) {
            if (reason.equals("crash")) {
                vault.beforeMigrationCommitForTest(format -> {
                    throw new VaultStorageException("simulated crash in the transaction to format " + format);
                });
            }
            try (Secret master = master()) {
                vault.unlockVault(master);
            }
            assertEquals(6, vault.format(), reason);
            ReadOnly readOnly = vault.readOnly().orElseThrow();
            ReadOnly.Reason expected = switch (reason) {
                case "not interactive" -> ReadOnly.Reason.NOT_INTERACTIVE;
                case "backup copy" -> ReadOnly.Reason.BACKUP_COPY;
                case "folder not writable" -> ReadOnly.Reason.NOT_WRITABLE;
                case "newer slot" -> ReadOnly.Reason.NEWER_SLOT;
                default -> ReadOnly.Reason.UPDATE_FAILED;
            };
            assertEquals(expected, readOnly.reason(), readOnly.message());
            if (reason.equals("bad entry")) {
                assertTrue(readOnly.message().contains("\"bad.example\""), readOnly.message());
            }
            if (reason.equals("bad state") || reason.equals("bad formatUpdates")) {
                assertTrue(readOnly.message().contains("state record"), readOnly.message());
            }
            assertTrue(vault.formatUpdate().isEmpty());
            assertEquals(List.of("a stored Pässword"), passwords(vault).get("shop.example"), "readable");
            assertThrows(VaultReadOnlyException.class, () -> vault.add(new EntryDraft("x.example", "", "", ""),
                    PasswordPolicy.DEFAULT));
        } finally {
            if (reason.equals("folder not writable")) {
                Files.setPosixFilePermissions(file.getParent(), PosixFilePermissions.fromString("rwx------"));
            }
        }
        assertEquals(hash, NewerFormats.sha256(file), "byte-identical: " + reason);
        assertFalse(Files.exists(file.resolveSibling(file.getFileName() + "-journal")), reason);
        if (reason.equals("crash")) { // the next unlock tries again, with the backup it made
            try (SqliteVault vault = unlocked(file, true)) {
                assertEquals(7, vault.format());
                assertEquals(1, Files.list(dir.resolve(VaultDirectory.BACKUP_FOLDER)).count(), "the same backup reused");
            }
        }
    }

    @Test
    void aFormat6VaultWithAKeyOfFormat7OfTheRightTypeIsUpdated() throws Exception {
        Format6Vaults.Builder content = ordinary();
        content.state = "{\"cardNumberHint\":false,\"formatUpdates\":[{\"from\":4,\"to\":6,\"at\":\"2026-01-01T00:00:00Z\"}]}";
        Format6Vaults.write(file(), kdf, MASTER, content, RANDOM);
        try (SqliteVault vault = unlocked(file(), true)) {
            assertEquals(7, vault.format());
            assertFalse(vault.stateForTest().cardNumberHint());
            assertEquals(List.of(4, 6), vault.stateForTest().formatUpdates().stream().map(VaultState.FormatChange::from)
                    .toList(), "appended");
        }
    }

    @Test
    void theRecoverFlowOfAFormat6VaultUpdatesItFirst() throws Exception {
        Format6Vaults.Builder content = ordinary();
        content.state = "{}";
        String code;
        try (RecoveryCode recovery = RecoveryCode.generate(RANDOM)) {
            content.recovery = recovery;
            code = new String(recovery.text());
            Format6Vaults.write(file(), kdf, MASTER, content, RANDOM);
        }
        String hash = NewerFormats.sha256(file());
        try (SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, false)) { // the flow ends with a write
            assertThrows(VaultReadOnlyException.class, () -> vault.startRecovery(code.toCharArray()));
        }
        assertEquals(hash, NewerFormats.sha256(file()));
        Map<String, List<String>> before;
        try (SqliteVault vault = unlocked(file(), false)) {
            before = passwords(vault);
        }
        try (SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, true)) {
            try (RecoveryCodeOffer offer = vault.startRecovery(code.toCharArray());
                 Secret next = Secret.fromPassphrase("the new master passphrase".toCharArray())) {
                assertEquals(VaultService.State.RECOVERING, vault.state());
                assertEquals(7, vault.format(), "updated before the flow goes on");
                assertEquals(6, vault.formatUpdate().orElseThrow().fromFormat());
                vault.finishRecovery(next, null, TestVaults.confirm(offer));
            }
            assertEquals(VaultService.State.UNLOCKED, vault.state());
            assertEquals(before, passwords(vault));
        }
        try (SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, true);
             Secret next = Secret.fromPassphrase("the new master passphrase".toCharArray())) {
            vault.unlockVault(next);
            assertEquals(before, passwords(vault));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"crash", "bad entry"})
    void theRecoverFlowOfAFormat6VaultWhoseUpdateFailsGoesOnInFormat6(String failure) throws Exception {
        Format6Vaults.Builder content = ordinary();
        content.state = "{}";
        if (failure.equals("bad entry")) { // fails at every unlock: recovery must still be possible
            content.entry(Format6Vaults.json("bad.example", "", "", "", TokenCodec.encode(content.ownToken()), null,
                    List.of(), Instant.parse("+10000-01-01T00:00:00Z"), CREATED));
        }
        String code;
        try (RecoveryCode recovery = RecoveryCode.generate(RANDOM)) {
            content.recovery = recovery;
            code = new String(recovery.text());
            Format6Vaults.write(file(), kdf, MASTER, content, RANDOM);
        }
        Map<String, List<String>> before;
        try (SqliteVault vault = unlocked(file(), false)) {
            before = passwords(vault);
        }
        String newCode;
        try (SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, true)) {
            vault.beforeMigrationCommitForTest(format -> {
                throw new VaultStorageException("simulated crash in the transaction to format " + format);
            });
            try (RecoveryCodeOffer offer = vault.startRecovery(code.toCharArray());
                 Secret next = Secret.fromPassphrase("the new master passphrase".toCharArray())) {
                assertEquals(VaultService.State.RECOVERING, vault.state());
                assertEquals(6, vault.format(), "the update failed: the flow goes on in format 6");
                assertTrue(vault.formatUpdate().isEmpty());
                newCode = new String(offer.text());
                vault.finishRecovery(next, null, TestVaults.confirm(offer));
            }
            assertEquals(VaultService.State.UNLOCKED, vault.state());
            assertEquals(6, vault.format());
            assertEquals(ReadOnly.Reason.UPDATE_FAILED, vault.readOnly().orElseThrow().reason());
            assertEquals(before, passwords(vault));
            assertThrows(VaultReadOnlyException.class, () -> vault.add(new EntryDraft("x.example", "", "", ""),
                    PasswordPolicy.DEFAULT));
        }
        assertEquals(6, NewerFormats.format(file()));
        new VaultRepository(file()).requireIntact(6);
        // a format 6 reader opens it with the new master (non-interactive: no update), never with the old one
        try (SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, false)) {
            try (Secret old = master()) {
                assertThrows(WrongMasterException.class, () -> vault.unlockVault(old));
            }
            try (Secret next = Secret.fromPassphrase("the new master passphrase".toCharArray())) {
                vault.unlockVault(next);
            }
            assertEquals(6, vault.format());
            assertEquals(before, passwords(vault));
            assertEquals(List.of(SlotKind.MASTER.code(), SlotKind.RECOVERY.code()),
                    vault.slotsForTest().stream().map(Slot::kind).sorted().toList());
        }
        try (SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, true)) {
            assertThrows(WrongRecoveryCodeException.class, () -> vault.startRecovery(code.toCharArray()), "the old code");
        }
        // the next interactive unlock tries the update again
        try (SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, true);
             Secret next = Secret.fromPassphrase("the new master passphrase".toCharArray())) {
            vault.unlockVault(next);
            assertEquals(failure.equals("crash") ? 7 : 6, vault.format());
            assertEquals(before, passwords(vault));
        }
        try (SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, true);
             RecoveryCodeOffer offer = vault.startRecovery(newCode.toCharArray())) { // the new code opens it
            assertEquals(VaultService.State.RECOVERING, vault.state());
        }
    }

    /** Another writer changes the verified format 6 file before the transaction of the update begins. */
    @ParameterizedTest
    @ValueSource(strings = {"manifest", "entries", "secrets", "slots"})
    void aFileChangedBetweenVerificationAndTheTransactionIsNotUpdated(String changed) throws Exception {
        Format6Vaults.write(file(), kdf, MASTER, ordinary(), RANDOM);
        try (SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, true)) {
            vault.beforeUpdateTransactionForTest(() -> {
                try (java.sql.Connection connection = java.sql.DriverManager.getConnection("jdbc:sqlite:" + file());
                     java.sql.Statement statement = connection.createStatement()) {
                    statement.executeUpdate(switch (changed) {
                        case "manifest" -> "UPDATE vault SET manifest_record = zeroblob(length(manifest_record))";
                        case "entries" -> "INSERT INTO entries VALUES ('" + UUID.randomUUID() + "', zeroblob(100))";
                        case "secrets" -> "DELETE FROM secrets WHERE rowid = (SELECT MIN(rowid) FROM secrets)";
                        default -> "INSERT INTO slots VALUES (randomblob(16), 9, x'01', zeroblob(100), zeroblob(100))";
                    });
                } catch (java.sql.SQLException e) {
                    throw new AssertionError(e);
                }
            });
            try (Secret master = master()) {
                vault.unlockVault(master);
            }
            assertEquals(6, vault.format(), changed);
            ReadOnly readOnly = vault.readOnly().orElseThrow();
            assertEquals(ReadOnly.Reason.UPDATE_FAILED, readOnly.reason(), readOnly.message());
            assertTrue(readOnly.message().contains("changed during the"), readOnly.message());
        }
        assertEquals(6, NewerFormats.format(file()), "nothing of the update was written");
        try (java.sql.Connection connection = java.sql.DriverManager.getConnection("jdbc:sqlite:" + file());
             java.sql.Statement statement = connection.createStatement();
             java.sql.ResultSet row = statement.executeQuery("SELECT COUNT(*) FROM sqlite_master WHERE name = 'tombstones'")) {
            assertEquals(0, row.getInt(1));
        }
    }

    @Test
    void aFailureOfTheCheckBeforeCommitNamesTheEntryAndWritesNothing() throws Exception {
        Format6Vaults.Builder content = ordinary();
        UUID damaged = content.entry(Format6Vaults.json("damaged.example", "", "", "", TokenCodec.encode(content.ownToken()),
                null, List.of(), CREATED, CREATED));
        Format6Vaults.write(file(), kdf, MASTER, content, RANDOM);
        String hash = NewerFormats.sha256(file());
        try (SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, true)) {
            vault.damageEntryOnUpdateForTest(damaged); // the record does not open: step 7 finds it in the transaction
            try (Secret master = master()) {
                vault.unlockVault(master);
            }
            assertEquals(6, vault.format());
            ReadOnly readOnly = vault.readOnly().orElseThrow();
            assertEquals(ReadOnly.Reason.UPDATE_FAILED, readOnly.reason());
            assertTrue(readOnly.message().contains("\"damaged.example\""), readOnly.message());
        }
        assertEquals(hash, NewerFormats.sha256(file()), "rolled back");
        try (SqliteVault vault = unlocked(file(), true)) { // without the damage the next unlock updates it
            assertEquals(7, vault.format());
        }
    }
}
