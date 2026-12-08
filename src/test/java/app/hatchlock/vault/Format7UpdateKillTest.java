package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The update of a format 6 vault to format 7 run in a separate process that is killed at every step
 * (docs/vault-format-7.md, section 21): {@link UpdateKillChild} updates a copy of one format 6 vault
 * and blocks at a named step (the backup copied, the backup verified, every part of the transaction
 * written, before and after the commit), where this test kills it ({@code destroyForcibly}, SIGKILL:
 * no shutdown hook, no rollback by the process). Afterwards the file must open with this version as
 * either the untouched format 6 vault (byte-identical) or the fully updated format 7 vault (verified on
 * unlock, its recorded backup a valid format 6 vault), never a mix; every password is unchanged in
 * both, and the next interactive unlock completes the update.
 * <p>
 * SQLite keeps the changed pages in its cache until the commit, so a kill inside the transaction
 * leaves the database file as it was (and at most a journal); a kill <em>during</em> the commit
 * (journal written, database pages being written) cannot be reached by a hook, so further runs kill
 * the process at staggered moments right after the check before the commit and accept either
 * outcome, still never a mix. On a development machine some of them land inside the commit: the
 * header already says format 7 while a hot journal lies next to the file, and opening it rolls the
 * journal back to the byte-identical format 6 vault.
 */
class Format7UpdateKillTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Instant TIME = Instant.parse("2026-02-03T04:05:06Z");
    /** Notes of more than 16 195 bytes in the canonical form: the update moves them into a hidden field. */
    private static final String BIG_NOTES = "\u0001".repeat(2_650);
    /** The steps before the commit: a kill there leaves format 6. */
    private static final List<String> BEFORE_COMMIT = Stream.concat(Stream.of("backup copied", "before transaction"),
            VaultRepository.UPDATE_STEPS.stream().filter(step -> !step.equals("committed"))).toList();

    @TempDir
    static Path template;

    @TempDir
    Path dir;

    private static Path original;
    private static String originalHash;
    private static Map<String, List<String>> passwordsBefore;

    @BeforeAll
    static void writeTheFormat6Vault() throws Exception {
        Format6Vaults.Builder content = new Format6Vaults.Builder(RANDOM);
        content.state = "{\"recoveryCode\":{\"requiredSince\":\"2026-12-01T10:00:00Z\"},\"zFuture\":{\"n\":1e2}}";
        Token current = content.ownToken();
        Token previous = content.ownToken();
        UUID github = UUID.randomUUID();
        UUID previousSecret = content.secret(github, "an older stored one");
        content.entryJson.put(github.toString(), Format6Vaults.json("github.com", "https://github.com/login", "octo",
                "line 1\nline 2", TokenCodec.encode(current), null,
                List.of(new String[] {TokenCodec.encode(previous), null}, new String[] {null, previousSecret.toString()}),
                TIME, TIME).getBytes(UTF_8));
        UUID shop = UUID.randomUUID();
        UUID secret = content.secret(shop, "a stored Pässword");
        content.entryJson.put(shop.toString(), Format6Vaults.json("shop.example", "", "", "", null, secret, List.of(),
                TIME, TIME).getBytes(UTF_8));
        content.entry(Format6Vaults.json("big notes", "", "", BIG_NOTES, TokenCodec.encode(content.ownToken()), null,
                List.of(), TIME, TIME));
        original = template.resolve("vault.db");
        Format6Vaults.write(original, new FastTestKdf(), UpdateKillChild.MASTER, content, RANDOM);
        originalHash = NewerFormats.sha256(original);
        try (SqliteVault vault = unlocked(original, false)) { // read-only in format 6, nothing written
            assertEquals(6, vault.format());
            passwordsBefore = passwords(vault);
        }
        assertEquals(originalHash, NewerFormats.sha256(original));
        assertEquals(3, passwordsBefore.size());
    }

    static Stream<String> stepsBeforeTheCommit() {
        return BEFORE_COMMIT.stream();
    }

    @ParameterizedTest
    @MethodSource("stepsBeforeTheCommit")
    void aKillBeforeTheCommitLeavesTheUntouchedFormat6Vault(String step) throws Exception {
        Path file = copyOfTheVault();
        killAt(file, step, true, 0);
        assertEquals(6, checkOutcome(file), "killed at " + step);
        completeTheUpdate(file);
    }

    @Test
    void aKillRightAfterTheCommitLeavesTheUpdatedFormat7Vault() throws Exception {
        Path file = copyOfTheVault();
        killAt(file, "committed", true, 0);
        assertEquals(7, checkOutcome(file));
        completeTheUpdate(file);
    }

    /** Kills at staggered moments after the check before the commit, so that some kills hit the commit itself. */
    @Test
    void aKillDuringTheCommitLeavesOneOfTheTwo() throws Exception {
        List<Integer> outcomes = new ArrayList<>();
        for (int delayMicros : new int[] {0, 0, 25, 50, 100, 150, 200, 300, 400, 800, 1_600, 6_400}) {
            Path file = Files.createDirectories(dir.resolve("run-" + outcomes.size())).resolve("vault.db");
            Files.copy(original, file);
            killAt(file, "verified", false, delayMicros);
            int format = checkOutcome(file);
            outcomes.add(format);
            completeTheUpdate(file);
        }
        assertTrue(outcomes.stream().allMatch(format -> format == 6 || format == 7), outcomes.toString());
    }

    // ------------------------------------------------------------------ helpers

    private Path copyOfTheVault() throws IOException {
        Path file = dir.resolve("vault.db");
        Files.copy(original, file);
        return file;
    }

    /**
     * Runs {@link UpdateKillChild} on {@code file} until it reports {@code step}, then kills it
     * ({@code delayMicros} later) and waits for its end.
     */
    private static void killAt(Path file, String step, boolean block, int delayMicros) throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        Process child = new ProcessBuilder(java, "--enable-native-access=ALL-UNNAMED",
                "-Duser.home=" + System.getProperty("user.home"), "-cp",
                System.getProperty("java.class.path"),
                UpdateKillChild.class.getName(), file.toString(), step, block ? "block" : "go")
                .redirectError(ProcessBuilder.Redirect.INHERIT)
                .start();
        try {
            BufferedReader output = new BufferedReader(new InputStreamReader(child.getInputStream(), UTF_8));
            String line;
            do {
                line = output.readLine();
                assertNotNull(line, "the child ended before it reached " + step);
                assertFalse(line.startsWith("DONE"), "the child ended before it reached " + step + ": " + line);
            } while (!line.equals("AT " + step));
            if (delayMicros > 0) {
                long until = System.nanoTime() + delayMicros * 1_000L;
                while (System.nanoTime() < until) {
                    Thread.onSpinWait();
                }
            }
        } finally {
            child.destroyForcibly(); // SIGKILL: like a crash or a power cut of the process
            assertTrue(child.waitFor(30, TimeUnit.SECONDS));
        }
    }

    /**
     * Opens the file after a kill without a terminal (so that nothing updates it) and checks that it
     * is one of the two states, never a mix; returns its format.
     */
    private static int checkOutcome(Path file) throws Exception {
        int format;
        try (SqliteVault vault = unlocked(file, false)) { // verifies every record, rolls a hot journal back
            format = vault.format();
            assertEquals(passwordsBefore, passwords(vault), "every password unchanged");
            if (format == 6) {
                assertEquals(ReadOnly.Reason.NOT_INTERACTIVE, vault.readOnly().orElseThrow().reason());
            } else {
                assertEquals(7, format);
                assertTrue(vault.readOnly().isEmpty());
                assertEquals(4, vault.generationForTest(), "the generation of format 6 + 1");
                VaultState state = vault.stateForTest();
                assertEquals(List.of(7), state.formatUpdates().stream().map(VaultState.FormatChange::to).toList());
                List<Path> backups = vault.recordedBackups();
                assertEquals(1, backups.size(), backups.toString());
                assertValidFormat6Backup(backups.getFirst());
                EntryV2 moved = movedEntry(vault);
                assertEquals("", moved.notes());
                assertArrayEquals(BIG_NOTES.getBytes(UTF_8), vault.openSecretForTest(idOf(vault, "big notes"),
                        moved.fields().getFirst().secret()));
            }
        }
        if (format == 6) {
            assertEquals(originalHash, NewerFormats.sha256(file), "the format 6 vault is byte-identical");
            // whatever copy the killed update left is a valid format 6 vault, or none was made yet
            Path backups = file.resolveSibling(VaultDirectory.BACKUP_FOLDER);
            if (Files.isDirectory(backups)) {
                try (Stream<Path> copies = Files.list(backups)) {
                    for (Path copy : copies.filter(p -> p.toString().endsWith(".db")).toList()) {
                        assertValidFormat6Backup(copy);
                    }
                }
            }
        }
        assertNoHotJournal(file);
        return format;
    }

    /** The next interactive unlock updates a format 6 outcome, and leaves a format 7 one as it is; every password kept. */
    private static void completeTheUpdate(Path file) throws Exception {
        try (SqliteVault vault = unlocked(file, true)) {
            assertEquals(7, vault.format());
            assertTrue(vault.readOnly().isEmpty());
            assertEquals(passwordsBefore, passwords(vault));
            assertEquals("", movedEntry(vault).notes());
        }
        try (SqliteVault vault = unlocked(file, false)) {
            assertEquals(7, vault.format());
            assertEquals(passwordsBefore, passwords(vault));
        }
        assertNoHotJournal(file);
    }

    private static void assertValidFormat6Backup(Path copy) throws Exception {
        assertEquals(6, NewerFormats.format(copy), copy.toString());
        String hash = NewerFormats.sha256(copy);
        try (SqliteVault vault = unlocked(copy, true)) { // a copy opens read-only, also interactively
            assertEquals(6, vault.format());
            assertEquals(passwordsBefore, passwords(vault), copy.toString());
        }
        assertEquals(hash, NewerFormats.sha256(copy), "a copy is never written");
    }

    private static void assertNoHotJournal(Path file) throws IOException {
        Path journal = file.resolveSibling(file.getFileName() + "-journal");
        if (Files.exists(journal)) {
            byte[] bytes = Files.readAllBytes(journal);
            assertTrue(bytes.length == 0 || bytes[0] == 0, "no hot journal is left");
        }
    }

    private static EntryV2 movedEntry(SqliteVault vault) {
        EntryV2 entry = vault.entryV2ForTest(idOf(vault, "big notes"));
        assertEquals(1, entry.fields().size(), "the notes moved into a hidden field");
        assertEquals(EntryV2.Field.HIDDEN, entry.fields().getFirst().kind());
        return entry;
    }

    private static UUID idOf(SqliteVault vault, String site) {
        return vault.entries().stream().filter(e -> e.draft().site().equals(site)).findFirst().orElseThrow().id();
    }

    private static SqliteVault unlocked(Path file, boolean interactive) throws Exception {
        SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM, interactive);
        try (Secret master = Secret.fromPassphrase(UpdateKillChild.MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        return vault;
    }

    /** Every password and previous password, by site. */
    private static Map<String, List<String>> passwords(SqliteVault vault) {
        Map<String, List<String>> all = new TreeMap<>();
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

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }
}
