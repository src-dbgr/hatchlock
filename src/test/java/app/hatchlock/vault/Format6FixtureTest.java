package app.hatchlock.vault;

import app.hatchlock.crypto.Argon2idKdf;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.token.TokenCodec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.OptionalInt;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The format 6 fixture (src/test/resources/fixtures/format6, made by the jar of 2.0 with
 * {@code make-format6-fixture.sh}, see the README there): a second implementation of format 6
 * and every later Hatchlock must open it with the published master passphrase and key file and
 * show exactly these passwords. This version opens it read-only without a terminal (nothing is
 * written), and the interactive unlock updates it to format 7 (docs/vault-format-7.md, section 20)
 * with every value unchanged. Real Argon2id (1 GiB).
 */
class Format6FixtureTest {

    private static final String MASTER = "fixture master passphrase";

    @TempDir
    Path temp;

    @Test
    void theFormat6FixtureOpensWithEveryPasswordAndIsUpdatedToFormat7() throws Exception {
        Path source = Path.of(Format6FixtureTest.class.getResource("/fixtures/format6").toURI());
        for (String file : List.of("vault.db", "keyed.db", "keyed.key")) {
            Files.copy(source.resolve(file), temp.resolve(file));
        }
        List<String[]> expected = new ArrayList<>();
        for (String line : Files.readAllLines(source.resolve("expected.tsv"), UTF_8)) {
            String[] fields = line.split("\t");
            expected.add(new String[] {fields[0], fields[1], fields[2], new String(Base64.getDecoder().decode(fields[3]), UTF_8)});
        }
        assertEquals(9, expected.size());
        Argon2idKdf kdf = new Argon2idKdf();
        for (String name : List.of("vault", "keyed")) {
            Path file = temp.resolve(name + ".db");
            assertEquals(OptionalInt.of(6), VaultRepository.headerVersion(file));
            boolean keyed = name.equals("keyed");
            String before = NewerFormats.sha256(file);
            // without a terminal: read-only in format 6, every value shown, nothing written
            try (SqliteVault vault = SqliteVault.open(file, kdf, new SecureRandom(), false);
                 Secret master = Secret.fromPassphrase(MASTER.toCharArray());
                 KeyFile keyFile = keyed ? KeyFile.read(temp.resolve("keyed.key")) : null) {
                assertEquals(new SlotSummary(true, keyed, 0, false, 0, 0), vault.slots());
                assertEquals(ReadOnly.Reason.NOT_INTERACTIVE, vault.readOnly().orElseThrow().reason());
                vault.unlockVault(master, keyFile);
                assertEquals(6, vault.format());
                assertTrue(vault.formatUpdate().isEmpty());
                compare(vault, expected, name);
            }
            assertEquals(before, NewerFormats.sha256(file), "byte-identical");

            try (SqliteVault vault = SqliteVault.open(file, kdf, new SecureRandom(), true);
                 Secret master = Secret.fromPassphrase(MASTER.toCharArray());
                 KeyFile keyFile = keyed ? KeyFile.read(temp.resolve("keyed.key")) : null) {
                assertTrue(vault.readOnly().isEmpty(), "an interactive unlock may update it");
                vault.unlockVault(master, keyFile);
                assertEquals(VaultFormat.CURRENT, vault.format());
                assertTrue(vault.readOnly().isEmpty());
                FormatUpdate update = vault.formatUpdate().orElseThrow();
                assertEquals(6, update.fromFormat());
                assertTrue(update.backup().getFileName().toString().startsWith(name + "-before-format-7-g"),
                        update.backup().toString());
                assertEquals(OptionalInt.of(6), VaultRepository.headerVersion(update.backup()));
                assertTrue(update.movedNotes().isEmpty());
                VaultState state = vault.stateForTest();
                assertTrue(state.migratedFrom().isEmpty(), "created as format 6");
                assertEquals(List.of(new VaultState.FormatChange(6, 7, state.formatUpdates().getFirst().at())),
                        state.formatUpdates());
                assertEquals(List.of(update.backup().toString()),
                        state.preUpdateBackups().stream().map(VaultState.Backup::file).toList());
                // created before recovery codes existed: {M}, the recovery code is due, and the update keeps that
                assertTrue(state.recoveryCodeRequiredSince().isPresent());
                assertEquals(state.recoveryCodeRequiredSince(), vault.recoveryCodeDue());
                compare(vault, expected, name);
                for (Entry entry : vault.entries()) {
                    EntryV2 v2 = vault.entryV2ForTest(entry.id());
                    assertEquals(EntryV2.LOGIN, v2.kind());
                    assertEquals(1, v2.rev(), "rev 1 after the update");
                    assertEquals(entry.created(), v2.created());
                }
                if (!keyed) { // the mandatory step, then the code opens the recover flow (two Argon2id runs of 1 GiB)
                    String code;
                    try (RecoveryCodeOffer offer = vault.offerRecoveryCode(null)) {
                        vault.commitRecoveryCode(TestVaults.confirm(offer));
                        code = new String(offer.text());
                    }
                    assertTrue(vault.recoveryCodeDue().isEmpty());
                    assertTrue(vault.stateForTest().recoveryCodeRequiredSince().isEmpty(), "removed with the commit");
                    vault.lockVault();
                    try (RecoveryCodeOffer next = vault.startRecovery(code.toCharArray())) {
                        assertEquals(2, next.sequence());
                        assertEquals(VaultService.State.RECOVERING, vault.state());
                    }
                    vault.lockVault(); // abandoned: nothing changed
                }
            }
            assertEquals(OptionalInt.of(7), VaultRepository.headerVersion(file));
        }
    }

    private static void compare(SqliteVault vault, List<String[]> expected, String name) {
        for (String[] row : expected) {
            if (!row[0].equals(name)) {
                continue;
            }
            Entry entry = vault.entries().stream().filter(e -> e.draft().site().equals(row[1])).findFirst().orElseThrow();
            String actual = switch (row[2]) {
                case "password" -> reveal(vault.password(entry.id()));
                case "previous1" -> reveal(vault.previousPassword(entry.id(), 0));
                case "token" -> TokenCodec.encode(entry.token());
                default -> throw new AssertionError(row[2]);
            };
            assertEquals(row[3], actual, String.join(" ", row[0], row[1], row[2]));
        }
    }

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }
}
