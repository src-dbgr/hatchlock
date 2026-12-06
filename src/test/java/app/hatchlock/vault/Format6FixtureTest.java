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
 * The format 6 fixture (src/test/resources/fixtures/format6, made by this version's jar with
 * {@code make-format6-fixture.sh}, see the README there): a second implementation of format 6
 * and every later Hatchlock must open it with the published master passphrase and key file and
 * show exactly these passwords. Real Argon2id (1 GiB), one run per vault.
 */
class Format6FixtureTest {

    private static final String MASTER = "fixture master passphrase";

    @TempDir
    Path temp;

    @Test
    void theFormat6FixtureOpensWithEveryPassword() throws Exception {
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
            try (SqliteVault vault = SqliteVault.open(file, kdf, new SecureRandom(), false);
                 Secret master = Secret.fromPassphrase(MASTER.toCharArray());
                 KeyFile keyFile = keyed ? KeyFile.read(temp.resolve("keyed.key")) : null) {
                assertEquals(new SlotSummary(true, keyed, 0, false, 0, 0), vault.slots());
                assertTrue(vault.readOnly().isEmpty(), "format 6 needs no update, also without a terminal");
                vault.unlockVault(master, keyFile);
                assertTrue(vault.formatUpdate().isEmpty());
                assertTrue(vault.stateForTest().migratedFrom().isEmpty(), "created as format 6");
                assertTrue(vault.stateForTest().recoveryCodeRequiredSince().isPresent());
                // created before recovery codes existed: {M}, the recovery code is due (also without a terminal: the
                // grace period is the client's), and nothing opens it but the mandatory step
                assertEquals(vault.stateForTest().recoveryCodeRequiredSince(), vault.recoveryCodeDue());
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
            assertEquals(OptionalInt.of(6), VaultRepository.headerVersion(file));
        }
    }

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }
}
