package app.hatchlock.vault;

import app.hatchlock.crypto.Argon2idKdf;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.token.TokenCodec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Vaults made by every released version (src/test/resources/fixtures/released, see the README
 * there) open with this version, and every current and previous password and every token is
 * exactly what that version showed. All of them are format 5; they unlock with the real
 * Argon2id parameters they were made with (1 GiB), one run per vault.
 */
class ReleasedFixturesTest {

    private static final String MASTER = "fixture master passphrase";
    /** Every release up to this one has fixtures; a new release adds its folder with the script. */
    private static final List<String> RELEASES = List.of("1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.1.0", "1.2.0", "1.2.1",
            "1.3.0", "1.3.1", "1.3.2", "1.4.0");

    @TempDir
    Path temp;

    private static Path fixtures() throws URISyntaxException {
        return Path.of(ReleasedFixturesTest.class.getResource("/fixtures/released").toURI());
    }

    /** One expected value: vault, site, kind (password, previous1, token) and the value. */
    private record Expected(String vault, String site, String kind, String value) {
    }

    private static List<Expected> expected(Path folder) throws IOException {
        List<Expected> rows = new ArrayList<>();
        for (String line : Files.readAllLines(folder.resolve("expected.tsv"), UTF_8)) {
            String[] fields = line.split("\t");
            assertEquals(4, fields.length, line);
            rows.add(new Expected(fields[0], fields[1], fields[2], new String(Base64.getDecoder().decode(fields[3]), UTF_8)));
        }
        return rows;
    }

    @Test
    void everyReleaseHasItsFixtures() throws Exception {
        try (Stream<Path> folders = Files.list(fixtures())) {
            List<String> present = folders.filter(Files::isDirectory).map(f -> f.getFileName().toString()).sorted().toList();
            assertEquals(RELEASES.stream().sorted().toList(), present);
        }
        for (String release : RELEASES) {
            for (String file : List.of("vault.db", "keyed.db", "keyed.key", "expected.tsv")) {
                assertTrue(Files.isRegularFile(fixtures().resolve(release).resolve(file)), release + "/" + file);
            }
            assertEquals(java.util.OptionalInt.of(5), VaultRepository.readOnlyVersion(fixtures().resolve(release).resolve("vault.db")),
                    "every release up to 1.4 writes format 5: " + release);
        }
    }

    @Test
    void everyPasswordOfEveryReleaseIsUnchanged() throws Exception {
        Argon2idKdf kdf = new Argon2idKdf(); // shared: its memory is reused across the runs
        for (String release : RELEASES) {
            Path source = fixtures().resolve(release);
            Path folder = Files.createDirectories(temp.resolve(release));
            for (String file : List.of("vault.db", "keyed.db", "keyed.key")) {
                Files.copy(source.resolve(file), folder.resolve(file));
            }
            Map<String, List<Expected>> byVault = new TreeMap<>();
            for (Expected row : expected(source)) {
                byVault.computeIfAbsent(row.vault(), v -> new ArrayList<>()).add(row);
            }
            assertEquals(List.of("keyed", "vault"), List.copyOf(byVault.keySet()), release);
            for (Map.Entry<String, List<Expected>> vault : byVault.entrySet()) {
                boolean keyed = vault.getKey().equals("keyed");
                try (SqliteVault opened = SqliteVault.open(folder.resolve(vault.getKey() + ".db"), kdf, new SecureRandom());
                     Secret master = Secret.fromPassphrase(MASTER.toCharArray());
                     KeyFile keyFile = keyed ? KeyFile.read(folder.resolve("keyed.key")) : null) {
                    assertEquals(VaultService.State.LOCKED, opened.state(), release);
                    assertEquals(keyed, opened.requiresKeyFile(), release);
                    opened.unlockVault(master, keyFile);
                    for (Expected row : vault.getValue()) {
                        Entry entry = opened.entries().stream().filter(e -> e.draft().site().equals(row.site()))
                                .findFirst().orElseThrow(() -> new AssertionError(release + ": no entry " + row.site()));
                        String actual = switch (row.kind()) {
                            case "password" -> reveal(opened.password(entry.id()));
                            case "previous1" -> reveal(opened.previousPassword(entry.id(), 0));
                            case "token" -> TokenCodec.encode(entry.token());
                            default -> throw new AssertionError(row.kind());
                        };
                        assertEquals(row.value(), actual, release + " " + row);
                    }
                }
            }
            assertEquals(java.util.OptionalInt.of(5), VaultRepository.readOnlyVersion(folder.resolve("vault.db")),
                    "opening a format 5 vault does not change its format");
        }
    }

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }
}
