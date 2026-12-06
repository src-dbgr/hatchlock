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
 * exactly what that version showed, also after the unlock updated them to format 6 (with a verified
 * backup first). All of them are format 5; they unlock with the real Argon2id parameters they were
 * made with (1 GiB), one run per vault. To keep the build fast,
 * a build opens the vaults of {@link #TESTED} (the first release, the last release of each minor
 * version and the newest one); {@code -Dhatchlock.allFixtures=true} opens those of every release.
 */
class ReleasedFixturesTest {

    private static final String MASTER = "fixture master passphrase";
    /** Every release up to this one has fixtures; a new release adds its folder with the script. */
    private static final List<String> RELEASES = List.of("1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.1.0", "1.2.0", "1.2.1",
            "1.3.0", "1.3.1", "1.3.2", "1.4.0", "1.5.0");
    /** Opened in every build: the first release, the last of each minor version, the newest. */
    private static final List<String> TESTED = List.of("1.0.0", "1.0.3", "1.1.0", "1.2.1", "1.3.2", "1.4.0", "1.5.0");

    private static List<String> opened() {
        return Boolean.getBoolean("hatchlock.allFixtures") ? RELEASES : TESTED;
    }

    /** x.y.z as a comparable number. */
    private static long order(String version) {
        String[] parts = version.split("\\.");
        return Long.parseLong(parts[0]) * 1_000_000 + Long.parseLong(parts[1]) * 1_000 + Long.parseLong(parts[2]);
    }

    /**
     * Nobody forgets the fixtures of a release: the newest release in CHANGELOG.md before the
     * version of this checkout (.release-please-manifest.json; between releases it is the last
     * release, which may not have its fixtures yet) must have them, and so must the newest
     * release of every minor version before it.
     */
    @Test
    void theNewestReleaseBeforeThisOneHasFixtures() throws Exception {
        String manifest = Files.readString(Path.of(".release-please-manifest.json"), UTF_8);
        java.util.regex.Matcher current = java.util.regex.Pattern.compile("\"\\.\"\\s*:\\s*\"(\\d+\\.\\d+\\.\\d+)").matcher(manifest);
        assertTrue(current.find(), manifest);
        List<String> released = new ArrayList<>();
        java.util.regex.Matcher heading = java.util.regex.Pattern.compile("(?m)^## \\[(\\d+\\.\\d+\\.\\d+)\\]")
                .matcher(Files.readString(Path.of("CHANGELOG.md"), UTF_8));
        while (heading.find()) {
            released.add(heading.group(1));
        }
        String newestBefore = released.stream().filter(v -> order(v) < order(current.group(1)))
                .max(java.util.Comparator.comparingLong(ReleasedFixturesTest::order)).orElseThrow();
        assertTrue(RELEASES.contains(newestBefore) && Files.isDirectory(fixtures().resolve(newestBefore)),
                "Add the fixtures of " + newestBefore + ": src/test/resources/fixtures/released/make-released-fixtures.sh"
                        + " (README there), and add it to RELEASES");
        assertTrue(RELEASES.containsAll(TESTED));
    }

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
            assertEquals(java.util.OptionalInt.of(5), VaultRepository.headerVersion(fixtures().resolve(release).resolve("vault.db")),
                    "every release up to 1.5 writes format 5: " + release);
        }
    }

    @Test
    void everyPasswordOfEveryReleaseIsUnchanged() throws Exception {
        Argon2idKdf kdf = new Argon2idKdf(); // shared: its memory is reused across the runs
        for (String release : opened()) {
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
            // the newest release's vaults are opened a second time from disk, after the update
            int passes = release.equals(RELEASES.getLast()) ? 2 : 1;
            for (int pass = 0; pass < passes; pass++)
            for (Map.Entry<String, List<Expected>> vault : byVault.entrySet()) {
                boolean keyed = vault.getKey().equals("keyed");
                boolean updated = pass == 1;
                try (SqliteVault opened = SqliteVault.open(folder.resolve(vault.getKey() + ".db"), kdf, new SecureRandom());
                     Secret master = Secret.fromPassphrase(MASTER.toCharArray());
                     KeyFile keyFile = keyed ? KeyFile.read(folder.resolve("keyed.key")) : null) {
                    assertEquals(VaultService.State.LOCKED, opened.state(), release);
                    assertEquals(keyed, opened.requiresKeyFile(), release);
                    opened.unlockVault(master, keyFile);
                    assertEquals(VaultFormat.CURRENT, opened.format(), "updated to format 6 on the unlock: " + release);
                    assertTrue(opened.readOnly().isEmpty(), release);
                    assertEquals(updated, opened.formatUpdate().isEmpty(), "updated once, then format 6");
                    // updated vaults have no recovery code yet: the mandatory step (concept 5.4) is due, from the update on
                    boolean committed = updated && !keyed; // the newest release's vault got its code on the first pass
                    assertEquals(!committed, opened.recoveryCodeDue().isPresent(), "the recovery code is required: " + release);
                    assertEquals(committed, opened.slots().recovery(), release);
                    if (!updated && !keyed && release.equals(RELEASES.getLast())) {
                        try (RecoveryCodeOffer offer = opened.offerRecoveryCode(null)) {
                            opened.commitRecoveryCode(TestVaults.confirm(offer));
                        }
                        assertTrue(opened.recoveryCodeDue().isEmpty());
                        assertEquals(new SlotSummary(true, false, 0, true, 0, 0), opened.slots());
                    }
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
            for (String vault : List.of("vault", "keyed")) {
                assertEquals(java.util.OptionalInt.of(VaultFormat.CURRENT), VaultRepository.headerVersion(folder.resolve(vault + ".db")),
                        "the unlock updated the format: " + release);
                try (Stream<Path> backups = Files.list(folder.resolve(VaultDirectory.BACKUP_FOLDER))) {
                    List<Path> copies = backups.filter(f -> f.getFileName().toString().startsWith(vault + "-before-format-6-g")).toList();
                    assertEquals(1, copies.size(), release + " " + vault);
                    assertEquals(java.util.OptionalInt.of(5), VaultRepository.headerVersion(copies.getFirst()), "the copy is format 5");
                }
            }
        }
    }

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }
}
