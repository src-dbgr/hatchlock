package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * A re-key killed in another process (concept unlock-and-recovery 9.2, "in one transaction"): killed half-way, inside
 * the transaction, the vault file is byte for byte as before (the re-sealed pages wait in SQLite's page cache for the
 * commit) and opens with the former master with everything in it; killed after the commit, it opens with the new
 * master only and holds everything too.
 */
class RekeyCrashTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private Path file() {
        return dir.resolve("vault.db");
    }

    /** A vault with a password and two attachments of several chunks; returns the password and the content. */
    private Filled fill() {
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = RekeyTest.master(RekeyTest.OLD)) {
            TestVaults.create(vault, master);
        }
        Entry entry = vault.add(new EntryDraft("github.com", "", "alice", ""), PasswordPolicy.DEFAULT);
        // 4 MiB: more than SQLite's default page cache (2 MiB), which would spill re-sealed pages into the file
        byte[] content = new byte[1 << 20];
        RANDOM.nextBytes(content);
        AttachmentInfo first = vault.attach(entry.id(), "a.bin", content);
        for (String name : List.of("b.bin", "c.bin", "d.bin")) {
            vault.attach(entry.id(), name, content);
        }
        String password;
        try (var p = vault.password(entry.id())) {
            password = new String(p.characters());
        }
        vault.lockVault();
        return new Filled(entry.id(), first.id(), password, content);
    }

    private record Filled(UUID entry, UUID attachment, String password, byte[] content) {
    }

    private void check(Filled filled, String master, String wrong) throws Exception {
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret other = RekeyTest.master(wrong)) {
            assertThrows(WrongMasterException.class, () -> vault.unlockVault(other));
        }
        try (Secret right = RekeyTest.master(master)) {
            vault.unlockVault(right); // verifies every record and the manifest
        }
        try (var p = vault.password(filled.entry())) {
            assertEquals(filled.password(), new String(p.characters()));
        }
        assertArrayEquals(filled.content(), vault.attachment(filled.entry(), filled.attachment()));
        vault.lockVault();
    }

    private Process child(String mode) throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        return new ProcessBuilder(java, "-Duser.home=" + System.getProperty("user.home"),
                "-cp", System.getProperty("java.class.path"), RekeyChild.class.getName(), file().toString(), mode)
                .redirectError(ProcessBuilder.Redirect.INHERIT)
                .start();
    }

    private static void awaitLine(Process process, String expected) throws Exception {
        BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream(), UTF_8));
        String line = reader.readLine();
        assertEquals(expected, line);
    }

    private byte[] manifestRecord() throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement select = connection.createStatement();
             ResultSet row = select.executeQuery("SELECT manifest_record FROM vault")) {
            row.next();
            return row.getBytes(1);
        }
    }

    @Test
    void killedHalfWayTheFormerVaultOpensWithEverything() throws Exception {
        Filled filled = fill();
        byte[] before = Files.readAllBytes(file());
        Process process = child("midway");
        try {
            awaitLine(process, "MIDWAY");
            Path journal = dir.resolve("vault.db-journal");
            assertTrue(Files.exists(journal), "killed inside the transaction: the rollback journal is there");
        } finally {
            process.destroyForcibly();
            assertTrue(process.waitFor(30, TimeUnit.SECONDS));
        }
        assertArrayEquals(before, Files.readAllBytes(file()),
                "4 MiB re-sealed, yet nothing reached the vault file: the pages wait in SQLite's cache for the commit");
        check(filled, RekeyTest.OLD, RekeyTest.NEW); // the open ignores or rolls back what the journal holds
        assertArrayEquals(before, Files.readAllBytes(file()), "the file is byte for byte the one before the re-key");
    }

    @Test
    void killedAfterTheCommitTheNewVaultOpensWithEverything() throws Exception {
        Filled filled = fill();
        byte[] manifest = manifestRecord();
        Process process = child("done");
        try {
            awaitLine(process, "DONE");
        } finally {
            process.destroyForcibly();
            assertTrue(process.waitFor(30, TimeUnit.SECONDS));
        }
        assertFalse(java.util.Arrays.equals(manifest, manifestRecord()));
        check(filled, RekeyTest.NEW, RekeyTest.OLD);
    }
}
