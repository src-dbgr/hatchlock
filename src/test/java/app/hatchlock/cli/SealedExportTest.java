package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.age.AgeException;
import app.hatchlock.age.AgeFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.importer.BitwardenJsonExport;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.TestVaults;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.*;

/**
 * {@code hatch export} seals the last chunk of the age file only after the whole export was written: a write that
 * fails half-way never leaves a shorter file that decrypts.
 */
class SealedExportTest {

    @TempDir
    Path dir;

    @Test
    void aFailedWriteIsAbortedNotSealed() throws Exception {
        SecureRandom random = new SecureRandom();
        try (SqliteVault vault = new SqliteVault(dir.resolve("v.db"), new FastTestKdf(), random);
             Secret passphrase = AgeFile.passphrase("an export passphrase".toCharArray())) {
            try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
                TestVaults.create(vault, master);
            }
            Entry entry = vault.addStored(new EntryDraft("Mail", "", "jane", ""), "pw".toCharArray());
            byte[] content = new byte[300_000];
            random.nextBytes(content);
            vault.attach(entry.id(), "scan.png", content);

            // a sink that fails after 200 000 bytes, as a full disk would
            ByteArrayOutputStream written = new ByteArrayOutputStream() {
                @Override
                public synchronized void write(byte[] b, int off, int len) {
                    if (size() + len > 200_000) {
                        throw new java.io.UncheckedIOException(new IOException("disk full"));
                    }
                    super.write(b, off, len);
                }
            };
            try (BitwardenJsonExport.Streamed export = BitwardenJsonExport.stream(vault, vault.entries(),
                    new ArrayList<>(), new ArrayList<>(), true);
                 AgeFile.Encryptor encryptor = AgeFile.encryptor(passphrase, 10, random)) {
                assertThrows(java.io.UncheckedIOException.class,
                        () -> VaultCli.sealedExport(export, encryptor, written, new ArrayList<>()));
            }
            assertTrue(written.size() > 0);
            AgeException e = assertThrows(AgeException.class,
                    () -> AgeFile.decrypt(written.toByteArray(), passphrase, 1 << 20));
            assertEquals(AgeException.Reason.AGE_DAMAGED, e.reason(), "no last chunk was sealed");

            // the same export written completely decrypts
            ByteArrayOutputStream complete = new ByteArrayOutputStream();
            try (BitwardenJsonExport.Streamed export = BitwardenJsonExport.stream(vault, vault.entries(),
                    new ArrayList<>(), new ArrayList<>(), true);
                 AgeFile.Encryptor encryptor = AgeFile.encryptor(passphrase, 10, random)) {
                VaultCli.sealedExport(export, encryptor, complete, new ArrayList<>());
                assertEquals(encryptor.fileLength(export.length()), complete.size());
            }
            assertTrue(AgeFile.decrypt(complete.toByteArray(), passphrase, 1 << 20).length > 400_000);
        }
    }
}
