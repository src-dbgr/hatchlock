package app.hatchlock.age;

import app.hatchlock.crypto.Secret;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The streaming encryptor and decryptor of {@link AgeFile}: a stream gives the same file format as {@link
 * AgeFile#encrypt}, an encryptor seals one file only (no key and nonce twice), and an aborted stream never becomes a
 * valid file.
 */
class AgeStreamingTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;

    private static Secret passphrase() {
        return AgeFile.passphrase("an export passphrase".toCharArray());
    }

    @Test
    void aStreamedFileDecryptsAndHasTheDeclaredLength() throws Exception {
        for (int size : new int[]{0, 1, 64 * 1024, 64 * 1024 + 1, 200_000}) {
            byte[] content = new byte[size];
            RANDOM.nextBytes(content);
            ByteArrayOutputStream file = new ByteArrayOutputStream();
            try (Secret passphrase = passphrase(); AgeFile.Encryptor encryptor = AgeFile.encryptor(passphrase, 10, RANDOM)) {
                AgeFile.Stream age = encryptor.open(file);
                for (int i = 0; i < size; i += 1000) {
                    age.write(content, i, Math.min(1000, size - i));
                }
                age.close();
                assertEquals(encryptor.fileLength(size), file.size());
                assertArrayEquals(content, AgeFile.decrypt(file.toByteArray(), passphrase, 1 << 20));
                Path onDisk = dir.resolve(size + ".age");
                Files.write(onDisk, file.toByteArray());
                try (AgeFile.Decryptor decryptor = AgeFile.decryptor(onDisk, passphrase, 1 << 20);
                     InputStream in = decryptor.stream()) {
                    assertArrayEquals(content, in.readAllBytes());
                }
            }
        }
    }

    @Test
    void anEncryptorSealsOneFileOnly() throws Exception {
        try (Secret passphrase = passphrase(); AgeFile.Encryptor encryptor = AgeFile.encryptor(passphrase, 10, RANDOM)) {
            encryptor.open(new ByteArrayOutputStream()).close();
            assertThrows(IllegalStateException.class, () -> encryptor.open(new ByteArrayOutputStream()),
                    "a second stream would reuse the file key and the payload nonce");
        }
    }

    @Test
    void anAbortedStreamIsNoValidFileAndSealsNothingMore() throws Exception {
        byte[] content = new byte[150_000];
        RANDOM.nextBytes(content);
        ByteArrayOutputStream file = new ByteArrayOutputStream();
        try (Secret passphrase = passphrase(); AgeFile.Encryptor encryptor = AgeFile.encryptor(passphrase, 10, RANDOM)) {
            AgeFile.Stream age = encryptor.open(file);
            age.write(content, 0, 100_000); // one full chunk sealed, the rest buffered
            age.abort();
            int length = file.size();
            age.close(); // nothing after an abort
            assertEquals(length, file.size());
            assertThrows(IOException.class, () -> age.write(new byte[1], 0, 1));
            AgeException e = assertThrows(AgeException.class,
                    () -> AgeFile.decrypt(file.toByteArray(), passphrase, 1 << 20));
            assertEquals(AgeException.Reason.AGE_DAMAGED, e.reason());
            Path onDisk = dir.resolve("aborted.age");
            Files.write(onDisk, file.toByteArray());
            try (AgeFile.Decryptor decryptor = AgeFile.decryptor(onDisk, passphrase, 1 << 20);
                 InputStream in = decryptor.stream()) {
                IOException failed = assertThrows(IOException.class, in::readAllBytes);
                assertInstanceOf(AgeException.class, failed.getCause());
            }
        }
    }

    @Test
    void trailingDataOrATruncatedFileFailTheStream() throws Exception {
        byte[] content = new byte[70_000];
        RANDOM.nextBytes(content);
        try (Secret passphrase = passphrase()) {
            byte[] file = AgeFile.encrypt(content, passphrase, 10, RANDOM);
            for (byte[] changed : new byte[][]{java.util.Arrays.copyOf(file, file.length + 1),
                    java.util.Arrays.copyOf(file, file.length - 1)}) {
                Path onDisk = dir.resolve("changed-" + changed.length + ".age");
                Files.write(onDisk, changed);
                try (AgeFile.Decryptor decryptor = AgeFile.decryptor(onDisk, passphrase, 1 << 20);
                     InputStream in = decryptor.stream()) {
                    assertThrows(IOException.class, in::readAllBytes);
                }
            }
        }
    }
}
