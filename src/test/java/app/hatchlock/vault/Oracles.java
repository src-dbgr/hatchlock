package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.Secret;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * What an attacker with a copy of the vault file (and a correct guess of the master) can
 * check offline: no salt in the file, nor a salt known from old tokens, may lead to a key that
 * verifies a record. The one deliberate exception (DESIGN.md 9.8): without a key file, the
 * kek salt of the master slot gives the KEK, which opens that slot. Reads a format 7 file.
 */
final class Oracles {

    private Oracles() {
    }

    static void assertNoOracle(Path file, KeyDerivationFunction kdf, String master, boolean withKeyFile,
                               byte[]... knownSalts) throws Exception {
        byte[] content = Files.readAllBytes(file);
        for (byte[] salt : knownSalts) {
            assertFalse(contains(content, salt), "an old salt is still in the file");
        }
        assertFalse(Files.exists(file.resolveSibling(file.getFileName() + "-journal")), "no journal left behind");

        byte[] kekSalt;
        byte[] tokenSalt;
        byte[] wrapped;
        byte[] wrappedAad;
        byte[] manifest;
        KdfParameters parameters;
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
             Statement statement = connection.createStatement()) {
            try (ResultSet row = statement.executeQuery("SELECT token_salt, manifest_record, "
                    + "kdf_memory_kib, kdf_iterations, kdf_parallelism FROM vault")) {
                tokenSalt = row.getBytes(1);
                manifest = row.getBytes(2);
                parameters = new KdfParameters(row.getInt(3), row.getInt(4), row.getInt(5));
            }
            try (ResultSet row = statement.executeQuery("SELECT id, kind, params, wrapped, meta FROM slots WHERE kind = 1")) {
                Slot slot = new Slot(row.getBytes(1), row.getInt(2), row.getBytes(3), row.getBytes(4), row.getBytes(5));
                kekSalt = ((SlotParams.Master) slot.decodedParams().orElseThrow()).kekSalt();
                wrapped = slot.wrapped();
                wrappedAad = slot.aad();
            }
        }
        List<byte[]> salts = new ArrayList<>(List.of(kekSalt, tokenSalt));
        salts.addAll(List.of(knownSalts));
        for (byte[] salt : salts) {
            try (Secret guess = Secret.fromPassphrase(master.toCharArray());
                 Secret key = kdf.deriveKey(guess, salt, parameters);
                 Secret recordKey = SqliteVault.recordKeyOf(key)) {
                assertThrows(RecordCipher.InvalidRecordException.class, () -> RecordCipher.open(key, Manifest.AAD, manifest));
                assertThrows(RecordCipher.InvalidRecordException.class,
                        () -> RecordCipher.open(recordKey, Manifest.AAD, manifest));
                if (withKeyFile || salt != kekSalt) {
                    assertThrows(RecordCipher.InvalidRecordException.class,
                            () -> RecordCipher.open(key, wrappedAad, wrapped));
                }
            }
        }
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }
}
