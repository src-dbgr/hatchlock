package app.hatchlock.vault;

import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.Map;

/**
 * Writes vault files in the table layout of formats 4 and 5, exactly as versions up to 1.5 did
 * ({@code VaultRepository.create} and {@code apply} of that time), now that this version writes
 * format 6 only: for the tests of the update from 4 and 5. The rows are given sealed.
 */
final class Format5Files {

    private Format5Files() {
    }

    static void write(Path file, int version, VaultRepository.Metadata metadata, byte[] keyring,
                      Map<String, byte[]> entries, Map<String, byte[]> secrets, byte[] manifest) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file)) {
            try (Statement ddl = connection.createStatement()) {
                ddl.execute("PRAGMA journal_mode = DELETE");
                ddl.executeUpdate("""
                        CREATE TABLE vault (
                            id INTEGER PRIMARY KEY CHECK (id = 1),
                            kek_salt BLOB NOT NULL,
                            kdf_memory_kib INTEGER NOT NULL,
                            kdf_iterations INTEGER NOT NULL,
                            kdf_parallelism INTEGER NOT NULL,
                            wrapped_dk BLOB NOT NULL,
                            token_salt BLOB NOT NULL,
                            keyring_record BLOB NOT NULL,
                            manifest_record BLOB NOT NULL,
                            created TEXT NOT NULL,
                            key_file_id BLOB)""");
                ddl.executeUpdate("CREATE TABLE entries (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
                ddl.executeUpdate("CREATE TABLE secrets (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
            }
            try (PreparedStatement insert = connection.prepareStatement("""
                    INSERT INTO vault (id, kek_salt, kdf_memory_kib, kdf_iterations, kdf_parallelism, wrapped_dk,
                                       token_salt, keyring_record, manifest_record, created, key_file_id)
                    VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""")) {
                insert.setBytes(1, metadata.kekSalt());
                insert.setInt(2, metadata.kdf().memoryKiB());
                insert.setInt(3, metadata.kdf().iterations());
                insert.setInt(4, metadata.kdf().parallelism());
                insert.setBytes(5, metadata.wrappedDataKey());
                insert.setBytes(6, metadata.tokenSalt());
                insert.setBytes(7, keyring);
                insert.setBytes(8, manifest);
                insert.setString(9, metadata.created().toString());
                insert.setBytes(10, metadata.keyFileId());
                insert.executeUpdate();
            }
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                try (PreparedStatement insert = connection.prepareStatement("INSERT INTO entries (id, record) VALUES (?, ?)")) {
                    insert.setString(1, entry.getKey());
                    insert.setBytes(2, entry.getValue());
                    insert.executeUpdate();
                }
            }
            for (Map.Entry<String, byte[]> secret : secrets.entrySet()) {
                try (PreparedStatement insert = connection.prepareStatement("INSERT INTO secrets (id, record) VALUES (?, ?)")) {
                    insert.setString(1, secret.getKey());
                    insert.setBytes(2, secret.getValue());
                    insert.executeUpdate();
                }
            }
            try (Statement pragma = connection.createStatement()) {
                pragma.executeUpdate("PRAGMA user_version = " + version);
            }
        }
    }
}
