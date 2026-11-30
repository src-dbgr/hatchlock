package com.sam.key.vault;

import com.sam.key.crypto.KdfParameters;
import com.sam.key.token.Token;
import org.sqlite.JDBC;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;

/**
 * JDBC access to the SQLite vault file. Stores only opaque, encrypted records plus the
 * public vault metadata; knows nothing about keys or entries. Every value goes through a
 * {@link PreparedStatement}.
 * <pre>
 *   vault(id = 1, salt, kdf_memory_kib, kdf_iterations, kdf_parallelism, check_record, manifest_record, created)
 *   entries(id TEXT PRIMARY KEY, record BLOB)
 * </pre>
 * The file and the directories created for it are readable by the owner only (POSIX).
 * Every connection uses {@code journal_mode=DELETE} (no WAL file lingering next to the
 * database), {@code secure_delete=ON} (deleted records are overwritten with zeros) and
 * {@code foreign_keys=ON}.
 */
final class VaultRepository {

    /** 3 adds key_file_id; version 2 vaults are migrated on open. */
    static final int SCHEMA_VERSION = 3;

    static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS = PosixFilePermissions.fromString("rwx------");
    static final Set<PosixFilePermission> FILE_PERMISSIONS = PosixFilePermissions.fromString("rw-------");

    /**
     * Public vault metadata, stored in plain text.
     *
     * @param keyFileId identifier of the key file protecting the records, null without key file
     */
    record Metadata(byte[] salt, KdfParameters kdf, byte[] checkRecord, Instant created, byte[] keyFileId) {
        Metadata {
            if (salt == null || salt.length != Token.SALT_LENGTH) {
                throw new IllegalArgumentException("Vault salt must have " + Token.SALT_LENGTH + " bytes");
            }
            salt = salt.clone();
            checkRecord = checkRecord.clone();
            keyFileId = keyFileId == null ? null : keyFileId.clone();
        }

        @Override
        public byte[] keyFileId() {
            return keyFileId == null ? null : keyFileId.clone();
        }

        Metadata withKeyFile(byte[] newCheckRecord, byte[] newKeyFileId) {
            return new Metadata(salt, kdf, newCheckRecord, created, newKeyFileId);
        }

        @Override
        public byte[] salt() {
            return salt.clone();
        }

        @Override
        public byte[] checkRecord() {
            return checkRecord.clone();
        }
    }

    private final Path file;
    private final String url;

    VaultRepository(Path file) {
        this.file = file.toAbsolutePath().normalize();
        String name = this.file.toString();
        // sqlite-jdbc interprets everything after '?' in the file name as connection pragmas
        if (name.indexOf('?') >= 0) {
            throw new IllegalArgumentException("Vault path must not contain '?': " + name);
        }
        this.url = JDBC.PREFIX + name;
    }

    Path file() {
        return file;
    }

    /** @return the metadata, or empty if no vault has been created in the file yet */
    Optional<Metadata> loadMetadata() {
        if (!Files.exists(file)) {
            return Optional.empty();
        }
        try (Connection connection = connect()) {
            int version = schemaVersion(connection);
            if (version == 0) {
                return Optional.empty();
            }
            if (version == 2) {
                migrateFrom2(connection);
            }
            try (PreparedStatement select = connection.prepareStatement(
                    "SELECT salt, kdf_memory_kib, kdf_iterations, kdf_parallelism, check_record, created, key_file_id "
                            + "FROM vault WHERE id = 1");
                 ResultSet row = select.executeQuery()) {
                if (!row.next()) {
                    return Optional.empty();
                }
                // the KdfParameters constructor enforces floor and ceiling on manipulated values
                KdfParameters kdf = new KdfParameters(row.getInt(2), row.getInt(3), row.getInt(4));
                return Optional.of(new Metadata(row.getBytes(1), kdf, row.getBytes(5), Instant.parse(row.getString(6)),
                        row.getBytes(7)));
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot read the vault " + file, e);
        } catch (IllegalArgumentException | NullPointerException | DateTimeParseException e) {
            throw new VaultCorruptedException("Vault metadata in " + file + " is invalid", e);
        }
    }

    /**
     * Creates the file (owner-only permissions), the schema and the metadata row in one transaction.
     *
     * @throws IllegalStateException if the file already contains a vault
     */
    void create(Metadata metadata, byte[] manifest) {
        createFile();
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                if (schemaVersion(connection) == 0) {
                    try (Statement ddl = connection.createStatement()) {
                        ddl.executeUpdate("""
                                CREATE TABLE vault (
                                    id INTEGER PRIMARY KEY CHECK (id = 1),
                                    salt BLOB NOT NULL,
                                    kdf_memory_kib INTEGER NOT NULL,
                                    kdf_iterations INTEGER NOT NULL,
                                    kdf_parallelism INTEGER NOT NULL,
                                    check_record BLOB NOT NULL,
                                    manifest_record BLOB NOT NULL,
                                    created TEXT NOT NULL,
                                    key_file_id BLOB)""");
                        ddl.executeUpdate("CREATE TABLE entries (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
                        ddl.executeUpdate("PRAGMA user_version = " + SCHEMA_VERSION); // constant, not a value
                    }
                }
                try (PreparedStatement count = connection.prepareStatement("SELECT COUNT(*) FROM vault");
                     ResultSet row = count.executeQuery()) {
                    if (row.next() && row.getInt(1) > 0) {
                        throw new IllegalStateException("The vault already exists");
                    }
                }
                try (PreparedStatement insert = connection.prepareStatement("""
                        INSERT INTO vault (id, salt, kdf_memory_kib, kdf_iterations, kdf_parallelism, check_record,
                                           manifest_record, created, key_file_id)
                        VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)""")) {
                    insert.setBytes(1, metadata.salt());
                    insert.setInt(2, metadata.kdf().memoryKiB());
                    insert.setInt(3, metadata.kdf().iterations());
                    insert.setInt(4, metadata.kdf().parallelism());
                    insert.setBytes(5, metadata.checkRecord());
                    insert.setBytes(6, manifest);
                    insert.setString(7, metadata.created().toString());
                    insert.setBytes(8, metadata.keyFileId());
                    insert.executeUpdate();
                }
                connection.commit();
            } catch (SQLException | RuntimeException | Error e) {
                connection.rollback();
                throw e;
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot create the vault " + file, e);
        }
    }

    /** The manifest record and all entry records, read in one transaction (a consistent snapshot). */
    record Snapshot(byte[] manifest, Map<String, byte[]> records) {
    }

    Snapshot loadSnapshot() {
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                byte[] manifest;
                try (PreparedStatement select = connection.prepareStatement("SELECT manifest_record FROM vault WHERE id = 1");
                     ResultSet row = select.executeQuery()) {
                    if (!row.next()) {
                        throw new VaultCorruptedException("The vault metadata of " + file + " is missing");
                    }
                    manifest = row.getBytes(1);
                }
                Map<String, byte[]> records = new LinkedHashMap<>();
                try (PreparedStatement select = connection.prepareStatement("SELECT id, record FROM entries");
                     ResultSet rows = select.executeQuery()) {
                    while (rows.next()) {
                        records.put(rows.getString(1), rows.getBytes(2));
                    }
                }
                return new Snapshot(manifest, records);
            } finally {
                connection.rollback(); // read-only
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot read the entries of " + file, e);
        }
    }

    /** Inserts an entry record and replaces the manifest in one transaction. */
    void insert(String id, byte[] record, byte[] manifest) {
        write("INSERT INTO entries (id, record) VALUES (?, ?)", id, record, manifest);
    }

    /** Replaces an entry record and the manifest in one transaction. */
    void update(String id, byte[] record, byte[] manifest) {
        write("UPDATE entries SET record = ? WHERE id = ?", record, id, manifest);
    }

    /** Deletes an entry record and replaces the manifest in one transaction. */
    void delete(String id, byte[] manifest) {
        write("DELETE FROM entries WHERE id = ?", id, null, manifest);
    }

    private void write(String sql, Object first, Object second, byte[] manifest) {
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement statement = connection.prepareStatement(sql)) {
                    statement.setObject(1, first);
                    if (second != null) {
                        statement.setObject(2, second);
                    }
                    expectOneRow(statement.executeUpdate());
                }
                try (PreparedStatement statement = connection.prepareStatement(
                        "UPDATE vault SET manifest_record = ? WHERE id = 1")) {
                    statement.setBytes(1, manifest);
                    expectOneRow(statement.executeUpdate());
                }
                connection.commit();
            } catch (SQLException | RuntimeException | Error e) {
                connection.rollback();
                throw e;
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot write to the vault " + file, e);
        }
    }

    /**
     * Replaces the check record, the key file id, every entry record and the manifest in one
     * transaction: used when the record key changes (key file turned on, replaced or off).
     * The set of entry ids must stay exactly the same.
     */
    void rekey(byte[] checkRecord, byte[] keyFileId, Map<String, byte[]> records, byte[] manifest) {
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement count = connection.prepareStatement("SELECT COUNT(*) FROM entries");
                     ResultSet row = count.executeQuery()) {
                    if (!row.next() || row.getInt(1) != records.size()) {
                        throw new VaultStorageException("The entries of " + file + " changed during re-encryption");
                    }
                }
                try (PreparedStatement update = connection.prepareStatement("UPDATE entries SET record = ? WHERE id = ?")) {
                    for (Map.Entry<String, byte[]> record : records.entrySet()) {
                        update.setBytes(1, record.getValue());
                        update.setString(2, record.getKey());
                        expectOneRow(update.executeUpdate());
                    }
                }
                try (PreparedStatement vault = connection.prepareStatement(
                        "UPDATE vault SET check_record = ?, key_file_id = ?, manifest_record = ? WHERE id = 1")) {
                    vault.setBytes(1, checkRecord);
                    vault.setBytes(2, keyFileId);
                    vault.setBytes(3, manifest);
                    expectOneRow(vault.executeUpdate());
                }
                connection.commit();
            } catch (SQLException | RuntimeException | Error e) {
                connection.rollback();
                throw e;
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot re-encrypt the vault " + file, e);
        }
    }

    /** Version 2 had no key file support: add the (empty) column. Existing data stays untouched. */
    private void migrateFrom2(Connection connection) throws SQLException {
        connection.setAutoCommit(false);
        try (Statement ddl = connection.createStatement()) {
            ddl.executeUpdate("ALTER TABLE vault ADD COLUMN key_file_id BLOB");
            ddl.executeUpdate("PRAGMA user_version = " + SCHEMA_VERSION); // constant, not a value
            connection.commit();
        } catch (SQLException | RuntimeException | Error e) {
            connection.rollback();
            throw e;
        } finally {
            connection.setAutoCommit(true);
        }
    }

    private void expectOneRow(int rows) {
        if (rows != 1) {
            throw new VaultStorageException("Expected to change one row in " + file + ", changed " + rows);
        }
    }

    private Connection connect() throws SQLException {
        Connection connection = new JDBC().connect(url, new Properties());
        try (Statement pragmas = connection.createStatement()) {
            pragmas.execute("PRAGMA journal_mode = DELETE");
            pragmas.execute("PRAGMA secure_delete = ON");
            pragmas.execute("PRAGMA foreign_keys = ON");
        } catch (SQLException e) {
            connection.close();
            throw e;
        }
        return connection;
    }

    private int schemaVersion(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("PRAGMA user_version")) {
            int version = row.next() ? row.getInt(1) : 0;
            if (version != 0 && version != 2 && version != SCHEMA_VERSION) {
                throw new VaultStorageException("Unsupported vault schema version " + version);
            }
            return version;
        }
    }

    /**
     * Creates the parent directories (rwx------) and an empty file (rw-------) before SQLite
     * opens it, so the file never exists with wider permissions. SQLite gives its journal
     * file the permissions of the database file.
     */
    private void createFile() {
        boolean posix = file.getFileSystem().supportedFileAttributeViews().contains("posix");
        try {
            Path parent = file.getParent();
            if (parent != null && !Files.isDirectory(parent)) {
                if (posix) {
                    Files.createDirectories(parent, PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS));
                } else {
                    Files.createDirectories(parent);
                }
            }
            FileAttribute<?>[] attributes = posix
                    ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS)}
                    : new FileAttribute<?>[0];
            try {
                Files.createFile(file, attributes);
            } catch (FileAlreadyExistsException e) {
                // an empty or schema-only file left by an earlier attempt: tighten it below
            }
            if (posix) {
                Files.setPosixFilePermissions(file, FILE_PERMISSIONS);
            }
        } catch (IOException e) {
            throw new VaultStorageException("Cannot create the vault file " + file, e);
        }
    }
}
