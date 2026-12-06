package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.token.Token;
import org.sqlite.JDBC;
import org.sqlite.SQLiteConfig;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Properties;
import java.util.Set;

/**
 * JDBC access to the SQLite vault file. Stores only opaque, encrypted records plus the
 * public vault metadata; knows nothing about keys or entries. Every value goes through a
 * {@link PreparedStatement}.
 * <pre>
 *   format 6 (docs/vault-format-6.md):
 *   vault(id = 1, token_salt, kdf_memory_kib, kdf_iterations, kdf_parallelism, keyring_record, state_record,
 *         manifest_record, created)
 *   slots(id BLOB PRIMARY KEY, kind INTEGER, params BLOB, wrapped BLOB, meta BLOB)   one row per key slot
 *   entries(id TEXT PRIMARY KEY, record BLOB)          one sealed record per entry
 *   secrets(id TEXT PRIMARY KEY, record BLOB)          one sealed record per stored password
 *
 *   formats 4 and 5 (read, and migrated to 6):
 *   vault(id = 1, kek_salt, kdf_memory_kib, kdf_iterations, kdf_parallelism, wrapped_dk, token_salt,
 *         keyring_record, manifest_record, created, key_file_id)
 * </pre>
 * Schema versions ({@code PRAGMA user_version}): 2 and 3 (3 added {@code key_file_id}) are
 * read as they are and migrated to 5 by {@link #migrate} once the vault is unlocked, because
 * the migration needs the master passphrase. Version 4 has the table layout of 5, but its
 * data key may have been derived from the old master (see DESIGN.md, section 9.9); it is
 * re-keyed to 5 by {@link #migrate} on the next unlock. Version 5 becomes 6 through
 * {@link #migrateToSlots}. Only format 6 is written otherwise ({@link #create}, {@link #apply}).
 * <p>
 * The file and the directories created for it are readable by the owner only (POSIX).
 * Every connection uses {@code journal_mode=DELETE} (no WAL file lingering next to the
 * database), {@code secure_delete=ON} (deleted records are overwritten with zeros) and
 * {@code foreign_keys=ON}. A repository opened read-only ({@link #VaultRepository(Path, boolean)})
 * uses read-only connections only, so it never writes the file, its folder or a journal.
 */
final class VaultRepository {

    /** 6: key slots and the state record. */
    static final int SCHEMA_VERSION = 6;
    /** Format 5: random data key, keyring, stored passwords, one wrapped data key. Read and migrated to 6. */
    static final int FORMAT_5 = 5;
    /** The first version with data key, keyring and secrets; re-keyed to {@link #FORMAT_5}. */
    static final int DATA_KEY_VERSION = 4;

    static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS = PosixFilePermissions.fromString("rwx------");
    static final Set<PosixFilePermission> FILE_PERMISSIONS = PosixFilePermissions.fromString("rw-------");

    /** The {@code vault} table of format 6 under the given name (the migration creates it under another name first). */
    private static String vaultTable6(String name) {
        return "CREATE TABLE " + name + """
                 (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    token_salt BLOB NOT NULL,
                    kdf_memory_kib INTEGER NOT NULL,
                    kdf_iterations INTEGER NOT NULL,
                    kdf_parallelism INTEGER NOT NULL,
                    keyring_record BLOB NOT NULL,
                    state_record BLOB NOT NULL,
                    manifest_record BLOB NOT NULL,
                    created TEXT NOT NULL)""";
    }

    private static final String SLOTS_TABLE = """
            CREATE TABLE slots (
                id BLOB PRIMARY KEY,
                kind INTEGER NOT NULL,
                params BLOB NOT NULL,
                wrapped BLOB NOT NULL,
                meta BLOB NOT NULL)""";

    /**
     * Public vault metadata, stored in plain text.
     *
     * @param version            schema version: 2 and 3 are legacy formats awaiting migration, 4 awaits re-keying,
     *                           5 awaits the update to 6
     * @param kekSalt            formats 2 to 5: Argon2id salt of the key encryption key (legacy: the vault salt); null in 6
     * @param kdf                vault Argon2id parameters: those of the vault's tokens and the default for new slots
     * @param wrappedDataKey     formats 4 and 5: the data key sealed under the unlock key; null otherwise
     * @param tokenSalt          salt of the tokens the vault generates; null for legacy vaults
     * @param keyFileId          formats 3 to 5: identifier of the key file, null without key file; null in 6
     * @param legacyCheckRecord  the check record of a legacy vault; null otherwise
     * @param slots              format 6: the key slots as read (untrusted until the manifest verified); null otherwise
     */
    record Metadata(int version, byte[] kekSalt, KdfParameters kdf, byte[] wrappedDataKey, byte[] tokenSalt,
                    byte[] keyFileId, Instant created, byte[] legacyCheckRecord, List<Slot> slots) {
        Metadata {
            if (kdf == null || created == null) {
                throw new IllegalArgumentException("Vault metadata is incomplete");
            }
            if (version == SCHEMA_VERSION) {
                if (tokenSalt == null || tokenSalt.length != Token.SALT_LENGTH || slots == null || kekSalt != null
                        || wrappedDataKey != null || keyFileId != null || legacyCheckRecord != null) {
                    throw new IllegalArgumentException("Vault metadata is incomplete");
                }
            } else {
                if (kekSalt == null || kekSalt.length != Token.SALT_LENGTH || slots != null) {
                    throw new IllegalArgumentException("Vault salt must have " + Token.SALT_LENGTH + " bytes");
                }
                if (version == FORMAT_5 || version == DATA_KEY_VERSION) {
                    if (wrappedDataKey == null || tokenSalt == null || tokenSalt.length != Token.SALT_LENGTH
                            || legacyCheckRecord != null) {
                        throw new IllegalArgumentException("Vault metadata is incomplete");
                    }
                } else if (version == 2 || version == 3) {
                    if (legacyCheckRecord == null || wrappedDataKey != null || tokenSalt != null) {
                        throw new IllegalArgumentException("Legacy vault metadata is incomplete");
                    }
                } else {
                    throw new IllegalArgumentException("Unsupported vault version " + version);
                }
            }
            kekSalt = kekSalt == null ? null : kekSalt.clone();
            wrappedDataKey = wrappedDataKey == null ? null : wrappedDataKey.clone();
            tokenSalt = tokenSalt == null ? null : tokenSalt.clone();
            keyFileId = keyFileId == null ? null : keyFileId.clone();
            legacyCheckRecord = legacyCheckRecord == null ? null : legacyCheckRecord.clone();
            slots = slots == null ? null : List.copyOf(slots);
        }

        /** Format 5 metadata (written by the migration of formats 2 to 4, read until the update to 6). */
        static Metadata format5(byte[] kekSalt, KdfParameters kdf, byte[] wrappedDataKey, byte[] tokenSalt,
                                byte[] keyFileId, Instant created) {
            return new Metadata(FORMAT_5, kekSalt, kdf, wrappedDataKey, tokenSalt, keyFileId, created, null, null);
        }

        /** Format 6 metadata. */
        static Metadata format6(byte[] tokenSalt, KdfParameters kdf, Instant created, List<Slot> slots) {
            return new Metadata(SCHEMA_VERSION, null, kdf, null, tokenSalt, null, created, null, slots);
        }

        /** Version 2 or 3: no data key yet. */
        boolean isLegacy() {
            return version < DATA_KEY_VERSION;
        }

        /** Version 4: the data key may be derivable from an old master; re-keyed on unlock. */
        boolean needsRekey() {
            return version == DATA_KEY_VERSION;
        }

        /** Format 6: key slots instead of one wrapped data key. */
        boolean hasSlots() {
            return version == SCHEMA_VERSION;
        }

        /** The same format 6 vault with other slots. */
        Metadata withSlots(List<Slot> newSlots) {
            return format6(tokenSalt, kdf, created, newSlots);
        }

        /**
         * Formats 4 and 5: SHA-512 over every header field that matters for security, so that
         * the manifest also authenticates them: a swapped wrapped data key (e.g. one of an
         * old master passphrase), salt or key file id is detected on unlock.
         */
        byte[] headerDigest() {
            if (hasSlots() || isLegacy()) {
                throw new IllegalStateException("Format " + version + " has no header digest");
            }
            MessageDigest digest = Manifest.newSha512();
            digest.update(kekSalt);
            digest.update(ByteBuffer.allocate(12).putInt(kdf.memoryKiB()).putInt(kdf.iterations())
                    .putInt(kdf.parallelism()).array());
            digest.update(tokenSalt);
            digest.update(ByteBuffer.allocate(4).putInt(wrappedDataKey.length).array());
            digest.update(wrappedDataKey);
            if (keyFileId == null) {
                digest.update((byte) 0);
            } else {
                digest.update((byte) 1);
                digest.update(ByteBuffer.allocate(4).putInt(keyFileId.length).array());
                digest.update(keyFileId);
            }
            return digest.digest();
        }

        /** Format 6: SHA-512 of the token salt and the vault parameters (see {@link Manifest}). */
        byte[] tokenHeaderDigest() {
            return Manifest.tokenHeaderDigest(tokenSalt, kdf);
        }

        @Override
        public byte[] kekSalt() {
            return kekSalt == null ? null : kekSalt.clone();
        }

        @Override
        public byte[] wrappedDataKey() {
            return wrappedDataKey == null ? null : wrappedDataKey.clone();
        }

        @Override
        public byte[] tokenSalt() {
            return tokenSalt == null ? null : tokenSalt.clone();
        }

        @Override
        public byte[] keyFileId() {
            return keyFileId == null ? null : keyFileId.clone();
        }

        @Override
        public byte[] legacyCheckRecord() {
            return legacyCheckRecord == null ? null : legacyCheckRecord.clone();
        }
    }

    private final Path file;
    private final String url;
    private final boolean readOnly;
    /** tests: runs inside {@link #migrate} (with 5) and {@link #migrateToSlots} (with 6) right before the commit */
    private java.util.function.IntConsumer beforeMigrationCommit;

    VaultRepository(Path file) {
        this(file, false);
    }

    /**
     * @param readOnly only read-only connections: nothing is ever written to the file or its folder (a
     *                 hot journal is not rolled back either)
     */
    VaultRepository(Path file, boolean readOnly) {
        this.file = file.toAbsolutePath().normalize();
        this.readOnly = readOnly;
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

    /** Test hook: fault injection inside the migration transactions, right before their commit. */
    void beforeMigrationCommitForTest(java.util.function.IntConsumer hook) {
        this.beforeMigrationCommit = hook;
    }

    boolean isReadOnly() {
        return readOnly;
    }

    /**
     * @return the metadata, or empty if no vault has been created in the file yet. Writes nothing.
     * @throws VaultTooNewException if the file has a newer format than this build reads; then
     *         the file has only been read, through a read-only connection without any pragma
     */
    Optional<Metadata> loadMetadata() {
        if (!Files.exists(file)) {
            return Optional.empty();
        }
        requireKnownFormat();
        try (Connection connection = connect()) {
            int version = schemaVersion(connection);
            if (version == 0) {
                return Optional.empty();
            }
            if (version == SCHEMA_VERSION) {
                return readMetadata6(connection);
            }
            String sql = switch (version) {
                case 2 -> "SELECT salt, kdf_memory_kib, kdf_iterations, kdf_parallelism, created, NULL, check_record "
                        + "FROM vault WHERE id = 1";
                case 3 -> "SELECT salt, kdf_memory_kib, kdf_iterations, kdf_parallelism, created, key_file_id, check_record "
                        + "FROM vault WHERE id = 1";
                default -> "SELECT kek_salt, kdf_memory_kib, kdf_iterations, kdf_parallelism, created, key_file_id, "
                        + "wrapped_dk, token_salt FROM vault WHERE id = 1";
            };
            try (PreparedStatement select = connection.prepareStatement(sql);
                 ResultSet row = select.executeQuery()) {
                if (!row.next()) {
                    return Optional.empty();
                }
                // the KdfParameters constructor enforces floor and ceiling on manipulated values
                KdfParameters kdf = new KdfParameters(row.getInt(2), row.getInt(3), row.getInt(4));
                Instant created = Instant.parse(row.getString(5));
                if (version >= DATA_KEY_VERSION) {
                    return Optional.of(new Metadata(version, row.getBytes(1), kdf, row.getBytes(7), row.getBytes(8),
                            row.getBytes(6), created, null, null));
                }
                return Optional.of(new Metadata(version, row.getBytes(1), kdf, null, null, row.getBytes(6), created,
                        row.getBytes(7), null));
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot read the vault " + file, e);
        } catch (IllegalArgumentException | NullPointerException | DateTimeParseException e) {
            throw new VaultCorruptedException("Vault metadata in " + file + " is invalid", e);
        }
    }

    /** The vault row and the slots of a format 6 file, in the caller's (read) transaction. */
    private static Optional<Metadata> readMetadata6(Connection connection) throws SQLException {
        try (PreparedStatement select = connection.prepareStatement(
                "SELECT token_salt, kdf_memory_kib, kdf_iterations, kdf_parallelism, created FROM vault WHERE id = 1");
             ResultSet row = select.executeQuery()) {
            if (!row.next()) {
                return Optional.empty();
            }
            KdfParameters kdf = new KdfParameters(row.getInt(2), row.getInt(3), row.getInt(4));
            return Optional.of(Metadata.format6(row.getBytes(1), kdf, Instant.parse(row.getString(5)), slots(connection)));
        }
    }

    private static List<Slot> slots(Connection connection) throws SQLException {
        List<Slot> slots = new ArrayList<>();
        try (PreparedStatement select = connection.prepareStatement("SELECT id, kind, params, wrapped, meta FROM slots");
             ResultSet rows = select.executeQuery()) {
            while (rows.next()) {
                long kind = rows.getLong(2);
                if (kind < 1 || kind > SlotKind.MAX_CODE) {
                    throw new IllegalArgumentException("Invalid slot kind " + kind);
                }
                slots.add(new Slot(rows.getBytes(1), (int) kind, rows.getBytes(3), rows.getBytes(4), rows.getBytes(5)));
            }
        }
        return slots;
    }

    /**
     * Creates the file (owner-only permissions), the format 6 schema, the metadata row and the
     * slots in one transaction.
     *
     * @throws IllegalStateException if the file already contains a vault
     */
    void create(Metadata metadata, byte[] keyring, byte[] state, byte[] manifest) {
        if (!metadata.hasSlots()) {
            throw new IllegalArgumentException("New vaults have format " + SCHEMA_VERSION);
        }
        requireWritable();
        createFile();
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                if (schemaVersion(connection) == 0) {
                    try (Statement ddl = connection.createStatement()) {
                        ddl.executeUpdate(vaultTable6("vault"));
                        ddl.executeUpdate(SLOTS_TABLE);
                        ddl.executeUpdate("CREATE TABLE entries (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
                        ddl.executeUpdate("CREATE TABLE secrets (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
                        ddl.executeUpdate("PRAGMA user_version = " + SCHEMA_VERSION); // constant, not a value
                    }
                } else if (schemaVersion(connection) != SCHEMA_VERSION) {
                    throw new IllegalStateException("The vault already exists");
                }
                try (PreparedStatement count = connection.prepareStatement("SELECT COUNT(*) FROM vault");
                     ResultSet row = count.executeQuery()) {
                    if (row.next() && row.getInt(1) > 0) {
                        throw new IllegalStateException("The vault already exists");
                    }
                }
                try (PreparedStatement insert = connection.prepareStatement("""
                        INSERT INTO vault (id, token_salt, kdf_memory_kib, kdf_iterations, kdf_parallelism, keyring_record,
                                           state_record, manifest_record, created)
                        VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)""")) {
                    insert.setBytes(1, metadata.tokenSalt());
                    insert.setInt(2, metadata.kdf().memoryKiB());
                    insert.setInt(3, metadata.kdf().iterations());
                    insert.setInt(4, metadata.kdf().parallelism());
                    insert.setBytes(5, keyring);
                    insert.setBytes(6, state);
                    insert.setBytes(7, manifest);
                    insert.setString(8, metadata.created().toString());
                    insert.executeUpdate();
                }
                insertSlots(connection, metadata.slots());
                connection.commit();
            } catch (SQLException | RuntimeException | Error e) {
                connection.rollback();
                throw e;
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot create the vault " + file, e);
        }
    }

    private void insertSlots(Connection connection, List<Slot> slots) throws SQLException {
        if (slots.isEmpty()) {
            return;
        }
        try (PreparedStatement insert = connection.prepareStatement(
                "INSERT INTO slots (id, kind, params, wrapped, meta) VALUES (?, ?, ?, ?, ?)")) {
            for (Slot slot : slots) {
                insert.setBytes(1, slot.id());
                insert.setInt(2, slot.kind());
                insert.setBytes(3, slot.params());
                insert.setBytes(4, slot.wrapped());
                insert.setBytes(5, slot.meta());
                expectOneRow(insert.executeUpdate());
            }
        }
    }

    /**
     * The manifest, keyring and all entry and secret records, read in one transaction (a
     * consistent snapshot). For a legacy vault the keyring is null and there are no secrets.
     * For format 6 also the state record, the slots and the vault row ({@code metadata}); all
     * three are null for older formats.
     */
    record Snapshot(byte[] manifest, byte[] keyring, Map<String, byte[]> entries, Map<String, byte[]> secrets,
                    byte[] state, List<Slot> slots, Metadata metadata) {
    }

    Snapshot loadSnapshot() {
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                int version = schemaVersion(connection);
                requireVaultSchema(connection, version);
                boolean legacy = version < DATA_KEY_VERSION;
                boolean slots = version == SCHEMA_VERSION;
                byte[] manifest;
                byte[] keyring;
                byte[] state;
                try (PreparedStatement select = connection.prepareStatement(legacy
                        ? "SELECT manifest_record, NULL, NULL FROM vault WHERE id = 1"
                        : slots ? "SELECT manifest_record, keyring_record, state_record FROM vault WHERE id = 1"
                        : "SELECT manifest_record, keyring_record, NULL FROM vault WHERE id = 1");
                     ResultSet row = select.executeQuery()) {
                    if (!row.next()) {
                        throw new VaultCorruptedException("The vault metadata of " + file + " is missing");
                    }
                    manifest = row.getBytes(1);
                    keyring = row.getBytes(2);
                    state = row.getBytes(3);
                }
                if (manifest == null || (!legacy && keyring == null) || (slots && state == null)) {
                    throw new VaultCorruptedException("The manifest, keyring or state of " + file + " is missing");
                }
                Map<String, byte[]> entries = rows(connection, "SELECT id, record FROM entries");
                Map<String, byte[]> secrets = legacy ? Map.of() : rows(connection, "SELECT id, record FROM secrets");
                Metadata metadata = slots ? readMetadata6(connection).orElseThrow(
                        () -> new VaultCorruptedException("The vault metadata of " + file + " is missing")) : null;
                return new Snapshot(manifest, keyring, entries, secrets, state, slots ? metadata.slots() : null, metadata);
            } finally {
                connection.rollback(); // read-only
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot read the entries of " + file, e);
        } catch (IllegalArgumentException | DateTimeParseException e) {
            throw new VaultCorruptedException("The vault metadata of " + file + " is invalid", e);
        }
    }

    private static Map<String, byte[]> rows(Connection connection, String sql) throws SQLException {
        Map<String, byte[]> records = new LinkedHashMap<>();
        try (PreparedStatement select = connection.prepareStatement(sql);
             ResultSet rows = select.executeQuery()) {
            while (rows.next()) {
                records.put(rows.getString(1), rows.getBytes(2));
            }
        }
        return records;
    }

    /**
     * The rows one vault operation changes (format 6); {@link #apply} writes them together with
     * the new manifest in one transaction. Fields left null stay unchanged.
     */
    static final class Write {
        final Map<String, byte[]> insertedEntries = new LinkedHashMap<>();
        final Map<String, byte[]> updatedEntries = new LinkedHashMap<>();
        final Set<String> deletedEntries = new LinkedHashSet<>();
        final Map<String, byte[]> insertedSecrets = new LinkedHashMap<>();
        final Set<String> deletedSecrets = new LinkedHashSet<>();
        final List<Slot> insertedSlots = new ArrayList<>();
        final List<byte[]> deletedSlots = new ArrayList<>();
        byte[] keyring;
        byte[] state;
        byte[] manifest;
    }

    /** Writes all changes and the manifest in one transaction: all or nothing. Format 6 only. */
    void apply(Write write) {
        if (write.manifest == null) {
            throw new IllegalArgumentException("Every write replaces the manifest");
        }
        requireWritable();
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                if (schemaVersion(connection) != SCHEMA_VERSION) {
                    throw new VaultStorageException("The vault " + file + " has not been updated to format " + SCHEMA_VERSION);
                }
                requireVaultSchema(connection, SCHEMA_VERSION); // also a trigger planted while the vault was open
                if (!write.deletedSlots.isEmpty()) {
                    try (PreparedStatement delete = connection.prepareStatement("DELETE FROM slots WHERE id = ?")) {
                        for (byte[] id : write.deletedSlots) {
                            delete.setBytes(1, id);
                            expectOneRow(delete.executeUpdate());
                        }
                    }
                }
                insertSlots(connection, write.insertedSlots);
                deleteAll(connection, "DELETE FROM secrets WHERE id = ?", write.deletedSecrets);
                deleteAll(connection, "DELETE FROM entries WHERE id = ?", write.deletedEntries);
                writeAll(connection, "INSERT INTO entries (record, id) VALUES (?, ?)", write.insertedEntries);
                writeAll(connection, "UPDATE entries SET record = ? WHERE id = ?", write.updatedEntries);
                writeAll(connection, "INSERT INTO secrets (record, id) VALUES (?, ?)", write.insertedSecrets);
                if (write.keyring != null) {
                    try (PreparedStatement update = connection.prepareStatement(
                            "UPDATE vault SET keyring_record = ? WHERE id = 1")) {
                        update.setBytes(1, write.keyring);
                        expectOneRow(update.executeUpdate());
                    }
                }
                if (write.state != null) {
                    try (PreparedStatement update = connection.prepareStatement(
                            "UPDATE vault SET state_record = ? WHERE id = 1")) {
                        update.setBytes(1, write.state);
                        expectOneRow(update.executeUpdate());
                    }
                }
                try (PreparedStatement update = connection.prepareStatement(
                        "UPDATE vault SET manifest_record = ? WHERE id = 1")) {
                    update.setBytes(1, write.manifest);
                    expectOneRow(update.executeUpdate());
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

    private void deleteAll(Connection connection, String sql, Set<String> ids) throws SQLException {
        if (ids.isEmpty()) {
            return;
        }
        try (PreparedStatement delete = connection.prepareStatement(sql)) {
            for (String id : ids) {
                delete.setString(1, id);
                expectOneRow(delete.executeUpdate());
            }
        }
    }

    /** {@code sql} takes the record first, then the id. */
    private void writeAll(Connection connection, String sql, Map<String, byte[]> records) throws SQLException {
        if (records.isEmpty()) {
            return;
        }
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            for (Map.Entry<String, byte[]> record : records.entrySet()) {
                statement.setBytes(1, record.getValue());
                statement.setString(2, record.getKey());
                expectOneRow(statement.executeUpdate());
            }
        }
    }

    /**
     * Turns a version 2, 3 or 4 vault into version 5 in one transaction: all or nothing, so a
     * crash leaves either the old or the new vault. For 2 and 3: new columns and the secrets
     * table, the old check record removed (overwritten, then dropped). For all: the metadata,
     * keyring and manifest written, every entry and secret record replaced. The sets of entry
     * and secret ids must stay exactly the same.
     *
     * @param fromVersion the version the caller read; the migration fails if the file changed since
     */
    void migrate(int fromVersion, Metadata migrated, byte[] keyring, Map<String, byte[]> entries,
                 Map<String, byte[]> secrets, byte[] manifest) {
        requireWritable();
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                if (schemaVersion(connection) != fromVersion || fromVersion >= FORMAT_5) {
                    throw new VaultStorageException("The vault " + file + " changed during the migration");
                }
                requireVaultSchema(connection, fromVersion);
                if (fromVersion < DATA_KEY_VERSION) {
                    try (Statement ddl = connection.createStatement()) {
                        if (fromVersion == 2) {
                            ddl.executeUpdate("ALTER TABLE vault ADD COLUMN key_file_id BLOB");
                        }
                        ddl.executeUpdate("ALTER TABLE vault ADD COLUMN wrapped_dk BLOB");
                        ddl.executeUpdate("ALTER TABLE vault ADD COLUMN token_salt BLOB");
                        ddl.executeUpdate("ALTER TABLE vault ADD COLUMN keyring_record BLOB");
                        ddl.executeUpdate("ALTER TABLE vault RENAME COLUMN salt TO kek_salt");
                        // the old check record is an offline oracle for the old master: overwrite, then drop it
                        ddl.executeUpdate("UPDATE vault SET check_record = X''");
                        ddl.executeUpdate("ALTER TABLE vault DROP COLUMN check_record");
                        ddl.executeUpdate("CREATE TABLE secrets (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
                    }
                }
                requireRowCount(connection, "SELECT COUNT(*) FROM entries", entries.size());
                requireRowCount(connection, "SELECT COUNT(*) FROM secrets", secrets.size());
                writeAll(connection, "UPDATE entries SET record = ? WHERE id = ?", entries);
                writeAll(connection, "UPDATE secrets SET record = ? WHERE id = ?", secrets);
                try (PreparedStatement update = connection.prepareStatement("""
                        UPDATE vault SET kek_salt = ?, wrapped_dk = ?, token_salt = ?, keyring_record = ?,
                                         key_file_id = ?, manifest_record = ?
                        WHERE id = 1""")) {
                    update.setBytes(1, migrated.kekSalt());
                    update.setBytes(2, migrated.wrappedDataKey());
                    update.setBytes(3, migrated.tokenSalt());
                    update.setBytes(4, keyring);
                    update.setBytes(5, migrated.keyFileId());
                    update.setBytes(6, manifest);
                    expectOneRow(update.executeUpdate());
                }
                try (Statement pragma = connection.createStatement()) {
                    pragma.executeUpdate("PRAGMA user_version = " + FORMAT_5); // constant, not a value
                }
                if (beforeMigrationCommit != null) {
                    beforeMigrationCommit.accept(FORMAT_5);
                }
                connection.commit();
            } catch (SQLException | RuntimeException | Error e) {
                connection.rollback();
                throw e;
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot migrate the vault " + file, e);
        }
    }

    /**
     * Turns a format 5 vault into format 6 in one transaction (docs/vault-format-6.md, section 15): the
     * {@code slots} table with the master slot, a new {@code vault} table with the state record
     * and without {@code kek_salt}, {@code wrapped_dk} and {@code key_file_id} (the old row is
     * overwritten, the old table dropped; {@code secure_delete} zeroes its pages), the format 6
     * manifest and {@code user_version = 6}. No entry or secret record changes. A crash leaves the
     * format 5 file.
     *
     * @param expectedManifest the manifest record the caller verified; the update fails if the file changed since
     */
    void migrateToSlots(byte[] expectedManifest, int entryCount, int secretCount, Metadata verified, byte[] keyring,
                        byte[] state, byte[] manifest) {
        Slot master = verified.slots().getFirst();
        requireWritable();
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                if (schemaVersion(connection) != FORMAT_5) {
                    throw new VaultStorageException("The vault " + file + " changed during the update");
                }
                requireVaultSchema(connection, FORMAT_5);
                try (PreparedStatement select = connection.prepareStatement("SELECT manifest_record FROM vault WHERE id = 1");
                     ResultSet row = select.executeQuery()) {
                    if (!row.next() || !MessageDigest.isEqual(row.getBytes(1), expectedManifest)) {
                        throw new VaultStorageException("The vault " + file + " changed during the update");
                    }
                }
                requireRowCount(connection, "SELECT COUNT(*) FROM entries", entryCount);
                requireRowCount(connection, "SELECT COUNT(*) FROM secrets", secretCount);
                try (Statement ddl = connection.createStatement()) {
                    ddl.executeUpdate(SLOTS_TABLE);
                    ddl.executeUpdate(vaultTable6("vault_format_6"));
                }
                insertSlots(connection, List.of(master));
                try (PreparedStatement copy = connection.prepareStatement("""
                        INSERT INTO vault_format_6 (id, token_salt, kdf_memory_kib, kdf_iterations, kdf_parallelism,
                                                    keyring_record, state_record, manifest_record, created)
                        VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)""")) {
                    // the values the caller verified (and the new manifest covers), not what the old row holds now
                    copy.setBytes(1, verified.tokenSalt());
                    copy.setInt(2, verified.kdf().memoryKiB());
                    copy.setInt(3, verified.kdf().iterations());
                    copy.setInt(4, verified.kdf().parallelism());
                    copy.setBytes(5, keyring);
                    copy.setBytes(6, state);
                    copy.setBytes(7, manifest);
                    copy.setString(8, verified.created().toString());
                    expectOneRow(copy.executeUpdate());
                }
                try (Statement ddl = connection.createStatement()) {
                    // overwritten in place first, then the table is dropped (secure_delete zeroes its pages)
                    ddl.executeUpdate("UPDATE vault SET kek_salt = zeroblob(length(kek_salt)), "
                            + "wrapped_dk = zeroblob(length(wrapped_dk)), key_file_id = NULL");
                    ddl.executeUpdate("DROP TABLE vault");
                    ddl.executeUpdate("ALTER TABLE vault_format_6 RENAME TO vault");
                    ddl.executeUpdate("PRAGMA user_version = " + SCHEMA_VERSION); // constant, not a value
                }
                if (beforeMigrationCommit != null) {
                    beforeMigrationCommit.accept(SCHEMA_VERSION);
                }
                connection.commit();
            } catch (SQLException | RuntimeException | Error e) {
                connection.rollback();
                throw e;
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot update the vault " + file + " to format " + SCHEMA_VERSION, e);
        }
    }

    private void requireRowCount(Connection connection, String sql, int expected) throws SQLException {
        try (PreparedStatement count = connection.prepareStatement(sql);
             ResultSet row = count.executeQuery()) {
            if (!row.next() || row.getInt(1) != expected) {
                throw new VaultStorageException("The records of " + file + " changed during the migration");
            }
        }
    }

    /**
     * Writes a consistent copy of the database to {@code target} with {@code VACUUM INTO} on
     * a read-only connection: it works while the vault is open (SQLite's own locking gives a
     * consistent snapshot), the copy contains no free pages with old data, and the source is
     * never created or changed. The target file is created first, empty and owner-only.
     *
     * @throws IllegalArgumentException if the source does not exist or the target exists
     */
    void backupTo(Path target) {
        if (!Files.isRegularFile(file)) {
            throw new IllegalArgumentException("There is no vault file " + file);
        }
        Path absolute = target.toAbsolutePath().normalize();
        if (absolute.toString().indexOf('?') >= 0) {
            throw new IllegalArgumentException("Backup path must not contain '?': " + absolute);
        }
        boolean posix = absolute.getFileSystem().supportedFileAttributeViews().contains("posix");
        try {
            Files.createFile(absolute, posix
                    ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS)}
                    : new FileAttribute<?>[0]);
        } catch (FileAlreadyExistsException e) {
            throw new IllegalArgumentException("The backup file " + absolute + " already exists", e);
        } catch (IOException e) {
            throw new VaultStorageException("Cannot create the backup file " + absolute, e);
        }
        boolean done = false;
        try {
            SQLiteConfig config = new SQLiteConfig();
            config.setReadOnly(true);
            try (Connection connection = new JDBC().connect(url, config.toProperties());
                 PreparedStatement vacuum = connection.prepareStatement("VACUUM INTO ?")) {
                vacuum.setString(1, absolute.toString());
                vacuum.execute();
            }
            if (posix) {
                Files.setPosixFilePermissions(absolute, FILE_PERMISSIONS);
            }
            done = true;
        } catch (SQLException | IOException e) {
            throw new VaultStorageException("Cannot back up the vault " + file + " to " + absolute, e);
        } finally {
            if (!done) {
                try {
                    Files.deleteIfExists(absolute);
                } catch (IOException ignored) {
                    // the incomplete copy stays; it is owner-only
                }
            }
        }
    }

    /**
     * An empty write transaction ({@code BEGIN IMMEDIATE; COMMIT}). Taking the write lock
     * makes SQLite roll back a hot journal that the reads before could not (e.g. because
     * another connection was reading), so that a vault that could be unlocked has no
     * unfinished transaction left (see {@link VaultDirectory#rename}). Best effort: a vault
     * on a read-only medium can still be read; a read-only repository does nothing.
     */
    void settleJournal() {
        if (readOnly) {
            return;
        }
        try {
            settleJournalOrFail();
        } catch (VaultStorageException e) {
            // read-only or busy: nothing to settle now, the next writer does it
        }
    }

    /**
     * {@link #settleJournal()}, but a failure is reported: before an update of the format, no hot
     * journal may be left (concept 15.3, step 1).
     *
     * @throws VaultStorageException if the write lock cannot be taken
     */
    void settleJournalOrFail() {
        requireWritable();
        try (Connection connection = connect();
             Statement statement = connection.createStatement()) {
            statement.execute("BEGIN IMMEDIATE");
            statement.execute("COMMIT");
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot write to " + file + ": " + e.getMessage(), e);
        }
    }

    private void requireWritable() {
        if (readOnly) {
            throw new VaultStorageException("The vault " + file + " was opened read-only");
        }
    }

    private void expectOneRow(int rows) {
        if (rows != 1) {
            throw new VaultStorageException("Expected to change one row in " + file + ", changed " + rows);
        }
    }

    /**
     * Checks the format of the file from its header bytes, before SQLite opens it at all: any
     * connection, even a read-only one, may create side files, and {@link #connect} sets
     * {@code journal_mode} and rolls a hot journal back. Neither may happen to a file of a newer
     * version, whose rules this build does not know (DESIGN.md 9.11).
     *
     * @throws VaultTooNewException  if the format is newer than {@link #SCHEMA_VERSION}
     * @throws VaultStorageException if the file uses write-ahead logging, which no vault of this
     *                               version does: its newest state may be in the {@code -wal}
     *                               file, which this check cannot see, and opening it would
     *                               create side files
     */
    void requireKnownFormat() {
        Optional<Header> header = header(file);
        if (header.isEmpty()) {
            return; // empty, missing or not a database: SQLite reports it as before
        }
        if (header.get().version() > SCHEMA_VERSION) {
            throw new VaultTooNewException(header.get().version());
        }
        if (header.get().wal()) {
            throw new VaultStorageException("The vault " + file + " uses write-ahead logging, which no vault of this"
                    + " version uses; it was not opened");
        }
    }

    /**
     * The start of a SQLite database file: its {@code user_version} (the vault format) and
     * whether it is in write-ahead-logging mode.
     */
    record Header(int version, boolean wal) {
    }

    private static final byte[] MAGIC = "SQLite format 3\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final int HEADER_LENGTH = 100;

    /**
     * Reads the database header (https://sqlite.org/fileformat.html, section 1.3) directly from
     * the file, without SQLite: bytes 0-15 the magic {@code "SQLite format 3\0"}, bytes 18 and
     * 19 the write and read versions (2 = write-ahead logging), bytes 60-63 {@code user_version},
     * big-endian. Empty if the file is missing, shorter than the header, or not a SQLite file.
     * Opens the file for reading only and creates nothing.
     */
    static Optional<Header> header(Path file) {
        if (!Files.isRegularFile(file)) {
            return Optional.empty();
        }
        byte[] header = new byte[HEADER_LENGTH];
        try (java.nio.channels.FileChannel channel = java.nio.channels.FileChannel.open(file,
                java.nio.file.StandardOpenOption.READ)) {
            ByteBuffer buffer = ByteBuffer.wrap(header);
            while (buffer.hasRemaining()) {
                if (channel.read(buffer) < 0) {
                    return Optional.empty();
                }
            }
        } catch (IOException e) {
            return Optional.empty();
        }
        if (!java.util.Arrays.equals(header, 0, MAGIC.length, MAGIC, 0, MAGIC.length)) {
            return Optional.empty();
        }
        int version = ByteBuffer.wrap(header, 60, 4).getInt();
        return Optional.of(new Header(version, header[18] == 2 || header[19] == 2));
    }

    /** The format of a SQLite file from its header ({@link #header}); empty if it is none. */
    static OptionalInt headerVersion(Path file) {
        return header(file).map(header -> OptionalInt.of(header.version())).orElse(OptionalInt.empty());
    }

    /** A format of a vault file this version reads: 2 to 6 (0 is an empty database). */
    static boolean isVaultVersion(int version) {
        return version >= 2 && version <= SCHEMA_VERSION;
    }

    /** Tables a vault file may have (formats 2 to 6); {@code secrets} from format 4 on, {@code slots} in 6. */
    private static final Set<String> VAULT_TABLES = Set.of("vault", "entries", "secrets", "slots");

    /**
     * Checks a copy before it is used: {@code PRAGMA integrity_check} is {@code ok}, its format
     * is {@code expectedVersion}, and its schema has nothing but the tables of a vault and their
     * automatic primary-key indexes: no trigger, view or other table, which a crafted file could
     * use to run SQL when the vault is written. Read-only connection, schema not trusted.
     *
     * @throws VaultCorruptedException if not
     */
    void requireIntact(int expectedVersion) {
        SQLiteConfig config = new SQLiteConfig();
        config.setReadOnly(true);
        try (Connection connection = new JDBC().connect(url, config.toProperties());
             Statement statement = connection.createStatement()) {
            statement.execute("PRAGMA trusted_schema = OFF");
            requireVaultSchema(connection, expectedVersion);
            try (ResultSet row = statement.executeQuery("PRAGMA integrity_check")) {
                if (!row.next() || !"ok".equals(row.getString(1)) || row.next()) {
                    throw new VaultCorruptedException("The integrity check of " + file + " failed", null);
                }
            }
            try (ResultSet row = statement.executeQuery("PRAGMA user_version")) {
                if (!row.next() || row.getInt(1) != expectedVersion) {
                    throw new VaultCorruptedException("The copy " + file + " has another format", null);
                }
            }
        } catch (SQLException e) {
            throw new VaultCorruptedException("Cannot check " + file, e);
        }
    }

    /**
     * The schema has nothing but the tables of a vault of {@code version} and their automatic
     * primary-key indexes: no trigger, view or other table or index, which a crafted file could
     * use to run SQL when the vault is written ({@code trusted_schema = OFF} keeps functions in the
     * schema from running, not triggers). Checked on every copy, in every read of the records on
     * unlock and inside the migration transactions.
     *
     * @throws VaultCorruptedException if not
     */
    private void requireVaultSchema(Connection connection, int version) throws SQLException {
        Set<String> tables = new java.util.HashSet<>();
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("SELECT type, name, tbl_name FROM sqlite_master")) {
            while (rows.next()) {
                String type = rows.getString(1);
                String name = rows.getString(2);
                String table = rows.getString(3);
                boolean vaultTable = "table".equals(type) && VAULT_TABLES.contains(name);
                // statistics tables of ANALYZE or PRAGMA optimize (outside tools): data only, no code
                boolean statistics = "table".equals(type) && ("sqlite_stat1".equals(name) || "sqlite_stat4".equals(name));
                if (statistics) {
                    continue;
                }
                boolean primaryKeyIndex = "index".equals(type) && name != null
                        && name.startsWith("sqlite_autoindex_") && VAULT_TABLES.contains(table);
                if (!vaultTable && !primaryKeyIndex) {
                    throw new VaultCorruptedException("The vault file " + file + " has a " + type + " \"" + name
                            + "\" that no vault has", null);
                }
                if (vaultTable) {
                    tables.add(name);
                }
            }
        }
        if (!tables.contains("vault") || !tables.contains("entries") || (version == SCHEMA_VERSION) != tables.contains("slots")
                || (version >= DATA_KEY_VERSION) != tables.contains("secrets")) {
            throw new VaultCorruptedException("The vault file " + file + " does not have the tables of format " + version, null);
        }
    }

    /** The manifest record of the file as stored, read through a read-only connection; empty if none. */
    Optional<byte[]> manifestRecord() {
        SQLiteConfig config = new SQLiteConfig();
        config.setReadOnly(true);
        try (Connection connection = new JDBC().connect(url, config.toProperties());
             PreparedStatement select = connection.prepareStatement("SELECT manifest_record FROM vault WHERE id = 1");
             ResultSet row = select.executeQuery()) {
            return row.next() ? Optional.ofNullable(row.getBytes(1)) : Optional.empty();
        } catch (SQLException e) {
            return Optional.empty();
        }
    }

    private Connection connect() throws SQLException {
        if (readOnly) {
            SQLiteConfig config = new SQLiteConfig();
            config.setReadOnly(true);
            Connection connection = new JDBC().connect(url, config.toProperties());
            try (Statement pragmas = connection.createStatement()) {
                pragmas.execute("PRAGMA trusted_schema = OFF");
            } catch (SQLException e) {
                connection.close();
                throw e;
            }
            return connection;
        }
        Connection connection = new JDBC().connect(url, new Properties());
        try (Statement pragmas = connection.createStatement()) {
            pragmas.execute("PRAGMA trusted_schema = OFF"); // functions in the schema never run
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
            if (version > SCHEMA_VERSION) {
                throw new VaultTooNewException(version);
            }
            if (version != 0 && !isVaultVersion(version)) {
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
