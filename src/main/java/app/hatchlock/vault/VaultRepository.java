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
import java.util.function.Function;

/**
 * JDBC access to the SQLite vault file. Stores only opaque, encrypted records plus the
 * public vault metadata; knows nothing about keys or entries. Every value goes through a
 * {@link PreparedStatement}.
 * <pre>
 *   format 7 (docs/vault-format-7.md):
 *   vault(id = 1, token_salt, kdf_memory_kib, kdf_iterations, kdf_parallelism, keyring_record, state_record,
 *         manifest_record, created)
 *   slots(id BLOB PRIMARY KEY, kind INTEGER, params BLOB, wrapped BLOB, meta BLOB)   one row per key slot
 *   entries(id TEXT PRIMARY KEY, record BLOB)          one sealed record per entry
 *   secrets(id TEXT PRIMARY KEY, record BLOB)          one sealed record per secret value
 *   tombstones(id TEXT PRIMARY KEY, record BLOB)       one sealed record per purged entry
 *   attachments(id TEXT PRIMARY KEY, record BLOB)      one sealed header per attachment
 *   chunks(id TEXT PRIMARY KEY, record BLOB)           the sealed pieces of the attachments
 *
 *   format 6 (docs/vault-format-6.md, read, and updated to 7): the first four tables of 7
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
 * {@link #migrateToSlots}, and 6 becomes 7 through {@link #updateTo7}. Only format 7 is written otherwise
 * ({@link #create}, {@link #apply}), with one exception: the end of the recover flow of a format 6 vault
 * whose update keeps failing ({@link #recoverFormat6}), so that recovery never becomes impossible. Format 7 is read with {@link #loadSnapshot7}: the bounds of every
 * row are checked in SQL before any record is read (docs/vault-format-7.md, 18.2 step 0), and every
 * write transaction begins with {@code BEGIN IMMEDIATE} and compares the manifest record with the
 * one the writer last verified or wrote (section 19).
 * <p>
 * The file and the directories created for it are readable by the owner only (POSIX).
 * Every connection uses {@code journal_mode=DELETE} (no WAL file lingering next to the
 * database), {@code secure_delete=ON} (deleted records are overwritten with zeros) and
 * {@code foreign_keys=ON}. A repository opened read-only ({@link #VaultRepository(Path, boolean)})
 * uses read-only connections only, so it never writes the file, its folder or a journal.
 */
final class VaultRepository {

    /** 7: entry JSON version 2, tombstones and attachments (docs/vault-format-7.md). */
    static final int SCHEMA_VERSION = 7;
    /** Format 6: key slots and the state record. Read and updated to 7. */
    static final int FORMAT_6 = 6;
    /** Format 5: random data key, keyring, stored passwords, one wrapped data key. Read and migrated to 6. */
    static final int FORMAT_5 = 5;
    /** The first version with data key, keyring and secrets; re-keyed to {@link #FORMAT_5}. */
    static final int DATA_KEY_VERSION = 4;

    static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS = PosixFilePermissions.fromString("rwx------");
    static final Set<PosixFilePermission> FILE_PERMISSIONS = PosixFilePermissions.fromString("rw-------");

    /** The {@code vault} table of formats 6 and 7 under the given name (the migration creates it under another name first). */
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
     *                           5 awaits the update to 6, 6 the update to 7
     * @param kekSalt            formats 2 to 5: Argon2id salt of the key encryption key (legacy: the vault salt); null in 6
     * @param kdf                vault Argon2id parameters: those of the vault's tokens and the default for new slots
     * @param wrappedDataKey     formats 4 and 5: the data key sealed under the unlock key; null otherwise
     * @param tokenSalt          salt of the tokens the vault generates; null for legacy vaults
     * @param keyFileId          formats 3 to 5: identifier of the key file, null without key file; null in 6
     * @param legacyCheckRecord  the check record of a legacy vault; null otherwise
     * @param slots              formats 6 and 7: the key slots as read (untrusted until the manifest verified); null otherwise
     */
    record Metadata(int version, byte[] kekSalt, KdfParameters kdf, byte[] wrappedDataKey, byte[] tokenSalt,
                    byte[] keyFileId, Instant created, byte[] legacyCheckRecord, List<Slot> slots) {
        Metadata {
            if (kdf == null || created == null) {
                throw new IllegalArgumentException("Vault metadata is incomplete");
            }
            if (version == FORMAT_6 || version == SCHEMA_VERSION) {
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

        /** Format 6 metadata (written by the update from format 5, read until the update to 7). */
        static Metadata format6(byte[] tokenSalt, KdfParameters kdf, Instant created, List<Slot> slots) {
            return new Metadata(FORMAT_6, null, kdf, null, tokenSalt, null, created, null, slots);
        }

        /** Format 7 metadata. */
        static Metadata format7(byte[] tokenSalt, KdfParameters kdf, Instant created, List<Slot> slots) {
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

        /** Formats 6 and 7: key slots instead of one wrapped data key. */
        boolean hasSlots() {
            return version >= FORMAT_6;
        }

        /** The same vault of format 6 or 7 with other slots. */
        Metadata withSlots(List<Slot> newSlots) {
            return new Metadata(version, null, kdf, null, tokenSalt, null, created, null, newSlots);
        }

        /** The same vault in format 7 (after the update from 6). */
        Metadata asFormat7() {
            return format7(tokenSalt, kdf, created, slots);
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

        /** Formats 6 and 7: SHA-512 of the token salt and the vault parameters (see {@link Manifest}). */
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
    /** test hook: runs in {@link #updateTo7} before its transaction begins (another writer changing the file); null: none */
    private Runnable beforeUpdateTransaction;
    /** test hook: called with the name of each step of {@link #updateTo7} as it is reached ({@link #UPDATE_STEPS}); null: none */
    private java.util.function.Consumer<String> updateStep;

    /**
     * The named steps of {@link #updateTo7}, in order, at which {@link #updateStepsForTest} is called:
     * inside the transaction after each part of it is written, then right after the commit.
     */
    static final List<String> UPDATE_STEPS = List.of("begun", "tables created", "entries written", "secrets written",
            "state and manifest written", "version set", "verified", "committed");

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

    /** Test hook: runs in {@link #updateTo7} after the verification and before {@code BEGIN IMMEDIATE}. */
    void beforeUpdateTransactionForTest(Runnable hook) {
        this.beforeUpdateTransaction = hook;
    }

    /** Test hook: called in {@link #updateTo7} with each name of {@link #UPDATE_STEPS} as the step is reached. */
    void updateStepsForTest(java.util.function.Consumer<String> hook) {
        this.updateStep = hook;
    }

    private void updateStep(String name) {
        if (updateStep != null) {
            updateStep.accept(name);
        }
    }

    boolean isReadOnly() {
        return readOnly;
    }

    /**
     * @return the metadata, or empty if no vault has been created in the file yet. Writes nothing.
     *         Format 7: if a slot row is out of the bounds of step 0 (docs/vault-format-7.md, 18.2), the
     *         metadata has no slots (nothing of them is read); the unlock then refuses the vault
     *         ({@link #loadSlots7}).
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
            if (version == SCHEMA_VERSION) { // no slot is read before its bounds are checked
                boolean bounded;
                try (PreparedStatement select = connection.prepareStatement(SLOTS_OUT_OF_BOUNDS);
                     ResultSet row = select.executeQuery()) {
                    bounded = row.next() && row.getLong(1) == 0;
                }
                return readMetadata6(connection, version, bounded);
            }
            if (version == FORMAT_6) {
                return readMetadata6(connection, version, true);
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

    /**
     * Format 7: the slots of the file, after the bounds of the slot rows and of the vault row were
     * checked in SQL (docs/vault-format-7.md, 18.2 step 0), for the unlock to choose its slot. The
     * transaction that verifies the vault reads the slots again and uses only those.
     *
     * @throws VaultCorruptedException if a slot row or a value of the vault row is out of bounds
     */
    List<Slot> loadSlots7() {
        requireKnownFormat();
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                if (schemaVersion(connection) != SCHEMA_VERSION) {
                    throw new VaultStorageException("The vault " + file + " changed while it was read");
                }
                requireVaultSchema(connection, SCHEMA_VERSION);
                requireBound(connection, VAULT_ROW_OUT_OF_BOUNDS, "a value of the vault table is out of bounds");
                requireSlotBounds(connection);
                return slots(connection);
            } finally {
                connection.rollback();
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot read the vault " + file, e);
        } catch (IllegalArgumentException e) {
            throw new VaultCorruptedException("The slots of " + file + " are invalid", e);
        }
    }

    /**
     * The vault row and the slots of a format 6 or 7 file, in the caller's (read) transaction. The
     * token salt is read only if it has its length, and at most 64 bytes of {@code created}
     * (informational): nothing unbounded is read.
     *
     * @param withSlots false: no slot is read (the metadata has none)
     */
    private static Optional<Metadata> readMetadata6(Connection connection, int version, boolean withSlots)
            throws SQLException {
        try (PreparedStatement select = connection.prepareStatement("SELECT CASE WHEN length(token_salt) = "
                + Token.SALT_LENGTH + " THEN token_salt END, kdf_memory_kib, kdf_iterations, kdf_parallelism,"
                + " substr(created, 1, 64) FROM vault WHERE id = 1");
             ResultSet row = select.executeQuery()) {
            if (!row.next()) {
                return Optional.empty();
            }
            KdfParameters kdf = new KdfParameters(row.getInt(2), row.getInt(3), row.getInt(4));
            List<Slot> slots = withSlots ? slots(connection) : List.of();
            Instant created = Instant.parse(row.getString(5));
            return Optional.of(version == SCHEMA_VERSION ? Metadata.format7(row.getBytes(1), kdf, created, slots)
                    : Metadata.format6(row.getBytes(1), kdf, created, slots));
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
     * Creates the file (owner-only permissions), the format 7 schema, the metadata row and the
     * slots in one transaction.
     *
     * @throws IllegalStateException if the file already contains a vault
     */
    void create(Metadata metadata, byte[] keyring, byte[] state, byte[] manifest) {
        if (metadata.version() != SCHEMA_VERSION) {
            throw new IllegalArgumentException("New vaults have format " + SCHEMA_VERSION);
        }
        requireWritable();
        createFile();
        try (Connection connection = connectForWrite()) {
            connection.setAutoCommit(false);
            try {
                if (schemaVersion(connection) == 0) {
                    try (Statement ddl = connection.createStatement()) {
                        ddl.executeUpdate(vaultTable6("vault"));
                        ddl.executeUpdate(SLOTS_TABLE);
                        ddl.executeUpdate("CREATE TABLE entries (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
                        ddl.executeUpdate("CREATE TABLE secrets (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
                        createRecordTables7(ddl);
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
     * For formats 6 and 7 also the state record, the slots and the vault row ({@code metadata}); all
     * three are null for older formats. For format 7 the tombstones, the attachment headers and the
     * ids of the chunks (never their records); null for older formats.
     */
    record Snapshot(byte[] manifest, byte[] keyring, Map<String, byte[]> entries, Map<String, byte[]> secrets,
                    byte[] state, List<Slot> slots, Metadata metadata, Map<String, byte[]> tombstones,
                    Map<String, byte[]> attachments, List<String> chunkIds) {

        Snapshot(byte[] manifest, byte[] keyring, Map<String, byte[]> entries, Map<String, byte[]> secrets,
                 byte[] state, List<Slot> slots, Metadata metadata) {
            this(manifest, keyring, entries, secrets, state, slots, metadata, null, null, null);
        }
    }

    /** Formats 2 to 6; format 7 is read with {@link #loadSnapshot7}. */
    Snapshot loadSnapshot() {
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                int version = schemaVersion(connection);
                if (version == SCHEMA_VERSION) {
                    throw new VaultStorageException("The vault " + file + " has format " + SCHEMA_VERSION
                            + " and is read with its bounds checked");
                }
                requireVaultSchema(connection, version);
                boolean legacy = version < DATA_KEY_VERSION;
                boolean slots = version == FORMAT_6;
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
                Metadata metadata = slots ? readMetadata6(connection, version, true).orElseThrow(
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

    /**
     * Format 7: everything of {@link Snapshot} in one read transaction, in the order of
     * docs/vault-format-7.md, 18.2: the schema, then step 0 (the vault row and the length of the
     * manifest record; the manifest record is read and given to {@code openManifest}, which opens it
     * with the record key; then, before any other value is read, the storage classes, distinct ids,
     * counts against the manifest and the lengths of every record, id and slot parameter in SQL),
     * then the rows (of {@code chunks} only the ids).
     *
     * @param openManifest opens the manifest record and returns its counts; throws if it does not open
     * @throws VaultCorruptedException if the schema or a bound is broken
     */
    Snapshot loadSnapshot7(Function<byte[], Manifest.Counts> openManifest) {
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                return readSnapshot7(connection, openManifest);
            } finally {
                connection.rollback(); // read-only
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot read the entries of " + file, e);
        } catch (IllegalArgumentException | DateTimeParseException e) {
            throw new VaultCorruptedException("The vault metadata of " + file + " is invalid", e);
        }
    }

    /** Receives the chunk records of one attachment in order (see {@link #readChunks}). */
    @FunctionalInterface
    interface ChunkSink {
        void accept(int n, byte[] record);
    }

    /**
     * Format 7, download (docs/vault-format-7.md, 14.4 step 1): reads the chunk records {@code 0 … chunks − 1}
     * of an attachment in order, in one read transaction; before each record is fetched, SQL checks that
     * it is a BLOB of 97 to 16 097 bytes. The records go to {@code sink} one at a time.
     *
     * @throws VaultCorruptedException if a chunk is missing or out of bounds
     */
    void readChunks(String attachmentId, int chunks, ChunkSink sink) {
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try (PreparedStatement bounds = connection.prepareStatement(
                         "SELECT " + badRecord("record", MAX_CHUNK_RECORD) + " FROM chunks WHERE id = ?");
                 PreparedStatement fetch = connection.prepareStatement("SELECT record FROM chunks WHERE id = ?")) {
                for (int n = 0; n < chunks; n++) {
                    String id = AttachmentHeader.chunkId(attachmentId, n);
                    bounds.setString(1, id);
                    try (ResultSet row = bounds.executeQuery()) {
                        if (!row.next()) {
                            throw new VaultCorruptedException("Chunk " + id + " is missing", null);
                        }
                        if (row.getLong(1) != 0) {
                            throw new VaultCorruptedException("Chunk " + id + " is out of bounds", null);
                        }
                    }
                    fetch.setString(1, id);
                    try (ResultSet row = fetch.executeQuery()) {
                        if (!row.next()) {
                            throw new VaultCorruptedException("Chunk " + id + " is missing", null);
                        }
                        sink.accept(n, row.getBytes(1));
                    }
                }
            } finally {
                connection.rollback(); // read-only
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot read an attachment of " + file, e);
        }
    }

    /** A record column: a BLOB of 97 to {@code max} bytes; the SQL is true if the row breaks it. */
    private static String badRecord(String column, int max) {
        return "(typeof(" + column + ") != 'blob' OR length(" + column + ") < " + RECORD_OVERHEAD + " OR length("
                + column + ") > " + max + ")";
    }

    private static final int RECORD_OVERHEAD = 1 + RecordCipher.NONCE_LENGTH + RecordCipher.TAG_LENGTH;
    private static final int MAX_RECORD = RECORD_OVERHEAD + RecordCipher.MAX_PLAINTEXT_LENGTH;
    private static final int MAX_CHUNK_RECORD = RECORD_OVERHEAD + AttachmentHeader.CHUNK_SIZE;
    /** The tables of format 7 whose rows are (id TEXT, record BLOB), with the length of their ids and records. */
    private static final List<String> RECORD_TABLES = List.of("entries", "secrets", "tombstones", "attachments", "chunks");

    private Snapshot readSnapshot7(Connection connection, Function<byte[], Manifest.Counts> openManifest)
            throws SQLException {
        if (schemaVersion(connection) != SCHEMA_VERSION) {
            throw new VaultStorageException("The vault " + file + " changed while it was read");
        }
        requireVaultSchema(connection, SCHEMA_VERSION);
        // step 0: the vault row and the manifest record first
        requireBound(connection, "SELECT COUNT(*) != 1 FROM vault", "the vault table must have one row");
        requireBound(connection, "SELECT NOT (typeof(id) = 'integer' AND id = 1 AND typeof(manifest_record) = 'blob'"
                + " AND length(manifest_record) = " + (RECORD_OVERHEAD + Manifest.LENGTH_7) + ") FROM vault",
                "the manifest record has the wrong length");
        byte[] manifest;
        try (PreparedStatement select = connection.prepareStatement("SELECT manifest_record FROM vault");
             ResultSet row = select.executeQuery()) {
            row.next();
            manifest = row.getBytes(1);
        }
        Manifest.Counts counts = openManifest.apply(manifest);
        // then, before any other value is read: storage classes, lengths, distinct ids and counts
        requireBound(connection, VAULT_ROW_OUT_OF_BOUNDS, "a value of the vault table is out of bounds");
        requireSlotBounds(connection);
        long[] expected = {counts.entries(), counts.secrets(), counts.tombstones(), counts.attachments(), counts.chunks()};
        for (int i = 0; i < RECORD_TABLES.size(); i++) {
            String table = RECORD_TABLES.get(i);
            boolean chunks = table.equals("chunks");
            int idLength = chunks ? 41 : 36;
            String sql = "SELECT COUNT(*), COUNT(DISTINCT id), COALESCE(SUM(typeof(id) != 'text'"
                    + " OR length(CAST(id AS BLOB)) != " + idLength + " OR "
                    + badRecord("record", chunks ? MAX_CHUNK_RECORD : MAX_RECORD) + "), 0) FROM " + table;
            try (PreparedStatement select = connection.prepareStatement(sql); ResultSet row = select.executeQuery()) {
                row.next();
                if (row.getLong(1) != row.getLong(2)) {
                    throw outOfBounds("two rows of " + table + " have the same id");
                }
                if (row.getLong(3) != 0) {
                    throw outOfBounds("a row of " + table + " is out of bounds");
                }
                if (row.getLong(1) != expected[i]) {
                    throw new VaultCorruptedException(
                            "The vault does not match its manifest: records were added, removed or rolled back");
                }
            }
        }
        try (PreparedStatement select = connection.prepareStatement("SELECT COUNT(*), COUNT(DISTINCT id) FROM slots");
             ResultSet row = select.executeQuery()) {
            row.next();
            if (row.getLong(1) != row.getLong(2)) {
                throw outOfBounds("two slots have the same id");
            }
            if (row.getLong(1) != counts.slots()) {
                throw new VaultCorruptedException(
                        "The vault does not match its manifest: records were added, removed or rolled back");
            }
        }
        // the rows, now that they are bounded
        byte[] keyring;
        byte[] state;
        try (PreparedStatement select = connection.prepareStatement("SELECT keyring_record, state_record FROM vault");
             ResultSet row = select.executeQuery()) {
            row.next();
            keyring = row.getBytes(1);
            state = row.getBytes(2);
        }
        Metadata metadata = readMetadata6(connection, SCHEMA_VERSION, true).orElseThrow(
                () -> new VaultCorruptedException("The vault metadata of " + file + " is missing"));
        Map<String, byte[]> entries = rows(connection, "SELECT id, record FROM entries");
        Map<String, byte[]> secrets = rows(connection, "SELECT id, record FROM secrets");
        Map<String, byte[]> tombstones = rows(connection, "SELECT id, record FROM tombstones");
        Map<String, byte[]> attachments = rows(connection, "SELECT id, record FROM attachments");
        List<String> chunkIds = new ArrayList<>();
        try (PreparedStatement select = connection.prepareStatement("SELECT id FROM chunks");
             ResultSet rows = select.executeQuery()) {
            while (rows.next()) {
                chunkIds.add(rows.getString(1));
            }
        }
        return new Snapshot(manifest, keyring, entries, secrets, state, metadata.slots(), metadata, tombstones,
                attachments, chunkIds);
    }

    /**
     * Format 7: the storage classes and lengths of the slot rows, checked in SQL before a slot is
     * read: id 16 bytes, kind an integer, the records 97 to 16 417 bytes, and the parameters of a
     * defined kind (1 to 4) with version byte 1 of the lengths of F6 4.2.
     */
    private void requireSlotBounds(Connection connection) throws SQLException {
        requireBound(connection, SLOTS_OUT_OF_BOUNDS, "a slot is out of bounds");
    }

    /**
     * The number of slot rows out of the bounds of step 0: the parameters of a defined kind with version
     * byte 1 have the lengths of F6 4.2, all others (an unknown kind, another version) at most 16 320 bytes.
     */
    private static final String SLOTS_OUT_OF_BOUNDS = "SELECT COUNT(*) FROM slots WHERE typeof(id) != 'blob' OR length(id) != "
            + Slot.ID_LENGTH + " OR typeof(kind) != 'integer' OR typeof(params) != 'blob' OR " + badRecord("wrapped", MAX_RECORD)
            + " OR " + badRecord("meta", MAX_RECORD) + " OR CASE WHEN kind BETWEEN 1 AND 4 AND substr(params, 1, 1) = x'01'"
            + " THEN NOT CASE kind WHEN 1 THEN length(params) IN (40, 48) WHEN 2 THEN length(params) BETWEEN 36 AND 1058"
            + " WHEN 3 THEN length(params) = 43 ELSE length(params) = 2 END"
            + " ELSE length(params) > " + RecordCipher.MAX_PLAINTEXT_LENGTH + " END";

    /** Not 0 if the vault table has not exactly one row, or a value of it is out of the bounds of step 0 (3, 18.2). */
    private static final String VAULT_ROW_OUT_OF_BOUNDS = "SELECT COUNT(*) != 1 OR COALESCE(SUM(NOT (typeof(id) = 'integer'"
            + " AND id = 1 AND typeof(manifest_record) = 'blob' AND length(manifest_record) = "
            + (RECORD_OVERHEAD + Manifest.LENGTH_7) + " AND typeof(token_salt) = 'blob' AND length(token_salt) = "
            + Token.SALT_LENGTH + " AND typeof(kdf_memory_kib) = 'integer' AND typeof(kdf_iterations) = 'integer'"
            + " AND typeof(kdf_parallelism) = 'integer' AND NOT " + badRecord("keyring_record", MAX_RECORD) + " AND NOT "
            + badRecord("state_record", MAX_RECORD) + " AND typeof(created) = 'text' AND length(created) <= 64)), 0)"
            + " FROM vault";

    /** Runs a query of one number; anything but 0 refuses the vault. */
    private void requireBound(Connection connection, String sql, String what) throws SQLException {
        try (PreparedStatement select = connection.prepareStatement(sql); ResultSet row = select.executeQuery()) {
            if (!row.next() || row.getLong(1) != 0) {
                throw outOfBounds(what);
            }
        }
    }

    private VaultCorruptedException outOfBounds(String what) {
        return new VaultCorruptedException("The vault file " + file + " is damaged (checked before reading): " + what,
                null);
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
     * The rows one vault operation changes (format 7); {@link #apply} writes them together with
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
        final Map<String, byte[]> insertedTombstones = new LinkedHashMap<>();
        final Map<String, byte[]> insertedAttachments = new LinkedHashMap<>();
        final Set<String> deletedAttachments = new LinkedHashSet<>();
        final Map<String, byte[]> insertedChunks = new LinkedHashMap<>();
        final Set<String> deletedChunks = new LinkedHashSet<>();
        byte[] keyring;
        byte[] state;
        byte[] manifest;
        /** the manifest record the writer last verified or wrote: the file must still have it (section 19) */
        byte[] expectedManifest;
    }

    /**
     * Writes all changes and the manifest in one transaction: all or nothing. Format 7 only. The
     * transaction begins with {@code BEGIN IMMEDIATE} and is aborted, with nothing written, unless the
     * file's manifest record is byte-identical to {@link Write#expectedManifest} (another writer
     * changed the vault since; docs/vault-format-7.md, section 19).
     */
    void apply(Write write) {
        if (write.manifest == null || write.expectedManifest == null) {
            throw new IllegalArgumentException("Every write replaces the manifest it read");
        }
        requireWritable();
        try (Connection connection = connectForWrite()) {
            connection.setAutoCommit(false); // BEGIN IMMEDIATE
            try {
                if (schemaVersion(connection) != SCHEMA_VERSION) {
                    throw new VaultStorageException("The vault " + file + " has not been updated to format " + SCHEMA_VERSION);
                }
                requireVaultSchema(connection, SCHEMA_VERSION); // also a trigger planted while the vault was open
                requireManifest(connection, write.expectedManifest,
                        "The vault " + file + " was changed by another program since it was unlocked; nothing was"
                                + " written. Lock it and unlock it again.");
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
                deleteAll(connection, "DELETE FROM chunks WHERE id = ?", write.deletedChunks);
                deleteAll(connection, "DELETE FROM attachments WHERE id = ?", write.deletedAttachments);
                writeAll(connection, "INSERT INTO attachments (record, id) VALUES (?, ?)", write.insertedAttachments);
                writeAll(connection, "INSERT INTO chunks (record, id) VALUES (?, ?)", write.insertedChunks);
                writeAll(connection, "INSERT INTO tombstones (record, id) VALUES (?, ?)", write.insertedTombstones);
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

    /** The manifest record of the file is byte-identical to {@code expected}; else {@link VaultStorageException}. */
    private void requireManifest(Connection connection, byte[] expected, String message) throws SQLException {
        try (PreparedStatement select = connection.prepareStatement("SELECT manifest_record FROM vault WHERE id = 1");
             ResultSet row = select.executeQuery()) {
            if (!row.next() || !MessageDigest.isEqual(row.getBytes(1), expected)) {
                throw new VaultStorageException(message);
            }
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
        try (Connection connection = connectForWrite()) {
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
        try (Connection connection = connectForWrite()) {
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
                    ddl.executeUpdate("PRAGMA user_version = " + FORMAT_6); // constant, not a value
                }
                if (beforeMigrationCommit != null) {
                    beforeMigrationCommit.accept(FORMAT_6);
                }
                connection.commit();
            } catch (SQLException | RuntimeException | Error e) {
                connection.rollback();
                throw e;
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot update the vault " + file + " to format " + FORMAT_6, e);
        }
    }

    /**
     * Turns a format 6 vault into format 7 in one transaction (docs/vault-format-7.md, section 20):
     * {@code BEGIN IMMEDIATE}; the schema of format 6, the manifest record and the row counts must be
     * those the caller verified; the three new tables; every entry record replaced, the secret records
     * of moved notes inserted, the state and manifest records written, {@code user_version = 7}. Before
     * the commit everything is read back as an unlock of format 7 reads it and given to
     * {@code verifier} (with {@code openManifest} for step 0), which throws if anything breaks a
     * reader rule: then nothing is written. A crash leaves the format 6 file.
     *
     * @param entries    every entry record, rewritten (the same ids)
     * @param newSecrets the secret records of moved notes
     */
    void updateTo7(byte[] expectedManifest, int entryCount, int secretCount, int slotCount, Map<String, byte[]> entries,
                   Map<String, byte[]> newSecrets, byte[] state, byte[] manifest,
                   Function<byte[], Manifest.Counts> openManifest, java.util.function.Consumer<Snapshot> verifier) {
        requireWritable();
        if (beforeUpdateTransaction != null) {
            beforeUpdateTransaction.run();
        }
        try (Connection connection = connectForWrite()) {
            connection.setAutoCommit(false); // BEGIN IMMEDIATE
            try {
                if (schemaVersion(connection) != FORMAT_6) {
                    throw new VaultStorageException("The vault " + file + " changed during the update");
                }
                requireVaultSchema(connection, FORMAT_6);
                requireManifest(connection, expectedManifest, "The vault " + file + " changed during the update");
                requireRowCount(connection, "SELECT COUNT(*) FROM entries", entryCount);
                requireRowCount(connection, "SELECT COUNT(*) FROM secrets", secretCount);
                requireRowCount(connection, "SELECT COUNT(*) FROM slots", slotCount);
                updateStep("begun");
                try (Statement ddl = connection.createStatement()) {
                    createRecordTables7(ddl);
                }
                updateStep("tables created");
                writeAll(connection, "UPDATE entries SET record = ? WHERE id = ?", entries);
                updateStep("entries written");
                writeAll(connection, "INSERT INTO secrets (record, id) VALUES (?, ?)", newSecrets);
                updateStep("secrets written");
                try (PreparedStatement update = connection.prepareStatement(
                        "UPDATE vault SET state_record = ?, manifest_record = ? WHERE id = 1")) {
                    update.setBytes(1, state);
                    update.setBytes(2, manifest);
                    expectOneRow(update.executeUpdate());
                }
                updateStep("state and manifest written");
                try (Statement pragma = connection.createStatement()) {
                    pragma.executeUpdate("PRAGMA user_version = " + SCHEMA_VERSION); // constant, not a value
                }
                updateStep("version set");
                verifier.accept(readSnapshot7(connection, openManifest)); // section 20, step 7
                updateStep("verified");
                if (beforeMigrationCommit != null) {
                    beforeMigrationCommit.accept(SCHEMA_VERSION);
                }
                connection.commit();
                updateStep("committed");
            } catch (SQLException | RuntimeException | Error e) {
                connection.rollback();
                throw e;
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot update the vault " + file + " to format " + SCHEMA_VERSION, e);
        }
    }

    /**
     * The end of the recover flow of a format 6 vault whose update to format 7 failed, in format 6
     * (docs/vault-format-6.md, section 14): the old master and recovery slots deleted, the new ones
     * inserted, the state record (if not null) and the manifest record written, in one transaction that
     * begins with {@code BEGIN IMMEDIATE} and is aborted unless the file still has the format 6 schema and
     * the manifest record the caller verified. The only write of format 6: recovery must never become
     * impossible because the update keeps failing.
     */
    void recoverFormat6(byte[] expectedManifest, List<byte[]> deletedSlots, List<Slot> insertedSlots, byte[] state,
                        byte[] manifest) {
        requireWritable();
        try (Connection connection = connectForWrite()) {
            connection.setAutoCommit(false); // BEGIN IMMEDIATE
            try {
                if (schemaVersion(connection) != FORMAT_6) {
                    throw new VaultStorageException("The vault " + file + " changed during the recovery");
                }
                requireVaultSchema(connection, FORMAT_6);
                requireManifest(connection, expectedManifest, "The vault " + file + " was changed by another program"
                        + " during the recovery; nothing was written. Start the recovery again.");
                try (PreparedStatement delete = connection.prepareStatement("DELETE FROM slots WHERE id = ?")) {
                    for (byte[] id : deletedSlots) {
                        delete.setBytes(1, id);
                        expectOneRow(delete.executeUpdate());
                    }
                }
                insertSlots(connection, insertedSlots);
                if (state != null) {
                    try (PreparedStatement update = connection.prepareStatement(
                            "UPDATE vault SET state_record = ? WHERE id = 1")) {
                        update.setBytes(1, state);
                        expectOneRow(update.executeUpdate());
                    }
                }
                try (PreparedStatement update = connection.prepareStatement(
                        "UPDATE vault SET manifest_record = ? WHERE id = 1")) {
                    update.setBytes(1, manifest);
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

    private static void createRecordTables7(Statement ddl) throws SQLException {
        ddl.executeUpdate("CREATE TABLE tombstones (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
        ddl.executeUpdate("CREATE TABLE attachments (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
        ddl.executeUpdate("CREATE TABLE chunks (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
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

    /** A format of a vault file this version reads: 2 to 7 (0 is an empty database). */
    static boolean isVaultVersion(int version) {
        return version >= 2 && version <= SCHEMA_VERSION;
    }

    /** The columns of every table of format 7 (and of the four tables of format 6), as {@code pragma_table_info} names them. */
    private static final Map<String, Set<String>> COLUMNS_7 = Map.of(
            "vault", Set.of("id", "token_salt", "kdf_memory_kib", "kdf_iterations", "kdf_parallelism", "keyring_record",
                    "state_record", "manifest_record", "created"),
            "slots", Set.of("id", "kind", "params", "wrapped", "meta"),
            "entries", Set.of("id", "record"),
            "secrets", Set.of("id", "record"),
            "tombstones", Set.of("id", "record"),
            "attachments", Set.of("id", "record"),
            "chunks", Set.of("id", "record"));

    /** Tables a vault file of {@code version} has: {@code secrets} from format 4 on, {@code slots} from 6, three more in 7. */
    private static Set<String> tablesOf(int version) {
        Set<String> tables = new java.util.HashSet<>(Set.of("vault", "entries"));
        if (version >= DATA_KEY_VERSION) {
            tables.add("secrets");
        }
        if (version >= FORMAT_6) {
            tables.add("slots");
        }
        if (version >= SCHEMA_VERSION) {
            tables.addAll(Set.of("tombstones", "attachments", "chunks"));
        }
        return tables;
    }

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
        Set<String> expected = tablesOf(version);
        Set<String> tables = new java.util.HashSet<>();
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("SELECT type, name, tbl_name FROM sqlite_master")) {
            while (rows.next()) {
                String type = rows.getString(1);
                String name = rows.getString(2);
                String table = rows.getString(3);
                boolean vaultTable = "table".equals(type) && expected.contains(name);
                // statistics tables of ANALYZE or PRAGMA optimize (outside tools): data only, no code
                boolean statistics = "table".equals(type) && ("sqlite_stat1".equals(name) || "sqlite_stat4".equals(name));
                if (statistics) {
                    continue;
                }
                boolean primaryKeyIndex = "index".equals(type) && name != null
                        && name.startsWith("sqlite_autoindex_") && expected.contains(table);
                if (!vaultTable && !primaryKeyIndex) {
                    throw new VaultCorruptedException("The vault file " + file + " has a " + type + " \"" + name
                            + "\" that no vault has", null);
                }
                if (vaultTable) {
                    tables.add(name);
                }
            }
        }
        if (!tables.equals(expected)) {
            throw new VaultCorruptedException("The vault file " + file + " does not have the tables of format " + version, null);
        }
        if (version == SCHEMA_VERSION) { // exactly the columns of section 3: an extra one refuses the vault
            for (String table : expected) {
                Set<String> columns = new java.util.HashSet<>();
                int count = 0;
                boolean primaryKey = true; // id is the primary key (pk = 1), no other column is part of one
                try (PreparedStatement select = connection.prepareStatement("SELECT name, pk FROM pragma_table_info(?)")) {
                    select.setString(1, table);
                    try (ResultSet rows = select.executeQuery()) {
                        while (rows.next()) {
                            String name = rows.getString(1);
                            columns.add(name);
                            count++;
                            primaryKey &= rows.getInt(2) == ("id".equals(name) ? 1 : 0);
                        }
                    }
                }
                if (count != columns.size() || !columns.equals(COLUMNS_7.get(table))) {
                    throw new VaultCorruptedException("The table " + table + " of the vault file " + file
                            + " does not have the columns of format " + version, null);
                }
                if (!primaryKey) {
                    throw new VaultCorruptedException("The table " + table + " of the vault file " + file
                            + " does not have the primary key of format " + version, null);
                }
            }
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

    /**
     * A connection for a write transaction: {@code setAutoCommit(false)} begins it with
     * {@code BEGIN IMMEDIATE}, so that the write lock is taken before the manifest is compared.
     */
    private Connection connectForWrite() throws SQLException {
        SQLiteConfig config = new SQLiteConfig();
        config.setTransactionMode(SQLiteConfig.TransactionMode.IMMEDIATE);
        Connection connection = new JDBC().connect(url, config.toProperties());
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
