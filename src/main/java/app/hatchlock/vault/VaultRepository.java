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
import java.util.HashMap;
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
 * </pre>
 * Only format 7 is read and written ({@code PRAGMA user_version} 7). A file of an older format is
 * refused ({@link VaultStorageException}); one of a newer format is left untouched
 * ({@link VaultTooNewException}). Format 7 is read with {@link #loadSnapshot7}: the bounds of every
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

    static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS = PosixFilePermissions.fromString("rwx------");
    static final Set<PosixFilePermission> FILE_PERMISSIONS = PosixFilePermissions.fromString("rw-------");

    private static final String VAULT_TABLE = """
            CREATE TABLE vault (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                token_salt BLOB NOT NULL,
                kdf_memory_kib INTEGER NOT NULL,
                kdf_iterations INTEGER NOT NULL,
                kdf_parallelism INTEGER NOT NULL,
                keyring_record BLOB NOT NULL,
                state_record BLOB NOT NULL,
                manifest_record BLOB NOT NULL,
                created TEXT NOT NULL)""";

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
     * @param tokenSalt salt of the tokens the vault generates
     * @param kdf       vault Argon2id parameters: those of the vault's tokens and the default for new slots
     * @param created   when the vault was created
     * @param slots     the key slots as read (untrusted until the manifest verified)
     */
    record Metadata(byte[] tokenSalt, KdfParameters kdf, Instant created, List<Slot> slots) {
        Metadata {
            if (kdf == null || created == null || tokenSalt == null || tokenSalt.length != Token.SALT_LENGTH
                    || slots == null) {
                throw new IllegalArgumentException("Vault metadata is incomplete");
            }
            tokenSalt = tokenSalt.clone();
            slots = List.copyOf(slots);
        }

        /** Format 7 metadata. */
        static Metadata format7(byte[] tokenSalt, KdfParameters kdf, Instant created, List<Slot> slots) {
            return new Metadata(tokenSalt, kdf, created, slots);
        }

        /** The format: always {@value VaultRepository#SCHEMA_VERSION}. */
        int version() {
            return SCHEMA_VERSION;
        }

        /** The same vault with other slots. */
        Metadata withSlots(List<Slot> newSlots) {
            return new Metadata(tokenSalt, kdf, created, newSlots);
        }

        /** SHA-512 of the token salt and the vault parameters (see {@link Manifest}). */
        byte[] tokenHeaderDigest() {
            return Manifest.tokenHeaderDigest(tokenSalt, kdf);
        }

        @Override
        public byte[] tokenSalt() {
            return tokenSalt.clone();
        }
    }

    private final Path file;
    private final String url;
    private final boolean readOnly;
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
            // no slot is read before its bounds are checked
            boolean bounded;
            try (PreparedStatement select = connection.prepareStatement(SLOTS_OUT_OF_BOUNDS);
                 ResultSet row = select.executeQuery()) {
                bounded = row.next() && row.getLong(1) == 0;
            }
            return readMetadata(connection, bounded);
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
                requireVaultSchema(connection);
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
     * The vault row and the slots, in the caller's (read) transaction. The
     * token salt is read only if it has its length, and at most 64 bytes of {@code created}
     * (informational): nothing unbounded is read.
     *
     * @param withSlots false: no slot is read (the metadata has none)
     */
    private static Optional<Metadata> readMetadata(Connection connection, boolean withSlots)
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
            return Optional.of(Metadata.format7(row.getBytes(1), kdf, created, slots));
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
        requireWritable();
        createFile();
        try (Connection connection = connectForWrite()) {
            connection.setAutoCommit(false);
            try {
                if (schemaVersion(connection) == 0) {
                    try (Statement ddl = connection.createStatement()) {
                        ddl.executeUpdate(VAULT_TABLE);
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
     * The manifest, keyring, state, slots, vault row ({@code metadata}), all entry, secret, tombstone
     * and attachment header records, and the ids of the chunks (never their records), read in one
     * transaction (a consistent snapshot).
     */
    record Snapshot(byte[] manifest, byte[] keyring, Map<String, byte[]> entries, Map<String, byte[]> secrets,
                    byte[] state, List<Slot> slots, Metadata metadata, Map<String, byte[]> tombstones,
                    Map<String, byte[]> attachments, List<String> chunkIds) {
    }

    /**
     * Everything of {@link Snapshot} in one read transaction, in the order of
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

    /**
     * Only the state record, after the schema and the bounds of the vault row were checked.
     *
     * @throws VaultCorruptedException if the schema or a bound is broken
     */
    byte[] loadStateRecord() {
        try (Connection connection = connect()) {
            requireVaultSchema(connection);
            requireBound(connection, "SELECT COUNT(*) != 1 FROM vault", "the vault table must have one row");
            requireBound(connection, VAULT_ROW_OUT_OF_BOUNDS, "a value of the vault table is out of bounds");
            try (PreparedStatement select = connection.prepareStatement("SELECT state_record FROM vault");
                 ResultSet row = select.executeQuery()) {
                row.next();
                return row.getBytes(1);
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot read " + file, e);
        }
    }

    private Snapshot readSnapshot7(Connection connection, Function<byte[], Manifest.Counts> openManifest)
            throws SQLException {
        if (schemaVersion(connection) != SCHEMA_VERSION) {
            throw new VaultStorageException("The vault " + file + " changed while it was read");
        }
        requireVaultSchema(connection);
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
        Metadata metadata = readMetadata(connection, true).orElseThrow(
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
     * defined kind (1 to 4) with version byte 1 of the lengths of 4.2.
     */
    private void requireSlotBounds(Connection connection) throws SQLException {
        requireBound(connection, SLOTS_OUT_OF_BOUNDS, "a slot is out of bounds");
    }

    /**
     * The number of slot rows out of the bounds of step 0: the parameters of a defined kind with version
     * byte 1 have the lengths of 4.2, all others (an unknown kind, another version) at most 16 320 bytes.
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
        /** set before the commit is attempted: false after a failure means that nothing was written, for certain */
        boolean committing;
        final Map<String, byte[]> insertedEntries = new LinkedHashMap<>();
        final Map<String, byte[]> updatedEntries = new LinkedHashMap<>();
        final Set<String> deletedEntries = new LinkedHashSet<>();
        final Map<String, byte[]> insertedSecrets = new LinkedHashMap<>();
        final Set<String> deletedSecrets = new LinkedHashSet<>();
        final List<Slot> insertedSlots = new ArrayList<>();
        final List<byte[]> deletedSlots = new ArrayList<>();
        final Map<String, byte[]> insertedTombstones = new LinkedHashMap<>();
        /** tombstones whose {@code ext.sync} a merge rewrote (concept folder-sync 5.5) */
        final Map<String, byte[]> updatedTombstones = new LinkedHashMap<>();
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
                requireVaultSchema(connection); // also a trigger planted while the vault was open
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
                writeAll(connection, "UPDATE tombstones SET record = ? WHERE id = ?", write.updatedTombstones);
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
                write.committing = true;
                connection.commit();
            } catch (SQLException | RuntimeException | Error e) {
                connection.rollback();
                throw e;
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot write to the vault " + file, e);
        }
    }

    /** Seals one record of a re-key anew (see {@link #rekey}). */
    @FunctionalInterface
    interface Resealer {
        /**
         * The record {@code record} of row {@code id} of {@code table}, opened with the former record key and sealed
         * under the new one with the same aad and the same plaintext. For {@code chunks} the returned array may be
         * reused by the next call: it is written before the next record is read.
         */
        byte[] reseal(String table, String id, byte[] record);
    }

    /** The re-sealed rows a re-key hands to its manifest (every table but {@code chunks}, whose ids only count). */
    record Resealed(Map<String, byte[]> entries, Map<String, byte[]> secrets, Map<String, byte[]> tombstones,
                    Map<String, byte[]> attachments, List<String> chunkIds) {
    }

    /** The tables a re-key re-seals, in this order; {@code chunks} last and one row at a time. */
    static final List<String> RESEALED_TABLES = List.of("entries", "secrets", "tombstones", "attachments", "chunks");

    /**
     * A re-key (concept unlock-and-recovery, section 9.2) in <b>one</b> transaction: a new token salt, keyring and
     * state record; every slot of {@code removedSlots} deleted and {@code addedSlots} inserted; every record of
     * {@code entries}, {@code secrets}, {@code tombstones}, {@code attachments} and {@code chunks} replaced by what
     * {@code resealer} makes of it (chunks read, re-sealed and written one at a time, so that their content is never
     * in memory as a whole); then the manifest that {@code manifest} computes over the new rows. Like {@link #apply}
     * it begins with {@code BEGIN IMMEDIATE}, checks the schema and is aborted, with nothing written, unless the
     * file's manifest record is {@code expectedManifest}. Any failure (an exception of the resealer included) rolls
     * everything back: SQLite's rollback journal (journal mode {@code DELETE}, {@code synchronous = FULL}) leaves the
     * file as it was also after a crash or a kill in the middle, and the next open rolls the hot journal back.
     *
     * @param committed set once the transaction is committed: a failure after it (closing the connection) does not
     *                  undo the re-key, and the caller must not report that nothing changed
     * @return the manifest record written
     */
    byte[] rekey(byte[] expectedManifest, byte[] tokenSalt, List<byte[]> removedSlots, List<Slot> addedSlots,
                 byte[] keyring, byte[] state, Resealer resealer, Function<Resealed, byte[]> manifest,
                 java.util.concurrent.atomic.AtomicBoolean committed) {
        requireWritable();
        try (Connection connection = connectForWrite()) {
            try {
                keepPagesUntilCommit(connection, Files.size(file)); // bounded by the file
            } catch (IOException e) {
                throw new VaultStorageException("Cannot read the size of " + file, e);
            }
            connection.setAutoCommit(false); // BEGIN IMMEDIATE
            try {
                if (schemaVersion(connection) != SCHEMA_VERSION) {
                    throw new VaultStorageException("The vault " + file + " has not been updated to format " + SCHEMA_VERSION);
                }
                requireVaultSchema(connection);
                requireManifest(connection, expectedManifest,
                        "The vault " + file + " was changed by another program since it was unlocked; nothing was"
                                + " written. Lock it and unlock it again.");
                try (PreparedStatement update = connection.prepareStatement(
                        "UPDATE vault SET token_salt = ?, keyring_record = ?, state_record = ? WHERE id = 1")) {
                    update.setBytes(1, tokenSalt);
                    update.setBytes(2, keyring);
                    update.setBytes(3, state);
                    expectOneRow(update.executeUpdate());
                }
                try (PreparedStatement delete = connection.prepareStatement("DELETE FROM slots WHERE id = ?")) {
                    for (byte[] id : removedSlots) {
                        delete.setBytes(1, id);
                        expectOneRow(delete.executeUpdate());
                    }
                }
                insertSlots(connection, addedSlots);
                Map<String, Map<String, byte[]>> resealed = new HashMap<>();
                List<String> chunkIds = List.of();
                for (String table : RESEALED_TABLES) {
                    boolean chunks = table.equals("chunks");
                    List<String> ids = ids(connection, table);
                    Map<String, byte[]> records = new HashMap<>(chunks ? 0 : ids.size() * 2);
                    int max = chunks ? MAX_CHUNK_RECORD : MAX_RECORD;
                    try (PreparedStatement fetch = connection.prepareStatement("SELECT record FROM " + table
                                 + " WHERE id = ? AND NOT " + badRecord("record", max));
                         PreparedStatement update = connection.prepareStatement(
                                 "UPDATE " + table + " SET record = ? WHERE id = ?")) {
                        for (String id : ids) {
                            fetch.setString(1, id);
                            byte[] record;
                            try (ResultSet row = fetch.executeQuery()) {
                                if (!row.next()) {
                                    throw new VaultCorruptedException("A record of " + table + " is out of bounds", null);
                                }
                                record = row.getBytes(1);
                            }
                            byte[] next = resealer.reseal(table, id, record);
                            update.setBytes(1, next);
                            update.setString(2, id);
                            expectOneRow(update.executeUpdate());
                            if (!chunks) {
                                records.put(id, next);
                            }
                        }
                    }
                    if (chunks) {
                        chunkIds = ids;
                    } else {
                        resealed.put(table, records);
                    }
                }
                byte[] sealedManifest = manifest.apply(new Resealed(resealed.get("entries"), resealed.get("secrets"),
                        resealed.get("tombstones"), resealed.get("attachments"), chunkIds));
                try (PreparedStatement update = connection.prepareStatement(
                        "UPDATE vault SET manifest_record = ? WHERE id = 1")) {
                    update.setBytes(1, sealedManifest);
                    expectOneRow(update.executeUpdate());
                }
                connection.commit();
                committed.set(true); // from here on the file is the re-keyed one, whatever happens to the connection
                return sealedManifest;
            } catch (SQLException | RuntimeException | Error e) {
                connection.rollback();
                throw e;
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot write to the vault " + file, e);
        }
    }

    /**
     * This vault becomes the one in another file, plus the rows that {@code more} inserts, in <b>one</b> transaction: every row
     * is deleted, those of the other file are written as they are (one at a time), then the inserted ones, and the keyring, state and
     * manifest of {@code more}. Before the commit everything is read back in the transaction for {@code verify}. All or nothing as in
     * {@link #rekey}, whose notes on crashes and the page cache hold here too.
     *
     * @param from         a file that was verified and that nobody changes meanwhile
     * @param metadata     its vault row and slots
     * @param more         only inserted rows, a keyring, a state, a manifest and the expected one
     * @param rowWritten   called after each row that came from the other file, with their number so far
     * @param openManifest as for {@link #loadSnapshot7}
     * @param verify       throws if this is not to be committed
     * @param committed    as for {@link #rekey}
     */
    void replaceBy(VaultRepository from, Metadata metadata, Write more, java.util.function.IntConsumer rowWritten,
                   Function<byte[], Manifest.Counts> openManifest, java.util.function.Consumer<Snapshot> verify,
                   java.util.concurrent.atomic.AtomicBoolean committed) {
        requireWritable();
        try (Connection source = from.connect(); Connection connection = connectForWrite()) {
            keepPagesUntilCommit(connection, Files.size(file) + Files.size(from.file));
            connection.setAutoCommit(false); // BEGIN IMMEDIATE
            try {
                if (schemaVersion(connection) != SCHEMA_VERSION) {
                    throw new VaultStorageException("The vault " + file + " has not been updated to format " + SCHEMA_VERSION);
                }
                requireVaultSchema(connection);
                requireManifest(connection, more.expectedManifest,
                        "The vault " + file + " was changed by another program since it was unlocked; nothing was"
                                + " written. Lock it and unlock it again.");
                try (Statement delete = connection.createStatement()) {
                    delete.executeUpdate("DELETE FROM slots");
                    for (String table : RESEALED_TABLES) {
                        delete.executeUpdate("DELETE FROM " + table);
                    }
                }
                int rows = 0;
                for (String table : RESEALED_TABLES) {
                    try (Statement select = source.createStatement();
                         ResultSet row = select.executeQuery("SELECT record, id FROM " + table);
                         PreparedStatement insert = connection.prepareStatement(
                                 "INSERT INTO " + table + " (record, id) VALUES (?, ?)")) {
                        while (row.next()) {
                            insert.setBytes(1, row.getBytes(1));
                            insert.setString(2, row.getString(2));
                            expectOneRow(insert.executeUpdate());
                            rowWritten.accept(++rows);
                        }
                    }
                }
                insertSlots(connection, metadata.slots());
                writeAll(connection, "INSERT INTO entries (record, id) VALUES (?, ?)", more.insertedEntries);
                writeAll(connection, "INSERT INTO secrets (record, id) VALUES (?, ?)", more.insertedSecrets);
                writeAll(connection, "INSERT INTO attachments (record, id) VALUES (?, ?)", more.insertedAttachments);
                writeAll(connection, "INSERT INTO chunks (record, id) VALUES (?, ?)", more.insertedChunks);
                try (PreparedStatement update = connection.prepareStatement("""
                        UPDATE vault SET token_salt = ?, kdf_memory_kib = ?, kdf_iterations = ?, kdf_parallelism = ?,
                                         keyring_record = ?, state_record = ?, manifest_record = ?, created = ? WHERE id = 1""")) {
                    update.setBytes(1, metadata.tokenSalt());
                    update.setInt(2, metadata.kdf().memoryKiB());
                    update.setInt(3, metadata.kdf().iterations());
                    update.setInt(4, metadata.kdf().parallelism());
                    update.setBytes(5, more.keyring);
                    update.setBytes(6, more.state);
                    update.setBytes(7, more.manifest);
                    update.setString(8, metadata.created().toString());
                    expectOneRow(update.executeUpdate());
                }
                verify.accept(readSnapshot7(connection, openManifest));
                connection.commit();
                committed.set(true);
            } catch (SQLException | RuntimeException | Error e) {
                connection.rollback();
                throw e;
            }
        } catch (SQLException | IOException e) {
            throw new VaultStorageException("Cannot write to the vault " + file, e);
        }
    }

    /**
     * Keeps every changed page in SQLite's page cache (native memory, not the Java heap) until the commit: nothing reaches the
     * vault file before it, so a crash, a kill or a power cut half-way leaves the file untouched (and a sync client never
     * sees a file that is half done).
     *
     * @param bytes how much is written at most
     */
    private static void keepPagesUntilCommit(Connection connection, long bytes) throws SQLException {
        try (Statement pragmas = connection.createStatement()) {
            pragmas.execute("PRAGMA cache_size = -" + Math.max(2048, 2 * bytes / 1024 + 8192));
            pragmas.execute("PRAGMA cache_spill = OFF");
        }
    }

    /** The ids of a record table, as TEXT (checked by the unlock and covered by the manifest). */
    private static List<String> ids(Connection connection, String table) throws SQLException {
        List<String> ids = new ArrayList<>();
        try (Statement select = connection.createStatement();
             ResultSet rows = select.executeQuery("SELECT id FROM " + table + " ORDER BY id")) {
            while (rows.next()) {
                ids.add(rows.getString(1));
            }
        }
        return ids;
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

    private static void createRecordTables7(Statement ddl) throws SQLException {
        ddl.executeUpdate("CREATE TABLE tombstones (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
        ddl.executeUpdate("CREATE TABLE attachments (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
        ddl.executeUpdate("CREATE TABLE chunks (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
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
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.FILE_EXISTS,
                    "The backup file " + absolute + " already exists", java.util.Map.of("file", absolute.toString()), e);
        } catch (IOException e) {
            throw new VaultStorageException("Cannot create the backup file " + absolute, e);
        }
        boolean done = false;
        try {
            SQLiteConfig config = new SQLiteConfig();
            config.setReadOnly(true);
            try (Connection connection = new JDBC().connect(url, config.toProperties());
                 Statement pragmas = connection.createStatement()) {
                pragmas.execute("PRAGMA trusted_schema = OFF"); // before the schema is read: functions in it never run
                try (PreparedStatement vacuum = connection.prepareStatement("VACUUM INTO ?")) {
                    vacuum.setString(1, absolute.toString());
                    vacuum.execute();
                }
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
     * Whether a failure to read or copy a file is the system's (a full disk, no permission, a locked file, an I/O
     * error) and not the content of the file.
     */
    static boolean isStorageFailure(VaultStorageException e) {
        if (e.getCause() instanceof IOException) {
            return true;
        }
        if (!(e.getCause() instanceof org.sqlite.SQLiteException sqlite)) {
            return false;
        }
        return switch (sqlite.getResultCode().code & 0xff) { // the primary result code
            case 3, 5, 6, 7, 8, 10, 13, 14 -> true; // PERM, BUSY, LOCKED, NOMEM, READONLY, IOERR, FULL, CANTOPEN
            default -> false; // CORRUPT, NOTADB, a schema SQLite does not run
        };
    }

    /** The number and total length of the records of a vault; of chunks only the ids count, as bytes. */
    record Records(long count, long bytes) {
    }

    /** {@link Records} of this file, computed in SQL: no record is read. */
    Records records() {
        long count = 0;
        long bytes = 0;
        try (Connection connection = connect(); Statement statement = connection.createStatement()) {
            for (String table : RECORD_TABLES) {
                boolean chunks = table.equals("chunks");
                try (ResultSet row = statement.executeQuery("SELECT " + (chunks ? "0, 64 * COUNT(*)"
                        : "COUNT(*), COALESCE(SUM(length(record)), 0)") + " FROM " + table)) {
                    row.next();
                    count += row.getLong(1);
                    bytes += row.getLong(2);
                }
            }
        } catch (SQLException e) {
            throw new VaultStorageException("Cannot read the entries of " + file, e);
        }
        return new Records(count, bytes);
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
        try (Connection connection = connect();
             Statement statement = connection.createStatement()) {
            statement.execute("BEGIN IMMEDIATE");
            statement.execute("COMMIT");
        } catch (SQLException | VaultStorageException e) {
            // read-only or busy: nothing to settle now, the next writer does it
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
     * @throws VaultStorageException if the format is older (no longer read), or if the file uses
     *                               write-ahead logging, which no vault of this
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
        if (header.get().version() != 0 && header.get().version() < SCHEMA_VERSION) {
            throw olderFormat(header.get().version());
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
        try {
            return Files.isRegularFile(file) ? readHeader(file) : Optional.empty();
        } catch (IOException e) {
            return Optional.empty();
        }
    }

    /** {@link #header}, telling a file that cannot be read from one that is no database. */
    static Optional<Header> readHeader(Path file) throws IOException {
        byte[] header = new byte[HEADER_LENGTH];
        try (java.nio.channels.FileChannel channel = java.nio.channels.FileChannel.open(file,
                java.nio.file.StandardOpenOption.READ)) {
            ByteBuffer buffer = ByteBuffer.wrap(header);
            while (buffer.hasRemaining()) {
                if (channel.read(buffer) < 0) {
                    return Optional.empty();
                }
            }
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

    /** A format of a vault file this version reads: only {@value #SCHEMA_VERSION} (0 is an empty database). */
    static boolean isVaultVersion(int version) {
        return version == SCHEMA_VERSION;
    }

    /** A file of a format before {@value #SCHEMA_VERSION}, which this version does not read. */
    static VaultStorageException olderFormat(int version) {
        return new VaultStorageException("This file has the vault format " + version + ", which this version does not"
                + " read (only format " + SCHEMA_VERSION + "); nothing was changed.");
    }

    /** The columns of every table of format 7, as {@code pragma_table_info} names them. */
    private static final Map<String, Set<String>> COLUMNS_7 = Map.of(
            "vault", Set.of("id", "token_salt", "kdf_memory_kib", "kdf_iterations", "kdf_parallelism", "keyring_record",
                    "state_record", "manifest_record", "created"),
            "slots", Set.of("id", "kind", "params", "wrapped", "meta"),
            "entries", Set.of("id", "record"),
            "secrets", Set.of("id", "record"),
            "tombstones", Set.of("id", "record"),
            "attachments", Set.of("id", "record"),
            "chunks", Set.of("id", "record"));

    /** The tables of a vault file. */
    private static final Set<String> TABLES = COLUMNS_7.keySet();

    /**
     * Checks a copy before it is used: {@code PRAGMA integrity_check} is {@code ok}, its format
     * is {@value #SCHEMA_VERSION}, and its schema has nothing but the tables of a vault and their
     * automatic primary-key indexes: no trigger, view or other table, which a crafted file could
     * use to run SQL when the vault is written. Read-only connection, schema not trusted.
     *
     * @throws VaultCorruptedException if not
     */
    void requireIntact() {
        SQLiteConfig config = new SQLiteConfig();
        config.setReadOnly(true);
        try (Connection connection = new JDBC().connect(url, config.toProperties());
             Statement statement = connection.createStatement()) {
            statement.execute("PRAGMA trusted_schema = OFF");
            requireVaultSchema(connection);
            try (ResultSet row = statement.executeQuery("PRAGMA integrity_check")) {
                if (!row.next() || !"ok".equals(row.getString(1)) || row.next()) {
                    throw new VaultCorruptedException("The integrity check of " + file + " failed", null);
                }
            }
            try (ResultSet row = statement.executeQuery("PRAGMA user_version")) {
                if (!row.next() || row.getInt(1) != SCHEMA_VERSION) {
                    throw new VaultCorruptedException("The copy " + file + " has another format", null);
                }
            }
        } catch (SQLException e) {
            throw new VaultCorruptedException("Cannot check " + file, e);
        }
    }

    /**
     * The schema has nothing but the tables of a vault and their automatic
     * primary-key indexes: no trigger, view or other table or index, which a crafted file could
     * use to run SQL when the vault is written ({@code trusted_schema = OFF} keeps functions in the
     * schema from running, not triggers). Checked on every copy, in every read of the records on
     * unlock and inside every write transaction; every table has exactly the columns of section 3.
     *
     * @throws VaultCorruptedException if not
     */
    private void requireVaultSchema(Connection connection) throws SQLException {
        Set<String> expected = TABLES;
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
            throw new VaultCorruptedException("The vault file " + file + " does not have the tables of format "
                    + SCHEMA_VERSION, null);
        }
        // exactly the columns of section 3: an extra one refuses the vault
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
                        + " does not have the columns of format " + SCHEMA_VERSION, null);
            }
            if (!primaryKey) {
                throw new VaultCorruptedException("The table " + table + " of the vault file " + file
                        + " does not have the primary key of format " + SCHEMA_VERSION, null);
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
            durable(pragmas);
        } catch (SQLException e) {
            connection.close();
            throw e;
        }
        return connection;
    }

    /**
     * Durability of every connection that may write (a transaction, or the rollback of a hot journal): {@code
     * synchronous = FULL} (SQLite's default, stated), and on macOS {@code fullfsync} and {@code checkpoint_fullfsync},
     * so that a sync reaches the disk itself and not only its cache (F_FULLFSYNC). Without them a power cut on macOS
     * can lose or reorder writes that SQLite believed durable, the journal included. Other systems ignore the two.
     */
    private static void durable(Statement pragmas) throws SQLException {
        pragmas.execute("PRAGMA synchronous = FULL");
        pragmas.execute("PRAGMA fullfsync = ON");
        pragmas.execute("PRAGMA checkpoint_fullfsync = ON");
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
            durable(pragmas);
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
                throw olderFormat(version);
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
