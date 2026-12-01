package app.hatchlock.vault;

import com.fasterxml.jackson.databind.ObjectMapper;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;

import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * Writes vault files exactly as versions 2 and 3 of the program did (schema, check record,
 * entry JSON, manifest, key file record key), so the migration can be tested against them.
 * The format was taken from the previous {@code SqliteVault}/{@code VaultRepository}/
 * {@code Manifest}/{@code EntryCodec} and cross-checked once against files that the
 * previous version created.
 */
final class LegacyVaults {

    record LegacyEntry(UUID id, EntryDraft draft, Token token, List<Token> history) {
    }

    private LegacyVaults() {
    }

    /**
     * @param version 2 or 3 (3 adds the key file column)
     * @param keyFile only with version 3; null for none
     * @return the old vault key VK = KDF(master, salt, parameters)
     */
    static Secret write(Path file, int version, KeyDerivationFunction kdf, Secret master, KeyFile keyFile,
                        byte[] salt, KdfParameters parameters, List<LegacyEntry> entries, SecureRandom random) throws Exception {
        Secret vaultKey = kdf.deriveKey(master, salt, parameters);
        try (Secret recordKey = keyFile == null ? Secret.wrap(vaultKey.bytes().clone()) : keyFile.recordKey(vaultKey);
             Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file)) {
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
                            created TEXT NOT NULL""" + (version == 3 ? ", key_file_id BLOB)" : ")"));
                ddl.executeUpdate("CREATE TABLE entries (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
                ddl.executeUpdate("PRAGMA user_version = " + version);
            }
            Map<String, byte[]> records = new TreeMap<>();
            ObjectMapper mapper = new ObjectMapper();
            for (LegacyEntry entry : entries) {
                String now = Instant.now().toString();
                byte[] json = mapper.writeValueAsBytes(new EntryCodec.LegacyPayload(entry.draft().site(), entry.draft().url(),
                        entry.draft().username(), entry.draft().notes(), TokenCodec.encode(entry.token()),
                        entry.history().stream().map(TokenCodec::encode).toList(), now, now));
                byte[] record = RecordCipher.seal(recordKey, entry.id().toString().getBytes(US_ASCII), json, random);
                records.put(entry.id().toString(), record);
                try (PreparedStatement insert = connection.prepareStatement("INSERT INTO entries (id, record) VALUES (?, ?)")) {
                    insert.setString(1, entry.id().toString());
                    insert.setBytes(2, record);
                    insert.executeUpdate();
                }
            }
            byte[] check = RecordCipher.seal(recordKey, SqliteVault.LEGACY_CHECK_AAD, SqliteVault.LEGACY_CHECK_PLAINTEXT, random);
            byte[] manifest = RecordCipher.seal(recordKey, Manifest.AAD, legacyManifest(entries.size(), records), random);
            try (PreparedStatement insert = connection.prepareStatement(version == 3
                    ? "INSERT INTO vault VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)"
                    : "INSERT INTO vault VALUES (1, ?, ?, ?, ?, ?, ?, ?)")) {
                insert.setBytes(1, salt);
                insert.setInt(2, parameters.memoryKiB());
                insert.setInt(3, parameters.iterations());
                insert.setInt(4, parameters.parallelism());
                insert.setBytes(5, check);
                insert.setBytes(6, manifest);
                insert.setString(7, Instant.now().toString());
                if (version == 3) {
                    insert.setBytes(8, keyFile == null ? null : keyFile.id());
                }
                insert.executeUpdate();
            }
        }
        return vaultKey;
    }

    /** generation || count || SHA-512(sorted (id || SHA-512(record))) */
    private static byte[] legacyManifest(long generation, Map<String, byte[]> sortedRecords) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-512");
        for (Map.Entry<String, byte[]> record : sortedRecords.entrySet()) {
            digest.update(record.getKey().getBytes(US_ASCII));
            digest.update(MessageDigest.getInstance("SHA-512").digest(record.getValue()));
        }
        return ByteBuffer.allocate(Manifest.LEGACY_LENGTH).putLong(generation).putInt(sortedRecords.size())
                .put(digest.digest()).array();
    }
}
