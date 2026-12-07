package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Writes vaults of format 6 exactly as Hatchlock 2.0 did (docs/vault-format-6.md), now that this
 * version writes format 7 only: for the tests of the update from 6. The master slot (no key file,
 * no recovery slot, so the state says the recovery code is due), an empty keyring, the state record
 * as given and the entries as given (format 6 JSON), with their secret records.
 */
final class Format6Vaults {

    /** The vault's own token parameters (and the master slot's). */
    static final KdfParameters KDF = KdfParameters.DEFAULT;

    /** What goes into the file. */
    static final class Builder {
        final byte[] tokenSalt = new byte[Token.SALT_LENGTH];
        final Map<String, byte[]> entryJson = new LinkedHashMap<>();
        /** secret id → (entry id, plaintext) */
        final Map<String, String[]> secrets = new LinkedHashMap<>();
        final List<Slot> extraSlots = new ArrayList<>();
        String state = "{\"recoveryCode\":{\"requiredSince\":\"2026-12-01T10:00:00Z\"}}";
        /** a recovery slot for this code (the caller then sets a state without the recovery code due); null: none */
        RecoveryCode recovery;
        long generation = 3;
        private final SecureRandom random;

        Builder(SecureRandom random) {
            this.random = random;
            random.nextBytes(tokenSalt);
        }

        /** A token of the vault's own. */
        Token ownToken() {
            byte[] seed = new byte[Token.SEED_LENGTH];
            random.nextBytes(seed);
            return new Token(KDF, tokenSalt, seed, PasswordPolicy.DEFAULT);
        }

        /** An entry with this format 6 JSON; returns its id. */
        UUID entry(String json) {
            UUID id = UUID.randomUUID();
            entryJson.put(id.toString(), json.getBytes(UTF_8));
            return id;
        }

        /** A secret record of {@code entry}; returns its id. */
        UUID secret(UUID entry, String value) {
            UUID id = UUID.randomUUID();
            secrets.put(id.toString(), new String[] {entry.toString(), value});
            return id;
        }
    }

    private Format6Vaults() {
    }

    /** The format 6 JSON of an entry (F6 §8), as 2.0 wrote it. */
    static String json(String site, String url, String username, String notes, String token, UUID secret,
                       List<String[]> history, Instant created, Instant updated) {
        StringBuilder out = new StringBuilder("{\"site\":").append(quote(site)).append(",\"url\":").append(quote(url))
                .append(",\"username\":").append(quote(username)).append(",\"notes\":").append(quote(notes))
                .append(",\"token\":").append(token == null ? "null" : quote(token))
                .append(",\"secret\":").append(secret == null ? "null" : quote(secret.toString())).append(",\"history\":[");
        for (int i = 0; i < history.size(); i++) {
            String[] ref = history.get(i);
            out.append(i == 0 ? "" : ",").append("{\"token\":").append(ref[0] == null ? "null" : quote(ref[0]))
                    .append(",\"secret\":").append(ref[1] == null ? "null" : quote(ref[1])).append('}');
        }
        return out.append("],\"created\":").append(quote(created.toString())).append(",\"updated\":")
                .append(quote(updated.toString())).append('}').toString();
    }

    private static String quote(String text) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        JsonValue.writeString(text, out);
        return out.toString(UTF_8);
    }

    /** Writes the vault; the master is {@code master} without key file. */
    static void write(Path file, KeyDerivationFunction kdf, String master, Builder content, SecureRandom random)
            throws Exception {
        Files.createDirectories(file.toAbsolutePath().getParent());
        byte[] dataKey = new byte[SqliteVault.DATA_KEY_LENGTH];
        random.nextBytes(dataKey);
        byte[] kekSalt = new byte[Token.SALT_LENGTH];
        random.nextBytes(kekSalt);
        try (Secret dk = Secret.wrap(dataKey); Secret rk = SqliteVault.recordKeyOf(dk);
             Secret passphrase = Secret.fromPassphrase(master.toCharArray());
             Secret kek = kdf.deriveKey(passphrase, kekSalt, KDF); Secret sk = SlotKeys.master(kek, null)) {
            byte[] id = new byte[Slot.ID_LENGTH];
            random.nextBytes(id);
            byte[] params = new SlotParams.Master(kekSalt, KDF, null).encode();
            List<Slot> slots = new ArrayList<>();
            slots.add(new Slot(id, SlotKind.MASTER.code(), params, RecordCipher.seal(sk, Slot.aad(SlotKind.MASTER, id, params),
                    dk.bytes(), random), RecordCipher.seal(rk, Slot.metaAad(id),
                    new SlotMeta("", Instant.parse("2026-12-01T10:00:00Z"), null).encode(), random)));
            if (content.recovery != null) {
                byte[] recoveryId = new byte[Slot.ID_LENGTH];
                random.nextBytes(recoveryId);
                byte[] salt = new byte[Token.SALT_LENGTH];
                random.nextBytes(salt);
                SlotParams.Recovery recoveryParams = new SlotParams.Recovery(salt, KDF, 1);
                byte[] encoded = recoveryParams.encode();
                try (Secret recoveryKey = SlotKeys.recovery(kdf, content.recovery.secret(), recoveryParams)) {
                    slots.add(new Slot(recoveryId, SlotKind.RECOVERY.code(), encoded, RecordCipher.seal(recoveryKey,
                            Slot.aad(SlotKind.RECOVERY, recoveryId, encoded), dk.bytes(), random), RecordCipher.seal(rk,
                            Slot.metaAad(recoveryId), new SlotMeta("", Instant.parse("2026-12-01T10:00:00Z"), null).encode(),
                            random)));
                }
            }
            for (Slot extra : content.extraSlots) {
                slots.add(new Slot(extra.id(), extra.kind(), extra.params(), extra.wrapped(),
                        RecordCipher.seal(rk, Slot.metaAad(extra.id()), "{\"label\":\"later\"}".getBytes(UTF_8), random)));
            }
            byte[] keyring = Keyring.seal(rk, new byte[0], random);
            byte[] state = RecordCipher.seal(rk, VaultState.AAD, content.state.getBytes(UTF_8), random);
            Map<String, byte[]> entries = new LinkedHashMap<>();
            content.entryJson.forEach((entryId, json) -> entries.put(entryId,
                    RecordCipher.seal(rk, entryId.getBytes(US_ASCII), json, random)));
            Map<String, byte[]> secrets = new LinkedHashMap<>();
            content.secrets.forEach((secretId, value) -> secrets.put(secretId, RecordCipher.seal(rk,
                    (value[0] + "/secret/" + secretId).getBytes(US_ASCII), value[1].getBytes(UTF_8), random)));
            Manifest manifest = Manifest.ofSlots(content.generation, Manifest.tokenHeaderDigest(content.tokenSalt, KDF),
                    keyring, state, slots, entries, secrets);
            byte[] sealedManifest = RecordCipher.seal(rk, Manifest.AAD, manifest.encode(), random);
            try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file)) {
                try (Statement ddl = connection.createStatement()) {
                    ddl.execute("PRAGMA journal_mode = DELETE");
                    ddl.executeUpdate("""
                            CREATE TABLE vault (
                                id INTEGER PRIMARY KEY CHECK (id = 1),
                                token_salt BLOB NOT NULL,
                                kdf_memory_kib INTEGER NOT NULL,
                                kdf_iterations INTEGER NOT NULL,
                                kdf_parallelism INTEGER NOT NULL,
                                keyring_record BLOB NOT NULL,
                                state_record BLOB NOT NULL,
                                manifest_record BLOB NOT NULL,
                                created TEXT NOT NULL)""");
                    ddl.executeUpdate("""
                            CREATE TABLE slots (
                                id BLOB PRIMARY KEY,
                                kind INTEGER NOT NULL,
                                params BLOB NOT NULL,
                                wrapped BLOB NOT NULL,
                                meta BLOB NOT NULL)""");
                    ddl.executeUpdate("CREATE TABLE entries (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
                    ddl.executeUpdate("CREATE TABLE secrets (id TEXT PRIMARY KEY, record BLOB NOT NULL)");
                }
                try (PreparedStatement insert = connection.prepareStatement(
                        "INSERT INTO vault VALUES (1, ?, ?, ?, ?, ?, ?, ?, '2026-12-01T10:00:00Z')")) {
                    insert.setBytes(1, content.tokenSalt);
                    insert.setInt(2, KDF.memoryKiB());
                    insert.setInt(3, KDF.iterations());
                    insert.setInt(4, KDF.parallelism());
                    insert.setBytes(5, keyring);
                    insert.setBytes(6, state);
                    insert.setBytes(7, sealedManifest);
                    insert.executeUpdate();
                }
                for (Slot slot : slots) {
                    try (PreparedStatement insert = connection.prepareStatement("INSERT INTO slots VALUES (?, ?, ?, ?, ?)")) {
                        insert.setBytes(1, slot.id());
                        insert.setInt(2, slot.kind());
                        insert.setBytes(3, slot.params());
                        insert.setBytes(4, slot.wrapped());
                        insert.setBytes(5, slot.meta());
                        insert.executeUpdate();
                    }
                }
                for (Map<String, byte[]> table : List.of(entries, secrets)) {
                    String name = table == entries ? "entries" : "secrets";
                    for (Map.Entry<String, byte[]> row : table.entrySet()) {
                        try (PreparedStatement insert = connection.prepareStatement(
                                "INSERT INTO " + name + " (id, record) VALUES (?, ?)")) {
                            insert.setString(1, row.getKey());
                            insert.setBytes(2, row.getValue());
                            insert.executeUpdate();
                        }
                    }
                }
                try (Statement pragma = connection.createStatement()) {
                    pragma.executeUpdate("PRAGMA user_version = 6");
                }
            }
        }
    }
}
