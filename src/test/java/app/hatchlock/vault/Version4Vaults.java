package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.token.Token;
import app.hatchlock.vault.Keyring.KeyId;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * Writes a format 4 vault exactly as the first migration of formats 2 and 3 left it: the data
 * key is the old vault key {@code DK = VK = KDF(old master, salt)}, and the old salt is stored
 * in plain text as token salt. The key encryption key may come from another master (a master
 * change after that migration).
 */
final class Version4Vaults {

    /** A generated entry (token and previous tokens) or a stored one (password and previous stored passwords). */
    record V4Entry(UUID id, EntryDraft draft, Token token, List<Token> history, String stored, List<String> storedHistory) {
        static V4Entry generated(EntryDraft draft, Token token, List<Token> history) {
            return new V4Entry(UUID.randomUUID(), draft, token, history, null, List.of());
        }

        static V4Entry stored(EntryDraft draft, String password, List<String> previous) {
            return new V4Entry(UUID.randomUUID(), draft, null, List.of(), password, previous);
        }
    }

    private Version4Vaults() {
    }

    /**
     * @param dataKeyMaster the master of the time of the migration: DK = KDF(dataKeyMaster, salt)
     * @param kekMaster     the current master, which wraps DK
     * @return DK (the caller closes it)
     */
    static Secret write(Path file, KeyDerivationFunction kdf, Secret dataKeyMaster, Secret kekMaster, KeyFile keyFile,
                        byte[] salt, KdfParameters parameters, List<V4Entry> entries, SecureRandom random) throws Exception {
        return write(file, kdf, dataKeyMaster, kekMaster, keyFile, salt, parameters, entries, 0, random);
    }

    /** @param staleKeys keys in the keyring that no token needs (any more) */
    static Secret write(Path file, KeyDerivationFunction kdf, Secret dataKeyMaster, Secret kekMaster, KeyFile keyFile,
                        byte[] salt, KdfParameters parameters, List<V4Entry> entries, int staleKeys, SecureRandom random)
            throws Exception {
        return write(file, 4, kdf, kdf.deriveKey(dataKeyMaster, salt, parameters), dataKeyMaster, kekMaster, keyFile, salt,
                parameters, entries, staleKeys, random);
    }

    /**
     * A format 5 vault as versions 1.0 to 1.5 wrote it: a random data key, the master's key
     * encryption key wrapping it, imported tokens' keys in the keyring.
     *
     * @param salt the token salt (tokens of the vault's own carry it)
     * @return DK (the caller closes it)
     */
    static Secret writeFormat5(Path file, KeyDerivationFunction kdf, Secret master, KeyFile keyFile, byte[] salt,
                               KdfParameters parameters, List<V4Entry> entries, SecureRandom random) throws Exception {
        byte[] dataKey = new byte[SqliteVault.DATA_KEY_LENGTH];
        random.nextBytes(dataKey);
        return write(file, 5, kdf, Secret.wrap(dataKey), master, master, keyFile, salt, parameters, entries, 0, random);
    }

    private static Secret write(Path file, int version, KeyDerivationFunction kdf, Secret dataKey, Secret dataKeyMaster,
                                Secret kekMaster, KeyFile keyFile, byte[] salt, KdfParameters parameters,
                                List<V4Entry> entries, int staleKeys, SecureRandom random) throws Exception {
        byte[] kekSalt = new byte[Token.SALT_LENGTH];
        random.nextBytes(kekSalt);
        try (Secret kek = kdf.deriveKey(kekMaster, kekSalt, parameters);
             Secret uk = keyFile == null ? Secret.wrap(kek.bytes().clone()) : keyFile.unlockKey(kek);
             Secret rk = SqliteVault.recordKeyOf(dataKey)) {
            byte[] wrapped = RecordCipher.seal(uk, SqliteVault.DATA_KEY_AAD, dataKey.bytes(), random);
            VaultRepository.Metadata metadata = VaultRepository.Metadata.format5(kekSalt, parameters, wrapped, salt,
                    keyFile == null ? null : keyFile.id(), Instant.now());

            byte[] keys = new byte[0];
            Map<KeyId, Boolean> foreign = new LinkedHashMap<>();
            VaultRepository.Write write = new VaultRepository.Write();
            for (V4Entry entry : entries) {
                List<Token> tokens = new ArrayList<>(entry.history());
                if (entry.token() != null) {
                    tokens.add(entry.token());
                }
                for (Token token : tokens) {
                    KeyId id = KeyId.of(token);
                    boolean own = id.equals(KeyId.of(salt, parameters));
                    if (!own && foreign.putIfAbsent(id, true) == null) {
                        try (Secret key = kdf.deriveKey(dataKeyMaster, token.salt(), token.kdf())) {
                            keys = Keyring.append(keys, id, key);
                        }
                    }
                }
                write.insertedEntries.put(entry.id().toString(), RecordCipher.seal(rk,
                        entry.id().toString().getBytes(US_ASCII), EntryCodec.encode(stored(entry, rk, write, random)), random));
            }
            for (int i = 0; i < staleKeys; i++) {
                byte[] staleSalt = new byte[Token.SALT_LENGTH];
                random.nextBytes(staleSalt);
                try (Secret key = kdf.deriveKey(dataKeyMaster, staleSalt, KdfParameters.MINIMUM)) {
                    keys = Keyring.append(keys, KeyId.of(staleSalt, KdfParameters.MINIMUM), key);
                }
            }
            write.keyring = Keyring.seal(rk, keys, random);
            Manifest manifest = Manifest.of(7, metadata.headerDigest(), write.keyring, write.insertedEntries,
                    write.insertedSecrets);
            write.manifest = RecordCipher.seal(rk, Manifest.AAD, manifest.encode(), random);

            Format5Files.write(file, version, metadata, write.keyring, write.insertedEntries, write.insertedSecrets,
                    write.manifest);
        }
        return dataKey;
    }

    /** The internal entry, with its secrets sealed into {@code write}. */
    private static StoredEntry stored(V4Entry entry, Secret rk, VaultRepository.Write write, SecureRandom random) {
        Instant now = Instant.now();
        if (entry.stored() == null) {
            List<Entry.Previous> history = entry.history().stream().map(Entry.Previous::of).toList();
            return StoredEntry.generated(new Entry(entry.id(), entry.draft(), entry.token(), history, now, now));
        }
        UUID secret = seal(entry.id(), entry.stored(), rk, write, random);
        List<UUID> previous = new ArrayList<>();
        for (String password : entry.storedHistory()) {
            previous.add(seal(entry.id(), password, rk, write, random));
        }
        List<Entry.Previous> history = Collections.nCopies(previous.size(), Entry.Previous.STORED);
        return new StoredEntry(new Entry(entry.id(), entry.draft(), null, history, now, now), secret, previous);
    }

    private static UUID seal(UUID entryId, String password, Secret rk, VaultRepository.Write write, SecureRandom random) {
        UUID secret = UUID.randomUUID();
        write.insertedSecrets.put(secret.toString(),
                RecordCipher.seal(rk, SqliteVault.secretAad(entryId, secret), password.getBytes(UTF_8), random));
        return secret;
    }
}
