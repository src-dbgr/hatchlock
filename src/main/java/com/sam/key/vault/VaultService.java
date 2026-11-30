package com.sam.key.vault;

import com.sam.key.crypto.KdfParameters;
import com.sam.key.crypto.KeyFile;
import com.sam.key.crypto.Secret;
import com.sam.key.password.Password;
import com.sam.key.password.PasswordPolicy;
import com.sam.key.token.Token;

import java.util.List;
import java.util.UUID;

/**
 * The password vault: encrypted entries (site, username, notes, token) in a local
 * database, unlocked with the master passphrase.
 * <p>
 * Life cycle: {@code UNINITIALIZED --create--> UNLOCKED <--unlock/lock--> LOCKED}.
 * All entry operations require {@code UNLOCKED} and throw {@link IllegalStateException}
 * otherwise. Implementations are thread-safe.
 */
public interface VaultService {

    enum State { UNINITIALIZED, LOCKED, UNLOCKED }

    State state();

    /** Argon2id parameters of the vault ({@link KdfParameters#DEFAULT} before it is created). */
    KdfParameters kdfParameters();

    /** True if the vault records are protected with a key file (see {@link KeyFile}). */
    boolean requiresKeyFile();

    /**
     * Creates the vault and leaves it unlocked. The caller keeps ownership of {@code master}
     * and {@code keyFile} and closes them; the implementation copies what it needs.
     *
     * @param keyFile optional second factor, null for none
     * @throws IllegalStateException if the vault already exists
     */
    void create(Secret master, KeyFile keyFile);

    default void create(Secret master) {
        create(master, null);
    }

    /**
     * @param keyFile the vault's key file; ignored if the vault has none, null if not available
     * @throws KeyFileRequiredException if the vault needs a key file and none is given
     * @throws WrongKeyFileException    if the key file does not belong to this vault
     * @throws WrongMasterException     if the passphrase does not open the vault
     */
    void unlock(Secret master, KeyFile keyFile) throws WrongMasterException, WrongKeyFileException;

    default void unlock(Secret master) throws WrongMasterException {
        try {
            unlock(master, null);
        } catch (WrongKeyFileException e) {
            throw new IllegalStateException("unreachable without key file", e);
        }
    }

    /**
     * Protects the vault records with {@code keyFile}, replacing a previous key file. All
     * records are re-encrypted in one transaction; no password changes.
     */
    void enableKeyFile(KeyFile keyFile);

    /**
     * Removes the key file protection; the records are re-encrypted with the vault key alone.
     * No password changes.
     *
     * @throws IllegalStateException if the vault has no key file
     */
    void disableKeyFile();

    /** Wipes all keys and decrypted data from memory. Idempotent. */
    void lock();

    /** All entries, sorted by site (case-insensitive), then username. */
    List<Entry> entries();

    /** Creates an entry with a newly generated token (vault salt and KDF parameters). */
    Entry add(EntryDraft draft, PasswordPolicy policy);

    /** Creates an entry for an existing token, e.g. one generated with the command line tool. */
    Entry importToken(EntryDraft draft, Token token);

    /** Changes the descriptive fields; the token stays the same. */
    Entry update(UUID id, EntryDraft draft);

    /**
     * Replaces the token by a new one with the given policy. The previous token is kept in
     * {@link Entry#history()} (newest first, at most {@link Entry#MAX_HISTORY}) so the old
     * password can still be shown while it is being changed on the website.
     */
    Entry rotate(UUID id, PasswordPolicy policy);

    void delete(UUID id);

    /** Derives the current password of an entry. The caller closes the result. */
    Password password(UUID id);

    /** Derives the password of the {@code index}-th history token (0 = most recent previous). */
    Password previousPassword(UUID id, int index);
}
