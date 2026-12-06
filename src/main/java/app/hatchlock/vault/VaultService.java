package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;

import java.util.List;
import java.util.UUID;

/**
 * The password vault: encrypted entries (site, username, notes, password) in a local
 * database, unlocked with the master passphrase.
 * <p>
 * Life cycle: {@code UNINITIALIZED --create--> UNLOCKED <--unlock/lock--> LOCKED}. A file written by
 * a newer Hatchlock is {@code TOO_NEW} and stays so: it can neither be created, unlocked nor
 * changed ({@link VaultTooNewException}), and nothing is written to it.
 * All entry and key operations require {@code UNLOCKED} and throw {@link IllegalStateException}
 * otherwise. Implementations are thread-safe.
 * <p>
 * An entry is either {@link Entry.Kind#GENERATED} (its password is derived from a token:
 * {@link #add}, {@link #importToken}, {@link #rotate}) or {@link Entry.Kind#STORED} (a
 * password chosen elsewhere, kept encrypted: {@link #addStored}, {@link #importAll},
 * {@link #setStoredPassword}). Passwords leave the vault only as {@link Password}
 * ({@code char[]}), through {@link #password} and {@link #previousPassword}. The history
 * holds previous passwords of both kinds, newest first, at most {@link Entry#MAX_HISTORY}.
 * <p>
 * Methods that take a {@code char[]} password copy what they need; the caller keeps
 * ownership and wipes its array.
 */
public interface VaultService {

    /** Longest stored password, in UTF-16 characters. */
    int MAX_STORED_PASSWORD_LENGTH = 4096;

    enum State {
        UNINITIALIZED, LOCKED, UNLOCKED,
        /** The file has a newer format than this build reads ({@link #tooNewFormat()}). */
        TOO_NEW
    }

    State state();

    /** The format of the file in the state {@link State#TOO_NEW}, otherwise 0. */
    default int tooNewFormat() {
        return 0;
    }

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
     * Unlocks the vault. The master passphrase is not kept. A vault of an older format is
     * migrated in the same call (one transaction; every password stays the same), which costs
     * additional Argon2id runs once. A vault of format 4 is re-keyed in the same way, without
     * additional Argon2id runs (a new random data key; see DESIGN.md, section 9.9).
     *
     * @param keyFile the vault's key file; ignored if the vault has none, null if not available
     * @throws KeyFileRequiredException if the vault needs a key file and none is given
     * @throws WrongKeyFileException    if the key file does not belong to this vault
     * @throws WrongMasterException     if the passphrase does not open the vault
     */
    void unlockVault(Secret master, KeyFile keyFile) throws WrongMasterException, WrongKeyFileException;

    default void unlockVault(Secret master) throws WrongMasterException {
        try {
            unlockVault(master, null);
        } catch (WrongKeyFileException e) {
            throw new IllegalStateException("unreachable without key file", e);
        }
    }

    /**
     * Protects the vault with {@code keyFile}, replacing a previous key file. Only the data key
     * is wrapped anew, in one transaction; no record is re-encrypted and no password changes.
     * Someone at an unlocked, unattended vault must not change how it is opened, so the
     * current master passphrase is checked first.
     *
     * @throws WrongMasterException if {@code currentMaster} is not the vault's master passphrase
     */
    void enableKeyFile(KeyFile keyFile, Secret currentMaster) throws WrongMasterException;

    /**
     * Removes the key file protection: the data key is wrapped with the master passphrase
     * alone, in one transaction. No record is re-encrypted and no password changes.
     *
     * @throws WrongMasterException if {@code currentMaster} is not the vault's master passphrase
     * @throws NoKeyFileException   if the vault has no key file
     */
    void disableKeyFile(Secret currentMaster) throws WrongMasterException;

    /**
     * Replaces the master passphrase in one call and one transaction: the current master is
     * checked, then a new Argon2id salt, a new key encryption key from {@code newMaster} and the
     * data key wrapped anew. On any error nothing has changed. No record is re-encrypted and no
     * password changes. The key file setting stays as it is; because the key file is part of
     * the new unlock key, a vault with a key file needs it here (the vault does not keep a copy
     * of it). The caller is responsible for confirming the new master (entered twice, minimum
     * length).
     *
     * @param keyFile the key file the vault currently uses; ignored if it has none
     * @throws SameMasterException      if {@code newMaster} is the same passphrase as {@code currentMaster}
     *                                  (NFC, UTF-8); checked before anything else, before any Argon2id run
     * @throws WrongMasterException     if {@code currentMaster} is not the vault's master passphrase
     * @throws KeyFileRequiredException if the vault needs a key file and none is given
     * @throws WrongKeyFileException    if the key file does not belong to this vault
     */
    void changeMaster(Secret currentMaster, Secret newMaster, KeyFile keyFile)
            throws WrongMasterException, WrongKeyFileException;

    /** Wipes all keys and decrypted data from memory. Idempotent. */
    void lockVault();

    /** All entries, sorted by site (case-insensitive), then username. */
    List<Entry> entries();

    /** Creates an entry with a newly generated token (vault salt and KDF parameters). */
    Entry add(EntryDraft draft, PasswordPolicy policy);

    /**
     * Creates a STORED entry with a password chosen elsewhere.
     *
     * @param password 1 to {@link #MAX_STORED_PASSWORD_LENGTH} characters; the caller wipes it
     * @throws IllegalArgumentException if the password is empty, too long or not valid UTF-16
     */
    Entry addStored(EntryDraft draft, char[] password);

    /**
     * Existing entries for the same account as {@code site} and {@code username} (see
     * {@link AccountKey}: trimmed, case-insensitive), so that a client can warn before adding
     * a duplicate. The CSV import uses this rule and one more ({@link ImportDuplicates}).
     */
    List<Entry> duplicatesOf(String site, String username);

    /**
     * Creates entries for all items in one transaction: either all are stored or none
     * (an invalid item, e.g. an empty password, fails the whole batch before anything is
     * written). An entry is STORED, unless the item carries a token ({@link ImportItem#token()})
     * whose key the vault has (a token of this vault, or one with the salt and parameters of an
     * earlier import) and that derives exactly the item's password (compared in constant time):
     * then it becomes a GENERATED entry with that token, as it was before the export. The
     * password is never changed by this. Duplicates ({@link ImportDuplicates}) of entries already in the vault are skipped
     * or added according to {@code mode}, decided in the same transaction. Two equal items of
     * one batch are not duplicates of each other. The caller closes the items.
     *
     * @throws IllegalArgumentException naming the first invalid item by its 1-based position
     *                                  (and source line, if known); never containing a password
     */
    ImportOutcome importAll(List<ImportItem> items, DuplicateMode mode);

    /** {@link #importAll(List, DuplicateMode)} with {@link DuplicateMode#ADD}: every item is imported. */
    default List<Entry> importAll(List<ImportItem> items) {
        return importAll(items, DuplicateMode.ADD).imported();
    }

    /**
     * Checks the master passphrase of the unlocked vault (one Argon2id run, compared in
     * constant time), e.g. before an export. Changes nothing; the master is not kept.
     *
     * @throws WrongMasterException if it is not the vault's master passphrase
     */
    void verifyMaster(Secret master) throws WrongMasterException;

    /**
     * Creates an entry for an existing token whose key the vault already has: a token of this
     * vault, or one with the salt and parameters of an earlier import.
     *
     * @throws MasterRequiredException if the token needs a key that has to be derived from the
     *                                 master: use {@link #importToken(EntryDraft, Token, Secret)}
     */
    Entry importToken(EntryDraft draft, Token token);

    /**
     * Creates an entry for an existing token, e.g. one generated with the command line tool.
     * If the token has another salt or other Argon2id parameters than the vault's tokens, its
     * key K = Argon2id(master, salt, parameters) is derived now, after {@code master} has been
     * verified, and stored in the vault's encrypted keyring; the master is not kept. If the
     * vault already has the key, {@code master} is not used and may be null.
     *
     * @throws WrongMasterException    if {@code master} is not the vault's master passphrase
     * @throws MasterRequiredException if the key is needed and {@code master} is null
     */
    Entry importToken(EntryDraft draft, Token token, Secret master) throws WrongMasterException;

    /** Changes the descriptive fields; the token stays the same. */
    Entry update(UUID id, EntryDraft draft);

    /**
     * Replaces the password by a newly generated token with the given policy; a STORED entry
     * becomes GENERATED. The previous password (token or stored password) is kept in
     * {@link Entry#history()} (newest first, at most {@link Entry#MAX_HISTORY}) so the old
     * password can still be shown while it is being changed on the website.
     */
    Entry rotate(UUID id, PasswordPolicy policy);

    /**
     * Replaces the password of a STORED entry; the previous one goes to the history like in
     * {@link #rotate}.
     *
     * @param password 1 to {@link #MAX_STORED_PASSWORD_LENGTH} characters; the caller wipes it
     * @throws IllegalStateException    if the entry is GENERATED (use {@link #rotate})
     * @throws IllegalArgumentException if the password is empty, too long or not valid UTF-16
     */
    Entry setStoredPassword(UUID id, char[] password);

    /** Deletes the entry with all its stored passwords. */
    void delete(UUID id);

    /** The current password of an entry: derived from its token or decrypted. The caller closes it. */
    Password password(UUID id);

    /** The {@code index}-th previous password (0 = most recent previous). The caller closes it. */
    Password previousPassword(UUID id, int index);
}
