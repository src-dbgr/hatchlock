package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;

import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * The password vault: encrypted entries (site, username, notes, password) in a local
 * database, unlocked with the master passphrase or a passkey (the slots of vault format 7).
 * <p>
 * A vault can be open <b>read-only</b> ({@link #readOnly()}): a copy under {@code backups/} or
 * {@code .trash/}, a read-only medium, or a slot only a newer version understands. Then every writing operation throws
 * {@link VaultReadOnlyException}, and nothing is written to the file.
 * <p>
 * Life cycle: {@code UNINITIALIZED --create--> UNLOCKED <--unlock/lock--> LOCKED}, and
 * {@code LOCKED --startRecovery--> RECOVERING --finishRecovery--> UNLOCKED} (or {@code --lock--> LOCKED}:
 * abandoned, nothing changed). A file written by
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
        TOO_NEW,
        /**
         * The recovery code opened the vault into the restricted recover flow (concept 5.2): every
         * operation is refused except {@link #finishRecovery} and {@link #lockVault} (which abandons it).
         */
        RECOVERING
    }

    State state();

    /** The format of the file in the state {@link State#TOO_NEW}, otherwise 0. */
    default int tooNewFormat() {
        return 0;
    }

    /** The format of the file ({@code PRAGMA user_version}, 7), 0 before it is created or if it is too new. */
    default int format() {
        return VaultFormat.CURRENT;
    }

    /**
     * Why the vault is read-only, or empty if it can be written. Reasons that depend only on the
     * file (where it lies, its format, its slots) are known before the unlock, so that a client
     * can refuse a writing action before it asks for anything.
     */
    default Optional<ReadOnly> readOnly() {
        return Optional.empty();
    }

    /** Which slots the vault has (before the unlock as read from the file, not yet verified). */
    default SlotSummary slots() {
        return state() == State.UNINITIALIZED || state() == State.TOO_NEW ? SlotSummary.NONE
                : SlotSummary.masterOnly(requiresKeyFile());
    }

    /**
     * Argon2id parameters an unlock with the master passphrase costs (those of the master slot;
     * {@link KdfParameters#DEFAULT} before the vault is created).
     */
    KdfParameters kdfParameters();

    /** True if the master slot needs a key file (see {@link KeyFile}). */
    boolean requiresKeyFile();

    /**
     * Creates the vault with a master slot and a recovery slot (concept 5.1: there is no vault
     * without a recovery code) in one transaction, and leaves it unlocked. The recovery code is the
     * one {@link #offerRecoveryCode} offered before, confirmed by the user. The caller keeps ownership
     * of {@code master} and {@code keyFile} and closes them; the implementation copies what it needs.
     *
     * @param keyFile      optional second factor, null for none
     * @param confirmation the two groups the user typed, or {@link RecoveryConfirmation.Printed} for
     *                     {@code hatch init --print-recovery-code} without a terminal
     * @throws IllegalStateException          if the vault already exists
     * @throws RecoveryCodeExpiredException   if no recovery code was offered (or the vault was locked since)
     * @throws RecoveryConfirmationException  if the groups do not match; the code stays offered
     */
    void create(Secret master, KeyFile keyFile, RecoveryConfirmation confirmation);

    /**
     * A new recovery code to show (concept 3.3), kept by the vault until it is committed, replaced
     * by the next offer, or discarded on {@link #lockVault}; the previous code stays valid until
     * the commit:
     * <ul>
     *   <li>before the vault exists, for {@link #create} (no re-entry);</li>
     *   <li>unlocked, for {@link #commitRecoveryCode}: a new code that replaces the current one
     *       (needs a re-entry: someone at an unattended session must not replace it).</li>
     * </ul>
     * The recovery code is never a re-entry itself.
     *
     * @param reEntry null for a new vault
     * @throws ReEntryRequiredException if a re-entry is needed and missing
     * @throws VaultReadOnlyException   if the vault is read-only
     */
    default RecoveryCodeOffer offerRecoveryCode(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        throw new UnsupportedOperationException("This vault has no recovery codes");
    }

    /**
     * Writes the recovery code offered last ({@link #offerRecoveryCode}) as the vault's recovery
     * slot, in one transaction that also removes the previous one: from then on only the new code
     * opens this file (copies made before still open with the old one, concept 3.3).
     *
     * @throws RecoveryCodeExpiredException  if no code is offered (or the vault was locked since)
     * @throws RecoveryConfirmationException if the groups do not match; the code stays offered
     * @throws RecoveryCodeNotSavedException if the write failed: the code is discarded, the previous one stays valid
     */
    default void commitRecoveryCode(RecoveryConfirmation confirmation) {
        throw new UnsupportedOperationException("This vault has no recovery codes");
    }

    /**
     * Starts the recover flow (concept 13.5, "forgot the master passphrase"): the recovery code
     * opens the recovery slot, the vault is verified as on an unlock and enters {@link State#RECOVERING},
     * in which nothing but {@link #finishRecovery} and {@link #lockVault} is possible. Answers the new
     * recovery code that will replace this one. Nothing is written: abandoning the flow leaves the vault
     * and its recovery code as they were.
     *
     * @param code the code as typed; not modified (the caller wipes it)
     * @throws InvalidRecoveryCodeException if it is not a well-formed code (checked before any key derivation)
     * @throws WrongRecoveryCodeException   if it does not open this vault
     * @throws NoRecoveryCodeException      if the vault has no recovery code
     * @throws VaultReadOnlyException       if the vault is read-only (the flow would have to write it)
     */
    default RecoveryCodeOffer startRecovery(char[] code) throws WrongRecoveryCodeException {
        throw new NoRecoveryCodeException();
    }

    /**
     * Whether a key file may be that of a new master slot whose request does not bring the current one: on a vault with
     * a key file only its own. {@link #finishRecovery} checks it too; a client asks before it shows a new recovery code,
     * so that nobody writes one down for nothing. Compares public ids only, in any state (while locked with the file's
     * slots, not yet verified).
     *
     * @param newKeyFile null for none (removes it), which is always possible
     * @throws WrongKeyFileException if the vault has a key file and this is another one
     */
    default void requireOwnKeyFile(KeyFile newKeyFile) throws WrongKeyFileException {
    }

    /**
     * Ends the recover flow: one transaction writes a new master slot ({@code newMaster}, with
     * {@code newKeyFile} if not null) and the recovery code offered by {@link #startRecovery}, and
     * removes the old master and recovery slots; then the vault is unlocked. The data key stays the
     * same: no password changes. The caller confirms the new master (entered twice, minimum length).
     *
     * @throws RecoveryConfirmationException if the groups do not match the new code; nothing was written
     * @throws WrongKeyFileException         if the vault has a key file and {@code newKeyFile} is another one
     */
    default void finishRecovery(Secret newMaster, KeyFile newKeyFile, RecoveryConfirmation confirmation)
            throws WrongKeyFileException {
        throw new app.hatchlock.message.RefusedException(app.hatchlock.message.Code.NOT_RECOVERING,
                "The vault is not being recovered");
    }

    /** The vault's recovery code (number and date, never the code) while unlocked; empty if it has none. */
    default Optional<RecoveryCodeInfo> recoveryCode() {
        return Optional.empty();
    }

    /**
     * Unlocks the vault. The master passphrase is not kept, nor is any key derived from it: while
     * unlocked the vault holds its data key and record key only.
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
     * Unlocks the vault with a passkey (concept unlock-and-recovery 3.2): its PRF output opens the slot of its
     * credential; no Argon2id run. Afterwards the vault is unlocked exactly as with the master.
     *
     * @throws WrongPasskeyException if the output opens no slot of this credential
     */
    default void unlockWithPasskey(ReEntry.Passkey passkey) {
        throw new WrongPasskeyException();
    }

    /** The passkeys of the vault for a WebAuthn ceremony; before the unlock as read from the file, not verified. */
    default List<PasskeyCredential> passkeys() {
        return List.of();
    }

    /** Longest name of a passkey, in UTF-16 code units (like the label of a device slot). */
    int MAX_PASSKEY_LABEL = 64;

    /**
     * The first step of adding a passkey: checks the re-entry, the name and that there is room, and makes the PRF
     * salt of the new slot. Writes nothing. The offer is good for one {@link #commitPasskey} and is discarded by
     * the next offer and by a lock.
     *
     * @throws SlotPolicyException if the vault has as many passkeys as it may have
     */
    default PasskeyOffer offerPasskey(ReEntry reEntry, String label) throws WrongMasterException, WrongKeyFileException {
        throw new UnsupportedOperationException("This vault has no passkeys");
    }

    /**
     * Writes the slot of the offered passkey: the data key wrapped under the key of its PRF output, which came
     * from an assertion with the offered salt (never from the creation, concept 7.2).
     *
     * @param prfSalt    the salt the output was made for: that of the current offer, else nothing is written
     * @param transports the WebAuthn transports the browser named, kept in the encrypted meta record
     * @throws app.hatchlock.message.RefusedException {@code PASSKEY_EXPIRED} if it is not the current offer, {@code PASSKEY_EXISTS}
     *                                                if the vault has a slot of this credential
     */
    default SlotInfo commitPasskey(byte[] prfSalt, ReEntry.Passkey created, List<String> transports) {
        throw new UnsupportedOperationException("This vault has no passkeys");
    }

    /** Drops the offer with this PRF salt, if it is the current one: the user gave up adding the passkey. */
    default void cancelPasskey(byte[] prfSalt) {
    }

    /**
     * Whether a passkey still opens its slot; changes nothing. Also possible in the state
     * {@link State#RECOVERING}, where a passed test allows {@link #finishRecoveryWithoutMaster}.
     *
     * @return the slot it opened
     * @throws WrongPasskeyException if it opens none
     */
    default SlotInfo testPasskey(ReEntry.Passkey passkey) {
        throw new WrongPasskeyException();
    }

    /**
     * Removes the master slot: from then on passkeys and the recovery code open the vault. The re-entry must be a
     * passkey, so that a vault never depends on passkeys of which none works here.
     *
     * @throws SlotPolicyException if the vault has no passkey
     * @throws app.hatchlock.message.RefusedException {@code PASSKEY_PROOF_REQUIRED} for a re-entry with the master
     * @throws NoMasterException   if there is no master slot
     */
    default void removeMaster(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        throw new UnsupportedOperationException("This vault has no passkeys");
    }

    /**
     * Ends the recover flow without a master (concept 13.5): possible after {@link #testPasskey} succeeded in this
     * flow. One transaction writes the new recovery slot and removes the old one and the master slot, if any.
     *
     * @throws app.hatchlock.message.RefusedException {@code PASSKEY_PROOF_REQUIRED} without a passed test
     */
    default void finishRecoveryWithoutMaster(RecoveryConfirmation confirmation) {
        throw new UnsupportedOperationException("This vault has no passkeys");
    }

    /**
     * Writes a new master slot (concept 3.1): a new master passphrase, or the same one, with or
     * without a key file. Every change of the master or of the key file goes through here: turning
     * the key file on, replacing it or removing it needs the master typed, as the vault keeps
     * nothing derived from it. On a vault with a key file, the slot is never written without one
     * unless the caller asks for it ({@code newKeyFile} null): the caller makes the user choose.
     * One transaction replaces the old master slot; the data key stays the same, so no record is
     * re-encrypted and no password changes. The caller confirms the new master (entered twice,
     * minimum length).
     *
     * @param reEntry    proof for this sensitive operation: the current master and, if the vault has one, its
     *                   key file; or a passkey, also for a forgotten master or a vault without one
     * @param newMaster  the master passphrase of the new slot
     * @param newKeyFile the key file of the new slot; null for none (removes it from a vault that has one)
     * @throws SameMasterException      if nothing would change: the new master is the re-entry's (NFC, UTF-8)
     *                                  and the key file stays the same; checked before any Argon2id run
     * @throws WrongMasterException     if the re-entry does not open the master slot
     * @throws KeyFileRequiredException if the vault needs a key file and the re-entry has none
     * @throws WrongKeyFileException    if the re-entry's key file does not belong to this vault; or if the re-entry is
     *                                  a passkey, the vault has a key file and the new one is another (remove it first)
     * @throws NoMasterException        if the re-entry is a master and the vault has no master slot
     * @throws VaultReadOnlyException   if the vault is read-only
     */
    void setMaster(ReEntry reEntry, Secret newMaster, KeyFile newKeyFile)
            throws WrongMasterException, WrongKeyFileException;

    /**
     * Replaces the master passphrase and keeps the key file setting: {@link #setMaster} with the
     * current master (and key file) as re-entry and the same key file.
     *
     * @param keyFile the key file the vault currently uses; ignored if it has none
     */
    default void changeMaster(Secret currentMaster, Secret newMaster, KeyFile keyFile)
            throws WrongMasterException, WrongKeyFileException {
        if (state() != State.UNLOCKED) {
            throw new app.hatchlock.message.RefusedException(app.hatchlock.message.Code.VAULT_STATE, "The vault is "
                    + state().name().toLowerCase(java.util.Locale.ROOT), java.util.Map.of("state", state().name()));
        }
        // the key file stays: the same passphrase would change nothing, refused before any Argon2id run
        if (app.hatchlock.crypto.MasterPassphrase.same(currentMaster, newMaster)) {
            throw new SameMasterException();
        }
        setMaster(new ReEntry.Master(currentMaster, keyFile), newMaster, requiresKeyFile() ? keyFile : null);
    }

    /**
     * Every key slot of the unlocked vault without secrets (docs/concepts/device-slot.md, section 7): master,
     * passkeys, recovery, device slots and slots of kinds only a newer version knows, each with its label, date and,
     * for device slots, what the native app wrote about the device. Needs no re-entry: it shows no secret.
     */
    default List<SlotInfo> slotList() {
        throw new UnsupportedOperationException("This vault has no slot list");
    }

    /**
     * Removes one passkey or device slot (parameters of version 1), e.g. of a lost or stolen device, in one
     * transaction with the slot policy checked (docs/concepts/device-slot.md, sections 7 and 10). Master and recovery
     * slots have their own flows, and a slot of a newer version is never dropped: each is refused ({@code
     * SLOT_NOT_REMOVABLE}). The last passkey of a vault without a master cannot be removed, and there the re-entry
     * must be a passkey that stays ({@code PASSKEY_PROOF_REQUIRED}). The device can no longer open the vault from now
     * on; copies made before still open with it, which a re-key answers.
     *
     * @param reEntry proof for this change of the slot set (concept unlock-and-recovery 5.3)
     * @param id      the slot id, 32 hex digits
     * @return the slot that was removed
     * @throws app.hatchlock.message.RefusedException {@code SLOT_NOT_FOUND}, {@code SLOT_NOT_REMOVABLE}
     * @throws WrongMasterException   if the re-entry does not open the master slot
     * @throws VaultReadOnlyException if the vault is read-only
     */
    default SlotInfo removeSlot(ReEntry reEntry, String id) throws WrongMasterException, WrongKeyFileException {
        throw new UnsupportedOperationException("This vault has no slots to remove");
    }

    /**
     * The first step of a re-key (concept unlock-and-recovery, 9.2): checks everything a re-key needs that the user
     * gave (the re-entry, a new master that is not the current one, that passkey and device slots may be removed,
     * room in the keyring) and offers the new recovery code, which {@link #rekey} needs confirmed. The offer is bound
     * to the new master, the new key file and the consent: {@link #rekey} with other ones is refused
     * ({@code REKEY_OFFER_MISMATCH}). Writes nothing.
     *
     * @param removeOtherSlots the user agreed that the vault's passkey and device slots are removed (this version
     *                         cannot re-wrap them); needed only if it has some
     * @throws SameMasterException  if the new master is the current one (a re-key always sets a new one)
     * @throws WrongMasterException if the re-entry does not open the master slot
     */
    default RecoveryCodeOffer offerRekey(ReEntry reEntry, Secret newMaster, KeyFile newKeyFile, boolean removeOtherSlots)
            throws WrongMasterException, WrongKeyFileException {
        throw new UnsupportedOperationException("This vault cannot be re-keyed");
    }

    /**
     * Re-keys the vault in one transaction (concept unlock-and-recovery, 9.2): a new random data key and token salt;
     * the former data key goes into the keyring under the former token salt, so that every password stays readable
     * and identical; every record (entries, secrets, tombstones, attachment headers and chunks, keyring, state, slot
     * metas) is sealed anew under the new record key with the same plaintext ({@code rev} unchanged); a new master slot
     * ({@code newMaster}, with {@code newKeyFile} or none) and a new recovery slot (the code {@link #offerRekey}
     * offered, its two groups confirmed) replace every slot; the state gets the rotation list. On any failure,
     * a crash or a kill included, the file stays as it was.
     *
     * @throws SameMasterException        if the new master is the current one
     * @throws RecoveryConfirmationException if the groups do not match the offered code
     */
    default RekeyOutcome rekey(ReEntry reEntry, Secret newMaster, KeyFile newKeyFile, boolean removeOtherSlots,
                               RecoveryConfirmation confirmation) throws WrongMasterException, WrongKeyFileException {
        throw new UnsupportedOperationException("This vault cannot be re-keyed");
    }

    /**
     * How many entries are open on the rotation list of the last re-key, and since when, without building the list
     * (for the state the web app asks for after every action); empty if there is none or the vault is not unlocked.
     */
    default Optional<RotationList.Summary> rotationSummary() {
        return rotation().map(list -> new RotationList.Summary(list.since(), list.items().size()));
    }

    /** The open rotation list of the last re-key (concept 9.3); empty if there is none or the vault is not unlocked. */
    default Optional<RotationList> rotation() {
        return Optional.empty();
    }

    /**
     * Checks an entry off the rotation list ("Changed at the site"): its {@code ext} gets {@code rotationDone}
     * (docs/vault-format-7.md, 12.2), {@code rev} + 1. Nothing happens if it is not on the list.
     *
     * @throws EntryReadOnlyException if a newer Hatchlock wrote the entry
     */
    default void rotationDone(java.util.UUID id) {
        throw new UnsupportedOperationException("This vault cannot be re-keyed");
    }

    /**
     * <i>Keep this version</i> of a conflict copy (concept folder-sync 9.2): the entry it was split from becomes
     * this content, and the copy is purged.
     *
     * @return the entry that holds the kept version
     * @throws app.hatchlock.message.RefusedException {@code NOT_A_CONFLICT_COPY}
     */
    default EntryDetails keepConflictVersion(java.util.UUID id) {
        throw new UnsupportedOperationException("This vault has no conflict copies");
    }

    /** <i>Delete this version</i> of a conflict copy: it is purged at once. */
    default void deleteConflictVersion(java.util.UUID id) {
        throw new UnsupportedOperationException("This vault has no conflict copies");
    }

    /**
     * Merges a conflict copy of this vault into it (concept folder-sync 8.4); the copy is not changed. Needs the
     * vault unlocked and writable.
     *
     * @throws app.hatchlock.message.RefusedException {@link app.hatchlock.message.Code#MERGE_REFUSED}: nothing
     *                                                was written
     */
    default MergeOutcome mergeCopy(java.nio.file.Path copy) {
        throw new UnsupportedOperationException("This vault cannot merge copies");
    }

    /**
     * The forget step after a re-key (concept 9.3), once every writable entry is checked off: removes the previous
     * passwords of every entry from before the re-key (their secret records deleted, the keys of their tokens
     * dropped from the keyring with the last token that needs them) and closes the rotation list.
     *
     * @throws app.hatchlock.message.RefusedException {@code ROTATION_OPEN} while entries are open, {@code NO_ROTATION}
     *                                                without a re-key
     */
    default ForgetOutcome forgetBeforeRekey(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        throw new UnsupportedOperationException("This vault cannot be re-keyed");
    }

    /**
     * Checks a re-entry for a sensitive operation (an export): the vault re-derives the slot key,
     * opens the slot and compares its data key with the one held, in constant time. Changes
     * nothing in the file; nothing derived from it is kept. A successful re-entry opens the entries
     * with the re-prompt flag for {@link #REPROMPT_WINDOW} ({@link #repromptOpenUntil}).
     *
     * @throws WrongMasterException     if it does not open the master slot to this vault's data key
     * @throws WrongPasskeyException    if it is a passkey that opens no slot to this vault's data key
     * @throws KeyFileRequiredException if the vault needs a key file and the re-entry has none
     * @throws WrongKeyFileException    if the key file does not belong to this vault
     */
    void verifyReEntry(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException;

    /**
     * How long one re-entry opens the entries with the re-prompt flag (concept entry-model-2 4.2): on the
     * wall clock, ended by any lock, so that copying a card number and its CVV costs one Argon2id run.
     */
    java.time.Duration REPROMPT_WINDOW = java.time.Duration.ofMinutes(2);

    /**
     * Until when a re-entry ({@link #verifyReEntry}) opens the entries with the re-prompt flag; empty if
     * no re-entry since the unlock, if the window has passed, or while locked. Until then, showing, copying
     * or exporting a password (current or previous), hidden or TOTP value of such an entry, computing its one-time code, clearing the flag,
     * turning a hidden field into text and changing the kind throw {@link ReEntryRequiredException}.
     * Setting the flag needs no re-entry. The flag is a rule of the app, not encryption.
     */
    default Optional<java.time.Instant> repromptOpenUntil() {
        return Optional.empty();
    }

    /** Wipes all keys and decrypted data from memory. Idempotent. */
    void lockVault();

    /** All entries but those in the trash, sorted by site (case-insensitive), then username. */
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
     * one batch are not duplicates of each other. The attachments of the items are written in the same
     * transaction; together they must fit the room left in the vault ({@link #attachmentRoom}), or nothing is
     * imported ({@code ATTACHMENTS_FULL}). The caller closes the items.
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
     * Creates an entry for an existing token whose key the vault already has: a token of this
     * vault, or one with the salt and parameters of an earlier import.
     *
     * @throws MasterRequiredException if the token needs a key that has to be derived from the
     *                                 master: use {@link #importToken(EntryDraft, Token, ReEntry.Master)}
     */
    Entry importToken(EntryDraft draft, Token token);

    /**
     * Creates an entry for an existing token, e.g. one generated with the command line tool.
     * If the token has another salt or other Argon2id parameters than the vault's tokens, its
     * key K = Argon2id(master, salt, parameters) is derived now, after the master has opened the
     * vault's master slot (so a mistyped master cannot put a wrong key into the vault; with a key
     * file the re-entry needs it as well), and stored in the vault's encrypted keyring; the
     * master is not kept. If the vault already has the key, {@code master} is not used and may
     * be null.
     *
     * On a vault without a master slot there is nothing to compare the passphrase with: the client asks for it
     * twice.
     *
     * @throws WrongMasterException    if the master does not open the vault's master slot
     * @throws MasterRequiredException if the key is needed and {@code master} is null
     */
    Entry importToken(EntryDraft draft, Token token, ReEntry.Master master) throws WrongMasterException,
            WrongKeyFileException;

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

    /**
     * Deletes the entry for good with all its stored passwords, at once (also from the trash: <i>delete
     * for good</i>, docs/vault-format-7.md 13.2 b).
     */
    void delete(UUID id);

    /**
     * Moves an entry to the trash (docs/vault-format-7.md 13.1): it keeps everything, but is no longer
     * listed ({@link #entries()}), searched or offered as a duplicate; an interactive unlock purges it
     * 30 days later. Until then {@link #restore} brings it back.
     *
     * @throws IllegalStateException if the entry is in the trash already, or the vault has no trash
     */
    default Entry moveToTrash(UUID id) {
        throw new app.hatchlock.message.RefusedException(app.hatchlock.message.Code.NO_TRASH, "This vault has no trash");
    }

    /**
     * Takes an entry out of the trash.
     *
     * @throws IllegalStateException if the entry is not in the trash, or the vault has no trash
     */
    default Entry restore(UUID id) {
        throw new app.hatchlock.message.RefusedException(app.hatchlock.message.Code.NO_TRASH, "This vault has no trash");
    }

    /** The entries in the trash, ordered like {@link #entries()}. */
    default List<Entry> trash() {
        return List.of();
    }

    /**
     * The current password of an entry: derived from its token or decrypted. The caller closes it.
     *
     * @throws ReEntryRequiredException if the entry has the re-prompt flag and no re-entry opened it
     */
    Password password(UUID id);

    /**
     * The {@code index}-th previous password (0 = most recent previous). The caller closes it.
     *
     * @throws ReEntryRequiredException if the entry has the re-prompt flag and no re-entry opened it
     */
    Password previousPassword(UUID id, int index);

    /**
     * What an export writes of an entry beyond {@link Entry}: its kind, whether it has a password and its
     * other fields with their values (hidden values opened). The caller closes it.
     *
     * @throws ReEntryRequiredException if the entry has the re-prompt flag and a password or hidden values, and no
     *                                  re-entry opened it (an export checks a re-entry first, which opens it)
     */
    default EntryExport exportOf(UUID id) {
        return EntryExport.login();
    }

    // ---- entries of format 7: kinds and fields (docs/vault-format-7.md, sections 9 to 11) ----

    /**
     * Everything a client shows of an entry (also in the trash): kind, websites, fields with their
     * labels and card number hints, tags, flags; never a password, hidden value or TOTP key.
     *
     * @throws java.util.NoSuchElementException if there is no such entry
     */
    default EntryDetails details(UUID id) {
        throw new UnsupportedOperationException("This vault has no entry kinds");
    }

    /**
     * Creates an entry of the kind {@code note}, {@code card}, {@code identity} or {@code other}
     * with its fields, in one transaction (a login is created with its password: {@link #add},
     * {@link #addStored}). Hidden and TOTP values become secret records; the card number hint is
     * written if the vault setting allows it.
     *
     * @throws IllegalArgumentException if a rule of the format refuses it (the message says which)
     * @throws VaultReadOnlyException   if the vault is read-only
     */
    default EntryDetails createEntry(EntryContent content, List<FieldDraft> fields) {
        throw new UnsupportedOperationException("This vault has no entry kinds");
    }

    /**
     * Creates a login with a newly generated token (as {@link #add}) and everything else a login of format 7
     * holds: title (the site), username, websites (the first is the main one), notes, tags, favourite, expiry,
     * the re-prompt flag and its fields, in one transaction: if anything is refused, nothing is written. The
     * time the password was set is recorded as now.
     *
     * @param content its kind is {@code login}; the title is required
     * @param fields  the fields in their order; hidden and TOTP values are referred to, the caller wipes them
     * @throws IllegalArgumentException if a rule of the format refuses it (the message says which)
     * @throws VaultReadOnlyException   if the vault is read-only
     */
    default Entry createLogin(EntryContent content, List<FieldDraft> fields, PasswordPolicy policy) {
        throw new UnsupportedOperationException("This vault has no entry kinds");
    }

    /**
     * As {@link #createLogin}, with a password chosen elsewhere kept encrypted (a STORED login, as
     * {@link #addStored}).
     *
     * @param password 1 to {@link #MAX_STORED_PASSWORD_LENGTH} characters; the caller wipes it
     * @throws IllegalArgumentException if the password is empty, too long or not valid UTF-16, or a rule of the
     *                                  format refuses the content or a field
     */
    default Entry createStoredLogin(EntryContent content, List<FieldDraft> fields, char[] password) {
        throw new UnsupportedOperationException("This vault has no entry kinds");
    }

    /**
     * Changes kind, title, username, websites, notes, tags, favourite, expiry and the re-prompt flag of an
     * entry; its fields and passwords stay. The kind changes only among note, card, identity and other.
     *
     * @throws EntryReadOnlyException   if the entry was written by a newer version (section 12, rule 3)
     * @throws IllegalStateException    if it is in the trash
     * @throws ReEntryRequiredException if the change clears the re-prompt flag or changes the kind of an entry
     *                                  with the flag, and no re-entry opened it ({@link #repromptOpenUntil})
     */
    default EntryDetails editEntry(UUID id, EntryContent content) {
        throw new UnsupportedOperationException("This vault has no entry kinds");
    }

    /** Adds a field at the end of the entry's fields. A hidden or TOTP value becomes a new secret record. */
    default EntryDetails addField(UUID id, FieldDraft field) {
        throw new UnsupportedOperationException("This vault has no fields");
    }

    /**
     * Changes a field; its id stays. A new hidden or TOTP value is a new secret record and the old one
     * is deleted in the same transaction (secrets are immutable, section 10); a null value keeps it.
     *
     * @throws java.util.NoSuchElementException if the entry has no such field
     * @throws ReEntryRequiredException          if a hidden or TOTP field of an entry with the re-prompt flag
     *                                           becomes text or a date, and no re-entry opened it
     */
    default EntryDetails updateField(UUID id, UUID fieldId, FieldDraft field) {
        throw new UnsupportedOperationException("This vault has no fields");
    }

    /**
     * Removes a field and deletes its secret records in the same transaction; also a field of a later kind
     * (section 12, rule 4), with every secret it names.
     */
    default EntryDetails removeField(UUID id, UUID fieldId) {
        throw new UnsupportedOperationException("This vault has no fields");
    }

    /**
     * Puts the fields in the given order.
     *
     * @param order every field id of the entry, each once
     */
    default EntryDetails reorderFields(UUID id, List<UUID> order) {
        throw new UnsupportedOperationException("This vault has no fields");
    }

    /**
     * The value of a hidden field, or the stored {@code otpauth://totp/} URI of a TOTP field ("show
     * secret"), opened on request only. The caller closes it.
     *
     * @throws IllegalArgumentException if the field is neither hidden nor TOTP
     * @throws ReEntryRequiredException if the entry has the re-prompt flag and no re-entry opened it
     *                                  ({@link #repromptOpenUntil})
     */
    default Password fieldValue(UUID id, UUID fieldId) {
        throw new UnsupportedOperationException("This vault has no fields");
    }

    /** The current code of a TOTP field ({@link #oneTimeCode(UUID, UUID, java.time.Instant)} now). */
    default app.hatchlock.otp.Totp.Code oneTimeCode(UUID id, UUID fieldId) {
        return oneTimeCode(id, fieldId, java.time.Instant.now());
    }

    /**
     * The code of a TOTP field at {@code at} (RFC 6238, computed here; the key never leaves the vault).
     *
     * @throws IllegalStateException    if the stored value breaks the reader rules of 11.1: an error for
     *                                  this field only, never for the vault
     * @throws ReEntryRequiredException if the entry has the re-prompt flag and no re-entry opened it
     */
    default app.hatchlock.otp.Totp.Code oneTimeCode(UUID id, UUID fieldId, java.time.Instant at) {
        throw new UnsupportedOperationException("This vault has no fields");
    }

    /** The vault setting for the card number hint (section 16): on unless turned off. */
    default boolean cardNumberHint() {
        return true;
    }

    // ---- the browser bridge (docs/concepts/browser-extension.md; DESIGN.md 9.18) ----

    /**
     * The logins of the unlocked vault by the hosts of their websites (DESIGN.md 9.17), built once per unlock or
     * change of entries.
     *
     * @throws IllegalStateException if the vault is not unlocked
     */
    default HostIndex hostIndex() {
        throw new UnsupportedOperationException("This vault has no host index");
    }

    /**
     * A number that names the current unlock: 0 while the vault is not unlocked, and a number never used before in
     * this process at every unlock (also of another vault after a switch). The bridge compares it to end its
     * sessions and to start its per-unlock budgets again at every lock.
     */
    default long unlockSerial() {
        return 0;
    }

    /**
     * The vault setting "browser access" (section 16, {@code browserAccess}): on unless turned off. Off, the
     * bridge answers every request for this vault with {@code NO_ACCESS}.
     */
    default boolean browserAccess() {
        return true;
    }

    /**
     * Turns browser access on or off.
     *
     * @throws VaultReadOnlyException if the vault is read-only
     */
    default void setBrowserAccess(boolean enabled) {
        throw new UnsupportedOperationException("This vault has no browser access setting");
    }

    /**
     * What the bridge shows of a login: title, username, the re-prompt flag and whether it has a one-time code.
     * Never a password, a hidden value or a website.
     *
     * @throws java.util.NoSuchElementException if there is no such entry
     */
    default BridgeLogin bridgeLogin(UUID id) {
        throw new UnsupportedOperationException("This vault has no bridge");
    }

    /**
     * Whether a login keeps the most previous passwords it can ({@link Entry#MAX_HISTORY}): replacing its password
     * would drop the oldest, so the bridge asks the user in the app first.
     *
     * @throws java.util.NoSuchElementException if there is no such entry
     */
    default boolean bridgeHistoryFull(UUID id) {
        throw new UnsupportedOperationException("This vault has no bridge");
    }

    /**
     * Whether a login's password is generated from a token (the default kind) rather than stored: the bridge saves a
     * typed password only into a stored one (docs/concepts/browser-extension.md 9).
     *
     * @throws java.util.NoSuchElementException if there is no such entry
     */
    default boolean bridgeGenerated(UUID id) {
        throw new UnsupportedOperationException("This vault has no bridge");
    }

    /**
     * The current password of a login for the bridge. The bridge does not honour the app's re-prompt window
     * ({@link #repromptOpenUntil}): an entry with the re-prompt flag gives its password only if the bridge holds
     * a grant of its own for it (docs/concepts/browser-extension.md 5.4). The caller closes it.
     *
     * @param granted whether the bridge holds such a grant
     * @throws ReEntryRequiredException if the entry has the re-prompt flag and {@code granted} is false
     */
    default Password bridgePassword(UUID id, boolean granted) {
        throw new UnsupportedOperationException("This vault has no bridge");
    }

    /**
     * The code of the entry's first one-time code field at {@code at}, as digits in an owned array (never a
     * {@link String}), with the re-prompt rule of {@link #bridgePassword}. The caller closes it.
     *
     * @throws java.util.NoSuchElementException if the entry has no one-time code
     * @throws ReEntryRequiredException         if the entry has the re-prompt flag and {@code granted} is false
     */
    default Password bridgeCode(UUID id, boolean granted, java.time.Instant at) {
        throw new UnsupportedOperationException("This vault has no bridge");
    }

    /**
     * As {@link #bridgeCode}, together with the period of the field (for the bridge's {@code copy} answer: how long
     * the copied code stays valid), from one decryption of the field. The caller closes it.
     *
     * @throws java.util.NoSuchElementException if the entry has no one-time code
     * @throws ReEntryRequiredException         if the entry has the re-prompt flag and {@code granted} is false
     */
    default BridgeCode bridgeTotp(UUID id, boolean granted, java.time.Instant at) {
        throw new UnsupportedOperationException("This vault has no bridge");
    }

    /**
     * The cards or the identities of the vault outside the trash, for the browser bridge's {@code items}
     * (docs/concepts/browser-extension.md 5.7): favourites first, then by title. Display data only: title, re-prompt
     * flag, and for a card its brand and the card number hint. Never a field's value.
     *
     * @param kind  {@code card} or {@code identity}
     * @param limit the most to return: the first ones in that order (only they are built)
     */
    default java.util.List<BridgeItem> bridgeItems(String kind, int limit) {
        throw new UnsupportedOperationException("This vault has no bridge");
    }

    /**
     * One card or identity as {@link #bridgeItems} lists it.
     *
     * @throws java.util.NoSuchElementException if there is no such entry of this kind outside the trash
     */
    default BridgeItem bridgeItem(UUID id, String kind) {
        throw new UnsupportedOperationException("This vault has no bridge");
    }

    /**
     * The values of the fields with the given roles of a card or an identity, for one fill by the browser bridge:
     * the first field of each role, text and date fields as they are, hidden fields opened into owned arrays. A role
     * the entry does not have is left out. With the re-prompt rule of {@link #bridgePassword}. The caller closes it.
     *
     * @param roles   the roles asked for; the caller never asks for {@code card.pin} or {@code id.document}
     * @param granted whether the bridge holds a re-prompt grant for this entry
     * @throws java.util.NoSuchElementException if there is no such entry of this kind outside the trash
     * @throws ReEntryRequiredException         if the entry has the re-prompt flag and {@code granted} is false
     */
    default BridgeFields bridgeFields(UUID id, String kind, java.util.Set<String> roles, boolean granted) {
        throw new UnsupportedOperationException("This vault has no bridge");
    }

    /**
     * Turns the card number hint on or off and rewrites the hint of every card number in the same
     * transaction; entries for which the change is refused are skipped and named.
     */
    default CardNumberHintChange setCardNumberHint(boolean enabled) {
        throw new UnsupportedOperationException("This vault has no card number hint");
    }

    /**
     * Renames a tag, ignoring case, on every entry that has it (also in the trash), in one transaction. An entry
     * that has the new name already keeps it once. Entries for which the change is refused are skipped and named.
     *
     * @param from the tag as it is, in any case
     * @param to   the new name: one tag by the rules of the format (trimmed, NFC, 1 to 50 characters, no comma
     *             and no control character)
     * @throws IllegalArgumentException if a name breaks these rules
     * @throws VaultReadOnlyException   if the vault is read-only
     */
    default TagRename renameTag(String from, String to) {
        throw new UnsupportedOperationException("This vault has no tags");
    }

    /**
     * The password report: every login password outside the trash is opened once, rated (exact for a generated
     * one, estimated otherwise) and compared with the others through a key that exists only for this call; the
     * passwords are wiped right after, and nothing is written.
     */
    default PasswordHealth passwordHealth() {
        return passwordHealth(null);
    }

    /**
     * The password report, and each password also looked up in a downloaded Pwned Passwords file by its SHA-1
     * (DESIGN.md 9.16); {@code breaches} null for none.
     */
    default PasswordHealth passwordHealth(app.hatchlock.health.BreachList breaches) {
        throw new UnsupportedOperationException("This vault has no password report");
    }

    /**
     * The findings of the password report for one login, for the browser bridge's {@code candidates} (DESIGN.md
     * 9.18): a mask of {@link HealthFlag#bit()}s; 0 for none, and for an entry without a password, in the trash or
     * unknown. Taken from the last ready flags of this unlock, which the vault computes on its own thread after the
     * unlock and every change of entries (or takes from the user's own check): a lookup costs a map access and never
     * waits. {@link HealthFlag#BREACHED} comes only from the user's last check with a Pwned Passwords file in this
     * unlock, for passwords not changed since: never a file read here.
     */
    default int bridgeHealth(UUID id) {
        return 0;
    }

    /** Whether the bridge's flags could not be computed (no room in the unlock's budget or the heap). */
    default boolean bridgeHealthUnavailable() {
        return false;
    }

    /**
     * The bridge set this login's password (a save or a generate): it carries no flags, and is no partner of
     * another's reuse, until the user's own check in the app.
     */
    default void markBridgeWritten(UUID id) {
    }

    /** What one pass of the password report over this vault may allocate, for the heap check; 0 if unknown. */
    default long healthPassCost() {
        return 0;
    }

    // ---- attachments of format 7 (docs/vault-format-7.md, section 14) ----

    /**
     * The attachments of an entry (also in the trash), in their order: the data of their headers, never
     * their content.
     *
     * @throws java.util.NoSuchElementException if there is no such entry
     */
    default List<AttachmentInfo> attachments(UUID id) {
        return List.of();
    }

    /**
     * Adds a file to an entry, in one transaction: a header, the chunks and the reference ({@code rev + 1}).
     * The name is trimmed; the limits of the format apply: 1 MiB per file, 10 files per entry, 32 MiB per
     * vault with the trash. The caller keeps and wipes {@code content}.
     *
     * @throws IllegalArgumentException if a limit or a rule of the name refuses it (the message says which)
     * @throws HeapCheck.Refused         if the app has too little memory for the file right now
     * @throws EntryReadOnlyException    if the entry was written by a newer version (section 12, rule 3)
     * @throws IllegalStateException     if it is in the trash
     * @throws VaultReadOnlyException    if the vault is read-only
     */
    default AttachmentInfo attach(UUID id, String name, byte[] content) {
        throw new UnsupportedOperationException("This vault has no attachments");
    }

    /**
     * The bytes of attachments the vault can still take (32 MiB with the trash, less what it holds): an import
     * leaves out, and names, the attachments beyond it. 0 for a vault without attachments.
     */
    default long attachmentRoom() {
        return 0;
    }

    /**
     * The checks of {@link #attach} that need no content, for a file of at least {@code minSize} bytes: so
     * that a server can refuse an upload before it reads the body (entry missing, in the trash or read-only,
     * 10 attachments already, or no room left in the 32 MiB of the vault). The name is checked by {@link #attach}.
     *
     * @throws IllegalArgumentException as {@link #attach}
     */
    default void checkAttach(UUID id, long minSize) {
    }

    /**
     * The content of an attachment, handed out only after every chunk opened with its associated data,
     * the lengths add up to its size and the SHA-512 matches its digest (14.4). The caller wipes it.
     *
     * @throws java.util.NoSuchElementException if the entry has no such attachment
     * @throws AttachmentDamagedException        if a check fails; nothing is handed out
     * @throws HeapCheck.Refused                 if the app has too little memory for the file right now
     * @throws ReEntryRequiredException          if the entry has the re-prompt flag and no re-entry opened it
     */
    default byte[] attachment(UUID id, UUID attachmentId) {
        throw new UnsupportedOperationException("This vault has no attachments");
    }

    /**
     * {@link #attachment}, into {@code buffer} instead of a new array (an export reads every attachment of the vault
     * through one buffer of 1 MiB): its length. The bytes are handed out only after every check passed; on a failure
     * the buffer is wiped. The caller wipes the buffer.
     *
     * @throws IllegalArgumentException if the buffer is shorter than the attachment
     */
    default int attachmentInto(UUID id, UUID attachmentId, byte[] buffer) {
        byte[] content = attachment(id, attachmentId);
        try {
            if (content.length > buffer.length) {
                throw new IllegalArgumentException("The buffer is too short for the attachment");
            }
            System.arraycopy(content, 0, buffer, 0, content.length);
            return content.length;
        } finally {
            java.util.Arrays.fill(content, (byte) 0);
        }
    }

    /** Removes an attachment: its header and chunks go in the same transaction as the reference ({@code rev + 1}). */
    default void detach(UUID id, UUID attachmentId) {
        throw new UnsupportedOperationException("This vault has no attachments");
    }
}
