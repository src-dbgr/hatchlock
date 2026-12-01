package com.sam.key.vault;

import com.sam.key.crypto.KdfParameters;
import com.sam.key.crypto.KeyDerivationFunction;
import com.sam.key.crypto.KeyFile;
import com.sam.key.crypto.Secret;
import com.sam.key.password.Password;
import com.sam.key.password.PasswordPolicy;
import com.sam.key.token.Token;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.UUID;

/**
 * The vault the app currently has open, out of all vaults in a {@link VaultDirectory}.
 * All {@link VaultService} calls go to the current vault; {@link #open} switches.
 * <p>
 * Switching first opens (and locks the file of) the new vault, and only then locks the
 * old one, wipes its keys and releases its file - if the new vault cannot be opened,
 * nothing changes. Only the current vault's file is locked, so the command line can use
 * the other vaults at the same time. All vaults share one key derivation function, so
 * Argon2id reuses its memory blocks across vaults (important under the Epsilon GC).
 */
public final class SwitchableVault implements VaultService, AutoCloseable {

    private final VaultDirectory directory;
    private final KeyDerivationFunction kdf;
    private final SecureRandom random;

    private SqliteVault current;
    private String currentName;

    /**
     * @throws VaultLock.VaultInUseException if the initial vault is open in another instance
     */
    public SwitchableVault(VaultDirectory directory, String initialName, KeyDerivationFunction kdf, SecureRandom random) {
        this.directory = directory;
        this.kdf = kdf;
        this.random = random;
        this.current = SqliteVault.open(directory.fileOf(initialName), kdf, random);
        this.currentName = initialName;
    }

    public synchronized String currentName() {
        return currentName;
    }

    public VaultDirectory directory() {
        return directory;
    }

    /** All existing vaults, plus the current one if it has not been created yet. */
    public synchronized List<String> names() {
        List<String> names = new java.util.ArrayList<>(directory.names());
        if (!names.contains(currentName)) {
            names.add(currentName);
            names.sort(null);
        }
        return List.copyOf(names);
    }

    /**
     * Switches to an existing vault.
     *
     * @throws NoSuchElementException        if there is no such vault
     * @throws VaultLock.VaultInUseException if it is open in another instance
     */
    public synchronized void open(String name) {
        VaultDirectory.requireValidName(name);
        if (name.equals(currentName)) {
            return;
        }
        if (!directory.exists(name)) {
            throw new NoSuchElementException("There is no vault named " + name);
        }
        switchTo(name);
    }

    /**
     * Switches to a new, not yet created vault. Nothing is written until {@link #create}.
     *
     * @throws IllegalStateException         if a vault with this name exists already
     * @throws VaultLock.VaultInUseException if another instance holds this name
     */
    public synchronized void openNew(String name) {
        VaultDirectory.requireValidName(name);
        if (directory.exists(name) || name.equals(currentName)) {
            throw new VaultExistsException(name);
        }
        switchTo(name);
    }

    /**
     * Renames a vault. If it is the current one, it is locked first (its keys are wiped) and
     * stays the current vault under the new name; its file lock is held throughout, so no
     * other instance can open it in between.
     *
     * @throws java.util.NoSuchElementException if {@code from} does not exist (or is the current, not yet created vault)
     * @throws VaultExistsException             if {@code to} exists already or is the current vault
     * @throws VaultLock.VaultInUseException    if {@code from} or {@code to} is open in another instance
     */
    public synchronized void rename(String from, String to) {
        VaultDirectory.requireValidName(from);
        VaultDirectory.requireValidName(to);
        if (to.equals(currentName) && !from.equals(to)) {
            throw new VaultExistsException(to);
        }
        if (!from.equals(currentName)) {
            directory.rename(from, to);
            return;
        }
        if (!directory.exists(from)) {
            throw new NoSuchElementException("There is no vault named " + from);
        }
        if (from.equals(to)) {
            throw new IllegalArgumentException("The new name is the old name");
        }
        VaultLock fromLock = current.detachFileLock(); // locks the vault; the file stays locked
        try {
            VaultLock toLock;
            try {
                toLock = directory.renameLocked(from, to, fromLock);
            } catch (RuntimeException | Error e) {
                current = SqliteVault.adopt(directory.fileOf(from), kdf, random, fromLock);
                fromLock = null;
                throw e;
            }
            current = SqliteVault.adopt(directory.fileOf(to), kdf, random, toLock);
            currentName = to;
        } finally {
            if (fromLock != null) {
                fromLock.close();
            }
        }
    }

    /**
     * Moves a vault into {@code .trash/} (see {@link VaultDirectory#delete}).
     *
     * @return the file in the trash
     * @throws IllegalStateException         for the current vault
     * @throws VaultLock.VaultInUseException if it is open in another instance
     */
    public synchronized Path delete(String name) {
        VaultDirectory.requireValidName(name);
        if (name.equals(currentName)) {
            throw new IllegalStateException("The open vault cannot be deleted; switch to another vault first");
        }
        return directory.delete(name);
    }

    /**
     * Writes a consistent copy of a vault (also the current one, locked or unlocked) into
     * {@code targetDirectory} (see {@link VaultDirectory#backup}).
     *
     * @return the backup file
     */
    public synchronized Path backup(String name, Path targetDirectory) {
        return directory.backup(name, targetDirectory);
    }

    private void switchTo(String name) {
        SqliteVault next = SqliteVault.open(directory.fileOf(name), kdf, random); // may throw: nothing changed yet
        SqliteVault previous = current;
        current = next;
        currentName = name;
        previous.close(); // locks (wipes keys) and releases the file lock
    }

    @Override
    public synchronized void close() {
        current.close();
    }

    // ---- VaultService: delegates to the current vault ----

    @Override
    public synchronized State state() {
        return current.state();
    }

    @Override
    public synchronized KdfParameters kdfParameters() {
        return current.kdfParameters();
    }

    @Override
    public synchronized boolean requiresKeyFile() {
        return current.requiresKeyFile();
    }

    @Override
    public synchronized void create(Secret master, KeyFile keyFile) {
        current.create(master, keyFile);
    }

    @Override
    public synchronized void unlock(Secret master, KeyFile keyFile) throws WrongMasterException, WrongKeyFileException {
        current.unlock(master, keyFile);
    }

    @Override
    public synchronized void enableKeyFile(KeyFile keyFile) {
        current.enableKeyFile(keyFile);
    }

    @Override
    public synchronized void disableKeyFile() {
        current.disableKeyFile();
    }

    @Override
    public synchronized void changeMaster(Secret newMaster, KeyFile keyFile) throws WrongKeyFileException {
        current.changeMaster(newMaster, keyFile);
    }

    @Override
    public synchronized void lock() {
        current.lock();
    }

    @Override
    public synchronized List<Entry> entries() {
        return current.entries();
    }

    @Override
    public synchronized Entry add(EntryDraft draft, PasswordPolicy policy) {
        return current.add(draft, policy);
    }

    @Override
    public synchronized Entry addStored(EntryDraft draft, char[] password) {
        return current.addStored(draft, password);
    }

    @Override
    public synchronized List<Entry> importAll(List<ImportItem> items) {
        return current.importAll(items);
    }

    @Override
    public synchronized Entry importToken(EntryDraft draft, Token token) {
        return current.importToken(draft, token);
    }

    @Override
    public synchronized Entry importToken(EntryDraft draft, Token token, Secret master) throws WrongMasterException {
        return current.importToken(draft, token, master);
    }

    @Override
    public synchronized Entry update(UUID id, EntryDraft draft) {
        return current.update(id, draft);
    }

    @Override
    public synchronized Entry rotate(UUID id, PasswordPolicy policy) {
        return current.rotate(id, policy);
    }

    @Override
    public synchronized Entry setStoredPassword(UUID id, char[] password) {
        return current.setStoredPassword(id, password);
    }

    @Override
    public synchronized void delete(UUID id) {
        current.delete(id);
    }

    @Override
    public synchronized Password password(UUID id) {
        return current.password(id);
    }

    @Override
    public synchronized Password previousPassword(UUID id, int index) {
        return current.previousPassword(id, index);
    }

    /** A vault with this name exists already. */
    public static final class VaultExistsException extends RuntimeException {
        VaultExistsException(String name) {
            super("A vault named " + name + " exists already");
        }
    }
}
