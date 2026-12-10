package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.PasswordManager;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import app.hatchlock.vault.AccountKey;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.ImportOutcome;
import app.hatchlock.vault.ReEntry;
import app.hatchlock.vault.SameMasterException;
import app.hatchlock.vault.NoKeyFileException;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.ImportItem;
import app.hatchlock.vault.KeyFileRequiredException;
import app.hatchlock.vault.VaultService;
import app.hatchlock.vault.WrongKeyFileException;
import app.hatchlock.vault.WrongMasterException;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.UUID;

/**
 * Test double for the web layer: behaves like the real vault (states, history,
 * exceptions) but keeps everything in memory and uses a fast KDF.
 */
final class InMemoryVault implements VaultService {

    private final PasswordManager manager = new PasswordManager(new FastTestKdf(), new SecureRandom());
    private final SecureRandom random = new SecureRandom();
    private final Map<UUID, Entry> entries = new LinkedHashMap<>();
    private final byte[] salt = new byte[Token.SALT_LENGTH];
    private byte[] masterBytes;
    private byte[] keyFileId;
    private Secret unlockedMaster;

    InMemoryVault() {
        random.nextBytes(salt);
    }

    @Override
    public synchronized State state() {
        if (masterBytes == null) {
            return State.UNINITIALIZED;
        }
        return unlockedMaster == null ? State.LOCKED : State.UNLOCKED;
    }

    @Override
    public KdfParameters kdfParameters() {
        return KdfParameters.MINIMUM;
    }

    @Override
    public synchronized boolean requiresKeyFile() {
        return keyFileId != null;
    }

    /** The fake recovery code a new vault gets: groups "0000A" to "0000M"; groups 2 and 5 confirm it. */
    static final String RECOVERY_CODE = "spmr1:0000A-0000B-0000C-0000D-0000E-0000F-0000G-0000H-0000J-0000K-0000M";
    private boolean offered;

    @Override
    public synchronized app.hatchlock.vault.RecoveryCodeOffer offerRecoveryCode(ReEntry reEntry) {
        if (masterBytes != null) {
            throw new IllegalArgumentException("A new recovery code replaces the current one: confirm it with your master"
                    + " passphrase.");
        }
        offered = true;
        return new app.hatchlock.vault.RecoveryCodeOffer(RECOVERY_CODE.toCharArray(), 2, 5, 1);
    }

    @Override
    public synchronized void create(Secret master, KeyFile keyFile, app.hatchlock.vault.RecoveryConfirmation confirmation) {
        if (masterBytes != null) {
            throw new IllegalStateException("exists");
        }
        if (!offered) {
            throw new app.hatchlock.vault.RecoveryCodeExpiredException();
        }
        if (confirmation instanceof app.hatchlock.vault.RecoveryConfirmation.Groups(char[] first, char[] second)
                && !(new String(first).equals("0000B") && new String(second).equals("0000E"))) {
            throw new app.hatchlock.vault.RecoveryConfirmationException(java.util.List.of(2, 5));
        }
        masterBytes = master.bytes().clone();
        keyFileId = keyFile == null ? null : keyFile.id();
        unlockedMaster = Secret.wrap(master.bytes().clone());
        unlockSerial = UNLOCKS.incrementAndGet();
    }

    private static final java.util.concurrent.atomic.AtomicLong UNLOCKS = new java.util.concurrent.atomic.AtomicLong();
    private long unlockSerial;
    private boolean browserAccess = true;

    @Override
    public synchronized long unlockSerial() {
        return unlockedMaster == null ? 0 : unlockSerial;
    }

    @Override
    public synchronized boolean browserAccess() {
        requireUnlocked();
        return browserAccess;
    }

    @Override
    public synchronized void setBrowserAccess(boolean enabled) {
        requireUnlocked();
        browserAccess = enabled;
    }

    @Override
    public synchronized void unlockVault(Secret master, KeyFile keyFile) throws WrongMasterException, WrongKeyFileException {
        if (keyFileId != null) {
            if (keyFile == null) {
                throw new KeyFileRequiredException();
            }
            if (!Arrays.equals(keyFileId, keyFile.id())) {
                throw new WrongKeyFileException();
            }
        }
        if (!Arrays.equals(masterBytes, master.bytes())) {
            throw new WrongMasterException();
        }
        unlockedMaster = Secret.wrap(master.bytes().clone());
        unlockSerial = UNLOCKS.incrementAndGet();
    }

    @Override
    public synchronized void setMaster(ReEntry reEntry, Secret newMaster, KeyFile newKeyFile)
            throws WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        ReEntry.Master entry = (ReEntry.Master) reEntry;
        boolean sameKeyFile = keyFileId == null ? newKeyFile == null
                : newKeyFile != null && Arrays.equals(keyFileId, newKeyFile.id());
        if (Arrays.equals(entry.passphrase().bytes(), newMaster.bytes()) && sameKeyFile) {
            throw new SameMasterException();
        }
        verifyReEntry(reEntry);
        masterBytes = newMaster.bytes().clone();
        keyFileId = newKeyFile == null ? null : newKeyFile.id();
    }

    @Override
    public synchronized void verifyReEntry(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        ReEntry.Master entry = (ReEntry.Master) reEntry;
        if (keyFileId != null) {
            if (entry.keyFile() == null) {
                throw new KeyFileRequiredException();
            }
            if (!Arrays.equals(keyFileId, entry.keyFile().id())) {
                throw new WrongKeyFileException();
            }
        }
        requireMaster(entry.passphrase());
    }

    private void requireMaster(Secret master) throws WrongMasterException {
        if (!Arrays.equals(masterBytes, master.bytes())) {
            throw new WrongMasterException();
        }
    }

    @Override
    public synchronized void lockVault() {
        if (unlockedMaster != null) {
            unlockedMaster.close();
            unlockedMaster = null;
        }
    }

    @Override
    public synchronized List<Entry> entries() {
        requireUnlocked();
        return entries.values().stream()
                .sorted(Comparator.comparing((Entry e) -> e.draft().site().toLowerCase()).thenComparing(e -> e.draft().username()))
                .toList();
    }

    @Override
    public synchronized Entry add(EntryDraft draft, PasswordPolicy policy) {
        return importToken(draft, newToken(policy));
    }

    @Override
    public synchronized Entry importToken(EntryDraft draft, Token token) {
        requireUnlocked();
        Instant now = Instant.now();
        Entry entry = new Entry(UUID.randomUUID(), draft, token, List.of(), now, now);
        entries.put(entry.id(), entry);
        return entry;
    }

    @Override
    public synchronized Entry update(UUID id, EntryDraft draft) {
        Entry old = find(id);
        Entry entry = new Entry(id, draft, old.token(), old.history(), old.created(), Instant.now());
        entries.put(id, entry);
        return entry;
    }

    @Override
    public synchronized Entry rotate(UUID id, PasswordPolicy policy) {
        Entry old = find(id);
        List<Entry.Previous> history = new ArrayList<>();
        history.add(Entry.Previous.of(old.token()));
        history.addAll(old.history());
        Entry entry = new Entry(id, old.draft(), newToken(policy),
                history.subList(0, Math.min(Entry.MAX_HISTORY, history.size())), old.created(), Instant.now());
        entries.put(id, entry);
        return entry;
    }

    @Override
    public synchronized void delete(UUID id) {
        find(id);
        entries.remove(id);
    }

    @Override
    public synchronized Password password(UUID id) {
        return manager.derive(unlockedMaster, find(id).token());
    }

    @Override
    public synchronized Password previousPassword(UUID id, int index) {
        List<Entry.Previous> history = find(id).history();
        if (index >= history.size()) {
            throw new IndexOutOfBoundsException("no such previous password"); // like SqliteVault
        }
        return manager.derive(unlockedMaster, history.get(index).token());
    }

    // not used by the web layer yet

    @Override
    public synchronized List<Entry> duplicatesOf(String site, String username) {
        requireUnlocked();
        AccountKey account = AccountKey.of(site, username);
        return entries.values().stream().filter(e -> AccountKey.of(e.draft()).equals(account)).toList();
    }

    @Override
    public Entry addStored(EntryDraft draft, char[] password) {
        throw new UnsupportedOperationException();
    }

    @Override
    public ImportOutcome importAll(List<ImportItem> items, DuplicateMode mode) {
        throw new UnsupportedOperationException();
    }

    @Override
    public Entry importToken(EntryDraft draft, Token token, ReEntry.Master master) {
        return importToken(draft, token);
    }

    @Override
    public Entry setStoredPassword(UUID id, char[] password) {
        throw new UnsupportedOperationException();
    }

    private Token newToken(PasswordPolicy policy) {
        byte[] seed = new byte[Token.SEED_LENGTH];
        random.nextBytes(seed);
        return new Token(KdfParameters.MINIMUM, salt, seed, policy);
    }

    private Entry find(UUID id) {
        requireUnlocked();
        Entry entry = entries.get(id);
        if (entry == null) {
            throw new NoSuchElementException("Entry not found");
        }
        return entry;
    }

    private void requireUnlocked() {
        if (state() != State.UNLOCKED) {
            throw new IllegalStateException("locked");
        }
    }
}
