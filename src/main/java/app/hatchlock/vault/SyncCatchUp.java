package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.RefusedException;
import app.hatchlock.sync.Envelope;
import app.hatchlock.sync.Epochs;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.LocalMerge;
import app.hatchlock.vault.CatchUpRefusedException.Reason;
import app.hatchlock.vault.SqliteVault.CatchUpStart;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Consumer;

/**
 * For a computer that missed a re-key: finds the snapshot of the later epoch with its master passphrase, and tells what taking
 * it over would mean (concept folder-sync 7.2 steps 2 to 5). Nobody can tell such a snapshot from one that a holder of the
 * former key made up, but for the passphrase: it must open the snapshot and must not be a former one.
 * <p>
 * The vault's monitor is not held while the folder is read and keys are derived, since both are slow.
 */
final class SyncCatchUp implements SyncJoin.Rules {

    /** Runs of Argon2id on master slots that wait for the user. */
    static final int MAX_WAITING = 3;

    private final CatchUpStart start;
    private final Secret master;
    private final KeyFile keyFile;
    private final KeyFile formerKeyFile;
    private final Runnable stillOpen;
    private boolean checked;
    private Reason refused;
    private String refusedFile;
    private final Set<String> earlier = new TreeSet<>();
    private final Set<String> doubtful = new HashSet<>();
    private final List<FormerMasters.Former> openedFormer = new ArrayList<>();
    private final boolean named;
    private boolean idInUse;

    SyncCatchUp(CatchUpStart start, boolean named, Secret master, KeyFile keyFile, KeyFile formerKeyFile, Runnable stillOpen) {
        this.stillOpen = stillOpen;
        this.start = start;
        this.named = named;
        this.master = master;
        this.keyFile = keyFile;
        this.formerKeyFile = formerKeyFile;
    }

    static CatchUpPreview preview(SqliteVault vault, String file, Secret master, KeyFile keyFile, KeyFile formerKeyFile)
            throws WrongMasterException, WrongKeyFileException {
        return preview(vault, file, master, keyFile, formerKeyFile, name -> {
        });
    }

    /**
     * @param file          the name of the file to try, or null. Needed if a {@link app.hatchlock.sync.SyncSetupException} says
     *                      {@code NAME_A_FILE} or {@code NOT_ALL_TRIED}, or for one of an epoch that the user gave up here
     * @param keyFile       the key file of the new master passphrase, or null
     * @param formerKeyFile the key file of this vault's master passphrase, if that needs another one; else null
     * @throws CatchUpRefusedException  if the file is no re-key of this vault
     * @throws WrongMasterException     if the passphrase opens none of the (at most three) unlock methods tried
     * @throws WrongKeyFileException    if they need another key file
     * @throws KeyFileRequiredException if they need one
     * @throws app.hatchlock.sync.SyncSetupException if there is nothing to open, for a reason that the user can act on
     * @throws RefusedException         if the vault is or was locked, or for want of memory
     */
    static CatchUpPreview preview(SqliteVault vault, String file, Secret master, KeyFile keyFile, KeyFile formerKeyFile,
                                  Consumer<String> beforeRead) throws WrongMasterException, WrongKeyFileException {
        return preview(vault, vault.syncToken(), file, master, keyFile, formerKeyFile, beforeRead);
    }

    /** @param token {@link SqliteVault#syncToken} when the user asked for it: a lock since then ends it */
    static CatchUpPreview preview(SqliteVault vault, long token, String file, Secret master, KeyFile keyFile, KeyFile formerKeyFile,
                                  Consumer<String> beforeRead) throws WrongMasterException, WrongKeyFileException {
        return find(vault, token, file, master, keyFile, formerKeyFile, beforeRead, vault::previewCatchUp);
    }

    /**
     * Takes the later epoch over that the user was shown. Everything is looked for and checked again.
     *
     * @param shown {@link CatchUpPreview#shown} of the preview that the user confirmed
     * @throws CatchUpRefusedException as for {@link #preview}, or if it is not that one any more; nothing has changed
     * @throws RefusedException        as for {@link #preview}, or if the two do not fit together; nothing has changed
     * @throws VaultStorageException   if it cannot be written. The message says so if the vault has been taken over all the same
     */
    static CatchUpOutcome take(SqliteVault vault, CatchUpPreview.Shown shown, Secret master, KeyFile keyFile, KeyFile formerKeyFile)
            throws WrongMasterException, WrongKeyFileException {
        return take(vault, shown, master, keyFile, formerKeyFile, name -> {
        });
    }

    static CatchUpOutcome take(SqliteVault vault, CatchUpPreview.Shown shown, Secret master, KeyFile keyFile, KeyFile formerKeyFile,
                               Consumer<String> beforeRead) throws WrongMasterException, WrongKeyFileException {
        return take(vault, vault.syncToken(), shown, master, keyFile, formerKeyFile, beforeRead);
    }

    /** @param token as for {@link #preview(SqliteVault, long, String, Secret, KeyFile, KeyFile, Consumer)} */
    static CatchUpOutcome take(SqliteVault vault, long token, CatchUpPreview.Shown shown, Secret master, KeyFile keyFile, KeyFile formerKeyFile,
                               Consumer<String> beforeRead) throws WrongMasterException, WrongKeyFileException {
        return find(vault, token, shown.file(), master, keyFile, formerKeyFile, beforeRead,
                (start, found, hints) -> vault.takeOverEpoch(start, found, hints, shown));
    }

    /**
     * Both computers re-keyed the vault, and the user keeps this one's (concept folder-sync 7.3): the other's files pause the sync no
     * more. The vault does not change, and that one can still be taken over later. Everything is looked for and checked again.
     *
     * @param shown {@link CatchUpPreview#shown} of the preview that the user decided on. A later snapshot of that epoch will do
     * @throws CatchUpRefusedException as for {@link #preview}, or if it is not that epoch any more
     * @throws RefusedException        as for {@link #preview}
     * @throws VaultStorageException   if it cannot be recorded; then nothing has changed
     */
    static void keepOwn(SqliteVault vault, CatchUpPreview.Shown shown, Secret master, KeyFile keyFile, KeyFile formerKeyFile)
            throws WrongMasterException, WrongKeyFileException {
        keepOwn(vault, vault.syncToken(), shown, master, keyFile, formerKeyFile);
    }

    /** @param token as for {@link #preview(SqliteVault, long, String, Secret, KeyFile, KeyFile, Consumer)} */
    static void keepOwn(SqliteVault vault, long token, CatchUpPreview.Shown shown, Secret master, KeyFile keyFile, KeyFile formerKeyFile)
            throws WrongMasterException, WrongKeyFileException {
        find(vault, token, shown.file(), master, keyFile, formerKeyFile, name -> {
        }, (start, found, hints) -> {
            vault.keepOwnEpoch(start, found, hints, shown);
            return null;
        });
    }

    /**
     * What the headers in the folder say of this computer. Nothing vouches for them.
     *
     * @param earlier files with changes of this computer that the vault does not hold
     * @param idInUse whether a file of an epoch that this vault never had is under this computer's present id
     * @param formerUnknown as in {@link CatchUpPreview#formerUnknown}
     */
    record Hints(List<String> earlier, boolean idInUse, boolean formerUnknown) {
    }

    private interface Then<T> {
        T run(CatchUpStart start, SyncJoin.One found, Hints hints);
    }

    private static <T> T find(SqliteVault vault, long token, String file, Secret master, KeyFile keyFile, KeyFile formerKeyFile,
                              Consumer<String> beforeRead, Then<T> then) throws WrongMasterException, WrongKeyFileException {
        CatchUpStart start = vault.startCatchUp(token);
        SyncCatchUp rules = new SyncCatchUp(start, file != null, master, keyFile, formerKeyFile, () -> vault.requireSyncToken(start.token()));
        try (SyncJoin.One found = SyncJoin.findOne(rules, start.exchange(), file, master, keyFile, start.kdf(),
                start.temporary(), beforeRead)) {
            return then.run(start, found, new Hints(List.copyOf(rules.earlier), rules.idInUse, rules.isFormerUnknown()));
        } finally {
            vault.endCatchUp(start);
        }
    }

    @Override
    public Set<String> registered() {
        return start.registered();
    }

    @Override
    public boolean counts(Envelope.Header header) {
        Long merged = start.earlier().get(header.devHex());
        if (merged != null && header.epochHex().equals(start.chain().getLast()) && header.seq() > merged) {
            earlier.add(ExchangeFolder.nameOf(header.devHex()));
        }
        boolean unknown = !start.chain().contains(header.epochHex());
        idInUse |= unknown && header.devHex().equals(start.device());
        return unknown && (named || !start.givenUp().contains(header.epochHex()));
    }

    /** Every doubt is a refusal: whoever has the former secrets chooses what the made-up snapshot asks for. */
    @Override
    public void opened(String epoch, Envelope.UnlockSlot slot) {
        if (checked) {
            requireNoneFormer(epoch, slot);
            return;
        }
        KeyFile own = keyFileFor(start.own());
        if (own == null && needsKeyFile(start.own())) {
            throw new CatchUpRefusedException(Reason.FORMER_KEY_FILE_NEEDED, null);
        }
        if (opens(start.own(), own)) {
            throw new CatchUpRefusedException(Reason.FORMER_MASTER, null);
        }
        boolean unsure = start.waiting().size() > MAX_WAITING;
        for (Envelope.UnlockSlot waits : start.waiting().subList(0, Math.min(MAX_WAITING, start.waiting().size()))) {
            SlotParams.Master params = SqliteVault.masterOf(waits);
            KeyFile its = keyFileFor(waits);
            if (params == null || params.hasKeyFile() && its == null
                    || params.kdf().memoryKiB() > KdfParameters.DEFAULT.memoryKiB()) {
                unsure = true;
            } else if (opens(waits, its)) {
                throw new CatchUpRefusedException(Reason.FORMER_MASTER, null);
            }
        }
        if (unsure) {
            throw new CatchUpRefusedException(Reason.WAITING_MASTER, null);
        }
        tryFormer();
        step(); // the last run may have taken long
        checked = true;
        requireNoneFormer(epoch, slot);
    }

    /**
     * But the very one that opened, in the epoch that it is of: one that was given up here can still be taken over. Neither alone will do:
     * anyone can copy an epoch's id onto a file with another key, and whoever has a former data key can put its slot into a new epoch.
     */
    private void requireNoneFormer(String epoch, Envelope.UnlockSlot slot) {
        if (openedFormer.stream().anyMatch(former -> !former.epoch().equals(epoch) || !SyncJoin.isSame(former.slot(), slot))) {
            throw new CatchUpRefusedException(Reason.FORMER_MASTER, null);
        }
    }

    /**
     * Each is tried once. What cannot be tried is a doubt, and no refusal: whoever has the former key could bring a slot that nobody can
     * try, and a computer that joined after a re-key never knew the former ones.
     */
    private void tryFormer() {
        int most = Math.max(KdfParameters.DEFAULT.memoryKiB(), SqliteVault.masterOf(start.own()).kdf().memoryKiB());
        for (FormerMasters.Former one : start.former()) {
            SlotParams.Master params = SqliteVault.masterOf(one.slot());
            KeyFile its = keyFileFor(one.slot());
            if (params == null || params.hasKeyFile() && its == null || params.kdf().memoryKiB() > most) {
                doubtful.add(one.epoch());
            } else if (opens(one.slot(), its)) {
                openedFormer.add(one);
            }
        }
    }

    /**
     * By what this computer knows alone: its chain, since the snapshot's says what its writer likes, and what it remembers, also of epochs that
     * it gave up.
     */
    private boolean isFormerUnknown() {
        return !start.known() || !doubtful.isEmpty() || start.former().stream().anyMatch(one -> one.own() && !one.complete())
                || !start.chain().subList(0, start.chain().size() - 1).stream().allMatch(epoch -> start.former().stream()
                        .anyMatch(one -> one.own() && one.epoch().equals(epoch)));
    }

    private static boolean needsKeyFile(Envelope.UnlockSlot slot) {
        SlotParams.Master params = SqliteVault.masterOf(slot);
        return params == null || params.hasKeyFile();
    }

    private KeyFile keyFileFor(Envelope.UnlockSlot slot) {
        return keyFileFor(slot, keyFile, formerKeyFile);
    }

    /** That of the two given ones which the slot needs; null if it needs none or another one. */
    private static KeyFile keyFileFor(Envelope.UnlockSlot slot, KeyFile one, KeyFile other) {
        SlotParams.Master params = SqliteVault.masterOf(slot);
        if (params == null || !params.hasKeyFile()) {
            return null;
        }
        return matches(one, params) ? one : matches(other, params) ? other : null;
    }

    /**
     * Whether a master passphrase opens one of these slots, as another computer will ask before it takes a re-key over. One that cannot be tried
     * counts as not opened: it may be another computer's made-up one, and must not keep anybody from a re-key.
     *
     * @param goesOn asked before each, in their order: whether there is time for one more
     */
    static boolean isFormer(List<Envelope.UnlockSlot> slots, Secret master, KeyFile keyFile, KeyFile formerKeyFile, KeyDerivationFunction kdf,
                            java.util.function.BooleanSupplier goesOn) {
        return slots.stream().takeWhile(slot -> goesOn.getAsBoolean()).anyMatch(slot -> {
            SlotParams.Master params = SqliteVault.masterOf(slot);
            KeyFile its = keyFileFor(slot, keyFile, formerKeyFile);
            return params != null && (!params.hasKeyFile() || its != null)
                    && isCheap(params.kdf()) && opens(slot, its, master, kdf);
        });
    }

    private static boolean matches(KeyFile file, SlotParams.Master params) {
        return file != null && MessageDigest.isEqual(file.id(), params.keyFileId());
    }

    /** Whoever has the former key could bring slots that take long, while nobody can lock the vault. */
    private static boolean isCheap(KdfParameters kdf) {
        KdfParameters most = KdfParameters.DEFAULT;
        return kdf.memoryKiB() <= most.memoryKiB()
                && (long) kdf.memoryKiB() * kdf.iterations() <= (long) most.memoryKiB() * most.iterations();
    }

    private boolean opens(Envelope.UnlockSlot slot, KeyFile its) {
        step();
        return opens(slot, its, master, start.kdf());
    }

    private static boolean opens(Envelope.UnlockSlot slot, KeyFile its, Secret master, KeyDerivationFunction kdf) {
        SlotParams.Master params = SqliteVault.masterOf(slot);
        kdf.requireMemory(params.kdf());
        try (Secret kek = kdf.deriveKey(master, params.kekSalt(), params.kdf());
             Secret slotKey = SlotKeys.master(kek, its);
             Secret dataKey = SqliteVault.dataKeyOf(slotKey, slot)) {
            return dataKey != null;
        } catch (VaultCorruptedException e) {
            return true; // it opened, to something else than a key
        }
    }

    /** Judged again with all the rest of the snapshot, by the vault as it is then. */
    @Override
    public boolean isLookedFor(String file, JsonValue.Obj state) {
        if (!LocalMerge.hasSync(state)) {
            return true; // damaged, which the full check tells
        }
        Reason reason = switch (Epochs.classify(start.syncId(), start.chain(), LocalMerge.syncId(state),
                LocalMerge.epochs(state), false)) {
            case CATCH_UP, CONCURRENT -> null;
            case TOO_FAR_BEHIND -> Reason.TOO_FAR_BEHIND;
            case SAME, FORMER, OTHER_VAULT, OLD_MASTER, NOT_EXTENDING -> Reason.NOT_THIS_VAULT;
        };
        if (reason != null && (refused == null || refused == Reason.NOT_THIS_VAULT && reason == Reason.TOO_FAR_BEHIND)) {
            refused = reason;
            refusedFile = file;
        }
        return reason == null;
    }

    /**
     * After a lock no further key is derived and no further file is read. One that is being read is read to its end: while a
     * folder hangs, the keys that the passphrase opened stay in memory.
     */
    @Override
    public void step() {
        stillOpen.run();
    }

    @Override
    public boolean firstEnds() {
        return true;
    }

    @Override
    public RuntimeException refusal(boolean partly) {
        return refused == null ? null : new CatchUpRefusedException(refused, refusedFile, partly);
    }
}
