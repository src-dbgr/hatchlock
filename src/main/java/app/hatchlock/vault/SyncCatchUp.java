package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.RefusedException;
import app.hatchlock.sync.Envelope;
import app.hatchlock.sync.Epochs;
import app.hatchlock.sync.LocalMerge;
import app.hatchlock.vault.CatchUpRefusedException.Reason;
import app.hatchlock.vault.SqliteVault.CatchUpStart;

import java.security.MessageDigest;
import java.util.Set;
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

    private SyncCatchUp(CatchUpStart start, Secret master, KeyFile keyFile, KeyFile formerKeyFile, Runnable stillOpen) {
        this.stillOpen = stillOpen;
        this.start = start;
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
     *                      {@code NAME_A_FILE} or {@code NOT_ALL_TRIED}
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
        CatchUpStart start = vault.startCatchUp();
        try (SyncJoin.One found = SyncJoin.findOne(new SyncCatchUp(start, master, keyFile, formerKeyFile,
                        () -> vault.requireSyncToken(start.token())), start.exchange(), file, master, keyFile, start.kdf(),
                start.temporary(), beforeRead)) {
            return vault.previewCatchUp(start, found);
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
        return !start.chain().contains(header.epochHex());
    }

    /** Every doubt is a refusal: whoever has the former secrets chooses what the made-up snapshot asks for. */
    @Override
    public void opened() {
        if (checked) {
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
        for (Envelope.UnlockSlot slot : start.waiting().subList(0, Math.min(MAX_WAITING, start.waiting().size()))) {
            SlotParams.Master params = SqliteVault.masterOf(slot);
            KeyFile its = keyFileFor(slot);
            if (params == null || params.hasKeyFile() && its == null
                    || params.kdf().memoryKiB() > KdfParameters.DEFAULT.memoryKiB()) {
                unsure = true;
            } else if (opens(slot, its)) {
                throw new CatchUpRefusedException(Reason.FORMER_MASTER, null);
            }
        }
        if (unsure) {
            throw new CatchUpRefusedException(Reason.WAITING_MASTER, null);
        }
        step(); // the last run may have taken long
        checked = true;
    }

    private static boolean needsKeyFile(Envelope.UnlockSlot slot) {
        SlotParams.Master params = SqliteVault.masterOf(slot);
        return params == null || params.hasKeyFile();
    }

    /** That of the two given ones which the slot needs; null if it needs none or another one. */
    private KeyFile keyFileFor(Envelope.UnlockSlot slot) {
        SlotParams.Master params = SqliteVault.masterOf(slot);
        if (params == null || !params.hasKeyFile()) {
            return null;
        }
        return matches(keyFile, params) ? keyFile : matches(formerKeyFile, params) ? formerKeyFile : null;
    }

    private static boolean matches(KeyFile file, SlotParams.Master params) {
        return file != null && MessageDigest.isEqual(file.id(), params.keyFileId());
    }

    private boolean opens(Envelope.UnlockSlot slot, KeyFile its) {
        SlotParams.Master params = SqliteVault.masterOf(slot);
        step();
        start.kdf().requireMemory(params.kdf());
        try (Secret kek = start.kdf().deriveKey(master, params.kekSalt(), params.kdf());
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
