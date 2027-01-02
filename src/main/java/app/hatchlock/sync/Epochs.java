package app.hatchlock.sync;

import java.util.List;

/** Key epochs (docs/sync-1.md, section 13): how a device classifies a peer's epoch chain. */
public final class Epochs {

    private Epochs() {
    }

    /** What a device does with a file whose (authenticated) state names this chain. */
    public enum Verdict {
        /** the same epoch: the ordinary merge */
        SAME,
        /** a former epoch of this device: never read */
        FORMER,
        /** the peer's chain extends this device's: the catch-up may follow, after the user confirms */
        CATCH_UP,
        /** both chains extend a common element with different last elements: the user picks */
        CONCURRENT,
        /** another sync id: not this vault */
        OTHER_VAULT,
        /** a new epoch that opens with this device's current master: refused */
        OLD_MASTER,
        /** no common element and a full chain: the device missed more than 16 re-keys and joins again */
        TOO_FAR_BEHIND,
        /** no common element: not this vault's history */
        NOT_EXTENDING
    }

    /**
     * @param ownVault        this device's {@code sync.vault}
     * @param ownChain        this device's {@code sync.epoch.chain}
     * @param peerVault       the peer's {@code sync.vault}
     * @param peerChain       the peer's {@code sync.epoch.chain}
     * @param opensOwnMaster  whether the passphrase that opened the peer's master slot also opens this device's
     */
    public static Verdict classify(String ownVault, List<String> ownChain, String peerVault, List<String> peerChain,
                                   boolean opensOwnMaster) {
        if (!ownVault.equals(peerVault)) {
            return Verdict.OTHER_VAULT;
        }
        String ownLast = ownChain.getLast();
        String peerLast = peerChain.getLast();
        if (peerLast.equals(ownLast)) {
            return Verdict.SAME;
        }
        if (ownChain.contains(peerLast)) {
            return Verdict.FORMER;
        }
        if (opensOwnMaster) {
            return Verdict.OLD_MASTER;
        }
        if (peerChain.contains(ownLast)) {
            return Verdict.CATCH_UP;
        }
        for (String e : ownChain) {
            if (peerChain.contains(e)) {
                return Verdict.CONCURRENT;
            }
        }
        return peerChain.size() >= SyncState.MAX_EPOCHS ? Verdict.TOO_FAR_BEHIND : Verdict.NOT_EXTENDING;
    }

    /** The epochs of a chain that branch off: those after the last one that the other chain has as well; all if there is none. */
    public static List<String> afterCommon(List<String> chain, List<String> other) {
        int from = chain.size();
        while (from > 0 && !other.contains(chain.get(from - 1))) {
            from--;
        }
        return List.copyOf(chain.subList(from, chain.size()));
    }

    /** The chain after a re-key to {@code epoch}: appended, the oldest dropped beyond 16. */
    public static List<String> append(List<String> chain, String epoch) {
        return List.copyOf(SyncState.append(chain, epoch));
    }
}
