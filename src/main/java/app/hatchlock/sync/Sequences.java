package app.hatchlock.sync;

import java.util.List;

/** Sequence numbers per epoch (docs/sync-1.md, section 11). */
public final class Sequences {

    /** A jump of more than this above the recorded number is implausible. */
    public static final long PLAUSIBLE_STEP = 1L << 20;

    private Sequences() {
    }

    /** What to do with a peer's authenticated snapshot. */
    public enum PeerVerdict {
        /** merge it and record its number and ident in {@code seen} */
        MERGE,
        /** merge it, do not record it, tell the user */
        IMPLAUSIBLE,
        /** an older file: not merged, reported */
        OLDER,
        /** the recorded number with another ident: not merged, reported */
        REUSED,
        /** the file already merged: skipped */
        KNOWN
    }

    /** What a file with this device's own id is. */
    public enum OwnVerdict {
        /** a sync tool's copy of this device's last publish: deleted */
        OWN_COPY,
        /** an older copy of this device's file: ignored (deleted if it is a copy of an earlier publish), publish again */
        ROLLBACK,
        /** a file this device did not write: stop publishing, ask (identity split) */
        SPLIT,
        /** implausibly far ahead: reported, no split prompt */
        IMPLAUSIBLE
    }

    /** One publish of this device: its sequence number and ident (64 hex digits). */
    public record Publish(long seq, String ident) {
    }

    /**
     * @param seenSeq   the number recorded for the peer in this epoch, 0 if none
     * @param seenIdent the recorded ident (16 hex digits), null if none
     * @param seq       the file's number
     * @param ident     the file's ident (64 hex digits)
     */
    public static PeerVerdict classifyPeer(long seenSeq, String seenIdent, long seq, String ident) {
        if (seenSeq == 0) {
            return seq > PLAUSIBLE_STEP ? PeerVerdict.IMPLAUSIBLE : PeerVerdict.MERGE;
        }
        if (seq < seenSeq) {
            return PeerVerdict.OLDER;
        }
        if (seq == seenSeq) {
            return ident.substring(0, 16).equals(seenIdent) ? PeerVerdict.KNOWN : PeerVerdict.REUSED;
        }
        return seq - seenSeq > PLAUSIBLE_STEP ? PeerVerdict.IMPLAUSIBLE : PeerVerdict.MERGE;
    }

    /**
     * @param lastPublished this device's last published number in this epoch, 0 if none
     * @param publishes     the last (up to 16) publishes of this device in this epoch
     */
    public static OwnVerdict classifyOwn(long lastPublished, List<Publish> publishes, long seq, String ident) {
        for (Publish publish : publishes) {
            if (publish.seq() == seq && !publish.ident().equals(ident)) {
                return OwnVerdict.SPLIT;
            }
        }
        if (seq < lastPublished) {
            return OwnVerdict.ROLLBACK;
        }
        if (seq == lastPublished) {
            boolean known = publishes.stream().anyMatch(p -> p.seq() == seq && p.ident().equals(ident));
            return known ? OwnVerdict.OWN_COPY : OwnVerdict.SPLIT;
        }
        return seq - lastPublished > PLAUSIBLE_STEP ? OwnVerdict.IMPLAUSIBLE : OwnVerdict.SPLIT;
    }
}
