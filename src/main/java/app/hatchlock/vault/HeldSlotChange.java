package app.hatchlock.vault;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;

/**
 * An unlock method that another device added or removed, as the user is asked about it (concept folder-sync 5.8, steps 4
 * and 5). Whoever has the data key can write what {@link SlotInfo} says, so it is shown, never decided by.
 *
 * @param token        names this change with every byte of the slot, and the own master passphrase or recovery code that it would
 *                     replace: what the user saw is what is done
 * @param added        added there; otherwise removed there and still in this vault
 * @param from         the devices that brought it; empty if nobody knows any more
 * @param needsKeyFile an added master passphrase that needs its key file
 * @param dropsKeyFile an added master passphrase without a key file, while this vault's needs one
 * @param conflict     an added master passphrase or recovery code, while this vault has its own that no device replaced:
 *                     two devices changed it apart. The user may also keep the one of this vault
 * @param possible     whether it can be taken over. Not a slot that this version does not understand, not one that leaves
 *                     a set of slots the format forbids, and never the removal of the master passphrase, with which alone
 *                     this version unlocks
 */
public record HeldSlotChange(String token, SlotInfo slot, boolean added, List<Source> from, boolean needsKeyFile,
                      boolean dropsKeyFile, boolean conflict, boolean possible) {

    /**
     * @param label what the registry calls the device; null if it does not
     * @param at    when it made the snapshot; null if that says nothing
     */
    public record Source(String device, String label, String at) {
    }

    public HeldSlotChange {
        from = List.copyOf(from);
    }

    /** @param replaced the slots of this vault whose place it would take */
    static String token(boolean added, Slot slot, List<Slot> replaced) {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        digest.update((added ? "add" : "remove").getBytes(StandardCharsets.US_ASCII));
        digest.update((byte) slot.kind());
        for (byte[] part : List.of(slot.id(), slot.params(), slot.wrapped(), slot.meta())) {
            digest.update(ByteBuffer.allocate(4).putInt(part.length).array());
            digest.update(part);
        }
        replaced.forEach(own -> digest.update(own.id()));
        return HexFormat.of().formatHex(digest.digest());
    }
}
