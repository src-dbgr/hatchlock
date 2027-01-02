package app.hatchlock.vault;

import app.hatchlock.crypto.Secret;
import app.hatchlock.sync.Envelope;
import app.hatchlock.vault.RecordCipher.InvalidRecordException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The master slots that the vault had in its former epochs, or that waited there for the user, and those of re-keys that the user decided
 * against: whoever has the former key may
 * know their passphrases, so none of them may open what is taken for a re-key (concept folder-sync 7.2 step 3). They wrap former data
 * keys, so they are kept only sealed under the vault's present key.
 */
final class FormerMasters {

    /** One Argon2id run each. */
    static final int MAX = 6;

    /**
     * @param epoch    16 hex digits
     * @param own      whether it was the vault's, not one that waited
     * @param complete for the vault's own: whether all that waited in the epoch are here as well
     */
    record Former(String epoch, Envelope.UnlockSlot slot, boolean own, boolean complete) {
    }

    private FormerMasters() {
    }

    /**
     * With those of an epoch that ends, or that is given up. If there are too many, those that waited go first, for other computers can bring any number of
     * them; then the oldest.
     *
     * @param complete whether {@code waiting} is all that waited
     */
    static List<Former> and(List<Former> before, String epoch, Envelope.UnlockSlot own, List<Envelope.UnlockSlot> waiting,
                            boolean complete) {
        List<Former> next = new ArrayList<>(before);
        List<Envelope.UnlockSlot> now = new ArrayList<>(waiting);
        now.add(own);
        next.removeIf(one -> one.epoch().equals(epoch) && now.stream().anyMatch(slot -> SyncJoin.isSame(slot, one.slot())));
        // from when this vault was in the epoch before, or kept its own beside it: the passphrase was changed there since
        next.replaceAll(one -> one.epoch().equals(epoch) ? new Former(epoch, one.slot(), false, false) : one);
        next.add(new Former(epoch, own, true, complete));
        waiting.forEach(slot -> next.add(new Former(epoch, slot, false, false)));
        while (next.size() > MAX) {
            Former gone = next.stream().filter(one -> !one.own()).findFirst().orElse(next.getFirst());
            next.remove(gone);
            next.replaceAll(one -> one.own() && one.epoch().equals(gone.epoch()) ? new Former(one.epoch(), one.slot(), true, false) : one);
        }
        return List.copyOf(next);
    }

    /** The first that was sealed for this vault in this epoch. None if there is no such one. */
    static List<Former> openOne(List<String> sealed, Secret recordKey, String syncId, String epoch) {
        return sealed.stream().map(one -> open(one, recordKey, syncId, epoch)).filter(all -> !all.isEmpty()).findFirst()
                .orElse(List.of());
    }

    private static byte[] aad(String syncId, String epoch) {
        return ("sync-former-masters/" + syncId + "/" + epoch).getBytes(US_ASCII);
    }

    /**
     * @param epoch the vault's present one
     * @return hex
     */
    static String seal(List<Former> all, Secret recordKey, String syncId, String epoch, SecureRandom random) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(2048);
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.writeByte(all.size());
            for (Former one : all) {
                out.writeUTF(one.epoch());
                out.writeBoolean(one.own());
                out.writeBoolean(one.complete());
                out.write(one.slot().id());
                out.writeByte(one.slot().kind());
                out.writeShort(one.slot().params().length);
                out.write(one.slot().params());
                out.writeShort(one.slot().wrapped().length);
                out.write(one.slot().wrapped());
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        return HexFormat.of().formatHex(RecordCipher.seal(recordKey, aad(syncId, epoch), bytes.toByteArray(), random));
    }

    private static List<Former> open(String sealed, Secret recordKey, String syncId, String epoch) {
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(
                    RecordCipher.open(recordKey, aad(syncId, epoch), HexFormat.of().parseHex(sealed))));
            List<Former> all = new ArrayList<>();
            for (int n = in.readUnsignedByte(); n > 0; n--) {
                String its = in.readUTF();
                boolean own = in.readBoolean();
                boolean complete = in.readBoolean();
                byte[] id = in.readNBytes(Slot.ID_LENGTH);
                int kind = in.readUnsignedByte();
                byte[] params = in.readNBytes(in.readUnsignedShort());
                all.add(new Former(its, new Envelope.UnlockSlot(id, kind, params, in.readNBytes(in.readUnsignedShort())), own, complete));
            }
            return List.copyOf(all);
        } catch (InvalidRecordException | IOException | IllegalArgumentException e) {
            return List.of();
        }
    }
}
