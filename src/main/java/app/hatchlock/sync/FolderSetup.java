package app.hatchlock.sync;

import app.hatchlock.sync.Sequences.Publish;
import app.hatchlock.vault.JsonValue;
import app.hatchlock.vault.JsonValue.Num;
import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.JsonValue.Str;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * How this device syncs a vault through a folder: a part of the local configuration (concept folder-sync 3.1, 3.3).
 * It holds no secret; the sync id, which is one, only as a hash.
 *
 * @param vault     which vault this belongs to ({@link #mark}), 32 hex digits
 * @param folder    the sync folder, an absolute path
 * @param exchange  the name of the exchange folder in it
 * @param label     this device's name for the user, as the registry may hold it
 * @param epoch     the epoch of {@code publishes}, 16 hex digits
 * @param publishes this device's last publishes, at most {@link #MAX_PUBLISHES}, their numbers increasing
 * @param retire    ids this computer used before and may have published under: to be marked as removed in the registry
 * @param waiting   the master slot that waits for the user at the unlock; null for none
 */
public record FolderSetup(String vault, String folder, String exchange, String label, String epoch,
                          List<Publish> publishes, List<String> retire, WaitingMaster waiting) {

    static final int MAX_PUBLISHES = 16;
    private static final List<String> KEYS =
            List.of("vault", "folder", "exchange", "label", "epoch", "publishes", "retire");
    private static final Pattern DEVICE = Pattern.compile("[0-9a-f]{8}");
    private static final Pattern EPOCH = Pattern.compile("[0-9a-f]{16}");
    private static final Pattern MARK = Pattern.compile("[0-9a-f]{32}");
    private static final Pattern IDENT = Pattern.compile("[0-9a-f]{64}");

    public FolderSetup {
        publishes = List.copyOf(publishes);
        retire = List.copyOf(retire);
    }

    static String mark(String syncId) {
        return HexFormat.of().formatHex(SyncHashes.sha256(("seed-perm-pw-mgr/v1/sync/local-record\0" + syncId)
                .getBytes(US_ASCII)), 0, 16);
    }

    /** The last number published in this epoch, 0 if none. */
    long lastSequence(String inEpoch) {
        return epoch.equals(inEpoch) && !publishes.isEmpty() ? publishes.getLast().seq() : 0;
    }

    FolderSetup published(String inEpoch, Publish publish) {
        List<Publish> next = new ArrayList<>(epoch.equals(inEpoch) ? publishes : List.of());
        next.add(publish);
        if (next.size() > MAX_PUBLISHES) {
            next.removeFirst();
        }
        return new FolderSetup(vault, folder, exchange, label, inEpoch, next, retire, waiting);
    }

    /** For a new device id in the place of {@code old}. */
    FolderSetup renewed(String old, LiveState live) {
        List<String> ids = new ArrayList<>(retire);
        if ((!publishes.isEmpty() || old.equals(live.publisher()) || live.devices().contains(old)) && !ids.contains(old)) {
            ids.add(old);
        }
        if (ids.size() > SyncMerge.MAX_DEVICES) { // more than a registry holds
            ids.removeFirst();
        }
        return new FolderSetup(vault, folder, exchange, label, live.epoch(), List.of(), ids, waiting);
    }

    FolderSetup waitingFor(WaitingMaster master) {
        return new FolderSetup(vault, folder, exchange, label, epoch, publishes, retire, master);
    }

    Obj toJson() {
        List<JsonValue> list = new ArrayList<>();
        for (Publish publish : publishes) {
            list.add(Json.object("seq", Num.of(publish.seq()), "ident", new Str(publish.ident())));
        }
        Obj json = Json.object("vault", new Str(vault), "folder", new Str(folder), "exchange", new Str(exchange),
                "label", new Str(label), "epoch", new Str(epoch), "publishes", new JsonValue.Arr(list),
                "retire", SyncState.strArray(retire));
        return waiting == null ? json : Json.with(json, "waiting", waiting.toJson());
    }

    /** @throws RuntimeException if it is not what {@link #toJson} makes */
    static FolderSetup of(Obj json) {
        List<Publish> publishes = new ArrayList<>();
        long last = 0;
        for (JsonValue item : ((JsonValue.Arr) json.get("publishes")).items()) {
            Obj publish = (Obj) item;
            long seq = Json.integer(publish.get("seq"));
            require(publish.members().size() == 2 && seq > last);
            publishes.add(new Publish(seq, text(IDENT, publish.get("ident"))));
            last = seq;
        }
        List<String> retire = new ArrayList<>();
        for (JsonValue item : ((JsonValue.Arr) json.get("retire")).items()) {
            retire.add(text(DEVICE, item));
        }
        WaitingMaster waiting = json.keys().contains("waiting") ? WaitingMaster.of((Obj) json.get("waiting")) : null;
        require(json.members().size() == KEYS.size() + (waiting == null ? 0 : 1) && json.keys().containsAll(KEYS)
                && publishes.size() <= MAX_PUBLISHES && retire.size() <= SyncMerge.MAX_DEVICES);
        return new FolderSetup(text(MARK, json.get("vault")), ((Str) json.get("folder")).value(),
                ((Str) json.get("exchange")).value(), ((Str) json.get("label")).value(),
                text(EPOCH, json.get("epoch")), publishes, retire, waiting);
    }

    private static String text(Pattern pattern, JsonValue value) {
        String text = ((Str) value).value();
        require(pattern.matcher(text).matches());
        return text;
    }

    private static void require(boolean valid) {
        if (!valid) {
            throw new IllegalArgumentException("not a folder setup");
        }
    }
}
