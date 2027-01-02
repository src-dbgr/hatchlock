package app.hatchlock.sync;

import app.hatchlock.sync.Sequences.Publish;
import app.hatchlock.vault.JsonValue;
import app.hatchlock.vault.JsonValue.Num;
import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.JsonValue.Str;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.SortedMap;
import java.util.TreeMap;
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
 * @param known     ids of the other devices that the user of this computer has seen; every other one is new to them
 * @param heard     the latest snapshot of each other device that this computer merged
 * @param ignored   SHA-256 of files with an unknown epoch that the user ignores, 64 hex digits each, the latest last
 * @param strangers the files of an unknown epoch that pause the sync until the user decides, one per name
 * @param givenUp   epochs of re-keys that the user decided against on this computer, the latest last: their files do not pause
 *                  the sync. Only here: in the vault, whoever has its key could end the pause that a later re-key causes
 * @param former    the master slots of the vault's former epochs, sealed under its present key, in hex; around a change of the key a
 *                  second one, sealed under the next key
 */
public record FolderSetup(String vault, String folder, String exchange, String label, String epoch,
                          List<Publish> publishes, List<String> retire, WaitingMaster waiting, List<String> known,
                          SortedMap<String, Heard> heard, List<String> ignored, List<Stranger> strangers,
                          List<String> givenUp, List<String> former) {

    /**
     * A merged snapshot of another device. Only for the user, and only as long as the vault says the same of that device.
     *
     * @param epoch the epoch of {@code seq}, 16 hex digits
     * @param at    when it was made by that device's clock, but not later than when it was merged by this one's
     */
    public record Heard(String epoch, long seq, Instant at) {
        public Heard {
            require(EPOCH.matcher(epoch).matches() && seq > 0 && seq <= Json.MAX_INTEGER && Json.isInstant(at.toString()));
        }
    }

    static final int MAX_PUBLISHES = 16;
    static final int MAX_IGNORED = 64;
    static final int MAX_STRANGERS = 16;
    static final int MAX_GIVEN_UP = 64;
    private static final int MAX_FORMER = 16 * 1024;
    private static final List<String> KEYS =
            List.of("vault", "folder", "exchange", "label", "epoch", "publishes", "retire");
    private static final Pattern DEVICE = Pattern.compile("[0-9a-f]{8}");
    private static final Pattern EPOCH = Pattern.compile("[0-9a-f]{16}");
    private static final Pattern MARK = Pattern.compile("[0-9a-f]{32}");
    private static final Pattern IDENT = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern SEALED = Pattern.compile("([0-9a-f]{2})+");

    public FolderSetup {
        publishes = List.copyOf(publishes);
        retire = List.copyOf(retire);
        known = List.copyOf(known);
        ignored = List.copyOf(ignored);
        strangers = List.copyOf(strangers);
        givenUp = List.copyOf(givenUp);
        former = List.copyOf(former);
        heard = Collections.unmodifiableSortedMap(new TreeMap<>(heard));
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
        return new FolderSetup(vault, folder, exchange, label, inEpoch, next, retire, waiting, known, heard, ignored, strangers, givenUp, former);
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
        return new FolderSetup(vault, folder, exchange, label, live.epoch(), List.of(), ids, waiting, known, heard, ignored, strangers, givenUp, former);
    }

    FolderSetup waitingFor(WaitingMaster master) {
        return new FolderSetup(vault, folder, exchange, label, epoch, publishes, retire, master, known, heard, ignored, strangers, givenUp, former);
    }

    FolderSetup knowing(List<String> devices) {
        return new FolderSetup(vault, folder, exchange, label, epoch, publishes, retire, waiting, devices, heard, ignored, strangers, givenUp, former);
    }

    FolderSetup hearing(SortedMap<String, Heard> devices) {
        return new FolderSetup(vault, folder, exchange, label, epoch, publishes, retire, waiting, known, devices, ignored, strangers, givenUp, former);
    }

    /** Without this file, its content ignored if it is known; the one that was ignored first gives way if there are too many. */
    FolderSetup ignoring(Stranger file, String sha256) {
        List<String> next = new ArrayList<>(ignored);
        if (sha256 != null) {
            next.remove(sha256);
            next.add(sha256);
        }
        if (next.size() > MAX_IGNORED) {
            next.removeFirst();
        }
        return new FolderSetup(vault, folder, exchange, label, epoch, publishes, retire, waiting, known, heard, next,
                strangers.stream().filter(one -> !one.equals(file)).toList(), givenUp, former);
    }

    /**
     * With this file in the place of an earlier one of its name. The same if there is no room: others pause the sync then, and
     * it is found once they are ignored. One under the name of a computer takes the place of one that is not.
     *
     * @param computers the names that the files of the registered computers have
     * @param chain     the vault's epochs: a file of one of them pauses no more, and takes no room
     */
    FolderSetup pausedBy(Stranger file, java.util.Set<String> computers, List<String> chain) {
        if (strangers.contains(file)) {
            return this;
        }
        List<Stranger> next = new ArrayList<>(strangers);
        next.removeIf(one -> one.file().equals(file.file()) || chain.contains(one.epoch()));
        if (next.size() == MAX_STRANGERS && computers.contains(file.file())) {
            next.stream().filter(one -> !computers.contains(one.file())).reduce((a, b) -> b).ifPresent(next::remove);
        }
        if (next.size() == MAX_STRANGERS) {
            return this;
        }
        next.add(file);
        return new FolderSetup(vault, folder, exchange, label, epoch, publishes, retire, waiting, known, heard, ignored, next, givenUp, former);
    }

    /** With these epochs given up, and without the files of them that pause the sync. The ones given up first give way. */
    FolderSetup givingUp(List<String> epochs) {
        List<String> next = new ArrayList<>(givenUp);
        next.removeAll(epochs);
        next.addAll(epochs);
        return new FolderSetup(vault, folder, exchange, label, epoch, publishes, retire, waiting, known, heard, ignored,
                strangers.stream().filter(one -> !epochs.contains(one.epoch())).toList(),
                next.subList(Math.max(0, next.size() - MAX_GIVEN_UP), next.size()), former);
    }

    FolderSetup remembering(List<String> sealed) {
        return new FolderSetup(vault, folder, exchange, label, epoch, publishes, retire, waiting, known, heard, ignored, strangers,
                givenUp, sealed);
    }

    Obj toJson() {
        List<JsonValue> list = new ArrayList<>();
        for (Publish publish : publishes) {
            list.add(Json.object("seq", Num.of(publish.seq()), "ident", new Str(publish.ident())));
        }
        Obj json = Json.object("vault", new Str(vault), "folder", new Str(folder), "exchange", new Str(exchange),
                "label", new Str(label), "epoch", new Str(epoch), "publishes", new JsonValue.Arr(list),
                "retire", SyncState.strArray(retire));
        if (waiting != null) {
            json = Json.with(json, "waiting", waiting.toJson());
        }
        if (!known.isEmpty()) {
            json = Json.with(json, "known", SyncState.strArray(known));
        }
        if (!ignored.isEmpty()) {
            json = Json.with(json, "ignored", SyncState.strArray(ignored));
        }
        if (!strangers.isEmpty()) {
            json = Json.with(json, "strangers", new JsonValue.Arr(strangers.stream().map(one -> (JsonValue) one.toJson()).toList()));
        }
        if (!givenUp.isEmpty()) {
            json = Json.with(json, "givenUp", SyncState.strArray(givenUp));
        }
        if (!former.isEmpty()) {
            json = Json.with(json, "former", SyncState.strArray(former));
        }
        if (heard.isEmpty()) {
            return json;
        }
        List<JsonValue.Member> members = new ArrayList<>();
        heard.forEach((device, h) -> members.add(new JsonValue.Member(device, Json.object("epoch", new Str(h.epoch()),
                "seq", Num.of(h.seq()), "at", new Str(h.at().toString())))));
        return Json.with(json, "heard", new Obj(members));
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
        List<String> retire = devices(json.get("retire"));
        List<String> known = json.keys().contains("known") ? devices(json.get("known")) : List.of();
        require(known.isEmpty() != json.keys().contains("known"));
        SortedMap<String, Heard> heard = new TreeMap<>();
        if (json.keys().contains("heard")) {
            for (JsonValue.Member one : ((Obj) json.get("heard")).members()) {
                Obj h = (Obj) one.value();
                require(h.members().size() == 3 && DEVICE.matcher(one.key()).matches());
                heard.put(one.key(), new Heard(text(EPOCH, h.get("epoch")), Json.integer(h.get("seq")),
                        Instant.parse(((Str) h.get("at")).value())));
            }
            require(!heard.isEmpty() && heard.size() <= SyncMerge.MAX_DEVICES);
        }
        List<String> ignored = new ArrayList<>();
        if (json.keys().contains("ignored")) {
            for (JsonValue item : ((JsonValue.Arr) json.get("ignored")).items()) {
                ignored.add(text(IDENT, item));
            }
            require(!ignored.isEmpty() && ignored.size() <= MAX_IGNORED);
        }
        List<Stranger> strangers = new ArrayList<>();
        if (json.keys().contains("strangers")) {
            for (JsonValue item : ((JsonValue.Arr) json.get("strangers")).items()) {
                strangers.add(Stranger.of((Obj) item));
            }
            require(!strangers.isEmpty() && strangers.size() <= MAX_STRANGERS);
        }
        List<String> givenUp = new ArrayList<>();
        if (json.keys().contains("givenUp")) {
            for (JsonValue item : ((JsonValue.Arr) json.get("givenUp")).items()) {
                givenUp.add(text(EPOCH, item));
            }
            require(!givenUp.isEmpty() && givenUp.size() <= MAX_GIVEN_UP);
        }
        List<String> former = new ArrayList<>();
        if (json.keys().contains("former")) {
            for (JsonValue item : ((JsonValue.Arr) json.get("former")).items()) {
                require(((Str) item).value().length() <= MAX_FORMER);
                former.add(text(SEALED, item));
            }
            require(!former.isEmpty() && former.size() <= 2);
        }
        WaitingMaster waiting = json.keys().contains("waiting") ? WaitingMaster.of((Obj) json.get("waiting")) : null;
        require(json.members().size() == KEYS.size() + (waiting == null ? 0 : 1) + (known.isEmpty() ? 0 : 1)
                + (heard.isEmpty() ? 0 : 1) + (ignored.isEmpty() ? 0 : 1) + (strangers.isEmpty() ? 0 : 1)
                + (givenUp.isEmpty() ? 0 : 1) + (former.isEmpty() ? 0 : 1)
                && json.keys().containsAll(KEYS)
                && publishes.size() <= MAX_PUBLISHES);
        return new FolderSetup(text(MARK, json.get("vault")), ((Str) json.get("folder")).value(),
                ((Str) json.get("exchange")).value(), ((Str) json.get("label")).value(),
                text(EPOCH, json.get("epoch")), publishes, retire, waiting, known, heard, ignored, strangers, givenUp, former);
    }

    private static List<String> devices(JsonValue value) {
        List<String> ids = new ArrayList<>();
        for (JsonValue item : ((JsonValue.Arr) value).items()) {
            ids.add(text(DEVICE, item));
        }
        require(ids.size() <= SyncMerge.MAX_DEVICES);
        return ids;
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
