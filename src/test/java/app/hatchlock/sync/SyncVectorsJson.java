package app.hatchlock.sync;

import app.hatchlock.sync.SyncModel.AttachmentOut;
import app.hatchlock.sync.SyncModel.Copy;
import app.hatchlock.sync.SyncModel.Exclusion;
import app.hatchlock.sync.SyncModel.KeyringKey;
import app.hatchlock.sync.SyncModel.MergeInput;
import app.hatchlock.sync.SyncModel.MergeResult;
import app.hatchlock.sync.SyncModel.PendingSlot;
import app.hatchlock.sync.SyncModel.SecretOut;
import app.hatchlock.sync.SyncModel.Slot;
import app.hatchlock.sync.SyncModel.Snapshot;
import app.hatchlock.sync.SyncModel.SyncIndex;
import app.hatchlock.sync.SyncModel.VaultParams;
import app.hatchlock.vault.JsonValue.Obj;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;

/** The JSON form of the merge and catch-up vectors (src/test/resources/vectors/README.md). */
final class SyncVectorsJson {

    static final JsonNodeFactory F = JsonNodeFactory.instance;
    static final HexFormat HEX = HexFormat.of();

    private SyncVectorsJson() {
    }

    // ------------------------------------------------------------------ inputs

    static ObjectNode input(MergeInput in) {
        ObjectNode n = F.objectNode();
        n.put("kSync", HEX.formatHex(in.kSync()));
        n.put("localDevice", in.localDevice());
        n.put("now", in.now());
        n.set("vault", vault(in.vault()));
        n.set("live", snapshot(in.live()));
        if (in.index() != null) {
            ObjectNode idx = n.putObject("index");
            idx.put("seq", in.index().seq());
            idx.put("generation", in.index().generation());
            ObjectNode es = idx.putObject("entries");
            new TreeMap<>(in.index().entries()).forEach((id, m) -> es.set(id, meta(m)));
        }
        ArrayNode peers = n.putArray("peers");
        in.peers().forEach(p -> peers.add(snapshot(p)));
        return n;
    }

    static ObjectNode vault(VaultParams v) {
        ObjectNode n = F.objectNode();
        n.put("tokenSalt", v.tokenSalt());
        n.put("m", v.m());
        n.put("t", v.t());
        n.put("p", v.p());
        return n;
    }

    static ObjectNode meta(SyncMeta m) {
        ObjectNode n = F.objectNode();
        ObjectNode vv = n.putObject("vv");
        m.vv().forEach(vv::put);
        ArrayNode base = n.putArray("base");
        m.base().forEach(base::add);
        return n;
    }

    static ObjectNode snapshot(Snapshot s) {
        ObjectNode n = F.objectNode();
        n.put("device", s.device());
        n.put("epoch", s.epoch());
        n.put("seq", s.seq());
        if (s.ident() != null) {
            n.put("ident", s.ident());
        }
        n.put("generation", s.generation());
        n.set("entries", texts(s.entries()));
        n.set("tombstones", texts(s.tombstones()));
        ObjectNode secrets = n.putObject("secrets");
        s.secrets().forEach((k, v) -> secrets.put(k, HEX.formatHex(v)));
        n.set("attachments", texts(s.attachments()));
        n.set("slots", slots(s.slots()));
        n.set("keyring", keyring(s.keyring()));
        n.put("state", Json.text(s.state()));
        return n;
    }

    static ObjectNode texts(Map<String, Obj> map) {
        ObjectNode n = F.objectNode();
        map.forEach((k, v) -> n.put(k, Json.text(v)));
        return n;
    }

    static ArrayNode slots(List<Slot> slots) {
        ArrayNode a = F.arrayNode();
        for (Slot s : slots) {
            ObjectNode o = a.addObject();
            o.put("id", s.id());
            o.put("kind", s.kind());
            o.put("params", s.params());
            if (s.created() == null) {
                o.putNull("created");
            } else {
                o.put("created", s.created());
            }
        }
        return a;
    }

    static ArrayNode keyring(List<KeyringKey> keys) {
        ArrayNode a = F.arrayNode();
        for (KeyringKey k : keys) {
            ObjectNode o = a.addObject();
            o.put("salt", k.salt());
            o.put("m", k.m());
            o.put("t", k.t());
            o.put("p", k.p());
            o.put("key", k.key());
        }
        return a;
    }

    static MergeInput readInput(JsonNode n) {
        SyncIndex index = null;
        if (n.has("index")) {
            JsonNode idx = n.get("index");
            Map<String, SyncMeta> es = new TreeMap<>();
            idx.get("entries").properties().forEach(e -> {
                TreeMap<String, Long> vv = new TreeMap<>();
                e.getValue().get("vv").properties().forEach(m -> vv.put(m.getKey(), m.getValue().asLong()));
                TreeSet<String> base = new TreeSet<>();
                e.getValue().get("base").forEach(b -> base.add(b.asText()));
                es.put(e.getKey(), new SyncMeta(vv, base, 1, null, null, null));
            });
            index = new SyncIndex(idx.get("seq").asLong(), idx.get("generation").asLong(), es);
        }
        List<Snapshot> peers = new ArrayList<>();
        n.get("peers").forEach(p -> peers.add(readSnapshot(p)));
        return new MergeInput(HEX.parseHex(n.get("kSync").asText()), n.get("localDevice").asText(),
                n.get("now").asText(), readVault(n.get("vault")), readSnapshot(n.get("live")), index, peers);
    }

    static VaultParams readVault(JsonNode v) {
        return new VaultParams(v.get("tokenSalt").asText(), v.get("m").asLong(), v.get("t").asInt(), v.get("p").asInt());
    }

    static Snapshot readSnapshot(JsonNode n) {
        TreeMap<String, byte[]> secrets = new TreeMap<>();
        n.get("secrets").properties().forEach(e -> secrets.put(e.getKey(), HEX.parseHex(e.getValue().asText())));
        List<Slot> slots = new ArrayList<>();
        n.get("slots").forEach(s -> slots.add(new Slot(s.get("id").asText(), s.get("kind").asInt(),
                s.get("params").asText(), s.get("created").isNull() ? null : s.get("created").asText())));
        return new Snapshot(n.get("device").asText(), n.get("epoch").asText(), n.get("seq").asLong(),
                n.has("ident") ? n.get("ident").asText() : null, n.get("generation").asLong(),
                readTexts(n.get("entries")), readTexts(n.get("tombstones")), secrets, readTexts(n.get("attachments")),
                slots, readKeyring(n.get("keyring")), Json.parse(n.get("state").asText()));
    }

    static List<KeyringKey> readKeyring(JsonNode a) {
        List<KeyringKey> keys = new ArrayList<>();
        a.forEach(k -> keys.add(new KeyringKey(k.get("salt").asText(), k.get("m").asLong(), k.get("t").asInt(),
                k.get("p").asInt(), k.get("key").asText())));
        return keys;
    }

    static TreeMap<String, Obj> readTexts(JsonNode n) {
        TreeMap<String, Obj> out = new TreeMap<>();
        n.properties().forEach(e -> out.put(e.getKey(), Json.parse(e.getValue().asText())));
        return out;
    }

    // ------------------------------------------------------------------ results

    static ObjectNode result(MergeResult r) {
        ObjectNode n = F.objectNode();
        if (r.refused() == null) {
            n.putNull("refused");
        } else {
            n.put("refused", r.refused());
        }
        ArrayNode ex = n.putArray("excluded");
        for (Exclusion e : r.excluded()) {
            ObjectNode o = ex.addObject();
            o.put("device", e.device());
            o.put("seq", e.seq());
            o.put("reason", e.reason());
        }
        if (r.refused() != null) {
            return n;
        }
        records(n, r.entries(), r.tombstones(), r.secrets(), r.attachments(), r.copies());
        n.set("keyring", keyring(r.keyring()));
        n.put("state", Json.text(r.state()));
        ObjectNode slots = n.putObject("slots");
        strings(slots.putArray("live"), r.slots().live());
        TreeSet<String> candidate = new TreeSet<>(r.slots().live());
        for (PendingSlot p : r.slots().pending()) {
            if (p.change().equals("add")) {
                candidate.add(p.id());
            } else {
                candidate.remove(p.id());
            }
        }
        strings(slots.putArray("candidate"), candidate);
        strings(slots.putArray("removedSlots"), r.slots().removedSlots());
        ArrayNode pending = slots.putArray("pending");
        for (PendingSlot p : r.slots().pending()) {
            ObjectNode o = pending.addObject();
            o.put("change", p.change());
            o.put("id", p.id());
            o.put("kind", p.kind());
            strings(o.putArray("from"), p.from());
        }
        if (r.slots().decision() == null) {
            slots.putNull("decision");
        } else {
            slots.put("decision", r.slots().decision());
        }
        strings(n.putArray("notices"), r.notices());
        return n;
    }

    static void records(ObjectNode n, SortedMap<String, Obj> entries, SortedMap<String, Obj> tombstones,
                        SortedMap<String, SecretOut> secrets, SortedMap<String, AttachmentOut> attachments,
                        List<Copy> copies) {
        n.set("entries", texts(entries));
        n.set("tombstones", texts(tombstones));
        ObjectNode s = n.putObject("secrets");
        secrets.forEach((id, v) -> {
            ObjectNode o = s.putObject(id);
            o.put("entry", v.entry());
            o.put("aad", v.entry() + "/secret/" + id);
            o.put("value", HEX.formatHex(v.value()));
        });
        ObjectNode a = n.putObject("attachments");
        attachments.forEach((id, v) -> {
            ObjectNode o = a.putObject(id);
            o.put("entry", v.entry());
            o.put("aad", "attachment/" + v.entry() + "/" + id);
            o.put("header", Json.text(v.header()));
            long chunks = Json.integer(v.header().get("chunks"));
            ArrayNode aads = o.putArray("chunkAads");
            for (long i = 0; i < chunks; i++) {
                aads.add("chunk/" + id + "/" + i + "/" + chunks);
            }
        });
        ArrayNode c = n.putArray("copies");
        for (Copy copy : copies) {
            ObjectNode o = c.addObject();
            o.put("id", copy.id());
            o.put("of", copy.of());
            o.put("why", copy.why());
        }
    }

    static void strings(ArrayNode a, Iterable<String> values) {
        values.forEach(a::add);
    }

    static ObjectNode catchUpResult(CatchUp.Result r) {
        ObjectNode n = F.objectNode();
        records(n, r.entries(), r.tombstones(), r.secrets(), r.attachments(), r.copies());
        strings(n.putArray("carried"), r.carried());
        strings(n.putArray("listedTombstones"), r.listedTombstones());
        strings(n.putArray("notAdded"), r.notAdded());
        strings(n.putArray("discardedSlots"), r.discardedSlots());
        n.set("keyring", keyring(r.keyring()));
        n.put("formerKeyNeeded", r.formerKeyNeeded());
        strings(n.putArray("slots"), r.slots());
        strings(n.putArray("removedSlots"), r.removedSlots());
        n.put("state", Json.text(r.state()));
        return n;
    }
}
