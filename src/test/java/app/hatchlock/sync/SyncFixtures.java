package app.hatchlock.sync;

import app.hatchlock.sync.SyncModel.KeyringKey;
import app.hatchlock.sync.SyncModel.Slot;
import app.hatchlock.sync.SyncModel.Snapshot;
import app.hatchlock.sync.SyncModel.VaultParams;
import app.hatchlock.vault.JsonValue.Obj;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

import static java.nio.charset.StandardCharsets.UTF_8;

/** Deterministic records for the sync vectors: entries, slots, state records and snapshots. */
final class SyncFixtures {

    static final HexFormat HEX = HexFormat.of();
    static final String A = "3f9c01ab";
    static final String B = "a07e55d2";
    static final String C = "77c0de11";
    static final String D = "5e11d0c4";
    static final byte[] K_SYNC = bytes("sync/vault", 32);
    static final String VAULT_ID = HEX.formatHex(K_SYNC);
    static final byte[] TOKEN_SALT = bytes("sync/token-salt", 32);
    static final String EPOCH = SyncHashes.epoch(TOKEN_SALT);
    static final VaultParams VAULT = new VaultParams(HEX.formatHex(TOKEN_SALT), 1_048_576, 2, 4);
    static final String NOW = "2026-12-20T12:00:00Z";
    static final Slot M1 = master("m1", "2026-12-01T09:00:00Z");
    static final Slot R1 = recovery("r1", 1, "2026-12-01T09:00:00Z");

    private SyncFixtures() {
    }

    /** SHA-512 in counter mode over a label: {@code SHA-512(label || "/" || i)} concatenated. */
    static byte[] bytes(String label, int length) {
        try {
            ByteBuffer out = ByteBuffer.allocate(length + 64);
            for (int i = 0; out.position() < length; i++) {
                out.put(MessageDigest.getInstance("SHA-512").digest((label + "/" + i).getBytes(UTF_8)));
            }
            return Arrays.copyOf(out.array(), length);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static String hex(String label, int length) {
        return HEX.formatHex(bytes(label, length));
    }

    /** A version 4 UUID from a label. */
    static String uuid(String label) {
        byte[] b = bytes("uuid/" + label, 16);
        b[6] = (byte) ((b[6] & 0x0f) | 0x40);
        b[8] = (byte) ((b[8] & 0x3f) | 0x80);
        String h = HEX.formatHex(b);
        return h.substring(0, 8) + "-" + h.substring(8, 12) + "-" + h.substring(12, 16) + "-" + h.substring(16, 20) + "-"
                + h.substring(20);
    }

    // ------------------------------------------------------------------ slots

    static String masterParams(String label) {
        ByteBuffer b = ByteBuffer.allocate(40).put((byte) 1).put(bytes("kek/" + label, 32)).putInt(1_048_576)
                .put((byte) 2).put((byte) 4).put((byte) 0);
        return HEX.formatHex(b.array());
    }

    static Slot master(String label, String created) {
        return new Slot(hex("slot/" + label, 16), 1, masterParams(label), created);
    }

    static Slot recovery(String label, long seq, String created) {
        ByteBuffer b = ByteBuffer.allocate(43).put((byte) 1).put(bytes("recovery/" + label, 32)).putInt(1_048_576)
                .put((byte) 2).put((byte) 4).putInt((int) seq);
        return new Slot(hex("slot/" + label, 16), 3, HEX.formatHex(b.array()), created);
    }

    static Slot passkey(String label, String created) {
        ByteBuffer b = ByteBuffer.allocate(51).put((byte) 1).putShort((short) 16).put(bytes("cred/" + label, 16))
                .put(bytes("prf/" + label, 32));
        return new Slot(hex("slot/" + label, 16), 2, HEX.formatHex(b.array()), created);
    }

    // ------------------------------------------------------------------ tokens

    /** A token text (format 7, section 17) with this salt and the given parameters. */
    static String token(byte[] salt, long m, int t, int p, String seedLabel) {
        ByteBuffer body = ByteBuffer.allocate(73).put((byte) 1).putInt((int) m).put((byte) t).put((byte) p).put(salt)
                .put(bytes("seed/" + seedLabel, 32)).put((byte) 20).put((byte) 15);
        byte[] b = body.array();
        byte[] check = Arrays.copyOf(SyncHashes.sha256(b), 4);
        byte[] all = ByteBuffer.allocate(77).put(b).put(check).array();
        return "spm1:" + Base64.getUrlEncoder().withoutPadding().encodeToString(all);
    }

    // ------------------------------------------------------------------ entries

    /** An entry JSON built from raw JSON fragments in the order of format 7, 9.1. */
    static final class Ent {
        final LinkedHashMap<String, String> raw = new LinkedHashMap<>();

        Ent(String title, String secretId) {
            raw.put("kind", "\"login\"");
            raw.put("title", q(title));
            raw.put("username", "\"octo\"");
            raw.put("urls", "[]");
            raw.put("token", "null");
            raw.put("secret", secretId == null ? "null" : q(secretId));
            raw.put("history", "[]");
            raw.put("notes", "\"\"");
            raw.put("fields", "[]");
            raw.put("attachments", "[]");
            raw.put("tags", "[]");
            raw.put("favorite", "false");
            raw.put("expires", "null");
            raw.put("reprompt", "false");
            raw.put("trashed", "null");
            raw.put("rev", "1");
            raw.put("created", "\"2026-12-01T10:00:00Z\"");
            raw.put("updated", "\"2026-12-01T10:00:00Z\"");
            raw.put("ext", "{}");
            raw.put("crit", "[]");
        }

        Ent set(String key, String json) {
            raw.put(key, json);
            return this;
        }

        Ent rev(long rev) {
            return set("rev", Long.toString(rev));
        }

        Ent updated(String instant) {
            return set("updated", q(instant));
        }

        Ent notes(String notes) {
            return set("notes", q(notes));
        }

        /** {@code ext} with {@code sync} set from a vector, bases and {@code rev}, other members before it. */
        Ent sync(Map<String, Long> vv, List<String> base, long rev) {
            return set("ext", "{\"sync\":" + syncJson(vv, base, rev) + "}");
        }

        Obj obj() {
            StringBuilder sb = new StringBuilder("{");
            raw.forEach((k, v) -> sb.append(sb.length() > 1 ? "," : "").append(q(k)).append(':').append(v));
            return Json.parse(sb.append('}').toString());
        }
    }

    static String syncJson(Map<String, Long> vv, List<String> base, long rev) {
        StringBuilder sb = new StringBuilder("{\"vv\":{");
        new TreeMap<>(vv).forEach((k, v) -> sb.append(sb.charAt(sb.length() - 1) == '{' ? "" : ",").append(q(k))
                .append(':').append(v));
        sb.append("},\"base\":[");
        List<String> sorted = new ArrayList<>(new TreeSet<>(base));
        for (int i = 0; i < sorted.size(); i++) {
            sb.append(i > 0 ? "," : "").append(q(sorted.get(i)));
        }
        return sb.append("],\"rev\":").append(rev).append('}').toString();
    }

    static String q(String s) {
        return new String(new app.hatchlock.vault.JsonValue.Str(s).canonical(), UTF_8);
    }

    static TreeMap<String, Long> vv(Object... pairs) {
        TreeMap<String, Long> out = new TreeMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put((String) pairs[i], ((Number) pairs[i + 1]).longValue());
        }
        return out;
    }

    static Obj tombstone(String deleted, long rev, String extJson) {
        return Json.parse("{\"deleted\":" + q(deleted) + ",\"rev\":" + rev + ",\"ext\":" + extJson + "}");
    }

    static Obj header(String name, long size, String digestLabel) {
        long chunks = (size + 15_999) / 16_000;
        return Json.parse("{\"name\":" + q(name) + ",\"size\":" + size + ",\"chunks\":" + chunks + ",\"digest\":"
                + q(hex("digest/" + digestLabel, 64)) + ",\"created\":\"2026-12-01T10:00:00Z\",\"ext\":{}}");
    }

    // ------------------------------------------------------------------ state

    /** A state record with the key {@code sync}, built from its parts. */
    static final class St {
        String vault = VAULT_ID;
        List<String> chain = new ArrayList<>(List.of(EPOCH));
        String since;
        final TreeMap<String, String> devices = new TreeMap<>();
        List<String> slots;
        final TreeSet<String> removed = new TreeSet<>();
        final TreeMap<String, String> lww = new TreeMap<>();
        final TreeMap<String, String> merge = new TreeMap<>();
        String forgot;
        String pubDev;
        String pubEpoch = EPOCH;
        long pubSeq;
        final TreeMap<String, String> seen = new TreeMap<>();
        /** Other state keys, raw JSON, in order (before {@code sync}). */
        final LinkedHashMap<String, String> other = new LinkedHashMap<>();

        St(String device, List<Slot> slotList) {
            pubDev = device;
            for (String d : List.of(A, B, C)) {
                devices.put(d, "{\"label\":" + q("dev-" + d) + ",\"labelAt\":\"2026-12-01T09:00:00Z\",\"added\":\"2026-12-01T09:00:00Z\"}");
            }
            slots = slotList.stream().map(Slot::id).sorted().toList();
        }

        St seen(String device, long seq, String ident) {
            seen.put(device, "{\"seq\":" + seq + ",\"ident\":" + q(ident.substring(0, 16)) + "}");
            return this;
        }

        St lww(String key, long n, String dev, String valueJson, String at) {
            String v = SyncHashes.valueHash(valueJson == null ? null : Json.parse("{\"x\":" + valueJson + "}").get("x"));
            lww.put(key, "{\"n\":" + n + ",\"dev\":" + q(dev) + ",\"v\":" + q(v) + ",\"at\":" + q(at) + "}");
            return this;
        }

        Obj obj() {
            StringBuilder s = new StringBuilder("{");
            other.forEach((k, v) -> s.append(q(k)).append(':').append(v).append(','));
            s.append("\"sync\":{\"vault\":").append(q(vault)).append(",\"epoch\":{\"chain\":").append(list(chain));
            if (since != null) {
                s.append(",\"since\":").append(q(since));
            }
            s.append("},\"devices\":").append(map(devices));
            if (slots != null) {
                s.append(",\"slots\":").append(list(new ArrayList<>(new TreeSet<>(slots))));
            }
            s.append(",\"removedSlots\":").append(list(new ArrayList<>(removed)));
            s.append(",\"lww\":").append(map(lww));
            TreeMap<String, String> mergeRaw = new TreeMap<>();
            merge.forEach((k, v) -> mergeRaw.put(k, q(v)));
            s.append(",\"merge\":").append(map(mergeRaw));
            s.append(",\"forgot\":").append(forgot == null ? "null" : q(forgot));
            s.append(",\"pub\":{\"dev\":").append(q(pubDev)).append(",\"epoch\":").append(q(pubEpoch))
                    .append(",\"seq\":").append(pubSeq).append(",\"seen\":").append(map(seen)).append("}}}");
            return Json.parse(s.toString());
        }

        static String list(List<String> values) {
            StringBuilder s = new StringBuilder("[");
            for (int i = 0; i < values.size(); i++) {
                s.append(i > 0 ? "," : "").append(q(values.get(i)));
            }
            return s.append(']').toString();
        }

        static String map(Map<String, String> raw) {
            StringBuilder s = new StringBuilder("{");
            raw.forEach((k, v) -> s.append(s.length() > 1 ? "," : "").append(q(k)).append(':').append(v));
            return s.append('}').toString();
        }
    }

    // ------------------------------------------------------------------ snapshots

    /** A mutable snapshot under construction. */
    static final class Snap {
        final String device;
        long seq;
        String epoch = EPOCH;
        long generation = 10;
        final TreeMap<String, Obj> entries = new TreeMap<>();
        final TreeMap<String, Obj> tombstones = new TreeMap<>();
        final TreeMap<String, byte[]> secrets = new TreeMap<>();
        final TreeMap<String, Obj> attachments = new TreeMap<>();
        List<Slot> slots = new ArrayList<>(List.of(M1, R1));
        final List<KeyringKey> keyring = new ArrayList<>();
        St state;
        /** Applied to the built state record: for malformed {@code sync} members. */
        java.util.function.UnaryOperator<Obj> tamper = x -> x;

        Snap(String device, long seq) {
            this.device = device;
            this.seq = seq;
            this.state = new St(device, slots);
            state.pubSeq = seq;
        }

        Snap entry(String id, Ent e) {
            entries.put(id, e.obj());
            return this;
        }

        Snap secret(String id, String value) {
            secrets.put(id, value.getBytes(UTF_8));
            return this;
        }

        Snap slots(Slot... list) {
            slots = new ArrayList<>(List.of(list));
            state.slots = slots.stream().map(Slot::id).sorted().toList();
            return this;
        }

        String ident() {
            return hex("ident/" + device + "/" + seq + "/" + epoch, 32);
        }

        Snapshot build(boolean live) {
            return new Snapshot(device, epoch, live ? 0 : seq, live ? null : ident(), generation, entries, tombstones,
                    secrets, attachments, slots, keyring, tamper.apply(state.obj()));
        }
    }
}
