package app.hatchlock.sync;

import app.hatchlock.sync.SyncFixtures.Ent;
import app.hatchlock.sync.SyncFixtures.Snap;
import app.hatchlock.sync.SyncModel.KeyringKey;
import app.hatchlock.sync.SyncModel.MergeInput;
import app.hatchlock.sync.SyncModel.MergeResult;
import app.hatchlock.sync.SyncModel.Slot;
import app.hatchlock.sync.SyncModel.Snapshot;
import app.hatchlock.sync.SyncModel.SyncIndex;
import app.hatchlock.vault.JsonValue;
import app.hatchlock.vault.JsonValue.Obj;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import static app.hatchlock.sync.SyncFixtures.A;
import static app.hatchlock.sync.SyncFixtures.B;
import static app.hatchlock.sync.SyncFixtures.C;
import static app.hatchlock.sync.SyncFixtures.D;
import static app.hatchlock.sync.SyncFixtures.EPOCH;
import static app.hatchlock.sync.SyncFixtures.HEX;
import static app.hatchlock.sync.SyncFixtures.K_SYNC;
import static app.hatchlock.sync.SyncFixtures.M1;
import static app.hatchlock.sync.SyncFixtures.NOW;
import static app.hatchlock.sync.SyncFixtures.R1;
import static app.hatchlock.sync.SyncFixtures.VAULT;
import static app.hatchlock.sync.SyncFixtures.bytes;
import static app.hatchlock.sync.SyncFixtures.header;
import static app.hatchlock.sync.SyncFixtures.hex;
import static app.hatchlock.sync.SyncFixtures.master;
import static app.hatchlock.sync.SyncFixtures.passkey;
import static app.hatchlock.sync.SyncFixtures.q;
import static app.hatchlock.sync.SyncFixtures.recovery;
import static app.hatchlock.sync.SyncFixtures.syncJson;
import static app.hatchlock.sync.SyncFixtures.tombstone;
import static app.hatchlock.sync.SyncFixtures.uuid;
import static app.hatchlock.sync.SyncFixtures.vv;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Known-answer vectors of docs/sync-1.md ({@code src/test/resources/vectors/sync-merge-vectors.json}):
 * the merge (M, S, T, K, Q and X cases), materialisation, the catch-up and epochs (E), sequence numbers
 * (Q), slot changes (S7 to S9), the envelope and its {@code unlock} block (N), unlock candidates (N6),
 * derived ids (D1) and the largest values (L1). This test builds every vector from its inputs with the
 * reference ({@code app.hatchlock.sync}), checks what the specification says about each, compares the
 * result with the file, and recomputes every output from the file's inputs. The file is recomputed
 * independently (Python standard library only) by {@code check_sync_vectors.py}.
 * <p>
 * To write the file after a deliberate change of the specification:
 * {@code mvn test -Dtest=SyncMergeVectorsTest -Dhatchlock.writeVectors=<path of the json file>}.
 */
class SyncMergeVectorsTest {

    private static final ObjectMapper MAPPER = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    private static final String X = "aaaaaaaaaaaaaaaa";
    private static final String Y = "bbbbbbbbbbbbbbbb";
    private static final String E1 = uuid("entry-1");
    private static final String E2 = uuid("entry-2");
    private static final String S1 = uuid("secret-1");
    private static final byte[] NEW_RK = bytes("sync/record-key-2", 64);
    private static final long MAX = 9_007_199_254_740_991L;

    private final ObjectNode root = SyncVectorsJson.F.objectNode();
    private final ArrayNode merges = root.putArray("merge");

    // ================================================================== the test

    @Test
    void vectorsMatchTheReferenceAndTheFile() throws Exception {
        build();
        String target = System.getProperty("hatchlock.writeVectors");
        if (target != null && !target.isBlank()) {
            Files.writeString(Path.of(target), MAPPER.writeValueAsString(root) + "\n", UTF_8);
        }
        JsonNode file;
        try (InputStream in = getClass().getResourceAsStream("/vectors/sync-merge-vectors.json")) {
            assertNotNull(in, "sync-merge-vectors.json is missing");
            file = MAPPER.readTree(in);
        }
        assertEquals(norm(root), file, "the vectors built from the reference differ from the file");
        int checked = 0;
        for (JsonNode v : file.get("merge")) {
            MergeResult r = SyncMerge.merge(SyncVectorsJson.readInput(v.get("input")));
            assertEquals(v.get("result"), norm(SyncVectorsJson.result(r)), v.get("name").asText());
            checked++;
        }
        for (JsonNode v : file.get("catchUp")) {
            JsonNode in = v.get("input");
            CatchUp.Result r = CatchUp.catchUp(SyncHashes.rekeyCopyKey(HEX.parseHex(in.get("recordKey").asText())), in.get("localDevice").asText(),
                    in.get("now").asText(), SyncVectorsJson.readSnapshot(in.get("former")),
                    SyncVectorsJson.readVault(in.get("formerVault")), SyncVectorsJson.readSnapshot(in.get("authority")));
            assertEquals(v.get("result"), norm(SyncVectorsJson.catchUpResult(r)), v.get("name").asText());
            CatchUp.Outlook outlook = CatchUp.outlook(in.get("localDevice").asText(), SyncVectorsJson.readSnapshot(in.get("former")),
                    SyncVectorsJson.readSnapshot(in.get("authority")));
            assertEquals(r.carried(), outlook.carried());
            assertEquals(java.util.stream.Stream.concat(r.copies().stream().map(SyncModel.Copy::of), r.notAdded().stream()).sorted().toList(),
                    outlook.copied());
            assertEquals(r.listedTombstones(), outlook.listedTombstones());
            checked++;
        }
        assertTrue(checked > 40, "too few vectors: " + checked);
    }

    /** The tree as read back from its text (numbers as Jackson reads them). */
    private static JsonNode norm(JsonNode node) throws Exception {
        return MAPPER.readTree(MAPPER.writeValueAsString(node));
    }

    /**
     * M9 merged pairwise in every order converges (every order gives the same entries), and nothing is
     * lost: every version's content is a result or a copy, pairwise and n-way.
     */
    @Test
    void threeConcurrentVersionsConvergeAndNothingIsLost() {
        List<Snap> devices = m9Inputs();
        Map<String, Obj> expected = null;
        for (List<Integer> order : List.of(List.of(0, 1, 2), List.of(0, 2, 1), List.of(1, 0, 2), List.of(1, 2, 0),
                List.of(2, 0, 1), List.of(2, 1, 0))) {
            Snapshot live = devices.get(order.get(0)).build(true);
            String local = devices.get(order.get(0)).device;
            for (int k = 1; k < 3; k++) {
                MergeResult r = SyncMerge.merge(new MergeInput(K_SYNC, local, NOW, VAULT, live, null,
                        List.of(devices.get(order.get(k)).build(false))));
                assertNull(r.refused(), order + " " + k + " " + r.refused() + " " + r.excluded());
                live = asLive(live, r);
            }
            Map<String, Obj> entries = withoutSync(live.entries());
            if (expected == null) {
                expected = entries;
            }
            assertEquals(expected, entries, "order " + order);
            assertNothingLost(devices, entries.values());
        }
        MergeResult nWay = SyncMerge.merge(new MergeInput(K_SYNC, A, NOW, VAULT, devices.get(0).build(true), null,
                List.of(devices.get(1).build(false), devices.get(2).build(false))));
        assertNothingLost(devices, withoutSync(nWay.entries()).values());
    }

    private static void assertNothingLost(List<Snap> devices, java.util.Collection<Obj> results) {
        Set<String> titles = new java.util.HashSet<>();
        results.forEach(e -> titles.add(title(e)));
        for (Snap d : devices) {
            d.entries.values().forEach(e -> assertTrue(titles.contains(title(e)), title(e)));
        }
    }

    private static Map<String, Obj> withoutSync(Map<String, Obj> entries) {
        Map<String, Obj> out = new TreeMap<>();
        entries.forEach((k, v) -> out.put(k, SyncHashes.withoutSync(v)));
        return out;
    }

    private static Snapshot asLive(Snapshot live, MergeResult r) {
        TreeMap<String, byte[]> secrets = new TreeMap<>();
        r.secrets().forEach((k, v) -> secrets.put(k, v.value()));
        TreeMap<String, Obj> headers = new TreeMap<>();
        r.attachments().forEach((k, v) -> headers.put(k, v.header()));
        return new Snapshot(live.device(), live.epoch(), 0, null, live.generation() + 1, r.entries(), r.tombstones(),
                secrets, headers, live.slots(), r.keyring(), r.state());
    }

    // ================================================================== building the vectors

    private void build() throws Exception {
        root.put("about", "Known-answer vectors of docs/sync-1.md; format in README.md");
        root.put("kSync", HEX.formatHex(K_SYNC));
        derivedIds();
        contentHashes();
        entryMerges();
        tombstoneMerges();
        materialisation();
        exclusions();
        slotMerges();
        stateMerges();
        keyrings();
        reviewCases();
        catchUps();
        epochs();
        sequences();
        slotChanges();
        envelopes();
        unlockCandidates();
        limits();
    }

    private MergeResult merge(String name, Snap live, Snap... peers) {
        return merge(name, null, live, peers);
    }

    private MergeResult merge(String name, SyncIndex index, Snap live, Snap... peers) {
        List<Snapshot> ps = new ArrayList<>();
        for (Snap p : peers) {
            ps.add(p.build(false));
        }
        MergeInput in = new MergeInput(K_SYNC, live.device, NOW, VAULT, live.build(true), index, ps);
        MergeResult r = SyncMerge.merge(in);
        ObjectNode v = merges.addObject();
        v.put("name", name);
        v.set("input", SyncVectorsJson.input(in));
        v.set("result", SyncVectorsJson.result(r));
        return r;
    }

    private static Snap snap(String device, long seq) {
        return new Snap(device, seq);
    }

    /** A device's vault holding entry 1 with secret 1. */
    private static Snap with(String device, long seq, Ent entry) {
        return snap(device, seq).entry(E1, entry).secret(S1, "hunter2");
    }

    private static Ent login(String title) {
        return new Ent(title, S1);
    }

    private static String copyId(String entryId, Obj loser) {
        return SyncHashes.derivedId(K_SYNC, "copy", entryId, SyncHashes.contentHash(loser));
    }

    private static SyncMeta meta(Obj entry) {
        return SyncMeta.read(((Obj) entry.get("ext")).get("sync"));
    }

    private static String title(Obj entry) {
        return Json.str(entry.get("title"));
    }

    // ------------------------------------------------------------------ D1, content hashes

    private void derivedIds() {
        ArrayNode a = root.putArray("derivedIds");
        String[][] cases = {
                {"D1 copy", "copy", E1, X},
                {"D1 copy-secret", "copy-secret", uuid("copy-1"), S1},
                {"D1 copy-attachment", "copy-attachment", uuid("copy-1"), uuid("attachment-1")}};
        for (String[] c : cases) {
            ObjectNode o = a.addObject();
            o.put("name", c[0]);
            o.put("purpose", c[1]);
            ArrayNode inputs = o.putArray("inputs");
            inputs.add(c[2]).add(c[3]);
            String id = SyncHashes.derivedId(K_SYNC, c[1], c[2], c[3]);
            assertEquals('4', id.charAt(14));
            assertTrue("89ab".indexOf(id.charAt(19)) >= 0);
            o.put("id", id);
        }
    }

    private void contentHashes() {
        ArrayNode a = root.putArray("contentHashes");
        Obj plain = login("Mail").obj();
        Obj synced = login("Mail").sync(vv(A, 3), List.of(X), 1).obj();
        Obj literals = login("Mail").set("ext", "{\"n\":1e2,\"sync\":" + syncJson(vv(A, 1), List.of(X), 1)
                + ",\"m\":1.50}").obj();
        Obj tomb = tombstone("2026-12-10T08:00:00Z", 4, "{\"sync\":" + syncJson(vv(A, 4), List.of(X), 4) + "}");
        assertEquals(SyncHashes.contentHash(plain), SyncHashes.contentHash(synced));
        for (Object[] c : new Object[][]{{"entry", plain}, {"entry with ext.sync (same hash)", synced},
                {"entry with number literals around ext.sync", literals}, {"tombstone", tomb}}) {
            ObjectNode o = a.addObject();
            o.put("name", (String) c[0]);
            o.put("json", Json.text((Obj) c[1]));
            o.put("hash", SyncHashes.contentHash((Obj) c[1]));
        }
        ArrayNode v = root.putArray("valueHashes");
        for (String value : new String[]{null, "true", "false", "[1,2]"}) {
            ObjectNode o = v.addObject();
            if (value == null) {
                o.putNull("json");
            } else {
                o.put("json", value);
            }
            o.put("v", SyncHashes.valueHash(value == null ? null : Json.parse("{\"x\":" + value + "}").get("x")));
        }
    }

    // ------------------------------------------------------------------ M: entries

    private void entryMerges() {
        Ent v1 = login("Mail").rev(2).updated("2026-12-10T08:00:00Z").sync(vv(A, 1), List.of(X), 2);
        MergeResult r = merge("M1 same content, same vector", with(A, 0, v1), with(B, 1, v1));
        assertEquals(1, r.entries().size());
        assertTrue(r.copies().isEmpty());

        r = merge("M2 a newer version of the same lineage", with(A, 0, login("Mail").rev(2).sync(vv(A, 1), List.of(X), 2)),
                with(B, 1, login("Mail 2").rev(3).sync(vv(A, 2), List.of(X), 3)));
        assertEquals("Mail 2", title(r.entries().get(E1)));
        assertTrue(r.copies().isEmpty());

        Ent ofA = login("Mail").rev(3).updated("2026-12-10T08:00:00Z").sync(vv(A, 2), List.of(X), 3);
        Ent ofB = login("Mail (work)").rev(3).updated("2026-12-11T08:00:00Z").sync(vv(A, 1, B, 1), List.of(X), 3);
        r = merge("M3 concurrent, the later updated wins", with(A, 0, ofA), with(B, 1, ofB));
        assertEquals("Mail (work)", title(r.entries().get(E1)));
        assertEquals(vv(A, 2, B, 1), meta(r.entries().get(E1)).vv());
        assertEquals(1, r.copies().size());
        String copy = copyId(E1, ofA.obj());
        assertEquals(copy, r.copies().getFirst().id());
        assertEquals("Mail", title(r.entries().get(copy)));
        assertEquals(SyncHashes.derivedId(K_SYNC, "copy-secret", copy, S1), Json.str(r.entries().get(copy).get("secret")));

        r = merge("M4 equal updated: the larger rev wins",
                with(A, 0, login("Mail").rev(3).updated("2026-12-10T08:00:00Z").sync(vv(A, 2), List.of(X), 3)),
                with(B, 1, login("Mail (work)").rev(4).updated("2026-12-10T08:00:00Z").sync(vv(A, 1, B, 2), List.of(X), 4)));
        assertEquals("Mail (work)", title(r.entries().get(E1)));

        Ent m5a = login("Mail").rev(3).updated("2026-12-10T08:00:00Z").sync(vv(A, 2), List.of(X), 3);
        Ent m5b = login("Mail (work)").rev(3).updated("2026-12-10T08:00:00Z").sync(vv(A, 1, B, 1), List.of(X), 3);
        r = merge("M5 equal updated and rev: the larger content hash wins", with(A, 0, m5a), with(B, 1, m5b));
        String larger = SyncHashes.contentHash(m5a.obj()).compareTo(SyncHashes.contentHash(m5b.obj())) > 0 ? "Mail" : "Mail (work)";
        assertEquals(larger, title(r.entries().get(E1)));

        r = merge("M6 two versions without ext.sync, rev 1, different content", with(A, 0, login("Mail")),
                with(B, 1, login("Mail (imported)")));
        assertEquals(2, r.entries().size());
        assertEquals(1, r.copies().size());

        r = merge("M7 two versions without ext.sync, same content", with(A, 0, login("Mail")), with(B, 1, login("Mail")));
        assertEquals(1, r.entries().size());

        r = merge("M8 a local entry edited by a writer without sync (sync.rev 3 below rev)",
                with(A, 0, login("Mail").rev(5).sync(vv(A, 1), List.of(X), 2)));
        assertEquals(vv(A, 4), meta(r.entries().get(E1)).vv());
        assertEquals(5, meta(r.entries().get(E1)).rev());

        List<Snap> m9 = m9Inputs();
        r = merge("M9 three concurrent versions, n-way", m9.get(0), m9.get(1), m9.get(2));
        assertEquals("Mail (C)", title(r.entries().get(E1)));
        assertEquals(2, r.copies().size());

        r = merge("M10 dominated by one input, concurrent with another: no copy of it",
                with(A, 0, login("Mail").rev(3).updated("2026-12-10T08:00:00Z").sync(vv(A, 2), List.of(X), 3)),
                with(B, 1, login("Mail (B)").rev(4).updated("2026-12-11T08:00:00Z").sync(vv(A, 2, B, 1), List.of(X), 4)),
                with(C, 1, login("Mail (C)").rev(3).updated("2026-12-12T08:00:00Z").sync(vv(A, 1, C, 1), List.of(X), 3)));
        assertEquals(1, r.copies().size());
        assertEquals("Mail (B)", title(r.entries().get(r.copies().getFirst().id())));

        Ent shared = login("Mail").rev(3).updated("2026-12-10T08:00:00Z").sync(vv(A, 2), List.of(X), 3);
        Obj sharedLoser = shared.obj();
        Snap m14 = with(A, 0, shared);
        m14.tombstones.put(copyId(E1, sharedLoser), tombstone("2026-12-15T08:00:00Z", 4, "{}"));
        r = merge("M14 the copy's id is already a tombstone: no copy", m14,
                with(B, 1, login("Mail (work)").rev(3).updated("2026-12-11T08:00:00Z").sync(vv(A, 1, B, 1), List.of(X), 3)));
        assertTrue(r.copies().isEmpty());
        assertEquals(1, r.entries().size());

        // M15: a loser with a password, two history items and a hidden field
        String h1 = uuid("history-1");
        String h2 = uuid("history-2");
        String pin = uuid("pin-1");
        Ent rich = login("Bank").rev(6).updated("2026-12-10T08:00:00Z").sync(vv(A, 5), List.of(X), 6)
                .set("history", "[{\"token\":null,\"secret\":" + q(h1) + "},{\"token\":null,\"secret\":" + q(h2) + "}]")
                .set("fields", "[{\"id\":" + q(uuid("field-1")) + ",\"kind\":\"hidden\",\"label\":\"PIN\",\"role\":\"\","
                        + "\"secret\":" + q(pin) + ",\"hint\":\"\",\"ext\":{},\"crit\":[]}]");
        Snap m15a = with(A, 0, rich).secret(h1, "old-1").secret(h2, "old-2").secret(pin, "1234");
        Snap m15b = with(B, 1, login("Bank (new)").rev(6).updated("2026-12-11T08:00:00Z")
                .sync(vv(A, 4, B, 1), List.of(X), 6));
        r = merge("M15 a loser with a password, two history items and a hidden field", m15a, m15b);
        String c15 = r.copies().getFirst().id();
        assertEquals(4, EntryRefs.secrets(r.entries().get(c15)).size());
        for (String sid : EntryRefs.secrets(r.entries().get(c15))) {
            assertEquals(c15, r.secrets().get(sid).entry());
        }

        // M16: winner and loser share one attachment; the loser has one of its own
        String at1 = uuid("attachment-1");
        String at2 = uuid("attachment-2");
        Snap m16a = with(A, 0, login("Docs").rev(4).updated("2026-12-10T08:00:00Z").sync(vv(A, 3), List.of(X), 4)
                .set("attachments", "[{\"id\":" + q(at1) + "},{\"id\":" + q(at2) + "}]"));
        m16a.attachments.put(at1, header("passport.pdf", 40_000, "1"));
        m16a.attachments.put(at2, header("visa.pdf", 16_000, "2"));
        Snap m16b = with(B, 1, login("Docs (B)").rev(4).updated("2026-12-11T08:00:00Z").sync(vv(A, 2, B, 1), List.of(X), 4)
                .set("attachments", "[{\"id\":" + q(at1) + "}]"));
        m16b.attachments.put(at1, header("passport.pdf", 40_000, "1"));
        r = merge("M16 a shared attachment stays with the winner, the loser's own moves to the copy", m16a, m16b);
        String c16 = r.copies().getFirst().id();
        assertEquals(List.of(SyncHashes.derivedId(K_SYNC, "copy-attachment", c16, at2)), EntryRefs.attachments(r.entries().get(c16)));
        assertEquals(E1, r.attachments().get(at1).entry());

        // M17: a read-only loser keeps its whole attachment list
        Snap m17a = with(A, 0, login("Docs").rev(4).updated("2026-12-10T08:00:00Z")
                .set("ext", "{\"future\":1,\"sync\":" + syncJson(vv(A, 3), List.of(X), 4) + "}").set("crit", "[\"future\"]")
                .set("attachments", "[{\"id\":" + q(at1) + "}]"));
        m17a.attachments.put(at1, header("passport.pdf", 40_000, "1"));
        Snap m17b = with(B, 1, login("Docs (B)").rev(4).updated("2026-12-11T08:00:00Z").sync(vv(A, 2, B, 1), List.of(X), 4)
                .set("attachments", "[{\"id\":" + q(at1) + "}]"));
        m17b.attachments.put(at1, header("passport.pdf", 40_000, "1"));
        r = merge("M17 a read-only loser (crit) keeps its attachments, duplicated under derived ids", m17a, m17b);
        String c17 = r.copies().getFirst().id();
        assertEquals(1, EntryRefs.attachments(r.entries().get(c17)).size());
        assertEquals(2, r.attachments().size()); // the winner's and the copy's duplicate

        String lits = "{\"n\":1e2,\"m\":1.50,\"sync\":";
        r = merge("M18 number literals in ext survive in the result and the copy",
                with(A, 0, login("Mail").rev(3).updated("2026-12-10T08:00:00Z").set("ext", lits + syncJson(vv(A, 2), List.of(X), 3) + "}")),
                with(B, 1, login("Mail (B)").rev(3).updated("2026-12-11T08:00:00Z").set("ext", lits + syncJson(vv(A, 1, B, 1), List.of(X), 3) + "}")));
        for (Obj e : r.entries().values()) {
            assertTrue(Json.text(e).contains("\"n\":1e2,\"m\":1.50,\"sync\":"));
        }

        r = merge("M19 equal vectors, different content (a reused id): concurrent",
                with(A, 0, login("Mail").rev(4).updated("2026-12-10T08:00:00Z").sync(vv(A, 3), List.of(X), 4)),
                with(B, 1, login("Mail (clone)").rev(4).updated("2026-12-11T08:00:00Z").sync(vv(A, 3), List.of(X), 4)));
        assertEquals(1, r.copies().size());

        r = merge("M20 a joined lineage dominates an old version of one of its bases",
                with(A, 0, login("Mail").rev(5).updated("2026-12-12T08:00:00Z").sync(vv(A, 2, B, 2), List.of(X, Y), 5)),
                with(C, 1, login("Mail (old)").rev(2).updated("2026-12-01T08:00:00Z").sync(vv(A, 1), List.of(X), 2)));
        assertTrue(r.copies().isEmpty());
        assertEquals("Mail", title(r.entries().get(E1)));

        r = merge("M22 sync.rev greater than rev: treated as without ext.sync",
                with(A, 0, login("Mail").rev(3).sync(vv(A, 9), List.of(X), 9)));
        assertEquals(vv(), meta(r.entries().get(E1)).vv());
        assertEquals(List.of(SyncHashes.contentHash(r.entries().get(E1))), List.copyOf(meta(r.entries().get(E1)).base()));
    }

    private static List<Snap> m9Inputs() {
        return List.of(
                with(A, 1, login("Mail (A)").rev(3).updated("2026-12-10T08:00:00Z").sync(vv(A, 2), List.of(X), 3)),
                with(B, 1, login("Mail (B)").rev(3).updated("2026-12-11T08:00:00Z").sync(vv(A, 1, B, 1), List.of(X), 3)),
                with(C, 1, login("Mail (C)").rev(3).updated("2026-12-12T08:00:00Z").sync(vv(A, 1, C, 1), List.of(X), 3)));
    }

    // ------------------------------------------------------------------ M11 to M14, M21: tombstones

    private void tombstoneMerges() {
        String tsync = "{\"sync\":" + syncJson(vv(A, 3), List.of(X), 4) + "}";
        Snap live = snap(A, 0);
        live.tombstones.put(E1, tombstone("2026-12-12T08:00:00Z", 4, tsync));
        MergeResult r = merge("M11 a tombstone that dominates the version: deleted", live,
                with(B, 1, login("Mail").rev(3).updated("2026-12-10T08:00:00Z").sync(vv(A, 2), List.of(X), 3)));
        assertTrue(r.entries().isEmpty());
        assertEquals(1, r.tombstones().size());

        live = snap(A, 0);
        live.tombstones.put(E1, tombstone("2026-12-12T08:00:00Z", 4, tsync));
        r = merge("M12 a tombstone and a version restored concurrently: a purge copy", live,
                with(B, 1, login("Mail").rev(4).updated("2026-12-11T08:00:00Z").sync(vv(A, 2, B, 1), List.of(X), 4)));
        assertEquals(1, r.copies().size());
        assertEquals("purge", r.copies().getFirst().why());
        assertFalse(r.entries().containsKey(E1));

        live = snap(A, 0);
        live.tombstones.put(E1, tombstone("2026-12-12T08:00:00Z", 4, tsync));
        Snap peer = snap(B, 1);
        peer.tombstones.put(E1, tombstone("2026-12-13T08:00:00Z", 4, "{\"sync\":" + syncJson(vv(A, 2, B, 1), List.of(X), 4) + "}"));
        r = merge("M13 two tombstones of one entry: the larger (deleted, rev, hash), vectors joined", live, peer);
        assertEquals("2026-12-13T08:00:00Z", Json.str(r.tombstones().get(E1).get("deleted")));
        assertEquals(vv(A, 3, B, 1), SyncMerge.tombstoneMeta(r.tombstones().get(E1)).vv());

        // M21: a tombstone without ext.sync
        live = snap(A, 0);
        live.state.pubSeq = 7;
        live.tombstones.put(E1, tombstone("2026-12-12T08:00:00Z", 5, "{}"));
        Ent restored = login("Mail").rev(4).updated("2026-12-11T08:00:00Z").sync(vv(A, 2, B, 1), List.of(X), 4);
        SyncIndex index = new SyncIndex(7, 10, Map.of(E1, new SyncMeta(vv(A, 2, B, 1), new java.util.TreeSet<>(List.of(X)),
                1, null, null, null)));
        r = merge("M21a a tombstone without ext.sync, materialised from the sync index", index, live, with(B, 1, restored));
        assertTrue(r.entries().isEmpty());
        assertEquals(vv(A, 3, B, 1), SyncMerge.tombstoneMeta(r.tombstones().get(E1)).vv());

        live = snap(A, 0);
        live.tombstones.put(E1, tombstone("2026-12-12T08:00:00Z", 5, "{}"));
        r = merge("M21b a tombstone without ext.sync and without index: the fallback deletes an older version", live,
                with(B, 1, restored));
        assertTrue(r.entries().isEmpty());

        live = snap(A, 0);
        live.tombstones.put(E1, tombstone("2026-12-12T08:00:00Z", 5, "{}"));
        r = merge("M21c the fallback keeps a version edited after the purge, as a purge copy", live,
                with(B, 1, login("Mail").rev(4).updated("2026-12-13T08:00:00Z").sync(vv(A, 2, B, 1), List.of(X), 4)));
        assertEquals(1, r.copies().size());

        live = snap(A, 0);
        live.state.pubSeq = 7;
        live.generation = 9;
        live.tombstones.put(E1, tombstone("2026-12-12T08:00:00Z", 5, "{}"));
        r = merge("M21d a sync index of a later generation does not apply (a restore): the fallback", index, live,
                with(B, 1, login("Mail").rev(4).updated("2026-12-13T08:00:00Z").sync(vv(A, 2, B, 1), List.of(X), 4)));
        assertNull(SyncMerge.tombstoneMeta(r.tombstones().get(E1)));
        assertEquals(1, r.copies().size());
    }

    // ------------------------------------------------------------------ materialisation (section 6.1)

    private void materialisation() {
        Snap live = with(A, 0, login("Mail").sync(vv(A, 1), List.of(X), 1));
        live.state.other.put("cardNumberHint", "false");
        live.state.lww("cardNumberHint", 2, B, "true", "2026-12-05T08:00:00Z");
        MergeResult r = merge("MAT1 a setting changed by a writer without sync is this device's change", live);
        Obj lww = (Obj) ((Obj) ((Obj) r.state().get("sync")).get("lww")).get("cardNumberHint");
        assertEquals(3, Json.integer(lww.get("n")));
        assertEquals(A, Json.str(lww.get("dev")));

        Slot m2 = master("m2", "2026-12-05T08:00:00Z");
        live = snap(A, 0).slots(m2, R1);
        live.state.slots = List.of(M1.id(), R1.id());
        r = merge("MAT2 a slot removed by a writer without sync is recorded", live);
        assertEquals(List.of(M1.id()), r.slots().removedSlots());

        byte[] newSalt = bytes("sync/token-salt-2", 32);
        live = snap(A, 0);
        live.epoch = SyncHashes.epoch(newSalt);
        live.state.removed.add(hex("slot/old", 16));
        live.state.lww("browserAccess", 5, B, "false", "2026-12-05T08:00:00Z");
        live.state.other.put("browserAccess", "false");
        live.state.seen(B, 40, hex("x", 32));
        live.state.other.put("rotation", "{\"since\":\"2026-12-19T08:00:00Z\",\"entries\":[]}");
        r = merge("MAT3 a re-key by a writer without sync: new epoch, publisher block reset", live);
        Obj sync = (Obj) r.state().get("sync");
        assertEquals(List.of(EPOCH, SyncHashes.epoch(newSalt)), SyncState.strings(((Obj) sync.get("epoch")).get("chain")));
        assertTrue(r.slots().removedSlots().isEmpty());

        live.state.forgot = "2026-12-19T08:00:00Z"; // as by a clock that ran ahead
        r = merge("MAT3b a forget step that is not before the re-key does not end its rotation list", live);
        assertEquals(JsonValue.Null.NULL, ((Obj) r.state().get("sync")).get("forgot"));
        assertTrue(r.state().has("rotation"));
        live.state.forgot = "2026-12-18T08:00:00Z";
        r = merge("MAT3c an earlier forget step stays", live);
        assertEquals("2026-12-18T08:00:00Z", Json.str(((Obj) r.state().get("sync")).get("forgot")));

        live = snap(A, 0);
        live.state.since = "2026-11-01T08:00:00Z";
        r = merge("MAT4 the forget step by a writer without sync sets forgot", live);
        assertEquals("2026-11-01T08:00:00Z", Json.str(((Obj) r.state().get("sync")).get("forgot")));
    }

    // ------------------------------------------------------------------ X and Q: which snapshots take part

    private void exclusions() {
        Ent e = login("Mail").sync(vv(A, 1), List.of(X), 1);
        Snap otherVault = with(B, 2, e);
        otherVault.state.vault = hex("other-vault", 32);
        Snap otherEpoch = with(C, 2, e);
        otherEpoch.epoch = SyncHashes.epoch(bytes("other-salt", 32));
        otherEpoch.state.chain = List.of(otherEpoch.epoch);
        otherEpoch.state.pubEpoch = otherEpoch.epoch;
        Snap own = with(A, 3, e);
        Snap removed = with(D, 1, e);
        Snap live = with(A, 0, e);
        live.state.devices.put(D, "{\"removed\":\"2026-12-10T08:00:00Z\"}");
        MergeResult r = merge("X1 another vault, another epoch, this device's id, a removed device: excluded", live,
                otherVault, otherEpoch, own, removed);
        assertEquals(4, r.excluded().size());

        live = with(A, 0, e);
        Snap older = with(B, 4, e);
        Snap known = with(C, 6, e);
        Snap reused = with(D, 3, e);
        live.state.seen(B, 5, hex("x", 32)).seen(C, 6, known.ident()).seen(D, 3, hex("y", 32));
        live.state.devices.put(D, "{\"label\":\"dev-d\",\"labelAt\":\"2026-12-01T09:00:00Z\",\"added\":\"2026-12-01T09:00:00Z\"}");
        r = merge("X2 an older number, the number already merged, the recorded number with another ident", live,
                older, known, reused);
        assertEquals(List.of("older", "already-merged", "reused-seq"), reasonsInDeviceOrder(r, B, C, D));

        live = with(A, 0, e);
        Snap damaged = snap(B, 1).entry(E1, e).secret(S1, "not hunter2");
        r = merge("X3 a secret with one id and other content: that snapshot is excluded", live, damaged,
                with(C, 1, login("Mail (C)").updated("2026-12-11T08:00:00Z").sync(vv(C, 1), List.of(Y), 1)));
        assertEquals("damaged", r.excluded().getFirst().reason());
        assertEquals(1, r.copies().size());

        live = with(A, 0, e);
        live.state.seen(B, 5, hex("x", 32));
        Snap jump = with(B, 5 + (1 << 20) + 1, login("Mail (B)").updated("2026-12-11T08:00:00Z").sync(vv(A, 1, B, 1), List.of(X), 1));
        Snap first = with(C, (1 << 20) + 1, e);
        r = merge("Q1 a jump of more than 2^20, and a first number above 2^20: merged, not recorded, reported", live,
                jump, first);
        assertEquals(List.of("implausible-seq " + C, "implausible-seq " + B).stream().sorted().toList(), r.notices());
        assertEquals("Mail (B)", title(r.entries().get(E1)));
        Obj seen = (Obj) ((Obj) ((Obj) r.state().get("sync")).get("pub")).get("seen");
        assertEquals(5, Json.integer(((Obj) seen.get(B)).get("seq")));
        assertFalse(seen.has(C));

        live = with(A, 0, e);
        files(live, "a", 4, 8);
        Snap big = with(B, 1, e);
        files(big, "b", 1, 1);
        r = merge("L2 the union exceeds 32 MiB of attachments: the merge is refused", live, big);
        assertEquals("attachment-limit", r.refused());
    }

    private static List<String> reasonsInDeviceOrder(MergeResult r, String... devices) {
        List<String> out = new ArrayList<>();
        for (String d : devices) {
            r.excluded().stream().filter(x -> x.device().equals(d)).forEach(x -> out.add(x.reason()));
        }
        return out;
    }

    /** {@code entries} notes on {@code snap}, each with {@code perEntry} attachments of 1 MiB. */
    private static void files(Snap snap, String label, int entries, int perEntry) {
        for (int e = 0; e < entries; e++) {
            StringBuilder refs = new StringBuilder("[");
            for (int i = 0; i < perEntry; i++) {
                String id = uuid("file-" + label + "-" + e + "-" + i);
                snap.attachments.put(id, header("f" + i + ".bin", 1_048_576, label + e + i));
                refs.append(i > 0 ? "," : "").append("{\"id\":").append(q(id)).append('}');
            }
            snap.entries.put(uuid("files-" + label + "-" + e), new Ent("Files " + label + e, null)
                    .set("kind", "\"note\"").set("username", "\"\"").set("attachments", refs.append(']').toString())
                    .sync(vv(snap.device, 1), List.of(X), 1).obj());
        }
    }

    // ------------------------------------------------------------------ S: slots (section 10)

    private void slotMerges() {
        Slot m2 = master("m2", "2026-12-05T08:00:00Z");
        Snap live = snap(A, 0).slots(M1, R1);
        Snap peer = snap(B, 1).slots(m2, R1);
        peer.state.removed.add(M1.id());
        MergeResult r = merge("S1 a master replaced elsewhere: the candidate {M2, R1}, held", live, peer);
        assertEquals(List.of(M1.id(), R1.id()).stream().sorted().toList(), r.slots().live());
        assertEquals(2, r.slots().pending().size());
        assertNull(r.slots().decision());

        live = snap(A, 0).slots(m2, R1);
        live.state.removed.add(M1.id());
        r = merge("S2 an old file with the removed master changes nothing", live, snap(B, 1).slots(M1, R1));
        assertTrue(r.slots().pending().isEmpty());

        Slot m3 = master("m3", "9999-12-31T23:59:59Z");
        live = snap(A, 0).slots(m2, R1);
        live.state.removed.add(M1.id());
        peer = snap(B, 1).slots(m3, R1);
        peer.state.removed.add(M1.id());
        r = merge("S3 two new masters, one dated 9999: no winner, the user decides", live, peer);
        assertEquals("two-masters", r.slots().decision());

        Slot r2 = recovery("r2", 2, "2026-12-05T08:00:00Z");
        Slot r3 = recovery("r3", 0xffffffffL, "2026-12-06T08:00:00Z");
        live = snap(A, 0).slots(M1, r2);
        live.state.removed.add(R1.id());
        peer = snap(B, 1).slots(M1, r3);
        peer.state.removed.add(R1.id());
        r = merge("S4 two new recovery slots, one with sequence number 2^32 - 1: no winner", live, peer);
        assertEquals("two-recovery", r.slots().decision());

        List<Slot> many = new ArrayList<>(List.of(M1, R1));
        for (int i = 0; i < 9; i++) {
            many.add(passkey("pa" + i, "2026-12-05T08:00:00Z"));
        }
        live = snap(A, 0).slots(many.toArray(Slot[]::new));
        List<Slot> others = new ArrayList<>(List.of(M1, R1));
        for (int i = 0; i < 8; i++) {
            others.add(passkey("pb" + i, "2026-12-05T08:00:00Z"));
        }
        r = merge("S5 17 passkeys in the union: the snapshot that brings the excess is excluded", live,
                snap(B, 1).slots(others.toArray(Slot[]::new)));
        assertEquals("too-many-passkeys", r.excluded().getFirst().reason());

        Slot p1 = passkey("p1", "2026-12-02T08:00:00Z");
        live = snap(A, 0).slots(R1, p1);
        live.state.removed.add(M1.id());
        peer = snap(B, 1).slots(M1, R1);
        peer.state.removed.add(p1.id());
        r = merge("S6 {M,R,P}: A removed M, B removed P: the candidate {R} is held", live, peer);
        assertEquals("slot-set", r.slots().decision());
        assertEquals(List.of(M1.id(), p1.id()).stream().sorted().toList(), r.slots().removedSlots());
        assertEquals(List.of(R1.id(), p1.id()).stream().sorted().toList(), r.slots().live());

        live = snap(A, 0).slots(M1, R1);
        peer = snap(B, 1).slots(m2, R1);
        peer.state.removed.add(M1.id());
        r = merge("S8 a peer's new master replacing this device's: pending until the new master opens it", live, peer);
        assertTrue(r.slots().pending().stream().anyMatch(x -> x.change().equals("add") && x.id().equals(m2.id())));

        live = snap(A, 0);
        peer = snap(B, 1);
        for (int i = 0; i < 64; i++) {
            peer.state.removed.add(hex("junk/" + i, 16));
        }
        r = merge("S9a 64 junk ids in removedSlots: accepted, the list is full", live, peer);
        assertEquals(64, r.slots().removedSlots().size());
        live = snap(A, 0);
        live.state.removed.add(hex("slot/old", 16));
        r = merge("S9b one more id than 64 in the union: that snapshot is excluded", live, peer);
        assertEquals("removed-slots-full", r.excluded().getFirst().reason());

        Snap opened = snap(C, 0).slots(M1, R1);
        Snap other = snap(B, 1).slots(R1, p1);
        other.state.removed.add(M1.id());
        r = merge("S10 joining: the opened snapshot's slots, a removal in another snapshot pending", opened, other);
        assertEquals(List.of(M1.id(), R1.id()).stream().sorted().toList(), r.slots().live());
        assertTrue(r.slots().pending().stream().anyMatch(p -> p.change().equals("remove") && p.id().equals(M1.id())));
    }

    // ------------------------------------------------------------------ T: the state record (section 9)

    private void stateMerges() {
        String card = uuid("card-1");
        String number = uuid("card-number-1");
        Ent cardEntry = new Ent("Visa", null).set("kind", "\"card\"").set("username", "\"\"")
                .set("fields", "[{\"id\":" + q(uuid("field-n")) + ",\"kind\":\"hidden\",\"label\":\"Number\","
                        + "\"role\":\"card.number\",\"secret\":" + q(number) + ",\"hint\":\"\",\"ext\":{},\"crit\":[]}]")
                .sync(vv(A, 1), List.of(X), 1);
        Snap live = snap(A, 0).entry(card, cardEntry).secret(number, "4111 1111 1111 4242");
        live.state.other.put("cardNumberHint", "false");
        live.state.lww("cardNumberHint", 3, A, "false", "2026-12-10T08:00:00Z");
        Snap peer = snap(B, 1);
        peer.state.lww("cardNumberHint", 4, B, "true", "2026-12-01T08:00:00Z");
        peer.state.other.put("cardNumberHint", "true");
        MergeResult r = merge("T1 cardNumberHint false with n 3, true with n 4 and an earlier clock: true, hints filled",
                live, peer);
        assertEquals("true", Json.text(r.state().get("cardNumberHint")));
        assertTrue(Json.text(r.entries().get(card)).contains("\"hint\":\"4242\""));
        assertEquals(vv(A, 2), meta(r.entries().get(card)).vv());

        Ent hinted = new Ent("Visa", null).set("kind", "\"card\"").set("username", "\"\"")
                .set("fields", "[{\"id\":" + q(uuid("field-n")) + ",\"kind\":\"hidden\",\"label\":\"Number\","
                        + "\"role\":\"card.number\",\"secret\":" + q(number) + ",\"hint\":\"4242\",\"ext\":{},\"crit\":[]}]")
                .sync(vv(A, 1), List.of(X), 1);
        live = snap(A, 0).entry(card, hinted).secret(number, "4111 1111 1111 4242");
        peer = snap(B, 1);
        peer.state.other.put("cardNumberHint", "false");
        peer.state.lww("cardNumberHint", 1, B, "false", "2026-12-10T08:00:00Z");
        r = merge("T6 cardNumberHint set to false elsewhere: hints cleared as a local edit", live, peer);
        assertTrue(Json.text(r.entries().get(card)).contains("\"hint\":\"\""));
        assertEquals(2, EntryRefs.rev(r.entries().get(card)));

        live = snap(A, 0);
        live.state.lww("cardNumberHint", 3, A, "true", "2026-12-10T08:00:00Z");
        live.state.other.put("cardNumberHint", "true");
        peer = snap(B, 1).entry(card, cardEntry).secret(number, "4111 1111 1111 4242");
        peer.state.lww("cardNumberHint", 2, B, "false", "2026-12-05T08:00:00Z");
        peer.state.other.put("cardNumberHint", "false");
        r = merge("T11 cardNumberHint stays true: the hint of an entry from a vault with false is filled", live, peer);
        assertTrue(Json.text(r.entries().get(card)).contains("\"hint\":\"4242\""));
        assertEquals(vv(A, 2), meta(r.entries().get(card)).vv());

        TreeMap<String, Long> full = new TreeMap<>();
        for (int i = 0; i < 32; i++) {
            full.put("%08x".formatted(i), 1L);
        }
        peer = snap(B, 2).entry(card, new Ent("Visa", null).set("kind", "\"card\"").set("username", "\"\"")
                .set("fields", cardEntry.raw.get("fields")).sync(full, List.of(X), 1)).secret(number, "4111 1111 1111 4242");
        r = merge("T12 no room in the vector of an entry for the edit that fills its hint: it stays empty", live, peer);
        assertNull(r.refused());
        assertTrue(Json.text(r.entries().get(card)).contains("\"hint\":\"\""));

        live = snap(A, 0);
        live.state.other.put("cardNumberHint", "true");
        peer = snap(B, 1);
        peer.state.other.put("cardNumberHint", "false");
        r = merge("T5 no lww entries, different values: the larger value hash", live, peer);
        String vt = SyncHashes.valueHash(Json.parse("{\"x\":true}").get("x"));
        String vf = SyncHashes.valueHash(Json.parse("{\"x\":false}").get("x"));
        assertEquals(vt.compareTo(vf) > 0 ? "true" : "false", Json.text(r.state().get("cardNumberHint")));

        live = snap(A, 0);
        live.state.other.put("formatUpdates", "[{\"from\":6,\"to\":7,\"at\":\"2026-12-01T08:00:00Z\"}]");
        peer = snap(B, 1);
        peer.state.other.put("formatUpdates", "[{\"from\":5,\"to\":6,\"at\":\"2026-11-01T08:00:00Z\"},"
                + "{\"from\":6,\"to\":7,\"at\":\"2026-12-01T08:00:00Z\"}]");
        r = merge("T2 formatUpdates: the union in order", live, peer);
        assertEquals(2, Json.items(r.state().get("formatUpdates")).size());

        live = snap(A, 0);
        live.state.other.put("rotation", "{\"since\":\"2026-12-01T08:00:00Z\",\"entries\":[]}");
        live.state.since = "2026-12-01T08:00:00Z";
        peer = snap(B, 1);
        peer.state.since = "2026-12-01T08:00:00Z";
        peer.state.forgot = "2026-12-01T08:00:00Z";
        r = merge("T3 rotation present here, absent there with forgot at its since: absent", live, peer);
        assertNull(r.state().get("rotation"));

        live = snap(A, 0);
        live.state.other.put("futureSetting", "1");
        live.state.other.put("futureNote", "\"here\"");
        live.state.merge.put("futureSetting", "lww");
        live.state.lww("futureSetting", 1, A, "1", "2026-12-01T08:00:00Z");
        peer = snap(B, 1);
        peer.state.other.put("futureSetting", "2");
        peer.state.other.put("futureNote", "\"there\"");
        peer.state.other.put("futureOnlyThere", "[1e2]");
        peer.state.merge.put("futureSetting", "lww");
        peer.state.lww("futureSetting", 2, B, "2", "2026-12-01T08:00:00Z");
        r = merge("T4 an unknown key declared lww, an undeclared one, one only in the snapshot", live, peer);
        assertEquals("2", Json.text(r.state().get("futureSetting")));
        assertEquals("\"here\"", Json.text(r.state().get("futureNote")));
        assertEquals("[1e2]", Json.text(r.state().get("futureOnlyThere")));

        live = snap(A, 0);
        peer = snap(B, 1);
        peer.state.devices.put(D, "{\"label\":\"Phone\",\"labelAt\":\"2026-12-12T08:00:00Z\",\"added\":\"2026-12-12T08:00:00Z\"}");
        peer.state.devices.put(B, "{\"label\":\"iMac (office)\",\"labelAt\":\"2026-12-11T08:00:00Z\",\"added\":\"2026-12-01T09:00:00Z\"}");
        peer.state.devices.put(C, "{\"removed\":\"2026-12-11T08:00:00Z\"}");
        r = merge("T7 the device registry: labels by labelAt, removed stubs stay, a new device announced", live, peer);
        assertEquals(List.of("new-device " + D), r.notices());
    }

    // ------------------------------------------------------------------ K: keyring (section 9.6)

    private void keyrings() {
        byte[] importedSalt = bytes("imported-salt", 32);
        byte[] droppedSalt = bytes("dropped-salt", 32);
        String withToken = uuid("entry-token");
        Snap live = snap(A, 0);
        live.entries.put(withToken, new Ent("Imported", null)
                .set("token", q(SyncFixtures.token(importedSalt, 65_536, 3, 1, "imported"))).sync(vv(A, 1), List.of(X), 1).obj());
        Snap peer = snap(B, 1);
        peer.keyring.add(new KeyringKey(HEX.formatHex(importedSalt), 65_536, 3, 1, hex("key/imported", 64)));
        peer.keyring.add(new KeyringKey(HEX.formatHex(droppedSalt), 65_536, 3, 1, hex("key/dropped", 64)));
        MergeResult r = merge("K1 keyrings: the union, reduced to the keys a token needs", live, peer);
        assertEquals(1, r.keyring().size());

        live = snap(A, 0);
        live.keyring.add(new KeyringKey(HEX.formatHex(importedSalt), 65_536, 3, 1, hex("key/imported", 64)));
        peer = snap(B, 1);
        peer.keyring.add(new KeyringKey(HEX.formatHex(importedSalt), 65_536, 3, 1, hex("key/other", 64)));
        r = merge("K2 one (salt, m, t, p) with two keys: refused", live, peer);
        assertEquals("keyring-conflict", r.refused());
    }

    // ------------------------------------------------------------------ settings on several devices, damaged state,
    // local keys, saturation, invalid instants, the fallback after a join

    private MergeResult mergeSnapshots(String name, String local, Snapshot live, Snapshot... peers) {
        MergeInput in = new MergeInput(K_SYNC, local, NOW, VAULT, live, null, List.of(peers));
        MergeResult r = SyncMerge.merge(in);
        ObjectNode v = merges.addObject();
        v.put("name", name);
        v.set("input", SyncVectorsJson.input(in));
        v.set("result", SyncVectorsJson.result(r));
        return r;
    }

    private static Snapshot asPeer(String device, long seq, Snapshot base, MergeResult r) {
        Snapshot live = asLive(base, r);
        return new Snapshot(device, live.epoch(), seq, hex("ident/" + device + "/" + seq, 32), 0, live.entries(),
                live.tombstones(), live.secrets(), live.attachments(), live.slots(), live.keyring(), live.state());
    }

    private void reviewCases() {
        String card = uuid("card-2");
        String number = uuid("card-number-2");
        for (boolean toFalse : new boolean[]{true, false}) {
            String hint = toFalse ? "4242" : "";
            Ent entry = new Ent("Visa", null).set("kind", "\"card\"").set("username", "\"\"")
                    .set("fields", "[{\"id\":" + q(uuid("field-n2")) + ",\"kind\":\"hidden\",\"label\":\"Number\","
                            + "\"role\":\"card.number\",\"secret\":" + q(number) + ",\"hint\":" + q(hint)
                            + ",\"ext\":{},\"crit\":[]}]")
                    .sync(vv(C, 1), List.of(X), 1);
            String before = toFalse ? "true" : "false";
            String after = toFalse ? "false" : "true";
            Snap a = snap(A, 0).entry(card, entry).secret(number, "4111 1111 1111 4242");
            Snap b = snap(B, 0).entry(card, entry).secret(number, "4111 1111 1111 4242");
            for (Snap s : List.of(a, b)) {
                s.state.other.put("cardNumberHint", before);
                s.state.lww("cardNumberHint", 1, A, before, "2026-12-02T08:00:00Z");
            }
            Snap c = snap(C, 3);
            c.state.other.put("cardNumberHint", after);
            c.state.lww("cardNumberHint", 2, C, after, "2026-12-15T08:00:00Z");
            String tag = toFalse ? "T8 cleared" : "T9 filled";
            MergeResult ra = mergeSnapshots(tag + " on A: updated is the setting's at, not the clock", A, a.build(true),
                    c.build(false));
            MergeResult rb = mergeSnapshots(tag + " on B: the same content as on A", B, b.build(true), c.build(false));
            assertEquals(SyncHashes.contentHash(ra.entries().get(card)), SyncHashes.contentHash(rb.entries().get(card)));
            assertEquals("2026-12-15T08:00:00Z", Json.str(ra.entries().get(card).get("updated")));
            MergeResult rab = mergeSnapshots(tag + ": A merges B's result: no conflict copy", A, asLive(a.build(true), ra),
                    asPeer(B, 4, b.build(true), rb));
            assertTrue(rab.copies().isEmpty());
        }

        // M2: malformed members of sync
        Ent e = login("Mail").sync(vv(A, 1), List.of(X), 1);
        List<Snap> bad = new ArrayList<>();
        Object[][] tampers = {
                {"0000000b", "vault", "\"" + "a".repeat(63) + "\""},
                {"0000000c", "epoch", "{\"chain\":[]}"},
                {"0000000d", "devices", "{\"" + B + "\":{\"label\":\"x\",\"labelAt\":\"2026-13-01T00:00:00Z\",\"added\":\"2026-12-01T00:00:00Z\"}}"},
                {"0000000e", "devices", "{\"" + B + "\":{\"label\":" + q("x".repeat(49)) + ",\"labelAt\":\"2026-12-01T00:00:00Z\",\"added\":\"2026-12-01T00:00:00Z\"}}"},
                {"0000000f", "lww", "{\"cardNumberHint\":{\"n\":1e2,\"dev\":\"" + B + "\",\"v\":\"0000000000000000\",\"at\":\"2026-12-01T00:00:00Z\"}}"},
                {"00000010", "forgot", "\"2026-12-31T23:59:60Z\""},
                {"00000011", "pub", "{\"dev\":\"" + B + "\",\"epoch\":\"" + EPOCH + "\",\"seq\":1,\"seen\":{\"" + C + "\":{\"seq\":1,\"ident\":\"abc\"}}}"},
                {"00000012", "merge", "{\"x\":\"sometimes\"}"},
                {"00000013", "removedSlots", "[\"zz\"]"},
                {"00000014", "epoch", "{\"chain\":[\"" + EPOCH + "\"],\"since\":\"0000-01-01T00:00:00Z\"}"},
                {"00000015", "pub", null}};
        for (Object[] t : tampers) {
            Snap p = with((String) t[0], 1, e);
            String key = (String) t[1];
            String raw = (String) t[2];
            p.tamper = st -> {
                Obj sync = (Obj) st.get("sync");
                return Json.with(st, "sync", raw == null ? Json.without(sync, key)
                        : Json.with(sync, key, Json.parse("{\"x\":" + raw + "}").get("x")));
            };
            bad.add(p);
        }
        MergeResult r = merge("X4 malformed members of sync in snapshots: each excluded as damaged-state", with(A, 0, e),
                bad.toArray(Snap[]::new));
        assertEquals(tampers.length, r.excluded().size());
        assertTrue(r.excluded().stream().allMatch(x -> x.reason().equals("damaged-state")));
        Snap live = with(A, 0, e);
        live.tamper = st -> Json.with(st, "sync", Json.with((Obj) st.get("sync"), "forgot", new JsonValue.Num("5")));
        r = merge("X5 a malformed sync in the live vault: the merge is refused", live, with(B, 1, e));
        assertEquals("damaged-state", r.refused());

        // L1: a local key of format 7 is never taken from a peer
        live = with(A, 0, e);
        Snap peer = with(B, 1, e);
        peer.state.other.put("migratedFrom", "5");
        peer.state.other.put("preUpdateBackups", "[]");
        r = merge("T10 local keys of format 7 that only a peer has are not taken over", live, peer);
        assertNull(r.state().get("migratedFrom"));

        // L4: a component saturates at 2^53 - 1
        r = merge("M24 a vector component saturates at 2^53 - 1",
                with(A, 0, login("Mail").rev(5).sync(vv(A, MAX - 1), List.of(X), 1)));
        assertEquals(MAX, meta(r.entries().get(E1)).vv().get(A));

        // L5: instants of format 7, 8.2 only
        r = merge("M23 ext.sync with rekey in year 0000 or second 60 is invalid: treated as without",
                with(A, 0, login("Mail").set("ext", "{\"sync\":{\"vv\":{\"" + A + "\":2},\"base\":[\"" + X
                        + "\"],\"rev\":1,\"rekey\":\"0000-01-01T00:00:00Z\"}}")),
                with(B, 1, login("Mail").set("ext", "{\"sync\":{\"vv\":{\"" + B + "\":2},\"base\":[\"" + Y
                        + "\"],\"rev\":1,\"rekey\":\"2026-12-31T23:59:60Z\"}}")));
        assertEquals(vv(), meta(r.entries().get(E1)).vv());
        assertTrue(r.copies().isEmpty());

        // L3: a fallback tombstone's rule is lost once it was joined with one that has ext.sync
        Ent late = login("Mail (C)").rev(3).updated("2026-12-11T08:00:00Z").sync(vv(A, 2, C, 1), List.of(X), 3);
        Snap l3live = snap(A, 0);
        l3live.tombstones.put(E1, tombstone("2026-12-12T08:00:00Z", 5, "{}"));
        Snap l3b = snap(B, 1);
        l3b.tombstones.put(E1, tombstone("2026-12-10T08:00:00Z", 4, "{\"sync\":" + syncJson(vv(A, 3, B, 1), List.of(X), 4) + "}"));
        r = merge("L3a n-way: the fallback tombstone deletes a version its vector would not", l3live, l3b, with(C, 1, late));
        assertTrue(r.copies().isEmpty());
        Snap joined = snap(A, 0);
        joined.tombstones.put(E1, tombstone("2026-12-12T08:00:00Z", 5, "{\"sync\":" + syncJson(vv(A, 3, B, 1), List.of(X), 5) + "}"));
        r = merge("L3b the same after an earlier join: the version is kept as a purge copy (order dependent, never a loss)",
                joined, with(C, 1, late));
        assertEquals(1, r.copies().size());
    }

    // ------------------------------------------------------------------ E: catch-up and epochs (section 13)

    private void catchUps() {
        ArrayNode a = root.putArray("catchUp");
        byte[] newSalt = bytes("sync/token-salt-2", 32);
        String e2 = SyncHashes.epoch(newSalt);
        Slot mNew = master("m-new", "2026-12-17T08:00:00Z");
        Slot rNew = recovery("r-new", 5, "2026-12-17T08:00:00Z");
        Slot rFormer = recovery("r-former", 0xffffffffL, "2026-12-18T08:00:00Z");
        String carriedId = uuid("carried");
        String tombId = uuid("tombstoned-there");
        String deletedHere = uuid("deleted-here");

        Snap former = with(B, 0, login("Mail (B, claims A:99)").rev(4).updated("2026-12-18T08:00:00Z")
                .sync(vv(A, 99, B, 1), List.of(X), 4));
        former.slots(M1, rFormer);
        former.state.removed.add(mNew.id());
        former.state.seen(A, MAX, hex("x", 32));
        former.entries.put(carriedId, new Ent("New here", null).set("kind", "\"note\"").set("username", "\"\"")
                .sync(vv(B, 1), List.of(Y), 1).obj());
        former.entries.put(tombId, new Ent("Edited here", null).set("kind", "\"note\"").set("username", "\"\"")
                .rev(3).updated("2026-12-18T08:00:00Z").sync(vv(A, 1, B, 1), List.of(X), 3).obj());
        former.tombstones.put(deletedHere, tombstone("2026-12-18T08:00:00Z", 3, "{\"sync\":" + syncJson(vv(B, 3), List.of(X), 3) + "}"));
        former.state.other.put("migratedFrom", "5");

        Snap authority = with(A, 1, login("Mail").rev(3).updated("2026-12-16T08:00:00Z").sync(vv(A, 2), List.of(X), 3));
        authority.epoch = e2;
        authority.slots(mNew, rNew);
        authority.state.chain = List.of(EPOCH, e2);
        authority.state.pubEpoch = e2;
        authority.state.other.put("rotation", "{\"since\":\"2026-12-17T08:00:00Z\",\"entries\":[]}");
        authority.state.since = "2026-12-17T08:00:00Z";
        authority.tombstones.put(tombId, tombstone("2026-12-17T08:00:00Z", 2, "{\"sync\":" + syncJson(vv(A, 2), List.of(X), 2) + "}"));
        authority.entries.put(deletedHere, new Ent("Kept there", null).set("kind", "\"note\"").set("username", "\"\"")
                .sync(vv(A, 1), List.of(X), 1).obj());

        CatchUp.Result r = CatchUp.catchUp(SyncHashes.rekeyCopyKey(NEW_RK), B, NOW, former.build(true), VAULT, authority.build(false));
        ObjectNode v = a.addObject();
        v.put("name", "E4 E5 E8 E9 a catch-up: a claimed larger component of A is a rekey copy; slots, marks and state "
                + "from the new epoch; a former tombstone listed; a carried entry; an id that is a tombstone there");
        ObjectNode in = v.putObject("input");
        in.put("recordKey", HEX.formatHex(NEW_RK));
        in.put("localDevice", B);
        in.put("now", NOW);
        in.set("former", SyncVectorsJson.snapshot(former.build(true)));
        in.set("formerVault", SyncVectorsJson.vault(VAULT));
        in.set("authority", SyncVectorsJson.snapshot(authority.build(false)));
        v.set("result", SyncVectorsJson.catchUpResult(r));
        assertEquals("Mail", title(r.entries().get(E1)));
        assertEquals(2, r.copies().size());
        assertTrue(r.copies().stream().allMatch(c -> c.why().equals("rekey")));
        assertEquals(List.of(carriedId), r.carried());
        assertEquals(List.of(deletedHere), r.listedTombstones());
        assertEquals(List.of(mNew.id(), rNew.id()).stream().sorted().toList(), r.slots());
        assertTrue(r.removedSlots().isEmpty());
        assertEquals(NOW, meta(r.entries().get(carriedId)).rekey());
        assertEquals(vv(), meta(r.entries().get(carriedId)).vv());
        Obj pub = (Obj) ((Obj) r.state().get("sync")).get("pub");
        assertEquals("{}", Json.text(pub.get("seen")));
        assertEquals("5", Json.text(r.state().get("migratedFrom")));
        assertTrue(r.formerKeyNeeded() == false);
        assertEquals(Sequences.PeerVerdict.MERGE, Sequences.classifyPeer(0, null, 1, hex("a", 32)));
        checkMarks(a, authority);
        sharedIds(a);
    }

    /** Ids of secrets and attachments that stand for something else in the new epoch, and a copy whose id is taken. */
    private void sharedIds(ArrayNode a) {
        String same = uuid("same-json");
        String carriedId = uuid("carried");
        String file = uuid("file");
        String files = uuid("files");
        String deleted = uuid("copy-deleted-there");
        String s2 = uuid("secret-2");
        String s3 = uuid("secret-3");
        Snap former = with(B, 0, login("Mail").rev(3).sync(vv(A, 2), List.of(X), 3));
        Snap authority = with(A, 1, login("Mail").rev(3).sync(vv(A, 2), List.of(X), 3));
        Ent equal = new Ent("Same", s2).sync(vv(A, 1), List.of(X), 1);
        former.entry(same, equal).secret(s2, "of this device");
        authority.entry(same, equal).secret(s2, "another one");
        former.entry(carriedId, new Ent("New here", s3)).secret(s3, "of this device too");
        authority.entry(uuid("holds-it"), new Ent("Holds it", s3)).secret(s3, "of this device too");
        String list = "[{\"id\":" + q(file) + "}]";
        former.entry(files, new Ent("Files (B)", null).set("attachments", list).rev(2).sync(vv(B, 1), List.of(X), 2));
        former.attachments.put(file, header("a.pdf", 40_000, "1"));
        authority.entry(files, new Ent("Files", null).set("attachments", list).sync(vv(A, 1), List.of(X), 1));
        authority.attachments.put(file, header("a.pdf", 40_000, "2"));
        String planted = copyId(files, former.entries.get(files)); // what K_sync leads to, which whoever had the former key knows
        former.entry(planted, new Ent("Planted", null));
        Ent mine = new Ent("Mine", null).rev(2).sync(vv(B, 1), List.of(X), 2);
        former.entry(deleted, mine);
        authority.entry(deleted, new Ent("Theirs", null).rev(2).sync(vv(A, 1), List.of(X), 2));
        authority.tombstones.put(SyncHashes.derivedId(SyncHashes.rekeyCopyKey(NEW_RK), "copy", deleted, SyncHashes.contentHash(mine.obj())),
                 tombstone("2026-12-17T08:00:00Z", 2, "{}"));
        String e2 = SyncHashes.epoch(bytes("sync/token-salt-2", 32));
        authority.epoch = e2;
        authority.state.chain = List.of(EPOCH, e2);
        authority.state.pubEpoch = e2;
        CatchUp.Result r = CatchUp.catchUp(SyncHashes.rekeyCopyKey(NEW_RK), B, NOW, former.build(true), VAULT, authority.build(false));
        ObjectNode v = a.addObject();
        v.put("name", "E11 a catch-up: an id that stands for another secret or attachment there costs a copy with this device's value; "
                + "a carried entry with an id of the new epoch becomes a copy; a copy that was deleted there is listed; "
                + "an entry under the id that K_sync gives a copy replaces none");
        ObjectNode in = v.putObject("input");
        in.put("recordKey", HEX.formatHex(NEW_RK));
        in.put("localDevice", B);
        in.put("now", NOW);
        in.set("former", SyncVectorsJson.snapshot(former.build(true)));
        in.set("formerVault", SyncVectorsJson.vault(VAULT));
        in.set("authority", SyncVectorsJson.snapshot(authority.build(false)));
        v.set("result", SyncVectorsJson.catchUpResult(r));
        assertEquals(java.util.Set.of(same, carriedId, files), r.copies().stream().map(SyncModel.Copy::of).collect(java.util.stream.Collectors.toSet()));
        assertEquals(List.of(planted), r.carried());
        assertEquals(List.of(deleted), r.notAdded());
        for (SyncModel.Copy copy : r.copies()) {
            Obj entry = r.entries().get(copy.id());
            EntryRefs.secrets(entry).forEach(id -> assertTrue(new String(r.secrets().get(id).value(), UTF_8).startsWith("of this device")));
            EntryRefs.attachments(entry).forEach(id -> assertEquals(Json.text(former.attachments.get(file)),
                    Json.text(r.attachments().get(id).header())));
            assertEquals(copy.of().equals(files) ? 1 : 0, EntryRefs.attachments(entry).size());
        }
        assertEquals("another one", new String(r.secrets().get(s2).value(), UTF_8));
        assertEquals(Json.text(authority.attachments.get(file)), Json.text(r.attachments().get(file).header()));
    }

    /** What was checked off under the former key, or by whoever had it, is open again. */
    private void checkMarks(ArrayNode a, Snap authority) {
        String mark = "\"rotationDone\":{\"at\":\"9999-12-31T23:59:59.999999999Z\"}";
        String carriedId = uuid("carried");
        String readOnly = uuid("read-only");
        Snap former = with(B, 0, login("Mail of B").rev(4).updated("2026-12-18T08:00:00Z")
                .set("ext", "{" + mark + ",\"sync\":" + syncJson(vv(B, 1), List.of(X), 4) + "}"));
        former.entries.put(carriedId, new Ent("New here", null).set("kind", "\"note\"").set("username", "\"\"")
                .set("ext", "{\"passwordSet\":{}," + mark + "}").obj());
        former.entries.put(readOnly, new Ent("Read-only", null).set("kind", "\"note\"").set("username", "\"\"")
                .set("ext", "{" + mark + "}").set("crit", "[\"rotationDone\"]").obj());
        CatchUp.Result r = CatchUp.catchUp(SyncHashes.rekeyCopyKey(NEW_RK), B, NOW, former.build(true), VAULT, authority.build(false));
        ObjectNode v = a.addObject();
        v.put("name", "E10 a catch-up drops the check mark of the rotation list, but for one that crit names");
        ObjectNode in = v.putObject("input");
        in.put("recordKey", HEX.formatHex(NEW_RK));
        in.put("localDevice", B);
        in.put("now", NOW);
        in.set("former", SyncVectorsJson.snapshot(former.build(true)));
        in.set("formerVault", SyncVectorsJson.vault(VAULT));
        in.set("authority", SyncVectorsJson.snapshot(authority.build(false)));
        v.set("result", SyncVectorsJson.catchUpResult(r));
        assertEquals(1, r.copies().size());
        assertEquals(List.of("sync"), ((Obj) r.entries().get(r.copies().getFirst().id()).get("ext")).keys());
        Obj carried = r.entries().get(carriedId);
        assertEquals(List.of("passwordSet", "sync"), ((Obj) carried.get("ext")).keys());
        assertEquals(java.util.Set.of(SyncHashes.contentHash(carried)), meta(carried).base());
        assertEquals(List.of("rotationDone", "sync"), ((Obj) r.entries().get(readOnly).get("ext")).keys());
    }

    private void epochs() {
        ArrayNode a = root.putArray("epochs");
        String v = SyncFixtures.VAULT_ID;
        List<String> e = new ArrayList<>();
        for (int i = 0; i < 18; i++) {
            e.add(hex("epoch/" + i, 8));
        }
        Object[][] cases = {
                {"E1 a chain that extends this device's", e.subList(0, 2), v, e.subList(0, 3), false, Epochs.Verdict.CATCH_UP},
                {"E2 a chain that does not extend it", e.subList(0, 2), v, List.of(e.get(5), e.get(6)), false, Epochs.Verdict.NOT_EXTENDING},
                {"E2 a matching chain of another sync id", e.subList(0, 2), hex("other", 32), e.subList(0, 3), false, Epochs.Verdict.OTHER_VAULT},
                {"E3 two chains with different last elements", List.of(e.get(0), e.get(1), e.get(2)), v,
                        List.of(e.get(0), e.get(1), e.get(3)), false, Epochs.Verdict.CONCURRENT},
                {"E6 a new epoch that opens with this device's master", e.subList(0, 2), v, e.subList(0, 3), true, Epochs.Verdict.OLD_MASTER},
                {"E7 extends by occurrence after the oldest was dropped", e.subList(0, 16), v, e.subList(1, 17), false, Epochs.Verdict.CATCH_UP},
                {"E7 more than 16 re-keys behind", e.subList(0, 1), v, e.subList(2, 18), false, Epochs.Verdict.TOO_FAR_BEHIND},
                {"the same epoch", e.subList(0, 2), v, e.subList(0, 2), false, Epochs.Verdict.SAME},
                {"a former epoch", e.subList(0, 3), v, e.subList(0, 2), false, Epochs.Verdict.FORMER}};
        for (Object[] c : cases) {
            @SuppressWarnings("unchecked") List<String> own = (List<String>) c[1];
            @SuppressWarnings("unchecked") List<String> peer = (List<String>) c[3];
            Epochs.Verdict verdict = Epochs.classify(v, own, (String) c[2], peer, (Boolean) c[4]);
            assertEquals(c[5], verdict, (String) c[0]);
            ObjectNode o = a.addObject();
            o.put("name", (String) c[0]);
            o.put("ownVault", v);
            SyncVectorsJson.strings(o.putArray("ownChain"), own);
            o.put("peerVault", (String) c[2]);
            SyncVectorsJson.strings(o.putArray("peerChain"), peer);
            o.put("opensOwnMaster", (Boolean) c[4]);
            o.put("verdict", verdict.name());
        }
        ArrayNode ap = root.putArray("epochAppend");
        for (int n : new int[]{1, 15, 16}) {
            ObjectNode o = ap.addObject();
            o.put("name", n == 16 ? "E7 a 17th re-key drops the oldest" : "append to a chain of " + n);
            SyncVectorsJson.strings(o.putArray("chain"), e.subList(0, n));
            o.put("epoch", e.get(17));
            List<String> out = Epochs.append(e.subList(0, n), e.get(17));
            assertTrue(out.size() <= 16);
            SyncVectorsJson.strings(o.putArray("result"), out);
        }
    }

    // ------------------------------------------------------------------ Q: sequence numbers (section 11)

    private void sequences() {
        ArrayNode peer = root.putObject("sequences").putArray("peer");
        String ident = hex("ident", 32);
        String other = hex("ident-other", 32);
        long step = Sequences.PLAUSIBLE_STEP;
        Object[][] cases = {
                {"first number", 0L, null, 1L, ident}, {"first number 2^20", 0L, null, step, ident},
                {"Q1 first number 2^20 + 1", 0L, null, step + 1, ident}, {"next number", 5L, ident, 6L, other},
                {"older", 5L, ident, 4L, ident}, {"the same file", 5L, ident, 5L, ident},
                {"the same number, another ident", 5L, ident, 5L, other},
                {"a jump of exactly 2^20", 5L, ident, 5 + step, other},
                {"Q1 a jump of 2^20 + 1", 5L, ident, 5 + step + 1, other},
                {"E8 after a catch-up nothing is recorded: A's first new-epoch file", 0L, null, 1L, ident}};
        for (Object[] c : cases) {
            String seenIdent = c[2] == null ? null : ((String) c[2]).substring(0, 16);
            Sequences.PeerVerdict verdict = Sequences.classifyPeer((Long) c[1], seenIdent, (Long) c[3], (String) c[4]);
            ObjectNode o = peer.addObject();
            o.put("name", (String) c[0]);
            o.put("seenSeq", (Long) c[1]);
            if (seenIdent == null) {
                o.putNull("seenIdent");
            } else {
                o.put("seenIdent", seenIdent);
            }
            o.put("seq", (Long) c[3]);
            o.put("ident", (String) c[4]);
            o.put("verdict", verdict.name());
        }
        ArrayNode own = ((ObjectNode) root.get("sequences")).putArray("own");
        List<Sequences.Publish> publishes = List.of(new Sequences.Publish(9, hex("p9", 32)), new Sequences.Publish(10, ident));
        Object[][] owns = {
                {"a sync tool's copy of the last publish", 10L, publishes, 10L, ident},
                {"a copy of an earlier publish", 10L, publishes, 9L, hex("p9", 32)},
                {"an earlier publish's number with another ident", 10L, publishes, 9L, other},
                {"an older copy (rollback)", 10L, publishes, 3L, other},
                {"a larger number: identity split", 10L, publishes, 11L, other},
                {"Q1 own id 2^20 + 1 above the last publish: implausible, no split", 10L, publishes, 10 + step + 1, other},
                {"Q1 own id above 2^20 in a fresh epoch", 0L, List.of(), step + 1, other}};
        for (Object[] c : owns) {
            @SuppressWarnings("unchecked") List<Sequences.Publish> list = (List<Sequences.Publish>) c[2];
            Sequences.OwnVerdict verdict = Sequences.classifyOwn((Long) c[1], list, (Long) c[3], (String) c[4]);
            ObjectNode o = own.addObject();
            o.put("name", (String) c[0]);
            o.put("lastPublished", (Long) c[1]);
            ArrayNode pa = o.putArray("publishes");
            for (Sequences.Publish p : list) {
                pa.addObject().put("seq", p.seq()).put("ident", p.ident());
            }
            o.put("seq", (Long) c[3]);
            o.put("ident", (String) c[4]);
            o.put("verdict", verdict.name());
        }
        assertEquals(Sequences.PeerVerdict.IMPLAUSIBLE, Sequences.classifyPeer(5, ident.substring(0, 16), 5 + step + 1, other));
        assertEquals(Sequences.OwnVerdict.IMPLAUSIBLE, Sequences.classifyOwn(0, List.of(), step + 1, other));
    }

    // ------------------------------------------------------------------ S7 to S9: local slot changes

    private void slotChanges() {
        ObjectNode s = root.putObject("slotChanges");
        ArrayNode created = s.putArray("newCreated");
        String[][] cases = {
                {"S7 a clock behind the replaced slot", "2026-12-01T08:00:00Z", "2026-12-05T08:00:00.5Z"},
                {"a clock ahead", "2026-12-20T08:00:00Z", "2026-12-05T08:00:00Z"},
                {"a replaced slot dated at the end of 9999: clamped to the last instant", "2026-12-20T08:00:00Z",
                        "9999-12-31T23:59:59.9995Z"}};
        for (String[] c : cases) {
            String out = SlotChanges.newCreated(c[1], List.of(c[2]));
            assertTrue(Json.compareInstants(out, c[2]) > 0 || out.equals("9999-12-31T23:59:59.999999999Z"));
            assertTrue(Json.isInstant(out));
            ObjectNode o = created.addObject();
            o.put("name", c[0]);
            o.put("now", c[1]);
            SyncVectorsJson.strings(o.putArray("replaced"), List.of(c[2]));
            o.put("created", out);
        }
        ArrayNode removal = s.putArray("recordRemoval");
        List<String> full = new ArrayList<>();
        for (int i = 0; i < 64; i++) {
            full.add(hex("junk/" + i, 16));
        }
        full = full.stream().sorted().toList();
        List<String> almost = full.subList(0, 63);
        for (Object[] c : new Object[][]{{"room for one more", almost}, {"S9 the list is full: refused, re-key", full}}) {
            @SuppressWarnings("unchecked") List<String> list = (List<String>) c[1];
            ObjectNode o = removal.addObject();
            o.put("name", (String) c[0]);
            SyncVectorsJson.strings(o.putArray("removedSlots"), list);
            o.put("id", M1.id());
            try {
                SyncVectorsJson.strings(o.putArray("result"), SlotChanges.recordRemoval(list, M1.id()));
                o.putNull("refused");
            } catch (SlotChanges.Refused e) {
                o.putNull("result");
                o.put("refused", e.getMessage());
            }
        }
        ArrayNode confirm = s.putArray("confirm");
        Slot m2 = master("m2", "2026-12-05T08:00:00Z");
        Slot p1 = passkey("p1", "2026-12-02T08:00:00Z");
        Object[][] confirms = {
                {"S8 the new master confirmed: the old one removed and recorded", List.of(M1, R1), "add", m2},
                {"a passkey removed elsewhere, confirmed", List.of(M1, R1, p1), "remove", p1},
                {"S6 confirming the removal of the last way in: refused", List.of(R1, p1), "remove", p1}};
        for (Object[] c : confirms) {
            @SuppressWarnings("unchecked") List<Slot> live = (List<Slot>) c[1];
            ObjectNode o = confirm.addObject();
            o.put("name", (String) c[0]);
            o.set("live", SyncVectorsJson.slots(live));
            SyncVectorsJson.strings(o.putArray("removedSlots"), List.of());
            o.put("change", (String) c[2]);
            o.set("slot", SyncVectorsJson.slots(List.of((Slot) c[3])).get(0));
            try {
                SlotChanges.Confirmed out = SlotChanges.confirm(live, List.of(), (String) c[2], (Slot) c[3]);
                SyncVectorsJson.strings(o.putArray("slots"), out.slots());
                SyncVectorsJson.strings(o.putArray("resultRemovedSlots"), out.removedSlots());
                o.putNull("refused");
            } catch (SlotChanges.Refused e) {
                o.putNull("slots");
                o.putNull("resultRemovedSlots");
                o.put("refused", e.getMessage());
            }
        }
        ArrayNode rekey = s.putArray("rekeyState");
        Snap full64 = snap(A, 0);
        full.forEach(full64.state.removed::add);
        full64.state.lww("cardNumberHint", 7, B, "true", "2026-12-05T08:00:00Z");
        full64.state.seen(B, 40, hex("x", 32));
        String e2 = SyncHashes.epoch(bytes("sync/token-salt-2", 32));
        List<String> newSlots = List.of(master("m-new", null).id(), recovery("r-new", 5, null).id()).stream().sorted().toList();
        Obj out = SlotChanges.rekeyState(full64.state.obj(), A, e2, newSlots, "2026-12-20T08:00:00Z");
        assertEquals("[]", Json.text(((Obj) out.get("sync")).get("removedSlots")));
        rekeyVector(rekey, "S9 the re-key is never refused: its epoch starts with removedSlots empty", full64, e2, newSlots, out);
        for (String forgot : List.of("2026-12-20T08:00:00Z", "2026-12-20T07:59:59Z")) {
            Snap ahead = snap(A, 0);
            ahead.state.forgot = forgot;
            boolean stays = forgot.contains("07:");
            out = SlotChanges.rekeyState(ahead.state.obj(), A, e2, newSlots, "2026-12-20T08:00:00Z");
            assertEquals(stays ? "\"" + forgot + "\"" : "null", Json.text(((Obj) out.get("sync")).get("forgot")));
            rekeyVector(rekey, stays ? "an earlier forget step stays" : "a forget step that is not before the re-key goes",
                    ahead, e2, newSlots, out);
        }
    }

    private static void rekeyVector(ArrayNode to, String name, Snap live, String epoch, List<String> slots, Obj result) {
        ObjectNode o = to.addObject();
        o.put("name", name);
        o.put("state", Json.text(live.state.obj()));
        o.put("localDevice", A);
        o.put("epoch", epoch);
        SyncVectorsJson.strings(o.putArray("slots"), slots);
        o.put("since", "2026-12-20T08:00:00Z");
        o.put("result", Json.text(result));
    }

    // ------------------------------------------------------------------ N: the envelope (section 14)

    private void envelopes() throws Exception {
        byte[] rk = bytes("sync/record-key", 64);
        byte[] kSnap = SyncHashes.snapshotKey(rk);
        byte[] dev = HEX.parseHex(A);
        byte[] ident = bytes("sync/ident", 32);
        byte[] payload = bytes("sync/payload", 300);
        Envelope.UnlockSlot master = new Envelope.UnlockSlot(HEX.parseHex(M1.id()), 1, HEX.parseHex(M1.params()),
                bytes("wrap/m1", 161));
        Slot p = passkey("p1", null);
        Envelope.UnlockSlot pk = new Envelope.UnlockSlot(HEX.parseHex(p.id()), 2, HEX.parseHex(p.params()), bytes("wrap/p1", 161));
        List<Envelope.UnlockSlot> sorted = new ArrayList<>(List.of(master, pk));
        sorted.sort((x, y) -> Arrays.compareUnsigned(x.id(), y.id()));
        Envelope.Unlock unlock = new Envelope.Unlock(SyncFixtures.TOKEN_SALT, 1_048_576, 2, 4, sorted);
        byte[] file = Envelope.encode(kSnap, dev, 118, ident, unlock, payload);
        Envelope.Header h = Envelope.verify(file, kSnap);
        assertEquals(EPOCH, h.epochHex());

        ArrayNode a = root.putArray("envelope");
        ObjectNode v = a.addObject();
        v.put("name", "N1 an envelope with a master and a passkey slot");
        v.put("recordKey", HEX.formatHex(rk));
        v.put("snapshotKey", HEX.formatHex(kSnap));
        v.put("dev", A);
        v.put("seq", 118);
        v.put("ident", HEX.formatHex(ident));
        v.put("unlock", HEX.formatHex(unlock.encode()));
        v.put("payload", HEX.formatHex(payload));
        v.put("epoch", h.epochHex());
        v.put("tag", HEX.formatHex(Arrays.copyOfRange(file, h.headerLength(), h.headerLength() + 64)));
        v.put("file", HEX.formatHex(file));

        ArrayNode bad = root.putArray("envelopeInvalid");
        int headerLength = h.headerLength();
        invalid(bad, "N1 one byte of the header flipped (in seq)", flip(file, 27), kSnap, "tag");
        invalid(bad, "N1 one byte of the payload flipped", flip(file, file.length - 1), kSnap, "tag");
        invalid(bad, "N1 one byte of the tag flipped", flip(file, headerLength + 5), kSnap, "tag");
        invalid(bad, "N1 another snapshot key", file, SyncHashes.snapshotKey(bytes("other-rk", 64)), "tag");
        invalid(bad, "a wrong magic", flip(file, 0), kSnap, "magic");
        invalid(bad, "N3 an epoch that is not the hash of the block's salt", flip(file, 8), kSnap, "epoch");
        invalid(bad, "seq 0", withSeq(file, 0), kSnap, "seq");
        invalid(bad, "seq 2^53", withSeq(file, MAX + 1), kSnap, "seq");
        invalid(bad, "truncated", Arrays.copyOf(file, 40), kSnap, "truncated");
        invalid(bad, "payload length one more than the file holds", Arrays.copyOf(file, file.length - 1), kSnap, "payload-length");

        // N5: malformed unlock blocks, each refused before any key derivation
        byte[] block = unlock.encode();
        unlockInvalid(bad, "N5 an unlock length one byte longer than the grammar consumes",
                concat(block, new byte[]{0}), kSnap, "unlock-grammar");
        unlockInvalid(bad, "N5 an unlock length one byte shorter", Arrays.copyOf(block, block.length - 1), kSnap, "unlock-grammar");
        byte[] kind3 = block.clone();
        kind3[39 + 16] = 3;
        unlockInvalid(bad, "N5 a slot of kind 3", kind3, kSnap, "slot-kind");
        Slot m2 = master("m2", null);
        byte[] twoMasters = new Envelope.Unlock(SyncFixtures.TOKEN_SALT, 1_048_576, 2, 4, sortedSlots(master,
                new Envelope.UnlockSlot(HEX.parseHex(m2.id()), 1, HEX.parseHex(m2.params()), bytes("wrap/m2", 161)))).encode();
        unlockInvalid(bad, "N5 two masters", twoMasters, kSnap, "two-masters");
        byte[] sameId = new Envelope.Unlock(SyncFixtures.TOKEN_SALT, 1_048_576, 2, 4, List.of(master,
                new Envelope.UnlockSlot(master.id(), 2, pk.params(), pk.wrapped()))).encode();
        unlockInvalid(bad, "N5 two slots with one id", sameId, kSnap, "slot-order");
        List<Envelope.UnlockSlot> reversed = new ArrayList<>(sorted);
        java.util.Collections.reverse(reversed);
        unlockInvalid(bad, "N5 ids out of order", new Envelope.Unlock(SyncFixtures.TOKEN_SALT, 1_048_576, 2, 4, reversed).encode(),
                kSnap, "slot-order");
        byte[] countLess = block.clone();
        countLess[38] = 1;
        unlockInvalid(bad, "N5 a count smaller than the slots that follow", countLess, kSnap, "unlock-grammar");
        byte[] countMore = block.clone();
        countMore[38] = 3;
        unlockInvalid(bad, "N5 a count larger than the slots that follow", countMore, kSnap, "unlock-grammar");
        byte[] count18 = block.clone();
        count18[38] = 18;
        unlockInvalid(bad, "a count of 18", count18, kSnap, "slot-count");
        byte[] badParams = block.clone();
        ByteBuffer.wrap(badParams, 32, 4).putInt(1024);
        unlockInvalid(bad, "Argon2id memory below the floor", badParams, kSnap, "unlock-params");
        byte[] shortWrap = new Envelope.Unlock(SyncFixtures.TOKEN_SALT, 1_048_576, 2, 4, List.of(
                new Envelope.UnlockSlot(master.id(), 1, master.params(), bytes("wrap/short", 160)))).encode();
        unlockInvalid(bad, "a wrap of 160 bytes", shortWrap, kSnap, "wrapped-length");
        byte[] params2 = HEX.parseHex(M1.params());
        params2[0] = 2;
        byte[] version2 = new Envelope.Unlock(SyncFixtures.TOKEN_SALT, 1_048_576, 2, 4, List.of(
                new Envelope.UnlockSlot(master.id(), 1, params2, master.wrapped()))).encode();
        unlockInvalid(bad, "master params of version 2", version2, kSnap, "slot-params");
        List<Envelope.UnlockSlot> seventeen = new ArrayList<>();
        for (int i = 0; i < 17; i++) {
            Slot pi = passkey("many-" + i, null);
            seventeen.add(new Envelope.UnlockSlot(HEX.parseHex(pi.id()), 2, HEX.parseHex(pi.params()), bytes("w" + i, 161)));
        }
        seventeen.sort((x, y) -> Arrays.compareUnsigned(x.id(), y.id()));
        unlockInvalid(bad, "17 passkeys", new Envelope.Unlock(SyncFixtures.TOKEN_SALT, 1_048_576, 2, 4, seventeen).encode(),
                kSnap, "too-many-passkeys");

        // N3: the block against the payload's vault row and slots
        ArrayNode match = root.putArray("unlockMatch");
        Slot rec = recovery("r1", 1, null);
        List<Envelope.UnlockSlot> payloadSlots = List.of(master, pk,
                new Envelope.UnlockSlot(HEX.parseHex(rec.id()), 3, HEX.parseHex(rec.params()), bytes("wrap/r1", 161)));
        unlockMatch(match, "N3 the block equals the payload's master and passkey slots (the recovery slot is not in it)",
                unlock, SyncFixtures.TOKEN_SALT, payloadSlots, true);
        unlockMatch(match, "N3 the payload has another master wrap", unlock, SyncFixtures.TOKEN_SALT, List.of(
                new Envelope.UnlockSlot(master.id(), 1, master.params(), bytes("wrap/other", 161)), pk), false);
        unlockMatch(match, "N3 the payload lacks the passkey", unlock, SyncFixtures.TOKEN_SALT, List.of(master), false);
        unlockMatch(match, "N3 another token salt", unlock, bytes("other-salt", 32), payloadSlots, false);
        assertThrows(Envelope.Refused.class, () -> Envelope.verify(flip(file, 27), kSnap));
    }

    private static List<Envelope.UnlockSlot> sortedSlots(Envelope.UnlockSlot... slots) {
        List<Envelope.UnlockSlot> out = new ArrayList<>(List.of(slots));
        out.sort((x, y) -> Arrays.compareUnsigned(x.id(), y.id()));
        return out;
    }

    private static byte[] flip(byte[] file, int i) {
        byte[] out = file.clone();
        out[i] ^= 0x01;
        return out;
    }

    private static byte[] withSeq(byte[] file, long seq) {
        byte[] out = file.clone();
        ByteBuffer.wrap(out, 20, 8).putLong(seq);
        return out;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        return ByteBuffer.allocate(a.length + b.length).put(a).put(b).array();
    }

    private void invalid(ArrayNode bad, String name, byte[] file, byte[] kSnap, String reason) {
        String got;
        try {
            Envelope.verify(file, kSnap);
            got = null;
        } catch (Envelope.Refused e) {
            got = e.reason();
        }
        assertEquals(reason, got, name);
        ObjectNode o = bad.addObject();
        o.put("name", name);
        o.put("snapshotKey", HEX.formatHex(kSnap));
        o.put("file", HEX.formatHex(file));
        o.put("reason", reason);
    }

    /** A whole file around a crafted block (its epoch computed from the block's salt), refused at the block. */
    private void unlockInvalid(ArrayNode bad, String name, byte[] block, byte[] kSnap, String reason) {
        byte[] payload = bytes("sync/payload", 300);
        ByteBuffer h = ByteBuffer.allocate(Envelope.FIXED + block.length + 8);
        h.put(Envelope.MAGIC).put(Arrays.copyOf(SyncHashes.sha256(Arrays.copyOf(block, 32)), 8)).put(HEX.parseHex(A))
                .putLong(118).put(bytes("sync/ident", 32)).putInt(block.length).put(block).putLong(payload.length);
        byte[] header = h.array();
        byte[] file = ByteBuffer.allocate(header.length + 64 + payload.length).put(header)
                .put(Envelope.tag(kSnap, header, payload)).put(payload).array();
        invalid(bad, name, file, kSnap, reason);
    }

    private void unlockMatch(ArrayNode match, String name, Envelope.Unlock unlock, byte[] salt,
                             List<Envelope.UnlockSlot> slots, boolean expected) {
        boolean got = unlock.matches(salt, 1_048_576, 2, 4, slots);
        assertEquals(expected, got, name);
        ObjectNode o = match.addObject();
        o.put("name", name);
        o.put("unlock", HEX.formatHex(unlock.encode()));
        ObjectNode p = o.putObject("payload");
        p.put("tokenSalt", HEX.formatHex(salt));
        p.put("m", 1_048_576);
        p.put("t", 2);
        p.put("p", 4);
        ArrayNode ss = p.putArray("slots");
        for (Envelope.UnlockSlot s : slots) {
            ss.addObject().put("id", HEX.formatHex(s.id())).put("kind", s.kind()).put("params", HEX.formatHex(s.params()))
                    .put("wrapped", HEX.formatHex(s.wrapped()));
        }
        o.put("matches", got);
    }

    // ------------------------------------------------------------------ N6: candidates

    private void unlockCandidates() {
        ArrayNode a = root.putArray("unlockCandidates");
        String m = M1.params();
        List<UnlockCandidates.FileSlot> files = List.of(
                new UnlockCandidates.FileSlot("planted-1.hlsync", hex("e/x1", 8), hex("s/x1", 16), m),
                new UnlockCandidates.FileSlot("00000001.hlsync", hex("e/x2", 8), hex("s/x2", 16), m),
                new UnlockCandidates.FileSlot(A + " (conflicted copy).hlsync", hex("e/x3", 8), hex("s/x3", 16), m),
                new UnlockCandidates.FileSlot("ffffffff.hlsync", hex("e/x3", 8), hex("s/x3", 16), m),
                new UnlockCandidates.FileSlot(B + ".hlsync", hex("e/new", 8), hex("s/new", 16), m));
        Object[][] cases = {{"N6 four planted files and one canonical file of a registered device", Set.of(A, B)},
                {"N6 joining: every canonical name first", null}};
        for (Object[] c : cases) {
            @SuppressWarnings("unchecked") Set<String> registered = (Set<String>) c[1];
            List<UnlockCandidates.Candidate> out = UnlockCandidates.choose(files, registered);
            assertTrue(out.size() <= 3);
            if (registered != null) {
                assertEquals(B + ".hlsync", out.getFirst().file());
            }
            ObjectNode o = a.addObject();
            o.put("name", (String) c[0]);
            ArrayNode fs = o.putArray("files");
            for (UnlockCandidates.FileSlot f : files) {
                fs.addObject().put("name", f.name()).put("epoch", f.epoch()).put("slotId", f.slotId()).put("params", f.params());
            }
            if (registered == null) {
                o.putNull("registered");
            } else {
                SyncVectorsJson.strings(o.putArray("registered"), new java.util.TreeSet<>(registered));
            }
            ArrayNode cs = o.putArray("candidates");
            for (UnlockCandidates.Candidate cand : out) {
                cs.addObject().put("file", cand.file()).put("epoch", cand.epoch()).put("slotId", cand.slotId())
                        .put("params", cand.params());
            }
        }
    }

    // ------------------------------------------------------------------ L1

    private void limits() {
        ObjectNode l = root.putObject("limits");
        Obj ext = SyncLimits.largestExtSync();
        int extBytes = SyncLimits.extSyncBytes(ext);
        Obj sync = SyncLimits.largestSyncState();
        int syncBytes = sync.canonical().length;
        assertTrue(SyncLimits.MAX_ENTRY_WITHOUT_SYNC + extBytes <= SyncMerge.RECORD_LIMIT);
        assertTrue(syncBytes <= SyncMerge.MAX_SYNC_STATE, "sync state " + syncBytes);
        l.put("extSync", Json.text(ext));
        l.put("extSyncBytes", extBytes);
        l.put("entryBytes", SyncLimits.MAX_ENTRY_WITHOUT_SYNC + extBytes);
        l.put("syncState", Json.text(sync));
        l.put("syncStateBytes", syncBytes);
    }
}
