package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.TestVaults;
import app.hatchlock.vault.VaultDirectory;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code POST /api/vault/merge} and the conflict review ({@code …/keep-version}, {@code …/delete-version}),
 * concept folder-sync 8.4 and 9.2, on a real vault and a conflict copy of it in its folder.
 */
class MergeApiTest {

    private static final String MASTER = "a long master passphrase";
    private static final String COPY = "vault (conflicted copy 2026-12-24).db";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;

    private final HttpClient client = HttpClient.newHttpClient();
    private WebServer server;
    private SwitchableVault vaults;
    private String base;
    private String token;

    @AfterEach
    void stop() {
        if (server != null) {
            server.close();
        }
        if (vaults != null) {
            vaults.close();
        }
    }

    private static SqliteVault unlocked(Path file) throws Exception {
        SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM);
        vault.unlockVault(Secret.fromPassphrase(MASTER.toCharArray()));
        return vault;
    }

    private static void renote(SqliteVault vault, String site, String notes) {
        UUID id = vault.entries().stream().filter(e -> e.draft().site().equals(site)).findFirst().orElseThrow().id();
        vault.update(id, new EntryDraft(site, "", "user", notes));
    }

    /** A vault and a conflict copy of it, the entry "a.example" changed in both, "b.example" only in the copy. */
    private void start() throws Exception {
        Path live = dir.resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(live, new FastTestKdf(), RANDOM)) {
            TestVaults.create(vault, Secret.fromPassphrase(MASTER.toCharArray()));
            vault.add(new EntryDraft("a.example", "", "user", "first"), PasswordPolicy.DEFAULT);
            vault.add(new EntryDraft("b.example", "", "user", "first"), PasswordPolicy.DEFAULT);
        }
        Files.copy(live, dir.resolve(COPY));
        try (SqliteVault copy = unlocked(dir.resolve(COPY))) {
            renote(copy, "a.example", "changed there");
            renote(copy, "b.example", "changed there");
        }
        Thread.sleep(3);
        try (SqliteVault vault = unlocked(live)) {
            renote(vault, "a.example", "changed here, later");
        }
        vaults = new SwitchableVault(new VaultDirectory(dir), "vault", new FastTestKdf(), RANDOM);
        server = WebServer.start(vaults, RANDOM, 600, "/web-test", null, () -> false, System::nanoTime,
                System::currentTimeMillis);
        base = "http://localhost:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
    }

    private HttpResponse<String> send(String method, String path, String contentType, byte[] body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path)).header("Authorization", "Bearer " + token);
        if (contentType != null) {
            request.header("Content-Type", contentType);
        }
        return client.send(request.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> merge(String file) throws Exception {
        return send("POST", "/api/vault/merge", "application/json",
                JSON.writeValueAsBytes(java.util.Map.of("file", file)));
    }

    private void unlock() throws Exception {
        byte[] pass = MASTER.getBytes(UTF_8);
        byte[] frame = new byte[2 + pass.length];
        System.arraycopy(pass, 0, frame, 2, pass.length);
        assertEquals(204, send("POST", "/api/unlock", "application/octet-stream", frame).statusCode());
    }

    private List<JsonNode> entries() throws Exception {
        HttpResponse<String> response = send("GET", "/api/entries", null, null);
        assertEquals(200, response.statusCode(), response.body());
        List<JsonNode> out = new ArrayList<>();
        JSON.readTree(response.body()).forEach(out::add);
        return out;
    }

    private static void assertReason(HttpResponse<String> response, int status, String reason) throws Exception {
        assertEquals(status, response.statusCode(), response.body());
        assertEquals(reason, JSON.readTree(response.body()).get("reason").asText(), response.body());
    }

    @Test
    void aConflictCopyOfTheFolderIsMergedAndItsSecondVersionResolved() throws Exception {
        start();
        assertReason(merge(COPY), 423, "VAULT_LOCKED");
        unlock();
        JsonNode list = JSON.readTree(send("GET", "/api/vaults", null, null).body());
        assertEquals(COPY, list.get("conflictCopies").get(0).get("file").asText());
        // only a listed copy, by its name: never a path
        assertReason(merge("../" + COPY), 400, "VALUE_REQUIRED");
        assertReason(merge("vault.db"), 400, "VALUE_REQUIRED");

        HttpResponse<String> merged = merge(COPY);
        assertEquals(200, merged.statusCode(), merged.body());
        JsonNode outcome = JSON.readTree(merged.body());
        assertTrue(outcome.get("changed").asBoolean());
        assertEquals(1, outcome.get("updated").asInt(), "b.example");
        assertEquals(1, outcome.get("copies").size(), "a.example");
        String copyId = outcome.get("copies").get(0).asText();

        JsonNode copy = entries().stream().filter(e -> e.get("id").asText().equals(copyId)).findFirst().orElseThrow();
        assertEquals("changed there", copy.get("notes").asText());
        JsonNode conflict = copy.get("details").get("conflict");
        assertEquals("edit", conflict.get("why").asText());
        String mainId = conflict.get("of").asText();
        JsonNode main = entries().stream().filter(e -> e.get("id").asText().equals(mainId)).findFirst().orElseThrow();
        assertEquals("changed here, later", main.get("notes").asText(), "the later edit is the entry");
        assertTrue(main.get("details").get("conflict").isNull());
        assertReason(send("POST", "/api/entries/" + mainId + "/keep-version", null, null), 409, "NOT_A_CONFLICT_COPY");

        HttpResponse<String> kept = send("POST", "/api/entries/" + copyId + "/keep-version", null, null);
        assertEquals(200, kept.statusCode(), kept.body());
        assertEquals(mainId, JSON.readTree(kept.body()).get("id").asText());
        assertEquals("changed there", JSON.readTree(kept.body()).get("notes").asText());
        assertEquals(2, entries().size(), "the second version is gone");
        assertFalse(entries().stream().anyMatch(e -> !e.get("details").get("conflict").isNull()));
        try (var password = vaults.password(UUID.fromString(mainId))) {
            assertTrue(password.characters().length > 0, "the kept version's password, sealed for the entry");
        }
        // the same copy again: the kept version dominates both, nothing comes back
        JsonNode again = JSON.readTree(merge(COPY).body());
        assertFalse(again.get("changed").asBoolean(), again.toString());
        assertEquals(2, entries().size());
    }

    @Test
    void theSecondVersionSaysWhereTheEntryIs() throws Exception {
        start();
        unlock();
        String copyId = JSON.readTree(merge(COPY).body()).get("copies").get(0).asText();
        String mainId = conflict(copyId).get("of").asText();
        assertEquals("entry", conflict(copyId).get("main").asText());
        assertFalse(conflict(copyId).get("mainAttachments").asBoolean());
        vaults.attach(UUID.fromString(mainId), "a.txt", new byte[10]);
        assertTrue(conflict(copyId).get("mainAttachments").asBoolean());
        assertEquals(200, send("POST", "/api/entries/" + mainId + "/trash", null, null).statusCode());
        assertEquals("trash", conflict(copyId).get("main").asText());
        vaults.delete(UUID.fromString(mainId));
        assertEquals("gone", conflict(copyId).get("main").asText());
    }

    private JsonNode conflict(String id) throws Exception {
        return entries().stream().filter(e -> e.get("id").asText().equals(id)).findFirst().orElseThrow()
                .get("details").get("conflict");
    }

    private HttpResponse<String> trash(String file, String sha256) throws Exception {
        return send("POST", "/api/vault/merge/trash", "application/json",
                JSON.writeValueAsBytes(java.util.Map.of("file", file, "sha256", sha256)));
    }

    private String hash(Path file) throws Exception {
        return java.util.HexFormat.of().formatHex(
                java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
    }

    @Test
    void aMergedCopyIsMovedToTheTrashFolderOnlyByItsListedName() throws Exception {
        start();
        String sha256 = hash(dir.resolve(COPY));
        assertReason(trash(COPY, sha256), 423, "VAULT_LOCKED");
        unlock();
        for (String file : List.of("vault.db", "../" + COPY, ".trash/x.db")) {
            assertReason(trash(file, sha256), 400, "VALUE_REQUIRED");
        }
        assertEquals(sha256, JSON.readTree(merge(COPY).body()).get("sha256").asText(), "the file that was merged");
        assertTrue(Files.exists(dir.resolve(COPY)), "the merge leaves it");
        assertEquals(sha256, JSON.readTree(merge(COPY).body()).get("sha256").asText(), "also if nothing changed");
        HttpResponse<String> moved = trash(COPY, sha256);
        assertEquals(200, moved.statusCode(), moved.body());
        Path trashed = Path.of(JSON.readTree(moved.body()).get("trashedTo").asText());
        assertTrue(Files.isRegularFile(trashed) && trashed.getParent().endsWith(".trash"), trashed.toString());
        assertFalse(Files.exists(dir.resolve(COPY)));
    }

    @Test
    void aCopyReplacedSinceItsMergeIsNotMovedToTheTrashFolder() throws Exception {
        start();
        unlock();
        String merged = JSON.readTree(merge(COPY).body()).get("sha256").asText();
        Path copy = dir.resolve(COPY);
        byte[] newer = Files.readAllBytes(copy);
        newer[newer.length - 1] ^= 1;
        Files.write(copy, newer); // the sync service brings another state
        HttpResponse<String> answer = trash(COPY, merged);
        assertReason(answer, 409, "COPY_CHANGED");
        assertEquals(COPY, JSON.readTree(answer.body()).get("file").asText());
        assertArrayEquals(newer, Files.readAllBytes(copy));
        assertFalse(Files.exists(dir.resolve(".trash")));
    }

    @Test
    void movingACopyNeedsTheHashOfItsMerge() throws Exception {
        start();
        unlock();
        HttpResponse<String> answer = send("POST", "/api/vault/merge/trash", "application/json",
                JSON.writeValueAsBytes(java.util.Map.of("file", COPY)));
        assertReason(answer, 400, "VALUE_REQUIRED");
        assertEquals("sha256", JSON.readTree(answer.body()).get("what").asText());
        assertEquals(400, send("POST", "/api/vault/merge", "application/json",
                JSON.writeValueAsBytes(java.util.Map.of("file", COPY, "sha256", "0"))).statusCode(), "not a field of the merge");
    }

    /** A listed name can be the open vault itself (another spelling where case does not matter; here a hard link). */
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void theOpenVaultIsNeverMovedToTheTrashFolder() throws Exception {
        start();
        unlock();
        Path same = Files.createLink(dir.resolve("vault (conflicted copy 2026-12-25).db"), dir.resolve("vault.db"));
        HttpResponse<String> answer = trash(same.getFileName().toString(), hash(same));
        assertEquals(400, answer.statusCode(), answer.body());
        assertTrue(answer.body().contains("the vault itself"), answer.body());
        assertTrue(Files.exists(same));
    }

    @Test
    void aCopyThatIsOpenOrUnfinishedIsNotMovedToTheTrashFolder() throws Exception {
        start();
        unlock();
        Path copy = dir.resolve(COPY);
        String sha256 = hash(copy);
        try (var open = app.hatchlock.vault.VaultLock.acquire(copy)) {
            assertReason(trash(COPY, sha256), 409, "VAULT_IN_USE");
        }
        Path journal = Files.writeString(dir.resolve(COPY + "-journal"), "hot");
        assertReason(trash(COPY, sha256), 409, "COPY_UNFINISHED");
        assertTrue(Files.exists(copy));
        Files.delete(journal);
        assertEquals(200, trash(COPY, sha256).statusCode());
    }

    /** Refused with a code of its own and nothing touched; then what the web app's text advises leads to the merge. */
    @Test
    void aCopyWithAnUnfinishedChangeIsNotMerged() throws Exception {
        start();
        unlock();
        Path copy = dir.resolve(COPY);
        Path journal = Files.writeString(dir.resolve(COPY + "-journal"), "hot");
        String before = hash(copy);
        String live = hash(dir.resolve("vault.db"));
        HttpResponse<String> answer = merge(COPY);
        assertReason(answer, 409, "MERGE_REFUSED");
        assertEquals("unfinished", JSON.readTree(answer.body()).get("problem").asText());
        assertEquals(COPY, JSON.readTree(answer.body()).get("file").asText());
        assertEquals(before, hash(copy));
        assertEquals("hot", Files.readString(journal));
        assertEquals(live, hash(dir.resolve("vault.db")));

        Files.copy(copy, dir.resolve("copy.db"));
        Files.copy(journal, dir.resolve("copy.db-journal"));
        open("copy");
        unlock();
        open("vault");
        unlock();
        assertFalse(Files.exists(dir.resolve("copy.db-journal")), "finished");
        Files.move(dir.resolve("copy.db"), dir.resolve("copy 2.db"));
        HttpResponse<String> merged = merge("copy 2.db");
        assertEquals(200, merged.statusCode(), merged.body());
        assertTrue(JSON.readTree(merged.body()).get("changed").asBoolean());
    }

    private void open(String name) throws Exception {
        assertEquals(204, send("POST", "/api/vaults/open", "application/json",
                JSON.writeValueAsBytes(java.util.Map.of("name", name))).statusCode());
    }

    @Test
    void deletingTheSecondVersionKeepsTheEntry() throws Exception {
        start();
        unlock();
        String copyId = JSON.readTree(merge(COPY).body()).get("copies").get(0).asText();
        assertEquals(204, send("POST", "/api/entries/" + copyId + "/delete-version", null, null).statusCode());
        List<JsonNode> left = entries();
        assertEquals(2, left.size());
        assertTrue(left.stream().anyMatch(e -> e.get("notes").asText().equals("changed here, later")));
        assertFalse(JSON.readTree(merge(COPY).body()).get("changed").asBoolean(), "its tombstone keeps it deleted");
    }
}
