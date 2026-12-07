package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.otp.InvalidOtpException;
import app.hatchlock.otp.OtpUri;
import app.hatchlock.otp.Totp;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Language-neutral known-answer vectors of everything vault format 7 adds
 * ({@code src/test/resources/vectors/format7-vectors.json}; docs/vault-format-7.md, section 21):
 * the entry JSON version 2 of every kind and field kind (unknown kinds, field kinds and roles,
 * {@code ext} number literals that survive a rewrite, {@code crit} on the entry, a field and a URL
 * object), invalid entries that every reader refuses, the canonical form and the byte count at the
 * byte limit, secret records of every reference type, tombstones, attachment headers and chunks
 * (0, 1, 16 000, 16 001 bytes and 1 MiB), the manifest of format 7, TOTP (RFC 6238 appendix B,
 * base32 keys of every length remainder, the normalisation of input URIs and the reader rules of a
 * stored one), state records, and entries updated from format 6 (the notes rule of section 20,
 * step 3, on both sides of its threshold and in its worst case). This test recomputes every output
 * from the inputs in the file with the production code and checks the values the specification
 * states; the file was written by {@link #write} and is recomputed independently (Python standard
 * library only) by {@code src/test/resources/vectors/check_format7_vectors.py}. A second
 * implementation must produce exactly these values.
 * <p>
 * To write the file anew (only while format 7 is unreleased): {@code mvn test
 * -Dtest=Format7VectorsTest -Dhatchlock.writeVectors=<path of the json file>}.
 */
class Format7VectorsTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final ObjectMapper MAPPER = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    private static final JsonNodeFactory F = JsonNodeFactory.instance;

    /** Seed of the generated attachment content (section 21). */
    static final byte[] ATTACHMENT_SEED = "seed-perm-pw-mgr/v1/test/attachment-1mib".getBytes(US_ASCII);
    private static final Instant CREATED = Instant.parse("2026-12-06T10:00:00.123456Z");
    private static final Instant UPDATED = Instant.parse("2026-12-07T08:30:00Z");
    /** Every escaping cost of 8.4: 1, 2 ({@code "}), 2 ({@code \n}), 6 (U+0001), 2 (é), 3 (€), 12 (U+1F600). */
    static final String EVERY_COST = "A\"\n\u0001é€\uD83D\uDE00";

    // ------------------------------------------------------------------ deterministic inputs

    static byte[] bytes(String label, int length) {
        return Format6VectorsTest.bytes(label, length);
    }

    private static String hex(byte[] value) {
        return HEX.formatHex(value);
    }

    private static byte[] unhex(JsonNode node) {
        return HEX.parseHex(node.asText());
    }

    /** A fixed id: 16 test bytes as a canonical UUID (any version bits, section 1). */
    static String uuid(String label) {
        String h = hex(bytes("id " + label, 16));
        return h.substring(0, 8) + "-" + h.substring(8, 12) + "-" + h.substring(12, 16) + "-" + h.substring(16, 20) + "-"
                + h.substring(20);
    }

    private static UUID id(String label) {
        return UUID.fromString(uuid(label));
    }

    /** A valid token (section 17) of fixed test bytes. */
    static String token(String label) {
        return TokenCodec.encode(new Token(KdfParameters.DEFAULT, bytes("token salt " + label, 32),
                bytes("token seed " + label, 32), PasswordPolicy.DEFAULT));
    }

    private static byte[] nonce(String label) {
        return bytes("nonce " + label, 32);
    }

    private static byte[] dataKey() {
        return bytes("data key", 64);
    }

    private static byte[] recordKey() {
        try (Secret dk = Secret.wrap(dataKey()); Secret rk = SqliteVault.recordKeyOf(dk)) {
            return rk.bytes().clone();
        }
    }

    private static byte[] seal(byte[] key, byte[] aad, byte[] plaintext, byte[] nonce) {
        try (Secret k = Secret.wrap(key.clone())) {
            return RecordCipher.seal(k, aad, plaintext, nonce);
        }
    }

    private static byte[] open(byte[] key, byte[] aad, byte[] record) {
        try (Secret k = Secret.wrap(key.clone())) {
            return RecordCipher.open(k, aad, record);
        } catch (RecordCipher.InvalidRecordException e) {
            throw new AssertionError(e);
        }
    }

    static byte[] sha512(byte[] data) {
        return Manifest.sha512(data);
    }

    /**
     * The generated content of an attachment (section 21): SHA-512 in counter mode, block
     * {@code i = SHA-512(seed || uint32 i)}, concatenated and truncated to {@code size}. Smaller
     * test files are prefixes of the 1 MiB file.
     */
    static byte[] attachmentContent(int size) {
        ByteBuffer out = ByteBuffer.allocate(size + 64);
        try {
            for (int i = 0; out.position() < size; i++) {
                MessageDigest sha = MessageDigest.getInstance("SHA-512");
                sha.update(ATTACHMENT_SEED);
                sha.update(ByteBuffer.allocate(4).putInt(i).array());
                out.put(sha.digest());
            }
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        return Arrays.copyOf(out.array(), size);
    }

    /** {@code n} base32 characters of {@code key} (11.2), the bits after the key zero. */
    static String base32(byte[] key, int n) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        BigInteger bits = new BigInteger(1, key).shiftLeft(5 * n - 8 * key.length);
        StringBuilder out = new StringBuilder(n);
        for (int i = n - 1; i >= 0; i--) {
            out.append(alphabet.charAt(bits.shiftRight(5 * i).intValue() & 31));
        }
        return out.toString();
    }

    private static String text(JsonValue value) {
        return new String(value.canonical(), UTF_8);
    }

    private static JsonValue.Obj obj(String json) {
        return JsonValue.parse(json.getBytes(UTF_8), 64);
    }

    private static String encode(EntryV2 entry) {
        return new String(EntryV2Codec.encode(entry), UTF_8);
    }

    private static EntryV2 decode(String id, String json) {
        return EntryV2Codec.decode(UUID.fromString(id), json.getBytes(UTF_8));
    }

    private static EntryV2 entry(String kind, String title, String username, List<EntryV2.Url> urls, String token,
                                 UUID secret, List<EntryV2.PasswordRef> history, String notes, List<EntryV2.Field> fields,
                                 List<UUID> attachments, List<String> tags) {
        return new EntryV2(kind, title, username, urls, token, secret, history, notes, fields, attachments, tags, false, null,
                false, null, 1, CREATED, UPDATED, JsonValue.Obj.EMPTY, List.of());
    }

    private static EntryV2 with(EntryV2 e, boolean favorite, String expires, boolean reprompt, Instant trashed, long rev,
                                JsonValue.Obj ext, List<String> crit) {
        return new EntryV2(e.kind(), e.title(), e.username(), e.urls(), e.token(), e.secret(), e.history(), e.notes(),
                e.fields(), e.attachments(), e.tags(), favorite, expires, reprompt, trashed, rev, e.created(), e.updated(),
                ext, crit);
    }

    private static EntryV2 withNotes(EntryV2 e, String notes) {
        return new EntryV2(e.kind(), e.title(), e.username(), e.urls(), e.token(), e.secret(), e.history(), notes,
                e.fields(), e.attachments(), e.tags(), e.favorite(), e.expires(), e.reprompt(), e.trashed(), e.rev(),
                e.created(), e.updated(), e.ext(), e.crit());
    }

    /** {@code notes} that bring {@code count} to exactly {@code target}: U+0001 (6 bytes each) and ASCII. */
    private static String filler(int missing) {
        assertTrue(missing >= 0, "the rest is already too large: " + missing);
        return "\u0001".repeat(missing / 6) + "a".repeat(missing % 6);
    }

    // ------------------------------------------------------------------ check

    private static JsonNode vectors() throws Exception {
        try (InputStream in = Format7VectorsTest.class.getResourceAsStream("/vectors/format7-vectors.json")) {
            assertNotNull(in, "src/test/resources/vectors/format7-vectors.json");
            return new ObjectMapper().readTree(in);
        }
    }

    @Test
    void everyVectorMatches() throws Exception {
        String target = System.getProperty("hatchlock.writeVectors");
        if (target != null && !target.isBlank()) {
            Files.writeString(Path.of(target), MAPPER.writeValueAsString(write()) + "\n", UTF_8);
        }
        JsonNode all = vectors();
        int checked = 0;
        byte[] rk = unhex(all.get("recordKey").get("rk"));
        try (Secret dk = Secret.wrap(unhex(all.get("recordKey").get("dk"))); Secret rkSecret = SqliteVault.recordKeyOf(dk)) {
            assertArrayEquals(rk, rkSecret.bytes());
        }

        for (JsonNode v : all.get("entries")) {
            String what = v.get("what").asText();
            EntryV2 entry = decode(v.get("id").asText(), v.get("json").asText());
            assertEquals(v.get("canonical").asText(), encode(entry), what);
            assertEquals(v.get("canonical").asText(), encode(decode(v.get("id").asText(), v.get("canonical").asText())), what);
            assertEquals(v.get("length").asInt(), EntryV2Codec.encode(entry).length, what);
            assertEquals(v.get("byteCount").asInt(), EntryV2Codec.byteCount(entry), what);
            assertEquals(v.get("knownKind").asBoolean(), entry.knownKind(), what);
            assertEquals(v.get("readOnly").asBoolean(), entry.readOnly(), what);
            if (v.has("record")) {
                byte[] aad = v.get("id").asText().getBytes(US_ASCII);
                byte[] record = seal(rk, aad, v.get("canonical").asText().getBytes(UTF_8), unhex(v.get("nonce")));
                assertEquals(v.get("record").asText(), hex(record), what);
                assertEquals(v.get("canonical").asText(), new String(open(rk, aad, record), UTF_8));
            }
            checked++;
        }
        for (JsonNode v : all.get("entryRewrites")) {
            EntryV2 before = decode(v.get("id").asText(), v.get("json").asText());
            JsonNode change = v.get("change");
            Instant at = Instant.parse(change.get("updated").asText());
            EntryV2 after = new EntryV2(before.kind(), change.has("title") ? change.get("title").asText() : before.title(),
                    before.username(), before.urls(), before.token(), before.secret(), before.history(), before.notes(),
                    before.fields(), before.attachments(), before.tags(), before.favorite(), before.expires(),
                    before.reprompt(), change.has("trashed") ? Instant.parse(change.get("trashed").asText()) : before.trashed(),
                    before.rev() + 1, before.created(), at, before.ext(), before.crit());
            EntryV2Codec.checkWrite(before, after); // the writer keeps every ext (section 12, rule 1)
            assertEquals(v.get("rewritten").asText(), encode(after), v.get("what").asText());
            for (JsonNode kept : v.get("keptBytes")) {
                assertTrue(encode(after).contains(kept.asText()), kept.asText());
            }
            checked++;
        }
        for (JsonNode v : all.get("entriesInvalid")) {
            assertThrows(VaultCorruptedException.class, () -> decode(v.get("id").asText(), v.get("json").asText()),
                    v.get("what").asText());
            checked++;
        }
        for (JsonNode v : all.get("byteLimit")) {
            EntryV2 entry = decode(v.get("id").asText(), v.get("canonical").asText());
            assertEquals(v.get("canonical").asText(), encode(entry));
            assertEquals(v.get("length").asInt(), EntryV2Codec.encode(entry).length);
            int count = EntryV2Codec.byteCount(entry);
            assertEquals(v.get("byteCount").asInt(), count);
            if (v.get("writable").asBoolean()) {
                EntryV2Codec.checkWrite(null, entry);
            } else {
                assertThrows(IllegalArgumentException.class, () -> EntryV2Codec.checkWrite(null, entry));
            }
            checked++;
        }
        assertEquals(List.of(14_000, 14_001), List.of(all.get("byteLimit").get(0).get("byteCount").asInt(),
                all.get("byteLimit").get(1).get("byteCount").asInt()), "both sides of the byte limit (9.9)");
        for (JsonNode v : all.get("secrets")) {
            String aad = v.get("entryId").asText() + "/secret/" + v.get("secretId").asText();
            assertEquals(aad, v.get("aad").asText());
            assertEquals(80, aad.length());
            byte[] plaintext = unhex(v.get("plaintext"));
            byte[] record = seal(rk, aad.getBytes(US_ASCII), plaintext, unhex(v.get("nonce")));
            assertEquals(v.get("record").asText(), hex(record), v.get("what").asText());
            assertArrayEquals(plaintext, open(rk, aad.getBytes(US_ASCII), record));
            if (v.get("referencedBy").asText().equals("totp")) {
                try (OtpUri.Parameters ignored = OtpUri.read(plaintext)) {
                    assertTrue(plaintext.length <= OtpUri.MAX_LENGTH);
                }
            }
            checked++;
        }
        for (JsonNode v : all.get("tombstones")) {
            Tombstone tombstone = Tombstone.parse(v.get("json").asText().getBytes(UTF_8));
            assertEquals(v.get("json").asText(), new String(tombstone.encode(), UTF_8));
            assertEquals(v.get("aad").asText(), new String(Tombstone.aad(v.get("entryId").asText()), US_ASCII));
            assertEquals(46, v.get("aad").asText().length());
            assertEquals(v.get("record").asText(), hex(seal(rk, Tombstone.aad(v.get("entryId").asText()),
                    tombstone.encode(), unhex(v.get("nonce")))));
            checked++;
        }
        for (JsonNode v : all.get("tombstonesInvalid")) {
            assertThrows(IllegalArgumentException.class, () -> Tombstone.parse(v.get("json").asText().getBytes(UTF_8)),
                    v.get("what").asText());
            checked++;
        }
        for (JsonNode v : all.get("attachments")) {
            checkAttachment(v, rk);
            checked++;
        }
        for (JsonNode v : all.get("attachmentHeadersInvalid")) {
            assertThrows(IllegalArgumentException.class,
                    () -> AttachmentHeader.parse(v.get("json").asText().getBytes(UTF_8)), v.get("what").asText());
            checked++;
        }
        for (JsonNode v : all.get("manifest")) {
            assertEquals(v.get("plaintext").asText(), hex(manifest(v)));
            assertEquals(Manifest.LENGTH_7, manifest(v).length);
            assertEquals(v.get("record").asText(), hex(seal(rk, Manifest.AAD, manifest(v), unhex(v.get("nonce")))));
            Manifest.Counts counts = Manifest.counts7(manifest(v));
            assertEquals(v.get("generation").asLong(), counts.generation());
            assertEquals(v.get("chunks").size(), counts.chunks());
            checked++;
        }
        checked += checkTotp(all.get("totp"));
        for (JsonNode v : all.get("states")) {
            VaultState state = VaultState.parse(v.get("json").asText().getBytes(UTF_8));
            List<String> unknown = new ArrayList<>();
            v.get("unknownKeys").forEach(key -> unknown.add(key.asText()));
            assertEquals(unknown, List.copyOf(state.unknownKeys()), v.get("what").asText());
            assertEquals(v.get("rewritten").asText(), new String(rewrite(state, v.get("rewrite")).encode(), UTF_8),
                    v.get("what").asText());
            for (JsonNode kept : v.get("keptBytes")) {
                assertTrue(v.get("rewritten").asText().contains(kept.asText()), kept.asText());
            }
            checked++;
        }
        for (JsonNode v : all.get("statesInvalid")) {
            assertThrows(IllegalArgumentException.class, () -> VaultState.parse(v.get("json").asText().getBytes(UTF_8)),
                    v.get("what").asText());
            checked++;
        }
        for (JsonNode v : all.get("stateUpdate")) {
            VaultState six = VaultState.parse(v.get("format6").asText().getBytes(UTF_8));
            Instant at = Instant.parse(v.get("at").asText());
            VaultState seven = six.formatUpdated(6, 7, at, new VaultState.Backup(v.get("backup").asText(), 6, at));
            assertEquals(v.get("format7").asText(), new String(seven.encode(), UTF_8));
            checked++;
        }
        for (JsonNode v : all.get("migration")) {
            checkMigration(v);
            checked++;
        }
        assertTrue(checked >= 200, "every group has vectors: " + checked);
    }

    private static void checkAttachment(JsonNode v, byte[] rk) {
        int size = v.get("size").asInt();
        byte[] content = attachmentContent(size);
        if (v.has("content")) {
            assertEquals(v.get("content").asText(), hex(content));
        }
        assertEquals(v.get("digest").asText(), hex(sha512(content)));
        String header = v.get("header").asText();
        AttachmentHeader parsed = AttachmentHeader.parse(header.getBytes(UTF_8));
        assertEquals(header, new String(parsed.encode(), UTF_8));
        assertEquals(size, parsed.size());
        assertEquals(v.get("digest").asText(), parsed.digest());
        String attachmentId = v.get("attachmentId").asText();
        byte[] headerAad = AttachmentHeader.aad(UUID.fromString(v.get("entryId").asText()), attachmentId);
        assertEquals(v.get("headerAad").asText(), new String(headerAad, US_ASCII));
        assertEquals(84, headerAad.length);
        assertEquals(v.get("headerRecord").asText(), hex(seal(rk, headerAad, parsed.encode(), unhex(v.get("headerNonce")))));
        int chunks = AttachmentHeader.chunksFor(size);
        assertEquals(chunks, parsed.chunks());
        assertEquals(chunks, v.get("chunks").size());
        ByteBuffer joined = ByteBuffer.allocate(size);
        for (int n = 0; n < chunks; n++) {
            JsonNode c = v.get("chunks").get(n);
            int from = n * AttachmentHeader.CHUNK_SIZE;
            byte[] piece = Arrays.copyOfRange(content, from, Math.min(from + AttachmentHeader.CHUNK_SIZE, size));
            joined.put(piece);
            assertEquals(c.get("id").asText(), AttachmentHeader.chunkId(attachmentId, n));
            assertEquals(c.get("aad").asText(), new String(AttachmentHeader.chunkAad(attachmentId, n, chunks), US_ASCII));
            assertEquals(c.get("length").asInt(), piece.length);
            assertEquals(c.get("sha512").asText(), hex(sha512(piece)));
            byte[] record = seal(rk, AttachmentHeader.chunkAad(attachmentId, n, chunks), piece, unhex(c.get("nonce")));
            assertEquals(c.get("recordSha512").asText(), hex(sha512(record)));
            if (c.has("record")) {
                assertEquals(c.get("record").asText(), hex(record));
            }
            assertTrue(record.length <= 97 + AttachmentHeader.CHUNK_SIZE);
        }
        assertArrayEquals(sha512(content), sha512(joined.array()));
    }

    private static byte[] manifest(JsonNode v) {
        List<Slot> slots = new ArrayList<>();
        v.get("slots").forEach(s -> slots.add(new Slot(unhex(s.get("id")), s.get("kind").asInt(), unhex(s.get("params")),
                unhex(s.get("wrapped")), unhex(s.get("meta")))));
        JsonNode kdf = v.get("tokenKdf");
        List<String> chunkIds = new ArrayList<>();
        v.get("chunks").forEach(c -> chunkIds.add(c.asText()));
        return Manifest.of7(v.get("generation").asLong(), Manifest.tokenHeaderDigest(unhex(v.get("tokenSalt")),
                        new KdfParameters(kdf.get("m").asInt(), kdf.get("t").asInt(), kdf.get("p").asInt())),
                unhex(v.get("keyring")), unhex(v.get("state")), slots, records(v.get("entries")), records(v.get("secrets")),
                records(v.get("tombstones")), records(v.get("attachments")), chunkIds).encode();
    }

    private static Map<String, byte[]> records(JsonNode node) {
        Map<String, byte[]> records = new LinkedHashMap<>();
        node.properties().forEach(field -> records.put(field.getKey(), unhex(field.getValue())));
        return records;
    }

    private static int checkTotp(JsonNode totp) {
        int checked = 0;
        for (JsonNode v : totp.get("rfc6238")) {
            byte[] stored = OtpUri.normalise(v.get("input").asText().getBytes(UTF_8));
            assertEquals(v.get("uri").asText(), new String(stored, UTF_8));
            try (OtpUri.Parameters p = OtpUri.read(stored)) {
                assertEquals(v.get("key").asText(), hex(p.key()));
                assertEquals(v.get("algorithm").asText(), p.algorithm().name());
                Totp.Code code = Totp.at(p, v.get("time").asLong());
                assertEquals(v.get("code").asText(), code.code());
                assertEquals(v.get("remaining").asInt(), code.remaining());
                assertEquals(v.get("counter").asLong(), v.get("time").asLong() / p.period());
            }
            checked++;
        }
        for (JsonNode v : totp.get("base32")) {
            byte[] text = v.get("key32").asText().getBytes(US_ASCII);
            if (v.get("valid").asBoolean()) {
                byte[] key = app.hatchlock.otp.Base32Key.decode(text, 0, text.length);
                assertEquals(v.get("key").asText(), hex(key));
                assertEquals(v.get("key32").asText().length() * 5 / 8, key.length);
                try (OtpUri.Parameters p = OtpUri.read(v.get("uri").asText().getBytes(US_ASCII))) {
                    assertEquals(v.get("code").asText(), Totp.at(p, v.get("time").asLong()).code());
                }
            } else {
                assertThrows(InvalidOtpException.class, () -> app.hatchlock.otp.Base32Key.decode(text, 0, text.length),
                        v.get("key32").asText());
            }
            checked++;
        }
        for (JsonNode v : totp.get("uriNormalisation")) {
            byte[] input = v.get("input").asText().getBytes(UTF_8);
            if (v.get("stored").isNull()) {
                assertThrows(InvalidOtpException.class, () -> OtpUri.normalise(input), v.get("what").asText());
            } else {
                assertEquals(v.get("stored").asText(), new String(OtpUri.normalise(input), UTF_8), v.get("what").asText());
            }
            checked++;
        }
        for (JsonNode v : totp.get("uriReading")) {
            byte[] stored = v.get("stored").asText().getBytes(UTF_8);
            if (v.get("valid").asBoolean()) {
                try (OtpUri.Parameters p = OtpUri.read(stored)) {
                    assertEquals(v.get("key").asText(), hex(p.key()), v.get("what").asText());
                    assertEquals(v.get("algorithm").asText(), p.algorithm().name());
                    assertEquals(v.get("digits").asInt(), p.digits());
                    assertEquals(v.get("period").asInt(), p.period());
                    Totp.Code code = Totp.at(p, v.get("time").asLong());
                    assertEquals(v.get("code").asText(), code.code());
                    assertEquals(v.get("remaining").asInt(), code.remaining());
                }
            } else {
                assertThrows(InvalidOtpException.class, () -> OtpUri.read(stored), v.get("what").asText());
            }
            checked++;
        }
        return checked;
    }

    private static VaultState rewrite(VaultState state, JsonNode rewrite) {
        Instant at = Instant.parse(rewrite.get("at").asText());
        return switch (rewrite.get("op").asText()) {
            case "recoveryCodeDue" -> state.recoveryCodeDue(at);
            case "cardNumberHint" -> state.withCardNumberHint(rewrite.get("value").asBoolean());
            case "formatUpdated" -> state.formatUpdated(rewrite.get("from").asInt(), rewrite.get("to").asInt(), at,
                    rewrite.get("backup").isNull() ? null : new VaultState.Backup(rewrite.get("backup").asText(),
                            rewrite.get("from").asInt(), at));
            default -> throw new AssertionError(rewrite.toString());
        };
    }

    private static void checkMigration(JsonNode v) {
        String what = v.get("what").asText();
        UUID id = UUID.fromString(v.get("id").asText());
        EntryV2 v2 = SqliteVault.format7Entry(EntryCodec.decode(id, v.get("format6").asText().getBytes(UTF_8)));
        int worstCase = SqliteVault.worstCaseLength(v2);
        assertEquals(v.get("worstCaseLength").asInt(), worstCase, what);
        boolean moved = worstCase > SqliteVault.MAX_UPDATED_LENGTH;
        assertEquals(v.get("moved").asBoolean(), moved, what);
        if (moved) {
            JsonNode m = v.get("movedNotes");
            assertEquals(m.get("utf8Sha512").asText(), hex(sha512(v2.notes().getBytes(UTF_8))));
            assertEquals(m.get("utf8Length").asInt(), v2.notes().getBytes(UTF_8).length);
            assertEquals(m.get("aad").asText(), new String(SqliteVault.secretAad(id, UUID.fromString(m.get("secretId").asText())),
                    US_ASCII));
            v2 = movedNotes(v2, UUID.fromString(m.get("fieldId").asText()), UUID.fromString(m.get("secretId").asText()));
        }
        EntryV2Codec.checkReaderRules(v2);
        assertEquals(v.get("format7").asText(), encode(v2), what);
        assertEquals(v.get("length").asInt(), EntryV2Codec.encode(v2).length, what);
        if (v.has("worstCaseTrashedLength")) {
            EntryV2 trashed = with(v2, v2.favorite(), v2.expires(), v2.reprompt(), Instant.parse("2027-01-08T09:00:00.123456789Z"),
                    v2.rev(), v2.ext(), v2.crit());
            assertEquals(v.get("worstCaseTrashedLength").asInt(), SqliteVault.worstCaseLength(trashed), what);
        }
    }

    /** Section 20, step 3, with given ids (the update takes random ones). */
    private static EntryV2 movedNotes(EntryV2 v2, UUID fieldId, UUID secretId) {
        EntryV2.Field notes = EntryV2.Field.hidden(fieldId, SqliteVault.MOVED_NOTES_LABEL, "", secretId, "");
        return new EntryV2(v2.kind(), v2.title(), v2.username(), v2.urls(), v2.token(), v2.secret(), v2.history(), "",
                List.of(notes), v2.attachments(), v2.tags(), v2.favorite(), v2.expires(), v2.reprompt(), v2.trashed(),
                v2.rev(), v2.created(), v2.updated(), v2.ext(), v2.crit());
    }

    // ------------------------------------------------------------------ write

    /** The vectors, computed from fixed inputs with this implementation. */
    static ObjectNode write() {
        ObjectNode root = F.objectNode();
        root.put("about", "Known-answer vectors of vault format 7 (docs/vault-format-7.md, section 21). All byte values are"
                + " lower-case hex; text values (JSON texts, URIs, aad) are given as they are. Written by Format7VectorsTest"
                + " (Java), recomputed by check_format7_vectors.py (Python standard library only).");
        byte[] rk = recordKey();
        root.putObject("recordKey").put("about", "RK = HKDF-Expand(DK, \"seed-perm-pw-mgr/v1/vault/record-key\", 64);"
                + " every record below is sealed under this RK").put("dk", hex(dataKey())).put("rk", hex(rk));
        Map<String, String> sealedEntries = new LinkedHashMap<>();
        writeEntries(root, rk, sealedEntries);
        writeEntryRewrites(root);
        writeInvalidEntries(root);
        writeByteLimit(root);
        Map<String, String> sealedSecrets = writeSecrets(root, rk);
        Map<String, String> sealedTombstones = writeTombstones(root, rk);
        Map<String, String> sealedHeaders = new LinkedHashMap<>();
        List<String> chunkIds = new ArrayList<>();
        writeAttachments(root, rk, sealedHeaders, chunkIds);
        writeManifest(root, rk, sealedEntries, sealedSecrets, sealedTombstones, sealedHeaders, chunkIds);
        writeTotp(root);
        writeStates(root);
        writeMigration(root);
        return root;
    }

    // ---- entries

    private static final String EXAMPLE_ID = "0b0e7a5c-6f1e-4a8e-9c1b-3f6d2b8e4a11";
    private static final UUID EXAMPLE_SECRET = UUID.fromString("5f0c1a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b");

    /** The example entry of 9.1, with full ids and token. */
    static EntryV2 example() {
        return with(entry(EntryV2.LOGIN, "GitHub", "octo", List.of(new EntryV2.Url("https://github.com/login")),
                        token("example"), null, List.of(EntryV2.PasswordRef.secret(EXAMPLE_SECRET)), "", List.of(), List.of(),
                        List.of("work")),
                false, null, false, null, 3, JsonValue.Obj.EMPTY, List.of());
    }

    private static ObjectNode entryVector(ArrayNode out, String what, String id, String json) {
        EntryV2 entry = decode(id, json);
        ObjectNode v = out.addObject().put("what", what).put("id", id).put("json", json).put("canonical", encode(entry))
                .put("length", EntryV2Codec.encode(entry).length).put("byteCount", EntryV2Codec.byteCount(entry))
                .put("knownKind", entry.knownKind()).put("readOnly", entry.readOnly());
        return v;
    }

    private static void writeEntries(ObjectNode root, byte[] rk, Map<String, String> sealed) {
        ArrayNode out = root.putArray("entries");
        // the example of 9.1, sealed
        ObjectNode example = entryVector(out, "the example entry of 9.1 (login), sealed: seal(RK, entry id, JSON)",
                EXAMPLE_ID, encode(example()));
        byte[] record = seal(rk, EXAMPLE_ID.getBytes(US_ASCII), EntryV2Codec.encode(example()), nonce("entry example"));
        example.put("nonce", hex(nonce("entry example"))).put("record", hex(record));
        sealed.put(EXAMPLE_ID, hex(record));
        EntryV2 critical = with(example(), false, null, false, null, 3, obj("{\"later\":true}"), List.of("later"));
        String criticalId = uuid("example with crit");
        ObjectNode crit = entryVector(out, "the example of 9.1 with a non-empty crit on the entry: read-only", criticalId,
                encode(critical));
        byte[] critRecord = seal(rk, criticalId.getBytes(US_ASCII), EntryV2Codec.encode(critical), nonce("entry crit"));
        crit.put("nonce", hex(nonce("entry crit"))).put("record", hex(critRecord));
        sealed.put(criticalId, hex(critRecord));

        entryVector(out, "note (kind note), notes with escapes, tags", uuid("note"), encode(with(
                entry(EntryV2.NOTE, "Shopping list", "", List.of(), null, null, List.of(),
                        "Milk\nEggs\t\"organic\" \\ 1/2 \u00e9\u20ac\uD83D\uDE00\u0007", List.of(), List.of(),
                        List.of("home", "\u00dcbung")),
                true, null, false, null, 2, JsonValue.Obj.EMPTY, List.of())));
        entryVector(out, "note marked secret: the body in a hidden field with role note.body, notes empty",
                uuid("secret note"), encode(entry(EntryV2.NOTE, "Diary", "", List.of(), null, null, List.of(), "",
                        List.of(EntryV2.Field.hidden(id("field note body"), "", "note.body", id("secret note body"), "")),
                        List.of(), List.of())));
        entryVector(out, "card with every built-in field (text, hidden with the card number hint, date)", uuid("card"),
                encode(with(entry(EntryV2.CARD, "Visa", "", List.of(), null, null, List.of(), "", List.of(
                                EntryV2.Field.text(id("field card holder"), "Cardholder", "card.holder", "Jane Doe"),
                                EntryV2.Field.hidden(id("field card number"), "Number", "card.number", id("secret card number"),
                                        "4242"),
                                EntryV2.Field.date(id("field card expiry"), "Expiry", "card.expiry", "2029-03"),
                                EntryV2.Field.hidden(id("field card cvv"), "CVV", "card.cvv", id("secret card cvv"), ""),
                                EntryV2.Field.hidden(id("field card pin"), "PIN", "card.pin", id("secret card pin"), ""),
                                EntryV2.Field.text(id("field card brand"), "Brand", "card.brand", "Visa")),
                        List.of(), List.of("finance")), false, "2029-03", true, null, 1, JsonValue.Obj.EMPTY, List.of())));
        entryVector(out, "identity with every built-in field", uuid("identity"), encode(entry(EntryV2.IDENTITY, "Jane",
                "", List.of(), null, null, List.of(), "", List.of(
                        EntryV2.Field.text(id("field id name"), "Name", "id.name", "Jane Doe"),
                        EntryV2.Field.text(id("field id email"), "Email", "id.email", "jane@example.com"),
                        EntryV2.Field.text(id("field id phone"), "Phone", "id.phone", "+41 79 000 00 00"),
                        EntryV2.Field.text(id("field id address"), "Address", "id.address", "Main Street 1\n8000 Z\u00fcrich"),
                        EntryV2.Field.text(id("field id company"), "Company", "id.company", ""),
                        EntryV2.Field.date(id("field id birthdate"), "Born", "id.birthdate", "1990-02-28"),
                        EntryV2.Field.hidden(id("field id document"), "Passport", "id.document", id("secret id document"), "")),
                List.of(), List.of())));
        entryVector(out, "other: every field kind (text, hidden, totp, date), URLs, attachments, flags, trashed",
                uuid("other"), encode(with(entry(EntryV2.OTHER, "Router", "", List.of(new EntryV2.Url("http://192.168.1.1/"),
                                new EntryV2.Url("https://example.com/a?b=c&d=%20")), null, null, List.of(), "admin console",
                        List.of(EntryV2.Field.text(id("field other text"), "Customer no.", "", "A-1234"),
                                EntryV2.Field.hidden(id("field other hidden"), "Recovery phrase", "", id("secret other hidden"), ""),
                                EntryV2.Field.totp(id("field other totp"), "One-time code", "", id("secret other totp")),
                                EntryV2.Field.date(id("field other date"), "Valid until", "", "2029-03-31")),
                        List.of(id("attachment other 1"), id("attachment other 2")), List.of("network", "home")),
                        true, "2027-12", true, Instant.parse("2027-01-08T09:00:00.500Z"), 7, JsonValue.Obj.EMPTY, List.of())));
        entryVector(out, "unknown kind (wifi): valid, read-only; token and secret both set, history", uuid("unknown kind"),
                encode(entry("wifi", "Home network", "", List.of(), token("wifi"), id("secret wifi"),
                        List.of(EntryV2.PasswordRef.token(token("wifi old")), EntryV2.PasswordRef.secret(id("secret wifi old"))),
                        "", List.of(), List.of(), List.of())));
        entryVector(out, "unknown field kind (passkey) with value, secret and secrets, and one with the required keys only:"
                        + " kept, the entry stays writable", uuid("unknown field kind"),
                encode(entry(EntryV2.LOGIN, "Bank", "jane", List.of(new EntryV2.Url("https://bank.example")),
                        token("bank"), null, List.of(), "", List.of(
                                new EntryV2.Field(id("field passkey"), "passkey", "Passkey", "", "credential 1",
                                        id("secret passkey"), List.of(id("secret passkey 1"), id("secret passkey 2")), null,
                                        JsonValue.Obj.EMPTY, List.of()),
                                new EntryV2.Field(id("field bare"), "x9", "", "", null, null, null, null, JsonValue.Obj.EMPTY,
                                        List.of())),
                        List.of(), List.of())));
        entryVector(out, "unknown role (bank.iban) on a text field: valid, shown like a custom field", uuid("unknown role"),
                encode(entry(EntryV2.OTHER, "Account", "", List.of(), null, null, List.of(), "",
                        List.of(EntryV2.Field.text(id("field iban"), "IBAN", "bank.iban", "CH00 0000 0000 0000 0000 0"),
                                EntryV2.Field.date(id("field odd role"), "Known role, other kind", "card.number", "2030-01")),
                        List.of(), List.of())));
        entryVector(out, "ext with number literals 1e2, 1.50 and a 30-digit integer on the entry, a field and a URL"
                        + " object, without crit: writable, kept byte for byte", uuid("ext literals"),
                extLiteralsJson());
        entryVector(out, "crit on a field: read-only", uuid("crit field"), encode(entry(EntryV2.OTHER, "Crit field", "",
                List.of(), null, null, List.of(), "", List.of(new EntryV2.Field(id("field crit"), "text", "Label", "", "v",
                        null, null, null, obj("{\"x\":1}"), List.of("x"))), List.of(), List.of())));
        entryVector(out, "crit on a URL object: read-only", uuid("crit url"), encode(entry(EntryV2.LOGIN, "Crit URL", "u",
                List.of(new EntryV2.Url("https://a.example", obj("{\"y\":true}"), List.of("y"))), token("crit url"), null,
                List.of(), "", List.of(), List.of(), List.of())));
        String deep = "[".repeat(31) + "]".repeat(31);
        entryVector(out, "ext exactly 32 deep (the ext object is depth 1)", uuid("deep"),
                encode(with(entry(EntryV2.OTHER, "Deep", "", List.of(), null, null, List.of(), "", List.of(), List.of(),
                        List.of()), false, null, false, null, 1, obj("{\"d\":" + deep + "}"), List.of())));
        entryVector(out, "a number literal of exactly 100 characters in ext", uuid("literal 100"),
                encode(with(entry(EntryV2.OTHER, "Literal", "", List.of(), null, null, List.of(), "", List.of(), List.of(),
                                List.of()), false, null, false, null, 1,
                        obj("{\"n\":-0." + "1".repeat(95) + "e5}"), List.of())));
        entryVector(out, "every count at its maximum: 20 URLs, 5 history items, 50 fields, 10 attachments, 20 tags",
                uuid("maximum counts"), encode(maximumCounts()));
        entryVector(out, "dates and instants at their bounds, leap days, rev 2^53 - 1", uuid("bounds"),
                encode(new EntryV2(EntryV2.OTHER, "Bounds", "", List.of(), null, null, List.of(), "", List.of(
                        EntryV2.Field.date(id("field leap 2000"), "Leap", "", "2000-02-29"),
                        EntryV2.Field.date(id("field leap 2024"), "Leap", "", "2024-02-29"),
                        EntryV2.Field.date(id("field first"), "First", "", "0001-01-01"),
                        EntryV2.Field.date(id("field last"), "Last", "", "9999-12")), List.of(), List.of(), false, "9999-12-31",
                        false, Instant.parse("9999-12-31T23:59:59.999999999Z"), EntryV2Codec.MAX_REV,
                        Instant.parse("0001-01-01T00:00:00Z"), Instant.parse("2026-12-07T08:30:00.000001Z"),
                        JsonValue.Obj.EMPTY, List.of())));
        entryVector(out, "a text readers accept that is not canonical: other key order, white space, escapes, an instant"
                        + " of one fraction digit, empty ext and crit on a URL object, a raw emoji, a lone \\/",
                uuid("not canonical"), notCanonicalJson());
    }

    private static String extLiteralsJson() {
        String json = encode(entry(EntryV2.LOGIN, "Literals", "lit", List.of(new EntryV2.Url("https://lit.example",
                        obj("{\"y\":{\"z\":[1E+2,-0]}}"), List.of())), token("literals"), null, List.of(), "",
                List.of(new EntryV2.Field(id("field literal"), "text", "L", "", "v", null, null, null,
                        obj("{\"x\":1.50,\"w\":[]}"), List.of())), List.of(), List.of()));
        // the entry's ext with the three literals of 21, in an order that is not sorted
        return json.replace("\"ext\":{},\"crit\":[]}", "\"ext\":{\"zLater\":{\"n\":[1e2,1.50,123456789012345678901234567890],"
                + "\"s\":\"kept\"},\"aFirst\":0.0e-0},\"crit\":[]}");
    }

    private static String notCanonicalJson() {
        return "{ \"crit\" : [ ], \"ext\" : { },\n \"updated\":\"2026-12-07T08:30:00.1Z\", \"created\":\"2026-12-06T10:00:00Z\","
                + "\t\"rev\":1,\"trashed\":null,\"reprompt\":false,\"expires\":null,\"favorite\":false,\"tags\":[\"\\u0041b\"],"
                + "\"attachments\":[],\"fields\":[{\"crit\":[],\"ext\":{},\"value\":\"\\u00e9\\/x\",\"role\":\"\",\"label\":\"\","
                + "\"kind\":\"text\",\"id\":\"" + uuid("field not canonical") + "\"}],\"notes\":\"\uD83D\uDE00\\ud83d\\ude00\","
                + "\"history\":[{\"secret\":\"" + uuid("secret not canonical") + "\",\"token\":null}],\"secret\":null,"
                + "\"token\":\"" + token("not canonical") + "\",\"urls\":[{\"crit\":[],\"url\":\"https:\\/\\/x.example\",\"ext\":{}}],"
                + "\"username\":\"\\t\",\"title\":\"\\\"Quoted\\\"\",\"kind\":\"login\" }\r\n";
    }

    private static EntryV2 maximumCounts() {
        List<EntryV2.Url> urls = new ArrayList<>();
        for (int i = 0; i < EntryV2Codec.MAX_URLS; i++) {
            urls.add(new EntryV2.Url("https://u" + i + ".example"));
        }
        List<EntryV2.PasswordRef> history = new ArrayList<>();
        for (int i = 0; i < EntryV2Codec.MAX_HISTORY; i++) {
            history.add(i % 2 == 0 ? EntryV2.PasswordRef.token(token("history " + i))
                    : EntryV2.PasswordRef.secret(id("secret history " + i)));
        }
        List<EntryV2.Field> fields = new ArrayList<>();
        for (int i = 0; i < EntryV2Codec.MAX_FIELDS; i++) {
            fields.add(EntryV2.Field.text(id("field " + i), "F" + i, "", ""));
        }
        List<UUID> attachments = new ArrayList<>();
        for (int i = 0; i < EntryV2Codec.MAX_ATTACHMENTS; i++) {
            attachments.add(id("attachment " + i));
        }
        List<String> tags = new ArrayList<>();
        for (int i = 0; i < EntryV2Codec.MAX_TAGS; i++) {
            tags.add("t" + i);
        }
        return entry(EntryV2.LOGIN, "Full", "full", urls, null, id("secret full"), history, "", fields, attachments, tags);
    }

    private static void writeEntryRewrites(ObjectNode root) {
        ArrayNode out = root.putArray("entryRewrites");
        String json = extLiteralsJson();
        EntryV2 before = decode(uuid("ext literals"), json);
        EntryV2 after = new EntryV2(before.kind(), "Literals renamed", before.username(), before.urls(), before.token(),
                before.secret(), before.history(), before.notes(), before.fields(), before.attachments(), before.tags(),
                before.favorite(), before.expires(), before.reprompt(), before.trashed(), before.rev() + 1, before.created(),
                Instant.parse("2027-02-01T12:00:00Z"), before.ext(), before.crit());
        ObjectNode v = out.addObject().put("what", "the title changed (rev + 1, updated): every ext kept byte for byte")
                .put("id", uuid("ext literals")).put("json", json);
        v.putObject("change").put("title", "Literals renamed").put("updated", "2027-02-01T12:00:00Z");
        v.put("rewritten", encode(after));
        v.putArray("keptBytes").add("\"ext\":{\"zLater\":{\"n\":[1e2,1.50,123456789012345678901234567890],\"s\":\"kept\"},"
                + "\"aFirst\":0.0e-0}").add("\"ext\":{\"x\":1.50,\"w\":[]}").add("\"ext\":{\"y\":{\"z\":[1E+2,-0]}}");
        EntryV2 trashed = new EntryV2(before.kind(), before.title(), before.username(), before.urls(), before.token(),
                before.secret(), before.history(), before.notes(), before.fields(), before.attachments(), before.tags(),
                before.favorite(), before.expires(), before.reprompt(), Instant.parse("2027-02-02T00:00:00.123456789Z"),
                before.rev() + 1, before.created(), Instant.parse("2027-02-02T00:00:00.123456789Z"), before.ext(),
                before.crit());
        ObjectNode t = out.addObject().put("what", "moved to the trash (trashed, rev + 1, updated): every ext kept")
                .put("id", uuid("ext literals")).put("json", json);
        t.putObject("change").put("trashed", "2027-02-02T00:00:00.123456789Z").put("updated", "2027-02-02T00:00:00.123456789Z");
        t.put("rewritten", encode(trashed));
        t.set("keptBytes", v.get("keptBytes").deepCopy());
    }

    private static void writeInvalidEntries(ObjectNode root) {
        ArrayNode out = root.putArray("entriesInvalid");
        String base = encode(new EntryV2(EntryV2.OTHER, "Base", "", List.of(new EntryV2.Url("https://base.example")), null,
                null, List.of(), "", List.of(EntryV2.Field.text(id("field base"), "Label", "", "value")),
                List.of(id("attachment base")), List.of("tag"), false, null, false, null, 1, CREATED, UPDATED,
                obj("{\"a\":1}"), List.of()));
        String login = encode(entry(EntryV2.LOGIN, "Login", "user", List.of(), token("invalid base"), null, List.of(), "",
                List.of(EntryV2.Field.hidden(id("field login hidden"), "PIN", "", id("secret login hidden"), "")), List.of(),
                List.of()));
        String id = uuid("invalid");
        Map<String, String> cases = new LinkedHashMap<>();
        cases.put("duplicate key at the top level", replace(base, "\"kind\":\"other\",", "\"kind\":\"other\",\"kind\":\"other\","));
        cases.put("duplicate key in a field", replace(base, "\"label\":\"Label\",", "\"label\":\"Label\",\"label\":\"Label\","));
        cases.put("duplicate key inside ext: {\"a\":1,\"a\":2}", replace(base, "\"ext\":{\"a\":1}", "\"ext\":{\"a\":1,\"a\":2}"));
        cases.put("duplicate key inside ext after unescaping: {\"a\":1,\"\\u0061\":2}",
                replace(base, "\"ext\":{\"a\":1}", "\"ext\":{\"a\":1,\"\\u0061\":2}"));
        cases.put("duplicate key deep inside ext", replace(base, "\"ext\":{\"a\":1}", "\"ext\":{\"a\":[{\"k\":1,\"k\":1}]}"));
        cases.put("an unknown top-level key", replace(base, "\"kind\":\"other\",", "\"kind\":\"other\",\"color\":\"red\","));
        cases.put("a top-level key missing (crit)", replace(base, "\"ext\":{\"a\":1},\"crit\":[]}", "\"ext\":{\"a\":1}}"));
        cases.put("crit names a key not in ext", replace(base, "{\"a\":1},\"crit\":[]}", "{\"a\":1},\"crit\":[\"b\"]}"));
        cases.put("crit names a key twice", replace(base, "{\"a\":1},\"crit\":[]}", "{\"a\":1},\"crit\":[\"a\",\"a\"]}"));
        cases.put("crit names a key of another object's ext (the entry's, on a field)",
                replace(base, "\"value\":\"value\",\"ext\":{},\"crit\":[]", "\"value\":\"value\",\"ext\":{},\"crit\":[\"a\"]"));
        cases.put("crit is not an array", replace(base, "{\"a\":1},\"crit\":[]}", "{\"a\":1},\"crit\":\"a\"}"));
        cases.put("an item of crit is not a string", replace(base, "{\"a\":1},\"crit\":[]}", "{\"a\":1},\"crit\":[1]}"));
        cases.put("ext deeper than 32", replace(base, "\"ext\":{\"a\":1}", "\"ext\":{\"a\":" + "[".repeat(32) + "]".repeat(32) + "}"));
        cases.put("a number literal of 101 characters in ext", replace(base, "\"ext\":{\"a\":1}", "\"ext\":{\"a\":1" + "0".repeat(100) + "}"));
        cases.put("ext is not an object", replace(base, "\"ext\":{\"a\":1}", "\"ext\":[]"));
        cases.put("a key of ext that does not match [a-z][a-zA-Z0-9]{0,39}", replace(base, "\"ext\":{\"a\":1}", "\"ext\":{\"A\":1}"));
        cases.put("a key of ext of 41 characters", replace(base, "\"ext\":{\"a\":1}", "\"ext\":{\"a" + "b".repeat(40) + "\":1}"));
        cases.put("an unpaired surrogate escape (high)", replace(base, "\"title\":\"Base\"", "\"title\":\"Base\\ud800\""));
        cases.put("an unpaired surrogate escape (low)", replace(base, "\"title\":\"Base\"", "\"title\":\"\\udc00Base\""));
        cases.put("an unpaired surrogate escape in a key of ext", replace(base, "\"ext\":{\"a\":1}", "\"ext\":{\"a\":{\"\\ud800\":1}}"));
        cases.put("trailing data after the object", base + "{}");
        cases.put("a byte order mark", "\uFEFF" + base);
        cases.put("a comment", replace(base, "{\"kind\"", "{/* c */\"kind\""));
        cases.put("NaN inside ext", replace(base, "\"ext\":{\"a\":1}", "\"ext\":{\"a\":NaN}"));
        cases.put("a single-quoted string", replace(base, "\"title\":\"Base\"", "\"title\":'Base'"));
        cases.put("not an object", "[" + base + "]");
        cases.put("kind of an invalid grammar (upper case)", replace(base, "\"kind\":\"other\"", "\"kind\":\"Other\""));
        cases.put("kind of 21 characters", replace(base, "\"kind\":\"other\"", "\"kind\":\"a" + "b".repeat(20) + "\""));
        cases.put("title empty", replace(base, "\"title\":\"Base\"", "\"title\":\"\""));
        cases.put("title of 201 code units", replace(base, "\"title\":\"Base\"", "\"title\":\"" + "t".repeat(201) + "\""));
        cases.put("title of 101 emoji (202 code units)", replace(base, "\"title\":\"Base\"",
                "\"title\":\"" + "\uD83D\uDE00".repeat(101) + "\""));
        cases.put("username on a kind other than login", replace(base, "\"username\":\"\"", "\"username\":\"u\""));
        cases.put("notes of 4 001 code units", replace(base, "\"notes\":\"\"", "\"notes\":\"" + "n".repeat(4001) + "\""));
        cases.put("a URL of 2 001 code units", replace(base, "\"url\":\"https://base.example\"", "\"url\":\"" + "u".repeat(2001) + "\""));
        cases.put("an empty URL", replace(base, "\"url\":\"https://base.example\"", "\"url\":\"\""));
        cases.put("a URL object with an unknown key", replace(base, "{\"url\":\"https://base.example\"}",
                "{\"url\":\"https://base.example\",\"title\":\"x\"}"));
        cases.put("21 URLs", replace(base, "\"urls\":[{\"url\":\"https://base.example\"}]",
                "\"urls\":[" + String.join(",", Collections.nCopies(21, "{\"url\":\"https://base.example\"}")) + "]"));
        cases.put("a login with token and secret", replace(login, "\"secret\":null,\"history\"",
                "\"secret\":\"" + uuid("secret both") + "\",\"history\""));
        cases.put("a login with neither token nor secret", replace(login, "\"token\":\"" + token("invalid base") + "\"", "\"token\":null"));
        cases.put("a token with a wrong checksum (one character changed)", replace(login, token("invalid base"),
                token("invalid base").substring(0, 50) + (token("invalid base").charAt(50) == 'A' ? "B" : "A")
                        + token("invalid base").substring(51)));
        String good = token("invalid base");
        cases.put("a token with a space inside (not its text form, section 17)", replace(login, good,
                good.substring(0, 54) + " " + good.substring(54)));
        cases.put("a token with a line break at the end", replace(login, good, good + "\\n"));
        cases.put("a token with base64 padding", replace(login, good, good + "="));
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        cases.put("a token whose unused last bits are not zero", replace(login, good, good.substring(0, 107)
                + alphabet.charAt(alphabet.indexOf(good.charAt(107)) ^ 1)));
        cases.put("a history token with a space inside", replace(login, "\"history\":[]", "\"history\":[{\"token\":\""
                + token("h").substring(0, 54) + " " + token("h").substring(54) + "\",\"secret\":null}]"));
        cases.put("other with a password", replace(base, "\"token\":null", "\"token\":\"" + token("invalid base") + "\""));
        cases.put("6 history items", replace(login, "\"history\":[]", "\"history\":["
                + String.join(",", List.of(0, 1, 2, 3, 4, 5).stream().map(i -> "{\"token\":null,\"secret\":\"" + uuid("h" + i)
                + "\"}").toList()) + "]"));
        cases.put("a history item with token and secret", replace(login, "\"history\":[]", "\"history\":[{\"token\":\""
                + token("h") + "\",\"secret\":\"" + uuid("h") + "\"}]"));
        cases.put("a history item without the key token", replace(login, "\"history\":[]",
                "\"history\":[{\"secret\":\"" + uuid("h") + "\"}]"));
        cases.put("a secret referenced twice (current and a field)", replace(login, "\"history\":[]",
                "\"history\":[{\"token\":null,\"secret\":\"" + uuid("secret login hidden") + "\"}]"));
        cases.put("an id with upper-case digits", replace(login, uuid("secret login hidden"), uuid("secret login hidden").toUpperCase()));
        cases.put("an id that is not a UUID", replace(login, uuid("secret login hidden"), "not-a-uuid"));
        cases.put("a hidden field without hint", replace(login, ",\"hint\":\"\"", ""));
        cases.put("a hint of 5 code units", replace(login, "\"hint\":\"\"", "\"hint\":\"12345\""));
        cases.put("a text field with a secret", replace(base, "\"value\":\"value\"", "\"value\":\"value\",\"secret\":\""
                + uuid("s") + "\""));
        cases.put("a text field without value", replace(base, "\"value\":\"value\",", ""));
        cases.put("a text value of 1 001 code units", replace(base, "\"value\":\"value\"", "\"value\":\"" + "v".repeat(1001) + "\""));
        cases.put("a field label of 101 code units", replace(base, "\"label\":\"Label\"", "\"label\":\"" + "l".repeat(101) + "\""));
        cases.put("a role with a digit", replace(base, "\"role\":\"\"", "\"role\":\"card1.x\""));
        cases.put("a role with an upper-case letter", replace(base, "\"role\":\"\"", "\"role\":\"card.Number\""));
        cases.put("a field kind of an invalid grammar", replace(base, "\"kind\":\"text\"", "\"kind\":\"Text\""));
        cases.put("two fields with the same id", replace(base, "\"fields\":[", "\"fields\":[{\"id\":\"" + uuid("field base")
                + "\",\"kind\":\"text\",\"label\":\"\",\"role\":\"\",\"value\":\"\",\"ext\":{},\"crit\":[]},"));
        cases.put("a field of an unknown kind with a hint", replace(base, "\"kind\":\"text\",\"label\":\"Label\",\"role\":\"\","
                + "\"value\":\"value\"", "\"kind\":\"later\",\"label\":\"Label\",\"role\":\"\",\"hint\":\"\""));
        cases.put("a field of an unknown kind with secret null", replace(base, "\"kind\":\"text\",\"label\":\"Label\",\"role\":\"\","
                + "\"value\":\"value\"", "\"kind\":\"later\",\"label\":\"Label\",\"role\":\"\",\"secret\":null"));
        cases.put("a field of an unknown kind with 9 secrets", replace(base, "\"kind\":\"text\",\"label\":\"Label\",\"role\":\"\","
                + "\"value\":\"value\"", "\"kind\":\"later\",\"label\":\"Label\",\"role\":\"\",\"secrets\":["
                + String.join(",", List.of(0, 1, 2, 3, 4, 5, 6, 7, 8).stream().map(i -> "\"" + uuid("s" + i) + "\"").toList()) + "]"));
        cases.put("a field of an unknown kind with a value of 4 001 code units", replace(base, "\"kind\":\"text\",\"label\":\"Label\","
                + "\"role\":\"\",\"value\":\"value\"", "\"kind\":\"later\",\"label\":\"Label\",\"role\":\"\",\"value\":\""
                + "v".repeat(4001) + "\""));
        cases.put("51 fields", replace(base, "\"fields\":[{\"id\":\"" + uuid("field base") + "\",\"kind\":\"text\",\"label\":\"Label\","
                + "\"role\":\"\",\"value\":\"value\",\"ext\":{},\"crit\":[]}]", "\"fields\":[" + fields51() + "]"));
        cases.put("11 attachments", replace(base, "\"attachments\":[{\"id\":\"" + uuid("attachment base") + "\"}]",
                "\"attachments\":[" + String.join(",", List.of(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10).stream()
                        .map(i -> "{\"id\":\"" + uuid("a" + i) + "\"}").toList()) + "]"));
        cases.put("an attachment referenced twice", replace(base, "\"attachments\":[{\"id\":\"" + uuid("attachment base") + "\"}]",
                "\"attachments\":[{\"id\":\"" + uuid("attachment base") + "\"},{\"id\":\"" + uuid("attachment base") + "\"}]"));
        cases.put("an attachment reference with another key", replace(base, "{\"id\":\"" + uuid("attachment base") + "\"}",
                "{\"id\":\"" + uuid("attachment base") + "\",\"name\":\"x\"}"));
        cases.put("21 tags", replace(base, "\"tags\":[\"tag\"]", "\"tags\":[" + String.join(",", List.of(0, 1, 2, 3, 4, 5, 6, 7,
                8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20).stream().map(i -> "\"t" + i + "\"").toList()) + "]"));
        cases.put("a tag with a comma", replace(base, "\"tags\":[\"tag\"]", "\"tags\":[\"a,b\"]"));
        cases.put("a tag with a control character (U+0085)", replace(base, "\"tags\":[\"tag\"]", "\"tags\":[\"a\\u0085\"]"));
        cases.put("an empty tag", replace(base, "\"tags\":[\"tag\"]", "\"tags\":[\"\"]"));
        cases.put("a tag of 51 code units", replace(base, "\"tags\":[\"tag\"]", "\"tags\":[\"" + "t".repeat(51) + "\"]"));
        cases.put("favorite as a string", replace(base, "\"favorite\":false", "\"favorite\":\"false\""));
        cases.put("expires 2027-02-29 (not a leap year)", replace(base, "\"expires\":null", "\"expires\":\"2027-02-29\""));
        cases.put("expires 2100-02-29 (not a leap year)", replace(base, "\"expires\":null", "\"expires\":\"2100-02-29\""));
        cases.put("expires 2027-13", replace(base, "\"expires\":null", "\"expires\":\"2027-13\""));
        cases.put("expires 2027-00", replace(base, "\"expires\":null", "\"expires\":\"2027-00\""));
        cases.put("expires 0000-01", replace(base, "\"expires\":null", "\"expires\":\"0000-01\""));
        cases.put("expires 2027-1-01", replace(base, "\"expires\":null", "\"expires\":\"2027-1-01\""));
        cases.put("expires with a time", replace(base, "\"expires\":null", "\"expires\":\"2027-01-01T00:00:00Z\""));
        cases.put("a date field 2027-04-31", replace(base, "\"kind\":\"text\",\"label\":\"Label\",\"role\":\"\",\"value\":\"value\"",
                "\"kind\":\"date\",\"label\":\"Label\",\"role\":\"\",\"value\":\"2027-04-31\""));
        cases.put("an instant with a lower-case z", replace(base, "\"updated\":\"2026-12-07T08:30:00Z\"", "\"updated\":\"2026-12-07T08:30:00z\""));
        cases.put("an instant with a lower-case t", replace(base, "\"updated\":\"2026-12-07T08:30:00Z\"", "\"updated\":\"2026-12-07t08:30:00Z\""));
        cases.put("an instant at hour 24", replace(base, "\"updated\":\"2026-12-07T08:30:00Z\"", "\"updated\":\"2026-12-07T24:00:00Z\""));
        cases.put("an instant at second 60", replace(base, "\"updated\":\"2026-12-07T08:30:00Z\"", "\"updated\":\"2026-12-07T08:30:60Z\""));
        cases.put("an instant with 10 fraction digits", replace(base, "\"updated\":\"2026-12-07T08:30:00Z\"",
                "\"updated\":\"2026-12-07T08:30:00.1234567890Z\""));
        cases.put("an instant with an empty fraction", replace(base, "\"updated\":\"2026-12-07T08:30:00Z\"", "\"updated\":\"2026-12-07T08:30:00.Z\""));
        cases.put("an instant with an offset", replace(base, "\"updated\":\"2026-12-07T08:30:00Z\"", "\"updated\":\"2026-12-07T08:30:00+00:00\""));
        cases.put("an instant without seconds", replace(base, "\"updated\":\"2026-12-07T08:30:00Z\"", "\"updated\":\"2026-12-07T08:30Z\""));
        cases.put("an instant of year 0000", replace(base, "\"updated\":\"2026-12-07T08:30:00Z\"", "\"updated\":\"0000-12-07T08:30:00Z\""));
        cases.put("an instant on 2026-02-30", replace(base, "\"updated\":\"2026-12-07T08:30:00Z\"", "\"updated\":\"2026-02-30T08:30:00Z\""));
        cases.put("trashed as a date", replace(base, "\"trashed\":null", "\"trashed\":\"2027-01-08\""));
        cases.put("rev 0", replace(base, "\"rev\":1", "\"rev\":0"));
        cases.put("rev 2^53", replace(base, "\"rev\":1", "\"rev\":9007199254740992"));
        cases.put("rev 1.0", replace(base, "\"rev\":1", "\"rev\":1.0"));
        cases.put("rev 1e0", replace(base, "\"rev\":1", "\"rev\":1e0"));
        cases.put("rev -1", replace(base, "\"rev\":1", "\"rev\":-1"));
        cases.put("rev 01", replace(base, "\"rev\":1", "\"rev\":01"));
        cases.put("rev as a string", replace(base, "\"rev\":1", "\"rev\":\"1\""));
        cases.put("invalid UTF-8 is not representable as text here: a raw control character in a string",
                replace(base, "\"title\":\"Base\"", "\"title\":\"Ba\u0001se\""));
        ArrayNode list = out;
        cases.forEach((what, json) -> list.addObject().put("what", what).put("id", id).put("json", json));
        // an entry larger than the record limit
        String large = replace(base, "\"notes\":\"\"", "\"notes\":\"" + "\\u0001".repeat(2_800) + "\"");
        list.addObject().put("what", "larger than the record limit (16 320 bytes of plaintext)").put("id", id).put("json", large);
    }

    private static String fields51() {
        List<String> fields = new ArrayList<>();
        for (int i = 0; i < 51; i++) {
            fields.add("{\"id\":\"" + uuid("f51 " + i) + "\",\"kind\":\"text\",\"label\":\"\",\"role\":\"\",\"value\":\"\","
                    + "\"ext\":{},\"crit\":[]}");
        }
        return String.join(",", fields);
    }

    /** {@code text} with its only occurrence of {@code from} replaced. */
    private static String replace(String text, String from, String to) {
        int at = text.indexOf(from);
        assertTrue(at >= 0 && text.indexOf(from, at + 1) < 0, "\"" + from + "\" once in " + text);
        return text.substring(0, at) + to + text.substring(at + from.length());
    }

    private static void writeByteLimit(ObjectNode root) {
        ArrayNode out = root.putArray("byteLimit");
        EntryV2 base = entry(EntryV2.LOGIN, "Limit " + EVERY_COST, "user " + EVERY_COST,
                List.of(new EntryV2.Url("https://limit.example/" + EVERY_COST)), token("limit"), null,
                List.of(EntryV2.PasswordRef.token(token("limit old")), EntryV2.PasswordRef.secret(id("secret limit old"))),
                "", List.of(EntryV2.Field.text(id("field limit"), "Label " + EVERY_COST, "", EVERY_COST)), List.of(),
                List.of("tag " + EVERY_COST.replace("\n", "").replace("\u0001", "")));
        int missing = EntryV2Codec.MAX_BYTE_COUNT - EntryV2Codec.byteCount(base) - EVERY_COST.length() * 0;
        String notes = EVERY_COST + filler(missing - JsonValue.canonicalLength(EVERY_COST) + 2);
        EntryV2 at = withNotes(base, notes);
        EntryV2 above = withNotes(base, notes + "a");
        for (EntryV2 entry : List.of(at, above)) {
            int count = EntryV2Codec.byteCount(entry);
            out.addObject().put("what", count == EntryV2Codec.MAX_BYTE_COUNT
                            ? "byte count exactly 14 000: a new entry is written" : "byte count 14 001: a new entry is refused")
                    .put("id", uuid("byte limit")).put("canonical", encode(entry))
                    .put("length", EntryV2Codec.encode(entry).length).put("byteCount", count)
                    .put("writable", count <= EntryV2Codec.MAX_BYTE_COUNT);
        }
    }

    // ---- secrets, tombstones, attachments, manifest

    private static Map<String, String> writeSecrets(ObjectNode root, byte[] rk) {
        ArrayNode out = root.putArray("secrets");
        Map<String, String> sealed = new LinkedHashMap<>();
        Object[][] cases = {
                {"password", "the current password of a login (UTF-8, 1 to 4 096 code units)", EXAMPLE_ID,
                        EXAMPLE_SECRET.toString(), "a stored P\u00e4ssword \uD83D\uDD11".getBytes(UTF_8)},
                {"hidden", "a hidden field (card.number)", uuid("card"), uuid("secret card number"),
                        "4242 4242 4242 4242".getBytes(UTF_8)},
                {"note.body", "a hidden field with role note.body (UTF-8, 1 to 16 000 bytes)", uuid("secret note"),
                        uuid("secret note body"), ("Dear diary,\n" + "\u00e9".repeat(5_000)).getBytes(UTF_8)},
                {"totp", "a TOTP field: the normalised otpauth://totp/ URI (1 to 2 048 bytes)", uuid("other"),
                        uuid("secret other totp"), ("otpauth://totp/Example%3Ajane%40example.com?secret=JBSWY3DPEHPK3PXP"
                        + "&issuer=Example&algorithm=SHA1&digits=6&period=30").getBytes(UTF_8)},
                {"unknown", "a field of an unknown kind: bytes of a later version, not interpreted (0 to 16 320 bytes)",
                        uuid("unknown field kind"), uuid("secret passkey 1"), bytes("passkey credential", 77)},
                {"unknown", "a field of an unknown kind: empty", uuid("unknown field kind"), uuid("secret passkey 2"),
                        new byte[0]},
        };
        for (Object[] c : cases) {
            String aad = c[2] + "/secret/" + c[3];
            byte[] record = seal(rk, aad.getBytes(US_ASCII), (byte[]) c[4], nonce("secret " + c[3]));
            out.addObject().put("referencedBy", (String) c[0]).put("what", (String) c[1]).put("entryId", (String) c[2])
                    .put("secretId", (String) c[3]).put("aad", aad).put("nonce", hex(nonce("secret " + c[3])))
                    .put("plaintext", hex((byte[]) c[4])).put("record", hex(record));
            sealed.put((String) c[3], hex(record));
        }
        return sealed;
    }

    private static Map<String, String> writeTombstones(ObjectNode root, byte[] rk) {
        ArrayNode out = root.putArray("tombstones");
        Map<String, String> sealed = new LinkedHashMap<>();
        Object[][] cases = {{uuid("purged"), "{\"deleted\":\"2027-01-08T09:00:00Z\",\"rev\":4,\"ext\":{}}"},
                {uuid("purged later"), "{\"deleted\":\"2027-03-01T00:00:00.123Z\",\"rev\":9007199254740991,"
                        + "\"ext\":{\"later\":[1e2,1.50]}}"}};
        for (Object[] c : cases) {
            String id = (String) c[0];
            byte[] json = Tombstone.parse(((String) c[1]).getBytes(UTF_8)).encode();
            byte[] record = seal(rk, Tombstone.aad(id), json, nonce("tombstone " + id));
            out.addObject().put("entryId", id).put("json", new String(json, UTF_8))
                    .put("aad", new String(Tombstone.aad(id), US_ASCII)).put("nonce", hex(nonce("tombstone " + id)))
                    .put("record", hex(record));
            sealed.put(id, hex(record));
        }
        ArrayNode invalid = root.putArray("tombstonesInvalid");
        String[][] bad = {{"crit (tombstones have none)", "{\"deleted\":\"2027-01-08T09:00:00Z\",\"rev\":4,\"ext\":{},\"crit\":[]}"},
                {"ext missing", "{\"deleted\":\"2027-01-08T09:00:00Z\",\"rev\":4}"},
                {"rev 0", "{\"deleted\":\"2027-01-08T09:00:00Z\",\"rev\":0,\"ext\":{}}"},
                {"rev 4.0", "{\"deleted\":\"2027-01-08T09:00:00Z\",\"rev\":4.0,\"ext\":{}}"},
                {"deleted not an instant", "{\"deleted\":\"2027-01-08\",\"rev\":4,\"ext\":{}}"},
                {"duplicate key", "{\"deleted\":\"2027-01-08T09:00:00Z\",\"rev\":4,\"rev\":5,\"ext\":{}}"},
                {"ext deeper than 32", "{\"deleted\":\"2027-01-08T09:00:00Z\",\"rev\":4,\"ext\":{\"a\":"
                        + "[".repeat(32) + "]".repeat(32) + "}}"}};
        for (String[] b : bad) {
            invalid.addObject().put("what", b[0]).put("json", b[1]);
        }
        return sealed;
    }

    private static final int[] ATTACHMENT_SIZES = {0, 1, 16_000, 16_001, 1_048_576};

    private static void writeAttachments(ObjectNode root, byte[] rk, Map<String, String> sealedHeaders, List<String> chunkIds) {
        root.putObject("attachmentContent").put("about", "content of a test file of size s: the first s bytes of"
                        + " SHA-512(seed || uint32 0) || SHA-512(seed || uint32 1) || ... (16 384 blocks for 1 048 576 bytes)")
                .put("seed", new String(ATTACHMENT_SEED, US_ASCII));
        ArrayNode out = root.putArray("attachments");
        String entryId = uuid("other");
        String[] names = {"empty.txt", "one byte.bin", "exactly one chunk.bin", "two chunks.bin", "Reisepass \u2013 Scan (1 MiB).pdf"};
        for (int i = 0; i < ATTACHMENT_SIZES.length; i++) {
            int size = ATTACHMENT_SIZES[i];
            byte[] content = attachmentContent(size);
            String attachmentId = uuid("attachment size " + size);
            AttachmentHeader header = new AttachmentHeader(names[i], size, AttachmentHeader.chunksFor(size),
                    hex(sha512(content)), Instant.parse("2026-12-06T10:00:00Z"), JsonValue.Obj.EMPTY);
            byte[] aad = AttachmentHeader.aad(UUID.fromString(entryId), attachmentId);
            byte[] headerRecord = seal(rk, aad, header.encode(), nonce("header " + attachmentId));
            ObjectNode v = out.addObject().put("size", size).put("entryId", entryId).put("attachmentId", attachmentId);
            if (size <= 1) {
                v.put("content", hex(content));
            }
            v.put("digest", hex(sha512(content))).put("header", new String(header.encode(), UTF_8))
                    .put("headerAad", new String(aad, US_ASCII)).put("headerNonce", hex(nonce("header " + attachmentId)))
                    .put("headerRecord", hex(headerRecord));
            ArrayNode chunks = v.putArray("chunks");
            int count = AttachmentHeader.chunksFor(size);
            for (int n = 0; n < count; n++) {
                int from = n * AttachmentHeader.CHUNK_SIZE;
                byte[] piece = Arrays.copyOfRange(content, from, Math.min(from + AttachmentHeader.CHUNK_SIZE, size));
                String chunkId = AttachmentHeader.chunkId(attachmentId, n);
                byte[] record = seal(rk, AttachmentHeader.chunkAad(attachmentId, n, count), piece, nonce("chunk " + chunkId));
                ObjectNode c = chunks.addObject().put("n", n).put("id", chunkId)
                        .put("aad", new String(AttachmentHeader.chunkAad(attachmentId, n, count), US_ASCII))
                        .put("length", piece.length).put("sha512", hex(sha512(piece))).put("nonce", hex(nonce("chunk " + chunkId)))
                        .put("recordSha512", hex(sha512(record)));
                if (piece.length <= 1) {
                    c.put("record", hex(record));
                }
            }
            if (size == 1 || size == 16_001) { // the manifest: two attachments, chunks in order
                sealedHeaders.put(attachmentId, hex(headerRecord));
                for (int n = 0; n < count; n++) {
                    chunkIds.add(AttachmentHeader.chunkId(attachmentId, n));
                }
            }
        }
        ArrayNode invalid = root.putArray("attachmentHeadersInvalid");
        String digest = hex(sha512(new byte[0]));
        String good = "{\"name\":\"a.txt\",\"size\":0,\"chunks\":0,\"digest\":\"" + digest + "\",\"created\":\"2026-12-06T10:00:00Z\",\"ext\":{}}";
        AttachmentHeader.parse(good.getBytes(UTF_8));
        String[][] bad = {{"chunks does not fit the size", good.replace("\"chunks\":0", "\"chunks\":1")},
                {"size above 1 048 576", good.replace("\"size\":0,\"chunks\":0", "\"size\":1048577,\"chunks\":66")},
                {"digest in upper case", good.replace(digest, digest.toUpperCase())},
                {"digest of 127 digits", good.replace(digest, digest.substring(1))},
                {"name \"..\"", good.replace("a.txt", "..")},
                {"name \".\"", good.replace("a.txt", ".")},
                {"name empty", good.replace("a.txt", "")},
                {"name with a slash", good.replace("a.txt", "a/b.txt")},
                {"name with a colon", good.replace("a.txt", "C:a.txt")},
                {"name with a control character", good.replace("a.txt", "a\\u0000.txt")},
                {"name of 256 code units", good.replace("a.txt", "n".repeat(256))},
                {"a crit key", good.replace(",\"ext\":{}", ",\"ext\":{},\"crit\":[]")},
                {"created missing", good.replace(",\"created\":\"2026-12-06T10:00:00Z\"", "")},
                {"size 0.0", good.replace("\"size\":0", "\"size\":0.0")}};
        for (String[] b : bad) {
            invalid.addObject().put("what", b[0]).put("json", b[1]);
        }
    }

    private static void writeManifest(ObjectNode root, byte[] rk, Map<String, String> entries, Map<String, String> secrets,
                                      Map<String, String> tombstones, Map<String, String> headers, List<String> chunkIds) {
        ObjectNode v = root.putArray("manifest").addObject();
        v.put("about", "a vault with every record type: slots of a known kind (master), the device kind and an unknown kind"
                + " (9), entries, secrets, tombstones, two attachments and their chunks (the records of the vectors above)");
        v.put("generation", 12).put("tokenSalt", hex(bytes("token salt", 32)));
        v.putObject("tokenKdf").put("m", KdfParameters.DEFAULT.memoryKiB()).put("t", KdfParameters.DEFAULT.iterations())
                .put("p", KdfParameters.DEFAULT.parallelism());
        byte[] keyring = seal(rk, Keyring.AAD, new byte[0], nonce("keyring"));
        byte[] state = seal(rk, VaultState.AAD, "{\"formatUpdates\":[{\"from\":6,\"to\":7,\"at\":\"2027-01-08T09:00:00Z\"}]}"
                .getBytes(UTF_8), nonce("state"));
        v.put("keyring", hex(keyring)).put("state", hex(state));
        ArrayNode slots = v.putArray("slots");
        byte[] masterParams = new SlotParams.Master(bytes("kek salt 1", 32), KdfParameters.DEFAULT, null).encode();
        slots.addObject().put("id", hex(bytes("slot id 0", 16))).put("kind", 1).put("params", hex(masterParams))
                .put("wrapped", hex(bytes("a master wrap", 161))).put("meta", hex(bytes("a master meta", 140)));
        slots.addObject().put("id", hex(bytes("slot id 4", 16))).put("kind", 4).put("params", "0102")
                .put("wrapped", hex(bytes("a device wrap", 161))).put("meta", hex(bytes("a device meta", 130)));
        slots.addObject().put("id", hex(bytes("a slot of kind 9", 16))).put("kind", 9).put("params", hex(bytes("kind 9 params", 5)))
                .put("wrapped", hex(bytes("kind 9 wrap", 40))).put("meta", hex(bytes("kind 9 meta", 40)));
        ObjectNode e = v.putObject("entries");
        entries.forEach(e::put);
        ObjectNode s = v.putObject("secrets");
        secrets.forEach(s::put);
        ObjectNode t = v.putObject("tombstones");
        tombstones.forEach(t::put);
        ObjectNode a = v.putObject("attachments");
        headers.forEach(a::put);
        ArrayNode c = v.putArray("chunks");
        chunkIds.forEach(c::add);
        v.put("plaintext", hex(manifest(v)));
        v.put("nonce", hex(nonce("manifest")));
        v.put("record", hex(seal(rk, Manifest.AAD, manifest(v), nonce("manifest"))));
    }

    // ---- TOTP

    private static void writeTotp(ObjectNode root) {
        ObjectNode totp = root.putObject("totp");
        ArrayNode rfc = totp.putArray("rfc6238");
        // RFC 6238, appendix B: the seeds are ASCII digits; 8 digits, period 30
        Object[][] keys = {{"SHA1", "12345678901234567890"}, {"SHA256", "12345678901234567890123456789012"},
                {"SHA512", "1234567890123456789012345678901234567890123456789012345678901234"}};
        String[][] codes = {{"94287082", "07081804", "14050471", "89005924", "69279037", "65353130"},
                {"46119246", "68084774", "67062674", "91819424", "90698825", "77737706"},
                {"90693936", "25091201", "99943326", "93441116", "38618901", "47863826"}};
        long[] times = {59L, 1111111109L, 1111111111L, 1234567890L, 2000000000L, 20000000000L};
        for (int k = 0; k < keys.length; k++) {
            byte[] key = ((String) keys[k][1]).getBytes(US_ASCII);
            String key32 = base32(key, (key.length * 8 + 4) / 5);
            String input = "otpauth://totp/RFC%206238?secret=" + key32 + "&algorithm=" + keys[k][0] + "&digits=8";
            String uri = new String(OtpUri.normalise(input.getBytes(US_ASCII)), US_ASCII);
            for (int i = 0; i < times.length; i++) {
                try (OtpUri.Parameters p = OtpUri.read(uri.getBytes(US_ASCII))) {
                    Totp.Code code = Totp.at(p, times[i]);
                    assertEquals(codes[k][i], code.code(), "RFC 6238 appendix B");
                    rfc.addObject().put("algorithm", (String) keys[k][0]).put("key", hex(key)).put("input", input).put("uri", uri)
                            .put("time", times[i]).put("counter", times[i] / 30).put("code", code.code())
                            .put("remaining", code.remaining());
                }
            }
        }
        ArrayNode base32 = totp.putArray("base32");
        long time = 1_700_000_000L;
        for (int n = 16; n <= 23; n++) { // every remainder n mod 8
            byte[] key = bytes("base32 key " + n, n * 5 / 8);
            String valid = base32(key, n);
            String uri = "otpauth://totp/?secret=" + valid + "&algorithm=SHA1&digits=6&period=30";
            try (OtpUri.Parameters p = OtpUri.read(uri.getBytes(US_ASCII))) {
                base32.addObject().put("key32", valid).put("mod8", n % 8).put("trailingBits", 5 * n % 8).put("valid", true)
                        .put("key", hex(key)).put("uri", uri).put("time", time).put("code", Totp.at(p, time).code());
            }
            if (5 * n % 8 > 0) { // the lowest bit of the last character is a trailing bit
                String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
                char last = alphabet.charAt(alphabet.indexOf(valid.charAt(n - 1)) | 1);
                base32.addObject().put("key32", valid.substring(0, n - 1) + last).put("mod8", n % 8)
                        .put("trailingBits", 5 * n % 8).put("valid", false).put("why", "a trailing bit is set");
            }
        }
        for (int n : new int[] {24, 128}) {
            byte[] key = bytes("base32 key " + n, n * 5 / 8);
            String valid = base32(key, n);
            String uri = "otpauth://totp/?secret=" + valid + "&algorithm=SHA1&digits=6&period=30";
            try (OtpUri.Parameters p = OtpUri.read(uri.getBytes(US_ASCII))) {
                base32.addObject().put("key32", valid).put("mod8", n % 8).put("trailingBits", 5 * n % 8).put("valid", true)
                        .put("key", hex(key)).put("uri", uri).put("time", time).put("code", Totp.at(p, time).code());
            }
        }
        String sixteen = base32(bytes("base32 key 16", 10), 16);
        String[][] invalid = {{"A".repeat(15), "15 characters"}, {base32(bytes("base32 key 129", 80), 128) + "A", "129 characters"},
                {sixteen.substring(0, 15) + "1", "the character 1"}, {sixteen.substring(0, 15) + "0", "the character 0"},
                {sixteen.substring(0, 15) + "8", "the character 8"}, {sixteen.toLowerCase(), "lower case (a reader does not"
                + " upper-case)"}, {sixteen + "=", "padding (a reader does not remove it)"}};
        for (String[] b : invalid) {
            base32.addObject().put("key32", b[0]).put("mod8", b[0].length() % 8).put("trailingBits", 5 * b[0].length() % 8)
                    .put("valid", false).put("why", b[1]);
        }

        ArrayNode norm = totp.putArray("uriNormalisation");
        String key = "JBSWY3DPEHPK3PXP";
        String key26 = base32(bytes("padded key", 16), 26);
        String[][] cases = {
                {"issuer:account label and issuer", "otpauth://totp/Example:alice@example.com?secret=" + key + "&issuer=Example"},
                {"scheme and type in other case, key in lower case", "OTPAUTH://TOTP/x?secret=" + key.toLowerCase()},
                {"spaces in the key (raw and %20)", "otpauth://totp/x?secret=JBSW Y3DP%20EHPK 3PXP"},
                {"padding removed", "otpauth://totp/x?secret=" + key26 + "======"},
                {"surrounding white space of the input", "  \totpauth://totp/x?secret=" + key + "\n"},
                {"dropped parameters (image, counter, others)", "otpauth://totp/x?image=https%3A%2F%2Fexample.com%2Fi.png"
                        + "&secret=" + key + "&counter=5&foo=bar&SECRET=ignored"},
                {"algorithm in lower case, digits 8, period 60", "otpauth://totp/x?secret=" + key + "&algorithm=sha256&digits=8&period=60"},
                {"SHA512, digits 7, period 15", "otpauth://totp/x?period=15&digits=7&algorithm=SHA512&secret=" + key},
                {"period 300", "otpauth://totp/x?secret=" + key + "&period=300"},
                {"+ in the label and in the issuer stays +", "otpauth://totp/a+b?secret=" + key + "&issuer=c+d"},
                {"percent-encoded UTF-8 in lower-case hex", "otpauth://totp/Caf%c3%a9?secret=" + key + "&issuer=%e2%82%ac"},
                {"raw UTF-8 in the label", "otpauth://totp/Caf\u00e9 \uD83D\uDE00?secret=" + key},
                {"unreserved characters are not encoded", "otpauth://totp/a-b.c_d~e?secret=" + key},
                {"reserved characters are encoded", "otpauth://totp/a%2Fb%3Fc%26d%3De%25?secret=" + key + "&issuer=x%2By"},
                {"an empty issuer is omitted", "otpauth://totp/x?secret=" + key + "&issuer="},
                {"an empty label", "otpauth://totp/?secret=" + key},
                {"no query but the secret, in any position", "otpauth://totp/x?issuer=I&secret=" + key},
                {"a bare key", "jbsw y3dp ehpk 3pxp"},
                {"a bare key with padding", key26 + "======"},
                {"duplicate secret", "otpauth://totp/x?secret=" + key + "&secret=" + key},
                {"duplicate issuer", "otpauth://totp/x?secret=" + key + "&issuer=a&issuer=a"},
                {"duplicate algorithm", "otpauth://totp/x?secret=" + key + "&algorithm=SHA1&algorithm=SHA1"},
                {"duplicate digits", "otpauth://totp/x?secret=" + key + "&digits=6&digits=6"},
                {"duplicate period", "otpauth://totp/x?secret=" + key + "&period=30&period=30"},
                {"hotp", "otpauth://hotp/x?secret=" + key + "&counter=1"},
                {"HOTP in upper case", "otpauth://HOTP/x?secret=" + key},
                {"another type", "otpauth://motp/x?secret=" + key},
                {"Steam scheme", "steam://" + key},
                {"an encoder parameter (Steam)", "otpauth://totp/x?secret=" + key + "&encoder=steam"},
                {"an empty encoder parameter", "otpauth://totp/x?secret=" + key + "&encoder="},
                {"another scheme", "https://totp/x?secret=" + key},
                {"no slash after the type", "otpauth://totp?secret=" + key},
                {"a % without two hex digits in the label", "otpauth://totp/a%2?secret=" + key},
                {"a % at the end of the label", "otpauth://totp/a%?secret=" + key},
                {"a % with non-hex digits in the issuer", "otpauth://totp/a?secret=" + key + "&issuer=%zz"},
                {"a % without two hex digits in the secret", "otpauth://totp/a?secret=" + key + "%4"},
                {"a # fragment", "otpauth://totp/x?secret=" + key + "#frag"},
                {"a # in the label", "otpauth://totp/a#b?secret=" + key},
                {"a control character in the label", "otpauth://totp/a%01b?secret=" + key},
                {"a C1 control character in the issuer", "otpauth://totp/a?secret=" + key + "&issuer=%C2%85"},
                {"invalid UTF-8 in the label", "otpauth://totp/a%FFb?secret=" + key},
                {"no secret", "otpauth://totp/x?issuer=a"},
                {"no query", "otpauth://totp/x"},
                {"a parameter without =", "otpauth://totp/x?secret=" + key + "&flag"},
                {"a key with a trailing bit set", "otpauth://totp/x?secret=" + key26.substring(0, 25)
                        + "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".charAt("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(key26.charAt(25)) | 1)},
                {"a key of 15 characters", "otpauth://totp/x?secret=JBSWY3DPEHPK3PX"},
                {"algorithm SHA-256", "otpauth://totp/x?secret=" + key + "&algorithm=SHA-256"},
                {"algorithm MD5", "otpauth://totp/x?secret=" + key + "&algorithm=MD5"},
                {"digits 9", "otpauth://totp/x?secret=" + key + "&digits=9"},
                {"digits 06", "otpauth://totp/x?secret=" + key + "&digits=06"},
                {"period 14", "otpauth://totp/x?secret=" + key + "&period=14"},
                {"period 301", "otpauth://totp/x?secret=" + key + "&period=301"},
                {"period 030", "otpauth://totp/x?secret=" + key + "&period=030"},
                {"period +30", "otpauth://totp/x?secret=" + key + "&period=+30"},
                {"an empty input", "   "},
        };
        for (String[] c : cases) {
            ObjectNode v = norm.addObject().put("what", c[0]).put("input", c[1]);
            try {
                v.put("stored", new String(OtpUri.normalise(c[1].getBytes(UTF_8)), UTF_8));
            } catch (InvalidOtpException e) {
                v.putNull("stored");
            }
        }
        ArrayNode reading = totp.putArray("uriReading");
        String stored = "otpauth://totp/x?secret=" + key + "&algorithm=SHA1&digits=6&period=30";
        String[][] reads = {{"a stored URI", stored},
                {"parameters a reader may ignore", stored + "&image=x&later=1"},
                {"defaults for absent parameters", "otpauth://totp/x?secret=" + key},
                {"another order", "otpauth://totp/x?period=60&secret=" + key + "&digits=8&algorithm=SHA256&issuer=I"},
                {"a label with %, which a reader does not decode", "otpauth://totp/a%ZZ?secret=" + key},
                {"lower-case algorithm (writers normalise, readers do not)", "otpauth://totp/x?secret=" + key + "&algorithm=sha1"},
                {"lower-case key", "otpauth://totp/x?secret=" + key.toLowerCase()},
                {"key with padding", "otpauth://totp/x?secret=" + key26 + "======"},
                {"secret twice", stored + "&secret=" + key},
                {"issuer twice", stored + "&issuer=a&issuer=b"},
                {"no secret", "otpauth://totp/x?digits=6"},
                {"no ?", "otpauth://totp/x"},
                {"another prefix (case)", "OTPAUTH://TOTP/x?secret=" + key},
                {"hotp", "otpauth://hotp/x?secret=" + key},
                {"digits 9", "otpauth://totp/x?secret=" + key + "&digits=9"},
                {"period 14", "otpauth://totp/x?secret=" + key + "&period=14"},
                {"period 0301", "otpauth://totp/x?secret=" + key + "&period=0301"},
                {"a parameter without =", stored + "&x"}};
        for (String[] r : reads) {
            ObjectNode v = reading.addObject().put("what", r[0]).put("stored", r[1]);
            try (OtpUri.Parameters p = OtpUri.read(r[1].getBytes(UTF_8))) {
                Totp.Code code = Totp.at(p, time);
                v.put("valid", true).put("key", hex(p.key())).put("algorithm", p.algorithm().name()).put("digits", p.digits())
                        .put("period", p.period()).put("time", time).put("code", code.code()).put("remaining", code.remaining());
            } catch (InvalidOtpException e) {
                v.put("valid", false);
            }
        }
    }

    // ---- state records

    private static void writeStates(ObjectNode root) {
        ArrayNode out = root.putArray("states");
        String one = "{\"formatUpdates\":[{\"from\":6,\"to\":7,\"at\":\"2027-01-08T09:00:00Z\"}]}";
        String two = "{\"recoveryCode\":{\"requiredSince\":\"2026-12-01T10:00:00Z\"},\"formatUpdates\":[{\"from\":6,\"to\":7,"
                + "\"at\":\"2027-01-08T09:00:00Z\"},{\"at\":\"2028-01-01T00:00:00.5Z\",\"from\":7,\"to\":9,\"by\":{\"v\":1.50}}],"
                + "\"cardNumberHint\":true}";
        String literals = "{\"migratedFrom\":5,\"migratedAt\":\"2026-12-06T10:00:00Z\",\"zFuture\":{\"a\":1e2,\"b\":1.50,"
                + "\"c\":[123456789012345678901234567890,-0.0E+00]},\"preUpdateBackups\":[{\"file\":\"/home/me/.hatchlock/backups/"
                + "vault-before-format-7-g7-0a1b2c3d.db\",\"fromFormat\":6,\"created\":\"2027-01-08T09:00:00Z\",\"size\":1.0e3}],"
                + "\"formatUpdates\":[{\"from\":6,\"to\":7,\"at\":\"2027-01-08T09:00:00Z\"}],\"aLater\":[1e2]}";
        Object[][] cases = {
                {"formatUpdates with one item; the card number hint set to false (appended)", one,
                        F.objectNode().put("op", "cardNumberHint").put("value", false).put("at", "2027-02-01T00:00:00Z"), List.of(),
                        List.of(one.substring(1, one.length() - 1))},
                {"formatUpdates with two items, an unknown key in an item; cardNumberHint set in place", two,
                        F.objectNode().put("op", "cardNumberHint").put("value", false).put("at", "2027-02-01T00:00:00Z"), List.of(),
                        List.of("{\"at\":\"2028-01-01T00:00:00.5Z\",\"from\":7,\"to\":9,\"by\":{\"v\":1.50}}")},
                {"unknown keys with the literals 1e2 and 1.50 survive a rewrite byte for byte (the recovery code due)", literals,
                        F.objectNode().put("op", "recoveryCodeDue").put("at", "2027-02-01T00:00:00Z"), List.of("zFuture", "aLater"),
                        List.of("\"zFuture\":{\"a\":1e2,\"b\":1.50,\"c\":[123456789012345678901234567890,-0.0E+00]}",
                                "\"size\":1.0e3", "\"aLater\":[1e2]")},
                {"the same with a later format update appended", literals, F.objectNode().put("op", "formatUpdated").put("from", 7)
                        .put("to", 8).put("at", "2028-03-01T00:00:00.123Z").putNull("backup"), List.of("zFuture", "aLater"),
                        List.of("\"zFuture\":{\"a\":1e2,\"b\":1.50,\"c\":[123456789012345678901234567890,-0.0E+00]}",
                                "\"aLater\":[1e2]")},
        };
        for (Object[] c : cases) {
            ObjectNode v = out.addObject().put("what", (String) c[0]).put("json", (String) c[1]);
            v.set("rewrite", (JsonNode) c[2]);
            ArrayNode unknown = v.putArray("unknownKeys");
            ((List<?>) c[3]).forEach(k -> unknown.add((String) k));
            v.put("rewritten", new String(rewrite(VaultState.parse(((String) c[1]).getBytes(UTF_8)), (JsonNode) c[2]).encode(),
                    UTF_8));
            ArrayNode kept = v.putArray("keptBytes");
            ((List<?>) c[4]).forEach(k -> kept.add((String) k));
        }
        ArrayNode invalid = root.putArray("statesInvalid");
        String[][] bad = {{"a formatUpdates item with from equal to to", "{\"formatUpdates\":[{\"from\":7,\"to\":7,\"at\":\"2027-01-08T09:00:00Z\"}]}"},
                {"a formatUpdates item with from greater than to", "{\"formatUpdates\":[{\"from\":8,\"to\":7,\"at\":\"2027-01-08T09:00:00Z\"}]}"},
                {"from 1", "{\"formatUpdates\":[{\"from\":1,\"to\":7,\"at\":\"2027-01-08T09:00:00Z\"}]}"},
                {"to 2^31", "{\"formatUpdates\":[{\"from\":6,\"to\":2147483648,\"at\":\"2027-01-08T09:00:00Z\"}]}"},
                {"to as a string", "{\"formatUpdates\":[{\"from\":6,\"to\":\"7\",\"at\":\"2027-01-08T09:00:00Z\"}]}"},
                {"to 7.0", "{\"formatUpdates\":[{\"from\":6,\"to\":7.0,\"at\":\"2027-01-08T09:00:00Z\"}]}"},
                {"at missing", "{\"formatUpdates\":[{\"from\":6,\"to\":7}]}"},
                {"at not an instant", "{\"formatUpdates\":[{\"from\":6,\"to\":7,\"at\":\"2027-01-08\"}]}"},
                {"formatUpdates not an array", "{\"formatUpdates\":{\"from\":6,\"to\":7,\"at\":\"2027-01-08T09:00:00Z\"}}"},
                {"cardNumberHint not a boolean", "{\"cardNumberHint\":\"false\"}"},
                {"migratedFrom 6", "{\"migratedFrom\":6}"},
                {"a duplicate key", "{\"cardNumberHint\":true,\"cardNumberHint\":true}"},
                {"trailing data", "{}{}"},
                {"an unknown key deeper than 32", "{\"zFuture\":" + "[".repeat(33) + "]".repeat(33) + "}"},
                {"a number literal of 101 characters", "{\"zFuture\":1" + "0".repeat(100) + "}"},
                {"an unknown key in an item deeper than 32", "{\"formatUpdates\":[{\"from\":6,\"to\":7,\"at\":\"2027-01-08T09:00:00Z\","
                        + "\"x\":" + "[".repeat(33) + "]".repeat(33) + "}]}"}};
        for (String[] b : bad) {
            invalid.addObject().put("what", b[0]).put("json", b[1]);
        }
        ArrayNode update = root.putArray("stateUpdate");
        String six = "{\"migratedFrom\":5,\"migratedAt\":\"2026-12-06T10:00:00Z\",\"recoveryCode\":{\"requiredSince\":"
                + "\"2026-12-06T10:00:00Z\"},\"preUpdateBackups\":[{\"file\":\"/home/me/.hatchlock/backups/vault-before-format-6-g7-"
                + "0a1b2c3d.db\",\"fromFormat\":5,\"created\":\"2026-12-06T10:00:00Z\"}],\"zFuture\":{\"kept\":true,\"n\":[1e2,1.50]}}";
        String at = "2027-01-08T09:00:00.123Z";
        String backup = "/home/me/.hatchlock/backups/vault-before-format-7-g8-1a2b3c4d.db";
        update.addObject().put("what", "section 20, step 5: every key kept (literals too), the backup appended to"
                        + " preUpdateBackups and {from 6, to 7, at} to formatUpdates (created)").put("format6", six).put("at", at)
                .put("backup", backup).put("format7", new String(VaultState.parse(six.getBytes(UTF_8))
                        .formatUpdated(6, 7, Instant.parse(at), new VaultState.Backup(backup, 6, Instant.parse(at))).encode(), UTF_8));
        String empty = "{}";
        update.addObject().put("what", "the state record {} of a vault created as format 6").put("format6", empty).put("at", at)
                .put("backup", backup).put("format7", new String(VaultState.parse(empty.getBytes(UTF_8))
                        .formatUpdated(6, 7, Instant.parse(at), new VaultState.Backup(backup, 6, Instant.parse(at))).encode(), UTF_8));
    }

    // ---- migration (section 20, steps 2 and 3)

    private static String f6(String site, String url, String username, String notes, String token, String secret,
                             List<String[]> history, String created, String updated) {
        return Format6Vaults.json(site, url, username, notes, token, secret == null ? null : UUID.fromString(secret), history,
                Instant.parse(created), Instant.parse(updated));
    }

    private static void writeMigration(ObjectNode root) {
        ArrayNode out = root.putArray("migration");
        root.put("migrationAbout", "section 20: format7 = the entry rewritten by step 2 (site, url and username as a format 6"
                + " reader yields them, stripped of white space); worstCaseLength = its canonical length with a token (108"
                + " characters) as the current password and a full history of five tokens; if that is greater than 16 195"
                + " (16 320 - 125), the notes move into a hidden field labelled \"Notes\" with the given field and secret ids"
                + " (step 3)");
        List<String[]> noHistory = List.of();
        // an ordinary entry, with surrounding white space that a format 6 reader strips
        add(out, "an ordinary entry (white space around site, url and username is stripped)", uuid("migrated ordinary"),
                f6("  github.com ", " https://github.com/login\t", " octo ", "  notes kept as typed  ", token("migrated"),
                        null, List.of(new String[] {null, uuid("secret migrated old")}, new String[] {token("migrated old"), null}),
                        "2026-01-02T03:04:05.678Z", "2026-06-07T08:09:10Z"), null);
        add(out, "an entry without url: urls []", uuid("migrated no url"), f6("bank.example", "", "", "", null,
                uuid("secret migrated stored"), noHistory, "2026-01-02T03:04:05Z", "2026-01-02T03:04:05.000000001Z"), null);
        // at the format 6 limits: every text at its length limit (ASCII), a full history
        List<String[]> full = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            full.add(i % 2 == 0 ? new String[] {token("limits " + i), null} : new String[] {null, uuid("secret limits " + i)});
        }
        add(out, "at the format 6 limits: site 200, url 2 000, username 200, notes 4 000 code units, 5 history items",
                uuid("migrated limits"), f6("s".repeat(200), "u".repeat(2000), "n".repeat(200), "o".repeat(4000),
                        token("limits"), null, full, "2026-12-06T10:00:00.123456789Z", "2026-12-06T10:00:00.123456789Z"), null);
        // at the format 6 byte limit: the four texts take 14 000 bytes as stored (F6 §8), the most a format 6 writer writes
        String limitNotes = "\u20ac".repeat(1333) + "x";
        String limitSite = "\u0001".repeat(200);
        String limitUrl = "\u0001".repeat(1250);
        String limitUser = "\u0001".repeat(83) + "ab";
        add(out, "at the format 6 byte limit (the four texts 14 000 bytes as stored): notes kept", uuid("migrated byte limit"),
                f6(limitSite, limitUrl, limitUser, limitNotes, token("byte limit"), null, full, "2026-12-06T10:00:00.123456789Z",
                        "2026-12-06T10:00:00.123456789Z"), null);
        // both sides of the threshold of step 3
        for (int target : new int[] {16_195, 16_196}) {
            String id = uuid("migrated threshold " + target);
            String site = "Threshold " + EVERY_COST;
            String url = "https://threshold.example/" + "p".repeat(1900);
            String probe = f6(site, url, "jane", "", token("threshold"), null, List.of(), "2026-12-06T10:00:00Z",
                    "2026-12-06T10:00:00Z");
            int base = SqliteVault.worstCaseLength(SqliteVault.format7Entry(EntryCodec.decode(UUID.fromString(id),
                    probe.getBytes(UTF_8))));
            String notes = EVERY_COST + filler(target - base - (JsonValue.canonicalLength(EVERY_COST) - 2));
            add(out, target == 16_195 ? "worst-case length exactly 16 195: notes kept" : "worst-case length 16 196: notes moved",
                    id, f6(site, url, "jane", notes, token("threshold"), null, List.of(), "2026-12-06T10:00:00Z",
                            "2026-12-06T10:00:00Z"), target == 16_196 ? "threshold" : null);
        }
        // the worst moved case: every text of 6 bytes per code unit, two instants of 9 fraction digits, tokens everywhere
        List<String[]> tokens = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            tokens.add(new String[] {token("worst " + i), null});
        }
        ObjectNode worst = add(out, "the worst moved case of section 20, step 3: 15 672 bytes (15 700 once it is trashed)",
                uuid("migrated worst case"), f6("\u0001".repeat(200), "\u0001".repeat(2000), "\u0001".repeat(200),
                        "\u0001".repeat(4000), token("worst"), null, tokens, "2026-12-06T10:00:00.123456789Z",
                        "2026-12-06T10:00:00.123456789Z"), "worst case");
        assertEquals(15_672, worst.get("length").asInt(), "section 20, step 3");
        EntryV2 moved = decode(uuid("migrated worst case"), worst.get("format7").asText());
        EntryV2 trashed = with(moved, false, null, false, Instant.parse("2027-01-08T09:00:00.123456789Z"), 1, moved.ext(),
                moved.crit());
        worst.put("worstCaseTrashedLength", SqliteVault.worstCaseLength(trashed));
        assertEquals(15_700, worst.get("worstCaseTrashedLength").asInt(), "section 20, step 3");
        assertEquals(16_195, out.get(4).get("worstCaseLength").asInt());
        assertFalse(out.get(4).get("moved").asBoolean());
        assertEquals(16_196, out.get(5).get("worstCaseLength").asInt());
        assertTrue(out.get(5).get("moved").asBoolean());
    }

    private static ObjectNode add(ArrayNode out, String what, String id, String format6, String move) {
        UUID uuid = UUID.fromString(id);
        EntryV2 v2 = SqliteVault.format7Entry(EntryCodec.decode(uuid, format6.getBytes(UTF_8)));
        int worstCase = SqliteVault.worstCaseLength(v2);
        boolean moved = worstCase > SqliteVault.MAX_UPDATED_LENGTH;
        assertEquals(move != null, moved, what);
        ObjectNode v = out.addObject().put("what", what).put("id", id).put("format6", format6).put("worstCaseLength", worstCase)
                .put("moved", moved);
        if (moved) {
            UUID fieldId = id("field moved notes " + move);
            UUID secretId = id("secret moved notes " + move);
            byte[] utf8 = v2.notes().getBytes(UTF_8);
            v.putObject("movedNotes").put("fieldId", fieldId.toString()).put("secretId", secretId.toString())
                    .put("aad", new String(SqliteVault.secretAad(uuid, secretId), US_ASCII)).put("utf8Length", utf8.length)
                    .put("utf8Sha512", hex(sha512(utf8)));
            v2 = movedNotes(v2, fieldId, secretId);
        }
        EntryV2Codec.checkReaderRules(v2);
        v.put("format7", encode(v2)).put("length", EntryV2Codec.encode(v2).length);
        return v;
    }
}
