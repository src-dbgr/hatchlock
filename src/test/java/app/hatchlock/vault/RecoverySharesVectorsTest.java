package app.hatchlock.vault;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Language-neutral known-answer vectors of the recovery shares
 * ({@code src/test/resources/vectors/recovery-shares-vectors.json}; docs/vault-format-7.md, 4.4.2;
 * concept recovery-shares 17): the field, splits for given coefficients, the draw order from a
 * scripted random source, combinations (typed forms, duplicates, extra and inconsistent shares,
 * conflicts, forged consistent sets and the order in which candidates are tried against a slot that
 * opens for one secret only), combinations that are refused, shares that are refused, and telling a
 * code from a share. Every secret that is also a recovery-code vector of
 * {@code format6-vectors.json} has the same code text there, so that share, secret, code and slot are
 * chained by vectors that already exist.
 * <p>
 * This test recomputes every output from the inputs in the file; {@code check_recovery_shares_vectors.py}
 * recomputes them with Python's standard library. The file was written by {@link #write} (run this test
 * with {@code -Dhatchlock.writeVectors=<path>}); it is never written anew to make a mismatch go away.
 */
class RecoverySharesVectorsTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final ObjectMapper MAPPER = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    // ------------------------------------------------------------------ helpers

    private static String hex(byte[] value) {
        return HEX.formatHex(value);
    }

    private static byte[] unhex(JsonNode node) {
        return HEX.parseHex(node.asText());
    }

    /** SHA-512 in counter mode: block i = SHA-512(seed || uint32 i), as in format7-vectors.json. */
    static final class StreamRandom extends SecureRandom {
        private final byte[] seed;
        private int counter;
        private byte[] block = new byte[0];
        private int used;

        StreamRandom(String seed) {
            this.seed = seed.getBytes(US_ASCII);
        }

        @Override
        public void nextBytes(byte[] bytes) {
            for (int i = 0; i < bytes.length; i++) {
                if (used == block.length) {
                    try {
                        MessageDigest sha = MessageDigest.getInstance("SHA-512");
                        sha.update(seed);
                        block = sha.digest(ByteBuffer.allocate(4).putInt(counter++).array());
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                    used = 0;
                }
                bytes[i] = block[used++];
            }
        }
    }

    private static String text(RecoveryShare share) {
        return new String(share.text());
    }

    private static String codeText(byte[] secret) {
        try (RecoveryCode code = RecoveryCode.ofSecret(secret)) {
            return new String(code.text());
        }
    }

    private static List<RecoveryShare> parseAll(JsonNode typed) {
        List<RecoveryShare> shares = new ArrayList<>();
        for (JsonNode t : typed) {
            shares.add(RecoveryShare.parse(t.asText().toCharArray()));
        }
        return shares;
    }

    private static int[] ints(JsonNode node) {
        int[] out = new int[node.size()];
        for (int i = 0; i < out.length; i++) {
            out[i] = node.get(i).asInt();
        }
        return out;
    }

    private static Map<String, String> format6Codes() throws Exception {
        try (InputStream in = RecoverySharesVectorsTest.class.getResourceAsStream("/vectors/format6-vectors.json")) {
            assertNotNull(in);
            Map<String, String> codes = new HashMap<>();
            for (JsonNode v : new ObjectMapper().readTree(in).get("recoveryCode")) {
                codes.put(v.get("secret").asText(), v.get("text").asText());
            }
            return codes;
        }
    }

    private static RecoverySharesException combineFails(List<RecoveryShare> shares, byte[] opens) {
        try (RecoveryShares.Recovery r = RecoveryShares.recover(shares, code -> opens != null
                && MessageDigest.isEqual(code.secret(), opens))) {
            fail("combined to a secret");
            return null;
        } catch (WrongRecoveryCodeException e) {
            return null;
        }
    }

    // ------------------------------------------------------------------ check

    @Test
    void everyVectorMatches() throws Exception {
        String target = System.getProperty("hatchlock.writeVectors");
        if (target != null && !target.isBlank()) {
            Files.writeString(Path.of(target), MAPPER.writeValueAsString(write()) + "\n", UTF_8);
        }
        JsonNode all;
        try (InputStream in = getClass().getResourceAsStream("/vectors/recovery-shares-vectors.json")) {
            assertNotNull(in, "src/test/resources/vectors/recovery-shares-vectors.json");
            all = new ObjectMapper().readTree(in);
        }
        Map<String, String> format6 = format6Codes();
        int checked = 0;
        int linked = 0;

        for (JsonNode v : all.get("gf256").get("mul")) {
            assertEquals(v.get("product").asInt(), Gf256.mul(v.get("a").asInt(), v.get("b").asInt()), v.toString());
            checked++;
        }
        byte[] inverses = unhex(all.get("gf256").get("inverse"));
        for (int a = 0; a < 256; a++) {
            assertEquals(inverses[a] & 0xFF, Gf256.inverse(a), "inverse of " + a);
        }
        checked++;

        for (JsonNode v : all.get("splits")) {
            byte[] secret = unhex(v.get("secret"));
            assertEquals(v.get("digest").asText(), hex(RecoveryShares.digest(secret)), v.get("name").asText());
            assertEquals(v.get("value").asText(), hex(RecoveryShares.value(secret)));
            byte[][] coefficients = new byte[v.get("coefficients").size()][];
            for (int i = 0; i < coefficients.length; i++) {
                coefficients[i] = unhex(v.get("coefficients").get(i));
            }
            List<RecoveryShare> shares = RecoveryShares.split(RecoveryShares.value(secret), v.get("setId").asInt(),
                    v.get("threshold").asInt(), v.get("count").asInt(), coefficients);
            assertEquals(v.get("shares").size(), shares.size());
            for (int i = 0; i < shares.size(); i++) {
                JsonNode expected = v.get("shares").get(i);
                RecoveryShare share = shares.get(i);
                assertEquals(expected.get("index").asInt(), share.index());
                assertEquals(expected.get("y").asText(), hex(share.y()));
                assertEquals(expected.get("check").asInt(),
                        RecoveryShare.check(share.setIdValue(), share.threshold(), share.index(), share.y()));
                assertEquals(expected.get("text").asText(), text(share), v.get("name").asText());
                try (RecoveryShare read = RecoveryShare.parse(expected.get("text").asText().toCharArray())) {
                    assertTrue(read.sameAs(share));
                    assertEquals(v.get("setIdText").asText(), read.setId());
                }
                checked++;
            }
            assertEquals(v.get("codeText").asText(), codeText(secret));
            if (format6.containsKey(v.get("secret").asText())) {
                assertEquals(format6.get(v.get("secret").asText()), v.get("codeText").asText(), "linked to format6");
                linked++;
            }
            shares.forEach(RecoveryShare::close);
        }

        for (JsonNode v : all.get("draws")) {
            try (RecoveryCode code = RecoveryCode.ofSecret(unhex(v.get("secret")))) {
                List<RecoveryShare> shares = RecoveryShares.split(code, v.get("threshold").asInt(), v.get("count").asInt(),
                        new StreamRandom(v.get("seed").asText()));
                assertEquals(v.get("setId").asInt(), shares.getFirst().setIdValue(), v.get("name").asText());
                // the coefficients are the stream after the set id
                StreamRandom stream = new StreamRandom(v.get("seed").asText());
                stream.nextBytes(new byte[2]);
                for (JsonNode c : v.get("coefficients")) {
                    byte[] drawn = new byte[RecoveryShare.VALUE_LENGTH];
                    stream.nextBytes(drawn);
                    assertEquals(c.asText(), hex(drawn));
                }
                for (int i = 0; i < shares.size(); i++) {
                    assertEquals(v.get("shares").get(i).asText(), text(shares.get(i)));
                }
                shares.forEach(RecoveryShare::close);
                checked++;
            }
        }

        for (JsonNode v : all.get("combines")) {
            String name = v.get("name").asText();
            List<RecoveryShare> shares = parseAll(v.get("typed"));
            try (RecoveryShares.Combination combination = RecoveryShares.combine(shares)) {
                assertEquals(v.get("candidates").size(), combination.candidates().size(), name);
                for (int i = 0; i < combination.candidates().size(); i++) {
                    RecoveryShares.Candidate candidate = combination.candidates().get(i);
                    JsonNode expected = v.get("candidates").get(i);
                    assertEquals(expected.get("secret").asText(), hex(candidate.code().secret()), name);
                    assertArrayEquals(ints(expected.get("onPolynomial")), candidate.onPolynomial(), name);
                }
                assertEquals(v.get("duplicates").size(), combination.duplicates().length, name);
                for (int i = 0; i < combination.duplicates().length; i++) {
                    assertArrayEquals(ints(v.get("duplicates").get(i)), combination.duplicates()[i], name);
                }
            }
            byte[] opens = unhex(v.get("opens"));
            try (RecoveryShares.Recovery recovery = RecoveryShares.recover(shares,
                    code -> MessageDigest.isEqual(code.secret(), opens))) {
                assertEquals(v.get("secret").asText(), hex(recovery.code().secret()), name);
                assertEquals(v.get("codeText").asText(), new String(recovery.code().text()), name);
                assertArrayEquals(ints(v.get("setAside")), recovery.setAside(), name);
                assertEquals(v.get("trials").asInt(), recovery.trials(), name);
            }
            if (format6.containsKey(v.get("secret").asText())) {
                assertEquals(format6.get(v.get("secret").asText()), v.get("codeText").asText(), "linked to format6");
                linked++;
            }
            shares.forEach(RecoveryShare::close);
            checked++;
        }

        for (JsonNode v : all.get("combinesInvalid")) {
            String name = v.get("name").asText();
            List<RecoveryShare> shares = parseAll(v.get("typed"));
            byte[] opens = v.get("opens").isNull() ? null : unhex(v.get("opens"));
            if (v.get("problem").asText().equals("WRONG_RECOVERY_CODE")) {
                assertThrows(WrongRecoveryCodeException.class, () -> RecoveryShares.recover(shares,
                        code -> opens != null && MessageDigest.isEqual(code.secret(), opens)), name);
            } else {
                RecoverySharesException e = assertThrows(RecoverySharesException.class, () -> combineFails(shares, opens), name);
                assertEquals(v.get("problem").asText(), e.problem().name(), name);
                assertArrayEquals(ints(v.get("shares")), e.shares(), name);
                assertEquals(v.has("needed") ? OptionalInt.of(v.get("needed").asInt()) : OptionalInt.empty(), e.needed(), name);
                int[][] groups = e.groups();
                assertEquals(v.has("groups") ? v.get("groups").size() : 0, groups.length, name);
                for (int i = 0; i < groups.length; i++) {
                    assertArrayEquals(ints(v.get("groups").get(i)), groups[i], name);
                }
            }
            shares.forEach(RecoveryShare::close);
            checked++;
        }

        for (JsonNode v : all.get("sharesInvalid")) {
            String name = v.get("name").asText();
            InvalidRecoveryShareException e = assertThrows(InvalidRecoveryShareException.class,
                    () -> RecoveryShare.parse(v.get("typed").asText().toCharArray()), name);
            assertEquals(v.get("problem").asText(), e.problem().name(), name);
            assertEquals(v.get("group").isNull() ? OptionalInt.empty() : OptionalInt.of(v.get("group").asInt()), e.group(), name);
            assertEquals(v.get("recoveryCode").asBoolean(), Boolean.TRUE.equals(e.data().get("recoveryCode")), name);
            checked++;
        }

        for (JsonNode v : all.get("forms")) {
            String name = v.get("name").asText();
            List<String> headers = new ArrayList<>();
            v.get("headers").forEach(h -> headers.add(h.asText()));
            char[] typed = v.get("typed").asText().toCharArray();
            if (v.get("form").asText().equals("LENGTH")) {
                InvalidRecoveryShareException e = assertThrows(InvalidRecoveryShareException.class,
                        () -> RecoveryShares.formOf(typed, headers), name);
                assertEquals(InvalidRecoveryShareException.Problem.LENGTH, e.problem());
            } else {
                assertEquals(v.get("form").asText(), RecoveryShares.formOf(typed, headers).name(), name);
            }
            checked++;
        }
        assertTrue(checked > 100, "checked " + checked);
        assertTrue(linked >= 4, "linked to format6: " + linked);
    }

    /** No error of a refused combination names a byte of S, D or V in hex, base32 or base64. */
    @Test
    void refusedCombinationsLeakNothing() throws Exception {
        JsonNode all;
        try (InputStream in = getClass().getResourceAsStream("/vectors/recovery-shares-vectors.json")) {
            all = new ObjectMapper().readTree(in);
        }
        List<String> secrets = new ArrayList<>();
        for (JsonNode v : all.get("splits")) {
            byte[] secret = unhex(v.get("secret"));
            byte[] value = RecoveryShares.value(secret);
            for (byte[] b : List.of(secret, RecoveryShares.digest(secret), value)) {
                secrets.add(hex(b));
                secrets.add(hex(b).toUpperCase());
                secrets.add(java.util.Base64.getEncoder().encodeToString(b).replace("=", ""));
                secrets.add(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(b));
            }
            String code = codeText(secret);
            secrets.add(code.substring(6, 23)); // the first three groups of the code (base32 of S)
            secrets.add(code.substring(6).replace("-", "").substring(0, 15));
        }
        for (JsonNode v : all.get("combinesInvalid")) {
            List<RecoveryShare> shares = parseAll(v.get("typed"));
            byte[] opens = v.get("opens").isNull() ? null : unhex(v.get("opens"));
            String said;
            try (RecoveryShares.Recovery r = RecoveryShares.recover(shares,
                    code -> opens != null && MessageDigest.isEqual(code.secret(), opens))) {
                throw new AssertionError("combined");
            } catch (RecoverySharesException e) {
                said = e.getMessage() + " " + e.data();
            } catch (WrongRecoveryCodeException e) {
                said = e.getMessage();
            }
            for (String s : secrets) {
                assertFalse(said.contains(s), v.get("name").asText() + ": " + said);
            }
        }
    }

    // ------------------------------------------------------------------ write

    private static final byte[] S1 = HEX.parseHex("5966b8d0f76da06962297b2300f12ce27ca8dd60dcad49a9e92fe15593156cf2");
    private static final byte[] S2 = HEX.parseHex("bf4270eb4349c308f6059f8cfe27810ed985d4e902cdca362715f268122b91c9");
    private static final byte[] ZEROS = new byte[32];
    private static final byte[] ONES = filled();

    private static byte[] filled() {
        byte[] b = new byte[32];
        Arrays.fill(b, (byte) 0xFF);
        return b;
    }

    private static byte[] sha512(String text) {
        try {
            return MessageDigest.getInstance("SHA-512").digest(text.getBytes(US_ASCII));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[][] coefficients(String name, int threshold) {
        byte[][] c = new byte[threshold - 1][];
        for (int i = 0; i < c.length; i++) {
            c[i] = Arrays.copyOf(sha512("seed-perm-pw-mgr/v1/test/recovery-shares/" + name + "/" + (i + 1)), 35);
        }
        return c;
    }

    /** A split: its texts, by index. */
    private record Split(String name, byte[] secret, int setId, int threshold, int count, byte[][] coefficients,
                         List<String> texts) {
        String share(int index) {
            return texts.get(index - 1);
        }
    }

    private static Split split(String name, byte[] secret, int setId, int threshold, int count, byte[][] coefficients) {
        List<RecoveryShare> shares = RecoveryShares.split(RecoveryShares.value(secret), setId, threshold, count, coefficients);
        List<String> texts = shares.stream().map(RecoverySharesVectorsTest::text).toList();
        shares.forEach(RecoveryShare::close);
        return new Split(name, secret, setId, threshold, count, coefficients, texts);
    }

    /** {@code text} with byte {@code at} of y changed by {@code delta}, the checksum recomputed: passes the reader. */
    static String altered(String text, int at, int delta) {
        try (RecoveryShare share = RecoveryShare.parse(text.toCharArray())) {
            byte[] y = share.y().clone();
            y[at] ^= (byte) delta;
            try (RecoveryShare changed = new RecoveryShare(share.setIdValue(), share.threshold(), share.index(), y)) {
                return new String(changed.text());
            }
        }
    }

    /** A text with these header fields and a recomputed checksum, bypassing the generator's bounds. */
    static String crafted(int setId, int threshold, int index, byte[] y) {
        int[] values = RecoveryShare.values(setId, threshold, index, y, RecoveryShare.check(setId, threshold, index, y));
        StringBuilder text = new StringBuilder(RecoveryShare.PREFIX);
        for (int i = 0; i < values.length; i++) {
            if (i > 0 && i % 5 == 0) {
                text.append('-');
            }
            text.append(RecoveryCode.ALPHABET.charAt(values[i]));
        }
        return text.toString();
    }

    /** Replaces character {@code position} (0 to 64, counted without prefix and hyphens) by {@code c}. */
    static String replaced(String text, int position, char c) {
        StringBuilder out = new StringBuilder(text);
        int at = RecoveryShare.PREFIX.length() + position + position / 5;
        out.setCharAt(at, c);
        return out.toString();
    }

    private static ObjectNode splitNode(Split s) {
        ObjectNode v = JsonNodeFactory.instance.objectNode();
        v.put("name", s.name());
        v.put("secret", hex(s.secret()));
        v.put("digest", hex(RecoveryShares.digest(s.secret())));
        v.put("value", hex(RecoveryShares.value(s.secret())));
        v.put("setId", s.setId());
        List<RecoveryShare> shares = RecoveryShares.split(RecoveryShares.value(s.secret()), s.setId(), s.threshold(), s.count(),
                s.coefficients());
        v.put("setIdText", shares.getFirst().setId());
        v.put("threshold", s.threshold());
        v.put("count", s.count());
        ArrayNode c = v.putArray("coefficients");
        for (byte[] coefficient : s.coefficients()) {
            c.add(hex(coefficient));
        }
        ArrayNode out = v.putArray("shares");
        for (RecoveryShare share : shares) {
            ObjectNode o = out.addObject();
            o.put("index", share.index());
            o.put("y", hex(share.y()));
            o.put("check", RecoveryShare.check(share.setIdValue(), share.threshold(), share.index(), share.y()));
            o.put("text", text(share));
            share.close();
        }
        v.put("codeText", codeText(s.secret()));
        return v;
    }

    private static void combineNode(ArrayNode out, String name, List<String> typed, byte[] opens) {
        ObjectNode v = out.addObject();
        v.put("name", name);
        ArrayNode t = v.putArray("typed");
        typed.forEach(t::add);
        v.put("opens", hex(opens));
        List<RecoveryShare> shares = typed.stream().map(x -> RecoveryShare.parse(x.toCharArray())).toList();
        try (RecoveryShares.Combination combination = RecoveryShares.combine(shares)) {
            ArrayNode candidates = v.putArray("candidates");
            for (RecoveryShares.Candidate candidate : combination.candidates()) {
                ObjectNode c = candidates.addObject();
                c.put("secret", hex(candidate.code().secret()));
                ArrayNode on = c.putArray("onPolynomial");
                Arrays.stream(candidate.onPolynomial()).forEach(on::add);
            }
            ArrayNode duplicates = v.putArray("duplicates");
            for (int[] d : combination.duplicates()) {
                duplicates.addArray().add(d[0]).add(d[1]);
            }
        }
        try (RecoveryShares.Recovery recovery = RecoveryShares.recover(shares, code -> MessageDigest.isEqual(code.secret(), opens))) {
            v.put("secret", hex(recovery.code().secret()));
            v.put("codeText", new String(recovery.code().text()));
            ArrayNode aside = v.putArray("setAside");
            Arrays.stream(recovery.setAside()).forEach(aside::add);
            v.put("trials", recovery.trials());
        } catch (WrongRecoveryCodeException e) {
            throw new IllegalStateException(name, e);
        }
        shares.forEach(RecoveryShare::close);
    }

    private static void invalidNode(ArrayNode out, String name, List<String> typed, byte[] opens) {
        ObjectNode v = out.addObject();
        v.put("name", name);
        ArrayNode t = v.putArray("typed");
        typed.forEach(t::add);
        if (opens == null) {
            v.putNull("opens");
        } else {
            v.put("opens", hex(opens));
        }
        List<RecoveryShare> shares = typed.stream().map(x -> RecoveryShare.parse(x.toCharArray())).toList();
        try (RecoveryShares.Recovery r = RecoveryShares.recover(shares,
                code -> opens != null && MessageDigest.isEqual(code.secret(), opens))) {
            throw new IllegalStateException(name + " combined");
        } catch (WrongRecoveryCodeException e) {
            v.put("problem", "WRONG_RECOVERY_CODE");
            v.putArray("shares");
        } catch (RecoverySharesException e) {
            v.put("problem", e.problem().name());
            ArrayNode s = v.putArray("shares");
            Arrays.stream(e.shares()).forEach(s::add);
            e.needed().ifPresent(n -> v.put("needed", n));
            if (e.groups().length > 0) {
                ArrayNode groups = v.putArray("groups");
                for (int[] g : e.groups()) {
                    ArrayNode a = groups.addArray();
                    Arrays.stream(g).forEach(a::add);
                }
            }
        }
        shares.forEach(RecoveryShare::close);
    }

    private static void shareInvalidNode(ArrayNode out, String name, String typed) {
        ObjectNode v = out.addObject();
        v.put("name", name);
        v.put("typed", typed);
        try (RecoveryShare s = RecoveryShare.parse(typed.toCharArray())) {
            throw new IllegalStateException(name + " was read");
        } catch (InvalidRecoveryShareException e) {
            v.put("problem", e.problem().name());
            if (e.group().isPresent()) {
                v.put("group", e.group().getAsInt());
            } else {
                v.putNull("group");
            }
            v.put("recoveryCode", Boolean.TRUE.equals(e.data().get("recoveryCode")));
        }
    }

    private static void formNode(ArrayNode out, String name, String typed, List<String> headers) {
        ObjectNode v = out.addObject();
        v.put("name", name);
        v.put("typed", typed);
        ArrayNode h = v.putArray("headers");
        headers.forEach(h::add);
        try {
            v.put("form", RecoveryShares.formOf(typed.toCharArray(), headers).name());
        } catch (InvalidRecoveryShareException e) {
            v.put("form", "LENGTH");
        }
    }

    private static String bare(String text) {
        return text.substring(RecoveryShare.PREFIX.length()).replace("-", "");
    }

    /** The vectors, computed from fixed inputs with this implementation. */
    static ObjectNode write() {
        JsonNodeFactory f = JsonNodeFactory.instance;
        ObjectNode root = f.objectNode();
        root.put("about", "Known-answer vectors of the recovery shares (docs/vault-format-7.md, 4.4.2). Byte values are"
                + " lower-case hex, text as it is; positions count the shares as entered, from 1. Written by"
                + " RecoverySharesVectorsTest (Java), recomputed by check_recovery_shares_vectors.py (Python standard library).");

        ObjectNode gf = root.putObject("gf256");
        ArrayNode mul = gf.putArray("mul");
        int[][] pairs = {{0x57, 0x83}, {0x53, 0xCA}, {0x00, 0x00}, {0x00, 0xFF}, {0x01, 0x01}, {0x01, 0xA7}, {0xFF, 0xFF},
                {0x80, 0x02}, {0x02, 0x80}, {0x1B, 0x1B}, {0xCA, 0x53}, {0x57, 0x13}};
        for (int[] p : pairs) {
            mul.addObject().put("a", p[0]).put("b", p[1]).put("product", Gf256.mul(p[0], p[1]));
        }
        byte[] inverses = new byte[256];
        for (int a = 0; a < 256; a++) {
            inverses[a] = (byte) Gf256.inverse(a);
        }
        gf.put("inverse", hex(inverses));

        byte[][] example = new byte[2][];
        for (int i = 1; i <= 2; i++) {
            example[i - 1] = Arrays.copyOf(sha512("example coefficient " + i), 35);
        }
        Split a = split("concept example: 3 of 5", S1, 0x1234, 3, 5, example);
        Split b = split("2 of 2, secret of zeros", ZEROS, 0x0000, 2, 2, coefficients("2of2", 2));
        Split c = split("2 of 16, secret of ones, highest set id", ONES, 0x7FFF, 2, 16, coefficients("2of16", 2));
        Split d = split("16 of 16", S2, 0x2B3C, 16, 16, coefficients("16of16", 16));
        Split z = split("3 of 4, coefficients of zeros: used as drawn", S2, 0x0001, 3, 4, new byte[2][35]);
        Split t = split("same set id as the example, 2 of 3", S2, 0x1234, 2, 3, coefficients("threshold", 2));
        Split forged = split("forged: header of the example, another secret", S2, 0x1234, 3, 7, coefficients("forged", 3));
        Split forged2 = split("forged: second set", ZEROS, 0x1234, 3, 7, coefficients("forged2", 3));
        Split forged3 = split("forged: third set", ONES, 0x1234, 3, 7, coefficients("forged3", 3));
        ArrayNode splits = root.putArray("splits");
        for (Split s : List.of(a, b, c, d, z, t, forged, forged2, forged3)) {
            splits.add(splitNode(s));
        }

        ArrayNode draws = root.putArray("draws");
        Object[][] drawInputs = {{"draw 3 of 5", "seed-perm-pw-mgr/v1/test/recovery-shares-draw-1", S1, 3, 5},
                {"draw 2 of 3, top bit of the set id cleared", "seed-perm-pw-mgr/v1/test/recovery-shares-draw-2", S2, 2, 3}};
        for (Object[] in : drawInputs) {
            ObjectNode v = draws.addObject();
            v.put("name", (String) in[0]);
            v.put("seed", (String) in[1]);
            v.put("secret", hex((byte[]) in[2]));
            v.put("threshold", (int) in[3]);
            v.put("count", (int) in[4]);
            try (RecoveryCode code = RecoveryCode.ofSecret((byte[]) in[2])) {
                List<RecoveryShare> shares = RecoveryShares.split(code, (int) in[3], (int) in[4], new StreamRandom((String) in[1]));
                v.put("setId", shares.getFirst().setIdValue());
                StreamRandom stream = new StreamRandom((String) in[1]);
                stream.nextBytes(new byte[2]);
                ArrayNode coefficients = v.putArray("coefficients");
                for (int i = 1; i < (int) in[3]; i++) {
                    byte[] drawn = new byte[35];
                    stream.nextBytes(drawn);
                    coefficients.add(hex(drawn));
                }
                ArrayNode texts = v.putArray("shares");
                for (RecoveryShare share : shares) {
                    texts.add(text(share));
                    share.close();
                }
            }
        }

        String a4Altered = altered(a.share(4), 7, 0x01);
        String a2Altered = altered(a.share(2), 20, 0x80);
        String a2Other = altered(a.share(2), 0, 0x55);
        ArrayNode combines = root.putArray("combines");
        combineNode(combines, "shares 1, 3, 5", List.of(a.share(1), a.share(3), a.share(5)), S1);
        combineNode(combines, "shares 5, 2, 4", List.of(a.share(5), a.share(2), a.share(4)), S1);
        combineNode(combines, "typed forms: no prefix, lower case, aliases, white space",
                List.of(bare(a.share(1)).toLowerCase(),
                        "SPMS1:" + a.share(2).substring(6).replace('-', ' '),
                        "\t" + a.share(3).substring(6).replace("-", "\r\n").replace('0', 'O').replace('1', 'l') + "\n"),
                S1);
        combineNode(combines, "a duplicate is dropped", List.of(a.share(1), bare(a.share(2)), a.share(2), a.share(3)), S1);
        combineNode(combines, "all five shares", a.texts(), S1);
        combineNode(combines, "one inconsistent extra share (exactly k + 1)", List.of(a.share(1), a.share(2), a.share(3), a4Altered), S1);
        combineNode(combines, "an inconsistent share among k + 1, not the last",
                List.of(a.share(1), a2Altered, a.share(3), a.share(4)), S1);
        combineNode(combines, "a conflict: two shares with index 2",
                List.of(a.share(1), a2Other, a.share(2), a.share(3)), S1);
        combineNode(combines, "a forged consistent set with more support is tried first",
                List.of(a.share(1), a.share(2), a.share(3), forged.share(4), forged.share(5), forged.share(6), forged.share(7)), S1);
        combineNode(combines, "tie: forged entered first is tried first",
                List.of(forged.share(4), forged.share(5), forged.share(6), a.share(1), a.share(2), a.share(3)), S1);
        combineNode(combines, "tie: honest entered first opens at once",
                List.of(a.share(1), a.share(2), a.share(3), forged.share(4), forged.share(5), forged.share(6)), S1);
        combineNode(combines, "2 of 2", b.texts(), ZEROS);
        combineNode(combines, "2 of 16: shares 16 and 1", List.of(c.share(16), c.share(1)), ONES);
        combineNode(combines, "16 of 16", d.texts(), S2);
        combineNode(combines, "16 of 16 in reverse order", d.texts().reversed(), S2);
        combineNode(combines, "coefficients of zeros", List.of(z.share(4), z.share(2), z.share(1)), S2);
        combineNode(combines, "threshold 2 with the set id of the example", List.of(t.share(3), t.share(2)), S2);

        ArrayNode invalid = root.putArray("combinesInvalid");
        invalidNode(invalid, "OTHER_SET", List.of(a.share(1), c.share(1), a.share(2)), S1);
        invalidNode(invalid, "THRESHOLD_MISMATCH", List.of(a.share(1), a.share(2), t.share(3)), S1);
        invalidNode(invalid, "CONFLICT", List.of(a.share(1), a2Other, a2Altered, a.share(3)), S1);
        invalidNode(invalid, "NOT_ENOUGH: one share", List.of(a.share(1)), S1);
        invalidNode(invalid, "NOT_ENOUGH: two shares", List.of(a.share(1), a.share(5)), S1);
        invalidNode(invalid, "NOT_ENOUGH: a duplicate does not count", List.of(a.share(1), a.share(1), a.share(5)), S1);
        invalidNode(invalid, "NOT_ENOUGH: a conflict does not count", List.of(a.share(1), a.share(2), a2Other), S1);
        invalidNode(invalid, "DO_NOT_COMBINE: an altered share with a valid checksum among exactly k",
                List.of(a.share(1), a2Altered, a.share(3)), S1);
        invalidNode(invalid, "TWO_SETS: neither opens", List.of(a.share(1), a.share(2), a.share(3), forged.share(4),
                forged.share(5), forged.share(6)), null);
        List<String> outranked = new ArrayList<>();
        for (Split s : List.of(forged, forged2, forged3)) {
            for (int i = 4; i <= 7; i++) {
                outranked.add(s.share(i));
            }
        }
        outranked.addAll(List.of(a.share(1), a.share(2), a.share(3)));
        invalidNode(invalid, "TWO_SETS: three forged sets outrank the honest shares", outranked, S1);
        List<String> seventeen = new ArrayList<>(c.texts());
        seventeen.add(c.share(1));
        invalidNode(invalid, "TOO_MANY", seventeen, ONES);
        invalidNode(invalid, "WRONG_RECOVERY_CODE: an older code or another vault", List.of(a.share(1), a.share(2), a.share(3)), S2);

        ArrayNode sharesInvalid = root.putArray("sharesInvalid");
        String a1 = a.share(1);
        shareInvalidNode(sharesInvalid, "LENGTH: 64 characters", a1.substring(0, a1.length() - 1));
        shareInvalidNode(sharesInvalid, "LENGTH: 66 characters", a1 + "0");
        shareInvalidNode(sharesInvalid, "LENGTH: prefix without colon counts as characters", "spms1" + bare(a1));
        shareInvalidNode(sharesInvalid, "CHARACTER: U in group 3", replaced(a1, 12, 'U'));
        shareInvalidNode(sharesInvalid, "CHARACTER: no-break space in group 2", a1.substring(0, 12) + " " + a1.substring(12));
        shareInvalidNode(sharesInvalid, "CHARACTER: punctuation in group 13", replaced(a1, 64, '*'));
        char other = a1.charAt(6 + 30 + 6) == 'Z' ? 'Y' : 'Z';
        shareInvalidNode(sharesInvalid, "CHECKSUM: one typo, group located", replaced(a1, 30, other));
        shareInvalidNode(sharesInvalid, "CHECKSUM: two typos, not located",
                replaced(replaced(a1, 7, a1.charAt(6 + 7 + 1) == '0' ? '1' : '0'), 50, a1.charAt(6 + 50 + 10) == '0' ? '1' : '0'));
        byte[] y = RecoveryShares.value(S1);
        shareInvalidNode(sharesInvalid, "THRESHOLD: k = 0", crafted(0x1234, 0, 1, y));
        shareInvalidNode(sharesInvalid, "THRESHOLD: k = 1", crafted(0x1234, 1, 1, y));
        shareInvalidNode(sharesInvalid, "THRESHOLD: k = 17", crafted(0x1234, 17, 1, y));
        shareInvalidNode(sharesInvalid, "INDEX: x = 0 (the secret itself)", crafted(0x1234, 3, 0, y));
        shareInvalidNode(sharesInvalid, "INDEX: x = 17", crafted(0x1234, 3, 17, y));
        shareInvalidNode(sharesInvalid, "a recovery code typed as a share", codeText(S1));
        shareInvalidNode(sharesInvalid, "a recovery code without prefix typed as a share", codeText(S1).substring(6));

        ArrayNode forms = root.putArray("forms");
        formNode(forms, "code with prefix", codeText(S1), List.of());
        formNode(forms, "share with prefix", a1, List.of());
        formNode(forms, "code without prefix", codeText(S1).substring(6), List.of());
        formNode(forms, "share without prefix", bare(a1).toLowerCase(), List.of());
        formNode(forms, "share prefix with characters missing", a1.substring(0, 40), List.of());
        formNode(forms, "63 characters without prefix: a share", bare(a1).substring(0, 63), List.of());
        formNode(forms, "40 characters with the header of an entered share", bare(a.share(2)).substring(0, 40), List.of("4HM3"));
        formNode(forms, "40 characters, no header known", bare(a.share(2)).substring(0, 40), List.of());
        formNode(forms, "54 characters of a code", codeText(S1).substring(6, 70), List.of());
        formNode(forms, "55 characters with the header of an entered share: a share",
                bare(a.share(2)).substring(0, 55), List.of("4HM3"));
        return root;
    }
}
