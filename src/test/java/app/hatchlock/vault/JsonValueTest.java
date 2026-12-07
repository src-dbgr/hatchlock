package app.hatchlock.vault;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Random;

import static java.nio.charset.StandardCharsets.UTF_16BE;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** The JSON value type of format 7: literals and order kept, strict parsing (8.1), canonical form (8.4). */
class JsonValueTest {

    private static JsonValue.Obj parse(String json) {
        return JsonValue.parse(json.getBytes(UTF_8), 64);
    }

    private static String canonical(String json) {
        return new String(parse(json).canonical(), UTF_8);
    }

    @Test
    void numberLiteralsAndMemberOrderSurviveARewrite() {
        String json = "{\"z\":1e2,\"a\":1.50,\"m\":123456789012345678901234567890,\"n\":-0,\"e\":[1E+2,0.0e-0,{\"b\":2,\"a\":1}],"
                + "\"t\":true,\"f\":false,\"x\":null,\"s\":\"\"}";
        assertEquals(json, canonical(json));
        JsonValue.Obj obj = parse(json);
        assertEquals(List.of("z", "a", "m", "n", "e", "t", "f", "x", "s"), obj.keys());
        assertEquals(new JsonValue.Num("1e2"), obj.get("z"));
    }

    @Test
    void whiteSpaceIsDroppedAndStringsAreReEscapedCanonically() {
        assertEquals("{\"a\":[1,2],\"k\":\"A/\\\"\\u001F\\n\u00e9\u20ac\\uD83D\\uDE00\u007f\"}",
                canonical(" {\r\n\t\"a\" : [ 1 , 2 ] , \"k\":\"\\u0041\\/\\\"\\u001f\\u000a\\u00e9€\\ud83d\\ude00\u007f\" } \n"));
    }

    @Test
    void canonicalEscapingCostsWhatSection8Point4Says() {
        assertEquals(2 + 1, JsonValue.canonicalLength("a"));
        assertEquals(2 + 1, JsonValue.canonicalLength("/"));
        assertEquals(2 + 1, JsonValue.canonicalLength("\u007f"));
        for (String two : List.of("\"", "\\", "\b", "\f", "\n", "\r", "\t", "\u0080", "\u07ff")) {
            assertEquals(2 + 2, JsonValue.canonicalLength(two), two);
        }
        for (String six : List.of("\u0000", "\u0001", "\u000b", "\u001f")) {
            assertEquals(2 + 6, JsonValue.canonicalLength(six));
        }
        assertEquals(2 + 3, JsonValue.canonicalLength("\u0800"));
        assertEquals(2 + 3, JsonValue.canonicalLength("\uffff"));
        assertEquals(2 + 12, JsonValue.canonicalLength("\uD83D\uDE00"));
        assertEquals(2 + 12, JsonValue.canonicalLength(new String(Character.toChars(0x10FFFF))));
        assertEquals("\"\\u0000\\u000B\"", new String(new JsonValue.Str("\u0000\u000b").canonical(), UTF_8));
    }

    /** The canonical escaping is that of format 6, which the reference wrote with Jackson's defaults. */
    @Test
    void canonicalStringsAreWhatFormat6Wrote() throws Exception {
        ObjectMapper jackson = new ObjectMapper();
        String[] pools = {"abc XYZ 019", "\"\\/", "\u0000\u0001\u001f\b\f\n\r\t\u007f", "äöü߀ࠀ\uFFFD", "😀👍"};
        Random random = new Random(7);
        for (int round = 0; round < 2000; round++) {
            StringBuilder text = new StringBuilder();
            for (int i = random.nextInt(30); i > 0; i--) {
                String pool = pools[random.nextInt(pools.length)];
                int at = random.nextInt(pool.length());
                text.append(Character.isHighSurrogate(pool.charAt(at)) ? pool.substring(at, at + 2)
                        : Character.isLowSurrogate(pool.charAt(at)) ? "" : pool.substring(at, at + 1));
            }
            String value = text.toString();
            assertArrayEquals(jackson.writeValueAsBytes(value), new JsonValue.Str(value).canonical(), value);
            assertEquals(EntryDraft.encodedLength(value) + 2, JsonValue.canonicalLength(value), value);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"a\":1,\"a\":2}",
            "{\"a\":1,\"\\u0061\":2}",
            "{\"x\":{\"b\":[{\"c\":1,\"c\":1}]}}",
            "{\"\\uD83D\\uDE00\":1,\"😀\":2}",
    })
    void duplicateKeysAreRefusedAtAnyDepth(String json) {
        assertThrows(IllegalArgumentException.class, () -> parse(json));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "", " ", "[]", "\"a\"", "1", "null",
            "{\"a\":1} x", "{\"a\":1}{}", "{\"a\":1}]",
            "{\"a\":1 /* c */}", "{\"a\":1} // c", "{\"a\":NaN}", "{\"a\":Infinity}", "{'a':1}", "{a:1}",
            "{\"a\":01}", "{\"a\":+1}", "{\"a\":.5}", "{\"a\":1.}", "{\"a\":1,}", "{\"a\":[1,]}",
            "{\"a\":\"\\uD800\"}", "{\"a\":\"\\uDC00x\"}", "{\"\\uD800\":1}", "{\"a\":\"\\x\"}",
            "{\"a\":\"tab\there\"}", "\u00a0{}", "{\f}", "{}\u000b",
    })
    void invalidJsonIsRefused(String json) {
        assertThrows(IllegalArgumentException.class, () -> parse(json));
    }

    @Test
    void invalidUtf8AByteOrderMarkAndOtherEncodingsAreRefused() {
        byte[][] invalid = {
                {'{', '"', 'a', '"', ':', '"', (byte) 0xc0, (byte) 0xaf, '"', '}'},             // overlong "/"
                {'{', '"', 'a', '"', ':', '"', (byte) 0xed, (byte) 0xa0, (byte) 0x80, '"', '}'}, // encoded surrogate
                {'{', '"', 'a', '"', ':', '"', (byte) 0xff, '"', '}'},
                {(byte) 0xef, (byte) 0xbb, (byte) 0xbf, '{', '}'},                              // byte order mark
                "{\"a\":1}".getBytes(UTF_16BE),
        };
        for (byte[] json : invalid) {
            assertThrows(IllegalArgumentException.class, () -> JsonValue.parse(json, 64));
        }
    }

    @Test
    void numberLiteralsOfAtMost100CharactersAreAccepted() {
        String hundred = "1" + "0".repeat(99);
        assertEquals("{\"n\":" + hundred + "}", canonical("{\"n\":" + hundred + "}"));
        assertThrows(IllegalArgumentException.class, () -> parse("{\"n\":" + hundred + "0}"));
        assertThrows(IllegalArgumentException.class, () -> parse("{\"n\":[-" + hundred + "]}"));
        assertThrows(IllegalArgumentException.class, () -> new JsonValue.Num("1" + "0".repeat(100)));
        assertThrows(IllegalArgumentException.class, () -> new JsonValue.Num("1e"));
    }

    @Test
    void depthIsBoundedAndCounted() {
        String deep = "[".repeat(31) + "]".repeat(31);
        JsonValue.Obj root = JsonValue.parse(("{\"a\":" + deep + "}").getBytes(UTF_8), 32);
        assertEquals(32, root.depth());
        assertEquals(31, root.get("a").depth());
        assertThrows(IllegalArgumentException.class,
                () -> JsonValue.parse(("{\"a\":[" + deep + "]}").getBytes(UTF_8), 32));
        assertEquals(0, new JsonValue.Str("x").depth());
        assertEquals(1, JsonValue.Obj.EMPTY.depth());
    }

    @Test
    void anObjectCannotBeBuiltWithADuplicateKey() {
        JsonValue.Member a = new JsonValue.Member("a", JsonValue.Null.NULL);
        assertThrows(IllegalArgumentException.class, () -> new JsonValue.Obj(List.of(a, a)));
        assertThrows(IllegalArgumentException.class, () -> new JsonValue.Str("\uD800"));
    }
}
