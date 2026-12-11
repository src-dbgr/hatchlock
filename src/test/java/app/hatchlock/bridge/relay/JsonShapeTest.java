package app.hatchlock.bridge.relay;

import org.junit.jupiter.api.Test;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/** The relay's check that a frame of an instance is one well-formed JSON object before it wraps it. */
class JsonShapeTest {

    private static boolean ok(String text) {
        return JsonShape.isObject(text.getBytes(UTF_8));
    }

    @Test
    void acceptsTheBridgesMessages() {
        for (String good : new String[] {
                "{}",
                " { } \n",
                "{\"type\":\"status\",\"instance\":\"0123456789abcdef\",\"state\":\"LOCKED\"}",
                "{\"s\":1,\"c\":\"q83vEjRWeJCrze8SNFZ4kA==\"}",
                "{\"type\":\"paired\",\"pairingId\":\"00\",\"key\":\"ztG6aaTXFZCODF/VNvfS1D9jtKXVUcreAtu9RywiilU=\"}",
                "{\"type\":\"error\",\"error\":\"WRONG_CODE\",\"attemptsLeft\":2}",
                "{\"a\":[1,-2,0.5,3e10,-1.25E-3,true,false,null,[],{}],\"b\":{\"c\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u00e9\"}}",
                "{\"name\":\"Zürich ✓ 😀\"}",
        }) {
            assertTrue(ok(good), good);
        }
    }

    @Test
    void refusesAnythingElse() {
        for (String bad : new String[] {
                "", " ", "[]", "\"x\"", "1", "null",
                "{", "}", "{}}", "{} {}", "{}x",
                "{\"a\"}", "{\"a\":}", "{\"a\":1,}", "{,\"a\":1}", "{a:1}", "{'a':1}", "{\"a\":1 \"b\":2}",
                "{\"a\":01}", "{\"a\":1.}", "{\"a\":-}", "{\"a\":.5}", "{\"a\":1e}", "{\"a\":+1}", "{\"a\":NaN}",
                "{\"a\":tru}", "{\"a\":nul}", "{\"a\":[1,]}", "{\"a\":[1 2]}",
                "{\"a\":\"\\x\"}", "{\"a\":\"\\u12\"}", "{\"a\":\"\\u12g4\"}", "{\"a\":\"open}",
                "{\"a\":\"tab\there\"}",
        }) {
            assertFalse(ok(bad), bad);
        }
    }

    @Test
    void checksARangeExactly() {
        byte[] envelope = "{\"instance\":\"x\",\"message\":{\"a\":1}}".getBytes(UTF_8);
        int from = envelope.length - "{\"a\":1}}".length();
        assertTrue(JsonShape.isObject(envelope, from, envelope.length - 1));
        byte[] trailing = "{\"instance\":\"x\",\"message\":{\"a\":1},\"b\":{}}".getBytes(UTF_8);
        assertFalse(JsonShape.isObject(trailing, from, trailing.length - 1), "a member after the object");
        assertFalse(JsonShape.isObject(envelope, 5, 2));
        assertFalse(JsonShape.isObject(envelope, 0, envelope.length + 1));
    }

    @Test
    void refusesMalformedUtf8() {
        byte[][] bad = {
                {'{', '"', (byte) 0xc0, (byte) 0x80, '"', ':', '1', '}'},             // overlong NUL
                {'{', '"', 'a', '"', ':', '"', (byte) 0xe0, (byte) 0x80, (byte) 0x80, '"', '}'}, // overlong
                {'{', '"', 'a', '"', ':', '"', (byte) 0xed, (byte) 0xa0, (byte) 0x80, '"', '}'}, // surrogate
                {'{', '"', 'a', '"', ':', '"', (byte) 0xf4, (byte) 0x90, (byte) 0x80, (byte) 0x80, '"', '}'}, // > U+10FFFF
                {'{', '"', 'a', '"', ':', '"', (byte) 0xc3, '"', '}'},                // cut off
                {'{', '"', 'a', '"', ':', '"', (byte) 0x80, '"', '}'},                // continuation alone
                {'{', '"', 'a', '"', ':', '"', (byte) 0xff, '"', '}'},
                {'{', (byte) 0xc3, (byte) 0xa9, '}'},                                 // outside a string
        };
        for (byte[] b : bad) {
            assertFalse(JsonShape.isObject(b), java.util.HexFormat.of().formatHex(b));
        }
    }

    @Test
    void refusesDeepNesting() {
        String deep = "{\"a\":" + "[".repeat(JsonShape.MAX_DEPTH) + "]".repeat(JsonShape.MAX_DEPTH) + "}";
        assertFalse(ok(deep));
        String fine = "{\"a\":" + "[".repeat(JsonShape.MAX_DEPTH - 1) + "]".repeat(JsonShape.MAX_DEPTH - 1) + "}";
        assertTrue(ok(fine));
        assertFalse(ok("{\"a\":" + "[".repeat(100_000)), "no stack overflow");
    }
}
