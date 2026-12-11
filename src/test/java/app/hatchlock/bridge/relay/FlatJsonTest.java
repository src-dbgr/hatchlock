package app.hatchlock.bridge.relay;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/** The relay's reader for its own small messages: flat objects only, everything else is not understood. */
class FlatJsonTest {

    private static Map<String, String> parse(String text) {
        return FlatJson.parse(text.getBytes(UTF_8)).orElse(null);
    }

    @Test
    void readsFlatObjects() {
        assertEquals(Map.of("type", "attach", "instance", "0123456789abcdef"),
                parse(" { \"type\" : \"attach\", \"instance\":\"0123456789abcdef\" } "));
        assertEquals(Map.of("type", "status", "n", "-1.5e3", "b", "true", "z", "null"),
                parse("{\"type\":\"status\",\"n\":-1.5e3,\"b\":true,\"z\":null}"));
        assertEquals(Map.of("t", "a\"b\\c/\n\u00e9"), parse("{\"t\":\"a\\\"b\\\\c\\/\\n\\u00e9\"}"));
        assertEquals(Map.of(), parse("{}"));
    }

    @Test
    void refusesAnythingElse() {
        for (String text : new String[] {"", "[]", "\"x\"", "{", "{\"a\":1,}", "{\"a\":{}}", "{\"a\":[1]}",
                "{\"a\":1}{", "{\"a\":1,\"a\":2}", "{a:1}", "{\"a\":tru}", "{\"a\":01}", "{\"a\":\"\u0001\"}",
                "{\"a\":\"\\x\"}", "{\"a\":\"\\u12\"}", "{\"a\":\"open"}) {
            assertNull(parse(text), text);
        }
        assertTrue(FlatJson.parse(new byte[] {'{', '"', (byte) 0xff, '"', ':', '1', '}'}).isEmpty(), "not UTF-8");
    }
}
