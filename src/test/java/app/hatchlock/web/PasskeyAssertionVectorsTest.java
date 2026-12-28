package app.hatchlock.web;

import app.hatchlock.message.InvalidInputException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.util.Arrays;
import java.util.HexFormat;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** The {@code assertions} of {@code vectors/passkey-vectors.json} against the server's check. */
class PasskeyAssertionVectorsTest {

    @Test
    void everyAssertionIsJudgedAsListed() throws Exception {
        JsonNode root;
        try (InputStream in = getClass().getResourceAsStream("/vectors/passkey-vectors.json")) {
            assertNotNull(in);
            root = new ObjectMapper().readTree(in).get("assertions");
        }
        String origin = root.get("origin").asText();
        byte[] challenge = HexFormat.of().parseHex(root.get("challenge").asText());
        assertEquals(18, root.get("cases").size());
        for (JsonNode vector : root.get("cases")) {
            String name = vector.get("name").asText();
            byte[] authenticatorData = HexFormat.of().parseHex(vector.get("authenticatorData").asText());
            byte[] clientData = vector.get("clientDataJSON").asText().getBytes(UTF_8);
            org.junit.jupiter.api.function.Executable check = () -> PasskeyAssertion.check(authenticatorData, clientData, origin,
                    answered -> Arrays.equals(answered, challenge));
            if (vector.get("fails").isNull()) {
                org.junit.jupiter.api.Assertions.assertDoesNotThrow(check, name);
            } else {
                assertEquals(vector.get("fails").asText(), assertThrows(InvalidInputException.class, check, name).data().get("what"), name);
            }
        }
    }
}
