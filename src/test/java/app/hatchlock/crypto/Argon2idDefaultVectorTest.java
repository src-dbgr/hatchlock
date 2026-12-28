package app.hatchlock.crypto;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The Argon2id vectors of {@code crypto-vectors.json} with more memory than {@link CryptoVectorsTest} checks in the
 * shared test JVM: the default parameters of new vaults (1 GiB, t 2, p 4). Surefire runs this class in a JVM of its
 * own (pom.xml, execution {@code argon2id-default}), so its 1 GiB never counts against the heap checks of other tests.
 */
class Argon2idDefaultVectorTest {

    private static final HexFormat HEX = HexFormat.of();

    @Test
    void defaultParametersMatch() throws Exception {
        int checked = 0;
        for (JsonNode v : CryptoVectorsTest.vectors().get("argon2id")) {
            if (v.get("m").asInt() <= CryptoVectorsTest.SHARED_JVM_MAX_MEMORY_KIB) {
                continue;
            }
            KdfParameters kdf = new KdfParameters(v.get("m").asInt(), v.get("t").asInt(), v.get("p").asInt());
            byte[] input = HEX.parseHex(v.get("input").asText());
            if (v.has("passphrase")) {
                try (Secret nfc = Secret.fromPassphrase(v.get("passphrase").asText().toCharArray())) {
                    assertArrayEquals(input, nfc.bytes(), "P = UTF-8(NFC(passphrase))");
                }
            }
            try (Secret in = Secret.wrap(input);
                 Secret out = new Argon2idKdf(new KdfMemory()).deriveKey(in, HEX.parseHex(v.get("salt").asText()), kdf)) {
                assertEquals(v.get("output").asText(), HEX.formatHex(out.bytes()), v.get("name").asText());
            }
            checked++;
        }
        assertTrue(checked >= 1, "the default parameters have a vector");
        assertEquals(KdfParameters.DEFAULT.memoryKiB(), 1024 * 1024);
    }
}
