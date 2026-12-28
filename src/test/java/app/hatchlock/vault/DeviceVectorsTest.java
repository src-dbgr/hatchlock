package app.hatchlock.vault;

import app.hatchlock.crypto.Hkdf;
import app.hatchlock.crypto.Secret;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.junit.jupiter.api.Test;

import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.NamedParameterSpec;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.HexFormat;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Known-answer vectors of the device slot of the native apps ({@code src/test/resources/vectors/device-vectors.json};
 * docs/concepts/device-slot.md, sections 4.4, 5.1, 5.2 and 16; schema in the README next to it). The Java app never
 * creates or opens a device slot: this test holds the reference of the device-side construction, which the native
 * apps' Rust core must reproduce, and checks the vault side ({@code SK_D}, the wrap, the meta record) with the
 * production code ({@link SlotKeys#device}, {@link RecordCipher}, {@link SlotMeta}, {@link SlotInfo}).
 * <p>
 * The device: a Secure Enclave P-256 key-agreement key ({@code d_E}, public {@code Q_se}) and an ML-KEM-768 key (from
 * the FIPS 203 seed {@code d || z}, public {@code ek_se}). Enrollment: an ephemeral P-256 scalar {@code e}
 * ({@code Q_e}), {@code ss_ec = x(e·Q_se)}, {@code (ct, ss_kem) = ML-KEM-768.Encaps(ek_se; m)}. Then
 * <pre>
 *   ikm        = "seed-perm-pw-mgr/v1/device/se-hybrid\0" || ss_kem || ss_ec || ct || Q_e || Q_se || ek_se
 *   device key = HKDF-Expand(HKDF-Extract(slot id, ikm), "seed-perm-pw-mgr/v1/device/key", 32)
 *   binding    = first 32 bytes of HMAC-SHA-512(RK, "seed-perm-pw-mgr/v1/device/record-binding\0" || slot id)
 * </pre>
 * P-256 ECDH and ML-KEM come from the JDK ({@code KeyAgreement "ECDH"}, {@code KEM "ML-KEM"}, JEP 496), made
 * deterministic by a {@link SecureRandom} that hands out the listed bytes: the JDK draws the 64-byte seed {@code d || z}
 * for the key pair and the 32-byte {@code m} for the encapsulation, in one portion each (checked here). That these
 * portions are FIPS 203's {@code d || z} and {@code m} is confirmed by a second implementation: Bouncy Castle's
 * ML-KEM gives the same ciphertext and secret from {@code ek_se} and {@code m}, and {@code check_crypto_vectors.py}
 * derives {@code ek_se} from the seed and decapsulates {@code ct} with pyca/cryptography. The public points come from
 * Bouncy Castle's curve arithmetic; both ECDH directions must agree. The file was written by {@link #write}
 * ({@code -Dhatchlock.writeDeviceVectors=<file>}) and is not written anew.
 */
class DeviceVectorsTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final ObjectMapper MAPPER = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    static final byte[] IKM_LABEL = "seed-perm-pw-mgr/v1/device/se-hybrid\0".getBytes(US_ASCII);
    static final byte[] KEY_LABEL = "seed-perm-pw-mgr/v1/device/key".getBytes(US_ASCII);
    static final byte[] BINDING_LABEL = "seed-perm-pw-mgr/v1/device/record-binding\0".getBytes(US_ASCII);
    static final byte[] MAGIC = "HLDV".getBytes(US_ASCII);
    static final int POINT_LENGTH = 65;
    static final int EK_LENGTH = 1184;
    static final int CT_LENGTH = 1088;
    static final int MAX_BLOB = 4096;

    /** A random source that hands out exactly the given bytes, in order, and counts the portions drawn. */
    private static final class ListedRandom extends SecureRandom {
        private final Deque<Byte> listed = new ArrayDeque<>();
        private int portions;

        ListedRandom(byte[] bytes) {
            for (byte b : bytes) {
                listed.add(b);
            }
        }

        @Override
        public void nextBytes(byte[] out) {
            portions++;
            for (int i = 0; i < out.length; i++) {
                Byte next = listed.poll();
                if (next == null) {
                    throw new IllegalStateException("more random bytes drawn than listed");
                }
                out[i] = next;
            }
        }
    }

    private static String hex(byte[] value) {
        return HEX.formatHex(value);
    }

    private static byte[] unhex(JsonNode node) {
        return HEX.parseHex(node.asText());
    }

    private static byte[] bytes(String label, int length) {
        return Format6VectorsTest.bytes("device-vectors/" + label, length);
    }

    private static byte[] concat(byte[]... parts) {
        ByteBuffer out = ByteBuffer.allocate(Arrays.stream(parts).mapToInt(p -> p.length).sum());
        for (byte[] part : parts) {
            out.put(part);
        }
        return out.array();
    }

    private static byte[] sha(String algorithm, byte[] value) throws Exception {
        return MessageDigest.getInstance(algorithm).digest(value);
    }

    // ------------------------------------------------------------------ the reference of the device side

    private static final X9ECParameters P256 = CustomNamedCurves.getByName("secp256r1");

    /** {@code d·G}, uncompressed ({@code 04 || x || y}). */
    static byte[] publicPoint(byte[] scalar) {
        BigInteger d = new BigInteger(1, scalar);
        if (d.signum() == 0 || d.compareTo(P256.getN()) >= 0) {
            throw new IllegalArgumentException("not a scalar of P-256");
        }
        return P256.getG().multiply(d).normalize().getEncoded(false);
    }

    /**
     * The validating decoder every implementation applies before any key operation (concept 4.4): exactly 65 bytes,
     * {@code 04}, both coordinates below p, on the curve. The point at infinity, compressed points and every other
     * length are refused.
     */
    static ECPoint decodePoint(byte[] encoded) {
        if (encoded.length != POINT_LENGTH || encoded[0] != 4) {
            throw new IllegalArgumentException("not an uncompressed P-256 point");
        }
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(encoded, 1, 33));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(encoded, 33, 65));
        BigInteger p = P256.getCurve().getField().getCharacteristic();
        BigInteger a = P256.getCurve().getA().toBigInteger();
        BigInteger b = P256.getCurve().getB().toBigInteger();
        if (x.compareTo(p) >= 0 || y.compareTo(p) >= 0
                || !y.modPow(BigInteger.TWO, p).equals(x.pow(3).add(a.multiply(x)).add(b).mod(p))) {
            throw new IllegalArgumentException("not on P-256");
        }
        return new ECPoint(x, y); // (0, 0) is not on the curve (b is not 0), so no point here is at infinity
    }

    private static ECParameterSpec p256Spec() throws Exception {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        return parameters.getParameterSpec(ECParameterSpec.class);
    }

    /** {@code x(d·Q)} with the JDK's ECDH: 32 bytes, big-endian. */
    static byte[] ecdh(byte[] scalar, byte[] point) throws Exception {
        ECParameterSpec spec = p256Spec();
        KeyFactory factory = KeyFactory.getInstance("EC");
        PrivateKey privateKey = factory.generatePrivate(new ECPrivateKeySpec(new BigInteger(1, scalar), spec));
        PublicKey publicKey = factory.generatePublic(new ECPublicKeySpec(decodePoint(point), spec));
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(privateKey);
        agreement.doPhase(publicKey, true);
        byte[] secret = agreement.generateSecret();
        if (secret.length != 32 || Arrays.equals(secret, new byte[32])) {
            throw new IllegalArgumentException("an all-zero shared secret is refused");
        }
        return secret;
    }

    /** The ML-KEM-768 key pair from the FIPS 203 seed {@code d || z} (64 bytes), with the JDK. */
    static KeyPair mlkemKeyPair(byte[] seed) throws Exception {
        ListedRandom random = new ListedRandom(seed);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM-768");
        generator.initialize(NamedParameterSpec.ML_KEM_768, random);
        KeyPair pair = generator.generateKeyPair();
        assertEquals(1, random.portions, "the JDK draws d || z in one portion");
        assertEquals(0, random.listed.size(), "and exactly 64 bytes");
        return pair;
    }

    /** The FIPS 203 encoding of an ML-KEM-768 public key (the end of its X.509 encoding). */
    static byte[] ek(PublicKey key) {
        byte[] encoded = key.getEncoded();
        return Arrays.copyOfRange(encoded, encoded.length - EK_LENGTH, encoded.length);
    }

    /** {@code (ct, ss_kem) = ML-KEM-768.Encaps(ek; m)} with the JDK. */
    static byte[][] encapsulate(PublicKey ek, byte[] m) throws Exception {
        ListedRandom random = new ListedRandom(m);
        KEM.Encapsulated encapsulated = KEM.getInstance("ML-KEM").newEncapsulator(ek, random).encapsulate();
        assertEquals(1, random.portions, "the JDK draws m in one portion");
        assertEquals(0, random.listed.size(), "and exactly 32 bytes");
        return new byte[][] {encapsulated.encapsulation(), encapsulated.key().getEncoded()};
    }

    static byte[] decapsulate(PrivateKey key, byte[] ct) throws Exception {
        return KEM.getInstance("ML-KEM").newDecapsulator(key).decapsulate(ct).getEncoded();
    }

    /** FIPS 203 implicit rejection: {@code J(z, c) = SHAKE256(z || c, 32)}, z the last 32 bytes of the seed. */
    static byte[] implicitRejection(byte[] seed, byte[] ct) {
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(seed, 32, 32);
        shake.update(ct, 0, ct.length);
        byte[] out = new byte[32];
        shake.doFinal(out, 0, 32);
        return out;
    }

    static byte[] ikm(byte[] ssKem, byte[] ssEc, byte[] ct, byte[] qE, byte[] qSe, byte[] ekSe) {
        return concat(IKM_LABEL, ssKem, ssEc, ct, qE, qSe, ekSe);
    }

    /** DeviceKey of concept 4.4: every input of its fixed length, the points validated first. */
    static byte[] deviceKey(byte[] slotId, byte[] ssEc, byte[] ssKem, byte[] qE, byte[] qSe, byte[] ct, byte[] ekSe) {
        if (slotId.length != Slot.ID_LENGTH || ssEc.length != 32 || ssKem.length != 32 || ct.length != CT_LENGTH
                || ekSe.length != EK_LENGTH) {
            throw new IllegalArgumentException("wrong length");
        }
        Hkdf hkdf = Hkdf.sha512();
        return hkdf.expand(hkdf.extract(slotId, ikm(ssKem, ssEc, ct, qE, qSe, ekSe)), KEY_LABEL, 32);
    }

    static byte[] binding(byte[] recordKey, byte[] slotId) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA512");
        mac.init(new SecretKeySpec(recordKey, "HmacSHA512"));
        return Arrays.copyOf(mac.doFinal(concat(BINDING_LABEL, slotId)), 32);
    }

    /** The enrollment record of concept 5.2, with its checksum. */
    static byte[] record(int platform, int accessPolicy, byte[] slotId, byte[] binding, byte[] qSe, byte[] ekSe, byte[] qE,
                         byte[] ct, byte[] blobE, byte[] blobK) throws Exception {
        byte[] body = concat(MAGIC, new byte[] {1, (byte) platform, (byte) accessPolicy}, slotId, binding, qSe, ekSe, qE, ct,
                length2(blobE.length), blobE, length2(blobK.length), blobK);
        return concat(body, sha("SHA-256", body));
    }

    private static byte[] length2(int length) {
        return new byte[] {(byte) (length >>> 8), (byte) length};
    }

    /** A record whose checksum is computed anew over its first bytes (to isolate one problem). */
    private static byte[] rechecked(byte[] withoutChecksum) throws Exception {
        return concat(withoutChecksum, sha("SHA-256", withoutChecksum));
    }

    /**
     * The reader of concept 5.2: the problem with a record, in the order checked, or null if it is accepted. A reader
     * accepts only records of its own platform, and only under the file name {@code hex(slot id) + ".hdev"}.
     */
    static String recordProblem(String fileName, byte[] record, int ownPlatform) throws Exception {
        int fixed = 4 + 3 + Slot.ID_LENGTH + 32 + POINT_LENGTH + EK_LENGTH + POINT_LENGTH + CT_LENGTH;
        if (record.length < 7 || !Arrays.equals(Arrays.copyOf(record, 4), MAGIC)) {
            return "magic";
        }
        if (record[4] != 1) {
            return "version";
        }
        if (record[5] != ownPlatform) {
            return "platform";
        }
        if (record[6] != 1 && record[6] != 2) {
            return "accessPolicy";
        }
        if (record.length < fixed + 2) {
            return "length";
        }
        int lengthE = ((record[fixed] & 0xff) << 8) | (record[fixed + 1] & 0xff);
        if (lengthE == 0 || lengthE > MAX_BLOB) {
            return "blobLength";
        }
        int atK = fixed + 2 + lengthE;
        if (record.length < atK + 2) {
            return "length";
        }
        int lengthK = ((record[atK] & 0xff) << 8) | (record[atK + 1] & 0xff);
        if (lengthK == 0 || lengthK > MAX_BLOB) {
            return "blobLength";
        }
        if (record.length != atK + 2 + lengthK + 32) {
            return "length";
        }
        byte[] body = Arrays.copyOf(record, record.length - 32);
        if (!MessageDigest.isEqual(sha("SHA-256", body), Arrays.copyOfRange(record, record.length - 32, record.length))) {
            return "checksum";
        }
        if (!fileName.equals(hex(Arrays.copyOfRange(record, 7, 7 + Slot.ID_LENGTH)) + ".hdev")) {
            return "fileName";
        }
        return null;
    }

    // ------------------------------------------------------------------ check

    private static JsonNode resource() throws Exception {
        try (InputStream in = DeviceVectorsTest.class.getResourceAsStream("/vectors/device-vectors.json")) {
            assertNotNull(in, "src/test/resources/vectors/device-vectors.json");
            return new ObjectMapper().readTree(in);
        }
    }

    @Test
    void everyVectorMatches() throws Exception {
        String target = System.getProperty("hatchlock.writeDeviceVectors");
        if (target != null && !target.isBlank()) {
            Files.writeString(Path.of(target), MAPPER.writeValueAsString(write()) + "\n", UTF_8);
        }
        JsonNode v = resource();
        JsonNode in = v.get("inputs");
        byte[] dE = unhex(in.get("dE"));
        byte[] e = unhex(in.get("e"));
        byte[] slotId = unhex(in.get("slotId"));
        byte[] dataKey = unhex(in.get("dataKey"));

        // the device's keys
        JsonNode se = v.get("secureEnclave");
        byte[] qSe = publicPoint(dE);
        assertEquals(se.get("qSe").asText(), hex(qSe));
        KeyPair mlkem = mlkemKeyPair(unhex(in.get("mlkemSeed")));
        byte[] ekSe = ek(mlkem.getPublic());
        assertEquals(se.get("ekSe").asText(), hex(ekSe));

        // enrollment and unlock: both directions agree
        JsonNode enrollment = v.get("enrollment");
        byte[] qE = publicPoint(e);
        assertEquals(enrollment.get("qE").asText(), hex(qE));
        byte[] ssEc = ecdh(e, qSe);
        assertArrayEquals(ssEc, ecdh(dE, qE), "ECDH from both sides");
        assertEquals(enrollment.get("ssEc").asText(), hex(ssEc));
        byte[][] encapsulated = encapsulate(mlkem.getPublic(), unhex(in.get("m")));
        byte[] ct = encapsulated[0];
        byte[] ssKem = encapsulated[1];
        assertEquals(enrollment.get("ct").asText(), hex(ct));
        assertEquals(enrollment.get("ssKem").asText(), hex(ssKem));
        assertArrayEquals(ssKem, decapsulate(mlkem.getPrivate(), ct), "decapsulation gives the same secret");
        SecretWithEncapsulation bc = new MLKEMGenerator(new ListedRandom(unhex(in.get("m"))))
                .generateEncapsulated(new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, ekSe));
        assertArrayEquals(ct, bc.getEncapsulation(), "a second implementation: the same ciphertext from ek and m");
        assertArrayEquals(ssKem, bc.getSecret(), "and the same secret");
        MLKEMPrivateKeyParameters bcKey = new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, unhex(in.get("mlkemSeed")));
        assertArrayEquals(ekSe, bcKey.getPublicKeyParameters().getEncoded(), "the same ek from the seed");
        assertArrayEquals(ssKem, new MLKEMExtractor(bcKey).extractSecret(ct));

        // implicit rejection: a changed ciphertext decapsulates to SHAKE256(z || ct'), never to ss_kem
        JsonNode rejection = v.get("mlkemRejection");
        byte[] changedCt = ct.clone();
        changedCt[rejection.get("byte").asInt()] ^= (byte) (1 << rejection.get("bit").asInt());
        assertEquals(rejection.get("ct").asText(), hex(changedCt));
        assertEquals(rejection.get("ssKem").asText(), hex(implicitRejection(unhex(in.get("mlkemSeed")), changedCt)));
        assertEquals(rejection.get("ssKem").asText(), hex(decapsulate(mlkem.getPrivate(), changedCt)), "the JDK");
        assertEquals(rejection.get("ssKem").asText(), hex(new MLKEMExtractor(bcKey).extractSecret(changedCt)), "Bouncy Castle");
        assertFalse(Arrays.equals(ssKem, unhex(rejection.get("ssKem"))));

        // the derivation
        byte[] ikm = ikm(ssKem, ssEc, ct, qE, qSe, ekSe);
        assertEquals(v.get("ikm").asText(), hex(ikm));
        assertEquals(v.get("ikmSha512").asText(), hex(sha("SHA-512", ikm)));
        byte[] deviceKey = deviceKey(slotId, ssEc, ssKem, qE, qSe, ct, ekSe);
        assertEquals(v.get("deviceKey").asText(), hex(deviceKey));

        // the vault side, with the production code: params, aad, SK_D, wrap, meta
        JsonNode slot = v.get("slot");
        byte[] params = new SlotParams.Device(in.get("platform").asInt()).encode();
        assertEquals(slot.get("params").asText(), hex(params));
        byte[] aad = Slot.aad(SlotKind.DEVICE, slotId, params);
        assertEquals(slot.get("aad").asText(), new String(aad, US_ASCII));
        byte[] recordKey;
        try (Secret sk = SlotKeys.device(slotId, deviceKey); Secret dk = Secret.wrap(dataKey.clone());
             Secret rk = SqliteVault.recordKeyOf(dk)) {
            assertEquals(slot.get("slotKey").asText(), hex(sk.bytes()));
            byte[] wrapped = RecordCipher.seal(sk, aad, dataKey, unhex(in.get("wrapNonce")));
            assertEquals(slot.get("wrapped").asText(), hex(wrapped));
            assertArrayEquals(dataKey, RecordCipher.open(sk, aad, wrapped));
            recordKey = rk.bytes().clone();
            assertEquals(slot.get("recordKey").asText(), hex(recordKey));
            byte[] metaJson = slot.get("metaJson").asText().getBytes(UTF_8);
            byte[] meta = RecordCipher.seal(rk, Slot.metaAad(slotId), metaJson, unhex(in.get("metaNonce")));
            assertEquals(slot.get("meta").asText(), hex(meta));
            SlotInfo info = SlotInfo.of(new Slot(slotId, SlotKind.DEVICE.code(), params, wrapped, meta), SlotMeta.parse(metaJson));
            assertEquals("biometry", info.protection());
            assertFalse(info.protectionUnknown() || info.modelUnknown() || info.constructionUnknown());
            assertEquals("iPhone", info.model());
            assertEquals("se-hybrid-1", info.construction());
        }

        // the record on the device
        JsonNode binding = v.get("binding");
        byte[] bound = binding(recordKey, slotId);
        assertEquals(binding.get("binding").asText(), hex(bound));
        byte[] otherRk = unhex(binding.get("otherRecordKey"));
        assertEquals(binding.get("otherBinding").asText(), hex(binding(otherRk, slotId)));
        assertNotEquals(hex(bound), binding.get("otherBinding").asText(), "a record bound to another vault does not match");
        JsonNode record = v.get("record");
        byte[] expected = record(in.get("platform").asInt(), record.get("accessPolicy").asInt(), slotId, bound, qSe, ekSe, qE,
                ct, unhex(record.get("blobE")), unhex(record.get("blobK")));
        assertEquals(record.get("record").asText(), hex(expected));
        assertEquals(record.get("checksum").asText(), hex(Arrays.copyOfRange(expected, expected.length - 32, expected.length)));
        assertEquals(hex(slotId) + ".hdev", record.get("fileName").asText());
        assertNull(recordProblem(record.get("fileName").asText(), expected, in.get("platform").asInt()));

        // negative cases
        for (JsonNode point : v.get("pointsInvalid")) {
            assertThrows(IllegalArgumentException.class, () -> decodePoint(unhex(point.get("point"))), point.get("name").asText());
            assertThrows(IllegalArgumentException.class, () -> ecdh(dE, unhex(point.get("point"))), point.get("name").asText());
        }
        for (JsonNode flip : v.get("bitFlips")) {
            byte[][] inputs = {slotId.clone(), qE.clone(), qSe.clone(), ct.clone(), ekSe.clone()};
            int which = Arrays.asList("slotId", "qE", "qSe", "ct", "ekSe").indexOf(flip.get("field").asText());
            inputs[which][flip.get("byte").asInt()] ^= (byte) (1 << flip.get("bit").asInt());
            byte[] changed = deviceKey(inputs[0], ssEc, ssKem, inputs[1], inputs[2], inputs[3], inputs[4]);
            assertEquals(flip.get("deviceKey").asText(), hex(changed), flip.get("field").asText());
            assertFalse(Arrays.equals(deviceKey, changed), flip.get("field").asText());
        }
        for (JsonNode bad : v.get("recordsInvalid")) {
            assertEquals(bad.get("problem").asText(), recordProblem(bad.get("fileName").asText(), unhex(bad.get("record")),
                    in.get("platform").asInt()), bad.get("name").asText());
        }
    }

    // ------------------------------------------------------------------ how the file was written

    static ObjectNode write() throws Exception {
        ObjectNode root = JsonNodeFactory.instance.objectNode();
        root.put("about", "Known-answer vectors of the device slot of the native apps (docs/concepts/device-slot.md"
                + " sections 4.4, 5.1, 5.2, 16; docs/vault-format-7.md 4.4, 4.5). Written by DeviceVectorsTest; schema in"
                + " README.md. All byte strings are lower-case hex.");
        byte[] dE = bytes("Secure Enclave P-256 scalar", 32);
        byte[] e = bytes("ephemeral P-256 scalar", 32);
        byte[] seed = bytes("ML-KEM-768 seed d || z", 64);
        byte[] m = bytes("ML-KEM-768 encapsulation m", 32);
        byte[] slotId = bytes("slot id", 16);
        byte[] dataKey = bytes("data key", 64);
        int platform = SlotParams.Device.IOS;
        ObjectNode in = root.putObject("inputs");
        in.put("dE", hex(dE)).put("mlkemSeed", hex(seed)).put("e", hex(e)).put("m", hex(m)).put("slotId", hex(slotId))
                .put("dataKey", hex(dataKey)).put("platform", platform)
                .put("wrapNonce", hex(bytes("wrap nonce", 32))).put("metaNonce", hex(bytes("meta nonce", 32)));

        byte[] qSe = publicPoint(dE);
        KeyPair mlkem = mlkemKeyPair(seed);
        byte[] ekSe = ek(mlkem.getPublic());
        root.putObject("secureEnclave").put("qSe", hex(qSe)).put("ekSe", hex(ekSe));
        byte[] qE = publicPoint(e);
        byte[] ssEc = ecdh(e, qSe);
        byte[][] encapsulated = encapsulate(mlkem.getPublic(), m);
        root.putObject("enrollment").put("qE", hex(qE)).put("ssEc", hex(ssEc)).put("ct", hex(encapsulated[0]))
                .put("ssKem", hex(encapsulated[1]));
        byte[] rejected = encapsulated[0].clone();
        rejected[0] ^= 1;
        root.putObject("mlkemRejection").put("byte", 0).put("bit", 0).put("ct", hex(rejected))
                .put("ssKem", hex(implicitRejection(seed, rejected)));
        byte[] ikm = ikm(encapsulated[1], ssEc, encapsulated[0], qE, qSe, ekSe);
        byte[] deviceKey = deviceKey(slotId, ssEc, encapsulated[1], qE, qSe, encapsulated[0], ekSe);
        root.put("ikm", hex(ikm)).put("ikmSha512", hex(sha("SHA-512", ikm))).put("deviceKey", hex(deviceKey));

        byte[] params = new SlotParams.Device(platform).encode();
        byte[] aad = Slot.aad(SlotKind.DEVICE, slotId, params);
        String metaJson = "{\"label\":\"iPhone, 14 Dec 2026\",\"created\":\"2026-12-14T09:00:00Z\",\"protection\":\"biometry\","
                + "\"model\":\"iPhone\",\"construction\":\"se-hybrid-1\"}";
        byte[] recordKey;
        try (Secret sk = SlotKeys.device(slotId, deviceKey); Secret dk = Secret.wrap(dataKey.clone());
             Secret rk = SqliteVault.recordKeyOf(dk)) {
            recordKey = rk.bytes().clone();
            root.putObject("slot").put("params", hex(params)).put("aad", new String(aad, US_ASCII))
                    .put("slotKey", hex(sk.bytes()))
                    .put("wrapped", hex(RecordCipher.seal(sk, aad, dataKey, HEX.parseHex(in.get("wrapNonce").asText()))))
                    .put("recordKey", hex(recordKey)).put("metaJson", metaJson)
                    .put("metaAad", new String(Slot.metaAad(slotId), US_ASCII))
                    .put("meta", hex(RecordCipher.seal(rk, Slot.metaAad(slotId), metaJson.getBytes(UTF_8),
                            HEX.parseHex(in.get("metaNonce").asText()))));
        }
        byte[] bound = binding(recordKey, slotId);
        byte[] otherRk = bytes("record key of another vault", 64);
        root.putObject("binding").put("label", new String(BINDING_LABEL, US_ASCII).replace("\0", "\\0"))
                .put("binding", hex(bound)).put("otherRecordKey", hex(otherRk)).put("otherBinding", hex(binding(otherRk, slotId)));

        byte[] blobE = bytes("placeholder blob E", 300);
        byte[] blobK = bytes("placeholder blob K", 500);
        byte[] record = record(platform, 1, slotId, bound, qSe, ekSe, qE, encapsulated[0], blobE, blobK);
        String fileName = hex(slotId) + ".hdev";
        root.putObject("record").put("fileName", fileName).put("accessPolicy", 1).put("blobE", hex(blobE))
                .put("blobK", hex(blobK)).put("checksum", hex(Arrays.copyOfRange(record, record.length - 32, record.length)))
                .put("record", hex(record));

        ArrayNode points = root.putArray("pointsInvalid");
        byte[] offCurve = qSe.clone();
        offCurve[64] ^= 1;
        byte[] compressed = concat(new byte[] {(byte) (2 + (qSe[64] & 1))}, Arrays.copyOfRange(qSe, 1, 33));
        byte[] xTooLarge = qSe.clone();
        Arrays.fill(xTooLarge, 1, 33, (byte) 0xff);
        points.addObject().put("name", "not on the curve (last bit of y changed)").put("point", hex(offCurve));
        points.addObject().put("name", "the point at infinity (one zero byte)").put("point", "00");
        points.addObject().put("name", "the point at infinity as 65 zero bytes").put("point", hex(new byte[65]));
        points.addObject().put("name", "compressed").put("point", hex(compressed));
        points.addObject().put("name", "x not below p").put("point", hex(xTooLarge));
        points.addObject().put("name", "64 bytes").put("point", hex(Arrays.copyOf(qSe, 64)));
        points.addObject().put("name", "66 bytes").put("point", hex(Arrays.copyOf(qSe, 66)));

        ArrayNode flips = root.putArray("bitFlips");
        String[] fields = {"slotId", "qE", "qSe", "ct", "ekSe"};
        for (int i = 0; i < fields.length; i++) {
            byte[][] inputs = {slotId.clone(), qE.clone(), qSe.clone(), encapsulated[0].clone(), ekSe.clone()};
            int at = i == 1 || i == 2 ? 1 : 0; // a coordinate byte, not the 04 of a point
            inputs[i][at] ^= 1;
            flips.addObject().put("field", fields[i]).put("byte", at).put("bit", 0).put("deviceKey",
                    hex(deviceKey(inputs[0], ssEc, encapsulated[1], inputs[1], inputs[2], inputs[3], inputs[4])));
        }

        ArrayNode bad = root.putArray("recordsInvalid");
        byte[] body = Arrays.copyOf(record, record.length - 32);
        byte[] magic = body.clone();
        magic[0] = 'X';
        byte[] version = body.clone();
        version[4] = 2;
        byte[] otherPlatform = body.clone();
        otherPlatform[5] = SlotParams.Device.MACOS;
        byte[] policy = body.clone();
        policy[6] = 3;
        byte[] longBlob = record(platform, 1, slotId, bound, qSe, ekSe, qE, encapsulated[0], bytes("long blob", MAX_BLOB + 1), blobK);
        byte[] checksum = record.clone();
        checksum[checksum.length - 1] ^= 1;
        bad.addObject().put("name", "wrong magic").put("fileName", fileName).put("record", hex(rechecked(magic))).put("problem", "magic");
        bad.addObject().put("name", "version 2").put("fileName", fileName).put("record", hex(rechecked(version))).put("problem", "version");
        bad.addObject().put("name", "a macOS record read on iOS").put("fileName", fileName).put("record", hex(rechecked(otherPlatform)))
                .put("problem", "platform");
        bad.addObject().put("name", "access policy 3").put("fileName", fileName).put("record", hex(rechecked(policy)))
                .put("problem", "accessPolicy");
        bad.addObject().put("name", "one byte too many").put("fileName", fileName)
                .put("record", hex(rechecked(concat(body, new byte[] {0})))).put("problem", "length");
        bad.addObject().put("name", "one byte too few").put("fileName", fileName)
                .put("record", hex(rechecked(Arrays.copyOf(body, body.length - 1)))).put("problem", "length");
        bad.addObject().put("name", "blob E longer than 4096 bytes").put("fileName", fileName).put("record", hex(longBlob))
                .put("problem", "blobLength");
        bad.addObject().put("name", "wrong checksum").put("fileName", fileName).put("record", hex(checksum)).put("problem", "checksum");
        bad.addObject().put("name", "file name of another slot").put("fileName", hex(bytes("another slot id", 16)) + ".hdev")
                .put("record", hex(record)).put("problem", "fileName");
        return root;
    }
}
