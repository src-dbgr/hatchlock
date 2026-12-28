package app.hatchlock.importer;

import org.bouncycastle.crypto.engines.Salsa20Engine;
import org.bouncycastle.crypto.engines.TwofishEngine;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.paddings.PKCS7Padding;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPOutputStream;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * KeePass databases in the KDBX 4 format, written in the test by a writer of its own, apart from the reader: the JCE
 * for SHA-256, SHA-512, HMAC-SHA-256, AES-256-CBC, ChaCha20 and AES-ECB (AES-KDF), Bouncy Castle only for what the
 * JCE lacks (Argon2 directly, without {@code ForeignKdf}, Twofish and Salsa20), {@link GZIPOutputStream} for the
 * compression. Follows KeePass's description of KDBX 4 and 4.1 (keepass.info, "KDBX 4") and KeePassXC's
 * {@code Kdbx4Writer}. Only test values, no real data.
 * <p>
 * In the XML, the text of every {@code <Value Protected="True">} is written in clear and encrypted here with the
 * inner stream, in document order, as KeePass does.
 */
final class KdbxFixtures {

    static final String AES = "31c1f2e6bf714350be5805216afc5aff";
    static final String CHACHA20 = "d6038a2b8b6f4cb5a524339a31dbb59a";
    static final String TWOFISH = "ad68f29f576f4bb9a36ad47af965346c";
    static final String ARGON2D = "ef636ddf8c29444b91f7a9a403e30a0c";
    static final String ARGON2ID = "9e298b1956db4773b23dfc3ec6f0a1e6";
    static final String AES_KDF = "c9d9f39a628a4460bf740d08c18a4fea";

    private static final Pattern PROTECTED = Pattern.compile("(<Value Protected=\"True\">)(.*?)(</Value>)", Pattern.DOTALL);

    private static final java.util.concurrent.atomic.AtomicInteger ENTRY_IDS = new java.util.concurrent.atomic.AtomicInteger(1000);

    private KdbxFixtures() {
    }

    /** A database to write: every choice of the format, with small KDF parameters by default. */
    static final class Builder {
        String cipher = AES;
        String kdf = ARGON2D;
        boolean gzip = true;
        int innerStream = 3; // ChaCha20; 2: Salsa20
        int minor = 1;
        int major = 4;
        long memory = 1L << 20;
        long passes = 2;
        long parallelism = 2;
        long version = 0x13;
        long rounds = 1000;
        String password = "test-password";
        byte[] keyFile;
        String xml = KdbxFixtures.xml("", "");
        List<byte[]> binaries = new ArrayList<>();
        int blockSize = 1024 * 1024;
        /** extra items of the KDF parameters (written after the usual ones; may replace them) */
        Map<String, Object> kdfExtra = new LinkedHashMap<>();
        /** changes the plaintext payload (inner header and XML) before it is compressed and encrypted */
        UnaryOperator<byte[]> payloadHook = UnaryOperator.identity();
        /** compresses the payload in another way than one GZip member (null: one member, as KeePass writes it) */
        UnaryOperator<byte[]> compressor;
        /** extra raw header fields: id → data, written before the end field */
        Map<Integer, byte[]> extraFields = new LinkedHashMap<>();
        long seed = 1;
        /** a binary of this many zero bytes first in the inner header, streamed through GZip (a bomb) */
        long bomb;
        /** no KDF in the writer (a zero key): for files refused or cancelled before the header HMAC */
        boolean skipTransform;
        /** AES only: the payload padded with zero bytes instead of PKCS#7 (bad padding behind valid MACs) */
        boolean badPadding;

        Builder cipher(String uuid) {
            cipher = uuid;
            return this;
        }

        Builder kdf(String uuid) {
            kdf = uuid;
            return this;
        }

        Builder gzip(boolean on) {
            gzip = on;
            return this;
        }

        Builder innerStream(int id) {
            innerStream = id;
            return this;
        }

        Builder password(String value) {
            password = value;
            return this;
        }

        Builder keyFile(byte[] value) {
            keyFile = value;
            return this;
        }

        Builder xml(String value) {
            xml = value;
            return this;
        }

        Builder binary(byte[] content) {
            binaries.add(content);
            return this;
        }

        Builder blockSize(int size) {
            blockSize = size;
            return this;
        }

        Builder argon2(long memoryBytes, long iterations, long lanes) {
            memory = memoryBytes;
            passes = iterations;
            parallelism = lanes;
            return this;
        }

        byte[] build() {
            try {
                return write(this);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }

    static Builder builder() {
        return new Builder();
    }

    // ------------------------------------------------------------------ XML helpers

    /** A KeePass XML document: {@code meta} inside Meta, {@code root} inside the root group. */
    static String xml(String meta, String root) {
        return "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile>\n<Meta>\n"
                + "<Generator>KdbxFixtures</Generator>\n<DatabaseName>Test</DatabaseName>\n"
                + "<MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectPassword>True</ProtectPassword>"
                + "</MemoryProtection>\n" + meta + "</Meta>\n<Root>\n<Group>\n<UUID>" + uuid(1)
                + "</UUID>\n<Name>Root</Name>\n<IconID>48</IconID>\n" + root
                + "</Group>\n<DeletedObjects/>\n</Root>\n</KeePassFile>\n";
    }

    /** A group with {@code content}. */
    static String group(int id, String name, String content) {
        return "<Group>\n<UUID>" + uuid(id) + "</UUID>\n<Name>" + name + "</Name>\n<Notes>group notes</Notes>\n"
                + "<IconID>48</IconID>\n" + content + "</Group>\n";
    }

    /** An entry: strings as key, value pairs; a key starting with "*" is protected. */
    static String entry(String extra, String... strings) {
        StringBuilder out = new StringBuilder("<Entry>\n<UUID>" + uuid(ENTRY_IDS.incrementAndGet())
                + "</UUID>\n<IconID>0</IconID>\n<ForegroundColor/>\n<BackgroundColor/>\n<OverrideURL/>\n<Tags/>\n"
                + "<Times><LastModificationTime>" + time(1_700_000_000L) + "</LastModificationTime>"
                + "<Expires>False</Expires></Times>\n");
        for (int i = 0; i < strings.length; i += 2) {
            out.append(string(strings[i], strings[i + 1]));
        }
        out.append("<AutoType><Enabled>True</Enabled><DataTransferObfuscation>0</DataTransferObfuscation></AutoType>\n");
        out.append(extra);
        return out.append("</Entry>\n").toString();
    }

    static String string(String key, String value) {
        boolean secret = key.startsWith("*");
        return "<String><Key>" + (secret ? key.substring(1) : key) + "</Key><Value" + (secret ? " Protected=\"True\">"
                : ">") + value + "</Value></String>\n";
    }

    /** The KDBX 4 time: Base64 of the seconds since 0001-01-01 as a little-endian int64. */
    static String time(long unixSeconds) {
        return Base64.getEncoder().encodeToString(le64(unixSeconds + 62_135_596_800L));
    }

    static String uuid(int id) {
        byte[] bytes = new byte[16];
        ByteBuffer.wrap(bytes).putInt(12, id);
        return Base64.getEncoder().encodeToString(bytes);
    }

    // ------------------------------------------------------------------ keys (the independent computation)

    /** The composite key: SHA-256(SHA-256(password) ‖ key-file key). */
    static byte[] compositeKey(String password, byte[] keyFileKey) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        if (password != null && !password.isEmpty()) {
            sha.update(MessageDigest.getInstance("SHA-256").digest(password.getBytes(UTF_8)));
        }
        if (keyFileKey != null) {
            sha.update(keyFileKey);
        }
        return sha.digest();
    }

    /** The key of a key file as KeePass reads it (test files: 32 bytes, 64 hex, XML 2.0, or hashed). */
    static byte[] keyFileKey(byte[] file) throws Exception {
        String text = new String(file, UTF_8);
        if (text.startsWith("<?xml")) {
            Matcher data = Pattern.compile("<Data[^>]*>([^<]*)</Data>").matcher(text);
            if (!data.find()) {
                throw new IllegalArgumentException("no data");
            }
            String value = data.group(1).replaceAll("\\s", "");
            return text.contains("<Version>1.0") ? Base64.getDecoder().decode(value) : HexFormat.of().parseHex(value);
        }
        if (file.length == 32) {
            return file.clone();
        }
        if (file.length == 64 && text.matches("[0-9a-fA-F]{64}")) {
            return HexFormat.of().parseHex(text);
        }
        return MessageDigest.getInstance("SHA-256").digest(file);
    }

    /** An XML key file of version 2.0 as KeePass 2.47+ and KeePassXC write it. */
    static byte[] xmlKeyFile(byte[] key) throws Exception {
        String hex = HexFormat.of().withUpperCase().formatHex(key);
        String hash = HexFormat.of().withUpperCase().formatHex(MessageDigest.getInstance("SHA-256").digest(key), 0, 4);
        return ("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<KeyFile>\n\t<Meta>\n\t\t<Version>2.0</Version>\n\t</Meta>\n"
                + "\t<Key>\n\t\t<Data Hash=\"" + hash + "\">\n\t\t\t" + hex.substring(0, 32) + "\n\t\t\t" + hex.substring(32)
                + "\n\t\t</Data>\n\t</Key>\n</KeyFile>\n").getBytes(UTF_8);
    }

    /** An XML key file of version 1.0 (KeePass 2.x before 2.47). */
    static byte[] xmlKeyFileV1(byte[] key) {
        return ("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<KeyFile>\n\t<Meta>\n\t\t<Version>1.00</Version>\n\t</Meta>\n"
                + "\t<Key>\n\t\t<Data>" + Base64.getEncoder().encodeToString(key) + "</Data>\n\t</Key>\n</KeyFile>\n")
                .getBytes(UTF_8);
    }

    /** T: the KDF of the composite key, computed here (Argon2 directly on Bouncy Castle, AES-KDF on the JCE). */
    static byte[] transform(Builder b, byte[] composite, byte[] salt) throws Exception {
        if (b.kdf.equals(AES_KDF)) {
            Cipher aes = Cipher.getInstance("AES/ECB/NoPadding");
            aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(salt, "AES"));
            byte[] block = composite.clone();
            for (long i = 0; i < b.rounds; i++) {
                block = aes.doFinal(block);
            }
            return MessageDigest.getInstance("SHA-256").digest(block);
        }
        Argon2Parameters parameters = new Argon2Parameters.Builder(b.kdf.equals(ARGON2D) ? Argon2Parameters.ARGON2_d
                : Argon2Parameters.ARGON2_id)
                .withVersion((int) b.version).withSalt(salt).withMemoryAsKB((int) (b.memory / 1024))
                .withIterations((int) b.passes).withParallelism((int) b.parallelism).build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(parameters);
        byte[] out = new byte[32];
        generator.generateBytes(composite, out);
        return out;
    }

    // ------------------------------------------------------------------ the writer

    private static byte[] write(Builder b) throws Exception {
        byte[] masterSeed = derived(b.seed, "master seed", 32);
        byte[] iv = derived(b.seed, "iv", b.cipher.equals(CHACHA20) ? 12 : 16);
        byte[] salt = derived(b.seed, "kdf salt", 32);
        byte[] innerKey = derived(b.seed, "inner key", 64);

        ByteArrayOutputStream header = new ByteArrayOutputStream();
        header.write(new byte[]{0x03, (byte) 0xD9, (byte) 0xA2, (byte) 0x9A, 0x67, (byte) 0xFB, 0x4B, (byte) 0xB5});
        header.write(le16(b.minor));
        header.write(le16(b.major));
        field(header, 2, HexFormat.of().parseHex(b.cipher));
        field(header, 3, le32(b.gzip ? 1 : 0));
        field(header, 4, masterSeed);
        field(header, 7, iv);
        Map<String, Object> kdf = new LinkedHashMap<>();
        kdf.put("$UUID", HexFormat.of().parseHex(b.kdf));
        if (b.kdf.equals(AES_KDF)) {
            kdf.put("R", b.rounds);
            kdf.put("S", salt);
        } else {
            kdf.put("S", salt);
            kdf.put("P", (int) b.parallelism);
            kdf.put("M", b.memory);
            kdf.put("I", b.passes);
            kdf.put("V", (int) b.version);
        }
        kdf.putAll(b.kdfExtra);
        field(header, 11, dictionary(kdf));
        for (Map.Entry<Integer, byte[]> extra : b.extraFields.entrySet()) {
            field(header, extra.getKey(), extra.getValue());
        }
        field(header, 0, new byte[]{'\r', '\n', '\r', '\n'});
        byte[] head = header.toByteArray();

        byte[] composite = compositeKey(b.password, b.keyFile == null ? null : keyFileKey(b.keyFile));
        byte[] t = b.skipTransform ? new byte[32] : transform(b, composite, salt);
        byte[] encryptionKey = MessageDigest.getInstance("SHA-256").digest(concat(masterSeed, t));
        byte[] macKey = MessageDigest.getInstance("SHA-512").digest(concat(masterSeed, t, new byte[]{1}));

        // payload: inner header, then the XML with its protected values encrypted
        ByteArrayOutputStream plain = new ByteArrayOutputStream();
        field(plain, 1, le32(b.innerStream));
        field(plain, 2, b.innerStream == 2 ? java.util.Arrays.copyOf(innerKey, 32) : innerKey);
        for (byte[] binary : b.binaries) {
            field(plain, 3, concat(new byte[]{1}, binary));
        }
        field(plain, 0, new byte[0]);
        plain.write(protect(b.xml, b.innerStream, b.innerStream == 2 ? java.util.Arrays.copyOf(innerKey, 32) : innerKey));
        byte[] payload = b.payloadHook.apply(plain.toByteArray());
        if (b.gzip && b.compressor != null) {
            payload = b.compressor.apply(payload);
        } else if (b.gzip) {
            ByteArrayOutputStream zipped = new ByteArrayOutputStream();
            try (GZIPOutputStream gzip = new GZIPOutputStream(zipped, 1 << 16)) {
                if (b.bomb > 0) {
                    gzip.write(payload, 0, 5 + 4 + 5 + innerKey.length); // stream id and key fields
                    gzip.write(3);
                    gzip.write(le32((int) Math.min(Integer.MAX_VALUE, b.bomb + 1)));
                    gzip.write(1);
                    byte[] zeros = new byte[1 << 20];
                    for (long left = b.bomb; left > 0; left -= zeros.length) {
                        gzip.write(zeros, 0, (int) Math.min(left, zeros.length));
                    }
                    gzip.write(payload, 5 + 4 + 5 + innerKey.length, payload.length - 5 - 4 - 5 - innerKey.length);
                } else {
                    gzip.write(payload);
                }
            }
            payload = zipped.toByteArray();
        }
        byte[] ciphertext = b.badPadding ? aesCbc(encryptionKey, iv, padded(payload, 0))
                : encrypt(b.cipher, encryptionKey, iv, payload);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(head);
        out.write(MessageDigest.getInstance("SHA-256").digest(head));
        out.write(hmac(blockKey(macKey, -1L), head));
        int index = 0;
        for (int at = 0; ; index++) {
            int size = Math.min(b.blockSize, ciphertext.length - at);
            byte[] data = java.util.Arrays.copyOfRange(ciphertext, at, at + size);
            out.write(hmac(blockKey(macKey, index), concat(le64(index), le32(size), data)));
            out.write(le32(size));
            out.write(data);
            at += size;
            if (size == 0) {
                break;
            }
        }
        return out.toByteArray();
    }

    /** AES-256-CBC of whole blocks: the caller pads, so that a test can also pad wrongly. */
    private static byte[] aesCbc(byte[] key, byte[] iv, byte[] blocks) throws Exception {
        Cipher aes = Cipher.getInstance("AES/CBC/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return aes.doFinal(blocks);
    }

    /** The data filled up to the next whole block (always at least one byte) with the given byte. */
    private static byte[] padded(byte[] data, int fill) {
        byte[] out = java.util.Arrays.copyOf(data, (data.length / 16 + 1) * 16);
        java.util.Arrays.fill(out, data.length, out.length, (byte) fill);
        return out;
    }

    private static byte[] encrypt(String cipher, byte[] key, byte[] iv, byte[] data) throws Exception {
        switch (cipher) {
            case AES -> {
                return aesCbc(key, iv, padded(data, 16 - data.length % 16)); // PKCS#7: the pad's length in each byte
            }
            case CHACHA20 -> {
                Cipher chacha = Cipher.getInstance("ChaCha20");
                chacha.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new ChaCha20ParameterSpec(iv, 0));
                return chacha.doFinal(data);
            }
            case TWOFISH -> {
                PaddedBufferedBlockCipher twofish = new PaddedBufferedBlockCipher(
                        CBCBlockCipher.newInstance(new TwofishEngine()), new PKCS7Padding());
                twofish.init(true, new ParametersWithIV(new KeyParameter(key), iv));
                byte[] out = new byte[twofish.getOutputSize(data.length)];
                int n = twofish.processBytes(data, 0, data.length, out, 0);
                n += twofish.doFinal(out, n);
                return java.util.Arrays.copyOf(out, n);
            }
            default -> {
                return data.clone(); // an unknown cipher: never decrypted
            }
        }
    }

    /** The protected values of the XML encrypted with the inner stream, in document order. */
    static byte[] protect(String xml, int stream, byte[] innerKey) throws Exception {
        Cipher chacha = null;
        Salsa20Engine salsa = null;
        if (stream == 3) {
            byte[] hash = MessageDigest.getInstance("SHA-512").digest(innerKey);
            chacha = Cipher.getInstance("ChaCha20");
            chacha.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(java.util.Arrays.copyOf(hash, 32), "ChaCha20"),
                    new ChaCha20ParameterSpec(java.util.Arrays.copyOfRange(hash, 32, 44), 0));
        } else {
            salsa = new Salsa20Engine();
            salsa.init(true, new ParametersWithIV(new KeyParameter(MessageDigest.getInstance("SHA-256").digest(innerKey)),
                    new byte[]{(byte) 0xE8, 0x30, 0x09, 0x4B, (byte) 0x97, 0x20, 0x5D, 0x2A}));
        }
        Matcher matcher = PROTECTED.matcher(xml);
        StringBuilder out = new StringBuilder();
        while (matcher.find()) {
            byte[] value = unescape(matcher.group(2)).getBytes(UTF_8);
            byte[] encrypted;
            if (chacha != null) {
                encrypted = value.length == 0 ? new byte[0] : chacha.update(value);
            } else {
                encrypted = new byte[value.length];
                salsa.processBytes(value, 0, value.length, encrypted, 0);
            }
            matcher.appendReplacement(out, Matcher.quoteReplacement(matcher.group(1)
                    + Base64.getEncoder().encodeToString(encrypted) + matcher.group(3)));
        }
        matcher.appendTail(out);
        return out.toString().getBytes(UTF_8);
    }

    private static String unescape(String text) {
        return text.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&amp;", "&");
    }

    static byte[] blockKey(byte[] macKey, long index) throws Exception {
        return MessageDigest.getInstance("SHA-512").digest(concat(le64(index), macKey));
    }

    static byte[] hmac(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }

    static byte[] dictionary(Map<String, Object> items) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(le16(0x0100));
        for (Map.Entry<String, Object> item : items.entrySet()) {
            byte[] key = item.getKey().getBytes(UTF_8);
            Object value = item.getValue();
            byte type;
            byte[] data;
            switch (value) {
                case Integer i -> {
                    type = 0x04;
                    data = le32(i);
                }
                case Long l -> {
                    type = 0x05;
                    data = le64(l);
                }
                case Boolean bool -> {
                    type = 0x08;
                    data = new byte[]{(byte) (bool ? 1 : 0)};
                }
                case String s -> {
                    type = 0x18;
                    data = s.getBytes(UTF_8);
                }
                case byte[] bytes -> {
                    type = 0x42;
                    data = bytes;
                }
                default -> throw new IllegalArgumentException("type");
            }
            out.write(type);
            out.write(le32(key.length));
            out.write(key);
            out.write(le32(data.length));
            out.write(data);
        }
        out.write(0);
        return out.toByteArray();
    }

    static void field(ByteArrayOutputStream out, int id, byte[] data) throws Exception {
        out.write(id);
        out.write(le32(data.length));
        out.write(data);
    }

    static byte[] le16(int value) {
        return new byte[]{(byte) value, (byte) (value >>> 8)};
    }

    static byte[] le32(int value) {
        return ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array();
    }

    static byte[] le64(long value) {
        return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array();
    }

    static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    /** A value that a real writer draws at random, here fixed by the seed and its name: the same file every time. */
    private static byte[] derived(long seed, String name, int n) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-512").digest(concat(le64(seed), name.getBytes(UTF_8)));
        return java.util.Arrays.copyOf(hash, n);
    }
}
