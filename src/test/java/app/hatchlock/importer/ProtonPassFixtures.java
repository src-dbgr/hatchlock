package app.hatchlock.importer;

import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.CompressionAlgorithmTags;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.S2K;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.openpgp.PGPCompressedDataGenerator;
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator;
import org.bouncycastle.openpgp.PGPLiteralData;
import org.bouncycastle.openpgp.PGPLiteralDataGenerator;
import org.bouncycastle.openpgp.operator.bc.BcPBEKeyEncryptionMethodGenerator;
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder;
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Proton Pass export files built in the test, around the hand-written {@code protonpass/data.json} (no real data):
 * ZIP archives as Proton Pass writes them (client-zip: stored, sizes in a data descriptor after the data) or
 * deflated, and OpenPGP messages written by Bouncy Castle's OpenPGP library (bcpg, a test dependency only), an
 * implementation independent of the app's own reader, in the shape of OpenPGP.js's output and in variants.
 */
final class ProtonPassFixtures {

    static final char[] PASSPHRASE = "test export passphrase".toCharArray();

    private ProtonPassFixtures() {
    }

    static byte[] json() throws IOException {
        try (InputStream in = ProtonPassFixtures.class.getResourceAsStream("/protonpass/data.json")) {
            return in.readAllBytes();
        }
    }

    /** A ZIP archive as client-zip writes it: every file stored, flags 0x0808, CRC and sizes in a data descriptor. */
    static byte[] clientZip(Map<String, byte[]> files) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream central = new ByteArrayOutputStream();
        int count = 0;
        for (Map.Entry<String, byte[]> file : files.entrySet()) {
            byte[] name = file.getKey().getBytes(java.nio.charset.StandardCharsets.UTF_8);
            byte[] data = file.getValue();
            CRC32 crc = new CRC32();
            crc.update(data);
            int offset = out.size();
            u32(out, 0x04034b50);
            u16(out, 20);
            u16(out, 0x0808);
            u16(out, 0); // stored
            u16(out, 0);
            u16(out, 0x21);
            u32(out, 0);
            u32(out, 0);
            u32(out, 0);
            u16(out, name.length);
            u16(out, 0);
            out.writeBytes(name);
            out.writeBytes(data);
            u32(out, 0x08074b50);
            u32(out, (int) crc.getValue());
            u32(out, data.length);
            u32(out, data.length);

            u32(central, 0x02014b50);
            u16(central, 0x0314);
            u16(central, 20);
            u16(central, 0x0808);
            u16(central, 0);
            u16(central, 0);
            u16(central, 0x21);
            u32(central, (int) crc.getValue());
            u32(central, data.length);
            u32(central, data.length);
            u16(central, name.length);
            u16(central, 0);
            u16(central, 0);
            u16(central, 0);
            u16(central, 0);
            u32(central, 0);
            u32(central, offset);
            central.writeBytes(name);
            count++;
        }
        int directory = out.size();
        out.writeBytes(central.toByteArray());
        u32(out, 0x06054b50);
        u16(out, 0);
        u16(out, 0);
        u16(out, count);
        u16(out, count);
        u32(out, central.size());
        u32(out, directory);
        u16(out, 0);
        return out.toByteArray();
    }

    /** A ZIP archive written by java.util.zip, every file deflated (as an older Proton Pass and other tools write). */
    static byte[] deflatedZip(Map<String, byte[]> files) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(out)) {
            for (Map.Entry<String, byte[]> file : files.entrySet()) {
                zip.putNextEntry(new ZipEntry(file.getKey()));
                zip.write(file.getValue());
                zip.closeEntry();
            }
        }
        return out.toByteArray();
    }

    static Map<String, byte[]> files(String name, byte[] data) {
        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put("Proton Pass/", new byte[0]);
        files.put(name, data);
        return files;
    }

    /** How a test message is written. */
    record Pgp(boolean armored, boolean sessionKeyPacket, boolean aead, int aeadAlgorithm, boolean compressed,
               boolean argon2) {
        /** As OpenPGP.js writes Proton's export: armored, SKESK v4 with an encrypted session key, SEIPD v1. */
        static Pgp proton() {
            return new Pgp(true, true, false, 0, false, false);
        }
    }

    static byte[] encrypt(byte[] plain, char[] passphrase, Pgp how) throws Exception {
        SecureRandom random = new SecureRandom();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        OutputStream target = how.armored() ? new ArmoredOutputStream(out) : out;
        BcPGPDataEncryptorBuilder builder = new BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256)
                .setWithIntegrityPacket(true).setSecureRandom(random);
        if (how.aead()) {
            builder.setWithAEAD(how.aeadAlgorithm(), 6); // chunks of 4 KiB: several chunks per test file
            builder.setUseV6AEAD();
        }
        PGPEncryptedDataGenerator generator = new PGPEncryptedDataGenerator(builder);
        generator.setForceSessionKey(how.sessionKeyPacket());
        generator.addMethod(how.argon2()
                ? new BcPBEKeyEncryptionMethodGenerator(passphrase, new S2K.Argon2Params(2, 1, 14, random))
                .setSecureRandom(random)
                : new BcPBEKeyEncryptionMethodGenerator(passphrase,
                new BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA256), 0xff).setSecureRandom(random));
        OutputStream encrypted = generator.open(target, new byte[1 << 12]); // partial lengths, as streamed
        PGPCompressedDataGenerator compressor = new PGPCompressedDataGenerator(how.compressed()
                ? CompressionAlgorithmTags.ZLIB : CompressionAlgorithmTags.UNCOMPRESSED);
        OutputStream inner = how.compressed() ? compressor.open(encrypted) : encrypted;
        PGPLiteralDataGenerator literal = new PGPLiteralDataGenerator();
        try (OutputStream data = literal.open(inner, PGPLiteralData.BINARY, "", new Date(), new byte[1 << 10])) {
            data.write(plain);
        }
        compressor.close();
        encrypted.close();
        generator.close();
        if (how.armored()) {
            target.close();
        }
        return out.toByteArray();
    }

    static int aeadOcb() {
        return AEADAlgorithmTags.OCB;
    }

    private static void u16(ByteArrayOutputStream out, int value) {
        out.write(value & 0xff);
        out.write(value >>> 8 & 0xff);
    }

    private static void u32(ByteArrayOutputStream out, int value) {
        u16(out, value & 0xffff);
        u16(out, value >>> 16 & 0xffff);
    }
}
