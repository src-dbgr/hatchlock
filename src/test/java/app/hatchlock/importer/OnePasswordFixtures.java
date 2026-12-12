package app.hatchlock.importer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * 1PUX files built in the test around the hand-written {@code onepassword/export.data} (fake data only, in the shape
 * of 1Password's documentation of the format and the open-source importers of Bitwarden and KeePassXC): a ZIP
 * archive with {@code export.attributes}, {@code export.data} and the attachments under {@code files/}.
 */
final class OnePasswordFixtures {

    static final byte[] ATTRIBUTES = "{\"version\":3,\"description\":\"1Password Unencrypted Export\",\"createdAt\":1700000000}"
            .getBytes(UTF_8);
    static final byte[] RECOVERY_CODES = "fake-code-1\nfake-code-2\n".getBytes(UTF_8);
    static final byte[] CONTRACT = "%PDF-fake-13".getBytes(UTF_8);

    private OnePasswordFixtures() {
    }

    static byte[] json() throws IOException {
        try (InputStream in = OnePasswordFixtures.class.getResourceAsStream("/onepassword/export.data")) {
            return in.readAllBytes();
        }
    }

    /** The files of the export as 1Password writes them: two or three underscores between id and name. */
    static Map<String, byte[]> files(byte[] data) {
        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put(OnePasswordExport.ATTRIBUTES, ATTRIBUTES);
        files.put(OnePasswordExport.DATA, data);
        files.put("files/", new byte[0]);
        files.put("files/docrecovery01__recovery-codes.txt", RECOVERY_CODES);
        files.put("files/doccontract01___contract.pdf", CONTRACT);
        files.put("files/avatar-personal.png", new byte[] {(byte) 0x89, 'P', 'N', 'G'});
        return files;
    }

    static byte[] export() throws IOException {
        return zip(files(json()));
    }

    /** A ZIP archive written by java.util.zip, every file deflated. */
    static byte[] zip(Map<String, byte[]> files) throws IOException {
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

    /** The JSON of one account with one vault "Test" holding {@code items} (JSON objects). */
    static byte[] oneVault(String... items) {
        return ("{\"accounts\":[{\"attrs\":{\"name\":\"Test\"},\"vaults\":[{\"attrs\":{\"name\":\"Test\"},\"items\":["
                + String.join(",", items) + "]}]}]}").getBytes(UTF_8);
    }
}
