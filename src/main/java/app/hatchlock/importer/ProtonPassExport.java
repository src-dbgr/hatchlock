package app.hatchlock.importer;

import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.vault.HeapCheck;

import java.util.Arrays;
import java.util.List;

/**
 * The files of a Proton Pass export, following Proton's open-source clients (ProtonMail/WebClients, GPL-3.0:
 * {@code packages/pass/lib/export/archive.ts}, {@code lib/crypto/utils/export.ts} and the importer
 * {@code lib/import/providers/protonpass}):
 * <ul>
 *   <li>the ZIP export: a ZIP archive with {@code Proton Pass/data.json} ({@link ProtonPassJson}) and, if chosen,
 *       the attachments under {@code Proton Pass/files/} (not imported);</li>
 *   <li>the encrypted export ("PGP-encrypted JSON"): the same archive with {@code Proton Pass/data.pgp} instead, the
 *       JSON as an OpenPGP message encrypted with the export passphrase ({@link OpenPgpSymmetric});</li>
 *   <li>older versions wrote the OpenPGP message as a file of its own ({@code .pgp}), holding the JSON or the ZIP
 *       archive.</li>
 * </ul>
 * The extracted JSON is passed on to {@link ProtonPassJson}. Every buffer holding plaintext is wiped.
 */
public final class ProtonPassExport {

    static final String DATA_JSON = "Proton Pass/data.json";
    static final String DATA_PGP = "Proton Pass/data.pgp";
    /** Largest OpenPGP message read: the JSON limit as armored base64 with room for its packets. */
    static final int MAX_MESSAGE_BYTES = ProtonPassJson.MAX_JSON_BYTES / 3 * 4 + 1024 * 1024;
    /** Largest decrypted content: the JSON, or (an older export) a ZIP archive holding it. */
    static final int MAX_PLAINTEXT_BYTES = ProtonPassJson.MAX_JSON_BYTES;

    private ProtonPassExport() {
    }

    /** Whether the file is a ZIP archive (of whatever content: {@link #json} says whether it is an export). */
    static boolean isZip(byte[] file) {
        return ZipArchive.looksLikeZip(file);
    }

    /** Whether the file is an encrypted export: an OpenPGP message, or a ZIP archive holding one. */
    static boolean isEncrypted(byte[] file) {
        if (OpenPgpSymmetric.looksLikePgp(file)) {
            return true;
        }
        if (!isZip(file)) {
            return false;
        }
        List<ZipArchive.Entry> entries = ZipArchive.entries(file);
        return ZipArchive.find(entries, DATA_PGP) != null && ZipArchive.find(entries, DATA_JSON) == null;
    }

    /**
     * The JSON of an unencrypted ZIP export.
     *
     * @return the JSON; the caller wipes it
     * @throws IllegalArgumentException for an archive that is no Proton Pass export, an encrypted one, or a damaged one
     */
    static byte[] json(byte[] zip) {
        List<ZipArchive.Entry> entries = ZipArchive.entries(zip);
        ZipArchive.Entry json = ZipArchive.find(entries, DATA_JSON);
        if (json == null) {
            if (ZipArchive.find(entries, DATA_PGP) != null) {
                throw new InvalidInputException(Code.EXPORT_NEEDS_PASSWORD,
                        "This is an encrypted Proton Pass export: give its passphrase");
            }
            throw notAnExport("This ZIP file is not a Proton Pass export (it has no " + DATA_JSON + ")");
        }
        HeapCheck.require(Math.min(json.size(), ProtonPassJson.MAX_JSON_BYTES));
        byte[] content = ZipArchive.read(zip, json, ProtonPassJson.MAX_JSON_BYTES);
        if (!BitwardenJson.looksLikeJson(content)) { // never another archive inside: no recursion
            Arrays.fill(content, (byte) 0);
            throw notAnExport("The " + DATA_JSON + " of this ZIP file is not JSON");
        }
        return content;
    }

    /**
     * Decrypts an encrypted export: the ZIP archive with {@code data.pgp}, or an OpenPGP message of its own.
     *
     * @param passphrase the export passphrase as typed
     * @return the JSON; the caller wipes it
     * @throws BitwardenEncrypted.WrongPasswordException for a wrong passphrase
     * @throws IllegalArgumentException                  for a damaged, altered or refused file
     */
    public static byte[] decrypt(byte[] file, Secret passphrase) {
        byte[] message = file;
        if (isZip(file)) {
            List<ZipArchive.Entry> entries = ZipArchive.entries(file);
            ZipArchive.Entry pgp = ZipArchive.find(entries, DATA_PGP);
            if (pgp == null) {
                throw notAnExport("This ZIP file is not an encrypted Proton Pass export (it has no "
                        + DATA_PGP + ")");
            }
            message = ZipArchive.read(file, pgp, MAX_MESSAGE_BYTES);
        } else if (file.length > MAX_MESSAGE_BYTES) {
            throw BitwardenJson.fileTooLarge(MAX_MESSAGE_BYTES / (1024 * 1024));
        }
        HeapCheck.require(3L * message.length / HeapCheck.COST_FACTOR + 1);
        byte[] plain = OpenPgpSymmetric.decrypt(message, passphrase, MAX_PLAINTEXT_BYTES);
        if (BitwardenJson.looksLikeJson(plain)) {
            return plain;
        }
        if (!isZip(plain)) {
            Arrays.fill(plain, (byte) 0);
            throw notAnExport("The encrypted file does not hold a Proton Pass export");
        }
        try { // an older export: the whole archive was encrypted
            return json(plain);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /** {@code NOT_A_PROTON_PASS_EXPORT}. */
    static InvalidInputException notAnExport(String message) {
        return new InvalidInputException(Code.NOT_A_PROTON_PASS_EXPORT, message);
    }
}
