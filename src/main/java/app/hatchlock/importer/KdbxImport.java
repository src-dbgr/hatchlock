package app.hatchlock.importer;

import app.hatchlock.message.Code;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.ImportDuplicates;

import java.io.InputStream;
import java.util.Arrays;

/**
 * Import of a KeePass or KeePassXC database in the KDBX 4 format, read directly with its password, its key file, or
 * both (docs/concepts/kdbx-import.md): the size check, then the heap check, the container ({@link KdbxFile}: header,
 * bounded KDF, header and block HMACs before any decryption, the decrypting and inflating stream, the inner header),
 * the composite key ({@link KeePassKey}) and the streaming XML reader ({@link KdbxXml}). The analogue of
 * {@link OnePasswordExport}. Preview and import each read the file again: nothing decrypted is kept between them
 * (DESIGN.md 9.10).
 */
public final class KdbxImport {

    /** Largest file read: 40 MiB (32 MiB of attachments plus the XML). */
    public static final int MAX_FILE_BYTES = KdbxFile.MAX_FILE_BYTES;
    /** The format named in the preview. */
    public static final String FORMAT = KdbxXml.FORMAT;
    /** Largest key file read. */
    public static final int MAX_KEY_FILE_BYTES = KeePassKey.MAX_KEY_FILE_BYTES;

    private KdbxImport() {
    }

    /** Whether the file starts like a KeePass database (KDBX of any version, or a KeePass 1 {@code .kdb}). */
    public static boolean looksLikeKeePass(byte[] file) {
        return KdbxFile.looksLikeKeePass(file);
    }

    /**
     * The password or key file does not open the database (the header HMAC does not match): a wrong password, a wrong
     * key file, a key that needs a YubiKey or OnlyKey (challenge-response), or an altered header. These cannot be told
     * apart.
     */
    public static final class WrongKeyException extends InvalidInputException {
        WrongKeyException() {
            super(Code.KDBX_WRONG_KEY, "The password or key file does not open this KeePass database. If it needs a"
                    + " YubiKey or OnlyKey (challenge-response), remove that in KeePassXC for the import, or save a"
                    + " copy without it.");
        }
    }

    static EntryImportResult parse(byte[] file, byte[] password, byte[] keyFile, long attachmentRoom,
                                   ImportDuplicates skipped, ImportProgress progress) {
        return parse(file, password, keyFile, attachmentRoom, skipped, progress, true);
    }

    /**
     * Reads a KeePass database.
     *
     * @param file           not modified; the caller wipes it
     * @param password       the UTF-8 of the password, or null or empty; not modified, the caller wipes it
     * @param keyFile        the key file's bytes, or null or empty; not modified, the caller wipes it
     * @param attachmentRoom bytes of attachments the vault can still take
     * @param skipped        the accounts whose duplicates the import skips, or null
     * @param progress       the phase, the estimate of the key derivation and the cancel flag
     * @param keepAttachments false for a preview: the attachments are decided on and named, but read past, not kept
     * @return the items with their attachments; the caller closes the result
     * @throws WrongKeyException                      if the password or key file does not open it
     * @throws IllegalArgumentException               for a file that is damaged, unsupported or out of bounds
     * @throws HeapCheck.Refused                      if the app has too little memory to read it now
     * @throws app.hatchlock.crypto.ForeignKdf.Cancelled if {@code progress} was cancelled; nothing is kept
     */
    static EntryImportResult parse(byte[] file, byte[] password, byte[] keyFile, long attachmentRoom,
                                   ImportDuplicates skipped, ImportProgress progress, boolean keepAttachments) {
        if (file.length > MAX_FILE_BYTES) {
            throw new InvalidInputException(Code.IMPORT_FILE_TOO_LARGE, "The file is larger than "
                    + (MAX_FILE_BYTES >> 20) + " MiB", java.util.Map.of("max", MAX_FILE_BYTES >> 20));
        }
        HeapCheck.require(file.length);
        KdbxFile.Header header = KdbxFile.header(file);
        byte[] composite = KeePassKey.composite(password, keyFile);
        byte[] transformed;
        try {
            transformed = KdbxFile.transform(header, composite, progress);
        } finally {
            Arrays.fill(composite, (byte) 0);
        }
        KdbxFile kdbx;
        try {
            kdbx = KdbxFile.open(file, header, transformed);
        } finally {
            Arrays.fill(transformed, (byte) 0);
        }
        try (kdbx) {
            progress.reading();
            InputStream xml = kdbx.xml(attachmentRoom, keepAttachments, progress);
            return KdbxXml.read(xml, kdbx, attachmentRoom, skipped, progress);
        }
    }
}
