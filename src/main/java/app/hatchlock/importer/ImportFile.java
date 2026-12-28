package app.hatchlock.importer;

import app.hatchlock.age.AgeException;
import app.hatchlock.age.AgeFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.ImportDuplicates;
import app.hatchlock.vault.ImportItem;

import java.util.Arrays;
import java.util.List;

/**
 * Recognises a file to import and turns it into a preview, the one entry point of the web API and of
 * {@code hatch import}: a CSV export ({@link CsvImport}), a Bitwarden JSON export or this app's complete
 * export ({@link BitwardenJson}), an age file ({@link AgeFile}, CSV or JSON inside), a password-protected
 * Bitwarden export ({@link BitwardenEncrypted}), a Proton Pass export, plain or encrypted ({@link ProtonPassExport},
 * a ZIP archive or an OpenPGP message) or a 1Password export in the 1PUX format ({@link OnePasswordExport}, a ZIP
 * archive with {@code export.data}). The type is recognised by the content, never by the name.
 */
public final class ImportFile {

    /**
     * Largest file accepted: an age file or a password-protected export of 5 MiB of content, or this app's complete
     * export, plain or as an age file, of up to {@link BitwardenJson#MAX_OWN_EXPORT_FILE_BYTES} (a large vault with
     * its attachments). A ZIP archive and an OpenPGP message are limited to
     * {@link BitwardenJson#MAX_OWN_EXPORT_BYTES}, every other content to 5 MiB by its reader.
     */
    public static final int MAX_FILE_BYTES = Math.max(AgeFile.maxFileLength(BitwardenJson.MAX_OWN_EXPORT_FILE_BYTES),
            BitwardenEncrypted.MAX_FILE_BYTES);

    private ImportFile() {
    }

    /** What a file is. */
    public enum Type {
        CSV("CSV"),
        JSON("JSON"),
        /** an age file with a passphrase (this app's encrypted export) */
        AGE("encrypted export (age)"),
        /** a password-protected Bitwarden export */
        BITWARDEN_ENCRYPTED("password-protected Bitwarden export"),
        /** a ZIP archive (an unencrypted Proton Pass export) */
        ZIP("Proton Pass export (ZIP)"),
        /** an encrypted Proton Pass export: a ZIP archive with {@code data.pgp}, or an OpenPGP message */
        PROTON_PASS_ENCRYPTED("encrypted Proton Pass export"),
        /** a 1Password export in the 1PUX format: a ZIP archive with {@code export.data} */
        ONE_PASSWORD_1PUX("1Password export (1PUX)"),
        /** a KeePass or KeePassXC database (KDBX 4): it needs its password, its key file, or both */
        KEEPASS("KeePass database (KDBX)");

        private final String description;

        Type(String description) {
            this.description = description;
        }

        public String description() {
            return description;
        }

        /** Whether the file needs a passphrase before it can be read ({@link #KEEPASS}: see {@link #planKeePass}). */
        public boolean encrypted() {
            return this == AGE || this == BITWARDEN_ENCRYPTED || this == PROTON_PASS_ENCRYPTED || this == KEEPASS;
        }
    }

    /**
     * The type of a file, from its content.
     *
     * @throws IllegalArgumentException for an account-restricted Bitwarden export, a damaged ZIP archive or a file
     *                                  that is too large
     */
    public static Type typeOf(byte[] file) {
        if (KdbxImport.looksLikeKeePass(file)) {
            if (file.length > KdbxImport.MAX_FILE_BYTES) {
                throw BitwardenJson.fileTooLarge(KdbxImport.MAX_FILE_BYTES >> 20);
            }
            return Type.KEEPASS;
        }
        if (file.length > MAX_FILE_BYTES) {
            throw BitwardenJson.fileTooLarge(BitwardenJson.MAX_OWN_EXPORT_FILE_BYTES / (1024 * 1024));
        }
        if (AgeFile.looksLikeAge(file)) {
            return Type.AGE;
        }
        requireArchiveSize(file);
        if (OpenPgpSymmetric.looksLikePgp(file)) {
            return Type.PROTON_PASS_ENCRYPTED;
        }
        if (ProtonPassExport.isZip(file)) {
            if (OnePasswordExport.is1pux(ZipArchive.entries(file))) {
                return Type.ONE_PASSWORD_1PUX;
            }
            return ProtonPassExport.isEncrypted(file) ? Type.PROTON_PASS_ENCRYPTED : Type.ZIP;
        }
        if (BitwardenJson.looksLikeJson(file)) {
            if (ProtonPassJson.isProtonPass(file)) {
                return Type.JSON;
            }
            return BitwardenJson.type(file) == BitwardenJson.Type.PASSWORD_PROTECTED ? Type.BITWARDEN_ENCRYPTED : Type.JSON;
        }
        return Type.CSV;
    }

    /**
     * Decrypts an encrypted file (age, a password-protected Bitwarden export or an encrypted Proton Pass export).
     *
     * @return the content (CSV or JSON); the caller wipes it
     * @throws AgeException                            for an age file that does not open, or a file that is not
     *                                                 encrypted at all ({@code NOT_AN_AGE_FILE})
     * @throws BitwardenEncrypted.WrongPasswordException for a wrong password of a Bitwarden or Proton Pass export
     * @throws IllegalArgumentException                for a Bitwarden or Proton Pass export that is damaged or out
     *                                                 of bounds
     */
    public static byte[] decrypt(byte[] file, Secret passphrase) throws AgeException {
        return switch (typeOf(file)) {
            case KEEPASS -> throw new app.hatchlock.message.InvalidInputException(
                    app.hatchlock.message.Code.MALFORMED_REQUEST, "A KeePass database is opened with its password and"
                    + " key file, not as an encrypted export");
            case BITWARDEN_ENCRYPTED -> BitwardenEncrypted.decrypt(file, passphrase);
            case PROTON_PASS_ENCRYPTED -> ProtonPassExport.decrypt(file, passphrase);
            // an age file (a complete export of a large vault may hold more than 5 MiB; the reader of its content
            // limits anything else to 5 MiB), or AgeException NOT_AN_AGE_FILE
            default -> AgeFile.decrypt(file, passphrase, BitwardenJson.MAX_OWN_EXPORT_FILE_BYTES);
        };
    }

    /**
     * An age file on disk, opened for an import without ever holding it whole: the passphrase is checked and the file
     * key unwrapped once ({@link AgeFile#decryptor}); pass 1 decrypts it as a stream and keeps the content without
     * the attachments ({@link ExportJsonStream#withoutAttachments}: the entries, or a CSV as it is); the attachments
     * are read by a second decryption when the plan gets to them. The file holds only ciphertext; the content kept
     * is wiped by {@link #close()}, which also wipes the file key. Every chunk is verified before it is used, and
     * nothing is written to the vault before both passes went through to the end of the file.
     */
    public static final class Opened implements AutoCloseable {
        private final AgeFile.Decryptor decryptor;
        private final byte[] content;

        private Opened(AgeFile.Decryptor decryptor, byte[] content) {
            this.decryptor = decryptor;
            this.content = content;
        }

        /** The content without the attachments; owned by this object. */
        public byte[] content() {
            return content;
        }

        @Override
        public void close() {
            Arrays.fill(content, (byte) 0);
            decryptor.close();
        }
    }

    /** Whether the file on disk starts like an age file (its first bytes only are read). */
    public static boolean isAgeFile(java.nio.file.Path file) {
        try (java.io.InputStream in = java.nio.file.Files.newInputStream(file)) {
            return AgeFile.looksLikeAge(in.readNBytes(1024));
        } catch (java.io.IOException e) {
            return false;
        }
    }

    /**
     * Opens an age file on disk for an import ({@link Opened}).
     *
     * @throws AgeException             as {@link AgeFile#decrypt} (a wrong passphrase, a damaged or truncated file)
     * @throws IllegalArgumentException {@code IMPORT_FILE_TOO_LARGE} for more content than an import reads
     * @throws HeapCheck.Refused        if the app has too little memory for the content without the attachments
     */
    public static Opened open(java.nio.file.Path file, Secret passphrase) throws AgeException {
        AgeFile.Decryptor decryptor;
        try {
            if (java.nio.file.Files.size(file) > MAX_FILE_BYTES) {
                throw BitwardenJson.fileTooLarge(BitwardenJson.MAX_OWN_EXPORT_FILE_BYTES >> 20);
            }
            decryptor = AgeFile.decryptor(file, passphrase, BitwardenJson.MAX_OWN_EXPORT_FILE_BYTES);
        } catch (java.io.IOException e) {
            throw new IllegalArgumentException("The file cannot be read", e);
        }
        boolean done = false;
        try (java.io.InputStream in = decryptor.stream()) {
            byte[] content = ExportJsonStream.withoutAttachments(in, BitwardenJson.MAX_OWN_EXPORT_BYTES,
                    BitwardenJson.MAX_ATTACHMENTS_SECTION_BYTES);
            done = true;
            return new Opened(decryptor, content);
        } catch (java.io.IOException e) {
            if (e.getCause() instanceof AgeException age) {
                throw age;
            }
            throw new IllegalArgumentException("The file cannot be read", e);
        } finally {
            if (!done) {
                decryptor.close();
            }
        }
    }

    /** The entries an import skips as duplicates, null if it skips none: their attachments need no room and are not read. */
    private static ImportDuplicates skippedDuplicates(List<Entry> existing, DuplicateMode mode) {
        return mode == DuplicateMode.SKIP ? ImportDuplicates.of(existing.stream().map(Entry::draft).toList()) : null;
    }

    /** A ZIP archive or an OpenPGP message (Proton Pass, 1PUX) keeps its limit of 16 MiB: only this app's export grew. */
    private static void requireArchiveSize(byte[] file) {
        if (file.length > BitwardenJson.MAX_OWN_EXPORT_BYTES
                && (ProtonPassExport.isZip(file) || OpenPgpSymmetric.looksLikePgp(file))) {
            throw BitwardenJson.fileTooLarge(BitwardenJson.MAX_OWN_EXPORT_BYTES / (1024 * 1024));
        }
    }

    /**
     * {@link #plan(byte[], List, DuplicateMode, long)} for a vault with no attachment yet: the attachments of a
     * 1PUX export are read up to the 32 MiB a vault may hold.
     */
    public static ImportPreview plan(byte[] content, List<Entry> existing, DuplicateMode mode) {
        return plan(content, existing, mode, ImportItem.MAX_VAULT_ATTACHMENT_BYTES);
    }

    /**
     * Parses an unencrypted file (CSV, JSON, the ZIP archive of a Proton Pass export or a 1PUX export) and compares
     * it with the vault's entries.
     *
     * @param content        not modified; the caller wipes it
     * @param attachmentRoom bytes of attachments the vault can still take ({@code VaultService.attachmentRoom}):
     *                       the attachments of a 1PUX export or of this app's complete export beyond it are left
     *                       out and named in the preview
     * @return the preview; the caller closes it
     * @throws IllegalArgumentException for a file that cannot be read, or an encrypted one
     * @throws HeapCheck.Refused        if the app has too little memory to read it now
     */
    public static ImportPreview plan(byte[] content, List<Entry> existing, DuplicateMode mode, long attachmentRoom) {
        return plan(content, null, existing, mode, attachmentRoom, true);
    }

    /**
     * {@link #plan(byte[], List, DuplicateMode, long)}; without {@code keepAttachments} (a preview) the attachments of
     * this app's export are checked and named, but no item keeps them.
     */
    public static ImportPreview plan(byte[] content, List<Entry> existing, DuplicateMode mode, long attachmentRoom,
                                     boolean keepAttachments) {
        return plan(content, null, existing, mode, attachmentRoom, keepAttachments);
    }

    /**
     * {@link #plan(byte[], List, DuplicateMode, long)} of an encrypted export opened by {@link #open}: its content
     * without the attachments, which are read from the file again.
     *
     * @param keepAttachments false for a preview: the attachments are checked and named, but not kept
     */
    public static ImportPreview plan(Opened opened, List<Entry> existing, DuplicateMode mode, long attachmentRoom,
                                     boolean keepAttachments) {
        return plan(opened.content(), opened.decryptor::stream, existing, mode, attachmentRoom, keepAttachments);
    }

    private static ImportPreview plan(byte[] content, ExportAttachments.Source source, List<Entry> existing,
                                      DuplicateMode mode, long attachmentRoom, boolean keepAttachments) {
        if (AgeFile.looksLikeAge(content) || OpenPgpSymmetric.looksLikePgp(content)
                || KdbxImport.looksLikeKeePass(content)) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_NEEDS_PASSWORD, "This is an encrypted export: give its passphrase");
        }
        requireArchiveSize(content);
        if (ProtonPassExport.isZip(content) && OnePasswordExport.is1pux(ZipArchive.entries(content))) {
            EntryImportResult result = OnePasswordExport.parse(content, attachmentRoom, skippedDuplicates(existing, mode));
            try {
                return EntryImportPlan.of(result, existing, mode);
            } catch (RuntimeException | Error e) {
                result.close();
                throw e;
            }
        }
        if (ProtonPassExport.isZip(content)) {
            byte[] json = ProtonPassExport.json(content);
            try {
                return plan(json, existing, mode);
            } finally {
                Arrays.fill(json, (byte) 0);
            }
        }
        if (ProtonPassJson.isProtonPass(content)) {
            EntryImportResult result = ProtonPassJson.parse(content);
            try {
                return EntryImportPlan.of(result, existing, mode);
            } catch (RuntimeException | Error e) {
                result.close();
                throw e;
            }
        }
        if (BitwardenJson.looksLikeJson(content)) {
            EntryImportResult result = BitwardenJson.parse(content, source, attachmentRoom,
                    skippedDuplicates(existing, mode), keepAttachments);
            try {
                return EntryImportPlan.of(result, existing, mode);
            } catch (RuntimeException | Error e) {
                result.close();
                throw e;
            }
        }
        HeapCheck.require(content.length);
        return CsvImport.plan(content, existing, mode);
    }

    /**
     * Reads a KeePass database (KDBX 4) with its password, its key file, or both, and compares it with the vault's
     * entries ({@link KdbxImport}). Preview and import each call this: nothing decrypted is kept between them.
     *
     * @param file           not modified; the caller wipes it
     * @param password       the UTF-8 of the password, or null or empty; not modified, the caller wipes it
     * @param keyFile        the key file's bytes, or null or empty; not modified, the caller wipes it
     * @param attachmentRoom bytes of attachments the vault can still take ({@code VaultService.attachmentRoom})
     * @param progress       the phase, the estimate of the key derivation and the cancel flag
     * @return the preview; the caller closes it
     * @throws KdbxImport.WrongKeyException              if the password or key file does not open it
     * @throws IllegalArgumentException                  for a file that is damaged, unsupported or out of bounds
     * @throws HeapCheck.Refused                         if the app has too little memory to read it now
     * @throws app.hatchlock.crypto.ForeignKdf.Cancelled if {@code progress} was cancelled; nothing is kept
     */
    public static ImportPreview planKeePass(byte[] file, byte[] password, byte[] keyFile, List<Entry> existing,
                                            DuplicateMode mode, long attachmentRoom, ImportProgress progress) {
        return planKeePass(file, password, keyFile, existing, mode, attachmentRoom, progress, true);
    }

    /**
     * {@link #planKeePass(byte[], byte[], byte[], List, DuplicateMode, long, ImportProgress)}; without
     * {@code keepAttachments} (a preview) the attachments are decided on and named, but no item keeps them.
     */
    public static ImportPreview planKeePass(byte[] file, byte[] password, byte[] keyFile, List<Entry> existing,
                                            DuplicateMode mode, long attachmentRoom, ImportProgress progress,
                                            boolean keepAttachments) {
        ImportDuplicates skipped = mode == DuplicateMode.SKIP
                ? ImportDuplicates.of(existing.stream().map(Entry::draft).toList()) : null;
        EntryImportResult result = KdbxImport.parse(file, password, keyFile, attachmentRoom, skipped, progress,
                keepAttachments);
        try {
            return EntryImportPlan.of(result, existing, mode);
        } catch (RuntimeException | Error e) {
            result.close();
            throw e;
        }
    }
}
