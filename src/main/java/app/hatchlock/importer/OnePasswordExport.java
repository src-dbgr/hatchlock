package app.hatchlock.importer;

import app.hatchlock.message.Code;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.ImportItem;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The file of a 1Password export in the 1PUX format ("1Password Unencrypted Export"), as 1Password's support page
 * "About the 1Password Unencrypted Export (.1pux) format" describes it and as the open-source importers of Bitwarden
 * ({@code bitwarden/clients}, {@code libs/importer/src/importers/onepassword}) and KeePassXC
 * ({@code src/format/OPUXReader.cpp}) read it: a ZIP archive with
 * <ul>
 *   <li>{@code export.attributes}: {@code {"version": 3, "description": "1Password Unencrypted Export",
 *       "createdAt": …}} (not needed to read the export);</li>
 *   <li>{@code export.data}: the JSON ({@link OnePasswordJson});</li>
 *   <li>{@code files/}: the attachments and the files of Document items, each named by the {@code documentId} the
 *       JSON gives it, then underscores and the file name ({@code files/<documentId>__<file name>}; the support page
 *       shows three underscores, KeePassXC reads two: both are found), and the avatars of accounts and vaults
 *       (not read).</li>
 * </ul>
 * The archive is read with {@link ZipArchive} (its limits against zip bombs apply). Every name in it is checked
 * first: an absolute path or a {@code ..} part refuses the whole archive ({@code ZIP_INVALID} {@code path}), and
 * attachments are read only from {@code files/}, one level deep, never from elsewhere in the archive; nothing is
 * ever written to disk. The JSON is at most {@link OnePasswordJson#MAX_JSON_BYTES}, an attachment at most 1 MiB.
 */
public final class OnePasswordExport {

    static final String DATA = "export.data";
    static final String ATTRIBUTES = "export.attributes";
    static final String FILES = "files/";

    private OnePasswordExport() {
    }

    /** Whether the archive is a 1PUX export: it has {@code export.data} at its top. */
    static boolean is1pux(List<ZipArchive.Entry> entries) {
        for (ZipArchive.Entry entry : entries) {
            if (entry.name().equals(DATA)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Reads a 1PUX export.
     *
     * @param zip            not modified; the caller wipes it
     * @param attachmentRoom bytes of attachments the vault can still take: attachments beyond it are left out
     * @param skipped        the accounts whose duplicates the import skips, or null ({@link OnePasswordJson#parse})
     * @return the items with their attachments; the caller closes the result
     * @throws IllegalArgumentException for an archive that is no 1PUX export, damaged, out of bounds or with a path
     *                                  that leaves the archive
     */
    static EntryImportResult parse(byte[] zip, long attachmentRoom, app.hatchlock.vault.ImportDuplicates skipped) {
        List<ZipArchive.Entry> entries = ZipArchive.entries(zip);
        requireSafePaths(entries);
        ZipArchive.Entry data = ZipArchive.find(entries, DATA);
        if (data == null) {
            throw notAnExport("This ZIP file is not a 1Password export (it has no " + DATA + ")");
        }
        HeapCheck.require(Math.min(data.size(), OnePasswordJson.MAX_JSON_BYTES));
        byte[] json = ZipArchive.read(zip, data, OnePasswordJson.MAX_JSON_BYTES);
        try {
            if (!BitwardenJson.looksLikeJson(json)) { // never another archive inside: no recursion
                throw notAnExport("The " + DATA + " of this ZIP file is not JSON");
            }
            return OnePasswordJson.parse(json, new Files(zip, entries), attachmentRoom, skipped);
        } finally {
            Arrays.fill(json, (byte) 0);
        }
    }

    /**
     * Refuses an archive with a name that is absolute ({@code /…}, {@code \…}, {@code C:…}), has a {@code ..} part
     * (with {@code /} or {@code \} as separator) or a NUL character: a 1Password export never has one, and such a
     * name is the sign of an archive made to write outside a folder (zip slip).
     */
    static void requireSafePaths(List<ZipArchive.Entry> entries) {
        for (ZipArchive.Entry entry : entries) {
            String name = entry.name();
            boolean bad = name.startsWith("/") || name.startsWith("\\") || name.indexOf('\0') >= 0
                    || name.length() >= 2 && name.charAt(1) == ':' && Character.isLetter(name.charAt(0));
            for (String part : name.split("[/\\\\]", -1)) {
                bad |= part.equals("..");
            }
            if (bad) {
                throw new InvalidInputException(Code.ZIP_INVALID, "The ZIP archive has a file name that leaves the"
                        + " archive (an absolute path or \"..\")", Map.of("problem", "path"));
            }
        }
    }

    /** {@code NOT_A_ONE_PASSWORD_EXPORT}. */
    static InvalidInputException notAnExport(String message) {
        return new InvalidInputException(Code.NOT_A_ONE_PASSWORD_EXPORT, message);
    }

    /**
     * The files of {@code files/} by their {@code documentId}: the part of the name before the first underscore
     * (1Password's ids are 26 letters and digits). Only names one level below {@code files/} count.
     */
    static final class Files implements OnePasswordJson.Files {
        private final byte[] zip;
        private final Map<String, List<ZipArchive.Entry>> byDocument = new HashMap<>();

        Files(byte[] zip, List<ZipArchive.Entry> entries) {
            this.zip = zip;
            for (ZipArchive.Entry entry : entries) {
                String name = entry.name();
                if (!name.startsWith(FILES) || name.endsWith("/")) {
                    continue;
                }
                String rest = name.substring(FILES.length());
                int underscore = rest.indexOf('_');
                if (rest.indexOf('/') >= 0 || rest.indexOf('\\') >= 0 || underscore <= 0) {
                    continue; // deeper than files/, or no document id: no attachment of an item
                }
                byDocument.computeIfAbsent(rest.substring(0, underscore), id -> new ArrayList<>()).add(entry);
            }
        }

        @Override
        public ZipArchive.Entry find(String documentId, String fileName) {
            List<ZipArchive.Entry> candidates = documentId == null ? null : byDocument.get(documentId);
            if (candidates == null) {
                return null;
            }
            if (candidates.size() == 1) {
                return candidates.getFirst();
            }
            ZipArchive.Entry found = null; // several files of one document id (never written so): the one named so
            for (ZipArchive.Entry entry : candidates) {
                String rest = entry.name().substring(FILES.length() + documentId.length());
                if (fileName != null && rest.replaceFirst("^_+", "").equals(fileName)) {
                    if (found != null) {
                        throw new InvalidInputException(Code.ZIP_INVALID, "The ZIP archive has an attachment twice",
                                Map.of("problem", "twice"));
                    }
                    found = entry;
                }
            }
            return found;
        }

        @Override
        public long size(ZipArchive.Entry entry) {
            return entry.size();
        }

        @Override
        public byte[] read(ZipArchive.Entry entry) {
            HeapCheck.require(entry.size());
            return ZipArchive.read(zip, entry, (int) ImportItem.MAX_ATTACHMENT_BYTES);
        }
    }
}
