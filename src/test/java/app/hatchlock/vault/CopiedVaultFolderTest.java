package app.hatchlock.vault;

import app.hatchlock.vault.SyncFolderCheck.CopiedBy;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static java.nio.charset.StandardCharsets.UTF_16LE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Which folders of a live vault look synced already (concept folder-sync 3.1). */
class CopiedVaultFolderTest {

    @TempDir
    Path dir;
    private Path top;

    @BeforeEach
    void aHomeFolder() throws Exception {
        top = Files.createDirectory(dir.resolve("top"));
        // the temporary folder of a computer that builds this is neither synced nor on a share: a failure here is a false alarm
        assertNull(SyncFolderCheck.copiedBy(vaultIn("plain")));
    }

    private Path vaultIn(String folder) throws Exception {
        Path vault = top.resolve(folder).resolve("vault.db");
        Files.createDirectories(vault.getParent());
        return Files.writeString(vault, "x");
    }

    @Test
    void theFoldersOfMacOs() throws Exception {
        assertEquals(CopiedBy.ICLOUD, SyncFolderCheck.copiedBy(vaultIn("Library/Mobile Documents/com~apple~CloudDocs/a")));
        assertEquals(CopiedBy.CLOUD_STORAGE, SyncFolderCheck.copiedBy(vaultIn("Library/CloudStorage/GoogleDrive-me/My Drive")));
        assertEquals(CopiedBy.ONEDRIVE, SyncFolderCheck.copiedBy(vaultIn("Library/CloudStorage/OneDrive-Personal/a")));
        assertEquals(CopiedBy.DROPBOX, SyncFolderCheck.copiedBy(vaultIn("Library/CloudStorage/Dropbox")));
        assertNull(SyncFolderCheck.copiedBy(vaultIn("Library/Application Support")));
    }

    @Test
    void theDocumentsFolderCountsOnlyIfICloudHasIt() throws Exception {
        Path vault = vaultIn("Documents/a");
        assertNull(SyncFolderCheck.copiedBy(vault));
        Path cloud = Files.createDirectories(top.resolve("Library/Mobile Documents/com~apple~CloudDocs"));
        assertNull(SyncFolderCheck.copiedBy(vault));
        link(cloud.resolve("Documents"), top.resolve("Documents"));
        assertEquals(CopiedBy.ICLOUD, SyncFolderCheck.copiedBy(vault));
    }

    private static void link(Path link, Path target) {
        try {
            Files.createSymbolicLink(link, target);
        } catch (java.io.IOException | UnsupportedOperationException e) {
            assumeTrue(false, "no links here");
        }
    }

    @Test
    void aTraceInAFolderAboveCounts() throws Exception {
        Path vault = vaultIn("Sync/a/b");
        Files.createDirectory(top.resolve("Sync/.stfolder"));
        assertEquals(CopiedBy.SYNCTHING, SyncFolderCheck.copiedBy(vault));
        assertNull(SyncFolderCheck.copiedBy(vaultIn("beside")));
    }

    @Test
    void theSettingsOfTheDropboxAppInTheHomeFolderAreNoTrace() throws Exception {
        Path vault = vaultIn(".hatchlock");
        Files.createDirectory(top.resolve(".dropbox"));
        assertNull(SyncFolderCheck.copiedBy(vault));

        Path synced = vaultIn("Dropbox/vaults");
        Files.writeString(top.resolve("Dropbox/.dropbox"), "{}");
        assertEquals(CopiedBy.DROPBOX, SyncFolderCheck.copiedBy(synced));
        Path linux = vaultIn("Dropbox 2/vaults");
        Files.createDirectory(top.resolve("Dropbox 2/.dropbox.cache"));
        assertEquals(CopiedBy.DROPBOX, SyncFolderCheck.copiedBy(linux));
    }

    @Test
    void onlyTheDesktopIniOfOneDriveCounts() throws Exception {
        Path vault = vaultIn("Files/a");
        Path ini = top.resolve("Files/desktop.ini");
        Files.write(ini, "[.ShellClassInfo]\r\nIconResource=%SystemRoot%\\system32\\imageres.dll,-112\r\n".getBytes(UTF_16LE));
        assertNull(SyncFolderCheck.copiedBy(vault));
        Files.write(ini, "[.ShellClassInfo]\r\nIconResource=C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe,1\r\n"
                .getBytes(UTF_16LE));
        assertEquals(CopiedBy.ONEDRIVE, SyncFolderCheck.copiedBy(vault));
    }

    @Test
    void aLinkIsFollowedToWhereTheVaultIs() throws Exception {
        Path vault = vaultIn("Sync");
        Files.createDirectory(top.resolve("Sync/.stfolder"));
        Path link = top.resolve("link");
        link(link, vault.getParent());
        assertEquals(CopiedBy.SYNCTHING, SyncFolderCheck.copiedBy(link.resolve("vault.db")));
    }

    @Test
    void networkFileSystems() {
        for (String type : new String[] {"nfs4", "cifs", "smbfs", "SMB3", "fuse.sshfs", "autofs"}) {
            assertTrue(SyncFolderCheck.isNetworkType(type), type);
        }
        for (String type : new String[] {"ext4", "apfs", "NTFS", "btrfs", "tmpfs", "overlay", "9p"}) {
            assertFalse(SyncFolderCheck.isNetworkType(type), type);
        }
    }

    @Test
    void aVaultThatIsNotThereHasNoTrace() {
        assertNull(SyncFolderCheck.copiedBy(top.resolve("missing/vault.db")));
    }
}
