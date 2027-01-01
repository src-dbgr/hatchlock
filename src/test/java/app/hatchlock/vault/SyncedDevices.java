package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.ExchangeFolder.Pulled;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/** Several devices with their own vault files that sync through one folder, all in this process, for tests. */
final class SyncedDevices {

    static final SecureRandom RANDOM = new SecureRandom();

    private final Path dir;
    private final Path cloud;
    private int pulls;

    SyncedDevices(Path dir) throws Exception {
        this.dir = dir;
        this.cloud = Files.createDirectories(dir.resolve("cloud"));
    }

    static Secret master() {
        return Secret.fromPassphrase("a long master passphrase".toCharArray());
    }

    static EntryDraft draft(String site, String notes) {
        return new EntryDraft(site, "", "user", notes);
    }

    static SqliteVault open(Path file) throws Exception {
        SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM);
        vault.unlockVault(master());
        return vault;
    }

    Path file(String name) {
        return dir.resolve(name).resolve("vault.db");
    }

    Path exchange() {
        return cloud.resolve("family");
    }

    /** The first device: a new vault with an entry per site, set up to sync. */
    SqliteVault first(String name, String... sites) throws Exception {
        Files.createDirectories(file(name).getParent());
        SqliteVault vault = SqliteVault.open(file(name), new FastTestKdf(), RANDOM);
        TestVaults.create(vault, master());
        for (String site : sites) {
            vault.add(draft(site, "one"), PasswordPolicy.DEFAULT);
        }
        vault.setUpSync(cloud, "family", name);
        return vault;
    }

    /** One more device, which starts with a copy of another one's vault. */
    SqliteVault join(String name, String from) throws Exception {
        Files.createDirectories(file(name).getParent());
        Files.copy(file(from), file(name));
        SqliteVault vault = open(file(name));
        vault.setUpSync(cloud, "family", name);
        return vault;
    }

    /** Makes and publishes a snapshot; the name of its file in the folder. */
    String publish(SqliteVault vault) throws Exception {
        SqliteVault.SnapshotFile snapshot = vault.makeSnapshot();
        try (ExchangeFolder folder = ExchangeFolder.open(exchange())) {
            for (int i = 0; ; i++) {
                try {
                    folder.publish(snapshot.device(), snapshot.file());
                    break;
                } catch (java.io.IOException e) { // Windows replaces no file that another device reads just now; the app tries again too
                    if (i == 100 || !System.getProperty("os.name").startsWith("Windows")) {
                        throw e;
                    }
                    Thread.sleep(20);
                }
            }
        }
        return snapshot.device() + ".hlsync";
    }

    /** A file of the folder as this vault's device takes it, whatever it is. */
    Pulled pull(SqliteVault vault, String name) throws Exception {
        Path local = Files.createDirectories(dir.resolve("pulled").resolve(String.valueOf(pulls++)));
        try (ExchangeFolder folder = ExchangeFolder.open(exchange())) {
            Pulled pulled = folder.read(name, vault.liveStateForTest().epoch(), vault::snapshotKeyForTest, local, h -> false);
            if (pulled.status() != ExchangeFolder.Status.VERIFIED) {
                throw new AssertionError(name + ": " + pulled.status() + " " + pulled.reason());
            }
            return pulled;
        }
    }

    /** Every file of the folder, in the order of a scan. */
    List<Pulled> pullAll(SqliteVault vault) throws Exception {
        List<Pulled> all = new ArrayList<>();
        try (ExchangeFolder folder = ExchangeFolder.open(exchange())) {
            for (ExchangeFolder.Entry entry : folder.scan(vault.liveStateForTest().devices()).files()) {
                all.add(pull(vault, entry.name()));
            }
        }
        return all;
    }

    /** What a sync cycle does: merge what is there, then publish. */
    SnapshotsOutcome cycle(SqliteVault vault) throws Exception {
        SnapshotsOutcome outcome = vault.mergeSnapshots(pullAll(vault));
        vault.registerDevice(Set.of());
        publish(vault);
        return outcome;
    }

    static UUID id(SqliteVault vault, String site) {
        return vault.entries().stream().filter(e -> e.draft().site().equals(site)).findFirst().orElseThrow().id();
    }

    static void edit(SqliteVault vault, String site, String notes) throws Exception {
        Thread.sleep(2); // a later "updated"
        vault.update(id(vault, site), draft(site, notes));
    }

    static String notes(SqliteVault vault, String site) {
        return vault.entries().stream().filter(e -> e.draft().site().equals(site)).map(e -> e.draft().notes()).sorted()
                .toList().toString();
    }

    static String device(SqliteVault vault) {
        return vault.identityForTest().device();
    }

    static List<SnapshotsOutcome.Verdict> verdicts(SnapshotsOutcome outcome) {
        return outcome.files().stream().map(SnapshotsOutcome.File::verdict).toList();
    }
}
