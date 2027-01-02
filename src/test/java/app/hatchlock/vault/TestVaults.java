package app.hatchlock.vault;

import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;

/**
 * Creates vaults in tests the way the clients do: a recovery code is offered, its two groups are
 * typed back, then the vault is created with master and recovery code ({@code {M, R}}).
 */
public final class TestVaults {

    private TestVaults() {
    }

    /** Creates the vault without key file; returns the text of its recovery code. */
    public static String create(VaultService vault, Secret master) {
        return create(vault, master, null);
    }

    /** Creates the vault; returns the text of its recovery code ({@code spmr1:…}). */
    public static String create(VaultService vault, Secret master, KeyFile keyFile) {
        RecoveryCodeOffer offer;
        try {
            offer = vault.offerRecoveryCode(null);
        } catch (WrongMasterException | WrongKeyFileException e) {
            throw new AssertionError(e);
        }
        try (offer) {
            vault.create(master, keyFile, confirm(offer));
            return new String(offer.text());
        }
    }

    /** Lets a computer sync its unlocked vault through {@code cloud/exchange}. */
    public static void sync(SqliteVault vault, java.nio.file.Path cloud, String exchange, String label) {
        vault.setUpSync(cloud, exchange, label);
    }

    /** Re-keys a vault that syncs, which no user can do yet. */
    public static void rekey(SqliteVault vault, String from, String to) throws Exception {
        vault.allowRekeyWhileSyncingForTest();
        RekeyTest.rekey(vault, from, to, null, null, false);
    }

    /** Runs something at a step of a take-over ({@link SqliteVault#takeOverHooksForTest}) of the open vault. */
    public static void onTakeOver(SwitchableVault app, String step, Runnable run) {
        app.currentForTest().takeOverHooksForTest(n -> {
        }, now -> {
            if (now.equals(step)) {
                run.run();
            }
        });
    }

    /** From now on this computer cannot go on with a vault that it took over. */
    public static void failAfterTakeOver(SwitchableVault app) {
        app.currentForTest().syncEvents(new SqliteVault.SyncEvents() {
            @Override
            public void unlocked() {
            }

            @Override
            public void committed() {
            }

            @Override
            public void merged() {
                throw new AssertionError("unforeseen");
            }

            @Override
            public void slotChanges() {
            }

            @Override
            public void locked() {
            }
        });
    }

    public static void changeMaster(SqliteVault vault, String from, String to) throws Exception {
        vault.setMaster(new ReEntry.Master(app.hatchlock.crypto.Secret.fromPassphrase(from.toCharArray()), null),
                app.hatchlock.crypto.Secret.fromPassphrase(to.toCharArray()), null);
    }

    /** Puts a snapshot into the folder without looking at the files of the others. */
    public static void publish(SqliteVault vault) throws Exception {
        SqliteVault.SnapshotFile snapshot = vault.makeSnapshot();
        try (app.hatchlock.sync.ExchangeFolder folder = app.hatchlock.sync.ExchangeFolder.open(
                java.nio.file.Path.of(vault.syncDetails().folder()).resolve(vault.syncDetails().exchange()))) {
            folder.publish(snapshot.device(), snapshot.file());
        }
    }

    /** The names of the computers that sync the vault. */
    public static java.util.List<String> syncDevices(SqliteVault vault) {
        return vault.syncDetails().devices().stream().map(SyncDetails.Device::label).toList();
    }

    /** The vault says from now on that this computer was removed from its sync. */
    public static void removeFromSync(SqliteVault vault, String device) {
        String before = new String(vault.stateForTest().json().canonical(), java.nio.charset.StandardCharsets.UTF_8);
        String after = before.replaceFirst("\"" + device + "\":\\{[^}]*}",
                "\"" + device + "\":{\"removed\":\"2026-12-30T10:00:00Z\"}");
        if (after.equals(before)) {
            throw new AssertionError("no such device: " + device);
        }
        vault.rewriteStateForTest(VaultState.parse(after.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    }

    /** One sync cycle, as the app runs it. */
    public static void syncCycle(SqliteVault vault) {
        SyncCycle.Report report = new SyncCycle(vault, java.time.InstantSource.system()).run();
        if (report.problem() != null) {
            throw new AssertionError(report.problem() + ": " + report.detail());
        }
    }

    /**
     * The vault's passes of the password check for the browser bridge run only when the test asks
     * ({@link #awaitHealth}), on the test's thread; call it before the vault is created or unlocked.
     */
    public static void manualHealth(SqliteVault vault) {
        vault.manualHealthForTest();
    }

    /** What the vault's passes of the password check for the bridge may allocate per unlock. */
    public static void healthBudget(SqliteVault vault, long bytes) {
        vault.healthBudgetForTest(bytes);
    }

    /** Runs the vault's pending pass of the password check for the bridge, if any. */
    public static void awaitHealth(SqliteVault vault) {
        vault.computePendingHealth();
    }

    /** The two groups of an offer, typed correctly. */
    public static RecoveryConfirmation.Groups confirm(RecoveryCodeOffer offer) {
        return new RecoveryConfirmation.Groups(group(offer, offer.firstGroup()), group(offer, offer.secondGroup()));
    }

    /** Group {@code number} (1 to 11) of an offered code. */
    public static char[] group(RecoveryCodeOffer offer, int number) {
        String text = new String(offer.text());
        return text.substring(RecoveryCode.PREFIX.length()).split("-")[number - 1].toCharArray();
    }

    /**
     * Writes an entry as a later version would (any kind, fields of later kinds, {@code ext} and {@code crit}) with
     * its secret records, for tests outside this package; {@code fields} is the JSON array of its fields.
     */
    public static java.util.UUID insertRawEntry(SqliteVault vault, String kind, String title, String fields,
                                                java.util.Map<java.util.UUID, byte[]> secrets) {
        return vault.insertRawEntryForTest(Format7VaultTest.entryJson(kind, title, null, ",\"ext\":{},\"crit\":[]")
                .replace("\"fields\":[]", "\"fields\":" + fields).getBytes(java.nio.charset.StandardCharsets.UTF_8),
                secrets);
    }

    /**
     * The code with one character at {@code position} of its text replaced so that the reader
     * names the group of the typo. Not every single substitution can be located: if another
     * single substitution in another group also passes the checksum, the reader names no group
     * (docs/vault-format-7.md, 4.4.1). Tests that expect a group therefore try the replacements in
     * alphabet order and take the first one the reader locates.
     */
    public static char[] locatableTypo(String code, int position) {
        for (int i = 0; i < RecoveryCode.ALPHABET.length(); i++) {
            char replacement = RecoveryCode.ALPHABET.charAt(i);
            if (replacement == code.charAt(position)) {
                continue;
            }
            char[] typo = code.toCharArray();
            typo[position] = replacement;
            try {
                RecoveryCode.parse(typo.clone()).close();
            } catch (InvalidRecoveryCodeException e) {
                if (e.group().isPresent()) {
                    return typo;
                }
            }
        }
        throw new IllegalStateException("No locatable typo at position " + position);
    }

    /** A file as another key would make it, which nobody can open here. */
    public static byte[] unknown(byte[] file, int key, int content) throws Exception {
        app.hatchlock.sync.Envelope.Header header = app.hatchlock.sync.Envelope.parse(file);
        byte[] salt = header.unlock().tokenSalt().clone();
        salt[0] ^= (byte) key;
        byte[] payload = new byte[4096];
        payload[7] = (byte) content;
        return app.hatchlock.sync.Envelope.encode(new byte[32], header.dev(), header.seq(), header.ident(), new app.hatchlock.sync.Envelope.Unlock(salt,
                header.unlock().m(), header.unlock().t(), header.unlock().p(), header.unlock().slots()), payload);
    }
}
