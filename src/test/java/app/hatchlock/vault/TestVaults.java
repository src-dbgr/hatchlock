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

    /** The two groups of an offer, typed correctly. */
    public static RecoveryConfirmation.Groups confirm(RecoveryCodeOffer offer) {
        return new RecoveryConfirmation.Groups(group(offer, offer.firstGroup()), group(offer, offer.secondGroup()));
    }

    /** Group {@code number} (1 to 11) of an offered code. */
    public static char[] group(RecoveryCodeOffer offer, int number) {
        String text = new String(offer.text());
        return text.substring(RecoveryCode.PREFIX.length()).split("-")[number - 1].toCharArray();
    }
}
