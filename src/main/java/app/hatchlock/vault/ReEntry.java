package app.hatchlock.vault;

import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;

import java.util.Objects;

/**
 * A re-entry for a sensitive operation (export, every change of the slot set, re-key): proof,
 * in the request itself, that whoever asks holds a slot secret of the vault (concept 5.3).
 * Every sensitive request carries its own; the one exception is the re-prompt flag of entries
 * (concept entry-model-2 4.2): a successful re-entry opens them for two minutes
 * ({@link VaultService#repromptOpenUntil}), which grants nothing beyond showing their values.
 * The vault re-derives the slot key, opens the slot and compares the data key it yields with
 * the one it holds, in constant time. The recovery code and device slots are never a re-entry.
 * The user chooses the kind ({@link Master} or {@link Passkey}) among those the vault has; both have
 * equal authority.
 * <p>
 * The caller keeps ownership of the secrets and closes them.
 */
public sealed interface ReEntry {

    /**
     * The master passphrase, with the vault's key file if its master slot has one (null
     * otherwise; ignored for a slot without key file).
     */
    record Master(Secret passphrase, KeyFile keyFile) implements ReEntry {
        public Master {
            Objects.requireNonNull(passphrase, "passphrase");
        }
    }

    /**
     * A passkey: the credential that answered and the output of its WebAuthn PRF extension for the salt of its
     * slot (32 bytes). The output is the secret; like a master passphrase it opens the slot whenever it is
     * presented. The web layer has checked the assertion around it before ({@code PasskeyAssertion}).
     */
    record Passkey(byte[] credentialId, Secret prfOutput) implements ReEntry {
        public Passkey {
            Objects.requireNonNull(prfOutput, "prfOutput");
            credentialId = credentialId.clone();
        }

        @Override
        public byte[] credentialId() {
            return credentialId.clone();
        }
    }
}
