package app.hatchlock.vault;

import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;

import java.util.Objects;

/**
 * A re-entry for a sensitive operation (export, every change of the slot set, re-key): proof,
 * in the request itself, that whoever asks holds a slot secret of the vault (concept 5.3).
 * There is no "re-authenticated for a while" state: every sensitive request carries its own.
 * The vault re-derives the slot key, opens the slot and compares the data key it yields with
 * the one it holds, in constant time. The recovery code and device slots are never a re-entry.
 * This version knows one kind, {@link Master}; passkeys follow with the passkey slots.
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
}
