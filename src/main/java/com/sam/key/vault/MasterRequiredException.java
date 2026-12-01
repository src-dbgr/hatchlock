package com.sam.key.vault;

/**
 * An imported token was created with another salt or other Argon2id parameters than the
 * vault's own tokens, and the vault has no key for it yet. Its key has to be derived once
 * from the master passphrase: call
 * {@link VaultService#importToken(EntryDraft, com.sam.key.token.Token, com.sam.key.crypto.Secret)}
 * with the master.
 */
public final class MasterRequiredException extends IllegalArgumentException {

    public MasterRequiredException() {
        super("This token was created outside the vault; enter the master passphrase to import it");
    }
}
