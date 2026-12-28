package app.hatchlock.vault;

import java.util.List;

/**
 * What the web app needs to create a passkey for the vault ({@link VaultService#offerPasskey}); nothing is
 * written yet.
 *
 * @param userId   16 random bytes, the WebAuthn {@code user.id}: fresh for every passkey, so that none replaces
 *                 another one on the authenticator (concept unlock-and-recovery 7.1)
 * @param prfSalt  32 random bytes, the PRF salt of the new slot
 * @param existing the credential ids the vault has already, which must not be created again
 */
public record PasskeyOffer(byte[] userId, byte[] prfSalt, List<byte[]> existing) {
}
