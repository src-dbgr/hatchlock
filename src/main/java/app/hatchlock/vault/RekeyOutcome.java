package app.hatchlock.vault;

import java.time.Instant;

/**
 * What a re-key did (concept unlock-and-recovery, 9.2): when, how many entries are on the rotation list, how many
 * passkey and device slots it removed (a re-key keeps none of them in this version), and the number of the new
 * recovery code.
 *
 * @param since            the time of the re-key, the {@code since} of the rotation list
 * @param open             entries on the rotation list: every entry of the vault at the re-key
 * @param removedPasskeys  passkey slots that no longer open the vault
 * @param removedDevices   device slots that no longer open the vault
 * @param recoverySequence the number of the new recovery code
 */
public record RekeyOutcome(Instant since, int open, int removedPasskeys, int removedDevices, long recoverySequence) {
}
