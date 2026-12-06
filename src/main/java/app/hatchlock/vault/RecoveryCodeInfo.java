package app.hatchlock.vault;

import java.time.Instant;

/**
 * That a vault has a recovery code, never the code itself: its sequence number (1 for the first
 * code, one more for each new one; printed on the sheet) and when it was created.
 *
 * @param created null if the slot's meta record does not say
 */
public record RecoveryCodeInfo(long sequence, Instant created) {
}
