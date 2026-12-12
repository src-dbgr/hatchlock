package app.hatchlock.vault;

/**
 * What the forget step after a re-key did (concept unlock-and-recovery, 9.3): it removed the previous passwords of
 * the entries that were on the rotation list and closed the list.
 *
 * @param previousRemoved   previous passwords removed from the history
 * @param stillOld          entries whose current password was still set before the re-key (or at an unknown time):
 *                          they keep it, and a generated one keeps the former data key in the keyring
 * @param keysKept          keys the keyring still holds because a current password needs them: the former data key
 *                          while a generated password from before the re-key is still current, and keys of tokens
 *                          made outside the vault; 0 means the file holds nothing derived from a former data key
 */
public record ForgetOutcome(int previousRemoved, int stillOld, int keysKept) {
}
