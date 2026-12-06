package app.hatchlock.vault;

import java.util.Collection;

/**
 * The invariant of the slot set (concept, section 5.1; docs/vault-format-6.md, 4.6), checked
 * on every change of the slot set in the same transaction:
 * <ul>
 *   <li>at most one master slot, at most one recovery slot, at most {@value #MAX_PASSKEYS}
 *       passkey slots and {@value #MAX_DEVICES} device slots;</li>
 *   <li>allowed sets: {@code {M, R}}, {@code {M, R, P…}}, {@code {R, P…}}, each with any number of
 *       device slots: exactly one recovery slot, and a master or a passkey besides it;</li>
 *   <li>{@code {M}} (with device slots) only while the mandatory recovery code is due (the state key
 *       {@code recoveryCode}): the transient set of a vault updated from format 5, or created by the
 *       first builds of format 6, until the mandatory step (concept 5.4) commits the recovery slot.
 *       New vaults are never {@code {M}}: they are created with their recovery code.</li>
 * </ul>
 * Consequences (concept 5.1, 2): the recovery code can be replaced, never removed; the master can be
 * removed only while a passkey remains; the last passkey of {@code {R, P}} only after a master was set.
 */
final class SlotPolicy {

    static final int MAX_PASSKEYS = 16;
    static final int MAX_DEVICES = 16;

    private SlotPolicy() {
    }

    /**
     * @param recoveryCodeDue whether a set without recovery slot ({@code {M}}) is allowed: true
     *                        while the mandatory recovery code is still to be created
     * @throws SlotPolicyException if the set is not allowed
     */
    static void check(Collection<Slot> slots, boolean recoveryCodeDue) {
        int master = 0;
        int passkeys = 0;
        int recovery = 0;
        int devices = 0;
        for (Slot slot : slots) {
            switch (slot.knownKind().orElse(null)) {
                case MASTER -> master++;
                case PASSKEY -> passkeys++;
                case RECOVERY -> recovery++;
                case DEVICE -> devices++;
                case null -> throw new SlotPolicyException("The vault has a slot of a kind this version does not know");
            }
        }
        if (master > 1 || recovery > 1 || passkeys > MAX_PASSKEYS || devices > MAX_DEVICES) {
            throw new SlotPolicyException("Too many slots of one kind (master " + master + ", recovery " + recovery
                    + ", passkeys " + passkeys + ", devices " + devices + ")");
        }
        boolean complete = recovery == 1 && (master == 1 || passkeys >= 1);
        boolean transientMaster = recovery == 0 && master == 1 && passkeys == 0 && recoveryCodeDue;
        if (!complete && !transientMaster) {
            throw new SlotPolicyException(recovery == 0
                    ? "The vault needs a recovery code and a master passphrase or a passkey"
                    : "The vault needs a master passphrase or a passkey besides its recovery code");
        }
    }
}
