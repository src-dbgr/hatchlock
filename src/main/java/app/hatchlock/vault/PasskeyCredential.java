package app.hatchlock.vault;

import java.util.List;

/**
 * What a WebAuthn ceremony needs of one passkey slot: its slot id (as in {@link SlotInfo#id}), its credential id and PRF salt, public parameters of the
 * slot. Before the unlock they are read from the file and not yet verified, and {@code transports} (in the
 * encrypted meta record) is empty.
 */
public record PasskeyCredential(String slotId, byte[] credentialId, byte[] prfSalt, List<String> transports) {

    public PasskeyCredential {
        credentialId = credentialId.clone();
        prfSalt = prfSalt.clone();
        transports = List.copyOf(transports);
    }

    @Override
    public byte[] credentialId() {
        return credentialId.clone();
    }

    @Override
    public byte[] prfSalt() {
        return prfSalt.clone();
    }
}
