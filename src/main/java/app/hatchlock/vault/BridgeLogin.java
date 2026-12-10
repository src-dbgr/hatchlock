package app.hatchlock.vault;

import java.util.Objects;

/**
 * What the browser bridge lists of a login (docs/concepts/browser-extension.md 5.1): its title, username, the
 * re-prompt flag and whether it has a one-time code. Never a password, a hidden value or a website.
 */
public record BridgeLogin(String title, String username, boolean reprompt, boolean hasTotp) {

    public BridgeLogin {
        Objects.requireNonNull(title, "title");
        Objects.requireNonNull(username, "username");
    }
}
