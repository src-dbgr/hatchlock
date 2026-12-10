package app.hatchlock.bridge.host;

import java.util.List;

/**
 * The extension ids that a host manifest allows (docs/concepts/browser-extension.md 10.1, 10.2): the only place
 * they are written down. The browser starts the relay only for these ids ({@code allowed_origins},
 * {@code allowed_extensions}); the relay passes the caller on, and the app binds pairings to it.
 * <p>
 * <b>PLACEHOLDERS.</b> The store listings do not exist yet, so the ids below are placeholders of the right syntax
 * and no published extension has them. They are replaced by the ids of the Chrome Web Store, Microsoft Edge Add-ons
 * and Firefox AMO listings before the extension is released. While {@link #PLACEHOLDERS} is true, setup
 * registers no browser at all ({@code BrowserHosts}): a Firefox add-on id is a free string that anyone could claim
 * for an add-on of their own, which would then become the canonical caller.
 */
public final class ExtensionIds {

    /** True while the ids below are placeholders. */
    public static final boolean PLACEHOLDERS = true;

    /** PLACEHOLDER: the id of the Chrome Web Store listing (used by Chrome, Brave and Chromium). */
    public static final String CHROME_WEB_STORE = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    /** PLACEHOLDER: the id of the Microsoft Edge Add-ons listing (it can differ from the Chrome Web Store's). */
    public static final String EDGE_ADD_ONS = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    /** PLACEHOLDER: the add-on id of the Firefox build ({@code browser_specific_settings.gecko.id}). */
    public static final String FIREFOX = "browser@hatchlock.invalid";

    private ExtensionIds() {
    }

    /** {@code allowed_origins} of the Chromium browsers' manifests: both store ids, since Edge also installs from the Chrome Web Store. */
    public static List<String> chromiumOrigins() {
        return List.of("chrome-extension://" + CHROME_WEB_STORE + "/", "chrome-extension://" + EDGE_ADD_ONS + "/");
    }

    /** {@code allowed_extensions} of Firefox's manifest. */
    public static List<String> firefoxExtensions() {
        return List.of(FIREFOX);
    }
}
