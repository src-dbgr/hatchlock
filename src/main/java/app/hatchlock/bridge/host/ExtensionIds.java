package app.hatchlock.bridge.host;

import java.util.List;

/**
 * The extension ids that a host manifest allows (docs/concepts/browser-extension.md 10.1, 10.2): the only place
 * they are written down. The browser starts the relay only for these ids ({@code allowed_origins},
 * {@code allowed_extensions}); the relay passes the caller on, and the app binds pairings to it. There are two sets:
 * <ul>
 *   <li><b>Store ids</b>, for the published extension. <b>PLACEHOLDERS:</b> the store listings do not exist yet,
 *       so these ids are placeholders of the right syntax and no published extension has them. They are replaced
 *       by the ids of the Chrome Web Store, Microsoft Edge Add-ons and Firefox AMO listings before the extension is
 *       released. While {@link #PLACEHOLDERS} is true, setup registers no browser with them ({@code BrowserHosts}):
 *       a Firefox add-on id is a free string that anyone could claim for an add-on of their own, which would then
 *       become the canonical caller.</li>
 *   <li><b>Development ids</b>, fixed by the extension's repository for its unpacked development build: the
 *       Chromium id follows from the public development key committed there, the Firefox id is the GUID in its
 *       manifest. They are registered only on request ({@code hatch browser setup --dev}): anyone who loads an
 *       unpacked extension with that public key, or claims the GUID on AMO before the extension is published
 *       there, is the same caller.</li>
 * </ul>
 */
public final class ExtensionIds {

    /** True while the store ids below are placeholders. */
    public static final boolean PLACEHOLDERS = true;

    /** PLACEHOLDER: the id of the Chrome Web Store listing (used by Chrome, Brave and Chromium). */
    public static final String CHROME_WEB_STORE = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    /** PLACEHOLDER: the id of the Microsoft Edge Add-ons listing (it can differ from the Chrome Web Store's). */
    public static final String EDGE_ADD_ONS = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    /** PLACEHOLDER: the add-on id of the Firefox build ({@code browser_specific_settings.gecko.id}). */
    public static final String FIREFOX = "browser@hatchlock.invalid";

    /** The id of the unpacked development build in every Chromium browser (from its public development key). */
    public static final String DEVELOPMENT_CHROMIUM = "mhcopiloajlhhfohjljlihddjfkhhnij";
    /** The add-on id of the development build in Firefox ({@code browser_specific_settings.gecko.id}). */
    public static final String DEVELOPMENT_FIREFOX = "{886c2afe-c3e4-4e42-aef0-1959e5d81be4}";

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

    /** {@code allowed_origins} of the Chromium browsers' development manifests: the development id only. */
    public static List<String> developmentChromiumOrigins() {
        return List.of("chrome-extension://" + DEVELOPMENT_CHROMIUM + "/");
    }

    /** {@code allowed_extensions} of Firefox's development manifest: the development id only. */
    public static List<String> developmentFirefoxExtensions() {
        return List.of(DEVELOPMENT_FIREFOX);
    }
}
