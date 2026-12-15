package app.hatchlock;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.ToolProvider;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The decision of packaging/Package.java whether a run builds the installers or only the app image: installers
 * only with --installers, and then only in CI or with --allow-local-installers (a local .dmg build has replaced
 * an installed /Applications/Hatchlock.app with a development build). Compiles the single-file program and calls
 * its {@code mode} method; nothing runs jpackage.
 */
class PackageModeTest {

    private static final Map<String, String> LOCAL = Map.of();
    private static final Map<String, String> GITHUB = Map.of("GITHUB_ACTIONS", "true");
    private static final Map<String, String> CI = Map.of("CI", "true");

    private static Method mode;
    private static Class<?> packageClass;

    @BeforeAll
    static void compilePackageJava(@TempDir Path classes) throws Exception {
        int exit = ToolProvider.getSystemJavaCompiler().run(null, null, null,
                "-d", classes.toString(), Path.of("packaging", "Package.java").toString());
        assertEquals(0, exit, "packaging/Package.java does not compile");
        // not closed: the test calls into the class after this method
        @SuppressWarnings("resource")
        URLClassLoader loader = new URLClassLoader(new URL[] {classes.toUri().toURL()}, null);
        packageClass = loader.loadClass("Package");
        mode = packageClass.getDeclaredMethod("mode", Set.class, Map.class);
        mode.setAccessible(true);
    }

    private static String mode(Map<String, String> env, String... options) throws Exception {
        try {
            return mode.invoke(null, Set.of(options), env).toString();
        } catch (InvocationTargetException e) {
            throw (Exception) e.getCause();
        }
    }

    private static String refusal(Map<String, String> env, String... options) {
        return assertThrows(IllegalArgumentException.class, () -> mode(env, options)).getMessage();
    }

    @Test
    void withoutOptionsOnlyTheAppImageIsBuiltEvenInCi() throws Exception {
        assertEquals("IMAGE_ONLY", mode(LOCAL));
        assertEquals("IMAGE_ONLY", mode(LOCAL, "--no-build"));
        assertEquals("IMAGE_ONLY", mode(GITHUB, "--no-build"));
        assertEquals("IMAGE_ONLY", mode(CI));
    }

    @Test
    void imageOnlyStaysAnAliasOfTheDefault() throws Exception {
        assertEquals("IMAGE_ONLY", mode(LOCAL, "--image-only"));
        assertEquals("IMAGE_ONLY", mode(LOCAL, "--no-build", "--image-only"));
    }

    @Test
    void installersAreBuiltInCi() throws Exception {
        assertEquals("INSTALLERS", mode(GITHUB, "--no-build", "--installers"));
        assertEquals("INSTALLERS", mode(CI, "--installers"));
        assertEquals("INSTALLERS", mode(Map.of("CI", "TRUE"), "--installers"));
        assertEquals("INSTALLERS", mode(GITHUB, "--installers", "--require-msi"));
    }

    @Test
    void installersAreRefusedLocallyWithoutTheConfirmation() {
        String message = refusal(LOCAL, "--installers");
        assertTrue(message.contains("--allow-local-installers"), message);
        assertTrue(message.contains("/Applications/Hatchlock.app"), message);
        refusal(Map.of("CI", "false", "GITHUB_ACTIONS", ""), "--installers");
        refusal(Map.of("CI", "1"), "--installers");
    }

    @Test
    void installersAreBuiltLocallyOnlyWithTheConfirmation() throws Exception {
        assertEquals("INSTALLERS", mode(LOCAL, "--installers", "--allow-local-installers"));
    }

    @Test
    void contradictingOrStrayOptionsAreRefused() {
        refusal(GITHUB, "--installers", "--image-only");
        // the confirmation alone builds nothing more and must not look as if it did
        refusal(LOCAL, "--allow-local-installers");
        refusal(GITHUB, "--require-msi");
    }

    @Test
    void theReleaseWorkflowAsksForTheInstallers() throws Exception {
        String release = Files.readString(Path.of(".github", "workflows", "release.yml"));
        assertTrue(release.contains("java packaging/Package.java --no-build --installers"), "release.yml");
        assertFalse(release.contains("--allow-local-installers"), "CI must not need the local override");
    }

    /** The start refusal is shown in the browser only for the app's own launcher, which Package names. */
    @Test
    void theAppLauncherHasTheNameMainExpects() throws Exception {
        var appName = packageClass.getDeclaredField("APP_NAME");
        appName.setAccessible(true);
        assertEquals(Main.APP_LAUNCHER, appName.get(null));
    }
}
