package app.hatchlock;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The shipped jar itself (target/hatchlock.jar, after the shade), loaded without the test class path: the shade
 * keeps only the classes the app uses and only the ICU4J data files that UTS 46 and the skeletons of UTS 39 need
 * (pom.xml). If a later ICU4J or another use of it needs a file that the filter drops, a conversion fails here, not
 * in a release.
 */
class ShadedJarIT {

    private static Path jar() {
        Path jar = Path.of(System.getProperty("hatchlock.jar", "target/hatchlock.jar"));
        assertTrue(Files.isRegularFile(jar), jar + " missing");
        return jar;
    }

    @Test
    void idnaAndThePublicSuffixListWorkInTheShadedJar() throws Exception {
        try (URLClassLoader loader = new URLClassLoader(new URL[]{jar().toUri().toURL()},
                ClassLoader.getPlatformClassLoader())) {
            Class<?> origin = Class.forName("app.hatchlock.vault.Origin", true, loader);
            assertNotSame(getClass().getClassLoader(), origin.getClassLoader());
            Method parse = origin.getMethod("parse", String.class);
            Method host = origin.getMethod("host");
            String[][] vectors = {
                    {"https://faß.de/", "xn--fa-hia.de"},
                    {"https://βόλος.com/", "xn--nxasmm1c.com"},
                    {"https://نامه\u200Cای.com/", "xn--mgba3gch31f060k.com"},
                    {"https://אב.example/", "xn--4dbc.example"},
                    {"https://example\uFF0Ecom/", "example.com"},
                    {"https://ü-.example/", "xn----dha.example"},
                    {"https://xn--fa-hia.de/", "xn--fa-hia.de"},
            };
            for (String[] vector : vectors) {
                Optional<?> parsed = (Optional<?>) parse.invoke(null, vector[0]);
                assertEquals(vector[1], host.invoke(parsed.orElseThrow()), vector[0]);
            }
            assertEquals(Optional.empty(), parse.invoke(null, "https://a\u200Db.example/"));
            assertEquals(Optional.empty(), parse.invoke(null, "https://a\u05D0.example/"));

            Class<?> list = Class.forName("app.hatchlock.vault.PublicSuffixList", true, loader);
            Method get = list.getDeclaredMethod("get");
            get.setAccessible(true);
            Object psl = get.invoke(null);
            Method registrableDomain = list.getDeclaredMethod("registrableDomain", String.class);
            registrableDomain.setAccessible(true);
            assertEquals("alice.github.io", registrableDomain.invoke(psl, "www.alice.github.io"));
            assertEquals("example.co.uk", registrableDomain.invoke(psl, "www.example.co.uk"));

            // the confusable skeletons of UTS 39 (SpoofChecker) need confusables.cfu
            Class<?> lookalikes = Class.forName("app.hatchlock.vault.Lookalikes", true, loader);
            Method skeleton = lookalikes.getDeclaredMethod("skeleton", String.class, int.class);
            skeleton.setAccessible(true);
            assertEquals(skeleton.invoke(null, "github.com", 10), skeleton.invoke(null, "xn--gthub-n2e.com", 17));
            assertEquals(skeleton.invoke(null, "paypal.com", 10), skeleton.invoke(null, "paypa1.com", 10));
        }
    }
}
