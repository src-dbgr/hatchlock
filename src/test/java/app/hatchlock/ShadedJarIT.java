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
            assertEquals(skeleton.invoke(null, "github.com", 10), skeleton.invoke(null, "a-.xn--gthub-n4a.com", 20)
                    .toString().substring(3));
        }
    }

    /**
     * ICU's Bidi classes refer to java.awt.font (java.desktop), which the runtime image does not have; SpoofChecker
     * needs them only for getBidiSkeleton. The shade leaves them out, and nothing in the jar may need them.
     */
    /**
     * The lookalike check with the shipped jar in a JVM limited to the runtime image's modules (Package.MODULES):
     * what the jlinked image can load. Fails if ICU needs a module the image does not have.
     */
    @Test
    void theLookalikeCheckRunsWithTheModulesOfTheRuntimeImage() throws Exception {
        String source = Files.readString(Path.of("packaging/Package.java"));
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("MODULES = List\\.of\\(([^)]*)\\)").matcher(source);
        assertTrue(m.find(), "Package.MODULES not found");
        String modules = m.group(1).replace("\"", "").replace(" ", "");
        Path launcher = Path.of(System.getProperty("java.home"), "bin", "java");
        String classPath = jar() + java.io.File.pathSeparator + Path.of("target", "test-classes");
        Process process = new ProcessBuilder(launcher.toString(), "--limit-modules", modules, "-cp", classPath,
                "app.hatchlock.vault.LookalikeModuleCheck").redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        assertEquals(0, process.waitFor(), output);
        assertFalse(output.contains("WRONG") || output.contains("NoClassDefFoundError"), output);
    }

    @Test
    void theJarHasNoBidiClassesAndNeedsNoJavaDesktop() throws Exception {
        try (java.util.zip.ZipFile zip = new java.util.zip.ZipFile(jar().toFile())) {
            assertTrue(zip.stream().noneMatch(e -> e.getName().startsWith("com/ibm/icu/text/Bidi")),
                    "ICU's Bidi classes are in the jar");
            assertNotNull(zip.getEntry("com/ibm/icu/text/SpoofChecker.class"));
        }
        java.util.spi.ToolProvider jdeps = java.util.spi.ToolProvider.findFirst("jdeps").orElseThrow();
        java.io.StringWriter out = new java.io.StringWriter();
        int status = jdeps.run(new java.io.PrintWriter(out), new java.io.PrintWriter(out), "--multi-release", "25",
                "--ignore-missing-deps", "--print-module-deps", jar().toString());
        assertEquals(0, status, out.toString());
        assertFalse(out.toString().contains("java.desktop"), out.toString());
        // and the lookalike check runs in a fresh class loader without them
        try (URLClassLoader loader = new URLClassLoader(new URL[]{jar().toUri().toURL()},
                ClassLoader.getPlatformClassLoader())) {
            Class<?> lookalikes = Class.forName("app.hatchlock.vault.Lookalikes", true, loader);
            Method of = lookalikes.getDeclaredMethod("of", java.util.Collection.class);
            of.setAccessible(true);
            Object table = of.invoke(null, java.util.List.of("github.com", "paypal.com"));
            Method find = lookalikes.getDeclaredMethod("find", String.class);
            find.setAccessible(true);
            for (String host : new String[]{"xn--gthub-n4a.com", "google.paypa1.com", "github.com.evil.example"}) {
                assertNotNull(find.invoke(table, host), host);
            }
        }
    }
}
