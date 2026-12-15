package app.hatchlock;

import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Optional;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class JvmOptionsTest {

    /** On Windows the JVM and the launcher read the variables in any case; ProcessBuilder's map does not. */
    @Test
    void onWindowsVariablesMatchInAnyCase() {
        Map<String, String> environment = new HashMap<>(Map.of(
                "java_tool_options", "-x", "_Java_Options", "-x", "Jdk_Java_Options", "-x", "PATH", "p"));
        assertEquals(JvmOptions.VARIABLES, JvmOptions.setVariables(environment, true));
        assertEquals(List.of(), JvmOptions.setVariables(environment, false), "case matters elsewhere");

        Map<String, String> elsewhere = new HashMap<>(environment);
        JvmOptions.removeVariables(elsewhere, false);
        assertEquals(environment, elsewhere);

        JvmOptions.removeVariables(environment, true);
        assertEquals(Map.of("PATH", "p"), environment);
    }

    @Test
    void exactNamesMatchEverywhere() {
        Map<String, String> environment = new HashMap<>(Map.of("_JAVA_OPTIONS", "-x", "HOME", "h"));
        assertEquals(List.of("_JAVA_OPTIONS"), JvmOptions.setVariables(environment, false));
        JvmOptions.removeVariables(environment, false);
        assertEquals(Map.of("HOME", "h"), environment);
    }

    /** Every option that loads code is found by its prefix, once; ordinary options are not. */
    @Test
    void codeLoadingOptionsAreFoundByPrefix() {
        List<String> arguments = List.of("-javaagent:/a.jar", "-javaagent:/b.jar", "-agentlib:jdwp=x", "-agentpath:/a.so",
                "-Xrunhprof", "-Xbootclasspath/a:/x", "--patch-module=java.base=/x", "-Djdk.module.patch.0=x",
                "--module-path=/x", "--upgrade-module-path=/x", "-Djava.system.class.loader=X",
                "-Djava.security.properties=/x", "-Dorg.sqlite.lib.path=/x", "-Dcom.sun.management.jmxremote",
                "-Djava.util.logging.config.class=X", "-XX:StartFlightRecording", "-XX:FlightRecorderOptions=x");
        List<String> found = JvmOptions.weakenings(List.of(), arguments);
        assertEquals(JvmOptions.CODE_LOADING_OPTIONS.stream().map(option -> option + "...").toList(), found);

        assertEquals(List.of(), JvmOptions.weakenings(List.of(), List.of("-Xmx2g", "-Djava.library.path=/app",
                "-Djpackage.app-path=/app/hatch", "-Dfile.encoding=UTF-8", "--enable-native-access=ALL-UNNAMED")));
    }

    /** A packaged JVM's class path is exactly the jar this class came from: nothing ahead of it, nothing else. */
    @Test
    void aPackagedClassPathIsOnlyTheAppsJar() throws Exception {
        Path dir = Files.createTempDirectory("classpath");
        try {
            Path jar = Files.createFile(dir.resolve("hatchlock.jar"));
            Optional<Path> source = Optional.of(jar);
            assertTrue(JvmOptions.packagedClassPathIntact(jar.toString(), source));
            assertTrue(JvmOptions.packagedClassPathIntact(dir.resolve("x/../hatchlock.jar").toString(), source),
                    "compared normalised");
            assertFalse(JvmOptions.packagedClassPathIntact("/evil.jar" + File.pathSeparator + jar, source));
            assertFalse(JvmOptions.packagedClassPathIntact(jar + File.pathSeparator + "/evil.jar", source));
            assertFalse(JvmOptions.packagedClassPathIntact(dir.resolve("other.jar").toString(), source));
            assertFalse(JvmOptions.packagedClassPathIntact("", source));
            assertFalse(JvmOptions.packagedClassPathIntact(null, source));
            assertFalse(JvmOptions.packagedClassPathIntact(jar.toString(), Optional.empty()));
        } finally {
            try (var files = Files.walk(dir)) {
                files.sorted(java.util.Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
            }
        }
    }
}
