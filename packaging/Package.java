import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import javax.xml.parsers.DocumentBuilderFactory;

/**
 * Builds the native packages of Hatchlock with jpackage: a bundled, jlinked Java runtime,
 * so users need neither Java nor Maven nor Node.
 * <p>
 * Run from the project root with the JDK from mise.toml (Java 25):
 * <pre>
 *   java packaging/Package.java               # mvn package -DskipTests + packages
 *   java packaging/Package.java --no-build    # use the existing target/hatchlock.jar
 *   java packaging/Package.java --image-only  # only the app image (quick local check)
 *   java packaging/Package.java --require-msi # Windows: fail instead of falling back to the zip only
 *   java packaging/Package.java --measure-relay # the relay's start with and without its AOT cache
 *   java packaging/Package.java --print-version
 *   java packaging/Package.java --help
 * </pre>
 * Output in target/dist:
 * <ul>
 *   <li>macOS: hatchlock-VERSION-macos-ARCH.dmg</li>
 *   <li>Windows: hatchlock-VERSION-windows-x64.zip (app image) and .msi if WiX is installed
 *       (with --require-msi a missing .msi is an error)</li>
 *   <li>Linux: hatchlock-VERSION-linux-x64.deb and .tar.gz (app image)</li>
 * </ul>
 * The hardening JVM flags are read from {@code HardenedJvm.FLAGS} in the built jar and baked
 * into the launchers, so the packaged app starts hardened and never relaunches itself (the
 * runtime image has no bin/java to relaunch with anyway).
 * <p>
 * The relay launcher {@code hatchlock-bridge} gets an AOT cache ({@code hatchlock-bridge.aot}, JDK 25) made from a
 * training run of the image's own relay; see RelayCache.java next to this file (DESIGN.md 9.19).
 */
public class Package {

    static final String APP_NAME = "Hatchlock";
    static final String CLI_NAME = "hatch";
    static final String PACKAGE_NAME = "hatchlock";
    static final String VENDOR = "src-dbgr";
    static final String DESCRIPTION = "Local, hardened password manager";
    static final String ABOUT_URL = "https://github.com/src-dbgr/hatchlock";
    static final String MAIN_CLASS = "app.hatchlock.Main";
    /** The relay of the browser bridge, started by the browser as its native messaging host. */
    static final String RELAY_NAME = "hatchlock-bridge";
    static final String RELAY_CLASS = "app.hatchlock.bridge.relay.Relay";
    static final String JAR = "hatchlock.jar";
    // fixed forever: lets a newer .msi replace an installed older version (new for the name
    // Hatchlock; the one of Seed Perm was only used by pre-1.0 release candidates)
    static final String WINDOWS_UPGRADE_UUID = "d7ad8b00-d520-474b-b82f-45caa7ea8dfe";

    /**
     * The runtime modules, for all three launchers (the relay {@code hatchlock-bridge} runs from the same jar and
     * needs java.base and jdk.net, both covered). jdeps --print-module-deps on the shaded jar reports
     * java.base, java.management, java.net.http, java.sql, jdk.httpserver and jdk.net (the peer
     * check of the browser bridge socket; java.sql pulls in java.logging and java.xml). jdk.charsets adds the console code pages of Windows (e.g. IBM850) and other
     * legacy encodings for System.out. Checked against jdeps on every build.
     */
    static final List<String> MODULES = List.of("java.base", "java.management", "java.net.http", "java.sql", "jdk.httpserver", "jdk.net", "jdk.charsets");

    enum Os { MAC, WINDOWS, LINUX }

    static final Os OS = detectOs();
    static final Path ROOT = Path.of("").toAbsolutePath();
    static final Path TARGET = ROOT.resolve("target");
    static final Path WORK = TARGET.resolve("jpackage");
    static final Path DIST = TARGET.resolve("dist");

    static final String USAGE = """
            Usage: java packaging/Package.java [options]   (from the project root)

            Builds the native packages for this OS into target/dist.

              (no option)      mvn package -DskipTests, then the packages
              --no-build       use the existing target/hatchlock.jar (e.g. after mvn verify)
              --image-only     only the app image in target/jpackage/image (quick local check)
              --require-msi    Windows: fail if no .msi can be built (default: warn, zip only)
              --measure-relay  only measure the relay of the existing app image: start to its first
                               status answer with and without its AOT cache, and check that the
                               JVM uses the cache (fails if not)
              --print-version  print the version from pom.xml and exit
              --help           print this help and exit
            """;

    public static void main(String[] args) throws Exception {
        Set<String> options = Set.of(args);
        for (String option : options) {
            if (!Set.of("--no-build", "--image-only", "--require-msi", "--measure-relay", "--print-version", "--help")
                    .contains(option)) {
                fail("Unknown option " + option + "\n\n" + USAGE);
            }
        }
        if (options.contains("--help")) {
            System.out.print(USAGE);
            return;
        }
        if (!Files.isRegularFile(ROOT.resolve("pom.xml"))) {
            fail("Run this from the project root (where pom.xml is).");
        }
        String version = pomVersion();
        if (options.contains("--print-version")) {
            System.out.println(version);
            return;
        }
        String appVersion = numericVersion(version);
        if (options.contains("--measure-relay")) {
            Path image = WORK.resolve("image").resolve(OS == Os.MAC ? APP_NAME + ".app" : APP_NAME);
            if (!Files.isDirectory(image)) {
                fail("No app image in " + image + " - build it first (--image-only).");
            }
            RelayCache.measure(image, 9);
            return;
        }

        if (!options.contains("--no-build")) {
            run(ROOT, maven("-B", "-q", "package", "-DskipTests"));
        }
        Path jar = TARGET.resolve(JAR);
        if (!Files.isRegularFile(jar)) {
            fail("Missing " + jar + " - build it with mvn package or drop --no-build.");
        }

        checkModules(jar);
        List<String> flags = hardeningFlags(jar);
        List<String> relayFlags = relayFlags(jar);
        System.out.println("Version " + version + " (package version " + appVersion + "), " + OS + " " + arch());
        System.out.println("Modules: " + String.join(",", MODULES));
        System.out.println("JVM options: " + String.join(" ", flags));
        System.out.println("Relay JVM options: " + String.join(" ", relayFlags));

        deleteRecursively(WORK);
        deleteRecursively(DIST);
        Files.createDirectories(DIST);
        Path input = Files.createDirectories(WORK.resolve("input"));
        Files.copy(jar, input.resolve(JAR));
        // license and third-party notices next to the jar, in every package (dmg, msi, deb, zip, tar.gz)
        for (String notice : List.of("NOTICE", "LICENSE", "THIRD-PARTY-LICENSES")) {
            Files.copy(ROOT.resolve(notice), input.resolve(notice));
        }

        Path image = appImage(input, appVersion, flags, relayFlags);
        makeOwnerWritable(image);
        long cache = RelayCache.create(image);
        if (OS == Os.MAC) {
            // jpackage signed the bundle ad hoc; the cache is a new file in it
            run(ROOT, List.of("codesign", "--sign", "-", "--force", image.toString()));
            run(ROOT, List.of("codesign", "--verify", "--strict", image.toString()));
        }
        System.out.printf(Locale.ROOT, "App image: %s, %.1f MB (%.1f MB of it the relay's AOT cache)%n", image,
                size(image) / 1e6, cache / 1e6);
        if (options.contains("--image-only")) {
            return;
        }

        String base = PACKAGE_NAME + "-" + version + "-" + osName() + "-" + arch();
        switch (OS) {
            case MAC -> {
                installer("dmg", image, appVersion, base);
                checkJarTimeInDmg(image, DIST.resolve(base + ".dmg"));
            }
            case LINUX -> {
                archive(image, DIST.resolve(base + ".tar.gz"));
                installer("deb", image, appVersion, base);
                checkJarTimeInDeb(image, DIST.resolve(base + ".deb"));
            }
            case WINDOWS -> {
                archive(image, DIST.resolve(base + ".zip"));
                try {
                    installer("msi", image, appVersion, base);
                } catch (IllegalStateException e) {
                    // jpackage needs the WiX toolset for .msi; the zip is the portable fallback,
                    // except for a release (--require-msi), which must ship the installer
                    if (options.contains("--require-msi")) {
                        fail("No .msi built (is WiX installed?): " + e.getMessage());
                    }
                    System.err.println("WARNING: no .msi built (is WiX installed?) - only the zip: " + e.getMessage());
                }
                if (Files.isRegularFile(DIST.resolve(base + ".msi"))) {
                    checkJarTimeInMsi(image, DIST.resolve(base + ".msi"));
                }
            }
        }
        System.out.println("Packages in " + ROOT.relativize(DIST) + ":");
        try (Stream<Path> files = Files.list(DIST)) {
            files.sorted().forEach(file -> System.out.println("  " + file.getFileName()));
        }
    }

    /**
     * The app icon in the format jpackage expects on this OS. All three are rendered from
     * packaging/icons/icon.svg (the egg-padlock mark on the macOS icon grid) by
     * packaging/icons/render-icons.mjs.
     */
    static Path icon() {
        String file = switch (OS) {
            case MAC -> "icon.icns";
            case WINDOWS -> "icon.ico";
            case LINUX -> "icon.png";
        };
        return Path.of("packaging", "icons", file).toAbsolutePath();
    }

    /**
     * The application image: the three launchers (the app, {@code hatch} and the relay {@code hatchlock-bridge}),
     * the app jar and the jlinked runtime.
     */
    static Path appImage(Path input, String appVersion, List<String> flags, List<String> relayFlags) throws Exception {
        Path cliProperties = WORK.resolve(CLI_NAME + ".properties");
        // the command line launcher: same jar, class and JVM options as the main launcher
        Files.writeString(cliProperties, switch (OS) {
            case WINDOWS -> "win-console=true\nwin-shortcut=false\nwin-menu=false\n";
            case LINUX -> "linux-shortcut=false\n";
            case MAC -> "";
        });
        Path relayProperties = WORK.resolve(RELAY_NAME + ".properties");
        // the relay: its own main class and JVM options (a short start, no hardened restart: it never sees a
        // secret in clear but the pairing key once); a console program on Windows, since the browser talks to it
        // through standard input and output; no shortcut or menu entry anywhere
        Files.writeString(relayProperties, "main-class=" + RELAY_CLASS + "\n"
                + "java-options=" + String.join(" ", relayFlags) + " " + RelayCache.OPTION + "\n"
                + switch (OS) {
                    case WINDOWS -> "win-console=true\nwin-shortcut=false\nwin-menu=false\n";
                    case LINUX -> "linux-shortcut=false\n";
                    case MAC -> "";
                });

        List<String> command = new ArrayList<>(List.of(
                "--type", "app-image",
                "--dest", WORK.resolve("image").toString(),
                "--name", APP_NAME,
                "--app-version", appVersion,
                "--vendor", VENDOR,
                "--description", DESCRIPTION,
                "--copyright", "Licensed under the GPL-3.0",
                "--input", input.toString(),
                "--main-jar", JAR,
                "--main-class", MAIN_CLASS,
                "--add-modules", String.join(",", MODULES),
                "--jlink-options", "--strip-debug --no-man-pages --no-header-files --strip-native-commands",
                "--add-launcher", CLI_NAME + "=" + cliProperties,
                "--add-launcher", RELAY_NAME + "=" + relayProperties));
        for (String flag : flags) {
            command.add("--java-options");
            command.add(flag);
        }
        if (OS == Os.MAC) {
            command.addAll(List.of("--mac-package-identifier", "app.hatchlock"));
        }
        command.addAll(List.of("--icon", icon().toString()));
        jpackage(command);
        Path dir = WORK.resolve("image");
        return dir.resolve(OS == Os.MAC ? APP_NAME + ".app" : APP_NAME);
    }

    /** An installer built from the app image, renamed to {@code base.type} in target/dist. */
    static void installer(String type, Path image, String appVersion, String base) throws Exception {
        Path out = WORK.resolve("installer-" + type);
        List<String> command = new ArrayList<>(List.of(
                "--type", type,
                "--app-image", image.toString(),
                "--dest", out.toString(),
                "--name", APP_NAME,
                "--app-version", appVersion,
                "--vendor", VENDOR,
                "--description", DESCRIPTION,
                "--about-url", ABOUT_URL));
        // run in jpackage's copy of the image: gives the jar its time back, which the relay's AOT cache checks
        Path resources = Files.createDirectories(WORK.resolve("resources-" + type));
        Path script = resources.resolve(APP_NAME + "-post-image." + (OS == Os.WINDOWS ? "wsf" : "sh"));
        Files.writeString(script, RelayCache.postImageScript(image));
        command.addAll(List.of("--resource-dir", resources.toString()));
        switch (OS) {
            // the GPL needs no acceptance: no license dialog in the .dmg/.msi, only the deb copyright file
            case LINUX -> command.addAll(List.of(
                    "--license-file", ROOT.resolve("LICENSE").toString(),
                    "--linux-package-name", PACKAGE_NAME,
                    "--linux-deb-maintainer", "hatchlock@users.noreply.github.com",
                    "--linux-app-category", "utils",
                    "--linux-menu-group", "Utility",
                    "--linux-shortcut"));
            case WINDOWS -> command.addAll(List.of(
                    "--win-per-user-install",
                    "--win-dir-chooser",
                    "--win-menu",
                    "--win-menu-group", APP_NAME,
                    "--win-shortcut-prompt",
                    "--win-upgrade-uuid", WINDOWS_UPGRADE_UUID));
            case MAC -> {
            }
        }
        jpackage(command);
        Path built;
        try (Stream<Path> files = Files.list(out)) {
            built = files.filter(file -> file.getFileName().toString().endsWith("." + type)).findFirst()
                    .orElseThrow(() -> new IllegalStateException("jpackage produced no ." + type));
        }
        Files.move(built, DIST.resolve(base + "." + type), StandardCopyOption.REPLACE_EXISTING);
    }

    /** The jar in the .dmg must have the image jar's time (the post-image script), else the cache is stale. */
    static void checkJarTimeInDmg(Path image, Path dmg) throws Exception {
        Path mount = WORK.resolve("dmg-check");
        Files.createDirectories(mount);
        run(ROOT, List.of("hdiutil", "attach", "-nobrowse", "-readonly", "-noverify", "-mountpoint", mount.toString(),
                dmg.toString()));
        try {
            RelayCache.checkJarTime(image, RelayCache.appFolder(mount.resolve(image.getFileName())).resolve(JAR),
                    dmg.getFileName().toString());
        } finally {
            run(ROOT, List.of("hdiutil", "detach", mount.toString()));
        }
    }

    /**
     * The jar of the .msi, unpacked by an administrative installation ({@code msiexec /a}, the files only, nothing
     * installed or registered), must have the image jar's time, else the cache is stale.
     */
    static void checkJarTimeInMsi(Path image, Path msi) throws Exception {
        Path unpacked = WORK.resolve("msi-check");
        deleteRecursively(unpacked);
        Files.createDirectories(unpacked);
        run(ROOT, List.of("msiexec", "/a", msi.toString(), "/qn", "TARGETDIR=" + unpacked));
        Path jar;
        try (Stream<Path> files = Files.walk(unpacked)) {
            jar = files.filter(file -> file.getFileName().toString().equals(JAR)).findFirst()
                    .orElseThrow(() -> new IllegalStateException("no " + JAR + " in " + msi));
        }
        RelayCache.checkJarTime(image, jar, msi.getFileName().toString());
    }

    /** The jar in the .deb must have the image jar's time (the post-image script), else the cache is stale. */
    static void checkJarTimeInDeb(Path image, Path deb) throws Exception {
        Process dpkg = new ProcessBuilder("dpkg-deb", "--fsys-tarfile", deb.toString())
                .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        long time;
        try (var tar = dpkg.getInputStream()) {
            time = RelayCache.tarEntryTime(tar, "/lib/app/" + JAR);
            tar.transferTo(OutputStream.nullOutputStream());
        }
        if (dpkg.waitFor() != 0) {
            fail("dpkg-deb --fsys-tarfile failed for " + deb);
        }
        long expected = Files.getLastModifiedTime(RelayCache.appFolder(image).resolve(JAR)).to(TimeUnit.SECONDS);
        RelayCache.checkJarTime(expected, time, deb.getFileName().toString());
    }

    static long size(Path dir) throws IOException {
        try (Stream<Path> files = Files.walk(dir)) {
            long total = 0;
            for (Path file : files.toList()) {
                if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    total += Files.size(file);
                }
            }
            return total;
        }
    }

    /** jdeps must not find a module that is missing in {@link #MODULES}. */
    static void checkModules(Path jar) throws Exception {
        String output = capture(List.of(tool("jdeps"), "--multi-release", "25", "--ignore-missing-deps",
                "--print-module-deps", jar.toString())).strip();
        Set<String> needed = new TreeSet<>(Arrays.asList(output.split(",")));
        needed.removeAll(MODULES);
        if (!needed.isEmpty()) {
            fail("jdeps reports modules missing in Package.MODULES: " + needed);
        }
    }

    /** {@code HardenedJvm.FLAGS} from the built jar: one source of truth for the JVM options. */
    @SuppressWarnings("unchecked")
    static List<String> hardeningFlags(Path jar) throws Exception {
        try (URLClassLoader loader = new URLClassLoader(new URL[] {jar.toUri().toURL()}, null)) {
            Field field = loader.loadClass("app.hatchlock.HardenedJvm").getDeclaredField("FLAGS");
            field.setAccessible(true);
            return List.copyOf((List<String>) field.get(null));
        }
    }

    /** {@code Relay.JVM_FLAGS} from the built jar: the relay launcher's JVM options. */
    @SuppressWarnings("unchecked")
    static List<String> relayFlags(Path jar) throws Exception {
        try (URLClassLoader loader = new URLClassLoader(new URL[] {jar.toUri().toURL()}, null)) {
            Field field = loader.loadClass(RELAY_CLASS).getDeclaredField("JVM_FLAGS");
            List<String> relay = List.copyOf((List<String>) field.get(null));
            for (String flag : relay) {
                if (flag.contains(" ") || flag.contains("\"")) {
                    fail("A relay JVM option with a space or quote cannot go into the launcher properties: " + flag);
                }
            }
            return relay;
        }
    }

    static String pomVersion() throws Exception {
        var factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var project = factory.newDocumentBuilder().parse(ROOT.resolve("pom.xml").toFile()).getDocumentElement();
        for (var node = project.getFirstChild(); node != null; node = node.getNextSibling()) {
            if ("version".equals(node.getNodeName())) {
                return node.getTextContent().strip();
            }
        }
        throw new IllegalStateException("No <version> in pom.xml");
    }

    /** jpackage accepts only numbers: 1.2.3-SNAPSHOT and 1.2.3-rc1 become 1.2.3. */
    static String numericVersion(String version) {
        String numeric = version.replaceFirst("-.*$", "");
        if (!numeric.matches("[1-9]\\d*(\\.\\d+){0,2}")) {
            fail("Version " + version + " cannot be used by jpackage (needs MAJOR[.MINOR[.PATCH]], MAJOR >= 1)");
        }
        return numeric;
    }

    /** tar.gz (keeps the executable bits) or zip of the app image, with the image folder at the top. */
    static void archive(Path image, Path archive) throws Exception {
        Path parent = image.getParent();
        String folder = image.getFileName().toString();
        if (archive.toString().endsWith(".tar.gz")) {
            run(parent, List.of("tar", "-czf", archive.toString(), folder));
            return;
        }
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(archive));
             Stream<Path> files = Files.walk(image)) {
            for (Path file : files.sorted().toList()) {
                String name = parent.relativize(file).toString().replace('\\', '/');
                if (Files.isDirectory(file)) {
                    zip.putNextEntry(new ZipEntry(name + "/"));
                } else {
                    // with the file's time: the relay's AOT cache is only used with the jar's own time
                    ZipEntry entry = new ZipEntry(name);
                    entry.setLastModifiedTime(Files.getLastModifiedTime(file));
                    zip.putNextEntry(entry);
                    Files.copy(file, zip);
                }
                zip.closeEntry();
            }
        }
    }

    static void jpackage(List<String> arguments) throws Exception {
        List<String> command = new ArrayList<>();
        command.add(tool("jpackage"));
        command.addAll(arguments);
        run(ROOT, command);
    }

    static List<String> maven(String... arguments) {
        List<String> command = new ArrayList<>();
        if (OS == Os.WINDOWS) {
            command.addAll(List.of("cmd", "/c", "mvn")); // mvn.cmd is a batch file
        } else {
            command.add("mvn");
        }
        command.addAll(List.of(arguments));
        return command;
    }

    static String tool(String name) {
        Path tool = Path.of(System.getProperty("java.home"), "bin", OS == Os.WINDOWS ? name + ".exe" : name);
        if (!Files.isExecutable(tool)) {
            fail(tool + " not found - run with a full JDK 25 (mise x -- java packaging/Package.java)");
        }
        return tool.toString();
    }

    static void run(Path directory, List<String> command) throws Exception {
        System.out.println("> " + String.join(" ", command));
        int exit = new ProcessBuilder(command).directory(directory.toFile()).inheritIO().start().waitFor();
        if (exit != 0) {
            throw new IllegalStateException(command.getFirst() + " failed with exit code " + exit);
        }
    }

    static String capture(List<String> command) throws Exception {
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (var in = process.getInputStream()) {
            in.transferTo(out);
        }
        String text = out.toString(StandardCharsets.UTF_8);
        if (process.waitFor() != 0) {
            throw new IllegalStateException(String.join(" ", command) + " failed:\n" + text);
        }
        return text;
    }

    /**
     * jlink leaves the runtime's legal notices (runtime/.../legal) read-only (r--r--r--). Then
     * {@code xattr -dr com.apple.quarantine Hatchlock.app}, which the install text offers, prints
     * "Permission denied" for each of them although it worked on the app itself. Every other file
     * of the image is already writable by its owner; this gives these files the same mode. Only
     * the owner's write bit is added (no group or other bits), and links are not followed.
     */
    static void makeOwnerWritable(Path image) throws IOException {
        if (!FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return; // Windows: no POSIX modes, nothing to do
        }
        int changed = 0;
        try (Stream<Path> files = Files.walk(image)) {
            for (Path file : files.toList()) {
                if (Files.isSymbolicLink(file)) {
                    continue;
                }
                Set<PosixFilePermission> mode = Files.getPosixFilePermissions(file, LinkOption.NOFOLLOW_LINKS);
                if (mode.add(PosixFilePermission.OWNER_WRITE)) {
                    Files.setPosixFilePermissions(file, mode);
                    changed++;
                }
            }
        }
        System.out.println("Made " + changed + " read-only entries of the app image writable by their owner");
    }

    static void deleteRecursively(Path dir) throws IOException {
        if (!Files.exists(dir)) {
            return;
        }
        try (Stream<Path> files = Files.walk(dir)) {
            for (Path file : files.sorted(Comparator.reverseOrder()).toList()) {
                Files.delete(file);
            }
        }
    }

    static Os detectOs() {
        String name = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        return name.contains("mac") ? Os.MAC : name.contains("win") ? Os.WINDOWS : Os.LINUX;
    }

    static String osName() {
        return switch (OS) {
            case MAC -> "macos";
            case WINDOWS -> "windows";
            case LINUX -> "linux";
        };
    }

    static String arch() {
        String arch = System.getProperty("os.arch").toLowerCase(Locale.ROOT);
        return switch (arch) {
            case "amd64", "x86_64" -> "x64";
            case "aarch64", "arm64" -> "arm64";
            default -> arch;
        };
    }

    static void fail(String message) {
        System.err.println("ERROR: " + message);
        System.exit(1);
    }
}
