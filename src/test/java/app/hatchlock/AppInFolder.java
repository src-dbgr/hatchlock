package app.hatchlock;

import java.nio.file.Path;
import java.util.List;

/**
 * Runs the real app, in its hardened JVM, with another home folder: {@code AppInFolder <home> [arguments…]}. For the
 * end-to-end check in a browser ({@code web/e2e/passkeys.mjs}), which must not touch the vaults of whoever runs it.
 */
final class AppInFolder {

    private AppInFolder() {
    }

    public static void main(String[] args) throws Exception {
        ProcessBuilder app = HardenedJvm.hardenedProcess(Main.class.getName(), List.of(args).subList(1, args.length), System.err);
        app.command().add(1, "-Duser.home=" + Path.of(args[0]).toRealPath());
        System.exit(HardenedJvm.run(app));
    }
}
