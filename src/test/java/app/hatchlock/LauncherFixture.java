package app.hatchlock;

/**
 * A launcher as {@link HardenedJvm#relaunch} runs it, with {@code sleep} as the child, which
 * prints its process id first (see {@link HardenedJvmTest}).
 */
public final class LauncherFixture {

    private LauncherFixture() {
    }

    public static void main(String[] args) throws Exception {
        System.exit(HardenedJvm.run(new ProcessBuilder("/bin/sh", "-c", "echo $$; exec sleep 300").inheritIO()));
    }
}
