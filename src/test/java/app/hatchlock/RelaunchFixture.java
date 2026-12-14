package app.hatchlock;

import java.util.List;

/**
 * A launcher as {@link HardenedJvm#relaunch} runs it, with {@link HardenedJvmProbe} as the hardened process (see
 * {@link HardenedJvmTest}).
 */
public final class RelaunchFixture {

    private RelaunchFixture() {
    }

    public static void main(String[] args) throws Exception {
        System.exit(HardenedJvm.run(HardenedJvm.hardenedProcess(HardenedJvmProbe.class.getName(), List.of(), System.err)));
    }
}
