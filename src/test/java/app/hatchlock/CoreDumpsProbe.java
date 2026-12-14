package app.hatchlock;

/**
 * Run in a JVM of its own by {@link CoreDumpsTest} (the process it changes cannot be undone): prints the state
 * before and after {@link CoreDumps#prevent()}, one {@code key=value} per line.
 */
final class CoreDumpsProbe {

    private CoreDumpsProbe() {
    }

    public static void main(String[] args) {
        if (args.length == 0) { // with an argument: prevent() is the first native call, as in Main and Relay
            print("before");
        }
        CoreDumps.Result result = CoreDumps.prevent();
        System.out.println("ok=" + result.ok());
        System.out.println("failures=" + result.failures());
        print("after");
    }

    private static void print(String when) {
        System.out.println(when + ".dumpable=" + CoreDumps.dumpable().orElse(-1));
        long[] limit = CoreDumps.coreLimit();
        System.out.println(when + ".core=" + (limit == null ? "none" : limit[0] + "," + limit[1]));
    }
}
