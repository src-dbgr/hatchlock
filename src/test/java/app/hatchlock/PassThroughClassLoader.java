package app.hatchlock;

/** A system class loader that changes nothing, for {@code -Djava.system.class.loader} (see {@link HardenedJvmTest}). */
public final class PassThroughClassLoader extends ClassLoader {

    public PassThroughClassLoader(ClassLoader parent) {
        super(parent);
    }
}
