package com.sam.key;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class HardenedJvmTest {

    @Test
    void testJvmIsNotHardenedSoMainWouldRelaunch() {
        assertFalse(HardenedJvm.isActive());
    }

    @Test
    void flagsSelectANonMovingCollectorAndBlockDumps() {
        assertTrue(HardenedJvm.FLAGS.contains("-XX:+UseEpsilonGC"));
        assertTrue(HardenedJvm.FLAGS.contains("-XX:+DisableAttachMechanism"));
        assertTrue(HardenedJvm.FLAGS.contains("-XX:-CreateCoredumpOnCrash"));
        // the unlock flag must precede the experimental option
        assertTrue(HardenedJvm.FLAGS.indexOf("-XX:+UnlockExperimentalVMOptions") < HardenedJvm.FLAGS.indexOf("-XX:+UseEpsilonGC"));
    }
}
