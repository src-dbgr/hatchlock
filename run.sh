#!/bin/sh
# The program restarts itself with the memory-hardening JVM flags (see HardenedJvm)
exec java -jar "$(dirname "$0")/target/seed-perm-pw-mgr.jar"
