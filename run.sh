#!/bin/sh
# Argon2id needs 1 GiB (up to 2 GiB for tokens with raised parameters)
exec java -Xmx3g -jar "$(dirname "$0")/target/seed-perm-pw-mgr.jar"
