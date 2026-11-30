@echo off
REM Argon2id needs 1 GiB (up to 2 GiB for tokens with raised parameters)
java -Xmx3g -jar "%~dp0target\seed-perm-pw-mgr.jar"
pause
