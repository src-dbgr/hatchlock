@echo off
REM The program restarts itself with the memory-hardening JVM flags (see HardenedJvm)
java -jar "%~dp0target\seed-perm-pw-mgr.jar"
pause
