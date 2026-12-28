-- DMG setup script of Hatchlock, used by packaging/Package.java (jpackage --resource-dir packaging/macos)
-- instead of jpackage's own DMGsetup.scpt (JDK 25). Identical except for the link to the install
-- location below. jpackage fills in the placeholders, runs it with osascript while the image is
-- mounted, and only logs a failure. Keep the file name: jpackage looks for <app name>-dmg-setup.scpt.

tell application "Finder"
  set theDisk to a reference to (disks whose URL = "DEPLOY_VOLUME_URL")
  open theDisk

  set theWindow to a reference to (container window of disks whose URL = "DEPLOY_VOLUME_URL")

  set current view of theWindow to icon view
  set toolbar visible of theWindow to false
  set statusbar visible of theWindow to false

  -- size of window should fit the size of background
  set the bounds of theWindow to {400, 100, 920, 440}

  set theViewOptions to a reference to the icon view options of theWindow
  set arrangement of theViewOptions to not arranged
  set icon size of theViewOptions to 128
  set background picture of theViewOptions to POSIX file "DEPLOY_BG_FILE"

  -- Create the link to the install location (the "Applications" arrow target), but only inside
  -- the mounted disk image: the folder must be a mount point (another device than its parent),
  -- the link must not exist yet, and ln -n never follows an existing link (with a plain ln -s an
  -- existing "Applications" link to /Applications would put the new link into /Applications).
  -- If a check fails, the script stops here: the .dmg is still built, without this link and the rest of the layout.
  do shell script "cd 'DEPLOY_VOLUME_PATH' && test \"$(stat -f %d .)\" != \"$(stat -f %d ..)\" && test ! -e 'DEPLOY_INSTALL_LOCATION_DISPLAY_NAME' && test ! -L 'DEPLOY_INSTALL_LOCATION_DISPLAY_NAME' && ln -s -n 'DEPLOY_INSTALL_LOCATION' 'DEPLOY_INSTALL_LOCATION_DISPLAY_NAME'"

  set allTheFiles to the name of every item of theWindow
  set xpos to 120
  set ypos to 290
  set i to 1
  set j to 0
  repeat with theFile in allTheFiles
    set theFilePath to POSIX path of theFile
    set appFilePath to POSIX path of "/DEPLOY_TARGET"
    if theFilePath ends with "DEPLOY_INSTALL_LOCATION_DISPLAY_NAME" then
      -- Position install location for default install dir
      set position of item theFile of theWindow to {390, 130}
    else if theFilePath ends with "DEPLOY_INSTALL_LOCATION" then
      -- Position install location for custom install dir
      set position of item theFile of theWindow to {390, 130}
    else if theFilePath ends with appFilePath then
      -- Position application or runtime
      set position of item theFile of theWindow to {120, 130}
    else
      -- Position all other items in rows by 3 item
      set position of item theFile of theWindow to {xpos, ypos}
      set xpos to xpos + 135
      if (i mod 3) is equal to 0
        set i to 1
        set ypos to ypos + 150
        set xpos to 120
      else
        set i to i + 1
      end if
      set j to j + 1
    end if
  end repeat

  -- Reduce icon size to 96 if we have additional content
  if j is not equal to 0
    set icon size of theViewOptions to 96
  end if

  -- Resize window to fit 1 or 2 extra raws with additional content
  -- 6 additional content will be displayed to user without scrolling
  -- for anything more then 6 scrolling will be required
  if j is greater than 0 and j is less than or equal to 3
    set the bounds of theWindow to {400, 100, 920, 525}
  end if
  if j is greater than 3
    set the bounds of theWindow to {400, 100, 920, 673}
  end if

  update theDisk without registering applications
  delay 5
  close (get window of theDisk)
end tell
