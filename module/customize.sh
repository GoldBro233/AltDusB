#!/system/bin/sh
ui_print "- AltDusB: Android 11+ / ARM64 / KernelSU or APatch"
[ "$(getprop ro.product.cpu.abi)" = arm64-v8a ] || abort "ARM64 is required"
[ "$(getprop ro.build.version.sdk)" -ge 30 ] || abort "Android 11+ is required"

if [ "$KSU" = true ]; then
  case "$KSU_VER_CODE" in
    ''|*[!0-9]*) ui_print "- KernelSU detected (unknown manager version)" ;;
    *)
      if [ "$KSU_VER_CODE" -ge 32525 ]; then
        ui_print "- KernelSU $KSU_VER_CODE detected"
      else
        ui_print "- Legacy KernelSU ($KSU_VER_CODE) detected; using seccomp-bpf isolation"
      fi
      ;;
  esac
  rm -f "$MODPATH/sepolicy.apatch.rule"
elif [ "$APATCH" = true ]; then
  ui_print "- APatch ($APATCH_VER_CODE) detected; installing magisk-domain SELinux policy"
  mv -f "$MODPATH/sepolicy.apatch.rule" "$MODPATH/sepolicy.rule" || abort "Failed to install APatch sepolicy.rule"
else
  abort "KernelSU or APatch is required"
fi

set_perm "$MODPATH/bin/altdusb" 0 0 0755
"$MODPATH/bin/altdusb" doctor || abort "Root manager / privilege isolation check failed"
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
set_perm "$MODPATH/watchdog.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/emulated-soft-reboot.sh" 0 0 0755
set_perm "$MODPATH/hotinstall.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
if [ "$KSU" = true ] && [ "$KSU_HAS_HOT_INSTALL" = true ]; then
  export MODULE_HOT_INSTALL_REQUEST=true
  export MODULE_HOT_RUN_SCRIPT=hotinstall.sh
  ui_print "- Requesting hot installation; AltDusB will restart after installation"
fi
ui_print "- Defaults: TCP; random port; adb root disabled"
ui_print "- Open the module WebUI to pair a computer"
# KernelSU / APatch assigns the WebUI directory's permissions and context.
