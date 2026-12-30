#!/usr/bin/env bash
set -euo pipefail

variant=${KYMESSAGES_VARIANT:-KrotriPlay}
case $variant in
  KrotriPlay|KrotriGithub|KrotriFdroid|KyFdroid) ;;
  *) echo "KYMESSAGES_VARIANT must be KrotriPlay, KrotriGithub, KrotriFdroid or KyFdroid." >&2; exit 1 ;;
esac

# 1) Assemble APKs BEFORE unlocking the emulator so a multi-minute cold Gradle build in CI
#    cannot let the emulator's default 30s screen timeout auto-lock the device before tests start.
./gradlew --no-daemon "$@" "assemble${variant}Debug" "assemble${variant}DebugAndroidTest"

# 2) Wait until the emulator's first start is really over, so that nothing of it runs into the tests.
ready="$(dirname "${BASH_SOURCE[0]}")/emulator-ready.sh"
sh "$ready" settle

#    Keep the emulator display permanently awake and disable auto-lock for the test run.
adb shell settings put global hide_error_dialogs 1 </dev/null
adb shell svc power stayon true </dev/null
adb shell settings put global stay_on_while_plugged_in 7 </dev/null
adb shell settings put system screen_off_timeout 1800000 </dev/null
adb shell settings put secure lock_screen_lock_after_timeout 1800000 </dev/null
adb shell input keyevent KEYCODE_WAKEUP </dev/null
adb shell wm dismiss-keyguard </dev/null || true

# 3) Configure PIN 1234 (idempotent) so isDeviceSecure=true for D1 CryptoObject tests,
#    then verify the emulator is awake and unlocked immediately before instrumentation starts.
if ! adb shell locksettings verify --old 1234 </dev/null 2>/dev/null | grep -i 'verified' > /dev/null; then
  adb shell locksettings set-pin 1234 </dev/null
fi
adb shell input keyevent KEYCODE_WAKEUP </dev/null
if ! adb shell dumpsys trust </dev/null | grep 'deviceLocked=0' > /dev/null; then
  adb shell input keyevent KEYCODE_MENU </dev/null
  sleep 1
  adb shell input text 1234 </dev/null
  adb shell input keyevent KEYCODE_ENTER </dev/null
  for _ in $(seq 1 15); do
    if adb shell dumpsys trust </dev/null | grep 'deviceLocked=0' > /dev/null; then
      break
    fi
    sleep 1
  done
fi
adb shell wm dismiss-keyguard </dev/null || true
adb shell dumpsys trust </dev/null | grep 'deviceLocked=0' > /dev/null
adb shell dumpsys power </dev/null | grep 'mWakefulness=Awake' > /dev/null

# 4) hide_error_dialogs only stops new windows. One of another app that is already open keeps the
#    focus, and then no test can read a screen. A window of ours is never closed.
sh "$ready" windows

# 5) Run the keyring lock-gate and Keystore device suites (APKs already assembled above).
./gradlew --no-daemon "$@" "connected${variant}DebugAndroidTest" \
  -Pandroid.testInstrumentationRunnerArguments.class=org.kysecurity.messages.KeyringLockGateInstrumentedTest,org.kysecurity.messages.KeyringDeviceProofTest,org.kysecurity.messages.OrgInactiveScreenTest,org.kysecurity.messages.CallNoticesInstrumentedTest,org.kysecurity.messages.ring.RingNotificationEndTest,org.kysecurity.messages.storage.KeysOnlyHereDeviceTest,org.kysecurity.messages.storage.KeyStorePartsDeviceTest,org.kysecurity.messages.FirstUseQuestionDeviceTest,org.kysecurity.messages.AppResetDeviceTest,org.kysecurity.messages.ui.ReturnCoverDeviceTest

# 6) Confirm the emulator stayed unlocked throughout the entire test run.
adb shell dumpsys trust </dev/null | grep 'deviceLocked=0' > /dev/null
