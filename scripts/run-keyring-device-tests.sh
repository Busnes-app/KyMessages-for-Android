#!/usr/bin/env bash
set -euo pipefail

# Configure an unlocked screen lock on the emulator so D1 Keystore
# BiometricPrompt.CryptoObject tests run with isDeviceSecure=true and deviceLocked=0.
adb shell settings put global hide_error_dialogs 1 </dev/null
if ! adb shell locksettings verify --old 1234 </dev/null 2>/dev/null | grep -qi 'verified'; then
  adb shell locksettings set-pin 1234 </dev/null
fi
if ! adb shell dumpsys trust </dev/null | grep -q 'deviceLocked=0'; then
  adb shell input keyevent KEYCODE_WAKEUP </dev/null
  adb shell input keyevent KEYCODE_MENU </dev/null
  sleep 1
  adb shell input text 1234 </dev/null
  adb shell input keyevent KEYCODE_ENTER </dev/null
  for _ in $(seq 1 15); do
    if adb shell dumpsys trust </dev/null | grep -q 'deviceLocked=0'; then
      break
    fi
    sleep 1
  done
fi
adb shell dumpsys trust </dev/null | grep -q 'deviceLocked=0'

./gradlew --no-daemon "$@" connectedPlayDebugAndroidTest \
  -Pandroid.testInstrumentationRunnerArguments.class=org.kysecurity.messages.KeyringLockGateInstrumentedTest,org.kysecurity.messages.KeyringDeviceProofTest
