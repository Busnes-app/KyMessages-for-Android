#!/bin/sh
# Gets a test emulator ready. The same file in every Android repository: change it in all of them.
#   settle   wait until the first start is really over; run it before a PIN is set or a test starts
#   windows  close "isn't responding" windows of OTHER apps; one of ours (org.kysecurity.*) stays
# POSIX sh, and every adb call has a time limit, because a frozen emulator never answers.
set -u

device() {
  limit=$1
  shift
  if command -v timeout > /dev/null 2>&1; then timeout -k 5 "$limit" adb "$@" < /dev/null; else adb "$@" < /dev/null; fi
}

# `sys.boot_completed` comes long before a wiped device has finished its first start: the user is
# still being unlocked, and with Play services many broadcasts are still in the queue. That took 30
# to 70 seconds more on two cores. So wait for both conditions, not for a number of seconds.
# A user that never gets unlocked is an error. A queue that is still busy after the limit is only
# reported: the checks and tests that follow stay as strict as they are.
settle() {
  start=$(date +%s)
  state=
  while [ $(($(date +%s) - start)) -lt 120 ]; do
    state=$(device 10 shell am get-started-user-state 0 2>&1 | tr -d '\r' | tail -n 1)
    [ "$state" = RUNNING_UNLOCKED ] && break
    sleep 1
  done
  if [ "$state" != RUNNING_UNLOCKED ]; then
    echo "THE EMULATOR DID NOT FINISH STARTING: after 120 s its user is \"${state:-no answer}\", not RUNNING_UNLOCKED." >&2
    return 1
  fi
  echo "user unlocked after $(($(date +%s) - start)) s"
  if device 180 shell am wait-for-broadcast-idle > /dev/null 2>&1; then
    echo "first start over after $(($(date +%s) - start)) s"
  else
    echo "WARNING: the emulator is still working through its first start after $(($(date +%s) - start)) s; going on." >&2
  fi
}

# The app whose "isn't responding" window has the focus, or nothing.
blocking_app() {
  focus=$(device 60 shell dumpsys window displays 2> /dev/null | grep -o "mCurrentFocus=Window{[^}]*Not Responding: [A-Za-z0-9._]*" | head -n 1)
  [ -z "$focus" ] || echo "${focus##*Not Responding: }"
}

# The middle of a button of the window: Wait, else Close app. Nothing if there is neither.
button() {
  device 60 shell 'uiautomator dump /data/local/tmp/anr.xml > /dev/null 2>&1 && cat /data/local/tmp/anr.xml; rm -f /data/local/tmp/anr.xml' 2> /dev/null |
    tr '<' '\n' | awk '
      function middle(line) {
        if (!match(line, /bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"/)) return ""
        split(substr(line, RSTART + 9, RLENGTH - 11), n, /[^0-9]+/)
        return int((n[1] + n[3]) / 2) " " int((n[2] + n[4]) / 2)
      }
      /resource-id="android:id\/aerr_wait"/ { wait = middle($0) }
      /resource-id="android:id\/aerr_close"/ { close_app = middle($0) }
      END { if (wait != "") print wait; else if (close_app != "") print close_app }'
}

# Such a window keeps the focus, and every UI test after it fails, whatever our app does. Stopping
# the app closes it. A persistent process such as com.android.systemui ignores that, so its window
# gets a tap on Wait. A window of one of our own apps is a real fault and is left for the tests.
windows() {
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    app=$(blocking_app)
    case "$app" in
      "") return 0 ;;
      org.kysecurity.*)
        echo "OUR APP IS NOT RESPONDING: $app. Its window stays." >&2
        return 0
        ;;
    esac
    echo "$(date -u +%H:%M:%S) REPAIRING: $app is not responding and has the focus: stopping it"
    device 60 shell am force-stop "$app" > /dev/null 2>&1
    sleep 1
    [ "$(blocking_app)" = "$app" ] || continue
    where=$(button)
    if [ -n "$where" ]; then
      echo "$(date -u +%H:%M:%S) REPAIRING: $app is persistent: tapping the button at $where"
      # shellcheck disable=SC2086 # two numbers
      device 60 shell input tap $where > /dev/null 2>&1
    else
      echo "$(date -u +%H:%M:%S) REPAIRING: $app is persistent and shows no button: DPAD_DOWN, ENTER"
      device 60 shell input keyevent 20 66 > /dev/null 2>&1
    fi
    sleep 1
  done
  echo "A WINDOW OF $app STILL HAS THE FOCUS after 10 attempts to close it." >&2
  return 1
}

case "${1:-}" in
  settle) settle ;;
  windows) windows ;;
  *)
    echo "usage: $0 settle|windows" >&2
    exit 2
    ;;
esac
