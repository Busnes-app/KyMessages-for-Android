#!/usr/bin/env python3
"""emulator-ready.sh against a stand-in for adb. The clock is one too, so no test waits."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "emulator-ready.sh"

# The window of $APP goes with force-stop, unless $PERSISTENT; then a tap closes it, unless $STUCK.
ADB = r"""#!/bin/sh
echo "$*" >> "$STATE/calls"
case "$*" in
  *get-started-user-state*)
    [ -z "${SILENT:-}" ] || exit 124
    n=$(grep -c get-started-user-state "$STATE/calls")
    if [ "$n" -gt "${UNLOCKED_AFTER:-0}" ]; then printf 'RUNNING_UNLOCKED\r\n'; else printf 'RUNNING_UNLOCKING\r\n'; fi ;;
  *wait-for-broadcast-idle*) exit "${IDLE_RC:-0}" ;;
  *"dumpsys window displays"*)
    if [ -n "${APP:-}" ] && [ ! -e "$STATE/closed" ]; then
      echo "  mCurrentFocus=Window{12ab u0 Application Not Responding: $APP}"
    else
      echo "  mCurrentFocus=Window{34cd u0 org.kysecurity.example/org.kysecurity.example.MainActivity}"
    fi ;;
  *force-stop*) [ -n "${PERSISTENT:-}" ] || touch "$STATE/closed" ;;
  *"uiautomator dump"*)
    [ -n "${NO_BUTTON:-}" ] || printf '%s' '<hierarchy><node resource-id="android:id/aerr_close" bounds="[20,300][300,340]" /><node resource-id="android:id/aerr_wait" bounds="[20,340][300,380]" /></hierarchy>' ;;
  *"input tap"* | *"input keyevent"*) [ -n "${STUCK:-}" ] || touch "$STATE/closed" ;;
esac
"""
DATE = """#!/bin/sh
case "$*" in *%H*) echo 00:00:00; exit ;; esac
n=$(($(cat "$STATE/clock" 2>/dev/null || echo 0) + 1)); echo "$n" > "$STATE/clock"; echo "$n"
"""
OTHER = "com.google.android.apps.nexuslauncher"


class EmulatorReadyTest(unittest.TestCase):
    def run_script(self, verb, **state):
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in {"adb": ADB, "date": DATE, "sleep": "#!/bin/sh\n"}.items():
                path = Path(tmp, name)
                path.write_text(text)
                path.chmod(0o755)
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}", STATE=tmp, **state)
            done = subprocess.run(["sh", str(SCRIPT), verb], env=env, capture_output=True, text=True, timeout=60)
            return done, Path(tmp, "calls").read_text()

    def test_settle_waits_for_the_unlocked_user_and_then_for_the_queue(self):
        done, calls = self.run_script("settle", UNLOCKED_AFTER="3")
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertIn("first start over", done.stdout)
        self.assertEqual(calls.count("get-started-user-state"), 4)
        self.assertIn("wait-for-broadcast-idle", calls.splitlines()[-1])

    def test_settle_fails_for_a_user_that_is_never_unlocked_and_says_so(self):
        done, calls = self.run_script("settle", UNLOCKED_AFTER="100000")
        self.assertEqual(done.returncode, 1)
        self.assertIn('DID NOT FINISH STARTING: after 120 s its user is "RUNNING_UNLOCKING"', done.stderr)
        self.assertNotIn("wait-for-broadcast-idle", calls)

    def test_settle_says_when_the_emulator_never_answered(self):
        done, _ = self.run_script("settle", SILENT="1")
        self.assertEqual(done.returncode, 1)
        self.assertIn('its user is "no answer"', done.stderr)

    def test_settle_reports_a_queue_that_stays_busy_and_goes_on(self):
        done, _ = self.run_script("settle", IDLE_RC="124")
        self.assertEqual(done.returncode, 0)
        self.assertIn("WARNING: the emulator is still working", done.stderr)
        self.assertNotIn("first start over", done.stdout)

    def test_windows_does_nothing_when_no_app_hangs(self):
        done, calls = self.run_script("windows")
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "", ""))
        self.assertEqual(len(calls.splitlines()), 1)

    def test_windows_stops_another_app(self):
        done, calls = self.run_script("windows", APP=OTHER)
        self.assertEqual(done.returncode, 0)
        self.assertIn(f"REPAIRING: {OTHER} is not responding", done.stdout)
        self.assertIn(f"am force-stop {OTHER}", calls)
        self.assertNotIn("input tap", calls)

    def test_windows_never_closes_one_of_our_own(self):
        done, calls = self.run_script("windows", APP="org.kysecurity.notes")
        self.assertEqual(done.returncode, 0)
        self.assertIn("OUR APP IS NOT RESPONDING: org.kysecurity.notes", done.stderr)
        for touch in ("force-stop", "input", "uiautomator"):
            self.assertNotIn(touch, calls)

    def test_windows_taps_wait_for_a_persistent_process(self):
        done, calls = self.run_script("windows", APP="com.android.systemui", PERSISTENT="1")
        self.assertEqual(done.returncode, 0)
        self.assertIn("input tap 160 360", calls)

    def test_windows_uses_the_keys_when_there_is_no_button(self):
        done, calls = self.run_script("windows", APP="com.android.systemui", PERSISTENT="1", NO_BUTTON="1")
        self.assertEqual(done.returncode, 0)
        self.assertIn("input keyevent 20 66", calls)

    def test_windows_fails_when_the_window_stays(self):
        done, _ = self.run_script("windows", APP="com.android.systemui", PERSISTENT="1", STUCK="1")
        self.assertEqual(done.returncode, 1)
        self.assertIn("A WINDOW OF com.android.systemui STILL HAS THE FOCUS", done.stderr)


if __name__ == "__main__":
    unittest.main()
