#!/usr/bin/env bash
# Captures every screen in light and dark, on a phone and a tablet, into build/screenshots/<brand>/.
# After a failure the last picture, the visible texts, the device log and the window state are in build/screenshots/failed/.
# Uses offline Try demo data so no server is needed. Pass KrotriPlay, KrotriGithub, KrotriFdroid, or KyFdroid as $1.
set -euo pipefail

sdk=${ANDROID_HOME:?set ANDROID_HOME}
adb=$sdk/platform-tools/adb
export PATH="$sdk/platform-tools:$PATH" # emulator-ready.sh calls plain adb
export ANDROID_AVD_HOME=${ANDROID_AVD_HOME:-$HOME/.android/avd}
mkdir -p "$ANDROID_AVD_HOME"
image="system-images;android-36;google_apis;x86_64"

variant=${1:-KrotriPlay}
case $variant in
  KrotriPlay)   brand_profile=krotri; channel=play;   brand_file=app/brand-build-krotri.json ;;
  KrotriGithub) brand_profile=krotri; channel=github; brand_file=app/brand-build-krotri.json ;;
  KrotriFdroid) brand_profile=krotri; channel=fdroid; brand_file=app/brand-build-krotri.json ;;
  KyFdroid)     brand_profile=ky;     channel=fdroid; brand_file=app/brand-build.json ;;
  *) echo "Variant must be KrotriPlay, KrotriGithub, KrotriFdroid or KyFdroid." >&2; exit 1 ;;
esac
flavor=${variant,}

out="build/screenshots/$brand_profile"
brand=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["products"]["kymessage"]["native"]["name"])' "$brand_file")
rm -rf "$out" build/screenshots/failed
mkdir -p "$out"

./gradlew -q ":app:assemble${variant}Debug" -PallowScreenshots=true
apk="app/build/outputs/apk/${flavor}/debug/app-${brand_profile}-${channel}-debug.apk"

# Saves what the device shows now, and prints the texts on the screen and the window in front.
save_evidence() {
  local dir="build/screenshots/failed"
  mkdir -p "$dir"
  timeout 20 "$adb" -s "$serial" exec-out screencap -p > "$dir/$form-last-screen.png" 2>/dev/null || true
  # The file of the last look stays if this one fails: then it is the newest there is.
  timeout 30 "$adb" -s "$serial" shell uiautomator dump /sdcard/ui.xml > /dev/null 2>&1 || true
  timeout 20 "$adb" -s "$serial" exec-out cat /sdcard/ui.xml > "$dir/$form-last-ui.xml" 2>/dev/null || true
  timeout 20 "$adb" -s "$serial" shell dumpsys window > "$dir/$form-windows.txt" 2>&1 || true
  timeout 30 "$adb" -s "$serial" logcat -d > "$dir/$form-logcat.txt" 2>&1 || true
  python3 -I - "$dir/$form-last-ui.xml" > "$dir/$form-visible-texts.txt" 2>&1 <<'PY' || true
import sys, xml.etree.ElementTree as ET
for node in ET.parse(sys.argv[1]).iter("node"):
    text = node.get("text") or node.get("content-desc")
    if text:
        print(f'{node.get("package")}: {text}')
PY
  echo "what was there ($form):" >&2
  cat "$dir/$form-visible-texts.txt" >&2
  grep -m 1 mCurrentFocus "$dir/$form-windows.txt" >&2 || true
}

# Saves what the device shows, then stops the emulator. Never changes the exit status.
on_exit() {
  local status=$?
  trap - EXIT
  if [ "$status" -ne 0 ]; then
    if timeout 20 "$adb" -s "$serial" shell true < /dev/null > /dev/null 2>&1; then
      save_evidence || true
    else
      echo "the emulator doesn't answer, so there is no picture of it" >&2
    fi
  fi
  kill "$emu" 2>/dev/null || true
  exit "$status"
}

tap() {
  local needle="$1"
  "$adb" -s "$serial" shell uiautomator dump /sdcard/ui.xml > /dev/null
  local bounds
  bounds=$("$adb" -s "$serial" exec-out cat /sdcard/ui.xml | python3 -I -c '
import re, sys, xml.etree.ElementTree as ET
needle = sys.argv[1]
root = ET.fromstring(sys.stdin.read())
exact = None
sub = None
for n in root.iter("node"):
    t = n.attrib.get("text", "")
    cd = n.attrib.get("content-desc", "")
    b = n.attrib.get("bounds", "")
    if t == needle or cd == needle:
        exact = b
        break
    if sub is None and (needle in t or needle in cd):
        sub = b
b = exact or sub
if b:
    m = re.findall(r"\d+", b)
    print(f"{(int(m[0]) + int(m[2])) // 2} {(int(m[1]) + int(m[3])) // 2}")
' "$needle")
  [ -n "$bounds" ] || { echo "no node named '$needle' on screen ($form, $mode)" >&2; exit 1; }
  read -r x y <<< "$bounds"
  "$adb" -s "$serial" shell input tap "$x" "$y"
}

shot() {
  local name="$1"
  local expected="$2"
  local live="${3:-}"
  local file="$out/$form-$mode-$name.png"
  local found="" ui=""
  for _ in $(seq 30); do
    "$adb" -s "$serial" shell uiautomator dump /sdcard/ui.xml > /dev/null
    # Read it whole first: in a pipe, grep -q stops at the first hit, adb then fails to write the
    # rest, and pipefail would count the text as missing.
    ui=$("$adb" -s "$serial" exec-out cat /sdcard/ui.xml)
    if [[ "$ui" == *"$expected"* ]]; then
      found=1
      break
    fi
    sleep 1
  done
  [ -n "$found" ] || { echo "screen $name never showed '$expected' ($form, $mode)" >&2; exit 1; }
  rm -f "$file"
  if [ "$live" = "live" ]; then
    # Live call screens tick a 1-second timer, so two consecutive frames differ by design.
    sleep 1
    "$adb" -s "$serial" exec-out screencap -p > "$file"
    prev=$file
    return
  fi
  for _ in $(seq 30); do
    "$adb" -s "$serial" exec-out screencap -p > "$file.new"
    if ! cmp -s "$file.new" "$prev" && cmp -s "$file.new" "$file"; then
      rm -f "$file.new"
      prev=$file
      return
    fi
    mv "$file.new" "$file"
    sleep 1
  done
  rm -f "$file"
  echo "screen $name never settled ($form, $mode)" >&2
  exit 1
}

# The title bar must sit right under the status bar: a second status bar inset pushes it down.
check_title_position() {
  "$adb" -s "$serial" shell uiautomator dump /sdcard/ui.xml > /dev/null
  local status density
  status=$("$adb" -s "$serial" shell dumpsys window | grep -oE 'type=statusBars frame=\[0,0\]\[[0-9]+,[0-9]+\]' | head -1 | grep -oE '[0-9]+' | tail -1)
  density=$("$adb" -s "$serial" shell wm density | grep -oE '[0-9]+' | tail -1)
  "$adb" -s "$serial" exec-out cat /sdcard/ui.xml | python3 -I -c '
import re, sys, xml.etree.ElementTree as ET
title, status, density = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
bottoms = [int(re.findall(r"\d+", n.attrib["bounds"])[3]) for n in ET.fromstring(sys.stdin.read()).iter("node") if n.attrib.get("text") == title]
limit = status + 64 * density // 160
if not bottoms or min(bottoms) > limit:
    sys.exit(f"title {title!r} ends at {bottoms}, expected at most {limit}px: window insets applied twice?")
' "$1" "$status" "$density"
}

prev=

for form in phone tablet; do
  case $form in
    phone) device=pixel_8 ;;
    tablet) device=pixel_tablet ;;
  esac
  port=
  for p in $(seq 5584 -2 5554); do
    if [ -z "$(ss -Hltn "sport = :$p or sport = :$((p + 1))")" ]; then port=$p; break; fi
  done
  [ -n "$port" ] || { echo "no free emulator port" >&2; exit 1; }
  avd="kymessages-$form"
  serial="emulator-$port"
  if ! "$sdk/emulator/emulator" -list-avds | grep -x "$avd" > /dev/null; then
    echo no | "$sdk/cmdline-tools/latest/bin/avdmanager" create avd -n "$avd" -k "$image" -d "$device"
  fi
  "$sdk/emulator/emulator" -avd "$avd" -port "$port" -no-window -no-audio -no-boot-anim \
    -no-snapshot -gpu swiftshader_indirect > "/tmp/$avd.log" 2>&1 &
  emu=$!
  trap on_exit EXIT
  booted() { [ "$("$adb" -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; }
  fail() { echo "$1; last emulator output:" >&2; tail -40 "/tmp/$avd.log" >&2; exit 1; }
  timeout 300 "$adb" -s "$serial" wait-for-device || fail "adb never saw $serial"
  for _ in $(seq 150); do
    booted && break
    kill -0 "$emu" || fail "emulator exited"
    sleep 2
  done
  booted || fail "boot timed out"
  "$adb" -s "$serial" logcat -G 8M || true
  ANDROID_SERIAL=$serial sh scripts/emulator-ready.sh settle || fail "the first start never ended"
  if [ "$form" = phone ]; then
    # Play takes phone pictures of 1080x1920, but none that is more than twice as tall as wide.
    "$adb" -s "$serial" shell wm size 1080x1920
    "$adb" -s "$serial" shell wm density 420
  fi
  "$adb" -s "$serial" shell settings put global window_animation_scale 0
  "$adb" -s "$serial" shell settings put global transition_animation_scale 0
  "$adb" -s "$serial" shell settings put global animator_duration_scale 0
  "$adb" -s "$serial" shell settings put global sysui_demo_allowed 1
  for cmd in "enter" "clock -e hhmm 1200" "notifications -e visible false" \
    "battery -e level 100 -e plugged false" "network -e wifi show -e level 4 -e mobile hide"; do
    # shellcheck disable=SC2086
    "$adb" -s "$serial" shell am broadcast -a com.android.systemui.demo -e command $cmd > /dev/null
  done
  "$adb" -s "$serial" install -r "$apk" > /dev/null

  for mode in light dark; do
    if [ "$mode" = dark ]; then night=yes; else night=no; fi
    "$adb" -s "$serial" shell cmd uimode night "$night"
    ANDROID_SERIAL=$serial sh scripts/emulator-ready.sh windows
    "$adb" -s "$serial" shell pm clear org.kysecurity.messages > /dev/null
    "$adb" -s "$serial" shell am start -W -n org.kysecurity.messages/.MainActivity > /dev/null
    shot 01-signin "$brand"
    if [ "$brand_profile" = krotri ]; then
      tap "Enter pairing code"
      shot 02-pair "Pair this device"
      tap "Back"
      tap "Try demo"
    else
      tap "Pair device"
      shot 02-pair "Pair this device"
      "$adb" -s "$serial" shell am force-stop org.kysecurity.messages
      "$adb" -s "$serial" shell am start -W -n org.kysecurity.messages/.MainActivity --ez demo_mode true > /dev/null
    fi
    shot 03-chats "# general"
    [ "$form" = tablet ] || check_title_position "Chats"
    tap "# general"
    shot 04-conversation "Welcome to $brand"
    tap "Verify keys"
    shot 04v-verify-keys "Safety number"
    tap "Close"
    tap "Start voice call"
    shot 05-call "End-to-end encrypted" live
    tap "Leave call"
    tap "Search"
    shot 06-search "Search messages"
    tap "Settings"
    shot 07-settings "Appearance"
  done

  "$adb" -s "$serial" emu kill > /dev/null || true
  wait "$emu" || true
  trap - EXIT
done

python3 -I - "$out" "$brand" "$variant" <<'PY'
import html
import sys
from pathlib import Path

out_dir = Path(sys.argv[1])
brand = sys.argv[2]
channel = sys.argv[3]
profiles = ["phone-light", "phone-dark", "tablet-light", "tablet-dark"]
pngs = sorted(p.name for p in out_dir.glob("*.png"))
screens = []
for name in pngs:
    for prof in profiles:
        prefix = prof + "-"
        if name.startswith(prefix) and name.endswith(".png"):
            screen = name[len(prefix):-4]
            if screen not in screens:
                screens.append(screen)

rows = []
for screen in screens:
    cells = []
    for prof in profiles:
        fname = f"{prof}-{screen}.png"
        if (out_dir / fname).is_file():
            cells.append(
                f'<figure><figcaption>{html.escape(prof)}</figcaption>'
                f'<a href="{html.escape(fname)}"><img src="{html.escape(fname)}" loading="lazy" alt="{html.escape(screen)} ({html.escape(prof)})"></a></figure>'
            )
        else:
            cells.append(f'<figure><figcaption>{html.escape(prof)}</figcaption><div class="missing">missing</div></figure>')
    rows.append(f'<section><h2>{html.escape(screen)}</h2><div class="grid">{"".join(cells)}</div></section>')

doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{html.escape(brand)} ({html.escape(channel)}) Screen Gallery</title>
<style>
body{{font-family:system-ui,sans-serif;margin:24px;background:#111318;color:#eceef2}}
h1{{margin:0 0 8px}}p.meta{{color:#a7afbe;margin:0 0 24px}}
section{{margin:0 0 28px}}h2{{margin:0 0 10px;font-size:1.05rem;color:#c9d1e0}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px}}
figure{{margin:0;background:#1a1e26;border:1px solid #2b3140;border-radius:10px;padding:10px}}
figcaption{{font-size:.82rem;color:#b8c0d0;margin-bottom:8px}}
img{{width:100%;height:auto;border-radius:6px;display:block}}
.missing{{padding:24px;text-align:center;color:#e06c75;font-size:.85rem}}
</style></head><body>
<h1>{html.escape(brand)} ({html.escape(channel)}) Screen Gallery</h1>
<p class="meta">{len(pngs)} screenshots across {len(screens)} screens ({", ".join(profiles)}).</p>
{"".join(rows)}
</body></html>
"""
(out_dir / "index.html").write_text(doc, encoding="utf-8")

summary_lines = [
    f"### {brand} ({channel}) Screen Gallery",
    "",
    f"Captured **{len(pngs)}** PNGs across **{len(screens)}** screens (`phone-light`, `phone-dark`, `tablet-light`, `tablet-dark`) with offline `index.html`.",
    "",
    "| Screen | phone-light | phone-dark | tablet-light | tablet-dark |",
    "| --- | --- | --- | --- | --- |",
]
for screen in screens:
    marks = ["ok" if (out_dir / f"{prof}-{screen}.png").is_file() else "missing" for prof in profiles]
    summary_lines.append(f"| `{screen}` | " + " | ".join(marks) + " |")
(out_dir / "gallery-summary.md").write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
PY

ls -1 "$out"
