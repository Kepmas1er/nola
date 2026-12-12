"""Black-box checks for Nola's public, pre-signed Android downloads."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from zipfile import ZipFile

PACK = "dev.nola.android"
SIGNER = "7b19d0290a364caba98269e56cc1bf892f18aea1c302dccdba5602b176204e99"
ABIS = {"arm64-v8a": {"arm64-v8a"}, "universal": {"arm64-v8a", "armeabi-v7a", "x86", "x86_64"}}
ROOT = Path(os.environ["NOLA_APKS"])
TAG = os.environ["NOLA_TAG"]
REPO = os.environ["GITHUB_REPOSITORY"]


def require(condition, why):
    if not condition:
        raise RuntimeError(why)


require(re.fullmatch(r"v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", TAG), "Use a tag like v0.2.19")
VERSION = TAG[1:]
GPS = tuple(map(int, VERSION.split("."))) >= (0, 2, 19)
BACKGROUND = tuple(map(int, VERSION.split("."))) >= (0, 2, 20)
BATTERY = tuple(map(int, VERSION.split("."))) >= (0, 2, 21)
FILTER_SETTINGS = tuple(map(int, VERSION.split("."))) >= (0, 2, 22)
UPGRADE = BACKGROUND and os.environ.get("NOLA_API") == "36"
PREVIOUS_SHA = "349235b7449e00027dc3c7c68ba55c40d5df243113f7e89448ac6c4ce19fd446"
PREVIOUS = ROOT / "Nola-0.2.19-universal.apk"
NAMES = [f"Nola-{VERSION}-{abi}.apk" for abi in ABIS]


def run(*args, timeout=90):
    return subprocess.check_output(args, timeout=timeout, text=True, encoding="utf-8").strip()


def fetch():
    release = json.loads(run("gh", "api", f"repos/{REPO}/releases/tags/{TAG}"))
    require(release["tag_name"] == TAG and not release["draft"], "Expected a published release")
    assets = {a["name"]: a for a in release["assets"]}
    require({n for n in assets if n.lower().endswith(".apk")} == set(NAMES), "Unexpected APK set")
    require("### Что изменилось" in release["body"], "Missing in-app change notes")
    ROOT.mkdir(parents=True, exist_ok=True)
    for apk in NAMES:
        for name in (apk, apk + ".sha256"):
            asset = assets[name]
            require(asset["state"] == "uploaded", "Download incomplete")
            expected = f"https://github.com/{REPO}/releases/download/{TAG}/{name}"
            require(asset["browser_download_url"] == expected, "Unexpected updater URL")
            require(0 < asset["size"] <= (384 * 1024**2 if name == apk else 1024), "Unexpected size")
            path = ROOT / name
            with path.open("wb") as target:
                subprocess.run(["gh", "api", "-H", "Accept: application/octet-stream",
                                f"repos/{REPO}/releases/assets/{int(asset['id'])}"],
                               stdout=target, timeout=180, check=True)
            require(path.stat().st_size == asset["size"], "Size mismatch")
            require("sha256:" + digest(path) == asset["digest"], "GitHub digest mismatch")
    print(f"{TAG} · updater metadata and four downloads verified")
    if UPGRADE:
        # A pinned public APK from before the optional permission was introduced.
        with PREVIOUS.open("wb") as file:
            subprocess.run(["gh", "release", "download", "v0.2.19", "--repo", REPO,
                            "--pattern", PREVIOUS.name, "--output", "-"],
                           stdout=file, timeout=180, check=True)
        require(digest(PREVIOUS) == PREVIOUS_SHA, "Wrong migration fixture")


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def tools_dir():
    return Path(os.environ["ANDROID_HOME"]) / "build-tools" / "35.0.0"


def check():
    tools = tools_dir()
    suffix = ".exe" if os.name == "nt" else ""
    signer = tools / ("apksigner.bat" if suffix else "apksigner")
    codes = set()
    for abi, name in zip(ABIS, NAMES):
        apk = ROOT / name
        sha = digest(apk)
        require((ROOT / (name + ".sha256")).read_text(encoding="utf-8-sig").split() == [sha, name],
                "Incorrect SHA-256 sidecar")
        cert = run(signer, "verify", "--verbose", "--print-certs", apk)
        print(cert.split("Signer #1 certificate MD5 digest:")[0].strip(), flush=True)
        for proof in ["Number of signers: 1", "Signer #1 certificate SHA-256 digest: " + SIGNER,
                      "Verified using v2 scheme (APK Signature Scheme v2): true",
                      "Verified using v3 scheme (APK Signature Scheme v3): true"]:
            require(proof in cert.splitlines(), f"Signature verification failed, expected {proof}")
        run(tools / ("zipalign" + suffix), "-c", "-P", "16", "4", apk)
        info = run(tools / ("aapt" + suffix), "dump", "badging", apk)
        require(f"package: name='{PACK}' " in info and f"versionName='{VERSION}'" in info,
                "Invalid package name or release version")
        codes.add(int(re.search(r"versionCode='(\d+)'", info).group(1)))
        require("application-debuggable" not in info and "application-testOnly" not in info,
                "Unexpected debug or test package")
        require("launchable-activity: name='dev.nola.MainActivity'" in info, "No launcher")
        require("sdkVersion:'26'" in info and "targetSdkVersion:'36'" in info, "Android SDK version changed")
        if GPS:
            for permission in ["ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION", "FOREGROUND_SERVICE_LOCATION"]:
                require("android.permission." + permission in info, "GPS permission missing")
            require(("android.permission.ACCESS_BACKGROUND_LOCATION" in info) == BACKGROUND,
                    "Unexpected background access declaration for this version")
            require(("android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" in info) == BATTERY,
                    "Unexpected battery request declaration for this version")
            if FILTER_SETTINGS:
                for permission in ["ACCESS_LOCATION_EXTRA_COMMANDS", "RECEIVE_BOOT_COMPLETED"]:
                    require("android.permission." + permission in info, "GPS tools permission missing")
        with ZipFile(apk) as archive:
            names = archive.namelist()
            require(len(set(names)) == len(names) and archive.testzip() is None, "Damaged APK")
            require({n.split("/")[1] for n in names if n.startswith("lib/") and n.endswith("/libgojni.so")}
                    == ABIS[abi], "Native library ABI mismatch")
            if GPS:
                for key in ["atlas/world.bin", "atlas/cities.json", "licenses/LimaShield.txt",
                            "licenses/Natural-Earth.md"]:
                    require(archive.getinfo("assets/" + key).file_size > 0, "Missing atlas or notice")
        print(f"{name} · {sha} · signature, alignment, package and ABI OK")
    require(len(codes) == 1 and min(codes) > 0, "versionCode mismatch")


def smoke():
    serial = "emulator-5554"

    def adb(*args, timeout=90):
        return run("adb", "-s", serial, *args, timeout=timeout)

    def shell(*args):
        return adb("shell", *args)

    def visible(texts):
        for _ in range(7):
            xml = shell("uiautomator dump /data/local/tmp/nola-window.xml >/dev/null "
                        "&& cat /data/local/tmp/nola-window.xml || true")
            if "<hierarchy" in xml:
                tree = ET.fromstring(xml[xml.index("<hierarchy"):])
                for element in tree.iter("node"):
                    if element.get("package") == PACK and element.get("text") in texts:
                        return list(map(int, re.findall(r"\d+", element.get("bounds"))))
            time.sleep(2)
        focus = shell("dumpsys window | grep -E 'mCurrentFocus=|mFocusedApp=' || true")
        raise RuntimeError(f"Could not find {texts[0]} in Nola, focused window: {focus}")

    def control(label, *, field=None, expected=None):
        for _ in range(5):
            xml = shell("uiautomator dump /data/local/tmp/nola-editor.xml >/dev/null "
                        "&& cat /data/local/tmp/nola-editor.xml || true")
            if "<hierarchy" in xml:
                tree = ET.fromstring(xml[xml.index("<hierarchy"):])
                for e in tree.iter("node"):
                    if e.get("package") != PACK or e.get("enabled") != "true":
                        continue
                    if field is None and label not in (e.get("text"), e.get("content-desc")):
                        continue
                    if field is not None and (e.get("resource-id") != field or
                                              (expected and e.get("text") != expected)):
                        continue
                    x1, y1, x2, y2 = map(int, re.findall(r"-?\d+", e.get("bounds")))
                    if x2 > x1 and y2 > y1:
                        return str((x1+x2)//2), str((y1+y2)//2)
            time.sleep(1)
        focus = shell("dumpsys window | grep mCurrentFocus || true")
        raise RuntimeError(f"Missing control {label}, focused window: {focus}")

    def test_background():
        # This is an empty disposable emulator. Interact with the actual permission
        # controller and check Android's grants, not just the text in the app.
        size = re.search(r"(\d+)x(\d+)", shell("wm", "size"))
        width, height = map(int, size.groups())
        def find(titles, *, system=False, ids=(), scroll=False, absent=False):
            for attempt in range(7):
                xml = shell("uiautomator dump /data/local/tmp/nola-window.xml >/dev/null "
                            "&& cat /data/local/tmp/nola-window.xml || true")
                if "<hierarchy" in xml:
                    tree = ET.fromstring(xml[xml.index("<hierarchy"):])
                    packages = {"com.android.permissioncontroller", "com.google.android.permissioncontroller"} if system else {PACK}
                    for n in tree.iter("node"):
                        if n.get("package") not in packages:
                            continue
                        label = n.get("text", "").casefold()
                        res = n.get("resource-id", "").split("/")[-1]
                        if label not in titles and res not in ids:
                            continue
                        require(not absent, "Unexpected background switch before Android 10")
                        x, y, x2, y2 = map(int, re.findall(r"-?\d+", n.get("bounds")))
                        if x2 > x and y2 > y:
                            return str((x+x2)//2), str((y+y2)//2)
                    if absent and any(n.get("package") == PACK and n.get("text") == "Optional"
                                      for n in tree.iter("node")):
                        return
                    if scroll and any(n.get("package") == PACK for n in tree.iter("node")):
                        shell("input", "swipe", str(width//2), str(height*7//10),
                              str(width//2), str(height*3//10), "350")
                time.sleep(1)
            focus = shell("dumpsys window | grep mCurrentFocus || true")
            raise RuntimeError(f"Missing control {titles[0]} on API {level}: {focus}")

        def tap(label, **options):
            shell("input", "tap", *find([label], **options))

        def check_state(background):
            perms = shell("dumpsys", "package", PACK)
            for name in ["ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION"]:
                granted = f"android.permission.{name}: granted=true" in perms
                require(granted == (name != "ACCESS_BACKGROUND_LOCATION" or background), f"Wrong grant: {name}")
            require("dev.nola.gps.GpsService" not in shell("dumpsys", "activity", "services", PACK),
                    "A permission change started GPS")

        tap("gps setup", scroll=True)
        visible(["Continue"])
        if int(level) < 29:
            find(["optional"], scroll=True)
            find(["background location"], absent=True)
            print("No separate background access row before Android 10", flush=True)
        else:
            if not UPGRADE:
                tap("background location", scroll=True)
                tap("grant permission")
                tap("while using the app", system=True, ids=["permission_allow_foreground_only_button"])
            find(["background access not granted"], scroll=True)
            check_state(False)
            tap("background location")
            find(["location access in the background"])
            tap("cancel")
            find(["background access not granted"])
            check_state(False)
            print("Foreground and background requests separated. Dismissal kept foreground access", flush=True)
            tap("background location")
            tap("choose access")
            tap("allow all the time", system=True, ids=["permission_allow_always_button", "allow_always_radio_button"])
            for _ in range(15):
                if "android.permission.ACCESS_BACKGROUND_LOCATION: granted=true" in shell("dumpsys", "package", PACK):
                    break
                time.sleep(1)
            check_state(True)
            if "permissioncontroller" in shell("dumpsys window | grep mCurrentFocus || true"):
                shell("input", "keyevent", "KEYCODE_BACK")
            find(["allowed all the time"], scroll=True)
            print("Android allowed all the time. Nola refreshed the status without starting GPS", flush=True)
        if BATTERY:
            # Exercise the actual Android dialog. Never modify an allowlist
            # through adb. The package is installed on a new disposable AVD.
            def battery_state(expected):
                entries = shell("dumpsys", "deviceidle", "whitelist").splitlines()
                require(any(line.startswith("system,") for line in entries), "No device idle list")
                actual = any(line.strip().startswith("user," + PACK + ",") for line in entries)
                require(actual == expected, "Unexpected battery exemption")
                require("dev.nola.gps.GpsService" not in shell("dumpsys", "activity", "services", PACK),
                        "Battery request started GPS")

            def answer(allow):
                tap("battery optimization", scroll=True)
                for _ in range(6):
                    xml = shell("uiautomator dump /data/local/tmp/nola-battery.xml >/dev/null "
                                "&& cat /data/local/tmp/nola-battery.xml || true")
                    if "<hierarchy" in xml:
                        nodes = [n for n in ET.fromstring(xml[xml.index("<hierarchy"):]).iter("node")
                                 if n.get("package") == "com.android.settings"]
                        buttons = {n.get("resource-id"): n for n in nodes if n.get("enabled") == "true"}
                        if (all("android:id/button" + i in buttons for i in ("1", "2")) and
                                any("Nola" in n.get("text", "") for n in nodes)):
                            button = buttons["android:id/button1" if allow else "android:id/button2"]
                            x, y, x2, y2 = map(int, re.findall(r"-?\d+", button.get("bounds")))
                            require(x2 > x and y2 > y, "Empty battery dialog button")
                            shell("input", "tap", str((x+x2)//2), str((y+y2)//2))
                            return
                    time.sleep(1)
                focus = shell("dumpsys window | grep mCurrentFocus || true")
                raise RuntimeError(f"No Nola battery dialog after one tap on API {level}: {focus}")

            find(["optimization on"], scroll=True)
            battery_state(False)
            answer(False)
            find(["optimization on"], scroll=True)
            battery_state(False)
            print("Battery dialog opened for Nola. Cancel kept optimization on", flush=True)
            answer(True)
            find(["optimization off"], scroll=True)
            battery_state(True)
            print("Android exempted Nola. Checklist updated without starting GPS", flush=True)
        tap("continue")
        visible(["Start monitoring"])
        if FILTER_SETTINGS:
            shell("am", "start", "-W", "-n", activity, "-a", "dev.nola.android.OPEN_GPS_FILTER")
            visible(["Start filtering"])
            tap("filter settings", scroll=True)
            find(["gps and network difference"])
            find(["check interval"], scroll=True)
            tap("test filter", scroll=True)
            find(["with no satellites, the filter uses a ±46 m network fix."])
            find(["two 12 km jumps triggered the filter."])
            find(["the filter released the receiver for a probe and returned to gps after stable fixes."])
            shell("input", "keyevent", "KEYCODE_BACK")
            visible(["Filter settings"])
            shell("input", "keyevent", "KEYCODE_BACK")
            visible(["Start filtering"])
            require("dev.nola.gps.GpsService" not in shell("dumpsys", "activity", "services", PACK),
                    "A navigation action or simulation started GPS")
            print("Filter settings, network-only start, jump and recovery simulation passed without starting GPS",
                  flush=True)

    def test_editor():
        # A local fixture on this new emulator. No subscription or external server.
        uri = "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:32443?security=tls&type=tcp&sni=localhost#LabNode"
        launch = shell(f"am start -W -n {activity} -a android.intent.action.SEND -t text/plain "
                       f"--es android.intent.extra.TEXT '{uri}'")
        require("Status: ok" in launch, "Could not open the share preview")

        def tap(label):
            shell("input", "tap", *control(label))

        def change_name(discard, original="LabNode"):
            # A focused Android 9 text field can prevent UIAutomator from reaching idle.
            # Locate the fixed toolbar and footer before focusing the field. Verify the
            # result after leaving it, including a fresh re-read of the saved name.
            if int(level) <= 29:
                action = control("Back") if discard else control("apply", field="config-apply")
            shell("input", "tap", *control("name", field="config-NAME", expected=original))
            shell("input keyevent KEYCODE_MOVE_END && input text x")
            if int(level) > 29:
                # When the IME is visible, Android 15 moves the action above it.
                control("edited name", field="config-NAME", expected=original + "x")
                tap("Back" if discard else "Save")
                return
            time.sleep(0.7)
            if "mInputShown=true" in shell("dumpsys input_method | grep mInputShown || true"):
                shell("input", "keyevent", "KEYCODE_BACK")
                time.sleep(0.7)
            require(PACK in shell("dumpsys window | grep mCurrentFocus"), "Editor lost focus")
            shell("input", "tap", *action)

        tap("Import")
        control("LabNode")
        tap("Server details")
        tap("Configuration")
        change_name(discard=True)
        tap("Discard")
        control("LabNode")
        print("Shared local server imported. Discard left the original name intact", flush=True)
        tap("Server details")
        tap("Configuration")
        tap("Configuration actions")
        tap("Edit link")
        tap("Preview")
        tap("Fill in fields")
        change_name(discard=False)
        control("LabNodex")
        shell("am", "force-stop", PACK)
        require("Status: ok" in shell("am", "start", "-W", "-n", activity), "Could not reopen catalog")
        tap("Servers")
        control("LabNodex")
        tap("Server details")
        tap("Configuration")
        control("saved name", field="config-NAME", expected="LabNodex")
        print("Link preview repopulated the form. Renamed server persisted after relaunch", flush=True)

        if level == "28" and os.environ.get("NOLA_RECONNECT") == "1":
            # Regression check for the reconnect dialog on Android 9. Use only
            # the saved loopback profile and the local proxy, never a VPN or
            # a real remote endpoint. Verify the process survives the switch.
            server = shell("pidof", "system_server")
            shell("am", "force-stop", PACK)
            require("Status: ok" in shell("am", "start", "-W", "-n", activity), "Could not return home")
            tap("Servers")
            tap("LabNodex")
            visible(["VPN"])
            tap("Proxy")
            visible(["Local proxy"])
            tap("Start proxy")
            visible(["Proxy running"])
            app = shell("pidof", PACK)
            print("Local proxy shown for the loopback fixture on Android 9", flush=True)
            tap("Servers")
            tap("Server details")
            tap("Configuration")
            change_name(discard=False, original="LabNodex")
            control("LabNodexx")
            tap("Home")
            visible(["Proxy running"])
            width, height = map(int, re.search(r"(\d+)x(\d+)", shell("wm", "size")).groups())
            shell("input", "swipe", str(width//2), str(height*74//100), str(width//2), str(height//4), "400")
            visible(["Previous settings are still in use"])
            tap("Reconnect")
            visible(["Apply changes?"])
            tap("Continue")
            time.sleep(2)
            shell("input", "swipe", str(width//2), str(height//4), str(width//2), str(height*74//100), "350")
            visible(["Proxy running"])
            visible(["LabNodexx"])
            require(shell("pidof", PACK) == app and shell("pidof", "system_server") == server,
                    "Unexpected process restart during reconnect")
            tap("Stop proxy")
            visible(["Start proxy"])
            print("Android 9 confirmed changes, reconnected to the edited local profile and stopped", flush=True)

    def sample_card():
        # Keep the samples in memory. Ignore the notification area and navigation bar.
        raw = subprocess.check_output(["adb", "-s", serial, "exec-out", "screencap"], timeout=45)
        w, h = struct.unpack_from("<II", raw)
        require(320 <= w <= 4096 and 640 <= h <= 8192, "Unexpected emulator display size")
        stride, header = divmod(len(raw), w * h)
        require(stride in (2, 3, 4) and 12 <= header <= 64, "Unsupported screen buffer")
        return b"".join(raw[header + stride * (y*w + w//14) + 1:
                            header + stride * (y*w + w*13//14):stride*4]
                        for y in range(h*22//100, h*39//100, 4))

    def test_motion():
        still = sample_card()
        time.sleep(0.7)
        require(still == sample_card(), "Home kept moving with system animations disabled")
        shell("am", "force-stop", PACK)
        shell("settings", "put", "global", "animator_duration_scale", "1")
        require("Status: ok" in shell("am", "start", "-W", "-n", activity), "Could not restart Nola")
        time.sleep(2)
        require(PACK in shell("dumpsys window | grep mCurrentFocus"), "Expected the Nola window")
        first = sample_card()
        scores = []
        for _ in range(2):
            time.sleep(0.7)
            frame = sample_card()
            require(len(first) == len(frame) == len(still), "Display changed size")
            scores.append(sum(abs(a - b) > 2 for a, b in zip(first, frame)))
        print(f"Home card with reduced motion: still. With normal motion: {scores} of {len(first)} samples changed")
        require(min(scores) > len(first) // 500, "Home wave did not move")
        require(sum(abs(a - b) > 48 for a, b in zip(still, first)) < len(still) // 10,
                "Unexpected content change on the home screen")
        require("dev.nola.gps.GpsService" not in shell("dumpsys", "activity", "services", PACK),
                "GPS started on relaunch")

    adb("wait-for-device", timeout=180)
    for _ in range(90):
        if shell("getprop", "sys.boot_completed") == "1":
            break
        time.sleep(2)
    require(shell("getprop", "sys.boot_completed") == "1", "Android failed to boot")
    require(shell("getprop", "ro.kernel.qemu") == "1", "Expected an Android emulator")
    level = shell("getprop", "ro.build.version.sdk")
    require(level == os.environ["NOLA_API"], "Wrong Android system image")
    # UIAutomator's XML dump waits for an idle accessibility event queue.
    # Run the navigation test with reduced motion on the ephemeral emulator.
    for key in ["window_animation_scale", "transition_animation_scale", "animator_duration_scale"]:
        shell("settings", "put", "global", key, "0")
        require(float(shell("settings", "get", "global", key)) == 0, "Motion still enabled")
    shell("settings", "put", "system", "screen_off_timeout", "900000")
    shell("input", "keyevent", "KEYCODE_WAKEUP")
    shell("wm", "dismiss-keyguard")
    shell("input", "keyevent", "82")
    activity = PACK + "/dev.nola.MainActivity"
    if UPGRADE:
        require(digest(PREVIOUS) == PREVIOUS_SHA, "Unexpected previous version")
        require("Success" in adb("install", str(PREVIOUS), timeout=180), "Could not install 0.2.19")
        shell("am", "start", "-W", "-n", activity, "-a", "dev.nola.android.OPEN_GPS")
        visible(["GPS setup"])
        shell("input", "tap", *control("Continue"))
        visible(["Start monitoring"])
        shell("am", "force-stop", PACK)
        for permission in ["ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION"]:
            shell("pm", "grant", PACK, "android.permission." + permission)
        old = shell("dumpsys", "package", PACK)
        require("versionName=0.2.19" in old and "android.permission.ACCESS_BACKGROUND_LOCATION" not in old,
                "Unexpected 0.2.19 permissions")
    result = adb("install", "-r", str(ROOT / NAMES[1]), timeout=180)
    require("Success" in result, "APK install failed")
    require("Status: ok" in shell("am", "start", "-W", "-n", activity), "Could not launch Nola")
    visible(["VPN"])
    print(f"Universal installed and home rendered on API {level}")
    if GPS:
        test_motion()
        shell("settings", "put", "global", "animator_duration_scale", "0")
        shell("am", "force-stop", PACK)
        shell("am", "start", "-W", "-n", activity, "-a", "dev.nola.android.OPEN_GPS")
        if not UPGRADE:
            visible(["GPS setup", "Настройка GPS"])
            visible(["Device location", "Геолокация телефона"])
            x1, y1, x2, y2 = visible(["Continue", "Продолжить"])
            shell("input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))
        visible(["Start monitoring", "Запустить проверку"])
        services = shell("dumpsys", "activity", "services", PACK)
        require("ACTIVITY MANAGER SERVICES" in services and "dev.nola.gps.GpsService" not in services,
                "Unexpected GPS startup")
        permissions = shell("dumpsys", "package", PACK)
        location = ["ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION"]
        if BACKGROUND and int(level) >= 29:
            location.append("ACCESS_BACKGROUND_LOCATION")
        for permission in location:
            name = "android.permission." + permission
            granted = UPGRADE and permission != "ACCESS_BACKGROUND_LOCATION"
            require(name in permissions and (name + ": granted=true" in permissions) == granted,
                    f"Unexpected grant during setup: {name}")
        if UPGRADE:
            require(f"versionName={VERSION}" in permissions, "Upgrade version mismatch")
            print("Upgrade from 0.2.19 kept the guide preference and precise access without granting background", flush=True)
        else:
            print("GPS checklist skipped without permission requests or starting GPS", flush=True)
        if BACKGROUND:
            test_background()
        test_editor()
    require(shell("pidof", PACK), "Nola exited unexpectedly")


if __name__ == "__main__":
    {"fetch": fetch, "check": check, "smoke": smoke}[sys.argv[1]]()
