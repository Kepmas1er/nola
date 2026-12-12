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
            for permission in ["ACCESS_BACKGROUND_LOCATION", "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"]:
                require("android.permission." + permission not in info, "Unexpected GPS permission")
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
        focus = shell("dumpsys window windows | grep -E 'mCurrentFocus=|mFocusedApp=' || true")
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
        raise RuntimeError("Missing server editor control: " + label)

    def test_editor():
        # A local fixture on this new emulator. No subscription or external server.
        uri = "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:32443?security=tls&type=tcp&sni=localhost#LabNode"
        launch = shell(f"am start -W -n {activity} -a android.intent.action.SEND -t text/plain "
                       f"--es android.intent.extra.TEXT '{uri}'")
        require("Status: ok" in launch, "Could not open the share preview")

        def tap(label):
            shell("input", "tap", *control(label))

        def change_name(discard):
            # A focused Android 9 text field can prevent UIAutomator from reaching idle.
            # Locate the fixed toolbar and footer before focusing the field. Verify the
            # result after leaving it, including a fresh re-read of the saved name.
            if level == "28":
                action = control("Back") if discard else control("apply", field="config-apply")
            shell("input", "tap", *control("name", field="config-NAME", expected="LabNode"))
            shell("input keyevent KEYCODE_MOVE_END && input text x")
            if level != "28":
                # When the IME is visible, Android 15 moves the action above it.
                control("edited name", field="config-NAME", expected="LabNodex")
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
    result = adb("install", str(ROOT / NAMES[1]), timeout=180)
    require("Success" in result, "APK install failed")
    activity = PACK + "/dev.nola.MainActivity"
    require("Status: ok" in shell("am", "start", "-W", "-n", activity), "Could not launch Nola")
    visible(["VPN"])
    print(f"Universal installed and home rendered on API {level}")
    if GPS:
        test_motion()
        shell("settings", "put", "global", "animator_duration_scale", "0")
        shell("am", "force-stop", PACK)
        shell("am", "start", "-W", "-n", activity, "-a", "dev.nola.android.OPEN_GPS")
        visible(["GPS setup", "Настройка GPS"])
        visible(["Device location", "Геолокация телефона"])
        x1, y1, x2, y2 = visible(["Continue", "Продолжить"])
        shell("input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))
        visible(["Start monitoring", "Запустить проверку"])
        services = shell("dumpsys", "activity", "services", PACK)
        require("ACTIVITY MANAGER SERVICES" in services and "dev.nola.gps.GpsService" not in services,
                "Unexpected GPS startup")
        permissions = shell("dumpsys", "package", PACK)
        for permission in ["ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION"]:
            name = "android.permission." + permission
            require(name in permissions and name + ": granted=true" not in permissions,
                    "Unexpected GPS permission during initial setup")
        print("GPS checklist skipped without permission requests or starting GPS", flush=True)
        test_editor()
    require(shell("pidof", PACK), "Nola exited unexpectedly")


if __name__ == "__main__":
    {"fetch": fetch, "check": check, "smoke": smoke}[sys.argv[1]]()
