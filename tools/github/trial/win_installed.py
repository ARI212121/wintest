# -*- coding: utf-8 -*-
"""Runs on a clean Windows machine (GitHub): installs the protected program and checks the 5 trial pages in it with
--trial-selftest (no internet, numbers only). python win_installed.py <setup.exe>  ->  trial_results.json, exit code 1 on failure."""
import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
TMP = os.environ.get("RUNNER_TEMP") or os.environ["TEMP"]
PAGE = os.path.join(ROOT, "tests", "page.jpg")
RES, BAD = {}, []


def install(setup, tag, portable=False):
    inst, data = os.path.join(TMP, "ky_" + tag), os.path.join(TMP, "kydata_" + tag, "כתב-יד AI")
    args = [setup, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", f"/DIR={inst}"]
    args += ["/PORTABLE=1"] if portable else [f"/DATADIR={data}"]
    rc = subprocess.run(args, timeout=1800).returncode
    print("install", tag, "exit", rc, flush=True)
    return os.path.join(inst, "app", "KtavYadAI_app.exe")


TRIAL_MAX, PER_RUN = 20, 7          # 20 trial pages (since 2.4.2); --trial-selftest tries 7 pages
USED = [0]                           # what the counter must show, kept by THIS script (not read from the program)


def run(exe, name, fresh_ok=None):
    """fresh_ok=None: the trial goes on from what this script counted; a reset of the trial would show as a wrong count."""
    want_ok = min(PER_RUN, TRIAL_MAX - USED[0])
    want_used = USED[0] + want_ok
    left = want_used < TRIAL_MAX
    out = os.path.join(TMP, f"trial_{name}.json")
    if os.path.exists(out):
        os.remove(out)
    try:
        rc = subprocess.run([exe, "--trial-selftest", PAGE, out], timeout=900).returncode
        text = open(out, encoding="utf-8").read()
        r = json.loads(text)
    except Exception as e:
        r, rc = {"error": f"{type(e).__name__}: {e}", "text": locals().get("text", "")[-1500:]}, None
    r["exit"] = rc
    good = (r.get("state") == "unlicensed" and r.get("max") == TRIAL_MAX and r.get("used_before") == USED[0]
            and r.get("runs") == ["ok"] * want_ok + ["blocked"] * (PER_RUN - want_ok)
            and r.get("used_after") == want_used and r.get("can_transcribe") is left and r.get("training_after") is left
            and (want_ok == 0 or (r.get("registry") is True and all(r.get("places") or [False]))))
    r["expected"] = {"used_before": USED[0], "ok": want_ok, "used_after": want_used}
    USED[0] = want_used
    r["pass"] = good
    RES[name] = r
    if not good:
        BAD.append(name)
    print(name, "PASS" if good else "FAIL", json.dumps(r, ensure_ascii=False), flush=True)
    return r


def ps(cmd):
    return subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True, timeout=60)


T0, M0 = time.time(), time.monotonic()          # the real time, from the monotonic clock (Set-Date does not move it)


def real_now():
    return T0 + (time.monotonic() - M0)


def offset():
    """How many days this computer's clock is away from the real time."""
    return (time.time() - real_now()) / 86400


def set_clock(days):
    """The clock = the real time + days (absolute, so a correction by Windows in between cannot add up)."""
    ms = int((real_now() + days * 86400) * 1000)
    p = ps(f"Set-Date -Date ([DateTimeOffset]::FromUnixTimeMilliseconds({ms}).LocalDateTime) | Out-Null")
    print("clock", days, "now", round(offset(), 2), p.stderr.strip()[:200], flush=True)


def desktop(app_exe, name, wait=75):
    """Starts the program as a user does (through the launcher) and photographs the real desktop twice, then closes it."""
    sys.path.insert(0, os.path.join(ROOT, "build"))
    try:
        import gh_build_windows as g
        launcher = os.path.join(os.path.dirname(os.path.dirname(app_exe)), "KtavYadAI.exe")
        p = subprocess.Popen([launcher], cwd=os.path.dirname(launcher))
        os.makedirs("shots", exist_ok=True)
        for k, t in enumerate((wait * 0.4, wait * 0.6)):
            time.sleep(t)
            g._screenshot(os.path.abspath(os.path.join("shots", f"{name}_{k + 1}.png")))
        print("desktop", name, "ok", flush=True)
    except Exception as e:
        print("desktop", name, "failed:", type(e).__name__, e, flush=True)
    finally:
        ps("Get-Process KtavYadAI_app, KtavYadAI -ErrorAction SilentlyContinue | Stop-Process -Force")
        time.sleep(3)


def main(setup):
    import hashlib
    h = hashlib.sha256()
    with open(setup, "rb") as f:
        for b in iter(lambda: f.read(1 << 22), b""):
            h.update(b)
    RES["sha256"] = h.hexdigest()
    want = os.environ.get("KY_EXPECT_SHA") or open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "installer.sha256")).read().strip()
    print("sha256", RES["sha256"], flush=True)
    if RES["sha256"] != want:                             # only the file that passed the security audit
        raise SystemExit("this is not the audited installer")
    exe = install(setup, "a")
    desktop(exe, "desktop_1_first_start")                 # as a new user sees it (trial, 5 scans left)
    r = run(exe, "1_first_seven")
    run(exe, "2_opened_again")
    run(exe, "2b_trial_used_up")
    desktop(exe, "desktop_2_trial_used_up")
    run(exe, "2c_opened_after_the_end")
    data, machine = r.get("data_dir"), r.get("machine_dir")
    if not data or not machine:
        BAD.append("folders unknown")
    else:
        shutil.rmtree(data)
        run(exe, "3_data_folder_deleted")
        shutil.rmtree(data)
        shutil.rmtree(machine)
        run(exe, "4_data_and_computer_folders_deleted")
    run(install(setup, "b"), "5_installed_again_elsewhere")
    run(install(setup, "c", portable=True), "6_portable_copy")
    for svc in ("w32time", "vmictimesync"):               # Windows and the virtual machine put the clock back by themselves
        print(svc, ps(f"Stop-Service {svc} -Force; Set-Service {svc} -StartupType Disabled; (Get-Service {svc}).Status").stdout.strip(),
              flush=True)
    try:
        for days, name in ((400, "7_clock_forward"), (-400, "8_clock_back")):
            set_clock(days)
            before = offset()
            r = run(exe, name)
            r["clock_days_before_after"] = [round(before, 2), round(offset(), 2)]
            print(name, "clock offset before/after:", r["clock_days_before_after"], flush=True)
            if any(abs(x - days) > 0.5 for x in r["clock_days_before_after"]):
                BAD.append(f"{name}: the clock was not moved during the whole check")
    finally:
        set_clock(0)
        if abs(offset()) > 0.01:
            BAD.append("the clock was not restored")


if __name__ == "__main__":
    try:
        main(os.path.abspath(sys.argv[1]))
    except (Exception, SystemExit) as e:
        BAD.append(f"{type(e).__name__}: {e}")
    RES["failed"] = BAD
    json.dump(RES, open("trial_results.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("FAILED:", BAD, flush=True)
    print("KY_RESULT_JSON " + json.dumps(RES, ensure_ascii=True, default=str), flush=True)   # the gate reads the log when artifacts cannot be stored
    sys.exit(1 if BAD else 0)
