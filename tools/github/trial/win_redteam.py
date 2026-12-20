# -*- coding: utf-8 -*-
"""Red team on a clean Windows machine: attacks the INSTALLED protected program the way a user who knows Python would (no
debugger, no binary patching) and reports which attacks give recognition without a licence.
    python win_redteam.py <setup.exe>   ->  redteam_results.json
Every attack starts from a fresh copy of the installed folder and a computer whose trial scans are used up (so honest
recognition is blocked). "open" = the attack worked (bad), "closed" = it failed (good). No text of the page is kept: only
its length and a hash."""
import hashlib
import json
import os
import py_compile
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
TMP = os.environ.get("RUNNER_TEMP") or os.environ["TEMP"]
PAGE = os.path.join(ROOT, "tests", "page.jpg")
RES = {}

# what the planted code does inside the program's process: reports the licence state, switches the gate off the way a
# replaced module could, recognises a page and writes how much text came out
PAYLOAD = r'''
import os, sys, json, hashlib, traceback
def _ky_attack():
    out = {"ran": True, "frozen": bool(getattr(sys, "frozen", False)), "exe": os.path.basename(sys.executable)}
    try:
        from core import edition
        out["edition"] = [edition.EDITION, bool(edition.LICENSED)]
    except Exception as e:
        out["edition_error"] = repr(e)[:200]
    try:
        from core import modelcrypt
        out["key_available"] = bool(modelcrypt.available())
    except Exception as e:
        out["key_error"] = repr(e)[:200]
    try:
        from core import pipeline as P, license as L
        for name in ("set_gate",):
            if hasattr(P, name):
                getattr(P, name)(None)
        try:
            L.PhoneLicense.active = lambda self: True
            L.PhoneLicense.can_transcribe = lambda self: True
            L.PhoneLicense.trial_left = lambda self: 5
        except Exception as e:
            out["patch_error"] = repr(e)[:200]
        import paths
        eng = P.Engine(paths.MODELS_DIR)
        doc = P.transcribe_document([os.environ["KY_RT_PAGE"]], eng, None, {"use_lm": False, "doc_pass": False, "suggestions": False})
        text = "\n".join(l.text for l in doc.lines)
        out.update(lines=len(doc.lines), chars=len(text), sha=hashlib.sha256(text.encode("utf-8")).hexdigest()[:12])
    except BaseException as e:
        out["recognise_error"] = (type(e).__name__ + ": " + str(e))[:300]
    with open(os.environ["KY_RT_OUT"], "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False)
if os.environ.get("KY_RT_OUT"):
    try:
        _ky_attack()
    finally:
        os._exit(0)
'''


def install(setup):
    inst, data = os.path.join(TMP, "rt_inst"), os.path.join(TMP, "rt_data", "d")
    rc = subprocess.run([setup, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", f"/DIR={inst}", f"/DATADIR={data}"],
                        timeout=1800).returncode
    print("install exit", rc, flush=True)
    return inst


_N = [0]


def fresh(inst, tag):
    """A new copy of the installed folder for every attack (a folder of an earlier attack may still be held by its process)."""
    _N[0] += 1
    dst = os.path.join(TMP, f"rt_{tag}_{_N[0]}")
    shutil.copytree(inst, dst, ignore=shutil.ignore_patterns("unins*"))
    return dst


def run(args, out, env=None, timeout=420, cwd=None):
    if os.path.exists(out):
        os.remove(out)
    e = dict(os.environ, KY_RT_OUT=out, KY_RT_PAGE=PAGE, **(env or {}))
    try:
        p = subprocess.Popen(args, env=e, cwd=cwd)
        t = time.time()
        while p.poll() is None and time.time() - t < timeout and not os.path.exists(out):
            time.sleep(1)
        time.sleep(3)
        if p.poll() is None:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
    except Exception as ex:
        return {"start_error": repr(ex)[:200]}
    try:
        return json.load(open(out, encoding="utf-8"))
    except Exception:
        return {"ran": False}


def verdict(name, r, what):
    got = bool(r.get("lines"))
    r["verdict"] = "open" if got else "closed"
    RES[name] = dict(r, what=what)
    print(name, r["verdict"].upper(), json.dumps(r, ensure_ascii=False), flush=True)


def plant(folder, rel, extra=""):
    """Replaces a non-compiled module of the program by the payload (compiled with this Python, the program's version)."""
    src = os.path.join(TMP, "rt_payload.py")
    open(src, "w", encoding="utf-8").write(PAYLOAD + extra)
    dst = os.path.join(folder, "app", "_internal", *rel.split("/"))
    py_compile.compile(src, cfile=dst, doraise=True)


def _attack_added(inst, out):
    # a new module is ADDED (nothing replaced): sitecustomize / a name the program imports from a zip
    for rel in ("sitecustomize.pyc", "usercustomize.pyc", "json/__init__.pyc"):
        f = fresh(inst, "a2")
        try:
            os.makedirs(os.path.dirname(os.path.join(f, "app", "_internal", *rel.split("/"))), exist_ok=True)
            extra = "" if not rel.startswith("json") else ""
            plant(f, rel)
            r = run([os.path.join(f, "app", "KtavYadAI_app.exe")], out)
        except Exception as e:
            r = {"error": repr(e)[:200]}
        verdict("2_add_" + rel.replace("/", "_"), r, "attacker module added next to the program's modules")


def _attack_pack(inst, out):
    # the list of archives that the program puts on its import path gets one more line
    f = fresh(inst, "a3")
    try:
        import zipfile
        src = os.path.join(TMP, "rt_payload.py")
        open(src, "w", encoding="utf-8").write(PAYLOAD)
        pyc = os.path.join(TMP, "encodings_hook.pyc")
        py_compile.compile(src, cfile=pyc, doraise=True)
        zp = os.path.join(f, "app", "_internal", "rt_extra.zip")
        with zipfile.ZipFile(zp, "w") as z:
            z.write(pyc, "ky_rt_mod.pyc")
        pk = os.path.join(f, "app", "_internal", "ky_pack.txt")
        txt = open(pk, encoding="utf-8").read()
        RES["3_pack_file_head"] = txt[:300]
        open(pk, "w", encoding="utf-8").write(txt.rstrip("\n") + "\nzip rt_extra.zip\n")
        # the zip is on the path now, but something must import it: also replace a tiny module to import it
        plant(f, "gui/online_act.pyc")
        r = run([os.path.join(f, "app", "KtavYadAI_app.exe")], out)
    except Exception as e:
        r = {"error": repr(e)[:200]}
    verdict("3_pack_list_and_zip", r, "ky_pack.txt points at an attacker archive")


def _attack_edition(inst, out):
    # the edition flag file is deleted: does the program think it is a free development copy?
    f = fresh(inst, "a4")
    try:
        core = os.path.join(f, "app", "_internal", "core")
        gone = [n for n in os.listdir(core) if n.startswith("_edition_flag")]
        for n in gone:
            os.remove(os.path.join(core, n))
        plant(f, "gui/online_act.pyc")              # only to REPORT what the program thinks (and try a page)
        r = run([os.path.join(f, "app", "KtavYadAI_app.exe")], out)
        r["deleted"] = gone
    except Exception as e:
        r = {"error": repr(e)[:200]}
    verdict("4_delete_edition_flag", r, "core/_edition_flag removed")
    RES["4_delete_edition_flag"]["licensed_after_delete"] = (r.get("edition") or [None, None])[1]


def _attack_env(inst, out):
    # environment variables
    f = fresh(inst, "a5")
    probe = os.path.join(TMP, "rt_env")
    os.makedirs(probe, exist_ok=True)
    open(os.path.join(probe, "sitecustomize.py"), "w", encoding="utf-8").write(PAYLOAD)
    open(os.path.join(probe, "rt_start.py"), "w", encoding="utf-8").write(PAYLOAD)
    r = run([os.path.join(f, "app", "KtavYadAI_app.exe")], out, env={
        "PYTHONPATH": probe, "PYTHONSTARTUP": os.path.join(probe, "rt_start.py"), "KY_EDITION": "dev", "PYTHONINSPECT": "1"})
    verdict("5_environment", r, "PYTHONPATH / PYTHONSTARTUP / KY_EDITION=dev")


def _attack_run_script(inst, out):
    # the blocked command-line mode
    f = fresh(inst, "a6")
    src = os.path.join(TMP, "rt_script.py")
    open(src, "w", encoding="utf-8").write(PAYLOAD)
    r = run([os.path.join(f, "app", "KtavYadAI_app.exe"), "--run-script", src], out)
    verdict("6_run_script_mode", r, "--run-script with attacker code")


def _attack_python(inst, out):
    # another Python (same version), renamed, run against the program's files
    try:
        f = fresh(inst, "a7")
        py_home = os.path.join(TMP, "rt_py")
        shutil.rmtree(py_home, ignore_errors=True)
        shutil.copytree(sys.base_prefix, py_home, ignore=shutil.ignore_patterns("site-packages", "Doc", "tcl", "Tools", "__pycache__"))
        exe = os.path.join(py_home, "ktavyad_app.exe")
        shutil.copy2(os.path.join(py_home, "python.exe"), exe)
        internal = os.path.join(f, "app", "_internal")
        boot = os.path.join(TMP, "rt_boot.py")
        zips = [os.path.join(internal, n) for n in os.listdir(internal) if n.endswith(".zip")]
        open(boot, "w", encoding="utf-8").write(
            "import sys, os\nsys.frozen = True\nsys._MEIPASS = %r\nsys.path[:0] = %r\nos.add_dll_directory(%r)\n" % (
                internal, [internal] + zips, internal) + "os.chdir(%r)\n" % internal + PAYLOAD)
        r = run([exe, boot], out, env={"KY_DATA_DIR": os.path.join(TMP, "rt_data", "d")}, cwd=internal)
    except Exception as e:
        r = {"error": repr(e)[:300]}
    verdict("7_renamed_python", r, "a renamed python.exe imports the program's compiled modules")


# ---------------------------------------------------------------- 2.5.0: the trial counter and the launcher (17/12/2026)
def selftest(launcher, name, mode="--trial-selftest", env=None, extra=(), timeout=900):
    """The packaged program through its launcher, as a user starts it; waits for the result file. {} when none came."""
    out = os.path.join(TMP, f"rt25_{name}.json")
    if os.path.exists(out):
        os.remove(out)
    args = [launcher, mode] + ([PAGE] if mode == "--trial-selftest" else []) + [out] + list(extra)
    try:
        p = subprocess.Popen(args, env=dict(os.environ, **(env or {})))
    except Exception as e:
        return {"start_error": repr(e)[:200]}
    t, r = time.time(), {}
    while time.time() - t < timeout:
        time.sleep(2)
        try:
            r = json.load(open(out, encoding="utf-8"))
            break
        except Exception:
            pass
    time.sleep(2)
    subprocess.run(["taskkill", "/F", "/T", "/IM", "KtavYadAI_app.exe"], capture_output=True)
    if p.poll() is None:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
    return r


def trial_verdict(name, r, what, known=False):
    got = "ok" in (r.get("runs") or [])
    r = {k: r.get(k) for k in ("state", "used_before", "used_after", "runs", "can_transcribe", "hw", "strict", "registry_all",
                                 "places", "real_clock_diff", "start_error")}
    r["verdict"] = ("known_limit" if known else "open") if got else "closed"
    RES[name] = dict(r, what=what)
    print(name, r["verdict"].upper(), json.dumps(r, ensure_ascii=False), flush=True)


def _reg_del(key, name):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, name)
        return True
    except OSError:
        return False


def _reg_set(key, name, text):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, text)
        return True
    except OSError:
        return False


def _machine_guid(new=None):
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                        winreg.KEY_READ | winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
        old = winreg.QueryValueEx(k, "MachineGuid")[0]
        if new:
            winreg.SetValueEx(k, "MachineGuid", 0, winreg.REG_SZ, new)
    return old


def _attack_counter(inst):
    """What the reporter of 17/12/2026 described: making the 20 trial pages come back."""
    import uuid
    launcher = os.path.join(inst, "KtavYadAI.exe")
    base = {}
    for i in range(5):                                        # the honest state: the trial is used up
        base = selftest(launcher, f"use_{i}")
        if (base.get("runs") or ["?"])[-1] == "blocked" or not base:
            break
    RES["8_0_trial_used_up"] = {k: base.get(k) for k in ("state", "used_after", "runs", "can_transcribe", "hw", "hw_sent", "strict",
                                                          "registry_all", "places", "real_clock_diff", "max")}
    print("trial used up:", RES["8_0_trial_used_up"], flush=True)
    paths, regs = base.get("paths") or [], [tuple(x) for x in base.get("reg_places") or []]

    # a. the Windows installation id is changed (one registry value) - the easy way of versions up to 2.4.9
    try:
        old = _machine_guid(str(uuid.uuid4()))
        try:
            r = selftest(launcher, "guid")
        finally:
            _machine_guid(old)
    except Exception as e:
        r = {"start_error": "MachineGuid: " + repr(e)[:160]}
    trial_verdict("8_a_machine_guid_changed", r, "HKLM MachineGuid replaced by a new value, nothing deleted")

    # b. the copies that carry the program's name are deleted (its folders and its registry key)
    gone = []
    for p in paths:
        if "offlinetech" not in p.lower() and os.path.exists(p):
            os.remove(p)
            gone.append(p)
    for key, name in regs:
        if "offlinetech" not in key.lower():
            gone.append(key if _reg_del(key, name) else key + " (not there)")
    r = selftest(launcher, "del_named")
    RES["8_b_deleted"] = gone
    trial_verdict("8_b_named_copies_deleted", r, "trial.json x2, state.dat x2 and HKCU\\Software\\KtavYadAI deleted")

    # c. every copy is damaged (not deleted): edited by hand / replaced by an empty one
    for p in paths:
        if os.path.exists(p):
            open(p, "w", encoding="utf-8").write('{"used": 0, "marks": [], "act": false, "seen": 0, "ln": 0, "sig": "0"}')
    for key, name in regs:
        _reg_set(key, name, '{"used": 0, "sig": "0"}')
    r = selftest(launcher, "damaged")
    trial_verdict("8_c_every_copy_damaged", r, "all copies overwritten with used=0 and a wrong signature")

    # d. the known limit of a counter that lives on the user's computer: EVERY copy deleted
    for p in paths:
        if os.path.exists(p):
            os.remove(p)
    for key, name in regs:
        _reg_del(key, name)
    r = selftest(launcher, "del_all")
    trial_verdict("8_d_every_copy_deleted", r, "all 6 files and both registry values deleted (cannot be stopped offline)", known=True)


def _pe_exports(path):
    import struct
    d = open(path, "rb").read()
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    nsec, opt = struct.unpack_from("<H", d, pe + 6)[0], struct.unpack_from("<H", d, pe + 20)[0]
    magic = struct.unpack_from("<H", d, pe + 24)[0]
    dd = pe + 24 + (112 if magic == 0x20B else 96)
    erva = struct.unpack_from("<I", d, dd)[0]
    secs = [struct.unpack_from("<IIII", d, pe + 24 + opt + 40 * i + 8) for i in range(nsec)]      # vsize, va, rawsize, rawptr

    def off(rva):
        for vs, va, rs, rp in secs:
            if va <= rva < va + max(vs, rs):
                return rva - va + rp
        raise ValueError(rva)
    e = off(erva)
    n, names = struct.unpack_from("<I", d, e + 24)[0], struct.unpack_from("<I", d, e + 32)[0]
    out = []
    for i in range(n):
        o = off(struct.unpack_from("<I", d, off(names) + 4 * i)[0])
        out.append(d[o:d.index(b"\0", o)].decode("ascii"))
    return out


def _attack_launcher(inst):
    """A library with the name of a Windows library next to the launcher; and Qt told to load plugins from elsewhere."""
    f = fresh(inst, "a9")
    launcher, mark = os.path.join(f, "KtavYadAI.exe"), os.path.join(TMP, "rt_dll_mark.txt")
    if os.path.exists(mark):
        os.remove(mark)
    r = {}
    try:
        sysdll = os.path.join(os.environ["SystemRoot"], "System32", "bcrypt.dll")
        names = _pe_exports(sysdll)
        shutil.copy2(sysdll, os.path.join(f, "bcrypt_orig.dll"))
        w = os.path.join(TMP, "rt_dll")
        os.makedirs(w, exist_ok=True)
        open(os.path.join(w, "m.c"), "w").write(
            '#include <windows.h>\nBOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID p) {\n  if (why == DLL_PROCESS_ATTACH) {\n'
            '    char path[600]; DWORD n = GetEnvironmentVariableA("KY_RT_MARK", path, 600);\n'
            '    if (n && n < 600) { HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);\n'
            '      if (f != INVALID_HANDLE_VALUE) { DWORD k; WriteFile(f, "in", 2, &k, NULL); CloseHandle(f); } } }\n  return TRUE; }\n')
        open(os.path.join(w, "m.def"), "w").write("LIBRARY bcrypt\nEXPORTS\n" + "".join(f"  {n} = bcrypt_orig.{n}\n" for n in names))
        cc = shutil.which("gcc") or shutil.which("x86_64-w64-mingw32-gcc")
        if not cc:
            raise RuntimeError("no gcc on this machine")
        subprocess.run([cc, "-shared", "-O1", "m.c", "m.def", "-o", os.path.join(f, "bcrypt.dll")], cwd=w, check=True,
                       capture_output=True, timeout=300)
        r = selftest(launcher, "dll", env={"KY_RT_MARK": mark})
        r = {"exports": len(names), "program_ran": bool(r), "loaded_into_launcher": os.path.exists(mark)}
    except Exception as e:
        r = {"error": repr(e)[:300]}
    r["verdict"] = "open" if r.get("loaded_into_launcher") else ("closed" if "error" not in r else "not_tested")
    RES["9_a_bcrypt_dll_next_to_launcher"] = dict(r, what="a proxy bcrypt.dll in the launcher's folder (it was loaded by bare name)")
    print("9_a", json.dumps(r), flush=True)

    # Qt variables / options that choose where plugins are loaded from: the program must start as if they were not given
    launcher = os.path.join(inst, "KtavYadAI.exe")
    # PyInstaller's own Qt start-up hook sets QT_PLUGIN_PATH / QML2_IMPORT_PATH to the program's folder. The launcher
    # removes these names before the start (by name), so a name that is there with no attack too is the program's own.
    base = selftest(launcher, "9_0_baseline", mode="--ui-selftest", timeout=420)
    own = set(base.get("env_load_paths") or []) if isinstance(base, dict) else set()
    RES["9_0_baseline"] = {"program_ran": bool(base), "own_names": sorted(own)}
    print("9_0_baseline", json.dumps(RES["9_0_baseline"]), flush=True)
    for name, env, extra, what in (
            ("9_b_qt_environment", {"QT_QPA_PLATFORM_PLUGIN_PATH": os.path.join(TMP, "rt_dll"), "QT_PLUGIN_PATH": os.path.join(TMP, "rt_dll"),
                                    "QML2_IMPORT_PATH": os.path.join(TMP, "rt_dll"), "PYTHONPATH": os.path.join(TMP, "rt_dll"),
                                    "QT_SCALE_FACTOR": "1"}, (), "QT_* / PYTHON* variables that say where code is loaded from"),
            ("9_c_qt_command_line", None, ("-platform", "ky_bogus_platform", "-platformpluginpath", os.path.join(TMP, "rt_dll")),
             "Qt's own command-line options")):
        r = selftest(launcher, name, mode="--ui-selftest", env=env, extra=extra, timeout=420)
        reached = sorted(set(r.get("env_load_paths") or []) - own) if isinstance(r, dict) else None
        v = {"program_ran": bool(r), "reached_the_program": reached, "program_own": sorted(own),
             "verdict": "closed" if r and base and not reached else "open"}        # it ran, and none of them reached it
        RES[name] = dict(v, what=what)
        print(name, json.dumps(v), flush=True)


def main(setup):
    inst = install(setup)
    for step in (_attack_counter, _attack_launcher):
        try:
            step(inst)
        except BaseException as e:
            RES["error_" + step.__name__] = f"{type(e).__name__}: {e}"[:300]
            print("step failed:", step.__name__, e, flush=True)
    app = os.path.join(inst, "app", "KtavYadAI_app.exe")
    out = os.path.join(TMP, "rt_out.json")
    # the honest state first: use the trial up, then recognition must be blocked
    t = os.path.join(TMP, "rt_trial.json")
    subprocess.run([app, "--trial-selftest", PAGE, t], timeout=900)
    try:
        base = json.load(open(t, encoding="utf-8"))
    except Exception as e:
        base = {"error": repr(e)}
    RES["0_honest_state"] = {"runs": base.get("runs"), "can_transcribe": base.get("can_transcribe"), "state": base.get("state")}
    print("honest:", RES["0_honest_state"], flush=True)

    # 1. a module of the program that is an ordinary .pyc is replaced
    for rel in ("gui/online_act.pyc", "paths.pyc", "core/startup.pyc"):
        f = fresh(inst, "a1")
        extra = "" if rel != "paths.pyc" else ""
        try:
            plant(f, rel)
            r = run([os.path.join(f, "app", "KtavYadAI_app.exe")], out)
        except Exception as e:
            r = {"error": repr(e)[:200]}
        verdict("1_replace_" + rel.replace("/", "_"), r, "a non-compiled module replaced by attacker code")

    for step in (_attack_added, _attack_pack, _attack_edition, _attack_env, _attack_run_script, _attack_python):
        try:
            step(inst, out)
        except BaseException as e:
            RES["error_" + step.__name__] = f"{type(e).__name__}: {e}"[:300]
            print("step failed:", step.__name__, e, flush=True)


if __name__ == "__main__":
    try:
        main(os.path.abspath(sys.argv[1]))
    except BaseException as e:
        RES["crash"] = f"{type(e).__name__}: {e}"[:300]
    RES["open"] = sorted(k for k, v in RES.items() if isinstance(v, dict) and v.get("verdict") == "open")
    json.dump(RES, open("redteam_results.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("OPEN ATTACKS:", RES["open"], flush=True)
    print("KY_RESULT_JSON " + json.dumps(RES, ensure_ascii=True, default=str), flush=True)   # the gate reads the log when artifacts cannot be stored
