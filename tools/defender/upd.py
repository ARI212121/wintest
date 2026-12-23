# the update from the small file, with the updater of the installed program itself (its compiled modules)
import sys, json, os
sys.dont_write_bytecode = True      # nothing may be added to the program folder
inst, z = sys.argv[1:3]
sys.path.insert(0, os.path.join(inst, "app", "_internal"))
base = os.path.join(inst, "app", "_internal")      # the packed libraries, as the program itself loads them at its start
for line in open(os.path.join(base, "ky_pack.txt"), encoding="utf-8"):
    w = line.split()
    if w[:1] == ["zip"]:
        sys.path.append(os.path.join(base, w[1]))
import importlib
for line in open(os.path.join(base, "ky_pack.txt"), encoding="utf-8"):
    w = line.split()
    if w[:1] == ["split"] and w[1].split(".")[0] == "cryptography":
        importlib.import_module(w[1]).__path__.append(os.path.join(base, w[2], *w[1].split(".")))
from cryptography.hazmat.primitives.asymmetric import ed25519
print("signature library:", ed25519.__file__)
from core import updater as U
import zipfile
with zipfile.ZipFile(z) as q:
    raw = q.read("protected/manifest.json"); sig = "sig2:" + q.read("protected/manifest.json.sig2").decode().strip()
print("CONTROL " + json.dumps({"real": U.signature_ok(raw, sig), "changed_file_refused": not U.signature_ok(raw + b" ", sig)}))
print("updater:", getattr(U, "__file__", ""))
U.configure(install_dir=inst)
i = U.check(inst, source=z)
ok = bool(i) and U.download(i, inst=inst)
print("RESULT " + json.dumps({"seen": bool(i), "version": (i or {}).get("version"), "ok": ok, "error": U.last_error()}))
sys.exit(0 if ok else 1)
