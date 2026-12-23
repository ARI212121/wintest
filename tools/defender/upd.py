# the update from the small file, with the updater of the installed program itself (its compiled modules)
import sys, json, os
inst, z = sys.argv[1:3]
sys.path.insert(0, os.path.join(inst, "app", "_internal"))
from core import updater as U
print("updater:", getattr(U, "__file__", ""))
U.configure(install_dir=inst)
i = U.check(inst, source=z)
ok = bool(i) and U.download(i, inst=inst)
print("RESULT " + json.dumps({"seen": bool(i), "version": (i or {}).get("version"), "ok": ok, "error": U.last_error()}))
sys.exit(0 if ok else 1)
