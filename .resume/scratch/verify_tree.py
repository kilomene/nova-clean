import sys, os, json, hashlib, urllib.request
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

def get(url):
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(req, "custom.github", allowed_hosts=["api.github.com"])
    with urllib.request.urlopen(req, timeout=60) as r:
        return dc.read_json_response(r)

root = "/home/hatch/workspace/nova-clean"
SKIP = {".git", "__pycache__", ".pytest_cache", ".venv", "node_modules", "data", "out", "target", ".cargo"}
EXCLUDE_TOP = {"icon", ".resume"}
def blob_sha(c): return hashlib.sha1(b"blob %d\0" % len(c) + c).hexdigest()
local = {}
for dirpath, dirnames, filenames in os.walk(root):
    rel_dir = os.path.relpath(dirpath, root)
    if rel_dir == ".":
        dirnames[:] = [d for d in dirnames if d not in SKIP and d not in EXCLUDE_TOP]
    else:
        dirnames[:] = [d for d in dirnames if d not in SKIP]
    for fn in filenames:
        if fn.endswith(".pyc"): continue
        full = os.path.join(dirpath, fn)
        with open(full, "rb") as f: local[os.path.relpath(full, root)] = blob_sha(f.read())
tree = get("https://api.github.com/repos/kilomene/nova-clean/git/trees/main?recursive=1")
remote = {t["path"]: t["sha"] for t in tree["tree"] if t["type"] == "blob"}
missing = [p for p in local if p not in remote]
extra = [p for p in remote if p not in local]
diff = [p for p in local if p in remote and local[p] != remote[p]]
print(f"local {len(local)} remote {len(remote)} missing {len(missing)} extra {len(extra)} differ {len(diff)}")
for p in missing[:10]: print("MISSING", p)
for p in extra[:10]: print("EXTRA", p)
for p in diff[:10]: print("DIFFER", p)
head = get("https://api.github.com/repos/kilomene/nova-clean/git/refs/heads/main")
print("main head:", head["object"]["sha"])
