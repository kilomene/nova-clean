import sys, json, urllib.request, urllib.error
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc
data = json.dumps({"ref": "refs/tags/v0.1.2", "sha": "eed3548beee338a03eeddc77ac60e428b1a52bf7"}).encode()
r = urllib.request.Request("https://api.github.com/repos/kilomene/nova-clean/git/refs", method="POST", data=data, headers={"Accept": "application/vnd.github+json"})
dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
try:
    with urllib.request.urlopen(r, timeout=60) as resp:
        print("tag created:", resp.status, dc.read_json_response(resp).get("ref"))
except urllib.error.HTTPError as e:
    print("tag create HTTP", e.code, e.read()[:200])
