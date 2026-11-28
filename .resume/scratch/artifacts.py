import sys, urllib.request, urllib.error
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

def get(url):
    r = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    with urllib.request.urlopen(r, timeout=60) as resp: return dc.read_json_response(resp)

data = get("https://api.github.com/repos/kilomene/nova-clean/actions/runs/46202782596/artifacts?per_page=20")
for a in data.get("artifacts", []):
    print(a["id"], a["name"], a["size_in_bytes"], "expired" if a["expired"] else "ok")
