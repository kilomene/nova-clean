import sys, urllib.request, urllib.error
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

def get(url):
    r = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    with urllib.request.urlopen(r, timeout=60) as resp: return dc.read_json_response(resp)

def post(url):
    r = urllib.request.Request(url, method="POST", headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    try:
        with urllib.request.urlopen(r, timeout=60) as resp: return resp.status
    except urllib.error.HTTPError as e: return e.code

for status in ("queued", "in_progress"):
    data = get(f"https://api.github.com/repos/kilomene/nova-clean/actions/runs?per_page=50&status={status}")
    for run in data.get("workflow_runs", []):
        if run["head_sha"].startswith("eed3548"):
            print("KEEP", run["id"], run["name"], run["head_sha"][:7], status)
        else:
            print("CANCEL", run["id"], run["name"], run["head_sha"][:7], status, "->", post(f"https://api.github.com/repos/kilomene/nova-clean/actions/runs/{run['id']}/cancel"))
