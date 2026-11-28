import sys, urllib.request
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

def req(url, method="GET"):
    r = urllib.request.Request(url, method=method, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code

runs = req.__wrapped__ if False else None
import json
def get(url):
    r = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    with urllib.request.urlopen(r, timeout=60) as resp:
        return dc.read_json_response(resp)

data = get("https://api.github.com/repos/kilomene/nova-clean/actions/runs?per_page=50&status=queued")
data2 = get("https://api.github.com/repos/kilomene/nova-clean/actions/runs?per_page=50&status=in_progress")
allruns = data.get("workflow_runs", []) + data2.get("workflow_runs", [])
keep = {"46197892202", "46197892149", "46197892077"}
for run in allruns:
    rid = str(run["id"])
    if rid in keep:
        print("KEEP", rid, run["name"], run["head_sha"][:7], run["status"])
        continue
    s = req(f"https://api.github.com/repos/kilomene/nova-clean/actions/runs/{rid}/cancel", "POST")
    print("CANCEL", rid, run["name"], run["head_sha"][:7], run["status"], "->", s)
