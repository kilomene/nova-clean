import sys, json, urllib.request
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

def req(url, method="GET", data=None):
    r = urllib.request.Request(url, method=method, data=data, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    with urllib.request.urlopen(r, timeout=60) as resp:
        return resp.status, dc.read_json_response(resp)

runs = req("https://api.github.com/repos/kilomene/nova-clean/actions/runs?per_page=12")[1]
for run in runs.get("workflow_runs", []):
    print(run["id"], run["name"], run["head_sha"][:7], run["status"], run.get("conclusion"), run["event"])
