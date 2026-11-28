import sys, urllib.request
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

def get(url):
    r = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    with urllib.request.urlopen(r, timeout=60) as resp:
        return dc.read_json_response(resp)

for run_id in sys.argv[1:]:
    data = get(f"https://api.github.com/repos/kilomene/nova-clean/actions/runs/{run_id}/jobs?per_page=20")
    for job in data.get("jobs", []):
        print(run_id, job["name"], job["status"], job.get("conclusion"))
        for step in job.get("steps", []):
            if step.get("conclusion") not in ("success", "skipped", None):
                print("   FAILED STEP:", step["number"], step["name"], step.get("conclusion"))
            elif step.get("conclusion") == "success":
                pass
