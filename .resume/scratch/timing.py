import sys, urllib.request
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

def get(url):
    r = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    with urllib.request.urlopen(r, timeout=60) as resp: return dc.read_json_response(resp)

data = get("https://api.github.com/repos/kilomene/nova-clean/actions/runs/46199824093/jobs?per_page=20")
for job in data.get("jobs", []):
    print("JOB", job["name"], job["started_at"], "->", job["completed_at"])
    for step in job.get("steps", []):
        if step["number"] >= 11:
            print(f"   {step['number']:>2} {step['name'][:60]:<60} {step.get('started_at')} -> {step.get('completed_at')} [{step.get('conclusion')}]")
