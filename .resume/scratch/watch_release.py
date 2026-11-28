import sys, time, urllib.request, urllib.error
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

RUN = "46203384611"
def get(url):
    r = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    with urllib.request.urlopen(r, timeout=60) as resp: return dc.read_json_response(resp)

for i in range(40):
    try:
        run = get(f"https://api.github.com/repos/kilomene/nova-clean/actions/runs/{RUN}")
        print(f"poll {i}: status={run['status']} conclusion={run.get('conclusion')}", flush=True)
        if run["status"] == "completed":
            data = get(f"https://api.github.com/repos/kilomene/nova-clean/actions/runs/{RUN}/jobs?per_page=20")
            for job in data.get("jobs", []):
                print(f"JOB {job['name']} -> {job.get('conclusion')}")
                for step in job.get("steps", []):
                    print(f"   {step['number']:>2} {step['name'][:90]:<90} {step.get('conclusion')}")
            break
    except Exception as e:
        print(f"poll {i}: ERR {type(e).__name__} {str(e)[:120]}", flush=True)
    time.sleep(90)
