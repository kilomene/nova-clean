import sys, urllib.request, urllib.error
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

def get(url):
    r = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    with urllib.request.urlopen(r, timeout=60) as resp:
        return dc.read_json_response(resp)

data = get("https://api.github.com/repos/kilomene/nova-clean/actions/runs/46197892202/jobs?per_page=20")
for job in data.get("jobs", []):
    print(job["id"], job["name"], job.get("conclusion"))
    if job["name"] == "dotnet-windows":
        url = f"https://api.github.com/repos/kilomene/nova-clean/actions/jobs/{job['id']}/logs"
        r = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
        dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
        try:
            with urllib.request.urlopen(r, timeout=60) as resp:
                text = resp.read().decode("utf-8", "replace")
            open("/home/hatch/workspace/nova-clean/.resume/scratch/build-job.log", "w").write(text)
            print("LOG SAVED", len(text))
        except urllib.error.HTTPError as e:
            print("LOG HTTP", e.code, e.read()[:200])
        except Exception as e:
            print("LOG ERR", type(e).__name__, str(e)[:200])
