import sys, urllib.request
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

def get(url):
    r = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    with urllib.request.urlopen(r, timeout=60) as resp: return dc.read_json_response(resp)

data = get("https://api.github.com/repos/kilomene/nova-clean/commits/0a0b7b015f290c8d08fb12864668a94d8b47cefd/check-runs?per_page=30")
for cr in data.get("check_runs", []):
    print(cr["id"], cr["name"], cr.get("conclusion"))
    if cr.get("conclusion") == "failure":
        anns = get(cr["output"]["annotations_url"] + "?per_page=50")
        for a in anns:
            print("   ANN:", a.get("annotation_level"), "|", (a.get("message") or "")[:400])
