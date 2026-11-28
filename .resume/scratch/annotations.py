import sys, urllib.request
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

def get(url):
    r = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    with urllib.request.urlopen(r, timeout=60) as resp:
        return dc.read_json_response(resp)

data = get("https://api.github.com/repos/kilomene/nova-clean/commits/4668b3d9980d3f4e93ff09b9c06321771ea64bd3/check-runs?per_page=30")
for cr in data.get("check_runs", []):
    print(cr["id"], cr["name"], cr.get("conclusion"), "| output title:", (cr.get("output") or {}).get("title"))
    ann_url = (cr.get("output") or {}).get("annotations_url")
    if ann_url and cr.get("conclusion") == "failure":
        anns = get(ann_url)
        for a in anns:
            print("   ANN:", a.get("annotation_level"), a.get("path"), a.get("start_line"), "|", (a.get("message") or "")[:300])
