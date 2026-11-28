import sys, json, urllib.request
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

def req(url, method="GET", payload=None):
    data = json.dumps(payload).encode() if payload else None
    r = urllib.request.Request(url, method=method, data=data, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            return resp.status, dc.read_json_response(resp)
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:300]

s, b = req("https://api.github.com/repos/kilomene/nova-clean/git/refs", "POST",
           {"ref": "refs/tags/v0.1.2", "sha": "4668b3d9980d3f4e93ff09b9c06321771ea64bd3"})
print("tag create:", s, b if s not in (200, 201) else b.get("ref"))
