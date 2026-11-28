import sys, urllib.request, urllib.error
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

def req(url, method="GET"):
    r = urllib.request.Request(url, method=method, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            return resp.status, dc.read_json_response(resp)
    except urllib.error.HTTPError as e:
        return e.code, None

s, rel = req("https://api.github.com/repos/kilomene/nova-clean/releases/tags/v0.1.2")
print("release lookup:", s, rel["id"] if rel else None)
if rel:
    s2, _ = req(f"https://api.github.com/repos/kilomene/nova-clean/releases/{rel['id']}", "DELETE")
    print("release deleted:", s2)
