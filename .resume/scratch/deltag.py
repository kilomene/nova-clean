import sys, urllib.request, urllib.error
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc
r = urllib.request.Request("https://api.github.com/repos/kilomene/nova-clean/git/refs/tags/v0.1.2", method="DELETE", headers={"Accept": "application/vnd.github+json"})
dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
try:
    with urllib.request.urlopen(r, timeout=60) as resp: print("tag deleted:", resp.status)
except urllib.error.HTTPError as e: print("tag delete HTTP", e.code)
