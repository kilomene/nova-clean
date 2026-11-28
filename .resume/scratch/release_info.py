import sys, urllib.request
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

def get(url):
    r = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
    with urllib.request.urlopen(r, timeout=60) as resp: return dc.read_json_response(resp)

rel = get("https://api.github.com/repos/kilomene/nova-clean/releases/tags/v0.1.2")
print("release:", rel["html_url"], "| draft:", rel["draft"], "| published:", rel["published_at"])
for a in rel.get("assets", []):
    print("ASSET:", a["name"], a["size"], "bytes |", a["browser_download_url"])
arts = get("https://api.github.com/repos/kilomene/nova-clean/actions/runs/46203384611/artifacts?per_page=20")
for a in arts.get("artifacts", []):
    print("ARTIFACT:", a["id"], a["name"], a["size_in_bytes"])
