import sys, urllib.request, urllib.error
sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

url = "https://api.github.com/repos/kilomene/nova-clean/actions/artifacts/15286980672/zip"
r = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
dc.add_surrogate_to_request(r, "custom.github", allowed_hosts=["api.github.com"])
opener = urllib.request.build_opener(NoRedirect)
try:
    with opener.open(r, timeout=60) as resp:
        data = resp.read(); print("direct", resp.status, len(data))
        open("/home/hatch/workspace/nova-clean/.resume/scratch/evidence.zip", "wb").write(data)
except urllib.error.HTTPError as e:
    loc = e.headers.get("Location")
    print("redirect", e.code, "location host set:", bool(loc))
    if loc:
        with urllib.request.urlopen(loc, timeout=120) as resp:
            data = resp.read(); print("downloaded", len(data))
        open("/home/hatch/workspace/nova-clean/.resume/scratch/evidence.zip", "wb").write(data)
