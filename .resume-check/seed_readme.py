import sys, json, base64
sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
import urllib.request, urllib.error
from dynamic_credentials import add_surrogate_to_request, read_json_response

with open("/home/hatch/workspace/nova-clean/README.md", "rb") as f:
    content = f.read()
payload = json.dumps({
    "message": "Seed README.md (bootstrap empty repo for contents-API push)",
    "content": base64.b64encode(content).decode(),
    "branch": "main",
}).encode()
req = urllib.request.Request(
    "https://api.github.com/repos/kilomene/nova-clean/contents/README.md",
    data=payload, method="PUT")
req.add_header("Accept", "application/vnd.github+json")
req.add_header("Content-Type", "application/json")
add_surrogate_to_request(req, "custom.github", allowed_hosts=["api.github.com"])
try:
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = read_json_response(resp)
    print("SEED_OK", resp.status, data.get("content", {}).get("sha"), data.get("content", {}).get("path"))
except urllib.error.HTTPError as e:
    print("SEED_FAIL", e.code, e.read()[:300])
except Exception as e:
    print("SEED_FAIL", type(e).__name__, str(e)[:300])
