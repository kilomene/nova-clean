import sys, json
sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
import urllib.request
from dynamic_credentials import add_surrogate_to_request, read_json_response

req = urllib.request.Request("https://api.github.com/user", method="GET")
add_surrogate_to_request(req, "custom.github", allowed_hosts=["api.github.com"])
try:
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = read_json_response(resp)
    print("PROBE_OK", json.dumps(data)[:300])
except Exception as e:
    print("PROBE_FAIL", type(e).__name__, str(e)[:300])
