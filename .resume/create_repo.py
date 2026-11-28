#!/usr/bin/env python3
import sys, json, time, urllib.request, urllib.error
sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request, read_json_response

def req(method, path, body=None, timeout=45):
    url="https://api.github.com"+path
    data=json.dumps(body).encode() if body is not None else None
    r=urllib.request.Request(url, data=data, method=method, headers={"Accept":"application/vnd.github+json","Content-Type":"application/json","X-GitHub-Api-Version":"2022-11-28"})
    add_surrogate_to_request(r,"custom.github",allowed_hosts=["api.github.com"])
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, read_json_response(resp)
    except urllib.error.HTTPError as e:
        try: b=e.read().decode()[:1000]
        except Exception: b=""
        return e.code, {"error":b}

for attempt in range(10):
    try:
        s,d=req("GET","/repos/kilomene/nova-clean")
        print("GET attempt",attempt,"->",s, flush=True)
        if s==200:
            print("EXISTS", d.get("full_name"), d.get("html_url")); sys.exit(0)
        if s==404:
            s2,d2=req("POST","/user/repos",{"name":"nova-clean","description":"NOVA Clean Antivirus — independently engineered Windows security platform (Rust engine, .NET 8 WPF, Windows service)","private":False,"auto_init":False})
            print("POST ->",s2, json.dumps(d2)[:500], flush=True)
            if s2 in (200,201):
                print("CREATED", d2.get("full_name"), d2.get("html_url")); sys.exit(0)
            if s2==422:
                print("422 - likely already exists"); sys.exit(0)
    except Exception as e:
        print("attempt",attempt,"exc",type(e).__name__,str(e)[:120], flush=True)
    time.sleep(15)
print("FAILED all attempts"); sys.exit(1)
