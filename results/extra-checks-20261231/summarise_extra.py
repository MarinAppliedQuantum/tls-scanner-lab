#!/usr/bin/env python3
"""Reads the raw output of the extra checks and writes results.csv. No scanner's exit code is used to classify a report."""
import csv,json,re,sys,pathlib
D=pathlib.Path(sys.argv[1]); strip=lambda t: re.sub(r"\x1b\[[0-9;]*m","",t)
WANT={9441:None,9442:"X25519MLKEM768",9443:"X25519MLKEM768",9444:"X25519MLKEM768",9445:"SecP256r1MLKEM768",9446:"SecP384r1MLKEM1024",9447:"MLKEM1024",9448:"SecP384r1MLKEM1024",9449:"MLKEM1024",9451:"MLKEM1024",9452:"X25519MLKEM768"}
def verdict(tool,t,want):
    if tool=="SSLyze":
        if "discarding scan" in t: return "scan failed"
        m=re.search(r"Supported Post-Quantum groups:\s*(.*)",t)
        if m: return "found" if want in m[1].replace(" ","").split(",") else "other: "+m[1]
        return "says none" if "does not support any Post-Quantum" in t else "no mention"
    if tool=="testssl.sh":
        m=re.search(r"KEMs offered\s+(.*)",t)
        if m: g=m[1].split(); return "found" if want in g else "says none" if g[:1]==["None"] else "other: "+m[1]
        return "scan failed" if "cannot connect" in t or "seem to be a TLS" in t else "no mention"
    if tool=="Nmap":
        m=re.search(r"TLS_AKE\S+ \(([^)]*)\)",t)
        return ("found" if m[1]==want else "names "+m[1]) if m else "no TLS output"
    if tool=="sslscan":
        g=set(re.findall(r"(?:X25519|SecP256r1|SecP384r1)?MLKEM\d+",t))
        return "found" if want in g else "TLS 1.3 disabled" if re.search(r"^TLSv1\.3\s+disabled",t,re.M) else "no mention"
    d=json.loads(t[t.index("{"):]); e=d["endpoints"][0]; h=e.get("hybrid") or {}; x=(e.get("tls") or {}).get("error")
    return ("found" if h.get("hybridSelected") else "connection failed" if x else "hybrid check failed" if h.get("error") else "not found")+f", score {(d.get('inventory') or {}).get('readinessScore')}"
rows=[]
for part in ("sslyze","draft"):
    for r in csv.DictReader(open(D/f"runs-{part}.csv")):
        t=strip((D/"raw"/r["raw_file"]).read_text(errors="replace")); rows.append({"part":part,"scanner":r["scanner"],"version":r["version"],"port":r["port"],"result":verdict(r["scanner"],t,WANT[int(r["port"])]),"exit_code":r["exit_code"],"started_utc":r["started_utc"],"raw_file":r["raw_file"]})
with open(D/"results.csv","w",newline="") as fh: w=csv.DictWriter(fh,rows[0]); w.writeheader(); w.writerows(rows)
print("SSLyze, default settings"); 
for v in ("6.3.1","7.0.0","7.0.1","7.1.0"): print(" ",v," | ".join(f"{r['port']}: {r['result']} (exit {r['exit_code']})" for r in rows if r["part"]=="sslyze" and r["version"]==v))
s=[r for r in rows if r["part"]=="sslyze"]; f=[r for r in s if r["result"]=="scan failed"]; c=[r for r in s if r["result"]!="scan failed"]
print("  completed",len(c),"exit codes",sorted({r["exit_code"] for r in c}),"| failed",len(f),"exit codes",sorted({r["exit_code"] for r in f}))
print("Servers with an ML-DSA-87 certificate")
for k in dict.fromkeys((r["scanner"],r["version"]) for r in rows if r["part"]=="draft"): print(" ",*k,"|"," | ".join(f"{r['port']}: {r['result']} (exit {r['exit_code']})" for r in rows if r["part"]=="draft" and (r["scanner"],r["version"])==k))
