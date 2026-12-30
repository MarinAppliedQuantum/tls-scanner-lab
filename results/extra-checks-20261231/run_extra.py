#!/usr/bin/env python3
"""Extra checks of December 31, 2026. Records every command, its output and its exit code.
Part "sslyze": SSLyze with default settings on the nine servers of the main test.
Part "draft": all 16 scanner versions and qprobe on two servers with an ML-DSA-87 certificate."""
import csv,datetime,os,subprocess,sys
L="/home/claude/lab"; OUT=f"{L}/extra/raw"; R=["chroot",f"{L}/resolute"]; S=["chroot",f"{L}/stonking"]; T=["env","TERM=dumb"]
MAIN=[9441,9442,9443,9444,9445,9446,9447,9448,9449]; DRAFT=[9451,9452]
now=lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
nm=["nmap","-sT","-Pn","-n","--script","ssl-enum-ciphers"]; ts=["--quiet","--color","0","--warnings","batch","--ip","one","-p","-f"]
TOOLS=[("sslscan","2.1.2",["sslscan","--no-colour"]),("sslscan","2.1.5",R+["sslscan","--no-colour"])]
TOOLS+=[("sslscan",v,R+[f"/opt/upstream/sslscan-{v}/sslscan","--no-colour"]) for v in ("2.2.3","2.2.4","2.2.5")]
SSLYZE=[("SSLyze",v,[f"{L}/venvs/s{v}/bin/python","-m","sslyze"]) for v in ("6.3.1","7.0.0","7.0.1","7.1.0")]
TOOLS+=SSLYZE
TOOLS+=[("testssl.sh","3.2 rc3",T+["testssl"]+ts),("testssl.sh","3.2.2",R+T+["testssl"]+ts),("testssl.sh","3.2.4",S+T+["testssl"]+ts),("testssl.sh","3.2.5",R+T+["/opt/upstream/testssl.sh-3.2.5/testssl.sh"]+ts)]
TOOLS+=[("Nmap","7.94",nm),("Nmap","7.98",R+nm),("Nmap","7.99",S+nm)]
QPROBE=[("qprobe",v,[f"{L}/npm/q{v}/node_modules/.bin/qprobe","--i-own-this","--tls","--json"]) for v in ("0.12.0","0.13.0")]
part=sys.argv[1]; jobs=[(t,p) for t in SSLYZE for p in MAIN] if part=="sslyze" else [(t,p) for t in TOOLS+QPROBE for p in DRAFT]
with open(f"{L}/extra/runs-{part}.csv","w",newline="") as fh:
    w=csv.writer(fh); w.writerow(["part","scanner","version","port","started_utc","exit_code","command","raw_file"])
    for (tool,ver,cmd),port in jobs:
        c=cmd+(["-p",str(port),"127.0.0.1"] if tool=="Nmap" else [f"127.0.0.1:{port}"]); t0=now()
        try: r=subprocess.run(c,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=400,cwd="/tmp"); out,code=r.stdout,r.returncode
        except subprocess.TimeoutExpired as e: out,code=(e.stdout or b"")+b"\n[timeout]",-1
        f=f"{part}-{tool}-{ver}-{port}.txt".replace(" ",""); open(f"{OUT}/{f}","wb").write(out)
        w.writerow([part,tool,ver,port,t0,code," ".join(c).replace(f"chroot {L}/resolute ","").replace(f"chroot {L}/stonking ","").replace(f"{L}/",""),f]); fh.flush()
print(part,len(jobs),"done")
