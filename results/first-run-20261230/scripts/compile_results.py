import re,os,csv
D="raw/"
srv=[("9441","Classical only (control)",None),("9442","X25519MLKEM768 with X25519 and P-256","X25519MLKEM768"),("9443","No setting for key exchange","X25519MLKEM768"),("9444","Only X25519MLKEM768","X25519MLKEM768"),("9445","SecP256r1MLKEM768 with P-256","SecP256r1MLKEM768"),("9448","SecP384r1MLKEM1024 with P-384","SecP384r1MLKEM1024"),("9449","MLKEM1024 and MLKEM768 with X25519","MLKEM1024"),("9446","Only SecP384r1MLKEM1024","SecP384r1MLKEM1024"),("9447","Only MLKEM1024","MLKEM1024")]
main=[("sslscan","2.1.2","Ubuntu 24.04 package","sslscan-2.1.2"),("sslscan","2.1.5","Ubuntu 26.04 package","sslscan-2.1.5"),("sslscan","2.2.3","GitHub, built from source","sslscan-2.2.3"),("sslscan","2.2.4","GitHub, built from source","sslscan-2.2.4"),("sslscan","2.2.5","GitHub, built from source","sslscan-2.2.5"),
("SSLyze","6.3.1","PyPI","sslyze-6.3.1"),("SSLyze","7.0.0","PyPI","sslyze-7.0.0"),("SSLyze","7.0.1","PyPI","sslyze-7.0.1"),("SSLyze","7.1.0","PyPI","sslyze-7.1.0"),
("testssl.sh","3.2 rc3","Ubuntu 24.04 package","testssl-3.2rc3"),("testssl.sh","3.2.2","Ubuntu 26.04 package","testssl-3.2.2"),("testssl.sh","3.2.4","Ubuntu 26.10 package","testssl-3.2.4"),("testssl.sh","3.2.5","GitHub, own OpenSSL copy","testssl-3.2.5"),
("Nmap","7.94","Ubuntu 24.04 package","nmap-7.94"),("Nmap","7.98","Ubuntu 26.04 package","nmap-7.98"),("Nmap","7.99","Ubuntu 26.10 package","nmap-7.99")]
extra=[("testssl.sh","3.2.5","GitHub, system OpenSSL 3.5.5, --warnings batch","up-testssl-3.2.5-system"),("testssl.sh","3.2.5","GitHub, own OpenSSL copy, --warnings off","up-testssl-3.2.5-own-warnoff"),("testssl.sh","3.2.5","GitHub, system OpenSSL 3.5.5, --warnings off","up-testssl-3.2.5-system-warnoff"),("testssl.sh","3.2.4","GitHub, own OpenSSL copy, --warnings batch","up-testssl-3.2.4-own"),("testssl.sh","3.2.4","GitHub, system OpenSSL 3.5.5, --warnings batch","up-testssl-3.2.4-system"),("testssl.sh","3.2.2","Ubuntu 26.04 package, --warnings off","pkg-testssl-3.2.2-warnoff"),("testssl.sh","3.2.4","Ubuntu 26.10 package, --warnings off","pkg-testssl-3.2.4-warnoff")]
strip=lambda t: re.sub(r"\x1b\[[0-9;]*m","",t)
G=r"(?:X25519|SecP256r1|SecP384r1)?MLKEM\d+"
def verdict(tool,f,want):
    f=D+f+".txt"
    if not os.path.exists(f): return None
    t=strip(open(f,errors="replace").read())
    if tool=="SSLyze":
        if "discarding scan" in t: return "gave up"
        m=re.search(r"Supported Post-Quantum groups:\s*(.*)",t)
        if m is None: return "explicit no" if "does not support any Post-Quantum" in t else "no mention"
        g=m.group(1).replace(" ","").split(","); return "FOUND" if want in g else "explicit no" if g==["None"] else "?"+",".join(g)
    if tool=="testssl.sh":
        m=re.search(r"KEMs offered\s+(.*)",t)
        if m: g=m.group(1).split(); return "FOUND" if want in g else "explicit no" if g and g[0]=="None" else "?"+" ".join(g)
        if "cannot connect" in t or "seem to be a TLS" in t: return "gave up"
        return "no mention"
    if tool=="Nmap":
        m=re.search(r"TLS_AKE\S+ \(([^)]*)\)",t)
        if m: return "FOUND" if want and m.group(1)==want else "named "+m.group(1)
        return "TLS 1.3, no group" if "TLSv1.3" in t else "no TLS output"
    if tool=="sslscan":
        g=set(re.findall(G,t))
        if g: return "FOUND" if want in g else "?"+",".join(sorted(g))
        return "TLS 1.3 'disabled'" if re.search(r"^TLSv1\.3\s+disabled",t,re.M) else "no mention"
def ex(f):
    p=D+f+".exit"; return open(p).read().strip() if os.path.exists(p) else ""
rows=[]; out=csv.writer(open("results.csv","w",newline="")); out.writerow(["set","scanner","version","source_and_options","port","server","result","exit_code","raw_file"])
def table(lst,label):
    print(f"\n### {label}\n| Scanner and version | Source | "+" | ".join(p for p,_,_ in srv)+" | Found of 8 |"); print("|"+"---|"*(len(srv)+3))
    n=0
    for tool,v,src,f in lst:
        r=[verdict(tool,f"{f}-{p}",w) for p,_,w in srv]; n+=sum(x is not None for x in r)
        for (p,name,w),x in zip(srv,r):
            if x is not None: out.writerow([label,tool,v,src,p,name,x,ex(f"{f}-{p}"),f"{f}-{p}.txt"])
        found=sum(x=="FOUND" for x in r[1:]); done=sum(x is not None for x in r[1:])
        print(f"| {tool} {v} | {src} | "+" | ".join(x or "" for x in r)+f" | {found}"+("" if done==8 else f" of {done}")+" |")
    print(label,"results:",n)
table(main,"main"); table(extra,"extra")
