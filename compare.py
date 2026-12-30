"""Offline comparison. Usage: python3 compare.py lab-DIRECTORY baseline/
The baseline contains results.csv and qprobe-recount.csv. Keep raw stdout and
stderr in their original subdirectories. Exit 2 flags missing evidence, drift
in the reference group controls or uninterpretable rows. A real tool change
is an observation and does not by itself cause a nonzero exit.
"""
from pathlib import Path
from collections import Counter, defaultdict
import csv, json, re, sys

X, P, R, H, J, K, A, B, C = GROUPS = (
    "X25519","P-256","P-384","X25519MLKEM768","SecP256r1MLKEM768",
    "SecP384r1MLKEM1024","MLKEM512","MLKEM768","MLKEM1024")
PQ = set(GROUPS[3:])
EXPECT = {9441:{X,P},9442:{H,X,P},9443:{H,X,P,R},9444:{H},9445:{J,P},
          9446:{K},9447:{C},9448:{K,R},9449:{C,B,X}}


def read(path):
    with path.open(newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def write(path, records):
    with path.open("w", newline="", encoding="utf-8") as f:
        w=csv.DictWriter(f, fieldnames=list(dict.fromkeys(k for r in records for k in r)))
        w.writeheader()
        w.writerows(records)


def key(old):
    tool=old["scanner"].lower().split(".")[0]
    source=old["source_and_options"]
    distro=source.startswith("Ubuntu ")
    job="ubuntu-"+source.split()[1] if distro else tool+"-"+old["version"]
    if tool=="testssl":
        backend="distro" if distro else "system" if "system OpenSSL" in source else "auto"
        mode=backend+("-off" if "--warnings off" in source else "-batch")
    else:
        mode="cipher-list" if tool=="nmap" else "groups"
    return old["set"],job,tool,mode,int(old["port"])


def qfields(mode, data, port, version):
    target=f"127.0.0.1:{port}"
    if mode=="cbom":
        meta=data["metadata"]
        if (data["bomFormat"]!="CycloneDX" or meta["component"]["name"]!=target
                or meta["tools"]["components"][0]["version"]!="qprobe "+version):
            raise ValueError("unexpected CBOM target, type or version")
        components=data["components"]
        return {"CBOM_components":"; ".join(sorted(c["name"] for c in components)),
                "CBOM_names_MLKEM":"MLKEM" in json.dumps(components)}
    ep=data["endpoints"][0]
    if ep["target"]!=target or data["toolVersion"]!="qprobe "+version:
        raise ValueError("unexpected endpoint or version")
    h=ep["hybrid"]
    inv=data["inventory"]
    return dict(selected_X25519MLKEM768=h["hybridSelected"],group_id=h.get("selectedGroup",""),
        hello_retry=h.get("isHelloRetryRequest",""), hybrid_error=h.get("error",""),
        normal_tls=ep["tls"].get("protocol","failed"),probe_complete=data.get("probeComplete",""),
        score=inv["readinessScore"],positives="; ".join(sorted(ep["positives"])),
        JSON_inventory="; ".join(sorted(inv["byAlgorithm"])))


def compare(lab, base):
    errors=[]
    if not lab.is_dir():
        raise SystemExit("Missing lab directory")
    old=read(base/"results.csv")
    qold=read(base/"qprobe-recount.csv")
    if (Counter(r["set"] for r in old)!={"main":144,"extra":37}
        or len(set(map(key,old)))!=181 or len(qold)!=18
        or {(r["version"],int(r["port"])) for r in qold} !=
            {(v,p) for v in ("0.12.0","0.13.0") for p in EXPECT}):
        raise SystemExit("Invalid baseline")
    path=lab/"combined.csv"
    fresh=read(path) if path.is_file() else []
    bykey=defaultdict(list)
    for r in fresh:
        try:
            k=(r["series"],r["job"],r["tool"],r["mode"],int(r["port"]))
            bykey[k].append(r)
        except (ValueError,TypeError,KeyError):
            errors.append("Malformed row in combined.csv")

    def get(k):
        rows=bykey.pop(k,[])
        label="/".join(map(str,k))
        if len(rows)!=1:
            errors.append(f"{label} had {len(rows)} rows")
            return {"status":"missing" if not rows else "duplicate"},""
        r=rows[0]
        try:
            if not r["version"] or not r["status"] or r["groups"] is None:
                raise ValueError("missing version, status or groups")
            int(r["exit"])
            fn=lab/(r["raw_prefix"]+".stdout")
            err=lab/(r["raw_prefix"]+".stderr")
            if not all(lab.resolve() in p.resolve().parents and p.is_file() for p in (fn,err)):
                raise ValueError("missing raw output")
            stdout=fn.read_text(errors="replace")
            if r["status"] in ("review","timeout","unavailable-in-client","group-mismatch"):
                errors.append(label+" "+r["status"])
            return r, stdout
        except (KeyError,TypeError,ValueError,OSError) as exc:
            errors.append(label+" "+str(exc))
            return {**r,"status":"bad-evidence","groups":""},""

    controls={}
    for port,want in EXPECT.items():
        valid=True
        for group in GROUPS:
            r,_=get(("handshake","server","openssl",group,port))
            if group in want:
                ok=r["status"]=="confirmed" and r.get("groups")==group and r["exit"]=="0"
            else:
                ok=r["status"]=="handshake-alert" and not r.get("groups")
            if not ok:
                valid=False
                errors.append(f"{port} unexpected control for {group}: {r['status']}")
        controls[port]=valid

    table=[]
    changes=[]
    drift=set()
    for b in old:
        k=key(b)
        series,job,tool,mode,p=k
        r,out=get(k)
        status=r["status"]
        groups=set(r.get("groups","").split())
        want=EXPECT[p] & PQ
        if status=="named" and groups:
            verdict="FOUND"
        elif status=="none-named" and tool=="nmap":
            raw=set(re.findall(r"TLS_AKE\S+ \(([^)]+)\)",out))
            verdict="named "+"; ".join(sorted(raw)) if raw else "review"
        else:
            verdict={"explicit-negative":"explicit no","omitted":"no mention",
                "none-named":"no mention","no-group-check":"no mention",
                "incomplete":"gave up","no-tls-output":"no TLS output",
                "reported-disabled":"TLS 1.3 'disabled'"}.get(status,"review")
        if verdict=="review" or (groups and status!="named"):
            errors.append(f"{job} {tool} {p} unresolved status {status}")
            verdict="review"
        if not controls[p]:
            verdict="invalid control"
        version=r.get("version","")
        if version and not re.search(r"(?<![\d.])"+re.escape(b["version"].replace(" ","~"))+r"(?![\d.])",version):
            drift.add((job,tool,b["version"],version))
        detail="same" if b["result"]==verdict else "changed"
        if verdict in ("invalid control","review"):
            detail="unresolved"
        elif groups-want:
            detail="unexpected group"
        elif groups and groups!=want:
            detail="partial group list"
        if detail not in ("same","unresolved"):
            changes.append(f"{job} {tool} {mode} {p} {b['result']} -> {verdict} ({detail})")
        table.append(dict(series=series,job=job,tool=tool,mode=mode,port=p,
            baseline_version=b["version"],rerun_version=version,baseline_result=b["result"],
            result=verdict,status=status,comparison=detail,expected=" ".join(sorted(want)),
            reported=" ".join(sorted(groups)),hit=int(bool(want & groups)) if detail!="unresolved" else "",
            baseline_exit=b["exit_code"],rerun_exit=r.get("exit",""),raw_prefix=r.get("raw_prefix","")))
    write(lab/"comparison.csv",table)

    qrows=[]
    for b in qold:
        v,p=b["version"],int(b["port"])
        for mode in ("json","cbom"):
            r,out=get(("qprobe","qprobe-"+v,"qprobe",mode,p))
            qr=dict(version=v,port=p,mode=mode,status=r["status"],exit=r.get("exit",""),
                    raw_prefix=r.get("raw_prefix",""))
            try:
                fields=qfields(mode,json.loads(out),p,v)
                diffs=[]
                for name,value in fields.items():
                    qr["old_"+name]=b[name]
                    qr[name]="" if value is None else str(value)
                    if b[name]!=qr[name]:
                        diffs.append(name)
                qr["comparison"]="changed" if diffs else "same"
                qr["differences"]=" ".join(diffs)
                if r["status"] in ("review","timeout"):
                    qr["comparison"]="unresolved"
                if diffs:
                    changes.append(f"qprobe {v} {mode} {p} differs in {diffs}")
            except (TypeError,ValueError,AttributeError,IndexError,KeyError) as exc:
                qr["comparison"]="unresolved"
                errors.append(f"qprobe {v} {mode} {p} {exc}")
            qrows.append(qr)
    write(lab/"qprobe-comparison.csv",qrows)
    if bykey:
        errors.append(f"Unexpected keys: {list(bykey)[:10]}")
    summary={"counts":Counter(r.get("series") for r in fresh),"controls":controls,
             "version_changes":sorted(drift),"changes":changes,"errors":errors,
             "qprobe":Counter(r["status"] for r in qrows)}
    print("Record counts",dict(summary["counts"]),"Validated profiles",sum(controls.values()),"/9")
    for series in ("main","extra"):
        sub=[r for r in table if r["series"]==series]
        pos=[r for r in sub if r["expected"]]
        confirmed=sum(r["hit"]==1 for r in pos)
        counts=Counter(r["comparison"] for r in sub)
        summary[series]=dict(comparison=counts,capable=len(pos),confirmed=confirmed,
            unresolved_capable=sum(r["hit"]=="" for r in pos),
            capable_outcomes=Counter(r["result"] for r in pos),
            control_outcomes=Counter(r["result"] for r in sub if not r["expected"]))
        print(series,dict(counts),"Known capable outcomes",dict(summary[series]["capable_outcomes"]))
    for label in dict.fromkeys((r["series"],r["tool"],r["baseline_version"],r["mode"]) for r in table):
        rows=[r for r in table if (r["series"],r["tool"],r["baseline_version"],r["mode"])==label and r["expected"]]
        n=sum(r["hit"]==1 for r in rows)
        pending=sum(r["hit"]=="" for r in rows)
        print(*label,f"{n}/{len(rows)}",f"({pending} unresolved)" if pending else "")
    print("qProbe",dict(summary["qprobe"]),dict(Counter(r["comparison"] for r in qrows)))
    for r in qrows:
        if r["mode"]=="json" and r["port"] in (9446,9447):
            print("qProbe",r["version"],r["port"],r["status"],"score",r.get("score") or "unknown","exit",r["exit"])
    for message in sorted(drift): print("Version differs",*message)
    for message in changes[:30]: print("Changed",message)
    for message in errors[:15]: print("Check",message)
    (lab/"comparison.json").write_text(json.dumps(summary,indent=2)+"\n")
    print("Detected changes",len(changes),"errors",len(errors))
    return 2 if errors else 0


if __name__=="__main__":
    if len(sys.argv)!=3:
        raise SystemExit("Usage: python3 compare.py lab-DIRECTORY baseline/")
    sys.exit(compare(Path(sys.argv[1]), Path(sys.argv[2])))
