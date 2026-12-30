"""Summarize private fixed-target measurements. Persist raw files for follow-up."""
import csv, sys, os, hashlib, json
from pathlib import Path
from compare import compare
lab,=Path('.').glob('lab-*/')
for p in sorted(lab.iterdir()):
    if not p.is_dir():continue
    for name in ['nginx.txt','openssl.txt','sslscan-version.txt','pkg-testssl.sh.txt','pkg-nmap.txt','system-openssl.txt','node.txt','VERSION-DRIFT.json']:
        if (p/name).exists():
            print(p.name,name,(p/name).read_text(errors='replace').strip().splitlines()[0][:150])
    if not (p/'image.id').is_file() or not (p/'runs.csv').is_file() or p.name=='server':
        f=p/'execution.log' if (p/'execution.log').exists() else p/'build.log'
        if f.exists():print(p.name, f.read_text(errors='replace')[-1650:])
state=compare(lab,Path('baseline'))
if (lab/'combined.csv').exists():
    rows=list(csv.DictReader((lab/'combined.csv').open()))
    for r in rows:
        if r['status'] in ('timeout','review','group-mismatch','unavailable-in-client'):
            print('DIAG',r['raw_prefix'])
            for ext in ('.stderr','.stdout'):
                print((lab/(r['raw_prefix']+ext)).read_text(errors='replace')[-450:])
    print('Observed exits by tool')
    from collections import Counter
    print(Counter((a['tool'],a['exit']) for a in rows if a['series']=='main'))
    print('Strict comparison, plain P-384 fallback first')
    for r in sorted(rows,key=lambda x:(x['job'],x['tool'],-int(x['port']))):
        if r['series']=='main' and r['port'] in ('9446','9448'):
            print(r['job'],r['tool'],r['port'],r['status'],r['groups'],r['exit'])
meta={'commit':os.getenv('GITHUB_SHA'),'run':os.getenv('GITHUB_RUN_ID'),'attempt':os.getenv('GITHUB_RUN_ATTEMPT')}
(lab/'provenance.json').write_text(json.dumps(meta,indent=2)+'\n')
files=sorted(p for p in lab.rglob('*') if p.is_file() and p.name!='SHA256SUMS')
manifest=''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+str(p.relative_to(lab))+'\n' for p in files)
(lab/'SHA256SUMS').write_text(manifest)
print('Evidence files',len(files),'manifest SHA-256',hashlib.sha256(manifest.encode()).hexdigest())
sys.exit(state)
