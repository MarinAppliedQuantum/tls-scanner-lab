"""Read the stored CI artifact as data only. Compare the archived baseline and fresh observations."""
from pathlib import Path
import sys,csv,io,zipfile,hashlib,collections,json,re
archive=Path(sys.argv[1])
base=Path(sys.argv[2])
output=Path(sys.argv[3])
output.mkdir(parents=True,exist_ok=True)
sha=lambda b:hashlib.sha256(b).hexdigest()
original=list(csv.DictReader((base/'results.csv').open()))
q0=list(csv.DictReader((base/'qprobe-recount.csv').open()))
b=zipfile.ZipFile(archive)
assert len(b.namelist())==len(set(b.namelist()))
assert sum(o.file_size for o in b.infolist())<100000000
assert b.testzip() is None
roots=[str(n)[:-len('SHA256SUMS')] for n in b.namelist() if n.endswith('SHA256SUMS')]
assert len(roots)==1
root=roots[0]
def raw(name):
    return b.read(root+name)
def text(name):
    return raw(name).decode(errors='replace')
def rows(name):
    return list(csv.DictReader(io.StringIO(text(name))))
def save(name,vals):
    with (output/name).open('w',newline='') as h:
        f=csv.DictWriter(h,fieldnames=list(vals[0]));f.writeheader();f.writerows(vals)
manifest={v:k for k,v in (r.split('  ',1) for r in text('SHA256SUMS').splitlines())}
assert set(manifest)=={n[len(root):] for n in b.namelist() if not n.endswith('/') and n.startswith(root) and n!=root+'SHA256SUMS'}
for name,h in manifest.items():
    data=raw(name)
    assert h==sha(data),name
    assert not re.search(b'-----BEGIN (?:EC |RSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[0-9A-Za-z]{30,}',data),name
print('Zip SHA-256',sha(archive.read_bytes()))
print('Verified',len(manifest),'files. Manifest SHA-256',sha(raw('SHA256SUMS')))
print(text('provenance.json'))
for name in ['summary.json','comparison.json','server/nginx.txt','server/openssl.txt']:
    if name in manifest:print(name,text(name)[:2300])
if 'combined.csv' not in manifest:sys.exit(2)
records=rows("combined.csv")
print('Rows',collections.Counter(r['series'] for r in records))
print('Version labels',sorted(set((r['tool'],r['version']) for r in records)))
assert len({r['raw_prefix'] for r in records})==len(records)
for job in set(r['job'] for r in records):
    assert [r for r in records if r['job']==job]==rows(job+'/runs.csv')
for r in records:
    assert r['raw_prefix']+'.stdout' in manifest and r['raw_prefix']+'.stderr' in manifest
    assert '127.0.0.1' in r['argv_json']
A,B,C,D,E='X25519MLKEM768','SecP256r1MLKEM768','SecP384r1MLKEM1024','MLKEM1024','MLKEM768'
expected={9441:set(),9442:{A},9443:{A},9444:{A},9445:{B},9446:{C},9447:{D},9448:{C},9449:{D,E}}
def join(g):return ' '.join(sorted(g))
gpat=r'\b(?:SecP384r1|SecP256r1|X25519)?MLKEM(?:512|768|1024)\b'
confirmed=collections.defaultdict(set)
checked=[]
q=[]
for r in records:
    p=int(r['port']);slot=r['raw_prefix'];t=text(slot+'.stdout'); e=text(slot+'.stderr')
    t=re.sub(r'\x1b\[[0-9;]*m','',t+'\n'+e)
    if r['series']=='handshake':
        assert 's_client' in r['argv_json']
        if 'New, TLSv1.3,' in t and 'Verify return code: 0 (ok)' in t and r['exit']=='0':
            if 'MLKEM' in r['mode']:
                assert 'Negotiated TLS1.3 group: '+r['mode'] in t
            confirmed[p].add(r['mode'])
        else:
            assert 'alert number 40' in t.lower(),(slot,t[-850:])
        continue
    tool=r['tool']; proof='';gs=set()
    if tool=='qprobe':
        data=json.loads(text(slot+'.stdout'))
        if r['mode']=='json':
            ep=data['endpoints'][0];h=ep['hybrid']
            proof='id='+str(h.get('selectedGroup',''))+' selected='+str(h.get('hybridSelected',''))+' HRR='+str(h.get('isHelloRetryRequest',''))+' error='+str(h.get('error',''))+' score='+str(data['inventory']['readinessScore'])+' inventory='+join(data['inventory']['byAlgorithm'])
        else:
            proof=join(c['name'] for c in data['components']) or 'zero components'
        q.append(dict(version=r['version'],port=p,mode=r['mode'],exit=r['exit'],status=r['status'],evidence=proof,raw=slot))
        continue
    if tool=='sslyze':
        hit=[l for l in t.splitlines() if 'Supported Post-Quantum groups:' in l]
        proof=' '.join(s.strip() for s in hit)
        gs=set(re.findall(gpat,proof))
        jd=json.loads(text(r['job']+'/sslyze-'+str(p)+'.json'))
        sr=jd['server_scan_results'][0]
        assert sr['server_location']['port']==p
        if sr['scan_status']=='ERROR_NO_CONNECTIVITY':
            assert 'discarding scan' in t
            proof='ERROR_NO_CONNECTIVITY'
        elif 'supported_groups' in sr['scan_result']:
            groupdata=sr['scan_result']['supported_groups']
            assert groupdata['status']=='COMPLETED',slot
            assert set(groupdata['result']['supported_post_quantum_groups'])==gs
            if not gs:proof='no accepted PQ group'
        else:proof='curves check only'
    elif tool=='testssl':
        line=[s.strip() for s in t.splitlines() if s.lstrip().startswith('KEMs offered')]
        proof=' '.join(line)
        gs=set(re.findall(gpat,proof))
        if not proof:proof=('initial connection failed' if 'cannot connect' in t or 'seem to be a TLS' in t else 'no KEM line')
        if 'switched automagically' in t:proof+=' / automatic OpenSSL switch'
        if 'cannot connect' in t and gs:proof+=' / connection warning'
    elif tool=='nmap':
        vals=set(re.findall(r'TLS_AKE_[^ ]+ +\(([^)]+)\)',t))
        proof=join(vals) or 'no group in output'
        gs=set(re.findall(gpat,proof))
    elif tool=='sslscan':
        entries=re.findall(r'^TLSv1\.3\s+\d+ bits\s+(\S+)',t,re.M)
        proof=' '.join(entries) or ('reported TLSv1.3 disabled' if re.search(r'^TLSv1\.3\s+disabled',t,re.M) else 'no group in output')
        gs={a for a in entries if 'MLKEM' in a}
    else: raise ValueError(tool)
    if set(r['groups'].split())!=gs:print('DISAGREEMENT',slot,gs,r['groups'])
    checked.append(dict(series=r['series'],tool=tool,job=r['job'],version=r['version'],mode=r['mode'],port=p,group=join(gs),hit=int(bool(gs&expected[p])),extra=join(gs-expected[p]),proof=proof,status=r['status'],exit=r['exit'],raw=slot))
assert all({g for g in confirmed[p] if "MLKEM" in g}==ex for p,ex in expected.items())
print('Individual handshakes', {port:join(v) for port,v in confirmed.items()})
print('ML-KEM handshake mismatches',[(p,confirmed[p],ex) for p,ex in expected.items() if {g for g in confirmed[p] if 'MLKEM' in g}!=ex])
if checked:
    save('report-evidence.csv',checked)
    print('Main ML-KEM-capable reports',collections.Counter((r['tool'],r['status']) for r in checked if r['series']=='main' and r['port']!=9441))
    print('Main exit codes',collections.Counter((r['tool'],r['exit']) for r in checked if r['series']=='main'))
if q:save('qprobe-evidence.csv',q)
print('Independent check complete')
