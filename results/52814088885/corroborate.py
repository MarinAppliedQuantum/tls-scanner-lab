"""Re-read raw records, compare with the original per-profile fields, and check article counts."""
from pathlib import Path
import sys, csv, io, zipfile, re, json, collections, hashlib
root=Path(sys.argv[1])
base=Path(sys.argv[2])
out=Path(sys.argv[3])
def table(fn): return list(csv.DictReader(fn.open(newline='')))
f=zipfile.ZipFile(root)
pre=next(s[:-10] for s in f.namelist() if s.endswith("SHA256SUMS"))
def text(p):return f.read(pre+p).decode(errors="replace")
def load(p):return json.loads(text(p))
def tidy(p):
    return re.sub(r'\x1b\[[0-9;]*m','',text(p+'.stdout')+'\n'+text(p+'.stderr'))
def sorted_names(x):return '; '.join(sorted(x))
def same(a,b):return ('' if a is None else str(a))==b
orig=table(base/'results.csv')
qbase={(k['version'],k['port']):k for k in table(base/'qprobe-recount.csv')}
assert hashlib.sha256(root.read_bytes()).hexdigest()=='afb22be7288ec07b52f806d5d999fa661e1f803802e1bb12f92349842bac5b2e'
raw=table(out/'combined.csv')
checked=table(out/'report-evidence.csv')
comparisons=table(out/'comparison.csv')
assert len(raw)==298 and len(checked)==181 and len(comparisons)==181 and len(orig)==181
mdata=load('provenance.json')
assert mdata['run']=='52814088885' and mdata['commit']=='ff38dd475703472ebc74d221809bcff045a92264'
assert all(f.read(pre+n)==(base.parent/n).read_bytes() for n in ('run.py','fixture.py'))
details={r['raw']:r for r in checked}
byraw={r['raw_prefix']:r for r in raw}
main=[]
for r,b in zip(comparisons,orig):
    k=r['raw_prefix']
    entry=details[k]
    assert (r['series'],r['baseline_version'],r['port'],r['baseline_result'])==(b['set'],b['version'],b['port'],b['result'])
    assert byraw[k]['port']==r['port'] and byraw[k]['tool']==r['tool']
    s=tidy(k)
    if entry['group']:
        assert not entry['extra'] and entry['group']==r['expected'],k
        verdict='FOUND'
    elif r['tool']=='sslyze':
        if entry['proof']=='ERROR_NO_CONNECTIVITY': verdict='gave up'
        elif 'does not support any Post-Quantum' in s:verdict='explicit no'
        else:
            assert entry['proof']=='curves check only' and 'Elliptic Curve Key Exchange' in s
            verdict='no mention'
    elif r['tool']=='nmap':
        if entry['proof']=='no group in output':
            assert '/tcp open' in s and 'TLSv' not in s
            verdict='no TLS output'
        else:verdict='named '+sorted_names(entry['proof'].split())
    elif r['tool']=='sslscan':
        if re.search(r'^TLSv1\.3\s+disabled',s,re.M):verdict="TLS 1.3 'disabled'"
        else:
            assert re.search(r'^TLSv1\.3\s+enabled',s,re.M),k
            verdict='no mention'
    elif r['tool']=='testssl':
        if re.search(r'KEMs offered\s+None',s):verdict='explicit no'
        elif 'Your OpenSSL cannot connect' in s or 'seem to be a TLS' in s:verdict='gave up'
        else:
            assert ' Done ' in s and 'KEMs offered' not in s,k
            verdict='no mention'
    else: raise ValueError(k)
    assert verdict==r['result'],(k,r['result'],verdict)
    if b['result']!=verdict: print('Changed outcome',k,b['result'],verdict)
    if r['series']=='main':main.append(r)
print('Reclassified all 181 reports directly from the raw evidence.')
for port in ('9441','9444','9446','9447','9448','9449'):
    rr=[r for r in main if r['port']==port]
    print(port,'found',sum(int(r['hit']) for r in rr),dict(collections.Counter(r['result'] for r in rr)))
pair={p:{(r['tool'],r['job']):r['result'] for r in main if r['port']==p} for p in ('9446','9448')}
assert len(pair['9446'])==len(pair['9448'])==16
print('Differences between P-384 profiles (with fallback, then required)')
for k,res in pair['9448'].items():
    if pair['9446'][k]!=res:print(*k,res,pair['9446'][k])
for tool in ['sslyze','testssl']:
    print(tool,'Exit counts',dict(collections.Counter((r['rerun_exit'],r['status']) for r in main if r['tool']==tool)))
print('Auto switches',[(r['port'],r['exit']) for r in checked if 'automatic OpenSSL switch' in r['proof'] and r['series']=='main'])
print('Warnings with a finding',[(r['raw'],r['exit']) for r in checked if 'connection warning' in r['proof']])
qdiff=[];np=0;nf=0
for r in raw:
    if r['series']!='qprobe':continue
    k=r['raw_prefix'];data=load(k+'.stdout')
    q=qbase[r['version'],r['port']]
    if r['mode']=='json':
        ep,=data['endpoints']
        assert ep['target']=='127.0.0.1:'+r['port']
        h=ep['hybrid']
        if h['hybridSelected']:
            np+=1
            assert h['selectedGroup']==4588 and not h['isHelloRetryRequest']
            assert list(data['inventory']['byAlgorithm'])==['ECDSA']
        if r['port'] in ('9446','9447'):nf+=1
        props={'selected_X25519MLKEM768':h['hybridSelected'],'group_id':h.get('selectedGroup'),'hello_retry':h.get('isHelloRetryRequest'),'hybrid_error':h.get('error'),'normal_tls':ep['tls'].get('protocol','failed'),'probe_complete':data.get('probeComplete'),'score':data['inventory']['readinessScore'],'positives':sorted_names(ep['positives']),'JSON_inventory':sorted_names(data['inventory']['byAlgorithm'])}
    else:
        props={'CBOM_components':sorted_names(c['name'] for c in data['components']),'CBOM_names_MLKEM':bool(re.search('ml.?kem',json.dumps(data['components']),re.I))}
    qdiff += [(k,fld,v,q[fld]) for fld,v in props.items() if not same(v,q[fld])]
print('qProbe positive selections',np,'strict 1024-only JSON records',nf,'changed fields',qdiff)
assert np==6 and nf==4 and not qdiff
assert all(r['comparison']=='same' for r in comparisons)
assert [sum(v=='FOUND' for v in pair[p].values()) for p in ('9448','9446')]==[9,3]
assert sum(int(r['hit']) for r in main if r['port']!='9441')==63
assert all(r['port']=='9441' for r in main if r['result']=='explicit no')
assert sum(r['result']=='explicit no' for r in main)==5
print('Validation finished.')
