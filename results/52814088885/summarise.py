"""Generate a reviewer table from verified CI output. Run in an empty scratch copy."""
from pathlib import Path
import sys,csv,zipfile,io,json,hashlib,collections,re
source=Path(sys.argv[1]);out=Path(sys.argv[2])
zz=zipfile.ZipFile(source)
key=next(k for k in zz.namelist() if k.endswith('/comparison.csv') or k=='comparison.csv')
root=key[:-len('comparison.csv')]
def get(f):
    return zz.read(root+f)
def rows(data):return list(csv.DictReader(io.StringIO(data.decode())))
def write(name,items):
    with (out/name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=items[0].keys());w.writeheader();w.writerows(items)
def job(name):
    return json.loads(get(name))
compare=rows(get('comparison.csv'));q=rows(get('qprobe-comparison.csv'))
meta=job('provenance.json');summary=job('summary.json');states=job('comparison.json')
verified=rows((out/'report-evidence.csv').read_bytes())
e={r['raw']:r for r in verified}
for r in compare:
    x=e[r['raw_prefix']]
    assert r['reported']==x['group'] and r['hit']==x['hit'],r
    assert r['status']==x['status']
assert len(compare)==181 and len(verified)==181 and len(q)==36
assert all(states['controls'].values()) and len(states['controls'])==9
assert not states['errors'] and not summary['job_errors']
assert not any(r['comparison']=='unresolved' for r in compare+q)
csv_rows=[]
control=9441
grouped=collections.defaultdict(list)
aliases={'sslyze':'SSLyze','sslscan':'sslscan','nmap':'Nmap','testssl':'testssl.sh'}
for r in compare:
    grouped[r['series'],r['job'],r['tool'],r['mode']].append(r)
for (series,image,tool,mode),samples in grouped.items():
    byport={int(r['port']):r for r in samples}
    positive=[r for p,r in byport.items() if p!=control]
    old=sum(r['baseline_result']=='FOUND' for r in positive)
    new=sum(int(r['hit']) for r in positive)
    sample=samples[0]
    csv_rows.append(dict(series=series,scanner=aliases[tool],original=sample['baseline_version'],repeat=' '.join(re.sub(r'\x1b\[[0-9;]*m','',sample['rerun_version']).split()),build=image,mode=mode,positive_profiles=len(positive),found_before=old,found_again=new,matching_reports=sum(r['comparison']=='same' for r in samples),tested=len(samples),**{str(p):byport[p]['result'] if p in byport else 'untested' for p in range(9441,9450)}))
write('matrix.csv',csv_rows)
for n in ['comparison.csv','qprobe-comparison.csv','comparison.json','provenance.json','summary.json','combined.csv']:
    data=get(n)
    if n=='comparison.csv':
        data=re.sub(br'\x1b\[[0-9;]*m',b'',data)
        data=re.sub(br'\t+',b' ',data).replace(b', 2.1.',b',2.1.')
    (out/n).write_bytes(data)
def pct(n):return f'{n["found_again"]}/{n["positive_profiles"]}'
lines=['## Linux TLS scanner matrix','',f'[Actions run {meta["run"]}](https://github.com/MarinAppliedQuantum/tls-scanner-lab/actions/runs/{meta["run"]}) · [Tested revision](https://github.com/MarinAppliedQuantum/tls-scanner-lab/commit/{meta["commit"]})','']
rows_all=rows(get('combined.csv'))
ordered=sorted(r['timestamp_utc'] for r in rows_all)
lines+=['Measurements began between '+ordered[0][:19].replace('T',' ')+' and '+ordered[-1][:19].replace('T',' ')+' UTC.','']
for s in ('main','extra'):
    lines+=['### '+('Main comparison' if s=='main' else 'Additional testssl.sh checks'),'','| Build | Mode | Original | Repeat | Classifications matched |','|---|---|---:|---:|---:|']
    for rr in csv_rows:
        if rr['series']==s:
            lines+=['| '+rr['scanner']+' '+rr['original']+' | '+rr['mode']+' | '+str(rr['found_before'])+'/'+str(rr['positive_profiles'])+' | '+pct(rr)+' | '+str(rr['matching_reports'])+'/'+str(rr['tested'])+' |']
    lines+=['']
lines+=['Each numerator counts configurations on which the tool named at least one group independently verified for that configuration. The denominator is the number of verified ML-KEM-capable profiles tested under that setting. The last column includes the classical control when tested and checks the reported outcome, including omissions, incomplete scans and reports of TLS 1.3 being disabled. An exit code is a separate field.','']
lines+=['### qProbe','',f"{sum(r['comparison']=='same' for r in q)} of 36 compared JSON and CBOM observations matched the baseline on the selected fields. The two formats come from separate invocations. Each version ran in both formats on all nine targets.",'']
lines+=['### Recorded differences','']
lines+=[f"- {m}" for m in states['changes']] or ['No change to the result classifications or selected qProbe fields. Exit codes are outside this comparison.']
lines+=['','### Version and execution notes','']
lines+=['- '+v for v in [get('server/nginx.txt').decode().splitlines()[0],get('server/openssl.txt').decode().splitlines()[0]]]
for item in states['version_changes']:lines+=['- Version difference '+str(item)]
if summary['version_drift']:lines+=['- Check versions for '+str(summary['version_drift'])]
lines+=['','One new ECDSA P-256 certificate covered all profiles in the repeat. SSLyze ran its curve or group check and sslscan excluded unrelated checks. The exit columns preserve the results of each command, including changes in policy checks. The deployed configurations and measured groups define the scope. No commercial scanner or public server was tested.','', '### Verification','', 'The independent check verified the raw files against the runner manifest, checked the per-job CSV files against the merged table, and extracted the named groups again. The package includes the original GitHub artifact, a flat comparison, qProbe evidence and the code used to reproduce the measurements. The baseline tables contain observations from the original experiment.','', 'Artifact SHA-256 `'+hashlib.sha256(source.read_bytes()).hexdigest()+'`','', 'Manifest SHA-256 `'+hashlib.sha256(get('SHA256SUMS')).hexdigest()+'`','']
(out/'README.md').write_text('\n'.join(lines))
print((out/'README.md').read_text())
