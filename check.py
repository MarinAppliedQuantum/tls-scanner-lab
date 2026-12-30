"""Offline smoke checks only. Does not launch any subprocess or connect to a server."""
from pathlib import Path
import collections
import csv
import tempfile
from unittest.mock import patch
import fixture as f
import run

plan=run.recipes()
assert len(plan)==15
assert set(f.PROFILES)==set(range(9441,9450))
assert len(f.GROUPS)==9
assert len(f.PQ)==6
assert f.classify('sslyze','groups','Rejected Post-Quantum groups: MLKEM1024','',0)[1]==set()
assert f.classify('sslyze','groups','Supported Post-Quantum groups: MLKEM768, MLKEM1024','',0)[1]=={'MLKEM768','MLKEM1024'}
assert f.classify('openssl','P-384','New, TLSv1.3\nNegotiated TLS1.3 group: secp384r1\nVerify return code: 0 (ok)','',0)[0]=='confirmed'
assert f.classify('openssl','MLKEM1024','Verify return code: 0 (ok)','SSL alert number 40',1)[0]=='handshake-alert'
assert f.classify('openssl','MLKEM1024','Verify return code: 0 (ok)','',0)[0]=='review'
assert f.classify('qprobe','cbom','{"bomFormat":"CycloneDX","components":[]}','',2)[0]=='empty-components'

for group,field in [('X25519','X25519, 253 bits'),('P-256','ECDH, prime256v1, 256 bits'),('P-384','ECDH, secp384r1, 384 bits')]:
    log=f'New, TLSv1.3\nPeer Temp Key: {field}\nVerify return code: 0 (ok)'
    assert f.classify('openssl',group,log,'',0)==('confirmed',{group})
    assert f.classify('openssl','MLKEM1024',log,'',0)[0]=='review'
assert f.classify('qprobe','json','{"endpoints":[{"tls":{"protocol":"TLSv1.3"},"hybrid":{"hybridSelected":false,"error":"connection closed"}}]}','',0)[0]=='hybrid-probe-error'

calls=[]
def stub_record(series,tool,version,mode,port,argv):
    assert port in f.PROFILES
    assert (f'127.0.0.1:{port}' in argv or (tool=='nmap' and argv[-1]=='127.0.0.1' and str(port) in argv))
    if tool=='sslscan':
        assert '--no-heartbleed' in argv and '--no-renegotiation' in argv
    if tool=='sslyze':
        assert argv[3] in ('--elliptic_curves','--supported_groups')
    calls.append(series)


def stub_info(label,*cmd):
    suffix=f.JOB.split('-')[1]
    if label.startswith('pkg-'):
        idx=('sslscan','nmap','testssl.sh').index(label[4:])
        return {'24.04':('2.1.2','7.94','3.2~rc3'),'26.04':('2.1.5','7.98','3.2.2'),
                '26.10':(None,'7.99','3.2.4')}[suffix][idx]
    return suffix


with patch.object(f,'record',stub_record), patch.object(f,'info',stub_info), patch('importlib.metadata.version',side_effect=lambda name:f.JOB.split('-')[1]), patch.object(Path,'read_text',lambda self:'{"version":"'+f.JOB.split('-')[1]+'"}'):
    for job in plan:
        if job!='server':
            f.JOB=job
            f.run_clients()
assert collections.Counter(calls)=={'main':144,'extra':37,'qprobe':36}
print('Offline checks passed. The mock plan schedules 144 main, 37 extra and 36 qProbe commands.')

# Optional parser check against the original archive after local extraction.
original=Path(__file__).resolve().parent.parent/'tls-scanner-test-30dec2026'
if (original/'results.csv').is_file():
    with (original/'results.csv').open() as handle:
        rows=list(csv.DictReader(handle))
    for row in rows:
        t=(original/'raw'/row['raw_file']).read_text()
        tool=row['scanner'].lower().split('.')[0]
        status,groups=f.classify(tool,'',t,'',int(row['exit_code'] or 0))
        assert status!='review',(row,status)
        assert bool(groups)==(row['result']=='FOUND'),(row,status,groups)
    assert len(rows)==181
    print('Archived 181 text reports parsed. Presence of an ML-KEM result agrees with the original CSV.')

    qrows=collections.Counter()
    for path in (original/'raw').glob('qprobe-*.json'):
        mode='cbom' if '.cbom.' in path.name else 'json'
        status,groups=f.classify('qprobe',mode,path.read_text(),'',0)
        qrows[status]+=1
    assert qrows=={'components-present':14,'empty-components':4,'hybrid-indicated':6,'incomplete':4,'no-hybrid-selected':4,'retry-request':2,'hybrid-probe-error':2}, qrows
    print('Archived 36 qProbe JSON and CBOM observations parsed, including retry and hybrid subprobe errors.')
