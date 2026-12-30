"""Private-container worker. No hostname or address parameters."""
import csv
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess as sp
import sys
import time
import threading
import concurrent.futures as cf
log_lock = threading.Lock()

OUT = Path('/tmp/evidence')
HOST = '127.0.0.1'
X, P, R, H, J, K, A, B, C = GROUPS = (
    'X25519','P-256','P-384','X25519MLKEM768','SecP256r1MLKEM768',
    'SecP384r1MLKEM1024','MLKEM512','MLKEM768','MLKEM1024')
PQ = set(GROUPS[3:])
PROFILES = {9441:(X,P),9442:(H,X,P),9443:(),9444:(H,),9445:(J,P),
            9446:(K,),9447:(C,),9448:(K,R),9449:(C,B,X)}
BOTH = {9441,9442,9443,9445,9449}
ALIASES = {'prime256v1':P, 'secp256r1':P, 'secp384r1':R}
FIELDS = 'job series tool version mode port status groups exit elapsed_s timestamp_utc raw_prefix argv_json'.split()


def info(label,*cmd):
    res = sp.run(cmd,stdout=sp.PIPE,stderr=sp.STDOUT,timeout=60)
    (OUT/(label+'.txt')).write_bytes(res.stdout)
    return res.stdout.decode(errors='replace').strip()


def record(series,tool,version,mode,port,argv):
    name=f'{tool}-{mode}-{port}'
    ts=datetime.datetime.now(datetime.timezone.utc).isoformat()
    start=time.monotonic()
    run=sp.Popen(argv,stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.PIPE,start_new_session=True)
    timeout=False
    try:
        out,err=run.communicate(timeout=10 if series=='handshake' else 240)
    except sp.TimeoutExpired:
        timeout=True
        os.killpg(run.pid,signal.SIGKILL)
        out,err=run.communicate()
    elapsed=round(time.monotonic()-start,3)
    (OUT/(name+'.stdout')).write_bytes(out)
    (OUT/(name+'.stderr')).write_bytes(err)
    status,groups=classify(tool,mode,out.decode(errors='replace'),err.decode(errors='replace'),run.returncode)
    if timeout:
        status='timeout'
    with log_lock, (OUT/'runs.csv').open('a',newline='') as f:
        csv.writer(f).writerow([JOB,series,tool,version,mode,port,status,' '.join(sorted(groups)),
                               run.returncode,elapsed,ts,JOB+'/'+name,json.dumps(argv)])
    return status,groups


def classify(tool,mode,out,err,rc):
    t = re.sub(r'\x1b\[[0-9;]*m','',out+'\n'+err)
    empty=set()
    if tool=='openssl':
        m = re.search(r'Negotiated TLS1\.3 group:\s*(\S+)',t)
        if not m and mode in (X,P,R):
            m = re.search(r'(?:Peer|Server) Temp Key:\s*(?:ECDH,\s*)?(X25519|prime256v1|secp256r1|secp384r1|P-256|P-384)\s*,',t,re.I)
        if rc==0 and 'Verify return code: 0 (ok)' in t and 'New, TLSv1.3' in t and m:
            g=ALIASES.get(m[1].lower(),m[1])
            g=next((group for group in GROUPS if group.lower()==g.lower()),g)
            return ('confirmed' if mode.lower()==g.lower() else 'group-mismatch'),{g}
        if 'SSL alert number 40' in t:
            return 'handshake-alert',empty
        if 'cannot be set' in t or 'Call to SSL_CONF_cmd' in t:
            return 'unavailable-in-client',empty
        return 'review',empty
    if tool=='qprobe':
        try:
            d=json.loads(out)
            if mode=='cbom':
                if d.get('bomFormat')!='CycloneDX':
                    return 'review',empty
                comps=d['components']
                return ('components-present' if comps else 'empty-components'),names(json.dumps(comps))
            h=d['endpoints'][0]
            if h.get('complete') is False or d.get('probeComplete') is False or h.get('tls',{}).get('error'):
                return 'incomplete',empty
            result=h['hybrid']
            if result.get('error'):
                return 'hybrid-probe-error',empty
            if result.get('isHelloRetryRequest'):
                return 'retry-request',empty
            if result.get('hybridSelected') is True:
                return 'hybrid-indicated',names(json.dumps(h.get('positives',[])))
            if result.get('hybridSelected') is False:
                return 'no-hybrid-selected',empty
        except (ValueError,TypeError,KeyError,IndexError,AttributeError):
            pass
        return 'review',empty
    if ('discarding scan' in t or 'seem to be a TLS/SSL enabled server' in t
            or ('Your OpenSSL cannot connect' in t and 'KEMs offered' not in t)):
        return 'incomplete',empty
    if tool=='sslyze':
        if 'does not support any Post-Quantum' in t:
            return 'explicit-negative',empty
        rows=re.findall(r'Supported Post-Quantum groups:[ \t]*(.*)',t)
        if not rows and 'Elliptic Curve Key Exchange' in t:
            return 'no-group-check',empty
    elif tool=='testssl':
        rows=re.findall(r'KEMs offered[ \t]+(.*)',t)
        if rows and rows[0].strip().startswith('None'):
            return 'explicit-negative',empty
        if not rows and ' Done ' in t:
            return 'omitted',empty
    elif tool=='sslscan':
        if re.search(r'^TLSv1\.3\s+disabled',t,re.M):
            return 'reported-disabled',empty
        rows=re.findall(r'^(?:Preferred\s+|Accepted\s+)?TLSv1\.3[ \t]+(.*)',t,re.M)
    elif tool=='nmap':
        rows=re.findall(r'TLS_AKE\S+ \(([^)]*)\)',t)
        if not rows and '/tcp open' in t and 'TLSv' not in t:
            return 'no-tls-output',empty
    else:
        return 'review',empty
    groups=names(' '.join(rows))
    return ('named' if groups else 'none-named' if rows else 'review'),groups


def names(t):
    return {g for g in PQ if re.search(r'\b'+g+r'\b',t,re.I)}


def server():
    v=info('openssl','openssl','version','-a').splitlines()[0]
    nginx=info('nginx','nginx','-V')
    if 'nginx/1.28.3' not in nginx or 'OpenSSL 3.5.5' not in v:
        (OUT/'VERSION-DRIFT.json').write_text(json.dumps([nginx,v],indent=2))
    root=Path('/tmp/private')
    root.mkdir(mode=0o700)
    os.chdir(root)
    def checked(*args):
        sp.run(args,check=True,stdin=sp.DEVNULL,timeout=20)
    pair=['openssl','req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-sha256']
    checked(*pair,'-x509','-days','2','-keyout','ca.key','-out','ca.pem','-subj','/CN=Local TLS test CA',
            '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign')
    checked(*pair,'-keyout','leaf.key','-out','leaf.csr','-subj','/CN=localhost')
    Path('leaf.ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n')
    checked('openssl','x509','-req','-in','leaf.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial',
            '-days','1','-sha256','-out','leaf.pem','-extfile','leaf.ext')
    for cert in ('ca.pem','leaf.pem'):
        shutil.copyfile(cert,OUT/cert)
    Path('ca.key').unlink()
    conf = """worker_processes 1; pid /tmp/private/nginx.pid; error_log /tmp/private/error.log;
events { worker_connections 1024; }
http {
 access_log off; server_tokens off; keepalive_timeout 5;
 client_body_temp_path body; proxy_temp_path proxy; fastcgi_temp_path fastcgi;
 uwsgi_temp_path uwsgi; scgi_temp_path scgi;
 ssl_certificate leaf.pem; ssl_certificate_key leaf.key;
 ssl_session_cache off; ssl_session_tickets off;
"""
    for port,groups in PROFILES.items():
        proto='TLSv1.2 TLSv1.3' if port in BOTH else 'TLSv1.3'
        curves=':'.join(groups).replace(P,'prime256v1').replace(R,'secp384r1')
        option=f'ssl_ecdh_curve {curves};' if curves else ''
        conf+=f' server {{ listen {HOST}:{port} ssl; ssl_protocols {proto}; {option} location / {{ return 200 "local"; }} }}\n'
    conf+='}\n'
    Path('nginx.conf').write_text(conf)
    (OUT/'nginx.conf').write_text(conf)
    args=['nginx','-p',str(root)+'/', '-c',str(root/'nginx.conf'),'-e','stderr']
    checked(*args,'-t')
    checked(*args)
    time.sleep(0.5)
    issues=[]
    for port,expected in PROFILES.items():
        accepted=set()
        for group in GROUPS:
            status,_=record('handshake','openssl',v,group,port,['openssl','s_client','-connect',f'{HOST}:{port}',
                '-tls1_3','-groups',group,'-CAfile','ca.pem','-verify_ip',HOST,'-verify_return_error'])
            if status=='confirmed':
                accepted.add(group)
            elif status!='handshake-alert':
                issues.append([port,group,status])
        if (expected and set(expected)!=accepted) or (not expected and (accepted & PQ)!={H}):
            issues.append([port,'unexpected groups',sorted(accepted)])
    if issues:
        raise SystemExit('Inspect reference evidence before proceeding: '+json.dumps(issues))


def run_clients():
    os.chdir('/tmp')
    info('python','python3','--version')
    if shutil.which('openssl'):
        info('system-openssl','openssl','version','-a')
    def scans(tool,v,mode,cmd,ports=PROFILES,series='main'):
        def invoke(p):
            args=[s.replace('ENDPOINT',f'{HOST}:{p}').replace('PORTNUM',str(p)) for s in cmd]
            if tool=='sslyze':
                args.insert(-1, '--json_out='+str(OUT/f'sslyze-{p}.json'))
            record(series,tool,v,mode,p,args)
        with cf.ThreadPoolExecutor(max_workers=4 if tool=='testssl' else 1) as pool:
            list(pool.map(invoke,ports))
    def sslscan(binary):
        version=info('sslscan-version',binary,'--version').replace('\n',' ')
        if JOB.startswith('sslscan-') and JOB.split('-')[1] not in version:
            raise SystemExit('Unexpected sslscan version')
        scans('sslscan',version,'groups',[binary,'--no-colour','--no-heartbleed','--no-compression',
            '--no-fallback','--no-renegotiation','--no-check-certificate','ENDPOINT'])
    def testssl(binary,v,backend,warning,ports,series):
        opts=['--openssl','/usr/bin/openssl'] if backend=='system' else []
        scans('testssl',v,backend+'-'+warning,[binary,'--quiet','--color','0','--warnings',warning,
              '--ip','one',*opts,'-p','-f','ENDPOINT'],ports,series)
    if JOB.startswith('ubuntu-'):
        expected={'24.04':('2.1.2','7.94','3.2~rc3'),
                  '26.04':('2.1.5','7.98','3.2.2'),
                  '26.10':(None,'7.99','3.2.4')}[JOB.split('-')[1]]
        drift=[]
        for package,prefix in zip(('sslscan','nmap','testssl.sh'),expected):
            if prefix:
                installed=info('pkg-'+package,'dpkg-query','-W','-f=${Version}',package)
                if not re.match(re.escape(prefix)+r'(?:[+~\-]|$)',installed):
                    drift.append([package,prefix,installed])
        if drift:
            (OUT/'VERSION-DRIFT.json').write_text(json.dumps(drift,indent=2))
            print('Different distribution versions, retaining actual labels:',drift)
        if JOB!='ubuntu-26.10':
            sslscan('sslscan')
        v=info('nmap-version','nmap','--version').splitlines()[0]
        scans('nmap',v,'cipher-list',['nmap','-sT','-Pn','-n','-p','PORTNUM','--script','ssl-enum-ciphers',HOST])
        v=info('testssl-version','dpkg-query','-W','-f=${Version}','testssl.sh')
        testssl('testssl',v,'distro','batch',PROFILES,'main')
        if JOB!='ubuntu-24.04':
            testssl('testssl',v,'distro','off',[9446,9447],'extra')
    elif JOB.startswith('sslscan-'):
        sslscan('/opt/tool/sslscan')
    elif JOB.startswith('testssl-'):
        binary='/opt/tool/testssl.sh'
        ver=JOB.split('-')[1]
        info('bundled-openssl','/opt/tool/bin/openssl.Linux.x86_64','version','-a')
        reported=info('testssl-version',binary,'--version')
        if ver not in reported:
            raise SystemExit('Unexpected testssl version')
        if ver=='3.2.5':
            for backend in ('auto','system'):
                for warning in ('batch','off'):
                    series='main' if (backend,warning)==('auto','batch') else 'extra'
                    testssl(binary,ver,backend,warning,PROFILES,series)
        else:
            for backend in ('auto','system'):
                testssl(binary,ver,backend,'batch',[9446,9447,9449],'extra')
    elif JOB.startswith('sslyze-'):
        import importlib.metadata as md
        v=md.version('sslyze')
        if v!=JOB.split('-')[1]:
            raise SystemExit('Unexpected SSLyze version')
        info('python-packages','python3','-m','pip','freeze')
        flag='--elliptic_curves' if v.startswith('6.') else '--supported_groups'
        scans('sslyze',v,'groups',['python3','-m','sslyze',flag,'ENDPOINT'])
    elif JOB.startswith('qprobe-'):
        info('node','node','--version')
        info('npm','npm','ls','--prefix','/opt/tool','--all')
        package=Path('/opt/tool/node_modules/@quantakrypto')
        v=json.loads((package/'qprobe/package.json').read_text())['version']
        if v!=JOB.split('-')[1] or json.loads((package/'core/package.json').read_text())['version']!=v:
            raise SystemExit('Unexpected qProbe version')
        for mode in ('json','cbom'):
            scans('qprobe',v,mode,['/opt/tool/node_modules/.bin/qprobe','--i-own-this','--tls',
                  '--'+mode,'ENDPOINT'],PROFILES,'qprobe')
    else:
        raise SystemExit('Unknown image job')


if __name__=='__main__':
    JOB=sys.argv[1]
    if set(os.listdir('/sys/class/net'))!={'lo'}:
        raise SystemExit('Only a private loopback interface is allowed')
    OUT.mkdir()
    with (OUT/'runs.csv').open('w',newline='') as f:
        csv.writer(f).writerow(FIELDS)
    info('package-versions','dpkg-query','-W')
    if JOB=='server':
        server()
    else:
        run_clients()
