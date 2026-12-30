"""Build disposable tool images, run on one private loopback network, collect evidence."""
from pathlib import Path
import csv
import json
import datetime
import subprocess as sp
import sys
import uuid
import concurrent.futures as cf

HERE = Path(__file__).resolve().parent
PLATFORM = 'linux/amd64'
# Hashes from the supplied December archive, not independent signatures.
HASHES = {
    'sslscan-2.2.3': 'b0498467604c3f4eb7a1b3258ee9f37b709f7844d7edf338d40e85af40ede960',
    'sslscan-2.2.4': '93674469cfbfea7326e5236165b1824df5fbab32a9e0499f03edc10b36befff2',
    'sslscan-2.2.5': 'd4a8761c4fb6c73daaa631e93294ce9b60cc68efcb6259be215429eea8362c31',
    'testssl-3.2.4': '98528f8a0ac07f1e226efaa8ead438247df8efcb8fee4e056a937ab82a305490',
    'testssl-3.2.5': '23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779',
}
PYPI = {'6.3.1': ('5.4.0','46.0.7'), '7.0.0': ('7.0.0','50.0.2'),
        '7.0.1': ('7.0.0','51.0.1'), '7.1.0': ('7.0.0','51.0.1')}


def base(image, deps):
    return (f'FROM {image}\nENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8 HOME=/tmp\n'
            'RUN apt-get update && apt-get install -y --no-install-recommends '
            f'ca-certificates python3 openssl {deps} && rm -rf /var/lib/apt/lists/*\n')


def recipes():
    result = {'server': base('ubuntu:26.04', 'nginx')}
    utils = 'bc bsdextrautils procps bind9-dnsutils xxd file gawk'
    for version in ('24.04', '26.04', '26.10'):
        apps = 'testssl.sh nmap' + (' sslscan' if version != '26.10' else '')
        result['ubuntu-'+version] = base('ubuntu:'+version, utils+' '+apps)
    for name, digest in HASHES.items():
        tool, ver = name.split('-')
        sslscan = tool == 'sslscan'
        repo = ('rbsec/sslscan' if sslscan else 'testssl/testssl.sh')
        tag = ver if sslscan else 'v'+ver
        deps = 'build-essential libssl-dev zlib1g-dev pkg-config' if sslscan else utils
        result[name] = (base('ubuntu:26.04','curl '+deps)
            + f'RUN curl -fsSL --retry 3 https://github.com/{repo}/archive/refs/tags/{tag}.tar.gz -o /tmp/src.tgz'
            + f' && echo "{digest}  /tmp/src.tgz" | sha256sum -c -'
            + ' && mkdir -p /opt/tool && tar -xzf /tmp/src.tgz -C /opt/tool --strip-components=1'
            + (' && cd /opt/tool && make' if sslscan else ' && chmod +x /opt/tool/testssl.sh /opt/tool/bin/openssl.Linux.x86_64')+'\n')
    for ver,(nassl,crypto) in PYPI.items():
        result['sslyze-'+ver] = ('FROM python:3.13.18-slim-bookworm\nENV HOME=/tmp\n'
            f'RUN python3 -m pip install --no-cache-dir sslyze=={ver} nassl=={nassl} cryptography=={crypto}'
            ' && python3 -m pip check\n')
    for ver in ('0.12.0','0.13.0'):
        result['qprobe-'+ver] = (base('node:22.24.0-bookworm-slim','')
            + f'RUN npm install --prefix /opt/tool --ignore-scripts --no-audit --no-fund --save-exact @quantakrypto/qprobe@{ver} @quantakrypto/core@{ver}\n')
    return result


def docker(*args, **kw):
    return sp.run(['docker',*args],check=True,**kw)


def main():
    if len(sys.argv) != 1:
        raise SystemExit('Usage: python3 run.py (no target arguments)')
    out = Path.cwd()/('lab-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6])
    out.mkdir()
    print('Output:',out,flush=True)
    code = (HERE/'fixture.py').read_bytes()
    (out/'fixture.py').write_bytes(code)
    (out/'run.py').write_bytes(Path(__file__).read_bytes())
    images = {}
    failed = []
    def build(item):
        job,recipe=item
        print('Build',job,flush=True)
        p = out/job
        p.mkdir()
        (p/'Dockerfile').write_text(recipe)
        with (p/'build.log').open('wb') as log:
            try:
                docker('build','--load','--platform',PLATFORM,'--iidfile',str(p/'image.id'),'-',
                       input=recipe.encode(),stdout=log,stderr=sp.STDOUT)
                return job, (p/'image.id').read_text().strip()
            except sp.CalledProcessError:
                print('Build failed, see',p/'build.log',flush=True)
                return job, None
    with cf.ThreadPoolExecutor(max_workers=3) as pool:
        for job,image in pool.map(build,recipes().items()):
            if image:
                images[job]=image
            else:
                failed.append(job+' build')
    if 'server' not in images:
        raise SystemExit('Server failed to build')
    common = ['--platform',PLATFORM,'--user','65534:65534','--cap-drop=ALL',
              '--security-opt','no-new-privileges','--entrypoint','sleep']
    server = None
    try:
        for job,image in images.items():
            print('Run',job,flush=True)
            p = out/job
            net = 'none' if job=='server' else 'container:'+server
            cid = docker('run','-d',*common,'--network',net,image,'infinity',
                         stdout=sp.PIPE).stdout.decode().strip()
            if job=='server':
                server=cid
            try:
                with (p/'execution.log').open('wb') as log:
                    try:
                        docker('exec','-i',cid,'python3','-',job,input=code,stdout=log,stderr=sp.STDOUT)
                    except sp.CalledProcessError:
                        failed.append(job+' run')
                        print('Incomplete job, see',p/'execution.log',flush=True)
                try:
                    docker('cp',cid+':/tmp/evidence/.',str(p))
                except sp.CalledProcessError:
                    failed.append(job+' collect')
                if (p/'runs.csv').exists():
                    with (p/'runs.csv').open() as fh:
                        captured=list(csv.DictReader(fh))
                    print(job, 'recorded',len(captured),'rows',flush=True)
                if job=='server' and failed and any(x.startswith('server ') for x in failed):
                    raise SystemExit('Server self-check failed. No tool results should be scored.')
            finally:
                if cid != server:
                    docker('rm','-f',cid,stdout=sp.DEVNULL)
    finally:
        if server:
            docker('rm','-f',server,stdout=sp.DEVNULL)
        rows=[]
        for file in sorted(out.glob('*/runs.csv')):
            with file.open(newline='') as f:
                rows.extend(csv.DictReader(f))
        if rows:
            with (out/'combined.csv').open('w',newline='') as f:
                writer = csv.DictWriter(f, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(rows)
        counts = {s:sum(r['series']==s for r in rows) for s in ('handshake','main','extra','qprobe')}
        summary = {'recorded':counts,'expected':{'handshake':81,'main':144,'extra':37,'qprobe':36},
                   'job_errors':failed,'version_drift':[p.parent.name for p in out.glob('*/VERSION-DRIFT.json')]}
        (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
        print(summary)
    if failed or counts != summary['expected']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
