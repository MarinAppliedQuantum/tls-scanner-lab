# First run, December 30, 2026

This is the first run of the test described in the [main README](../../README.md). It took place on a Linux machine with no other TLS servers. Nothing outside that machine was scanned.

| File | Content |
|---|---|
| `results.csv` | One line for each scan, with the name of the raw file and the exit code where it was saved |
| `raw` | Raw output of all scans |
| `nginx.conf` | Settings of the servers |
| `versions.txt` | Versions and checksums |
| `scripts` | `check_servers.sh` tests what the servers accept. `compile_results.py` creates `results.csv` from the raw output |

The first round covered twelve versions. A second round on the same day added sslscan 2.2.3, 2.2.4 and 2.2.5, testssl.sh 3.2.5 and qProbe. The results of the first round haven't changed.

## Main result

16 versions of four scanners against nine web servers, eight of which support post-quantum key exchange (144 results).

| Version | Classical (control) | X25519MLKEM768 with X25519 and P-256 | No key exchange setting | X25519MLKEM768 only | SecP256r1MLKEM768 with P-256 | SecP384r1MLKEM1024 with P-384 | MLKEM1024 and MLKEM768 with X25519 | SecP384r1MLKEM1024 only | MLKEM1024 only | Found of 8 |
|---|---|---|---|---|---|---|---|---|---|---|
| Port | 9441 | 9442 | 9443 | 9444 | 9445 | 9448 | 9449 | 9446 | 9447 | |
| sslscan 2.1.2 | no mention | no mention | no mention | TLS 1.3 'disabled' | no mention | no mention | no mention | TLS 1.3 'disabled' | TLS 1.3 'disabled' | 0 |
| sslscan 2.1.5 | no mention | no mention | no mention | TLS 1.3 'disabled' | no mention | no mention | no mention | TLS 1.3 'disabled' | TLS 1.3 'disabled' | 0 |
| sslscan 2.2.3 | no mention | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | TLS 1.3 'disabled' | TLS 1.3 'disabled' | 6 |
| sslscan 2.2.4 | no mention | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | TLS 1.3 'disabled' | TLS 1.3 'disabled' | 6 |
| sslscan 2.2.5 | no mention | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | 8 |
| SSLyze 6.3.1 | no mention | no mention | no mention | gave up | no mention | no mention | no mention | gave up | gave up | 0 |
| SSLyze 7.0.0 | explicit no | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | gave up | gave up | 6 |
| SSLyze 7.0.1 | explicit no | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | gave up | gave up | 6 |
| SSLyze 7.1.0 | explicit no | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | 8 |
| testssl.sh 3.2 rc3 | no mention | no mention | no mention | gave up | no mention | no mention | no mention | gave up | gave up | 0 |
| testssl.sh 3.2.2 | no mention | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | gave up | gave up | 6 |
| testssl.sh 3.2.4 | explicit no | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | gave up | gave up | 6 |
| testssl.sh 3.2.5 | explicit no | FOUND | FOUND | FOUND | FOUND | FOUND | gave up | FOUND | FOUND | 7 |
| Nmap 7.94 | named secp256r1 | named secp256r1 | named secp256r1 | no TLS output | named secp256r1 | named secp384r1 | named ecdh_x25519 | no TLS output | no TLS output | 0 |
| Nmap 7.98 | named secp256r1 | named secp256r1 | FOUND | FOUND | named secp256r1 | named secp384r1 | named ecdh_x25519 | no TLS output | no TLS output | 2 |
| Nmap 7.99 | named secp256r1 | named secp256r1 | FOUND | FOUND | named secp256r1 | named secp384r1 | named ecdh_x25519 | no TLS output | no TLS output | 2 |

How to read it:

- **FOUND:** the report names a post-quantum method that the server supports.
- **no mention:** the scan finished, and the report says nothing about post-quantum methods.
- **explicit no:** the report says that the tool looked and found none.
- **named ...:** Nmap names only the method agreed for its own connection.
- **no TLS output:** Nmap lists the open port and prints nothing about TLS.
- **gave up:** the tool couldn't connect and ended without a result. SSLyze: "discarding scan," with exit code 0. testssl.sh: "Your OpenSSL cannot connect," with exit code 245.
- **TLS 1.3 'disabled':** what sslscan reports for servers that accept nothing but TLS 1.3.

Three repeat runs of SSLyze 7.0.1 and 7.1.0 on port 9446 gave the same results.

## testssl.sh: the result depends on its copy of OpenSSL

testssl.sh first connects with OpenSSL. If that fails, it stops with `--warnings batch`. It also stops without that option if nobody answers its question on the screen. With `--warnings off`, it continues and tests for ML-KEM with its own code.

- The official download includes OpenSSL 1.0.2, which doesn't know X25519. It can't connect to port 9449, where X25519 is the only older method. If a server accepts nothing but TLS 1.3, the script switches to the system's OpenSSL by itself and continues.
- Ubuntu's packages use the system's OpenSSL. By default, that doesn't offer ML-KEM-1024 or its P-384 hybrid, so it can't connect to ports 9446 and 9447.

| Version | Source and options | Classical (control) | X25519MLKEM768 with X25519 and P-256 | No key exchange setting | X25519MLKEM768 only | SecP256r1MLKEM768 with P-256 | SecP384r1MLKEM1024 with P-384 | MLKEM1024 and MLKEM768 with X25519 | SecP384r1MLKEM1024 only | MLKEM1024 only | Found of 8 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| testssl.sh 3.2.5 | GitHub, system OpenSSL 3.5.5, --warnings batch | explicit no | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | gave up | gave up | 6 |
| testssl.sh 3.2.5 | GitHub, own OpenSSL copy, --warnings off | explicit no | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | 8 |
| testssl.sh 3.2.5 | GitHub, system OpenSSL 3.5.5, --warnings off | explicit no | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | FOUND | 8 |
| testssl.sh 3.2.4 | GitHub, own OpenSSL copy, --warnings batch |  |  |  |  |  |  | gave up | FOUND | FOUND | 2 of 3 |
| testssl.sh 3.2.4 | GitHub, system OpenSSL 3.5.5, --warnings batch |  |  |  |  |  |  | FOUND | gave up | gave up | 1 of 3 |
| testssl.sh 3.2.2 | Ubuntu 26.04 package, --warnings off |  |  |  |  |  |  |  | FOUND | FOUND | 2 of 2 |
| testssl.sh 3.2.4 | Ubuntu 26.10 package, --warnings off |  |  |  |  |  |  |  | FOUND | FOUND | 2 of 2 |

Empty cells weren't tested.

## qProbe: what it reports and what it exports

qProbe 0.12.0 and 0.13.0 gave the same answers on all nine servers.

| Port | Report | Key exchange in the exported CycloneDX file |
|---|---|---|
| 9442, 9443, 9444 | X25519MLKEM768 supported | none, only the certificate |
| 9445, 9448 | hybrid not found | ECDH |
| 9449, 9441 | hybrid not found | X25519 |
| 9446, 9447 | connection failed | file is empty |

On ports 9446 and 9447, version 0.12.0 ends with exit code 0. Version 0.13.0 ends with exit code 2 and says "incomplete probe."

## Other checks

- **SSLyze's exit code.** Version 7.1.0, pointed at a port where nothing listens, also ends with exit code 0.
- **SSLyze's wording.** Version 7.0.1 says of any server with a post-quantum method: "It is protected against 'harvest now, decrypt later' attacks." Version 7.1.0 says: "Connections that use such groups are protected." Both were also checked on a server with X25519 listed first (port 9450, not in the tables).
- **Rejected methods.** SSLyze lists them since version 7.0.0.
- **OpenSSL by hand.** After a successful connection, versions 3.5.5 and 4.0.3 print "Negotiated TLS1.3 group: X25519MLKEM768." After a failure, 3.5.5 prints `<NULL>` there and 4.0.3 prints "NID: 0."

## Versions and where they came from

| Tool | Version | Source |
|---|---|---|
| sslscan | 2.1.2 (2.1.2-0.1build2), 2.1.5 (2.1.5-1build1) | Ubuntu 24.04 and 26.04 packages |
| sslscan | 2.2.3, 2.2.4, 2.2.5 | GitHub (rbsec/sslscan), built with OpenSSL 3.5.5 |
| SSLyze | 6.3.1 (nassl 5.4.0), 7.0.0, 7.0.1, 7.1.0 (nassl 7.0.0) | PyPI, Python 3.13 |
| testssl.sh | 3.2 rc3 (3.2~rc3+dfsg-1), 3.2.2 (3.2.2+dfsg-1), 3.2.4 (3.2.4+dfsg-2) | Ubuntu 24.04, 26.04 and 26.10 packages |
| testssl.sh | 3.2.4, 3.2.5 | GitHub (testssl/testssl.sh) |
| Nmap, script ssl-enum-ciphers | 7.94 (7.94+git20230807), 7.98 (7.98+dfsg-1), 7.99 (7.99+dfsg-1ubuntu2) | Ubuntu 24.04, 26.04 and 26.10 packages |
| qProbe | 0.12.0, 0.13.0 | npm, Node 22.24.0 |

Ubuntu 26.10 has no sslscan package. None of the three releases has an SSLyze package. Checksums of the downloads are in `versions.txt`.

## Servers

nginx 1.28.3 (1.28.3-2ubuntu1.16) with OpenSSL 3.5.5 (3.5.5-1ubuntu3.8), both from Ubuntu 26.04, with an ECDSA P-256 certificate from a test certificate authority. The certificate was replaced between the two rounds. The settings that differ:

```
  # 1 classical only
  server { listen 9441 ssl; ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519:prime256v1; location / { return 200 "classical\n"; } }
  # 2 X25519MLKEM768 next to classical groups
  server { listen 9442 ssl; ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1; location / { return 200 "hybrid\n"; } }
  # 3 no group setting at all: library defaults
  server { listen 9443 ssl; ssl_protocols TLSv1.2 TLSv1.3; location / { return 200 "defaults\n"; } }
  # 4 hybrid only
  server { listen 9444 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768; location / { return 200 "hybrid-only\n"; } }
  # 5 P-256 hybrid next to P-256
  server { listen 9445 ssl; ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve SecP256r1MLKEM768:prime256v1; location / { return 200 "p256-hybrid\n"; } }
  # 6 P-384 hybrid only, TLS 1.3 only
  server { listen 9446 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve SecP384r1MLKEM1024; location / { return 200 "p384-hybrid\n"; } }
  # 7 pure ML-KEM-1024 only, as in the NSA's draft rules for TLS
  server { listen 9447 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve MLKEM1024; location / { return 200 "pure-mlkem\n"; } }
  # 8 P-384 hybrid with a classical P-384 fallback
  server { listen 9448 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve SecP384r1MLKEM1024:secp384r1; location / { return 200 "p384-hybrid+classical\n"; } }
  # 9 pure ML-KEM with an X25519 fallback
  server { listen 9449 ssl; ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve MLKEM1024:MLKEM768:X25519; location / { return 200 "pure+classical\n"; } }
```

What each server accepts was confirmed with `openssl s_client` (OpenSSL 3.5.5) for each method. A small client in Go 1.27.5 confirmed ports 9441 to 9447 for X25519, P-256 and the three hybrids. That client didn't offer pure ML-KEM, so ports 9447 and 9449 rest on OpenSSL and on the scanners that found ML-KEM there. Port 9448 was checked with OpenSSL.

## Commands

```
sslscan --no-colour 127.0.0.1:PORT
nmap -sT -Pn -n -p PORT --script ssl-enum-ciphers 127.0.0.1
testssl --quiet --color 0 --warnings batch --ip one -p -f 127.0.0.1:PORT
python -m sslyze 127.0.0.1:PORT
qprobe --i-own-this --tls --json 127.0.0.1:PORT
qprobe --i-own-this --tls --cbom 127.0.0.1:PORT
```

testssl.sh ran only its protocol and forward-secrecy checks (`-p -f`), which include the post-quantum methods. One full default run on port 9442 gave the same answer.

## Limits

- One web server, one TLS library and one certificate type. For another type, see the [extra checks](../extra-checks-20261231/README.md).
- The newest Nmap, 7.993 of October 23, wasn't tested, because nmap.org can't be reached from the test machine.
- SSLyze 6.1.0, testssl.sh 3.3dev, pqaudit and pqcscan weren't tested. The article takes their results from two papers.
- "Debian 13 installs sslscan 2.1.5" comes from Catak and Kuzlu.

## Files in this archive

- `results.csv`: all 181 results with exit codes and the name of the raw file
- `raw/`: the output of every run, including SSLyze's JSON and qProbe's exported inventories
- `nginx.conf`, `versions.txt`: server settings, package versions and checksums
- `scripts/compile_results.py`: rebuilds `results.csv` and the tables from `raw/`
- `scripts/check_servers.sh`: the OpenSSL check of the servers
