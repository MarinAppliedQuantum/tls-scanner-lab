# Extra checks, December 31, 2026

These checks took place on the machine of the first run, with the same software and the same commands. They were run once and not repeated on the second machine. The certificates are new.

## SSLyze's exit codes

In the first run, only 28 of SSLyze's 36 exit codes were saved. This check repeats all 36 scans with default settings. The results are the same as in the first run.

| SSLyze | Completed scans | Exit code | Failed scans | Exit code |
|---|---|---|---|---|
| 6.3.1 | 6 | 1 | 3 | 0 |
| 7.0.0 | 7 | 1 | 2 | 0 |
| 7.0.1 | 7 | 1 | 2 | 0 |
| 7.1.0 | 9 | 1 | 0 | – |

By default, SSLyze compares a server with a recommended configuration and ends with 1 if the server doesn't meet it. None of the servers did, because SSLyze doesn't trust the test certificate authority. Some of them also failed other points of the check. If SSLyze can't connect to any server, it ends with 0. It also ends with 0 if a server passes the check.

## Servers with an ML-DSA-87 certificate

The nine servers of the main test have a P-256 certificate. Two more servers have an ML-DSA-87 certificate and accept only TLS 1.3.

- **Port 9451** follows the [draft CNSA 2.0 profile for TLS](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/): only ML-KEM-1024, ML-DSA-87 and AES-256.
- **Port 9452** accepts X25519MLKEM768 and X25519.

| Scanner and version | 9451 | 9452 |
|---|---|---|
| SSLyze 6.3.1 | scan failed | scan failed |
| SSLyze 7.0.0 | scan failed | **found** |
| SSLyze 7.0.1 | scan failed | **found** |
| SSLyze 7.1.0 | **found** | **found** |
| sslscan 2.1.2 | TLS 1.3 disabled | TLS 1.3 disabled |
| sslscan 2.1.5 | TLS 1.3 disabled | TLS 1.3 disabled |
| sslscan 2.2.3 | TLS 1.3 disabled | **found** |
| sslscan 2.2.4 | TLS 1.3 disabled | **found** |
| sslscan 2.2.5 | **found** | **found** |
| testssl.sh 3.2 rc3 | scan failed | scan failed |
| testssl.sh 3.2.2 | scan failed | **found** |
| testssl.sh 3.2.4 | scan failed | **found** |
| testssl.sh 3.2.5 | **found** | **found** |
| Nmap 7.94 | no TLS output | no TLS output |
| Nmap 7.98 | no TLS output | no TLS output |
| Nmap 7.99 | no TLS output | no TLS output |
| qProbe 0.12.0 | connection failed, score 100 | hybrid check failed, score 100 |
| qProbe 0.13.0 | connection failed, no score | hybrid check failed, score 100 |

Three versions found ML-KEM on port 9451: SSLyze 7.1.0, sslscan 2.2.5 and testssl.sh 3.2.5. The words in the table have the same meaning as in the [main README](../../README.md).

qProbe has two checks, an ordinary TLS connection and a check for X25519MLKEM768. On port 9452, only the second one failed. qProbe doesn't offer ML-DSA signatures in this check. The README of version 0.13.0 says that the second check can fail in a probe that counts as complete.

`reference.csv` shows which methods OpenSSL 3.5.5 could use with the two servers.

## Files

| File | Content |
|---|---|
| `results.csv` | One line for each scan |
| `runs-sslyze.csv`, `runs-draft.csv` | Commands, start times and exit codes |
| `reference.csv` | Reference connections with OpenSSL |
| `raw` | Raw output |
| `nginx.conf`, `make_certificates.sh` | Settings of the servers and creation of the certificates |
| `run_extra.py` | Script that ran the scans. It contains the paths of the test machine |
| `summarise_extra.py` | Creates `results.csv` from the raw output: `python3 -I summarise_extra.py .` |
