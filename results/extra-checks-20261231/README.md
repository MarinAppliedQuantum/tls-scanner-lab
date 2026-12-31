# Extra checks, December 31, 2026

These checks took place on the machine of the first run, with the same software and the same commands. They were run once and not repeated on the second machine. The date is Central European Time. The files give UTC, where the first checks still took place on December 30. The certificates are new. Like those of the first run, they lack the keyUsage extension. The certificate of the second run has it.

## SSLyze's exit codes

In the first run, only 28 of SSLyze's 36 exit codes were saved. This check repeats all 36 scans with default settings. The results are the same as in the first run.

| SSLyze | Completed scans | Exit code | Failed scans | Exit code |
|---|---|---|---|---|
| 6.3.1 | 6 | 1 | 3 | 0 |
| 7.0.0 | 7 | 1 | 2 | 0 |
| 7.0.1 | 7 | 1 | 2 | 0 |
| 7.1.0 | 9 | 1 | 0 | – |

By default, SSLyze compares a server with a recommended configuration and ends with 1 if the server doesn't meet it. None of the servers did. In all 29 completed scans, SSLyze couldn't validate the certificates. Its reports name the missing keyUsage extension as the reason. In 25 of these scans, the server also failed other points, its cipher suites or its groups.

If SSLyze can't connect to any server, it ends with 0. It also ends with 0 if a server passes the check, or if SSLyze checks only the key exchange. That's why all 36 SSLyze scans of the [second run](../52814088885/README.md) ended with 0.

## Servers with an ML-DSA-87 certificate

The nine servers of the main test have a P-256 certificate. Two more servers have an ML-DSA-87 certificate and accept only TLS 1.3.

- **Port 9451** uses the algorithms of the [draft CNSA 2.0 profile for TLS](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/): only ML-KEM-1024, ML-DSA-87 and AES-256. It doesn't meet the whole draft, which also requires the keyUsage extension in the certificates and information on their status.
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

## Repeated with complete certificates

For this check, all certificates have the keyUsage extension. The files are in the folder `complete-certificates`.

- **SSLyze's exit code.** The server on port 9461 has a P-256 certificate and accepts only X25519MLKEM768. SSLyze 7.0.0, 7.0.1 and 7.1.0 completed the scan and ended with 1. The certificate was the only point that failed, because SSLyze doesn't know the test certificate authority. When SSLyze 7.1.0 got the authority's certificate with `--certinfo_ca_file`, it ended with 0.
- **The algorithms of the draft.** Port 9462 has the same settings as port 9451. All 16 scanner versions and both versions of qProbe gave the same answers as before.
- **qProbe's score.** Port 9464 has the same settings as port 9452. Both versions gave it 100 again, although their second check failed. The score fits this server, because it supports X25519MLKEM768 and has an ML-DSA certificate. A server with such a certificate and only X25519 (port 9463) got 92, and qProbe named X25519 as a problem.

## Files

| File | Content |
|---|---|
| `results.csv` | One line for each scan |
| `runs-sslyze.csv`, `runs-draft.csv` | Commands, start times and exit codes |
| `reference.csv` | Reference connections with OpenSSL |
| `raw` | Raw output |
| `nginx.conf`, `make_certificates.sh` | Settings of the servers and creation of the certificates |
| `complete-certificates` | The same kinds of files for the check with complete certificates. `results.csv` there also contains the commands |
| `run_extra.py` | Script that ran the scans. It contains the paths of the test machine |
| `summarise_extra.py` | Creates `results.csv` from the raw output: `python3 -I summarise_extra.py .` |
