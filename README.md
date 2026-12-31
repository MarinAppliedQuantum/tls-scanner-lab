# TLS scanner test

Which versions of common TLS scanners find post-quantum key exchange?

In this test by [Cryptosec.com](https://cryptosec.com/), the new home of Applied Quantum's PQC team, 16 versions of SSLyze, sslscan, testssl.sh and Nmap scanned nine web servers with known settings. Eight of the servers support ML-KEM, the NIST standard for post-quantum key exchange. Only SSLyze 7.1.0 and sslscan 2.2.5 found it on all eight. testssl.sh 3.2.5 found it on seven with `--warnings batch`, the setting it uses for lists of servers, and on all eight with `--warnings off`.

The article about this test is on [PostQuantum.com](https://postquantum.com/security-pqc/tls-scanners-miss-post-quantum/).

The servers ran on the test machines themselves. Nothing on the internet was scanned.

## Results

| Scanner and version | Source | 9441 | 9442 | 9443 | 9444 | 9445 | 9448 | 9449 | 9446 | 9447 | Found of 8 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| SSLyze 6.3.1 | PyPI | no mention | no mention | no mention | scan failed | no mention | no mention | no mention | scan failed | scan failed | 0 |
| SSLyze 7.0.0 | PyPI | says none | **found** | **found** | **found** | **found** | **found** | **found** | scan failed | scan failed | 6 |
| SSLyze 7.0.1 | PyPI | says none | **found** | **found** | **found** | **found** | **found** | **found** | scan failed | scan failed | 6 |
| SSLyze 7.1.0 | PyPI | says none | **found** | **found** | **found** | **found** | **found** | **found** | **found** | **found** | 8 |
| sslscan 2.1.2 | Ubuntu 24.04 | no mention | no mention | no mention | TLS 1.3 disabled | no mention | no mention | no mention | TLS 1.3 disabled | TLS 1.3 disabled | 0 |
| sslscan 2.1.5 | Ubuntu 26.04 | no mention | no mention | no mention | TLS 1.3 disabled | no mention | no mention | no mention | TLS 1.3 disabled | TLS 1.3 disabled | 0 |
| sslscan 2.2.3 | GitHub | no mention | **found** | **found** | **found** | **found** | **found** | **found** | TLS 1.3 disabled | TLS 1.3 disabled | 6 |
| sslscan 2.2.4 | GitHub | no mention | **found** | **found** | **found** | **found** | **found** | **found** | TLS 1.3 disabled | TLS 1.3 disabled | 6 |
| sslscan 2.2.5 | GitHub | no mention | **found** | **found** | **found** | **found** | **found** | **found** | **found** | **found** | 8 |
| testssl.sh 3.2 rc3 | Ubuntu 24.04 | no mention | no mention | no mention | scan failed | no mention | no mention | no mention | scan failed | scan failed | 0 |
| testssl.sh 3.2.2 | Ubuntu 26.04 | no mention | **found** | **found** | **found** | **found** | **found** | **found** | scan failed | scan failed | 6 |
| testssl.sh 3.2.4 | Ubuntu 26.10 | says none | **found** | **found** | **found** | **found** | **found** | **found** | scan failed | scan failed | 6 |
| testssl.sh 3.2.5 | GitHub | says none | **found** | **found** | **found** | **found** | **found** | scan failed | **found** | **found** | 7 |
| Nmap 7.94 | Ubuntu 24.04 | names secp256r1 | names secp256r1 | names secp256r1 | no TLS output | names secp256r1 | names secp384r1 | names ecdh_x25519 | no TLS output | no TLS output | 0 |
| Nmap 7.98 | Ubuntu 26.04 | names secp256r1 | names secp256r1 | **found** | **found** | names secp256r1 | names secp384r1 | names ecdh_x25519 | no TLS output | no TLS output | 2 |
| Nmap 7.99 | Ubuntu 26.10 | names secp256r1 | names secp256r1 | **found** | **found** | names secp256r1 | names secp384r1 | names ecdh_x25519 | no TLS output | no TLS output | 2 |

**How to read it**

- **found:** the report names a post-quantum method that the server supports.
- **no mention:** the scan was completed, but the report says nothing about post-quantum methods.
- **says none:** the report says that the scanner looked for post-quantum methods and found none.
- **names ...:** Nmap tests one cipher suite after the other and names the method used in each connection. It doesn't check which other methods the server accepts.
- **scan failed:** the scanner couldn't connect and ended without a result. In the CSV files, this is called "gave up."
- **TLS 1.3 disabled:** what sslscan reports, although these servers accept TLS 1.3.
- **no TLS output:** Nmap lists the open port and prints nothing about TLS.

The failures on ports 9446 and 9447 were known to two of the developers. A user [reported them for SSLyze](https://github.com/nabla-c0d3/sslyze/issues/755) on December 10, and [sslscan's change log](https://github.com/rbsec/sslscan/blob/2.2.5/Changelog) credits a user for the same fix. SSLyze 7.1.0 and sslscan 2.2.5 contain the corrections.

testssl.sh 3.2 rc3, 3.2.2 and 3.2.4 are Ubuntu's packages. Version 3.2.5 is the official download with its own copy of OpenSSL. How testssl.sh behaves with other copies and options is described in the [first run](results/first-run-20261230/README.md).

**The servers**

| Port | TLS versions | Methods for key exchange |
|---|---|---|
| 9441 | 1.2 and 1.3 | X25519, P-256 (no post-quantum method) |
| 9442 | 1.2 and 1.3 | X25519MLKEM768, X25519, P-256 |
| 9443 | 1.2 and 1.3 | no setting, so the defaults of OpenSSL 3.5.5 apply |
| 9444 | 1.3 | only X25519MLKEM768 |
| 9445 | 1.2 and 1.3 | SecP256r1MLKEM768, P-256 |
| 9448 | 1.3 | SecP384r1MLKEM1024, P-384 |
| 9449 | 1.2 and 1.3 | MLKEM1024, MLKEM768, X25519 |
| 9446 | 1.3 | only SecP384r1MLKEM1024 |
| 9447 | 1.3 | only MLKEM1024 |

All nine are nginx 1.28.3 with OpenSSL 3.5.5 and a P-256 certificate from a test certificate authority.

## What is in this repository

| Folder or file | Content |
|---|---|
| [results/first-run-20261230](results/first-run-20261230/README.md) | First run on December 30, 2026: settings, versions, commands and raw output |
| [results/52814088885](results/52814088885/README.md) | Second run on December 30, 2026, on a GitHub machine: raw output and comparison with the first run |
| [results/extra-checks-20261231](results/extra-checks-20261231/README.md) | Extra checks on December 31, 2026: SSLyze's exit codes, and servers with an ML-DSA-87 certificate |
| `run.py`, `fixture.py`, `check.py`, `compare.py`, `report.py` | Scripts of the second run |
| `baseline` | Results of the first run as tables. The scripts use them for the comparison after all scans are done |

The second run confirmed all 144 results in the table, 37 further testssl.sh runs and 36 qProbe runs. qProbe is a tool that checks for X25519MLKEM768 and exports an inventory.

## Repeat the test

Fork this repository and start the workflow "TLS group matrix" in the Actions tab. It takes about 13 minutes. You can also run the scripts on a disposable x86-64 Linux machine with Python 3.11 or later and Docker BuildKit:

```sh
python3 -B check.py
python3 -B run.py
```

The second command builds 15 images from official packages and upstream projects and starts the servers. The scanners reach only these servers. All commands, outputs and exit codes are saved in a new folder `lab-*`. Check `summary.json` there for build errors and changed versions. A complete run has 81 reference connections, 144 scans, 37 further testssl.sh runs and 36 qProbe runs.

## Limits

- All servers ran the same web server and the same TLS library.
- We chose the versions and the settings. The counts say nothing about how often scanners miss ML-KEM in practice.
- Nmap 7.993, the newest version at the time, wasn't tested.
- No commercial scanner was tested.

## Who ran the test

The test was done by [Cryptosec.com](https://cryptosec.com/), the new home of Applied Quantum's PQC team, with two AI tools. Claude (Anthropic) set up and carried out the first run and the extra checks. Codex (OpenAI) wrote the scripts for the second run and carried it out. Claude then counted the raw output of the second run again with separate scripts.

If you find a mistake, please open an issue.

## License

The data, the descriptions and the scripts are available under the [Creative Commons Attribution 4.0 International license](LICENSE) (CC BY 4.0). If you use them, please credit Cryptosec.com and link to this repository.
