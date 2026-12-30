## TLS scanner rerun · 30 December 2026

**The second Linux run reproduced every scanner classification.** When classical P-384 was also available, nine of 16 builds reported SecP384r1MLKEM1024. When it was mandatory, three did. The same six builds changed their answers both times. SSLyze 7.0.0 and 7.0.1 and Ubuntu’s testssl.sh 3.2.2 and 3.2.4 stopped. Versions 2.2.3 and 2.2.4 of sslscan reported TLS 1.3 disabled. SSLyze 7.1.0, sslscan 2.2.5 and upstream testssl.sh 3.2.5 with automatic OpenSSL selection detected the hybrid on both.

[Private GitHub Actions run](https://github.com/MarinAppliedQuantum/tls-scanner-lab/actions/runs/52814088885) · [Tested revision](https://github.com/MarinAppliedQuantum/tls-scanner-lab/commit/ff38dd475703472ebc74d221809bcff045a92264) · Ubuntu 24.04 runner · 12 min 53 s

| Measurement | Count | Result |
|---|---:|---|
| OpenSSL controls | 81 | Nine groups on nine configurations. All 19 expected acceptances and 62 expected refusals observed. |
| Main scanner reports | 144 | 144 matching classifications. All 16 builds ran against the same nine profiles. |
| Further testssl.sh checks | 37 | 37 matching classifications, with 29 positive reports on 34 capable cases and three classical controls. |
| qProbe JSON and CycloneDX | 36 | All selected fields matched for 18 endpoint reports and 18 separate exports. |
| **Total** | **298** | **No missing records, unresolved classifications or scanner version changes.** |

### Interpreting the results

On the eight ML-KEM-capable profiles, 63 of 128 main reports identified a supported group. Twenty omitted ML-KEM, 15 scans stopped, ten reported TLS 1.3 disabled, 13 named classical groups and seven supplied no TLS output. No report in those 65 explicitly ruled out all post-quantum groups. All five explicit negatives came from the single classical control. The proportions apply to this deliberately selected set of builds and configurations. They cannot estimate market-wide detection rates.

In both runs the six positive qProbe JSON reports named X25519MLKEM768 at the endpoint and listed only ECDSA in the inventory. The six corresponding CycloneDX invocations produced only a certificate component. On ports 9446 and 9447 the JSON readiness score was 100 in version 0.12.0 and unknown in 0.13.0. The repeat recorded exit codes of 0 and 2 respectively for those failures.

### What differed between runs

The original experiment used default SSLyze checks. The repeat used only the elliptic-curve or supported-groups command. It also excluded unrelated sslscan checks. Of the 99 archived scanner exit codes, 76 agreed and 23 changed, all on completed SSLyze scans. With focused commands all 36 SSLyze processes exited with zero, including seven discarded scans. The initial archive contained no saved qProbe exit codes. The comparisons exclude exits and volatile metadata such as times and certificate fingerprints.

Both experiments used nginx 1.28.3 and OpenSSL 3.5.5 from Ubuntu 26.04, with locally issued ECDSA P-256 certificates. The initial lab changed certificates between rounds. The repeat used one fresh certificate across all configurations. Each client shared the same isolated loopback network as the server. No external service was scanned. These measurements cover key exchange and reporting. They do not establish full protocol-profile compliance, production use or certificate migration.

The repeat covers the full recorded matrix. Miscellaneous original checks outside it, such as a separate port for SSLyze wording, a closed-port demonstration and other client implementations, are outside the 298 measurements.

### Group controls

| Port | TLS versions configured | Groups accepted from the nine single-group TLS 1.3 offers |
|---|---|---|
| 9441 | 1.2 and 1.3 | X25519, P-256 |
| 9442 | 1.2 and 1.3 | X25519MLKEM768, X25519, P-256 |
| 9443 | 1.2 and 1.3 | Library defaults accepted X25519MLKEM768, X25519, P-256 and P-384 |
| 9444 | 1.3 | X25519MLKEM768 |
| 9445 | 1.2 and 1.3 | SecP256r1MLKEM768, P-256 |
| 9446 | 1.3 | SecP384r1MLKEM1024 |
| 9447 | 1.3 | MLKEM1024 |
| 9448 | 1.3 | SecP384r1MLKEM1024, P-384 |
| 9449 | 1.2 and 1.3 | MLKEM1024, MLKEM768, X25519 |

The ninth distinct group, MLKEM512, was rejected everywhere. These offers bound the evidence for the default configuration. On 9449 every positive scanner report identified both accepted standalone ML-KEM groups.

### Evidence files

Open [matrix.csv](matrix.csv) to see every build. [comparison.csv](comparison.csv) pairs each main and extra observation with its baseline. [qprobe-comparison.csv](qprobe-comparison.csv) pairs the reported fields for each JSON or CBOM output. [report-evidence.csv](report-evidence.csv) and [qprobe-evidence.csv](qprobe-evidence.csv) show the second extraction. Each raw prefix identifies the .stdout and .stderr files under the archive's lab directory.

[Download the unmodified Actions archive](actions-52814088885.zip) containing commands, raw results, certificates, build logs, versions and configuration. Its SHA-256 is `afb22be7288ec07b52f806d5d999fa661e1f803802e1bb12f92349842bac5b2e`.

To recheck this specific run from this directory in a checkout, use Python 3.11 or later with assertions enabled. Use the same baseline and runner source as the tested revision.

```sh
python3 -B verify_rerun.py actions-52814088885.zip ../../baseline recheck
python3 -B summarise.py actions-52814088885.zip recheck
python3 -B corroborate.py actions-52814088885.zip ../../baseline recheck
```
