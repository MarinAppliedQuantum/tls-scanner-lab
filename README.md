# TLS scanner lab

Private comparison of TLS 1.3 group reporting, based on the 30 December 2026 experiment.

The test service has nine fixed nginx configurations. The server and all clients share an isolated loopback interface. No remote targets, published ports, live certificates, or production endpoints are involved.

The original 144 scanner observations and 37 testssl.sh variations are compared with fresh measurements. Separate checks cover two qProbe builds and their CycloneDX output.

The article and editorial materials stay outside this repository.

## Verified results

[30 December 2026 results and raw evidence](results/52814088885/) · [Actions run](https://github.com/MarinAppliedQuantum/tls-scanner-lab/actions/runs/52814088885)

All 144 main classifications, 37 extra testssl.sh results and 36 qProbe comparisons matched the archived observations. All 81 OpenSSL controls behaved as expected. Nine builds detected the P-384 hybrid with P-384 also available. Three detected it when mandatory. The results page explains the command and exit-code differences.

## Running the comparison

Use the Actions tab to run the TLS matrix on GitHub-hosted Ubuntu. The same scripts can be run on a disposable x86-64 Linux host with Python 3.11+ and Docker BuildKit. First run `python3 -B check.py`, then `python3 -B run.py`. The latter builds 15 images from official packages and upstream projects and starts the isolated lab. Test clients can only connect to a loopback listener in the lab namespace. No host paths are mounted in the containers. The lab records exact commands, outputs and exit codes in a new lab-* directory.

Check summary.json for build errors and version drift. A valid run requires 81 reference attempts, 144 primary measurements, 37 additional testssl.sh measurements and 36 qProbe calls. Nonzero process exit codes and unsuccessful TLS negotiations are recorded observations. Inspect any missing or ambiguous output separately. The SSLyze runs restrict checks to curves or groups, and sslscan excludes unrelated security checks. These choices preserve the TLS group question, while overall exit codes may differ from the original default scans.

The baseline directory contains only tabular observations from the original experiment. It is never passed to a scanner. The runner compares observations only after capture. No private keys are retained. GitHub artifacts expire, so validated results should be retained separately.
