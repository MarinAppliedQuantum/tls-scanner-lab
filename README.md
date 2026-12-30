# TLS scanner lab

Private comparison of TLS 1.3 group reporting, based on the 30 December 2026 experiment.

The test service has nine fixed nginx configurations. The server and all clients share an isolated loopback interface. No remote targets, published ports, live certificates, or production endpoints are involved.

The original 144 scanner observations and 37 testssl.sh variations are compared with fresh measurements. Separate checks cover two qProbe builds and their CycloneDX output.

The article and editorial materials stay outside this repository.
