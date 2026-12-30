#!/bin/bash
R=/home/claude/lab/resolute
printf "%-22s" "server/group"; for g in X25519 P-256 X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 MLKEM768 MLKEM1024; do printf "%-20s" $g; done; echo
for s in "9441 classical" "9442 hybrid+classical" "9443 defaults" "9444 hybrid-only" "9445 P256-hybrid" "9446 P384-hybrid" "9447 pure-MLKEM1024"; do set -- $s
 printf "%-22s" "$2"
 for g in X25519 P-256 X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 MLKEM768 MLKEM1024; do
  o=$(chroot $R timeout 8 openssl s_client -connect 127.0.0.1:$1 -tls1_3 -groups $g -CAfile /opt/pqlab/ca.pem </dev/null 2>&1)
  if echo "$o" | grep -q "Verify return code: 0" && echo "$o" | grep -q -E "New, TLSv1.3"; then r=yes; else r=-; fi
  printf "%-20s" $r
 done; echo
done
