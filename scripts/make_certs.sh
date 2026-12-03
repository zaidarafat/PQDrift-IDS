#!/bin/bash
# Regenerate the test PKI of Table 1 (keys are not distributed). Run from the repository root.
set -e
export LD_LIBRARY_PATH=/opt/ossl35/lib; O=/opt/ossl35/bin/openssl
mkdir -p certs && cd certs
gen() { case $1 in
  ec) $O genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $2;;
  rsa2048) $O genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out $2;;
  rsa3072) $O genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out $2;;
  mldsa44) $O genpkey -algorithm ML-DSA-44 -out $2;;
  mldsa65) $O genpkey -algorithm ML-DSA-65 -out $2;;
  mldsa87) $O genpkey -algorithm ML-DSA-87 -out $2;;
  slhdsa128s) $O genpkey -algorithm SLH-DSA-SHA2-128s -out $2;; esac; }
for a in ec rsa2048 rsa3072 mldsa44 mldsa65 mldsa87 slhdsa128s; do
  gen $a ca_$a.key; gen $a srv_$a.key
  $O req -x509 -new -key ca_$a.key -subj "/CN=Test CA $a" -days 3650 -out ca_$a.crt
  $O req -new -key srv_$a.key -subj "/CN=srv.test" -out srv_$a.csr
  $O x509 -req -in srv_$a.csr -CA ca_$a.crt -CAkey ca_$a.key -CAcreateserial -days 3650 \
     -out srv_$a.crt -extfile <(echo "subjectAltName=DNS:srv.test")
done
# C9: ML-DSA-44 leaf issued by the SLH-DSA-SHA2-128s CA
cp srv_mldsa44.key srv_mldsa44slh.key
$O req -new -key srv_mldsa44slh.key -subj "/CN=srv.test" -out srv_mldsa44slh.csr
$O x509 -req -in srv_mldsa44slh.csr -CA ca_slhdsa128s.crt -CAkey ca_slhdsa128s.key -CAcreateserial \
   -days 3650 -out srv_mldsa44slh.crt -extfile <(echo "subjectAltName=DNS:srv.test")
cp ca_slhdsa128s.crt ca_mldsa44slh.crt
