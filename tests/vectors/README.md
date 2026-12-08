# Known-answer vectors

`ml-kem-keygen.json` and `ml-kem-encap-decap.json` are the "internal projection" files of NIST's ACVP server for
FIPS 203, unmodified, from https://github.com/usnistgov/ACVP-Server at commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc` (directories `gen-val/json-files/ML-KEM-keyGen-FIPS203` and
`ML-KEM-encapDecap-FIPS203`).

```text
1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713  ml-kem-keygen.json
42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055  ml-kem-encap-decap.json
```

`tests/known_answers.rs` runs the ML-KEM-768 groups.
