# Post-quantum library

This directory holds the post-quantum signature schemes Falcon-512, Falcon-1024,
ML-DSA-44, ML-DSA-65 and ML-DSA-87, and the key exchange ML-KEM-512.

The code was taken from Tidecoin (https://github.com/tidecoin/tidecoin), commit
`aa8248c386`. Tidecoin derived the six scheme directories and the shared files
`fips202.c`, `fips202.h` and `compat.h` from PQClean, commit
`3730b32aa50ba9e712592c1476bdd048f5f6ed7e`. These files are the same in both projects.
`VERSIONS.toml`, `patches/` and `upstream/` were taken over unchanged: they record the
original PQClean files and each change that Tidecoin made to them, and they name
Tidecoin as the author of those changes.

`contrib/devtools/check_pq_vendor.py` rebuilds the scheme directories from the stored
original files and the recorded changes, and compares the result with this directory.
It needs no network.

## What differs from Tidecoin

- Falcon signatures are verified with the rules of Falcon only: the norm bound is
  34,034,726 for Falcon-512 and 70,265,242 for Falcon-1024, the signature has the
  compressed encoding, and it is used up to its last byte. The second, looser mode that
  Tidecoin keeps for its old coins is not here: `falcon512.c` has no legacy decoder,
  verifier or signer, and no function takes a `legacy_mode` argument.
- `pq::Sign` and `pq::Verify` take a message of any length.
- A stored secret key always starts with the prefix of its scheme.
- The functions of the wrapper files are named `bells_…`, and the library is
  `bells_quantum`.
- The C files are compiled with their own set of options (`pq_c_interface` in
  `CMakeLists.txt`), because the rest of the build compiles C only inside secp256k1.
- The key derivation of the wallet (`pqhd_kdf.*`, `pqhd_keygen.*`, `pqhd_params.h`) is
  Tidecoin's construction with other fixed inputs: the five labels that go into the
  hashes start with "Bells" instead of "Tidecoin", the coin type is 762 (Bells in
  SLIP-0044; 1 on test networks), and the purpose numbers are 10002 for addresses
  with one PQ key and 10003 for addresses with a PQ key and an elliptic-curve key. The same seed therefore gives other keys than
  in a Tidecoin wallet. The declarations of the key generation are in
  `pqhd_keygen.h`, not in `pq_api.h`, which the script interpreter includes.
- A public key of Bells' `CPubKey` is a secp256k1 key only. PQ keys have the classes
  of `pq_key.h`, and in descriptors they stand inside `qsh(...)`, which has a
  descriptor class of its own (`script/descriptor.cpp`, `doc/descriptors.md`).
  Tidecoin's key expression `pqhd(SEEDID)/...` is kept; `pqhdseed(SEED)/...` is new
  and is the form with the seed.
