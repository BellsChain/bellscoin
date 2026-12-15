# Bells Core changelog

## 4.0.0rc1 — first release candidate

For testing only. Read the [release notes](doc/release-notes.md) for
upgrade instructions, wallet recovery limits and deployment details.

Changes since the 3.x series include

- New default RPC ports on all networks and a new regtest P2P port.
- Post-quantum and hybrid descriptor wallets, PSBT support and new wallet RPCs.
- A single `quantum_bells` deployment for witness version 2 and the new
  script operations, with a per-input hashing limit for post-quantum scripts.
- A hybrid key exchange for v2 connections between compatible nodes.
- A CMake build, the `bells` command launcher and improved GUI translations.
- An updated codebase derived from Bitcoin Core v32.1.
