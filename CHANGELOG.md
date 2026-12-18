# Bells Core changelog

## 4.0.0rc2 — second release candidate

For testing only. RC1 users should [upgrade to RC2](doc/release-notes.md)
before mainnet signaling begins.

- Lower the mainnet `quantum_bells` lock-in threshold from 9,576 to 9,072
  of 10,080 blocks (95% to 90%). The signaling schedule is unchanged.
- Fix a crash when selecting a post-quantum input in Coin Control.
- Show newly available post-quantum address types on the Receive page
  after unlock and preserve the selected type.
- Show rescan progress when opening or restoring a wallet in the GUI.
- Fix two GUI freezes during wallet loading, including one involving
  Close All Wallets.

## 4.0.0rc1 — first release candidate

For testing only. Read the [RC1 release notes](https://github.com/BellsChain/bellscoin/blob/v4.0.0rc1/doc/release-notes.md) for
upgrade instructions, wallet recovery limits and deployment details.

Changes since the 3.x series include

- New default RPC ports on all networks and a new regtest P2P port.
- Post-quantum and hybrid descriptor wallets, PSBT support and new wallet RPCs.
- A single `quantum_bells` deployment for witness version 2 and the new
  script operations, with a per-input hashing limit for post-quantum scripts.
- A hybrid key exchange for v2 connections between compatible nodes.
- A CMake build, the `bells` command launcher and improved GUI translations.
- An updated codebase derived from Bitcoin Core v32.1.
