Bells Core 4.0.0rc2 release notes
=================================

**This second release candidate is for testing only.** Use a separate
data directory and test wallets. Keep the original 3.x data directory and
backups available.

Changes since RC1
-----------------

**If you run RC1, upgrade to RC2 before mainnet signaling begins.**
RC2 requires 9,072 of 10,080 blocks (90%) to signal for `quantum_bells`.
RC1 requires 9,576 (95%). A voting period with 9,072 to 9,575 signals
can therefore lock in the deployment on RC2 alone. RC1 could miss
activation and continue validating blocks without enforcing the new rules.
Signaling can start as early as December 25, 2026. The start time, timeout
and minimum activation height are unchanged.

- Coin Control no longer crashes when you select a post-quantum coin.
- The Receive page shows newly available post-quantum address types after
  you unlock a wallet and keeps your current selection.
- Open Wallet and Restore Wallet show rescan progress in the existing dialog.
- Two fixes prevent the GUI from freezing when a wallet loads while another
  wallet receives a transaction or while you use Close All Wallets.

Changes since 3.x
-----------------

Bells Core 4.0.0rc2 is built on Bitcoin Core v32.1. The 3.x series was built on
v28.0. It keeps the consensus rules of Bells (scrypt and merged-mining proof
of work, the Bells difficulty algorithms, subsidy and version rules) and adds
post-quantum signatures, a post-quantum key exchange for connections between
nodes, and the opcodes that the 3.1.1 release candidates announced.

What to test
------------

- Check synchronization and RPC connectivity with the new ports. If you
  operate a mining pool, check your merged-mining setup with a test node.
- Test wallet upgrades and restores with copies. Compare transaction history
  and address allocation as well as balances.
- On regtest, try receiving, signing and sending with both post-quantum
  address types, including PSBTs. Check the GUI's backup and restore messages.

Include the version, operating system, network and steps to reproduce in
[bug reports](https://github.com/BellsChain/bellscoin/issues). Follow the
[security policy](../SECURITY.md) for private reports.

The planned downloads cover Linux (x86-64 and ARM64), Windows (x86-64)
and macOS (Apple silicon). As in RC1, the plan is to sign the macOS
packages and distribute unsigned Windows binaries. Check the
[release page](https://github.com/BellsChain/bellscoin/releases) for
available files, signed checksums and the platform signing status of
each package. A signature on the checksum list and a platform signature
on an application are separate checks.

How to upgrade
==============

Back up each wallet. Shut down the running node and wait for it to exit
before copying any files or replacing the binaries.

From RC1
--------

Replace the RC1 binaries with RC2. Check that `bellsd --version` or
`bells-qt --version` reports `v4.0.0rc2`. Restart with the same test data
directory and settings. Run `bells-cli getdeploymentinfo` with the same
data directory and network options to check the deployment state.

From 3.x
--------

To test an upgrade, start RC2 with
`-datadir=<path-to-test-copy>` pointing to a separate copy of the 3.x data
directory. Keep the 3.x binaries available for comparison.

Version 4.0 can read blocks, coins, indexes, the mempool and descriptor
wallets from a 3.0 or 3.1 data directory. See the wallet changes below
before opening a wallet.

The RPC port has changed
------------------------

**Check the RPC settings of pools, miners, explorers and scripts.** Clients
that still use the 3.x defaults need the new port for their network. To
keep the old port, set `rpcport` in the corresponding network section of
`bells.conf` (for example, `rpcport=8332` under `[main]`). Check that
another node is not using that port.

Version 3 listened for RPC on the ports of Bitcoin Core, so the two nodes
could not run on one machine with their defaults, and `bells-cli` could reach
the wrong node. The following table compares the defaults.

| Network | P2P | RPC | RPC in version 3 |
|---|---|---|---|
| main | 19919 | 19918 | 8332 |
| testnet | 29919 | 29918 | 18332 |
| regtest | 39919 (was 18444) | 39918 | 18443 |

`bells-cli` uses the new default as well. The port for incoming Tor
connections is the P2P port plus one (19920, 29920, 39920). Version 3 used
8334, 18334 and 18445.

Wallets
-------

- A wallet of the old (non-descriptor) format is no longer loaded. Convert it
  with `migratewallet`, which keeps a backup of the old file. See
  [managing-wallets.md](managing-wallets.md).
- When a wallet of version 3 is loaded (or, if it is encrypted, unlocked for
  the first time), version 4.0 adds post-quantum keys to it. Before that it
  copies the wallet file into the wallet directory as
  `<name>_<time>.pre-quantum.bak`. **Make a new backup of the wallet after
  this: earlier backups do not contain the new keys.** The option
  `-walletquantumkeys=0` turns this off.
- Back up again when you add a signature scheme. After a restore, payments
  to addresses issued since the backup can be missing even when scanning
  has stopped. Follow the [post-quantum recovery procedure](managing-wallets.md#17-recovering-post-quantum-payments-after-a-restore)
  before issuing addresses or spending from that copy. A scan cannot
  reconstruct labels or unused addresses issued after the backup.

Going back to version 3
-----------------------

Version 3 cannot open a wallet that has post-quantum descriptors. Use
`restorewallet` with the `.pre-quantum.bak` copy in 3.x. That backup
lacks the new keys and any later wallet changes. Keep the 4.0 wallet and
its backups. Running version 3 on block and coin data already used by
version 4.0 remains untested.

Consensus
=========

The deployment `quantum_bells`
------------------------------

One deployment activates the new script rules. Its settings on the main
network:

| Setting | Value |
| --- | --- |
| Signaling bit | 3 |
| Start (median time past) | December 25, 2026, 00:00 UTC (`1798156800`) |
| Timeout (median time past) | December 25, 2028, 00:00 UTC (`1861315200`) |
| Threshold | 9,072 of 10,080 blocks (90%) |
| Minimum activation height | 1,421,280 |

Signaling can start as early as December 25, 2026.
A period in which the threshold is reached locks the deployment in. It
becomes active after the following period, and not below the minimum height.
`getdeploymentinfo` shows its state. The deployment `opcat` of the 3.1.1
release candidates (bit 2) does not exist in this version: its opcodes are
part of `quantum_bells`. On testnet the deployment reuses the settings of
the earlier opcode deployment. Check the state on the network you are testing.

The deployment enables:

- The post-quantum output type: witness version 2 with the SHA256 of a
  script. Scripts of this type check signatures of Falcon-512, Falcon-1024,
  ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys, against a signature hash made with
  SHA-512. Each signature operation in a post-quantum script counts as 8
  signature operations, including those that use elliptic-curve keys.
  `OP_SHA512`, `OP_CAT` and `OP_CHECKSIGFROMSTACK` are available in these
  scripts.
- The opcodes `OP_CAT`, `OP_CHECKTEMPLATEVERIFY`, `OP_INTERNALKEY`,
  `OP_CHECKSIGFROMSTACK` and `OP_CHECKSIGFROMSTACKVERIFY`.

Each post-quantum input has a hashing budget of 100 times the size in bytes
of its serialized witness, including the script. Each executed `OP_RIPEMD160`,
`OP_SHA1`, `OP_SHA256`, `OP_HASH160`, `OP_HASH256` or `OP_SHA512` uses 64 plus
the number of bytes in its input, counted once even for a two-step hash.
`OP_CHECKSIGFROMSTACK` uses 64 plus the message length only when it hashes
the message. An empty signature or a reserved key costs nothing. The script
fails if it exceeds the budget. This limits computation and does not affect fees.

Until the deployment is active, the outputs and opcodes above have their
former meaning. A transaction that uses one of the opcodes or spends an
output of the post-quantum type is then not standard: this version does not
relay or mine it. The wallet does not pay to a post-quantum address before
the activation either.

Merged mining
-------------

The rules for merge-mined blocks are those of version 3. The RPCs
`createauxblock`, `submitauxblock` and `getauxblock` are unchanged.

P2P and network
===============

- Two nodes of this version derive the keys of a v2 transport connection from
  an ML-KEM-512 key exchange as well as from the elliptic-curve one. The
  option is `-pqtransport` (default: on); `getpeerinfo` shows the result in
  `pq_key_exchange`. See [pq-transport.md](pq-transport.md).
- Bells has no signet. `-signet` is refused.

Wallet
======

- New address types `quantum` (one post-quantum key) and `quantum-hybrid` (an
  elliptic-curve key and a post-quantum key; both must sign):
  `getnewaddress "" quantum`. A new wallet has descriptors for both from the
  start. The descriptor function is `qsh(...)`, with keys of a seed written as
  `pqhd(...)`; see [descriptors.md](descriptors.md#post-quantum-outputs).
- The signature scheme of an address type is ML-DSA-44 unless another is
  chosen: `setquantumscheme`, or the scheme as third argument of
  `getnewaddress`. `createwalletdescriptor "quantum"` and
  `createwalletdescriptor "quantum-hybrid"` make the descriptors in a wallet
  that did not get them by itself.
- `analyzepsbt` estimates missing post-quantum signatures using the wallet's
  size limits. Set [`use_max_pq_sig=true`](psbt.md#analyzing-a-post-quantum-spend)
  to allow for longer signatures from an external signer.
- Work with Falcon keys is slow where keys are derived from the seed: the
  check of the stored keys of a Falcon-512 wallet against its seed can take
  tens of seconds.

Programs, files and build
=========================

- The build system is CMake. See the `build-*.md` documents.
- A command `bells` starts the other programs: `bells node`, `bells gui`,
  `bells rpc`. The programs `bellsd`, `bells-qt`, `bells-cli`, `bells-tx`,
  `bells-util` and `bells-wallet` keep their names.
- The Windows installer registers the `bells:` URI scheme under the registry
  key `bells`. Version 3 registered it under the key `bitcoin`; the
  uninstaller of 4.0 does not remove that key.
- The kernel library (experimental, not built by default) is `libbellskernel`,
  with the header `bellskernel.h` and the pkg-config file `libbellskernel.pc`.
  Its functions and types have the prefix `belk_` and its macros the prefix
  `BELLSKERNEL_` (upstream: `btck_`, `BITCOINKERNEL_`), so that one program
  can use it together with the kernel library of Bitcoin Core. A block
  header carries its auxpow through the interface:
  `belk_block_header_create` takes a header with its auxpow, and
  `belk_block_header_has_auxpow`,
  `belk_block_header_get_auxpow_parent_header`,
  `belk_block_header_to_bytes_with_auxpow` and `belk_block_header_read` are
  new.
- On x86_64 the proof-of-work hash (scrypt) is computed with SSE2
  instructions. The log names the implementation at startup: `Using the
  'sse2' scrypt implementation`. The build option `-DENABLE_SSE2=OFF` selects
  the portable code, which other processors use.
- The icon files of the GUI are `src/qt/res/icons/bells*`. The Windows icons
  of the test networks showed the Bitcoin logo; they show the Bells image.
- GUI: the standard buttons that Qt draws itself (Yes, No, Cancel, OK), its
  file dialog and the right-click menu of text fields are now translated
  too. Before, they were English in every language. This concerns only
  these texts of Qt. Bells Core maintains separate catalogs for its own
  messages. The Qt project has translated its texts into
  fewer languages, and not every text in each: they appear translated in
  German, French, Spanish, Russian, Japanese, Korean, Chinese and about
  twenty more, and stay English in the others. The translations are built
  into the program (about 2 MB).
- Missing translations now use English singular and plural forms after
  regional and base-language lookup. Several wallet errors displayed extra
  digits next to version numbers or other values. These have been corrected.
  Serbian, Kazakh and Uzbek script variants now use their selected scripts.
  Some payment and signing messages are awaiting review.
- `contrib/verify-binaries` is removed. It verified downloads of Bitcoin Core.

Changes inherited from Bitcoin Core
===================================

Everything that changed in Bitcoin Core between v28.0 and v32.1 and is not
specific to the Bitcoin chain is part of this release: RPCs, options, policy
defaults, the mempool, the wallet, the GUI and the build. The release notes
of those versions are in [release-notes/bitcoin](release-notes/bitcoin), and
those of v32.1 at
<https://github.com/bitcoin/bitcoin/blob/v32.1/doc/release-notes.md>.
The notes of Bells Core 3.1.0 are in
[release-notes/release-notes-3.1.0.md](release-notes/release-notes-3.1.0.md).
