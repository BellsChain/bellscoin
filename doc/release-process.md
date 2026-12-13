Release Process
====================

> The Guix build, signing and publication steps below use BellsChain repositories.
> Bells Core publishes releases on [GitHub](https://github.com/BellsChain/bellscoin/releases).
> The branch preparation notes retain upstream examples for reference.
> Bitcoin Core infrastructure and signet-specific steps do not apply to Bells.

## Branch updates

### Before every release candidate

* Update release candidate version in `CMakeLists.txt` (`CLIENT_VERSION_RC`).
* Update manpages (after rebuilding the binaries), see [gen-manpages.py](/contrib/devtools/README.md#gen-manpagespy).
* Update bells.conf and commit changes if they exist, see [gen-bells-conf.sh](/contrib/devtools/README.md#gen-bells-confsh).

### Before every major and minor release

* Update [bips.md](bips.md) to account for changes since the last release.
* Update version in `CMakeLists.txt` (don't forget to set `CLIENT_VERSION_RC` to `0`).
* Update manpages (see previous section)
* Write release notes (see "Write the release notes" below) in doc/release-notes.md. If necessary,
  archive the previous release notes as doc/release-notes/release-notes-${VERSION}.md.

### Before every major release

* On both the master branch and the new release branch:
  - update `CLIENT_VERSION_MAJOR` in [`CMakeLists.txt`](../CMakeLists.txt)
* On the new release branch in [`CMakeLists.txt`](../CMakeLists.txt)(see [this commit](https://github.com/bitcoin/bitcoin/commit/742f7dd)):
  - set `CLIENT_VERSION_MINOR` to `0`
  - set `CLIENT_VERSION_BUILD` to `0`
  - set `CLIENT_VERSION_IS_RELEASE` to `true`
* Check with the security team whether there is any security advisory to pre-announce.

#### Before branch-off

* Update translations see [translation_process.md](/doc/translation_process.md#before-a-release).
* Update hardcoded [seeds](/contrib/seeds/README.md), see [this pull request](https://github.com/bitcoin/bitcoin/pull/27488) for an example.
* Update embedded asmap data at `/src/node/data/ip_asn.dat`, see [asmap data documentation](./asmap-data.md).
* Update the following variables in [`src/kernel/chainparams.cpp`](/src/kernel/chainparams.cpp) for mainnet, testnet, and signet:
  - `m_assumed_blockchain_size` and `m_assumed_chain_state_size` with the current size plus some overhead (see
    [this](#how-to-calculate-assumed-blockchain-and-chain-state-size) for information on how to calculate them).
  - The following updates should be reviewed with `reindex-chainstate` and `assumevalid=0` to catch any defect
    that causes rejection of blocks in the past history.
  - `chainTxData` with statistics about the transaction count and rate. Use the output of the `getchaintxstats` RPC with an
    `nBlocks` of 4096 (28 days) and a `bestblockhash` of RPC `getbestblockhash`; see
    [this pull request](https://github.com/bitcoin/bitcoin/pull/28591) for an example. Reviewers can verify the results by running
    `getchaintxstats <window_block_count> <window_final_block_hash>` with the `window_block_count` and `window_final_block_hash` from your output.
  - `defaultAssumeValid` with the output of RPC `getblockhash` using the `height` of `window_final_block_height` above
    (and update the block height comment with that height), taking into account the following:
    - On mainnet, the selected value must not be orphaned, so it may be useful to set the height two blocks back from the tip.
    - Testnet should be set with a height some tens of thousands back from the tip, due to reorgs there.
  - `nMinimumChainWork` with the "chainwork" value of RPC `getblockheader` using the same height as that selected for the previous step.
  - `m_assumeutxo_data` array should be appended to with the values returned by calling `bells-cli -rpcclienttimeout=0 -named dumptxoutset utxo.dat rollback=<height or hash>`
    The same height considerations for `defaultAssumeValid` apply.
* Consider updating the headers synchronization tuning parameters to account for the chainparams updates.
  The optimal values change very slowly, so this isn't strictly necessary every release, but doing so doesn't hurt.
  - Update configuration variables in [`contrib/devtools/headerssync-params.py`](/contrib/devtools/headerssync-params.py):
    - Set `TIME` to the software's expected supported lifetime -- after this time, its ability to defend against a high bandwidth timewarp attacker will begin to degrade.
    - Set `MINCHAINWORK_HEADERS` to the height used for the `nMinimumChainWork` calculation above.
    - Check that the other variables still look reasonable.
  - Run the script. It works fine in CPython, but PyPy is much faster (seconds instead of minutes): `pypy3 contrib/devtools/headerssync-params.py`.
  - Paste the output defining the header `commitment_period` and `redownload_buffer_size` into the mainnet section of [`src/kernel/chainparams.cpp`](/src/kernel/chainparams.cpp).
- Clear the release notes and move them to the wiki (see "Write the release notes" below).
- Translations: run `cmake --build build --target translate` and bring the languages of the release up to date, see [translation_process.md](/doc/translation_process.md#before-a-release).

#### After branch-off (on the major release branch)

- Update the versions.
- Create the draft, named "*version* Release Notes Draft", as a [collaborative wiki](https://github.com/bitcoin-core/bitcoin-devwiki/wiki/_new).
- Clear the release notes: `cp doc/release-notes-empty-template.md doc/release-notes.md`
- Create a pinned meta-issue for testing the release candidate (see [this issue](https://github.com/bitcoin/bitcoin/issues/27621) for an example) and provide a link to it in the release announcements where useful.
- Prune inputs from the qa-assets repo (See [pruning
  inputs](https://github.com/bitcoin-core/qa-assets#pruning-inputs)).

#### Before final release

- Merge the release notes from [the wiki](https://github.com/bitcoin-core/bitcoin-devwiki/wiki/) into the branch.
- Ensure the "Needs release note" label is removed from all relevant pull
  requests and issues:
  https://github.com/bitcoin/bitcoin/issues?q=label%3A%22Needs+release+note%22

#### Tagging a release (candidate)

To tag the version (or release candidate) in git, use the `make-tag.py` script from [bitcoin-maintainer-tools](https://github.com/bitcoin-core/bitcoin-maintainer-tools). From the root of the repository run:

    ../bitcoin-maintainer-tools/make-tag.py v(new version, e.g. 25.0)

This will perform a few last-minute consistency checks in the build system files, and if they pass, create a signed tag.

## Building

### First time / New builders

Install Guix using one of the installation methods detailed in
[contrib/guix/INSTALL.md](/contrib/guix/INSTALL.md).

Check out the source code in the following directory hierarchy.

    cd /path/to/your/toplevel/build
    git clone https://github.com/BellsChain/bellscoin.git
    git clone https://github.com/BellsChain/guix.sigs.git
    git clone https://github.com/BellsChain/bellscoin-detached-sigs.git

Builders publish signed checksum manifests and public builder keys in
[BellsChain/guix.sigs](https://github.com/BellsChain/guix.sigs).
Platform signers publish public signatures and notarization tickets in
[BellsChain/bellscoin-detached-sigs](https://github.com/BellsChain/bellscoin-detached-sigs).
An unsigned build needs only the source checkout.

### Write the release notes

Prepare the release notes in `doc/release-notes.md` before tagging the source.
Identify the supported platforms and indicate which packages carry platform signatures.

### Setup and perform Guix builds

From the parent of the three repositories, set `VERSION` to the release
version without its leading `v`, `SIGNER` to your builder directory name
and `FINGERPRINT` to your OpenPGP signing key fingerprint. Verify the
signed source tag and compare its commit with the announced release commit.

```sh
export GUIX_SIGS_REPO="$PWD/guix.sigs"
export DETACHED_SIGS_REPO="$PWD/bellscoin-detached-sigs"
git -C bellscoin fetch origin tag "v${VERSION:?}"
git -C bellscoin verify-tag "v${VERSION}"
git -C bellscoin switch --detach "refs/tags/v${VERSION}"
git -C bellscoin rev-parse HEAD
git -C guix.sigs pull --ff-only
```

Run the Guix scripts from inside `bellscoin`. Use the same release target set
as the other builders. Run the Git commands below from the common parent.

### Create the macOS SDK tarball (first time, or when SDK version changes)

Create the macOS SDK tarball, see the [macdeploy
instructions](/contrib/macdeploy/README.md#sdk-extraction) for
details.

### Build and attest to build outputs

Follow the relevant Guix README.md sections:
- [Building](/contrib/guix/README.md#building)
- [Attesting to build outputs](/contrib/guix/README.md#attesting-to-build-outputs)

### Verify other builders' signatures to your own (optional)

- [Verifying build output attestations](/contrib/guix/README.md#verifying-build-output-attestations)

### Commit your non codesigned signature to guix.sigs

```sh
manifest="${VERSION:?}/${SIGNER:?}/noncodesigned.SHA256SUMS"
git -C guix.sigs add -- "$manifest" "$manifest.asc"
git -C guix.sigs commit -m "Add attestations by ${SIGNER} for ${VERSION} non-codesigned"
```

Then open a Pull Request to the [guix.sigs repository](https://github.com/BellsChain/guix.sigs).

## Codesigning

### macOS codesigner only: Create detached macOS signatures (assuming [signapple](https://github.com/achow101/signapple/) is installed and up to date with master branch)

For each selected macOS target, set `ARCH` to `x86_64` or `arm64`. In the corresponding `bellscoin/guix-build-${VERSION}/output/${ARCH}-apple-darwin` directory run

    tar xf bells-${VERSION}-${ARCH}-apple-darwin-codesigning.tar.gz
    ./detached-sig-create.sh /path/to/codesign.p12 /path/to/AuthKey_foo.p8 uuid
    Enter the keychain password and authorize the signature
    signature-osx-${ARCH}.tar.gz will be created

### Windows codesigner only: Create detached Windows signatures

In the `bellscoin/guix-build-${VERSION}/output/x86_64-w64-mingw32` directory, provide the public certificate as `win-codesign.cert` alongside the extracted script.

    tar xf bells-${VERSION}-win64-codesigning.tar.gz
    ./detached-sig-create.sh /path/to/codesign.key
    Enter the passphrase for the key when prompted
    signature-win.tar.gz will be created

### Publish the detached signatures

Review each returned archive against the matching unsigned signing bundle.
Preserve the paths under `osx/<host>/` and `win/`. Only include payloads for
this version and the signed hosts. Keep private keys, API credentials and
the unsigned binaries outside the signature repository.

Test the signatures against copies of the matching binaries. Commit the
reviewed public files in `bellscoin-detached-sigs`, record the source commit
and signed hosts, and sign the matching `v${VERSION}` tag. Publish the commit
and tag together. Earlier versions remain available by tag.

### Create the codesigned build outputs

Fetch and verify the matching tag in the detached repository before
assembling the final packages.

```sh
git -C bellscoin-detached-sigs fetch origin tag "v${VERSION:?}"
git -C bellscoin-detached-sigs verify-tag "v${VERSION}"
git -C bellscoin-detached-sigs switch --detach "refs/tags/v${VERSION}"
```

The source and signature tags have the same name in separate repositories.
Their commits differ. `guix-codesign` packages the committed signature tree.
Select only the hosts with matching payloads in `HOSTS` and follow the
[codesigning instructions](/contrib/guix/README.md#codesigning-build-outputs).
If you tested a pre-tag assembly, preserve it separately and rebuild the
signed outputs from the tagged checkout. Verify the resulting signatures
and checksums. Run `guix-attest` again to produce `all.SHA256SUMS` and its
OpenPGP signature.

### Verify other builders' signatures to your own (optional)

- [Verifying build output attestations](/contrib/guix/README.md#verifying-build-output-attestations)

### Commit your codesigned signature to guix.sigs (for the signed macOS/Windows binaries)

```sh
manifest="${VERSION:?}/${SIGNER:?}/all.SHA256SUMS"
git -C guix.sigs add -- "$manifest" "$manifest.asc"
git -C guix.sigs commit -m "Add attestations by ${SIGNER} for ${VERSION} codesigned"
```

Then open a Pull Request to the [guix.sigs repository](https://github.com/BellsChain/guix.sigs).

## Publish the release

Verify each builder's OpenPGP signature and compare the manifests for the
same source version and platform set. Use `all.SHA256SUMS` when platform
signatures were applied, otherwise use `noncodesigned.SHA256SUMS`. Report
the number of independent matching builds accurately.

Publish the agreed manifest as `SHA256SUMS` without modifying its contents.
Combine only signatures over those exact bytes into `SHA256SUMS.asc`.
Verify the signatures and each selected asset against the manifest before
publishing the packages, checksums and release notes on
[BellsChain/bellscoin releases](https://github.com/BellsChain/bellscoin/releases).
Identify which platform packages are signed.

### Additional information

#### <a name="how-to-calculate-assumed-blockchain-and-chain-state-size"></a>How to calculate `m_assumed_blockchain_size` and `m_assumed_chain_state_size`

Both variables are used as a guideline for how much space the user needs on their drive in total, not just strictly for the blockchain.
Note that all values should be taken from a **fully synced** node and have an overhead of 5-10% added on top of its base value.

To calculate `m_assumed_blockchain_size`, take the size in GiB of these directories:
- For `mainnet` -> the data directory, excluding the `/testnet`, `/signet`, and `/regtest` directories and any overly large files, e.g. a huge `debug.log`
- For `testnet` -> `/testnet`
- For `signet` -> `/signet`

To calculate `m_assumed_chain_state_size`, take the size in GiB of these directories:
- For `mainnet` -> `/chainstate`
- For `testnet` -> `/testnet/chainstate`
- For `signet` -> `/signet/chainstate`

Notes:
- When taking the size for `m_assumed_blockchain_size`, there's no need to exclude the `/chainstate` directory since it's a guideline value and an overhead will be added anyway.
- The expected overhead for growth may change over time. Consider whether the percentage needs to be changed in response; if so, update it here in this section.
