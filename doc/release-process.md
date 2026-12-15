Release Process
===============

Prepare each Bells Core candidate and final release on its release branch
(`4.0` for the 4.0 series). Record the starting commit and review the outgoing
changes. Use the same version throughout the build, documentation and packages.
The examples below use `4.0.0rc1` for illustration.

## Branch updates

### Before a major release

* Review [seeds](/contrib/seeds/README.md), [ASMap data](asmap-data.md),
  [implemented proposals](bips.md) and any planned network rule changes.
  Review activation and compatibility separately from the version change.
* Review the mainnet and testnet estimates in
  [chainparams.cpp](/src/kernel/chainparams.cpp). Check the
  [storage estimates](#how-to-calculate-assumed-blockchain-and-chain-state-size)
  against synced nodes.
* For updates to `chainTxData`, record the network, window and final block
  hash so reviewers can repeat `getchaintxstats <window_block_count> <window_final_block_hash>`.
  Choose a stable height on each chain and check `defaultAssumeValid` against
  `getblockhash` and `nMinimumChainWork` against the corresponding
  `getblockheader` chainwork. Verify historical validation with
  `-reindex-chainstate -assumevalid=0`. Independently reproduce any new
  `m_assumeutxo_data` entry with `dumptxoutset` at the agreed height.
* Consider updating the headers synchronization tuning parameters to account for the chainparams updates.
  The optimal values change very slowly, so this isn't strictly necessary every release, but doing so doesn't hurt.
  - Update configuration variables in [`contrib/devtools/headerssync-params.py`](/contrib/devtools/headerssync-params.py):
    - Set `TIME` to the software's expected supported lifetime -- after this time, its ability to defend against a high bandwidth timewarp attacker will begin to degrade.
    - Set `MINCHAINWORK_HEADERS` to the height used for the `nMinimumChainWork` calculation above.
    - Check that the other variables still look reasonable.
  - Run the script. It works fine in CPython, but PyPy is much faster (seconds instead of minutes): `pypy3 contrib/devtools/headerssync-params.py`.
  - Paste the output defining the header `commitment_period` and `redownload_buffer_size` into the mainnet section of [`src/kernel/chainparams.cpp`](/src/kernel/chainparams.cpp).

### Before every release candidate and final release

1. Set `CLIENT_VERSION_MAJOR`, `CLIENT_VERSION_MINOR` and `CLIENT_VERSION_BUILD`
   in [CMakeLists.txt](/CMakeLists.txt). Check the copyright year.
   Use the following convention for release builds.

   | Build | `CLIENT_VERSION_RC` | `CLIENT_VERSION_IS_RELEASE` | Example Git tag |
   | --- | --- | --- | --- |
   | Development | 0 | `"false"` | none |
   | Candidate | 1, 2, … | `"true"` | `v4.0.0rc1` |
   | Final | 0 | `"true"` | `v4.0.0` |

   CMake appends `rcN` directly. A tagged build can take its version from Git,
   so the tag must match the CMake string with a leading `v`. The release
   flag suppresses the generic development warning even for candidates.
   Clearly mark candidates **for testing only**.

2. Update the [README](/README.md), [release notes](release-notes.md),
   [support and reporting guidance](/SECURITY.md) and affected installation
   guides. Describe upgrades from the previous stable series, [wallet backup
   and recovery](managing-wallets.md), port and activation changes, known
   limitations, testing priorities, target platforms and planned signing.
   For later candidates also summarize changes since the previous one.
   Archive previous release notes when replacing them. Coordinate any
   security advisories before publishing.
3. Follow the [local translation process](translation_process.md#before-a-release).
   Review extraction changes, catalog validation, coverage and pending drafts.
4. Use a fresh build directory with release features, wallet, GUI, tests,
   all seven programs and `INSTALL_MAN=ON`. Record compiler, dependencies,
   build options and warnings. Check the generated `bitcoin-build-config.h`
   against the intended version. From the repository root, an example
   [Unix build](build-unix.md) with the default tools is

   ```bash
   export VERSION=4.0.0rc1
   export BUILDDIR="$PWD/build-release"
   cmake -S . -B "$BUILDDIR" -DCMAKE_BUILD_TYPE=Release -DBUILD_GUI=ON \
       -DENABLE_WALLET=ON -DBUILD_TESTS=ON -DBUILD_GUI_TESTS=ON -DINSTALL_MAN=ON
   cmake --build "$BUILDDIR" --parallel
   ```

5. [Stage and compare the manuals and example configuration](/contrib/devtools/README.md#gen-manpagespy)
   twice with that build. Require the exact version from `bells`, `bellsd`,
   `bells-cli`, `bells-qt`, `bells-tx`, `bells-util` and `bells-wallet`.
   Check the options, dates, rendering and differences against the tree.
   Copy only reviewed changes to `doc/man/` and `share/examples/bells.conf`.
   Check the installed files as described in the same guide.
6. Inspect Windows file and installer display versions and the macOS
   human-readable version for the full suffix. Keep numeric version fields
   numeric. Check the packaged applications again after building.
7. Review and commit the source and documentation. Rebuild and repeat the
   generation checks on the clean commit. Run the tests from this build.

   ```bash
   ctest --test-dir "$BUILDDIR" --output-on-failure
   python3 "$BUILDDIR/test/functional/test_runner.py"
   python3 contrib/devtools/test_release_docs.py
   python3 contrib/devtools/check_pq_vendor.py
   ```

   Confirm wallet and Qt tests ran. Review skipped tests, lint, sanitizers,
   fuzzing, upgrade and recovery tests, GUI and external signer checks,
   network synchronization, activation tests and script validation timings.
   Record any unresolved issues and the release decision.
8. Check the release branch CI run for the **exact commit** to be tagged,
   including any late fixes. Review all jobs and rerun affected checks
   after changes. Repeat this procedure for the final release with RC zero.

### Tagging a release (candidate)

After approval, set `RELEASE_COMMIT` to the full reviewed commit ID from CI
and `VERSION` to the version without `v`. From a clean source checkout,
create and verify a signed tag. Stop if the tag already exists.

```bash
set -eu
tag="v${VERSION:?}"
test -z "$(git status --porcelain)"
test "$(git rev-parse HEAD)" = "${RELEASE_COMMIT:?}"
git tag -s "$tag" "$RELEASE_COMMIT" -m "Bells Core $VERSION"
git verify-tag "$tag"
test "$(git rev-parse "refs/tags/$tag^{commit}")" = "$RELEASE_COMMIT"
```

When publishing the tag, push just that reference with
`git push origin "refs/tags/$tag"`. Check the peeled commit on the remote
with `git ls-remote origin "refs/tags/$tag^{}"`. Verify version output from
the tagged checkout and source archive. Preserve published tags and build
new candidates under distinct versions.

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
Identify which platform packages are signed. Review the asset list and links
in a draft. For a candidate, mark it as a prerelease and disable “latest”.
After publication, verify the release status, downloads, hashes and signatures.

### Additional information

#### <a name="how-to-calculate-assumed-blockchain-and-chain-state-size"></a>How to calculate `m_assumed_blockchain_size` and `m_assumed_chain_state_size`

Both variables are used as a guideline for how much space the user needs on their drive in total, not just strictly for the blockchain.
Note that all values should be taken from a **fully synced** node and have an overhead of 5-10% added on top of its base value.

To calculate `m_assumed_blockchain_size`, take the size in GiB of these directories:
- For `mainnet` -> the data directory, excluding the `/testnet` and `/regtest` directories and any overly large files, e.g. a huge `debug.log`
- For `testnet` -> `/testnet`

To calculate `m_assumed_chain_state_size`, take the size in GiB of these directories:
- For `mainnet` -> `/chainstate`
- For `testnet` -> `/testnet/chainstate`

Notes:
- When taking the size for `m_assumed_blockchain_size`, there's no need to exclude the `/chainstate` directory since it's a guideline value and an overhead will be added anyway.
- The expected overhead for growth may change over time. Consider whether the percentage needs to be changed in response; if so, update it here in this section.
