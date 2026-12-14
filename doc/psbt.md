# PSBT Howto for Bells Core

Since Bitcoin Core 0.17, an RPC interface exists for Partially Signed Bitcoin
Transactions (PSBTs, as specified in
[BIP 174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki)).

This document describes the overall workflow for producing signed transactions
through the use of PSBT, and the specific RPC commands used in typical
scenarios.

## PSBT in general

PSBT is an interchange format for Bells transactions that are not fully signed
yet, together with relevant metadata to help entities work towards signing it.
It is intended to simplify workflows where multiple parties need to cooperate to
produce a transaction. Examples include hardware wallets, multisig setups, and
[CoinJoin](https://bitcointalk.org/?topic=279249) transactions.

### Overall workflow

Overall, the construction of a fully signed Bells transaction goes through the
following steps:

- A **Creator** proposes a particular transaction to be created. They construct
  a PSBT that contains certain inputs and outputs, but no additional metadata.
- For each input, an **Updater** adds information about the UTXOs being spent by
  the transaction to the PSBT. They also add information about the scripts and
  public keys involved in each of the inputs (and possibly outputs) of the PSBT.
- **Signers** inspect the transaction and its metadata to decide whether they
  agree with the transaction. They can use amount information from the UTXOs
  to assess the values and fees involved. If they agree, they produce a
  partial signature for the inputs for which they have relevant key(s).
- A **Finalizer** is run for each input to convert the partial signatures and
  possibly script information into a final `scriptSig` and/or `scriptWitness`.
- An **Extractor** produces a valid Bells transaction (in network format)
  from a PSBT for which all inputs are finalized.

Generally, each of the above (excluding Creator and Extractor) will simply
add more and more data to a particular PSBT, until all inputs are fully signed.
In a naive workflow, they all have to operate sequentially, passing the PSBT
from one to the next, until the Extractor can convert it to a real transaction.
In order to permit parallel operation, **Combiners** can be employed which merge
metadata from different PSBTs for the same unsigned transaction.

The names above in bold are the names of the roles defined in BIP174. They're
useful in understanding the underlying steps, but in practice, software and
hardware implementations will typically implement multiple roles simultaneously.

## PSBT in Bells Core

### RPCs

- **`converttopsbt` (Creator)** is a utility RPC that converts an
  unsigned raw transaction to PSBT format. It ignores existing signatures.
- **`createpsbt` (Creator)** is a utility RPC that takes a list of inputs and
  outputs and converts them to a PSBT with no additional information. It is
  equivalent to calling `createrawtransaction` followed by `converttopsbt`.
- **`walletcreatefundedpsbt` (Creator, Updater)** is a wallet RPC that creates a
  PSBT with the specified inputs and outputs, adds additional inputs and change
  to it to balance it out, and adds relevant metadata. In particular, for inputs
  that the wallet knows about (counting towards its normal or watch-only
  balance), UTXO information will be added. For outputs and inputs with UTXO
  information present, key and script information will be added which the wallet
  knows about. It is equivalent to running `createrawtransaction`, followed by
  `fundrawtransaction`, and `converttopsbt`.
- **`walletprocesspsbt` (Updater, Signer, Finalizer)** is a wallet RPC that takes as
  input a PSBT, adds UTXO, key, and script data to inputs and outputs that miss
  it, and optionally signs inputs. Where possible it also finalizes the partial
  signatures.
- **`descriptorprocesspsbt` (Updater, Signer, Finalizer)** is a node RPC that takes
  as input a PSBT and a list of descriptors. It updates SegWit inputs with
  information available from the UTXO set and the mempool and signs the inputs using
  the provided descriptors. Where possible it also finalizes the partial signatures.
- **`utxoupdatepsbt` (Updater)** is a node RPC that takes a PSBT and updates it
  to include information available from the UTXO set (works only for SegWit
  inputs).
- **`finalizepsbt` (Finalizer, Extractor)** is a utility RPC that finalizes any
  partial signatures, and if all inputs are finalized, converts the result to a
  fully signed transaction which can be broadcast with `sendrawtransaction`.
- **`combinepsbt` (Combiner)** is a utility RPC that implements a Combiner. It
  can be used at any point in the workflow to merge information added to
  different versions of the same PSBT. In particular it is useful to combine the
  output of multiple Updaters or Signers.
- **`joinpsbts`** (Creator) is a utility RPC that joins multiple PSBTs together,
  concatenating the inputs and outputs. This can be used to construct CoinJoin
  transactions.
- **`decodepsbt`** is a diagnostic utility RPC which will show all information in
  a PSBT in human-readable form, as well as compute its eventual fee if known.
- **`analyzepsbt`** is a utility RPC that examines a PSBT and reports the
  current status of its inputs, the next step in the workflow if known, and if
  possible, computes the fee of the resulting transaction and estimates the
  final weight and feerate.


### Workflows

#### Multisig with multiple Bells Core instances

For a quick start see [Basic M-of-N multisig example using descriptor wallets and PSBTs](./descriptors.md#basic-multisig-example).

#### Post-quantum scripts with several signers

An input that spends a post-quantum output (`qsh(...)` descriptors) can be
signed by several signers, one after the other or side by side, as any
multisig: `walletprocesspsbt` or `descriptorprocesspsbt` for each signer,
`combinepsbt` for copies signed separately, `finalizepsbt` at the end.

Each signer adds the signature of its key as a proprietary input record
(type `0xFC`): identifier `bells`, subtype `1`, key data the key as it stands
in the script (a post-quantum key with its scheme prefix, a 33-byte ECDSA key
or a 32-byte Schnorr key), value the signature with its hash type byte.
`decodepsbt` shows these records as `quantum_signatures`. The finalizer builds
the witness from them and removes them. All signers of an input use the same
hash type.

Where the keys of such a script come from is written with the derivation
paths (`bip32derivs`, on by default), in inputs and in outputs, by
`walletcreatefundedpsbt` and `walletprocesspsbt` for the keys of the wallet
and by `utxoupdatepsbt` and `descriptorprocesspsbt` for the keys of the
descriptors they are given:

- A post-quantum key: a proprietary record, identifier `bells`, subtype `2`,
  key data the key with its scheme prefix, value the id of the seed (32
  bytes), the number of steps (6) and the steps as 32-bit little-endian
  numbers, each with the hardened bit. `decodepsbt` shows these records as
  `quantum_origins`. Outside of a wallet only a descriptor with the seed
  (`pqhdseed(...)`) gives them: the id of a seed alone derives no key.
- An ECDSA key: the BIP 32 derivation record (`bip32_derivs`).
- A Schnorr key: the BIP 32 derivation record of 32-byte keys
  (`taproot_bip32_derivs`), with an empty list of leaf hashes.

Nothing takes the origin of a post-quantum key from a PSBT. A PSBT whose
record says something else about a key than the wallet or the descriptors do
is refused. `combinepsbt` does not combine PSBTs in which one key has two
origins, or in which an origin record is not valid, and says which of the two
it is. The records of post-quantum and ECDSA keys leave an input when it
becomes final.

#### Analyzing a post-quantum spend

`analyzepsbt` uses each input's recorded signature hash type when it checks
what is missing. A signer still needs to request a non-default hash type
explicitly. Once enough signatures are present, the next role is
`finalizer`. After the final witness has been verified, it is `extractor`.

By default, `analyzepsbt` estimates missing signatures using the Bells
wallet's signing limits. If an external signer may produce longer Falcon
or ECDSA signatures in a post-quantum script, request the larger estimate
with `use_max_pq_sig=true`. For example, to compare both estimates, put
the base64 packet in the shell variable `PSBT` and run

```sh
bells-cli analyzepsbt "$PSBT"
bells-cli -named analyzepsbt psbt="$PSBT" use_max_pq_sig=true
```

The option changes only the size and fee-rate estimates. The fee stays
the same. Both modes use the actual witness once an input can be finalized.

For `qsh(multi(...))`, both modes allow for the largest signatures that
can meet the threshold. For example, an unsigned 2-of-3 input with
Falcon-512, ML-DSA-44 and ML-DSA-87 keys allows for both ML-DSA signatures
regardless of key order. A pair that includes Falcon can take less space
and pay a higher fee rate for the same fee.
