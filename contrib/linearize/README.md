# Linearize
Construct a linear, no-fork, best version of the Bells blockchain.

## Step 1: Download hash list

    $ ./linearize-hashes.py linearize.cfg > hashlist.txt

Required configuration file settings for linearize-hashes:
* RPC: `datadir` (Required if `rpcuser` and `rpcpassword` are not specified)
* RPC: `rpcuser`, `rpcpassword` (Required if `datadir` is not specified)

Optional config file setting for linearize-hashes:
* RPC: `host`  (Default: `127.0.0.1`)
* RPC: `port`  (Default: `19918`)
* Blockchain: `min_height`, `max_height`
* `rev_hash_bytes`: If true, the written block hash list will be
byte-reversed. (In other words, the hash returned by getblockhash will have its
bytes reversed.) False by default. Intended for generation of
standalone hash lists but safe to use with linearize-data.py, which will output
the same data no matter which byte format is chosen.

The `linearize-hashes` script requires a connection, local or remote, to a
JSON-RPC server. Running `bellsd` or `bells-qt -server` will be sufficient.

## Step 2: Copy local block data

    $ ./linearize-data.py linearize.cfg

`genesis` and `netmagic` default to Bells mainnet. Testnet shares the mainnet
genesis block but needs `netmagic=c3c3c3c3`. For regtest, set both values.
See [example-linearize.cfg](example-linearize.cfg) for the network settings.

Use a fresh destination. A missing genesis hash, a short block read or a
missing input file causes a nonzero exit. Discard partial output after a
failed run. The script copies records without validating consensus rules.

Required configuration file settings:
* `output_file`: The file that will contain the final blockchain.
      or
* `output`: Directory for numbered `blkNNNNN.dat` files. Takes precedence
over `output_file`.

Optional config file setting for linearize-data:
* `debug_output`: Some printouts may not always be desired. If true, such output
will be printed.
* `file_timestamp`: Set each file's access time to the current time and
its modification time to the highest block timestamp in that file.
* `genesis`: The hash of the genesis block in the blockchain.
* `input`: bellsd blocks/ directory containing blkNNNNN.dat
* `hashlist`: text file containing list of block hashes created by
linearize-hashes.py.
* `max_out_sz`: Target file size in bytes for directory output. An individual
block that exceeds the limit gets its own file. The default is 1,000,000,000.
* `netmagic`: Network magic number.
* `out_of_order_cache_sz`: If out-of-order blocks are being read, the block can
be written to a cache so that the blockchain doesn't have to be sought again.
This option specifies the cache size. (Default: `100*1000*1000 bytes`)
* `rev_hash_bytes`: If true, the block hash list written by linearize-hashes.py
will be byte-reversed when read by linearize-data.py. See the linearize-hashes
entry for more information.
* `split_timestamp`: Start a new file when a later month is first seen.
This requires directory output. A single `output_file` cannot be split.

Run the offline regression tests from this directory with
`python3 test_linearize.py`.
