Bells Core
==========

Setup
---------------------
Bells Core is the original Bells client and it builds the backbone of the network. It downloads and, by default, stores the entire history of Bells transactions, which requires a few hundred gigabytes of disk space. Depending on the speed of your computer and network connection, the synchronization process can take anywhere from a few hours to a day or more.

To download Bells Core, go to the releases of the project on GitHub.

Running
---------------------
The following are some helpful notes on how to run Bells Core on your native platform.

### Unix

Unpack the files into a directory and run:

- `bin/bells-qt` (GUI) or
- `bin/bellsd` (headless)
- `bin/bells` (wrapper command)

The `bells` command supports subcommands like `bells gui`, `bells node`, and `bells rpc` exposing different functionality. Subcommands can be listed with `bells help`.

### Windows

Unpack the files into a directory, and then run bells-qt.exe.

### macOS

Drag Bells Core to your applications folder, and then run Bells Core.

### Need Help?

* Ask for help in the [Bellscoin group](https://groups.google.com/g/bellscoin).

Building
---------------------
The following are developer notes on how to build Bells Core on your native platform. They are not complete guides, but include notes on the necessary libraries, compile flags, etc.

- [Dependencies](dependencies.md)
- [macOS Build Notes](build-osx.md)
- [Unix Build Notes](build-unix.md)
- [Windows Build Notes](build-windows-msvc.md)
- [FreeBSD Build Notes](build-freebsd.md)
- [OpenBSD Build Notes](build-openbsd.md)
- [NetBSD Build Notes](build-netbsd.md)

Development
---------------------
The Bells repo's [root README](/README.md) contains relevant information on the development process and automated testing.

- [Developer Notes](developer-notes.md)
- [Productivity Notes](productivity.md)
- [Release Process](release-process.md)
- [Source Code Documentation of Bitcoin Core, from which Bells Core is derived (External Link)](https://doxygen.bitcoincore.org/)
- [Translation Process](translation_process.md)
- [Translation Strings Policy](translation_strings_policy.md)
- [JSON-RPC Interface](JSON-RPC-interface.md)
- [Unauthenticated REST Interface](REST-interface.md)
- [BIPS](bips.md)
- [Dnsseed Policy](dnsseed-policy.md)
- [Benchmarking](benchmarking.md)
- [Internal Design Docs](design/)

### Resources
* Report problems and discuss development in the [issue tracker](https://github.com/BellsChain/bellscoin/issues) of the project.

### Miscellaneous
- [Assets Attribution](assets-attribution.md)
- [bells.conf Configuration File](bells-conf.md)
- [CJDNS Support](cjdns.md)
- [Files](files.md)
- [Fuzz-testing](fuzzing.md)
- [I2P Support](i2p.md)
- [Init Scripts (systemd/upstart/openrc)](init.md)
- [Managing Wallets](managing-wallets.md)
- [Multisig Tutorial](multisig-tutorial.md)
- [Offline Signing Tutorial](offline-signing-tutorial.md)
- [P2P bad ports definition and list](p2p-bad-ports.md)
- [PSBT support](psbt.md)
- [Reduce Memory](reduce-memory.md)
- [Reduce Traffic](reduce-traffic.md)
- [Tor Support](tor.md)
- [Transaction Relay Policy](policy/README.md)
- [ZMQ](zmq.md)

License
---------------------
Distributed under the [MIT software license](/COPYING).
