<h1 align="center">
Bells Core [BEL]
</h1>

<div align="center">

[![BellsBadge](https://img.shields.io/badge/Bells-Coin-blue)](https://bellscoin.com)
[![MuchWow](https://img.shields.io/badge/OG-Coin-yellow.svg)](https://bellscoin.com)

</div>

## Bells Core 4.0.0rc2

**Second release candidate for testing only.** Use a separate data directory
and test wallets. Keep your production node on a stable release.

**RC1 users should upgrade before mainnet signaling begins.** RC2 lowers
the `quantum_bells` lock-in threshold from 95% to 90%. Signaling can start
as early as December 25, 2026.

Read the [release notes](doc/release-notes.md) before testing an upgrade
from 3.x. They cover the new RPC ports, wallet backups and activation of
post-quantum scripts. See the [changelog](CHANGELOG.md) for highlights.

## What is Bells?
Bells is a joke cryptocurrency referencing the "Bells" currency in Animal Crossing. Created by Billy Markus in 2013 right before Dogecoin and revived in 2023, it's Dogecoin's older brother. The shared "Nintondo" mention - a playful nod to Nintendo - in both genesis blocks underscores their sibling connection.

[Visit blockchain explorer](https://nintondo.io/bells/mainnet/explorer)

## Development and contributions
Developers work in their own trees, then submit pull requests when they think their feature or bug fix is ready.

## Usage 💻
To start your journey with Bells Core, see the [installation guide](INSTALL.md).

Use `bells-cli help` to list the RPCs available on your node and
`bells-cli help <command>` for the arguments and examples for one command.

## Frequently Asked Questions

### How many Bells can exist?
Infinite.

But supply is effectively capped by the low block reward. Currently, with the block subsidy at only 2 BEL per block and a circulating supply of approximately 61M BEL, about 1M BEL are produced per year. At this rate, it would take around 430 years to reach a supply of 500M BEL.

### Ports
| Function | mainnet | testnet | regtest |
| :------- |--------:| ------: | ------: |
| P2P      |   19919 |   29919 |   39919 |
| RPC      |   19918 |   29918 |   39918 |

## License ⚖️
Bells Core is released under the terms of the MIT license. See
[COPYING](COPYING) for more information or see
[opensource.org](https://opensource.org/licenses/MIT)
