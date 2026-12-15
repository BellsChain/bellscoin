# Managing the Wallet

## 1. Backing Up and Restoring The Wallet

### 1.1 Creating the Wallet

Since version 0.21, Bells Core no longer has a default wallet.
Wallets can be created with the `createwallet` RPC or with the `Create wallet` GUI menu item.

In the GUI, the `Create a new wallet` button is displayed on the main screen when there is no wallet loaded. Alternatively, there is the option `File` ->`Create wallet`.

The following command, for example, creates a descriptor wallet. More information about this command may be found by running `bells-cli help createwallet`.

```
$ bells-cli createwallet "wallet-01"
```

`bells rpc` can also be substituted for `bells-cli`.

By default, wallets are created in the `wallets` folder of the data directory, which varies by operating system, as shown below. The user can change the default by using the `-datadir` or `-walletdir` initialization parameters.

| Operating System | Default wallet directory                                    |
| -----------------|:------------------------------------------------------------|
| Linux            | `/home/<user>/.bells/wallets`                             |
| Windows          | `C:\Users\<user>\AppData\Local\Bells\wallets`             |
| macOS            | `/Users/<user>/Library/Application Support/Bells/wallets` |

### 1.2 Encrypting the Wallet

The `wallet.dat` file is not encrypted by default and is, therefore, vulnerable if an attacker gains access to the device where the wallet or the backups are stored.

Wallet encryption may prevent unauthorized access. However, this significantly increases the risk of losing coins due to forgotten passphrases. There is no way to recover a passphrase. This tradeoff should be well thought out by the user.

Wallet encryption may also not protect against more sophisticated attacks. An attacker can, for example, obtain the password by installing a keylogger on the user's machine.

**Make a new backup immediately after encrypting an existing wallet.** Encrypting a wallet that has keys generates new seeds for both ordinary and post-quantum addresses. Earlier backups cannot derive keys from the new seeds.

Back up the wallet again after changing its passphrase. Changing the passphrase does not update existing backup files. An older encrypted backup still requires the passphrase in use when you made it.

The wallet's private key may be encrypted with the following command:

```
$ bells-cli -rpcwallet="wallet-01" encryptwallet "passphrase"
```

Once encrypted, the passphrase can be changed with the `walletpassphrasechange` command.

```
$ bells-cli -rpcwallet="wallet-01" walletpassphrasechange "oldpassphrase" "newpassphrase"
```

The argument passed to `-rpcwallet` is the name of the wallet to be encrypted.

Only the wallet's private key is encrypted. All other wallet information, such as transactions, is still visible.

The wallet's private key can also be encrypted in the `createwallet` command via the `passphrase` argument:

```
$ bells-cli -named createwallet wallet_name="wallet-01" passphrase="passphrase"
```

Note that if the passphrase is lost, all the coins in the wallet will also be lost forever.

### 1.3 Unlocking the Wallet

If the wallet is encrypted and the user tries any operation related to private keys, such as sending coins, an error message will be displayed.

```
$ bells-cli -rpcwallet="wallet-01" sendtoaddress "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx" 0.01
error code: -13
error message:
Error: Please enter the wallet passphrase with walletpassphrase first.
```

To unlock the wallet and allow it to run these operations, the `walletpassphrase` RPC is required.

This command takes the passphrase and an argument called `timeout`, which specifies the time in seconds that the wallet decryption key is stored in memory. After this period expires, the user needs to execute this RPC again.

```
$ bells-cli -rpcwallet="wallet-01" walletpassphrase "passphrase" 120
```

In the GUI, there is no specific menu item to unlock the wallet. When the user sends coins, the passphrase will be prompted automatically.

### 1.4 Backing Up the Wallet

To backup the wallet, the `backupwallet` RPC or the `Backup Wallet` GUI menu item must be used to ensure the file is in a safe state when the copy is made.

In the RPC, the destination parameter must include the name of the file. Otherwise, the command will return an error message like "Error: Wallet backup failed!".

```
$ bells-cli -rpcwallet="wallet-01" backupwallet /home/node01/Backups/backup-01.dat
```

In the GUI, the wallet is selected in the `Wallet` drop-down list in the upper right corner. If this list is not present, the wallet can be loaded in `File` ->`Open Wallet` if necessary. Then, the backup can be done in `File` -> `Backup Wallet…`.

This backup file can be stored on one or multiple offline devices, which must be reliable enough to work in an emergency and be malware free. Backup files can be regularly tested to avoid problems in the future.

If the computer has malware, it can compromise the wallet when recovering the backup file. One way to minimize this is to not connect the backup to an online device.

If both the wallet and all backups are lost for any reason, the coins related to this wallet will become permanently inaccessible.

### 1.5 Backup Frequency

A hierarchical deterministic (HD) wallet can derive later keys from a seed saved in a backup. Finding payments to those keys also requires knowing which addresses to search and having access to the relevant blockchain history. An old backup can contain the right seed and still miss payments after restoration.

Make a new backup whenever you add a seed, import keys or descriptors, or migrate a wallet. If Bells Core adds post-quantum keys to an older wallet, follow any backup instructions it displays. A backup made before the new seed existed cannot recover its keys.

For post-quantum wallets, also back up after adding a signature scheme, even if you use it for only one address. Older backups lack the descriptor that tells the wallet how to find those addresses. The wallet keeps a separate descriptor for each address type and for receiving and change, so it can add descriptors of a scheme more than once. It says so each time in its log, and in the GUI as a message when the scheme was chosen there. A descriptor is added by `setquantumscheme`, by `getnewaddress` or `getrawchangeaddress` with a scheme argument, and by the scheme choice in the GUI. Keep regular backups as you generate addresses and create labels.

For a legacy non-HD wallet, back up before you exhaust the reserve of keys included in your last backup. A non-HD wallet cannot regenerate missing independent keys from a seed.

**Keep separate records of addresses you assign to customers.** The blockchain cannot tell you who received an address or whether you issued an address that was never paid. Keep enough information to identify the next unused address for each address type, signature scheme and receiving or change branch.

### 1.6 Restoring the Wallet From a Backup

To restore a wallet, the `restorewallet` RPC or the `Restore Wallet` GUI menu item (`File` -> `Restore Wallet…`) must be used.

```
$ bells-cli restorewallet "restored-wallet" /home/node01/Backups/backup-01.dat
```

Read any warnings returned by `restorewallet`. Use `getwalletinfo` to check whether a scan is running.

```
$ bells-cli -rpcwallet="restored-wallet" getwalletinfo
```

The restored wallet can also be loaded in the GUI via `File` -> `Open wallet`.

**A successful restore and `"scanning": false` do not establish that recovery is complete.** The field means no scan is running. A restored wallet can show the expected balance and every unspent output while still missing older payments and their spends. It can then give out a previously paid address again.

A wallet with post-quantum addresses can need more steps after the restore. `restorewallet` and the GUI's `Restore Wallet` return a warning that names them; section 1.7 describes them.

Before using a restored wallet to issue addresses or send payments that create change, compare its transaction history and address allocations with your records. Include previously spent payments and any signature schemes used after the backup. If you cannot reconcile them, keep the original backups and avoid issuing addresses from the affected wallet until you resolve the discrepancy.

### 1.7 Recovering Post-Quantum Payments After a Restore

Post-quantum keys are derived from the wallet's seed, and the seed of an encrypted wallet is available only while the wallet is unlocked. A locked wallet gives out the post-quantum addresses it prepared earlier and cannot prepare more. Three things follow for a restored backup:

- **An encrypted wallet finds only the post-quantum addresses that the backup had prepared.** The scan that the restore runs happens while the wallet is locked. Payments to later addresses of the selected signature scheme are found after the wallet is unlocked and the blockchain is scanned again. Unlocking alone does not search earlier blocks.
- **Unlocking prepares addresses of the selected signature scheme only.** For a scheme that the backup holds but that is not selected, the wallet searches only the addresses prepared when the backup was made. There can be none left: a locked wallet uses its prepared addresses up without replacing them. Then even one address given out after the backup is not found until the scheme is selected, its key pool is refilled with `keypoolrefill` and the blockchain is scanned again. If the backup still had prepared addresses of that scheme, payments to them are found without these steps; the restore cannot tell you which case you are in, so it warns in both.
- **Addresses of a signature scheme first used after the backup are not found at all**, encrypted or not, until that scheme is selected and the blockchain is scanned again. The backup has no descriptor for them. Their keys come from a seed that the backup holds; keys of a seed created after the backup cannot be recovered from it (see 1.5).

**Where to scan from.** For an encrypted wallet the warning of the restore names a height: the last block the backup had seen. Note it; an ordinary load of the wallet does not repeat the warning. Two exceptions:

- If the backup was made from a wallet whose own recovery was not finished, that height is too late. Start from the height of the earlier backup, or earlier.
- If the warning names no height, scan the whole blockchain: `rescanblockchain` without a height starts at the first block of the chain.

The height `1421500` in the examples below stands for your height.

**The ordinary case** is a wallet that never used more than one signature scheme for an address type, with fewer addresses given out after the backup than the key pool holds (`-keypool`, 1000 by default). Unlock, scan once and lock again:

```
$ bells-cli -rpcwallet="restored-wallet" -stdinwalletpassphrase walletpassphrase 3600
$ bells-cli -rpcwallet="restored-wallet" rescanblockchain 1421500
$ bells-cli -rpcwallet="restored-wallet" walletlock
```

With `-stdinwalletpassphrase`, `bells-cli` asks for the passphrase, so that it does not stay in the history of the shell. The first and the last command are for an encrypted wallet only.

In the GUI, the commands can be entered in `Window` -> `Console`. Choose the wallet in the console's wallet selector and type the command without `bells-cli` and its options, for example `rescanblockchain 1421500`. The unlock command is the exception: the console has no `-stdinwalletpassphrase`, so the passphrase is part of the command, `walletpassphrase "passphrase" 3600`. The console keeps the command in its history as `walletpassphrase(…)`, without the passphrase and the time.

**The full procedure**, for a wallet that used more than one signature scheme for an address type at any time, or gave out as many addresses after the backup as a key pool holds, or more. The order matters: `keypoolrefill` works on the selected schemes only, so a scheme is selected before its pool is refilled.

1. Keep the original backup file. Restore it, read the warnings and unlock the wallet if it is encrypted.
2. Record the selected schemes before changing anything: the `quantum` field of `getwalletinfo` lists the scheme of each post-quantum address type, for receiving and for change.
3. Establish from your records which signature schemes the wallet gave addresses of after the backup, and roughly how many of each.
4. If as many addresses of a selected scheme were given out after the backup as the key pool holds, or more, enlarge the pool to more than that number:

   ```
   $ bells-cli -rpcwallet="restored-wallet" keypoolrefill 5000
   ```

5. For each other scheme of step 3, select it and refill its pool. Do this whether or not the backup already had the scheme, and also when only a few of its addresses were given out. Give `keypoolrefill` a number, as in step 4, when as many addresses were given out as the key pool holds, or more:

   ```
   $ bells-cli -rpcwallet="restored-wallet" setquantumscheme "falcon-512"
   $ bells-cli -rpcwallet="restored-wallet" keypoolrefill
   ```

   Without a second argument `setquantumscheme` selects the scheme for both post-quantum address types and makes the descriptors that are missing. If only one address type used the scheme, name it: `setquantumscheme "falcon-512" "quantum"`. Making keys takes time, most of all for the Falcon schemes.
6. Select the schemes recorded in step 2 again, each address type by name:

   ```
   $ bells-cli -rpcwallet="restored-wallet" setquantumscheme "ml-dsa-44" "quantum"
   $ bells-cli -rpcwallet="restored-wallet" setquantumscheme "ml-dsa-65" "quantum-hybrid"
   ```

   The schemes here are an example; use your own.
7. Save the output of `listdescriptors`, then scan once from your height:

   ```
   $ bells-cli -rpcwallet="restored-wallet" listdescriptors
   $ bells-cli -rpcwallet="restored-wallet" rescanblockchain 1421500
   ```

8. Right after the scan, before asking the wallet for any address, run `listdescriptors` again and compare it with the output of step 7. If the end of a `range` grew during the scan, the wallet began to search the added addresses only at the block where it added them: scan again from the same height, unless your records show that no address beyond the earlier end of the range was given out. A range that did not change proves nothing by itself.
9. Compare the payments and spends with your records, and each `next_index` with the number of addresses you gave out of that descriptor. The scan moves `next_index` past the last address that was paid, not past addresses that were given out and never paid. If it is lower than your records say, ask the wallet for addresses and set them aside until it has passed the ones you gave out.
10. Make a new backup of the recovered wallet and keep the earlier one. Lock an encrypted wallet with `walletlock`.

On a pruned node the start height must lie within the blocks the node still has. If the needed blocks are gone, recover on a node that has them and bring a new backup back.

What these steps cannot do:

- A payment to an address beyond the range that was searched is not found by any number of scans. Refill the pool first, as in steps 4 and 5.
- A correct balance does not show that the recovery is complete: an older payment and its spend can both be missing.
- Labels and the assignment of addresses to customers are not on the blockchain. Only your own records or a later backup have them.
- A restored wallet can give out an address again that was paid before, until the scan has found that payment.

## Wallet Passphrase

Understanding wallet security is crucial for safely storing your coins. A key aspect is the wallet passphrase, used for encryption. Let's explore its nuances, role, encryption process, and limitations.

- **Not the Seed:**
The wallet passphrase and the seed are two separate components in wallet security. The seed, or HD seed, functions as a master key for deriving private and public keys in a hierarchical deterministic (HD) wallet. In contrast, the passphrase serves as an additional layer of security specifically designed to secure the private keys within the wallet. The passphrase serves as a safeguard, demanding an additional layer of authentication to access funds in the wallet.

- **Protection Against Unauthorized Access:**
The passphrase serves as a protective measure, securing your funds in situations where an unauthorized user gains access to your unlocked computer or device while your wallet application is active. Without the passphrase, they would be unable to access your wallet's funds or execute transactions. However, it's essential to be aware that someone with access can potentially compromise the security of your passphrase by installing a keylogger.

- **Doesn't Encrypt Metadata or Public Keys:**
It's important to note that the passphrase primarily secures the private keys and access to funds within the wallet. It does not encrypt metadata associated with transactions or public keys. Information about your transaction history and the public keys involved may still be visible.

- **Risk of Fund Loss if Forgotten or Lost:**
If the wallet passphrase is too complex and is subsequently forgotten or lost, there is a risk of losing access to the funds permanently. A forgotten passphrase will result in the inability to unlock the wallet and access the funds.

## Post-Quantum Addresses: Two Limits

- **A watch-only export of an encrypted wallet can need the passphrase.** After a locked wallet has given out post-quantum addresses, `exportwatchonlywallet` (and `File` -> `Export watch-only wallet` in the GUI) answers "Please enter the wallet passphrase with walletpassphrase first." The export holds prepared public keys, and post-quantum public keys can be prepared only while the wallet is unlocked. Unlock the wallet and export again.
- **One transaction holds a limited number of post-quantum coins.** Post-quantum signatures are large: a transaction of standard size has room for roughly 100 inputs that spend ML-DSA-44 addresses, fewer for ML-DSA-65 and ML-DSA-87, more for the Falcon schemes. Beyond that, `sendall` answers "Transaction too large." and a payment answers "The inputs size exceeds the maximum weight." Send the amount in several payments, or move the coins in parts first, with `sendall` and its `inputs` option naming the coins of each part.

## Migrating Legacy Wallets to Descriptor Wallets

Legacy wallets (traditional non-descriptor wallets) can be migrated to become Descriptor wallets
through the use of the `migratewallet` RPC. Migrated wallets will have all of their addresses and private keys added to
a newly created Descriptor wallet that has the same name as the original wallet. As Descriptor
wallets do not support having both private keys and watch-only scripts, there may be up to two
additional wallets created after migration. In addition to a descriptor wallet of the same name,
there may also be a wallet named `<name>_watchonly` and `<name>_solvables`. `<name>_watchonly`
contains all of the watchonly scripts. `<name>_solvables` contains any scripts that the wallet
knows but for which it is not watching the corresponding P2(W)SH scripts. If the legacy wallet
contains only watch-only scripts and no private keys, then only the `<name>_watchonly` wallet
will be created and the descriptor wallet with the same name will not be created. Additionally,
the created watch-only descriptor wallet will not have private keys enabled.

Migrated wallets will also generate new addresses differently. While the same BIP 32 seed will be
used, the BIP 44, 49, 84, and 86 standard derivation paths will be used. After migrating, a new
backup of the wallet(s) will need to be created.

Given that there is an extremely large number of possible configurations for the scripts that
Legacy wallets can know about, be watching for, and be able to sign for, `migratewallet` only
makes a best effort attempt to capture all of these things into Descriptor wallets. There may be
unforeseen configurations which result in some scripts being excluded. If a migration fails
unexpectedly or otherwise misses any scripts, please create an issue on GitHub. A backup of the
original wallet can be found in the wallet directory with the name `<name>-<timestamp>.legacy.bak`.

The backup can be restored using the methods discussed in the
[Restoring the Wallet From a Backup](#16-restoring-the-wallet-from-a-backup) section.
