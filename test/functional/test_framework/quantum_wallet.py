#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Helpers for the tests of the post-quantum address types."""


def create_wallet_without_quantum_keys(node, name, *, passphrase=None):
    """Create a wallet as 3.x made it: the usual descriptors in use, and no PQ keys.

    A new wallet has a seed of PQ keys and the descriptors of the PQ address types from the
    start. Wallets from before that have none, and get them with createwalletdescriptor.
    The wallet of a passphrase is left locked.

    The wallet is made blank and its descriptors are imported, so it keeps the flag of a blank
    wallet: unlike a wallet of 3.x it gets no new keys when it is encrypted."""
    donor = f"{name}_donor"
    node.createwallet(wallet_name=donor)
    descriptors = [d for d in node.get_wallet_rpc(donor).listdescriptors(True)["descriptors"] if not d["desc"].startswith("qsh(")]
    node.unloadwallet(donor)
    assert len(descriptors) == 8

    if passphrase is None:
        node.createwallet(wallet_name=name, blank=True)
    else:
        node.createwallet(wallet_name=name, blank=True, passphrase=passphrase)
    wallet = node.get_wallet_rpc(name)
    if passphrase is not None:
        wallet.walletpassphrase(passphrase, 60)
    result = wallet.importdescriptors([{
        "desc": d["desc"],
        "active": True,
        "internal": d["internal"],
        "range": d["range"],
        "timestamp": "now",
    } for d in descriptors])
    assert all(r["success"] for r in result), result
    if passphrase is not None:
        wallet.walletlock()
    assert not [d for d in wallet.listdescriptors()["descriptors"] if d["desc"].startswith("qsh(")]
    return wallet
