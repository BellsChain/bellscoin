# Post-quantum key exchange in the v2 transport

Bells nodes encrypt connections between peers with the v2 transport of
[BIP 324](https://github.com/bitcoin/bips/blob/master/bip-0324.mediawiki). Its keys come from an
elliptic-curve key exchange, which an attacker with a large quantum computer could break,
also for traffic recorded today.

Since version 4.0 two nodes that both support it derive the keys from a second key exchange as
well: ML-KEM-512 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)). The connection is then
safe as long as one of the two exchanges is. Nothing changes for a peer without it: the
connection is an ordinary v2 connection, or a v1 connection with a peer that has no v2.

The option is `-pqtransport` (default: on). It has an effect only together with `-v2transport`.
`getpeerinfo` shows the result per connection in `pq_key_exchange`: `ml-kem-512`, or an empty
string.

Like the v2 transport, this protects against an attacker who only listens. Neither authenticates
the peer, so an attacker who can change the traffic can still sit in the middle. The session ID
of `getpeerinfo` can be compared by the two operators over another channel to rule that out.

## What can be seen from outside

The ML-KEM public key of the initiator is sent in the clear. A connection attempt of a node with
this option can therefore be told from one of a node without it. The ciphertext of the responder
is sent encrypted.

## The handshake

Terms as in BIP 324: the *initiator* opens the connection; *garbage* is the random data that
either side may send behind its elliptic-curve key (at most 4095 bytes), ended by the *garbage
terminator*; the *version packet* is the first encrypted packet of either side that is not a
decoy.

1. **Initiator.** Its garbage starts with its ML-KEM-512 public key (800 bytes). More garbage
   may follow, up to 4095 bytes together. Everything else of its first message is as in BIP 324.

2. **Responder.** It answers as in BIP 324, at once. The contents of its version packet are the
   6 bytes `70 71 6b 65 6d 01` (`pqkem`, then one byte for each parameter set it supports;
   `01` is ML-KEM-512, the only one so far).

   When it has received 800 bytes of garbage that did not end in the garbage terminator, it
   tests whether they are the encoding of an ML-KEM-512 public key (the test of FIPS 203,
   section 7.2: every coefficient below 3329). If so, it encapsulates to that key and sends the
   ciphertext (768 bytes) as the contents of an ordinary encrypted packet, behind its version
   packet. Behind the ciphertext packet it sends nothing, not even a decoy, until it has the
   version packet of the initiator: only that packet says which keys come next.

3. **Initiator.** The contents of its version packet are the same 6 bytes, which here mean:
   "my garbage starts with my ML-KEM-512 public key". Behind its version packet it sends nothing,
   not even a decoy, until it has the version packet of the responder and, if that announces the
   upgrade, the ciphertext packet.

   If the contents of that packet start with `pqkem` and one of the bytes behind is `01`, the next
   packet of the responder that is not a decoy must have the ciphertext as its contents, and
   nothing else. Otherwise the initiator closes the connection.

4. **Both** now derive new keys (below). The responder uses them for everything it sends after
   the ciphertext packet, and for everything it receives after the version packet of the
   initiator. The initiator uses them for everything it sends after its version packet, and for
   everything it receives after the ciphertext packet. The packet counters of the ciphers start
   again from zero. The session ID becomes the one of the new keys.

### When the upgrade does not happen

- The responder's version packet does not announce it: the initiator goes on with the keys of
  BIP 324. This is the case with every peer that has only v2, since such a peer ignores the
  garbage and the contents of version packets.
- The initiator's version packet does not announce it: the responder goes on with the keys of
  BIP 324. If the garbage happened to start with a valid public key (for random garbage the
  probability is about 10^-46), the responder has sent a ciphertext packet. A peer that follows
  BIP 324 drops it: to such a peer it is a message of an unknown type, or one that is not
  allowed before the version message.
- The initiator announces it, and its garbage did not start with a valid public key: the
  responder closes the connection.
- A ciphertext that was not made for the initiator's key, or that was changed on the way, gives
  the two sides different keys (ML-KEM does not report this). The next packet then fails to
  decrypt and the connection is closed, as for any other damaged v2 packet.

A node with `-pqtransport=0` sends random garbage and an empty version packet, and ignores what
it receives in their place.

## The keys

BIP 324 derives its keys with HKDF-SHA256 from the elliptic-curve secret. Bells takes one more
32-byte output from that same HKDF:

    ec_secret = HKDF-Expand(PRK of BIP 324, info = "bells_pq_upgrade", L = 32)

The keys of the upgrade are

    ikm  = ec_secret || kem_secret || SHA256(kem_public_key || kem_ciphertext)
    salt = "bells_v2_mlkem512_hybrid" || network magic (4 bytes)
    PRK  = HKDF-Extract(salt, ikm)

    initiator_L = HKDF-Expand(PRK, "initiator_L", 32)
    initiator_P = HKDF-Expand(PRK, "initiator_P", 32)
    responder_L = HKDF-Expand(PRK, "responder_L", 32)
    responder_P = HKDF-Expand(PRK, "responder_P", 32)
    session_id  = HKDF-Expand(PRK, "session_id", 32)

where `kem_secret` is the 32-byte shared secret of ML-KEM-512. The four keys are used exactly as
the keys of the same names in BIP 324.

## Adding a parameter set later

The byte list in the version packet is there for this. A node that also supports another set
would list its byte too; a node that knows only `01` ignores the others. How the initiator would
send a second public key is not defined yet.
