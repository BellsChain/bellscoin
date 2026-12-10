// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <bench/bench.h>
#include <crypto/sha256.h>
#include <key.h>
#include <pq/pq_api.h>
#include <pq/pq_scheme.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/verify_flags.h>
#include <uint256.h>
#include <uint512.h>

#include <cassert>
#include <span>
#include <vector>

namespace {

enum class KeyKind { FALCON_512, FALCON_1024, MLDSA_44, MLDSA_65, MLDSA_87, ECDSA, SCHNORR };

const pq::SchemeInfo* SchemeOf(KeyKind kind)
{
    switch (kind) {
    case KeyKind::FALCON_512: return &pq::kFalcon512Info;
    case KeyKind::FALCON_1024: return &pq::kFalcon1024Info;
    case KeyKind::MLDSA_44: return &pq::kMLDSA44Info;
    case KeyKind::MLDSA_65: return &pq::kMLDSA65Info;
    case KeyKind::MLDSA_87: return &pq::kMLDSA87Info;
    case KeyKind::ECDSA:
    case KeyKind::SCHNORR: return nullptr;
    } // no default case, so the compiler can warn about missing cases
    assert(false);
}

/** The spend of one PQ output (witness version 2) with the script "<key> OP_CHECKSIG":
 *  what one signature operation of a PQ script costs, with the signature hash.
 *  With checks > 1 the script checks the one signature that many times
 *  ("<key> OP_2DUP OP_CHECKSIGVERIFY ... OP_CHECKSIG"): the most time for the fewest bytes. */
void VerifyQuantumScript(benchmark::Bench& bench, KeyKind kind, int checks = 1)
{
    ECC_Context ecc_context{};
    using Bytes = std::vector<unsigned char>;

    // The key, as it stands in the script
    Bytes pubkey;
    Bytes pq_secret;
    CKey ec_key;
    const pq::SchemeInfo* const info{SchemeOf(kind)};
    if (info) {
        Bytes raw(info->pubkey_bytes);
        pq_secret.resize(info->seckey_bytes);
        // A Falcon seed can fail, so the next one is tried.
        for (unsigned char fill = 1;; ++fill) {
            assert(fill < 50);
            const Bytes seed(pq::KeyGenSeedBytes(*info), fill);
            if (pq::GenerateKeyPairFromSeed(*info, seed, raw, pq_secret)) break;
        }
        pubkey.push_back(info->prefix);
        pubkey.insert(pubkey.end(), raw.begin(), raw.end());
    } else {
        ec_key.Set(uint256::ONE.begin(), uint256::ONE.end(), /*fCompressedIn=*/true);
        const CPubKey ec_pubkey{ec_key.GetPubKey()};
        if (kind == KeyKind::SCHNORR) {
            const XOnlyPubKey xonly{ec_pubkey};
            pubkey.assign(xonly.begin(), xonly.end());
        } else {
            pubkey.assign(ec_pubkey.begin(), ec_pubkey.end());
        }
    }

    // The output and a transaction with two outputs that spends it
    CScript script{CScript() << pubkey};
    for (int i = 1; i < checks; ++i) script << OP_2DUP << OP_CHECKSIGVERIFY;
    script << OP_CHECKSIG;
    uint256 program;
    CSHA256().Write(script.data(), script.size()).Finalize(program.begin());
    const CTxOut spent{CAmount{12'345'678}, CScript() << OP_2 << ToByteVector(program)};
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256{0x55}), 3};
    tx.vin[0].nSequence = 0xfffffffd;
    tx.vout.resize(2);
    tx.vout[0] = CTxOut{CAmount{7'000'000}, CScript() << OP_2 << Bytes(32, 0x77)};
    tx.vout[1] = CTxOut{CAmount{5'000'000}, CScript() << OP_2 << Bytes(32, 0x88)};

    uint512 sighash;
    {
        // Forced, because without a witness nothing says yet that this spends a PQ output
        PrecomputedTransactionData signing_data;
        signing_data.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        const bool hashed{SignatureHashQuantum(sighash, script, tx, 0, SIGHASH_ALL, signing_data)};
        assert(hashed);
    }
    Bytes sig;
    bool is_signed{false};
    if (info) {
        is_signed = pq::Sign(*info, std::span<const unsigned char>{sighash.begin(), sighash.size()}, pq_secret, sig);
    } else if (kind == KeyKind::SCHNORR) {
        sig.resize(64);
        is_signed = ec_key.SignSchnorr(QuantumECMessage(sighash), sig, /*merkle_root=*/nullptr, uint256::ONE);
    } else {
        is_signed = ec_key.Sign(QuantumECMessage(sighash), sig);
    }
    assert(is_signed);
    sig.push_back(SIGHASH_ALL);
    tx.vin[0].scriptWitness.stack = {sig, Bytes(script.begin(), script.end())};
    // As a node prepares it for a transaction that it checks
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent});

    const script_verify_flags flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_QUANTUM};
    bench.unit("script").run([&] {
        ScriptError err;
        // No signature cache: each run checks the signature.
        const bool success{VerifyScript(tx.vin[0].scriptSig, spent.scriptPubKey, &tx.vin[0].scriptWitness, flags,
                                        MutableTransactionSignatureChecker(&tx, 0, spent.nValue, txdata, MissingDataBehavior::ASSERT_FAIL), &err)};
        assert(err == SCRIPT_ERR_OK);
        assert(success);
    });
}

void VerifyQuantumScriptFalcon512(benchmark::Bench& bench) { VerifyQuantumScript(bench, KeyKind::FALCON_512); }
void VerifyQuantumScriptFalcon1024(benchmark::Bench& bench) { VerifyQuantumScript(bench, KeyKind::FALCON_1024); }
void VerifyQuantumScriptMLDSA44(benchmark::Bench& bench) { VerifyQuantumScript(bench, KeyKind::MLDSA_44); }
void VerifyQuantumScriptMLDSA65(benchmark::Bench& bench) { VerifyQuantumScript(bench, KeyKind::MLDSA_65); }
void VerifyQuantumScriptMLDSA87(benchmark::Bench& bench) { VerifyQuantumScript(bench, KeyKind::MLDSA_87); }
void VerifyQuantumScriptECDSA(benchmark::Bench& bench) { VerifyQuantumScript(bench, KeyKind::ECDSA); }
void VerifyQuantumScriptSchnorr(benchmark::Bench& bench) { VerifyQuantumScript(bench, KeyKind::SCHNORR); }
// 100 checks are what the limit of 201 opcodes leaves room for.
void VerifyQuantumScript100ChecksMLDSA87(benchmark::Bench& bench) { VerifyQuantumScript(bench, KeyKind::MLDSA_87, 100); }
void VerifyQuantumScript100ChecksECDSA(benchmark::Bench& bench) { VerifyQuantumScript(bench, KeyKind::ECDSA, 100); }

/** One input that hashes items of the largest size as often as the limit of 201 opcodes allows:
 *  84 times 8,192 bytes. No signature operation is counted for it. */
void QuantumScriptHashing(benchmark::Bench& bench, opcodetype hash_opcode)
{
    using Bytes = std::vector<unsigned char>;
    CScript script;
    script << OP_DUP << OP_DUP;
    for (int i = 0; i < 28; ++i) {
        script << OP_3DUP;
        for (int j = 0; j < 3; ++j) script << hash_opcode << OP_DROP;
    }
    script << OP_2DROP;
    uint256 program;
    CSHA256().Write(script.data(), script.size()).Finalize(program.begin());
    const CTxOut spent{CAmount{12'345'678}, CScript() << OP_2 << ToByteVector(program)};
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256{0x55}), 3};
    tx.vout.resize(1);
    tx.vout[0] = CTxOut{CAmount{7'000'000}, CScript() << OP_2 << Bytes(32, 0x77)};
    tx.vin[0].scriptWitness.stack = {Bytes(MAX_QUANTUM_SCRIPT_ELEMENT_SIZE, 0x42), Bytes(script.begin(), script.end())};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent});

    const script_verify_flags flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_QUANTUM};
    bench.unit("script").run([&] {
        ScriptError err;
        const bool success{VerifyScript(tx.vin[0].scriptSig, spent.scriptPubKey, &tx.vin[0].scriptWitness, flags,
                                        MutableTransactionSignatureChecker(&tx, 0, spent.nValue, txdata, MissingDataBehavior::ASSERT_FAIL), &err)};
        assert(err == SCRIPT_ERR_OK);
        assert(success);
    });
}

void QuantumScriptHashingSHA256(benchmark::Bench& bench) { QuantumScriptHashing(bench, OP_SHA256); }
void QuantumScriptHashingRIPEMD160(benchmark::Bench& bench) { QuantumScriptHashing(bench, OP_RIPEMD160); }
void QuantumScriptHashingSHA1(benchmark::Bench& bench) { QuantumScriptHashing(bench, OP_SHA1); }

} // namespace

BENCHMARK(VerifyQuantumScriptFalcon512);
BENCHMARK(VerifyQuantumScriptFalcon1024);
BENCHMARK(VerifyQuantumScriptMLDSA44);
BENCHMARK(VerifyQuantumScriptMLDSA65);
BENCHMARK(VerifyQuantumScriptMLDSA87);
BENCHMARK(VerifyQuantumScriptECDSA);
BENCHMARK(VerifyQuantumScriptSchnorr);
BENCHMARK(VerifyQuantumScript100ChecksMLDSA87);
BENCHMARK(VerifyQuantumScript100ChecksECDSA);
BENCHMARK(QuantumScriptHashingSHA256);
BENCHMARK(QuantumScriptHashingRIPEMD160);
BENCHMARK(QuantumScriptHashingSHA1);
