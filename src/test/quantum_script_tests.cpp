// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <addresstype.h>
#include <bech32.h>
#include <coins.h>
#include <consensus/tx_verify.h>
#include <crypto/sha256.h>
#include <crypto/sha512.h>
#include <hash.h>
#include <key.h>
#include <key_io.h>
#include <outputtype.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <pq/pq_api.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <rpc/util.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <uint512.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <secp256k1.h>

#include <array>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

//! The flags of a block after the activation, without any relay rule.
const script_verify_flags CONSENSUS_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_QUANTUM};

#define CHECK_RESULT(result, expected) BOOST_CHECK_EQUAL(ScriptErrorString(result), ScriptErrorString(expected))

/** A key of one of the seven kinds that a PQ script knows. */
struct TestKey {
    std::string name;
    const pq::SchemeInfo* info{nullptr}; //!< Set for the five PQ schemes
    bool schnorr{false};
    Bytes pubkey; //!< As it stands in the script
    Bytes pq_secret;
    CKey ec_key;
};

TestKey MakePQKey(const pq::SchemeInfo& info)
{
    TestKey key;
    key.name = info.name;
    key.info = &info;
    Bytes raw(info.pubkey_bytes);
    key.pq_secret.resize(info.seckey_bytes);
    // A Falcon seed can fail, so the next one is tried.
    for (unsigned char fill = 1;; ++fill) {
        BOOST_REQUIRE(fill < 50);
        const Bytes seed(pq::KeyGenSeedBytes(info), fill);
        if (pq::GenerateKeyPairFromSeed(info, seed, raw, key.pq_secret)) break;
    }
    key.pubkey.push_back(info.prefix);
    key.pubkey.insert(key.pubkey.end(), raw.begin(), raw.end());
    return key;
}

TestKey MakeECKey(unsigned char fill, bool schnorr)
{
    TestKey key;
    key.name = schnorr ? "Schnorr" : "ECDSA";
    key.schnorr = schnorr;
    const Bytes secret(32, fill);
    key.ec_key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    BOOST_REQUIRE(key.ec_key.IsValid());
    const CPubKey pubkey{key.ec_key.GetPubKey()};
    if (schnorr) {
        const XOnlyPubKey xonly{pubkey};
        key.pubkey.assign(xonly.begin(), xonly.end());
    } else {
        key.pubkey.assign(pubkey.begin(), pubkey.end());
    }
    return key;
}

struct QuantumScriptSetup : public BasicTestingSetup {
    std::vector<TestKey> keys;

    QuantumScriptSetup()
    {
        for (const pq::SchemeInfo* info : {&pq::kFalcon512Info, &pq::kFalcon1024Info, &pq::kMLDSA44Info, &pq::kMLDSA65Info, &pq::kMLDSA87Info}) {
            keys.push_back(MakePQKey(*info));
        }
        keys.push_back(MakeECKey(0x11, /*schnorr=*/false));
        keys.push_back(MakeECKey(0x22, /*schnorr=*/true));
    }

    const TestKey& Falcon512() const { return keys[0]; }
    const TestKey& MLDSA44() const { return keys[2]; }
    const TestKey& ECDSA() const { return keys[5]; }
    const TestKey& Schnorr() const { return keys[6]; }
};

CScript OutputScript(const CScript& script, opcodetype version)
{
    uint256 hash;
    CSHA256().Write(script.data(), script.size()).Finalize(hash.begin());
    return CScript() << version << ToByteVector(hash);
}

CMutableTransaction SpendingTx()
{
    CMutableTransaction tx;
    tx.version = 2;
    tx.nLockTime = 500;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256{0x55}), 3};
    tx.vin[0].nSequence = 0xfffffffd;
    tx.vout.resize(2);
    tx.vout[0] = CTxOut{CAmount{7'000'000}, CScript() << OP_1 << Bytes(32, 0x77)};
    tx.vout[1] = CTxOut{CAmount{5'000'000}, CScript() << OP_0 << Bytes(20, 0x88)};
    return tx;
}

ScriptError Verify(const CMutableTransaction& tx, const CTxOut& spent, script_verify_flags flags)
{
    // Not forced: Init has to see by itself that the transaction spends a PQ output.
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent});
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    const MutableTransactionSignatureChecker checker{&tx, 0, spent.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
    const bool ok{VerifyScript(tx.vin[0].scriptSig, spent.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err)};
    BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
    return err;
}

/** An output with a script, and a transaction that spends it. */
struct Case {
    CScript script;
    CTxOut spent;
    CMutableTransaction tx;

    explicit Case(const CScript& script_in, opcodetype version = OP_2)
        : script{script_in}, spent{CAmount{12'345'678}, OutputScript(script_in, version)}, tx{SpendingTx()} {}

    uint512 SigHash(uint8_t hash_type, const CScript& script_code) const
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        uint512 hash;
        BOOST_REQUIRE(SignatureHashQuantum(hash, script_code, tx, 0, hash_type, txdata));
        return hash;
    }

    /** A signature with its hash type byte. */
    Bytes Sign(const TestKey& key, uint8_t hash_type, const CScript& script_code) const
    {
        const uint512 hash{SigHash(hash_type, script_code)};
        Bytes sig;
        if (key.info) {
            BOOST_REQUIRE(pq::Sign(*key.info, std::span<const unsigned char>{hash.begin(), hash.size()}, key.pq_secret, sig));
        } else if (key.schnorr) {
            sig.resize(64);
            BOOST_REQUIRE(key.ec_key.SignSchnorr(QuantumECMessage(hash), sig, /*merkle_root=*/nullptr, uint256::ONE));
        } else {
            BOOST_REQUIRE(key.ec_key.Sign(QuantumECMessage(hash), sig));
        }
        sig.push_back(hash_type);
        return sig;
    }
    Bytes Sign(const TestKey& key, uint8_t hash_type = SIGHASH_ALL) const { return Sign(key, hash_type, script); }

    /** Spend with these witness items below the script. */
    ScriptError Run(std::vector<Bytes> stack, script_verify_flags flags = CONSENSUS_FLAGS) const
    {
        CMutableTransaction spend{tx};
        stack.emplace_back(script.begin(), script.end());
        spend.vin[0].scriptWitness.stack = std::move(stack);
        return Verify(spend, spent, flags);
    }
};

/** The same signature with the other of the two S values. */
Bytes NegateS(const Bytes& der)
{
    Bytes r(der.begin() + 4, der.begin() + 4 + der[3]);
    Bytes s(der.begin() + 6 + der[3], der.begin() + 6 + der[3] + der[5 + der[3]]);
    while (s.size() < 33) s.insert(s.begin(), 0x00);
    BOOST_REQUIRE(secp256k1_ec_seckey_negate(secp256k1_context_static, s.data() + 1));
    if (s[1] < 0x80) s.erase(s.begin());
    Bytes out{0x30, static_cast<unsigned char>(4 + r.size() + s.size()), 0x02, static_cast<unsigned char>(r.size())};
    out.insert(out.end(), r.begin(), r.end());
    out.push_back(0x02);
    out.push_back(static_cast<unsigned char>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
    return out;
}

/** The same signature with a zero byte in front of R, which strict DER does not allow. */
Bytes PadR(const Bytes& der)
{
    Bytes out{0x30, static_cast<unsigned char>(der[1] + 1), 0x02, static_cast<unsigned char>(der[3] + 1), 0x00};
    out.insert(out.end(), der.begin() + 4, der.end());
    return out;
}

Bytes WithHashType(Bytes body, uint8_t hash_type = SIGHASH_ALL)
{
    body.push_back(hash_type);
    return body;
}

/** A script of exactly this size that leaves one true item. */
CScript ScriptOfSize(size_t size)
{
    CScript script;
    for (int i = 0; i < 7; ++i) script << Bytes(8189, 0x42) << OP_DROP;
    BOOST_REQUIRE_EQUAL(script.size(), 7U * 8193U);
    script << Bytes(size - script.size() - 5, 0x42) << OP_DROP << OP_1;
    BOOST_REQUIRE_EQUAL(script.size(), size);
    return script;
}

bool IsReserved(int opcode)
{
    // OP_CAT (126), OP_CHECKSIGFROMSTACK (204) and OP_SHA512 (240) are opcodes of a PQ script.
    return opcode == 80 || opcode == 98 || (opcode >= 127 && opcode <= 129) || (opcode >= 131 && opcode <= 134) ||
           (opcode >= 137 && opcode <= 138) || (opcode >= 141 && opcode <= 142) || (opcode >= 149 && opcode <= 153) ||
           opcode == 186 || (opcode >= 187 && opcode <= 203) || (opcode >= 205 && opcode <= 239) || (opcode >= 241 && opcode <= 254);
}

/** A signature of a message for OP_CHECKSIGFROMSTACK in a PQ script: no hash type byte. */
Bytes SignMessage(const TestKey& key, const Bytes& message)
{
    const uint512 hash{QuantumMessageHash(message)};
    Bytes sig;
    if (key.info) {
        BOOST_REQUIRE(pq::Sign(*key.info, std::span<const unsigned char>{hash.begin(), hash.size()}, key.pq_secret, sig));
    } else if (key.schnorr) {
        sig.resize(64);
        BOOST_REQUIRE(key.ec_key.SignSchnorr(QuantumECMessage(hash), sig, /*merkle_root=*/nullptr, uint256::ONE));
    } else {
        BOOST_REQUIRE(key.ec_key.Sign(QuantumECMessage(hash), sig));
    }
    return sig;
}

/** SHA-256 of two parts, one after the other. */
Bytes Sha256Of(const Bytes& left, const Bytes& right = {})
{
    Bytes out(32);
    CSHA256().Write(left.data(), left.size()).Write(right.data(), right.size()).Finalize(out.data());
    return out;
}

/** One level of a path in a hash tree of keys: the neighbour, and whether the node of the path is the left one. */
struct TreeStep {
    Bytes neighbour;
    bool left;
};

/** The node above a node of the path. */
Bytes TreeParent(const Bytes& node, const TreeStep& step)
{
    return step.left ? Sha256Of(node, step.neighbour) : Sha256Of(step.neighbour, node);
}

/** The witness items of a path, lowest level first, as they stand below the key: the highest level is the deepest item. */
std::vector<Bytes> TreeWitness(const Bytes& sig, const std::vector<TreeStep>& path, const Bytes& key)
{
    std::vector<Bytes> stack{sig};
    for (auto step = path.rbegin(); step != path.rend(); ++step) {
        stack.push_back(step->neighbour);
        stack.push_back(step->left ? Bytes{0x01} : Bytes{});
    }
    stack.push_back(key);
    return stack;
}

/** A hash tree with all leaves at the same depth. */
struct KeyTree {
    std::vector<std::vector<Bytes>> rows; //!< rows[0] are the leaves

    explicit KeyTree(std::vector<Bytes> leaves)
    {
        rows.push_back(std::move(leaves));
        while (rows.back().size() > 1) {
            const std::vector<Bytes>& below{rows.back()};
            BOOST_REQUIRE(below.size() % 2 == 0);
            std::vector<Bytes> row;
            for (size_t i = 0; i < below.size(); i += 2) row.push_back(Sha256Of(below[i], below[i + 1]));
            rows.push_back(std::move(row));
        }
    }

    const Bytes& Root() const { return rows.back()[0]; }

    /** The path of the node at this position of this row, lowest level first. */
    std::vector<TreeStep> Path(size_t pos, size_t row = 0) const
    {
        std::vector<TreeStep> path;
        for (; row + 1 < rows.size(); ++row, pos /= 2) path.push_back({rows[row][pos ^ 1], pos % 2 == 0});
        return path;
    }
};

/** One of many keys: the script holds the root, the spender shows a key and its path of this many levels. */
CScript KeyTreeScript(const Bytes& root, size_t levels, opcodetype leaf_hash = OP_HASH256)
{
    CScript script{CScript() << OP_DUP << OP_TOALTSTACK << leaf_hash};
    for (size_t i = 0; i < levels; ++i) script << OP_SWAP << OP_IF << OP_SWAP << OP_ENDIF << OP_CAT << OP_SHA256;
    return script << root << OP_EQUALVERIFY << OP_FROMALTSTACK << OP_CHECKSIG;
}

/** Build an 8192-byte item from a single byte. */
CScript LargeHashItem()
{
    CScript script{CScript() << OP_1 << OP_SHA512};
    for (int i = 0; i < 7; ++i) script << OP_DUP << OP_CAT;
    return script;
}

/** Spend 65 + 3 * (64 + 8192) = 24,833 and discard the padding item.
 *  In a witness of 249 bytes this leaves 67, just enough to hash three bytes. */
CScript HashBudgetPrefix()
{
    CScript script{LargeHashItem()};
    script << OP_DUP << OP_DUP;
    for (int i = 0; i < 3; ++i) script << OP_SHA256 << OP_DROP;
    return script << OP_DROP;
}

CScriptWitness PaddedWitness(const CScript& script, std::vector<Bytes> stack)
{
    stack.emplace_back();
    stack.emplace_back(script.begin(), script.end());
    BOOST_REQUIRE_LT(::GetSerializeSize(stack), 249U);
    stack[stack.size() - 2].resize(249 - ::GetSerializeSize(stack));
    BOOST_REQUIRE_EQUAL(::GetSerializeSize(stack), 249U);
    CScriptWitness witness;
    witness.stack = std::move(stack);
    return witness;
}

/** Run the interpreter with the spend's witness budget so we can also check the counter. */
int64_t CheckHashCost(const Case& c, std::vector<Bytes> stack, int64_t expected_cost, ScriptError expected = SCRIPT_ERR_OK)
{
    CMutableTransaction tx{c.tx};
    auto& witness{tx.vin[0].scriptWitness.stack};
    witness = stack;
    witness.emplace_back(c.script.begin(), c.script.end());
    CHECK_RESULT(Verify(tx, c.spent, CONSENSUS_FLAGS), expected);

    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{c.spent});
    const MutableTransactionSignatureChecker checker{&tx, 0, c.spent.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
    const int64_t budget{100 * static_cast<int64_t>(::GetSerializeSize(witness))};
    ScriptExecutionData execdata;
    execdata.m_hash_budget_left = budget;
    execdata.m_hash_budget_left_init = true;
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    BOOST_CHECK_EQUAL(EvalScript(stack, c.script, CONSENSUS_FLAGS, checker, SigVersion::QUANTUM, execdata, &err), expected == SCRIPT_ERR_OK);
    CHECK_RESULT(err, expected);
    const int64_t used{budget - execdata.m_hash_budget_left};
    BOOST_TEST_MESSAGE("Hashing budget used " << used << " of " << budget);
    BOOST_CHECK_EQUAL(used, expected_cost);
    return budget;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(quantum_script_tests, QuantumScriptSetup)

BOOST_AUTO_TEST_CASE(every_key_kind_signs)
{
    BOOST_REQUIRE_EQUAL(keys.size(), 7U);
    for (const TestKey& key : keys) {
        BOOST_TEST_CONTEXT(key.name) {
            const Case c{CScript() << key.pubkey << OP_CHECKSIG};

            for (const uint8_t hash_type : {0x01, 0x02, 0x03, 0x81, 0x82, 0x83}) {
                CHECK_RESULT(c.Run({c.Sign(key, hash_type)}), SCRIPT_ERR_OK);
            }

            const Bytes good{c.Sign(key)};
            CHECK_RESULT(c.Run({good}), SCRIPT_ERR_OK);
            // The relay flags do not refuse it.
            CHECK_RESULT(c.Run({good}, CONSENSUS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS |
                                           SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS |
                                           SCRIPT_VERIFY_MINIMALDATA | SCRIPT_VERIFY_CLEANSTACK),
                         SCRIPT_ERR_OK);

            // A signature that is present and not valid makes the script fail.
            Bytes other_type{good};
            for (const uint8_t hash_type : {0x00, 0x04, 0x41, 0x80, 0x84, 0xff}) {
                other_type.back() = hash_type;
                CHECK_RESULT(c.Run({other_type}), SCRIPT_ERR_SIG_NULLFAIL);
            }
            other_type.back() = SIGHASH_NONE; // a known hash type, but not the signed one
            CHECK_RESULT(c.Run({other_type}), SCRIPT_ERR_SIG_NULLFAIL);

            Bytes changed{good};
            changed[changed.size() / 2] ^= 0x04;
            CHECK_RESULT(c.Run({changed}), SCRIPT_ERR_SIG_NULLFAIL);

            const Bytes no_hash_type(good.begin(), good.end() - 1);
            CHECK_RESULT(c.Run({no_hash_type}), SCRIPT_ERR_SIG_NULLFAIL);

            Bytes one_byte_more{good};
            one_byte_more.insert(one_byte_more.end() - 1, 0x00);
            CHECK_RESULT(c.Run({one_byte_more}), SCRIPT_ERR_SIG_NULLFAIL);

            Bytes one_byte_less{good};
            one_byte_less.erase(one_byte_less.end() - 2);
            CHECK_RESULT(c.Run({one_byte_less}), SCRIPT_ERR_SIG_NULLFAIL);

            CHECK_RESULT(c.Run({Bytes{SIGHASH_ALL}}), SCRIPT_ERR_SIG_NULLFAIL);

            // Only the empty item says "no signature".
            CHECK_RESULT(c.Run({Bytes{}}), SCRIPT_ERR_EVAL_FALSE);
            const Case verify{CScript() << key.pubkey << OP_CHECKSIGVERIFY << OP_1};
            CHECK_RESULT(verify.Run({verify.Sign(key)}), SCRIPT_ERR_OK);
            CHECK_RESULT(verify.Run({Bytes{}}), SCRIPT_ERR_CHECKSIGVERIFY);
            const Case negated{CScript() << key.pubkey << OP_CHECKSIG << OP_NOT};
            CHECK_RESULT(negated.Run({Bytes{}}), SCRIPT_ERR_OK);
            CHECK_RESULT(negated.Run({changed}), SCRIPT_ERR_SIG_NULLFAIL);

            // The signature covers the transaction, the amount and the script of the spent output.
            Case other_output{c};
            other_output.tx.vout[0].nValue += 1;
            CHECK_RESULT(other_output.Run({good}), SCRIPT_ERR_SIG_NULLFAIL);
            Case other_amount{c};
            other_amount.spent.nValue += 1;
            CHECK_RESULT(other_amount.Run({good}), SCRIPT_ERR_SIG_NULLFAIL);
            Case other_sequence{c};
            other_sequence.tx.vin[0].nSequence += 1;
            CHECK_RESULT(other_sequence.Run({good}), SCRIPT_ERR_SIG_NULLFAIL);

            // A signature of one key is not a signature of another key.
            for (const TestKey& other : keys) {
                if (&other == &key) continue;
                const Case with_other{CScript() << other.pubkey << OP_CHECKSIG};
                CHECK_RESULT(with_other.Run({with_other.Sign(key)}), SCRIPT_ERR_SIG_NULLFAIL);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(key_forms)
{
    using enum QuantumKeyForm;
    const auto form = [](size_t size, unsigned char first) {
        Bytes key(size, 0x5a);
        if (size > 0) key[0] = first;
        return ClassifyQuantumPubKey(key);
    };

    BOOST_CHECK(ClassifyQuantumPubKey(Bytes{}) == INVALID);

    for (int first = 0; first < 256; ++first) {
        const auto byte{static_cast<unsigned char>(first)};
        BOOST_TEST_CONTEXT("first byte " << first) {
            const bool pq_prefix{first >= 0x07 && first <= 0x0b};
            BOOST_CHECK(form(32, byte) == SCHNORR);
            BOOST_CHECK(form(33, byte) == ((first == 2 || first == 3) ? ECDSA : INVALID));
            BOOST_CHECK(form(65, byte) == INVALID);
            // Every other size has no meaning yet, unless the first byte is the prefix of a scheme.
            for (const size_t size : {1U, 2U, 20U, 31U, 34U, 64U, 66U, 520U, 896U, 3000U, 8192U}) {
                BOOST_CHECK(form(size, byte) == (pq_prefix ? INVALID : RESERVED));
            }
        }
    }

    const std::array<std::pair<unsigned char, size_t>, 5> schemes{{{0x07, 897}, {0x08, 1793}, {0x09, 1312}, {0x0a, 1952}, {0x0b, 2592}}};
    for (const auto& [prefix, raw_size] : schemes) {
        BOOST_CHECK(form(raw_size + 1, prefix) == PQ);
        BOOST_CHECK(form(raw_size, prefix) == INVALID);
        BOOST_CHECK(form(raw_size + 2, prefix) == INVALID);
        // The size of one scheme with the prefix of another
        for (const auto& [other_prefix, other_size] : schemes) {
            if (other_prefix != prefix) BOOST_CHECK(form(other_size + 1, prefix) == INVALID);
        }
        // With a first byte that is no prefix the size has no meaning.
        BOOST_CHECK(form(raw_size + 1, 0x06) == RESERVED);
        BOOST_CHECK(form(raw_size + 1, 0x0c) == RESERVED);
    }
    for (size_t i = 0; i < 5; ++i) BOOST_CHECK(ClassifyQuantumPubKey(keys[i].pubkey) == PQ);
    BOOST_CHECK(ClassifyQuantumPubKey(keys[5].pubkey) == ECDSA);
    BOOST_CHECK(ClassifyQuantumPubKey(keys[6].pubkey) == SCHNORR);
}

BOOST_AUTO_TEST_CASE(keys_that_are_not_allowed_or_not_known)
{
    const script_verify_flags relay_flags{CONSENSUS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE};

    // The uncompressed form of a key with a valid signature
    CKey uncompressed;
    const Bytes secret(32, 0x11);
    uncompressed.Set(secret.begin(), secret.end(), /*fCompressedIn=*/false);
    const CPubKey uncompressed_pubkey{uncompressed.GetPubKey()};
    BOOST_REQUIRE_EQUAL(uncompressed_pubkey.size(), 65U);
    TestKey uncompressed_key{ECDSA()};
    uncompressed_key.pubkey.assign(uncompressed_pubkey.begin(), uncompressed_pubkey.end());
    {
        const Case c{CScript() << uncompressed_key.pubkey << OP_CHECKSIG};
        CHECK_RESULT(c.Run({c.Sign(uncompressed_key)}), SCRIPT_ERR_QUANTUM_PUBKEY);
    }

    Bytes hybrid{ECDSA().pubkey};
    hybrid[0] = 0x06;
    Bytes short_falcon{Falcon512().pubkey};
    short_falcon.pop_back();
    Bytes long_mldsa{MLDSA44().pubkey};
    long_mldsa.push_back(0x00);
    for (const Bytes& key : {Bytes{}, Bytes(65, 0x04), hybrid, short_falcon, long_mldsa, Bytes{0x07}, Bytes{0x0b, 0x01}}) {
        BOOST_TEST_CONTEXT("key of " << key.size() << " bytes") {
            const Case c{CScript() << key << OP_CHECKSIG};
            // With a signature or without one
            CHECK_RESULT(c.Run({Bytes{}}), SCRIPT_ERR_QUANTUM_PUBKEY);
            CHECK_RESULT(c.Run({Bytes{0x30, 0x01}}), SCRIPT_ERR_QUANTUM_PUBKEY);
            // Not looked at where it is not used
            const Case unused{CScript() << OP_IF << key << OP_CHECKSIG << OP_ELSE << OP_1 << OP_ENDIF};
            CHECK_RESULT(unused.Run({Bytes{}}), SCRIPT_ERR_OK);
            CHECK_RESULT(unused.Run({Bytes{}, Bytes{0x01}}), SCRIPT_ERR_QUANTUM_PUBKEY);
        }
    }

    // A form without a meaning: every signature that is not empty counts as valid.
    Bytes unknown_prefix{MLDSA44().pubkey};
    unknown_prefix[0] = 0x0c;
    for (const Bytes& key : {Bytes{0x01}, Bytes(31, 0x02), Bytes(34, 0x02), unknown_prefix, Bytes(8192, 0xff)}) {
        BOOST_TEST_CONTEXT("key of " << key.size() << " bytes") {
            const Case c{CScript() << key << OP_CHECKSIG};
            CHECK_RESULT(c.Run({Bytes{0x00}}), SCRIPT_ERR_OK);
            CHECK_RESULT(c.Run({Bytes(8192, 0x99)}), SCRIPT_ERR_OK);
            CHECK_RESULT(c.Run({Bytes{}}), SCRIPT_ERR_EVAL_FALSE);
            // Not relayed
            CHECK_RESULT(c.Run({Bytes{0x00}}, relay_flags), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
            CHECK_RESULT(c.Run({Bytes{}}, relay_flags), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
        }
    }

    // A key of a known form that is no point of the curve has no valid signature.
    Bytes no_point{0x02};
    no_point.insert(no_point.end(), 32, 0x00);
    for (const Bytes& key : {Bytes(32, 0x00), no_point}) {
        const Case c{CScript() << key << OP_CHECKSIG};
        CHECK_RESULT(c.Run({Bytes(65, 0x01)}), SCRIPT_ERR_SIG_NULLFAIL);
        CHECK_RESULT(c.Run({Bytes{}}), SCRIPT_ERR_EVAL_FALSE);
    }
}

BOOST_AUTO_TEST_CASE(if_argument)
{
    for (const opcodetype opcode : {OP_IF, OP_NOTIF}) {
        const CScript script{CScript() << opcode << OP_1 << OP_ELSE << OP_1 << OP_ENDIF};
        const Case c{script};
        CHECK_RESULT(c.Run({Bytes{}}), SCRIPT_ERR_OK);
        CHECK_RESULT(c.Run({Bytes{0x01}}), SCRIPT_ERR_OK);
        for (const Bytes& arg : {Bytes{0x00}, Bytes{0x02}, Bytes{0x80}, Bytes{0x01, 0x00}, Bytes{0x00, 0x00}, Bytes{0x01, 0x01}}) {
            CHECK_RESULT(c.Run({arg}), SCRIPT_ERR_MINIMALIF);
        }
        // In a witness v0 script this is a relay rule only.
        const Case v0{script, OP_0};
        CHECK_RESULT(v0.Run({Bytes{0x02}}), SCRIPT_ERR_OK);
        CHECK_RESULT(v0.Run({Bytes{0x02}}, CONSENSUS_FLAGS | SCRIPT_VERIFY_MINIMALIF), SCRIPT_ERR_MINIMALIF);
    }
    // An OP_IF that is not executed takes no argument.
    const Case nested{CScript() << OP_IF << OP_IF << OP_ENDIF << OP_ENDIF << OP_1};
    CHECK_RESULT(nested.Run({Bytes{}}), SCRIPT_ERR_OK);
    CHECK_RESULT(nested.Run({Bytes{0x05}, Bytes{0x01}}), SCRIPT_ERR_MINIMALIF);
}

BOOST_AUTO_TEST_CASE(multisig)
{
    const TestKey& a{MLDSA44()};
    const TestKey& b{Falcon512()};
    const TestKey& c{ECDSA()};
    const TestKey& d{Schnorr()};
    const Bytes none{};

    {
        const Case two_of_three{CScript() << OP_2 << a.pubkey << b.pubkey << c.pubkey << OP_3 << OP_CHECKMULTISIG};
        const Bytes sig_a{two_of_three.Sign(a)}, sig_b{two_of_three.Sign(b)}, sig_c{two_of_three.Sign(c)};
        CHECK_RESULT(two_of_three.Run({none, sig_a, sig_b}), SCRIPT_ERR_OK);
        CHECK_RESULT(two_of_three.Run({none, sig_a, sig_c}), SCRIPT_ERR_OK);
        CHECK_RESULT(two_of_three.Run({none, sig_b, sig_c}), SCRIPT_ERR_OK);
        // The signatures are in the order of the keys.
        CHECK_RESULT(two_of_three.Run({none, sig_c, sig_a}), SCRIPT_ERR_SIG_NULLFAIL);
        CHECK_RESULT(two_of_three.Run({none, sig_a, sig_a}), SCRIPT_ERR_SIG_NULLFAIL);
        // The extra item that the opcode takes is empty.
        CHECK_RESULT(two_of_three.Run({Bytes{0x01}, sig_a, sig_b}), SCRIPT_ERR_SIG_NULLDUMMY);
        CHECK_RESULT(two_of_three.Run({Bytes{0x00}, sig_a, sig_b}), SCRIPT_ERR_SIG_NULLDUMMY);
        // A failed check is allowed with empty signatures only.
        CHECK_RESULT(two_of_three.Run({none, none, none}), SCRIPT_ERR_EVAL_FALSE);
        CHECK_RESULT(two_of_three.Run({none, sig_a, none}), SCRIPT_ERR_SIG_NULLFAIL);
        CHECK_RESULT(two_of_three.Run({none, none, sig_c}), SCRIPT_ERR_SIG_NULLFAIL);
        Bytes bad_b{sig_b};
        bad_b[100] ^= 0x01;
        CHECK_RESULT(two_of_three.Run({none, sig_a, bad_b}), SCRIPT_ERR_SIG_NULLFAIL);
        CHECK_RESULT(two_of_three.Run({none, sig_a}), SCRIPT_ERR_INVALID_STACK_OPERATION);
    }
    {
        // A signature is tried with one key after the other.
        const Case one_of_four{CScript() << OP_1 << a.pubkey << b.pubkey << c.pubkey << d.pubkey << OP_4 << OP_CHECKMULTISIG};
        for (const TestKey* key : {&a, &b, &c, &d}) {
            CHECK_RESULT(one_of_four.Run({none, one_of_four.Sign(*key)}), SCRIPT_ERR_OK);
        }
        const Case verify{CScript() << OP_1 << a.pubkey << d.pubkey << OP_2 << OP_CHECKMULTISIGVERIFY << OP_1};
        CHECK_RESULT(verify.Run({none, verify.Sign(d)}), SCRIPT_ERR_OK);
        CHECK_RESULT(verify.Run({none, none}), SCRIPT_ERR_CHECKMULTISIGVERIFY);
    }
    {
        const Case zero_of_one{CScript() << OP_0 << a.pubkey << OP_1 << OP_CHECKMULTISIG};
        CHECK_RESULT(zero_of_one.Run({none}), SCRIPT_ERR_OK);
        CHECK_RESULT(zero_of_one.Run({Bytes{0x01}}), SCRIPT_ERR_SIG_NULLDUMMY);
    }
    {
        // Every key is looked at, also one that no signature is tried with.
        const Case bad_key{CScript() << OP_1 << c.pubkey << Bytes(65, 0x04) << OP_2 << OP_CHECKMULTISIG};
        CHECK_RESULT(bad_key.Run({none, bad_key.Sign(c)}), SCRIPT_ERR_QUANTUM_PUBKEY);
        const Case empty_key{CScript() << OP_1 << c.pubkey << Bytes{} << OP_2 << OP_CHECKMULTISIG};
        CHECK_RESULT(empty_key.Run({none, empty_key.Sign(c)}), SCRIPT_ERR_QUANTUM_PUBKEY);
    }
    {
        // A key of a form without a meaning takes every signature that is not empty.
        const Case reserved_first{CScript() << OP_1 << Bytes{0x01} << c.pubkey << OP_2 << OP_CHECKMULTISIG};
        CHECK_RESULT(reserved_first.Run({none, Bytes{0x77}}), SCRIPT_ERR_OK);
        CHECK_RESULT(reserved_first.Run({none, none}), SCRIPT_ERR_EVAL_FALSE);
        CHECK_RESULT(reserved_first.Run({none, Bytes{0x77}}, CONSENSUS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
        const Case reserved_last{CScript() << OP_1 << c.pubkey << Bytes{0x01} << OP_2 << OP_CHECKMULTISIG};
        CHECK_RESULT(reserved_last.Run({none, reserved_last.Sign(c)}), SCRIPT_ERR_OK);
        CHECK_RESULT(reserved_last.Run({none, reserved_last.Sign(c)}, CONSENSUS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
    }
    {
        // 20 keys at most, and each one counts for the limit of 201 opcodes.
        CScript twenty, twenty_one;
        twenty << OP_1;
        twenty_one << OP_1;
        for (int i = 0; i < 20; ++i) twenty << c.pubkey;
        for (int i = 0; i < 21; ++i) twenty_one << c.pubkey;
        twenty << 20 << OP_CHECKMULTISIG;
        twenty_one << 21 << OP_CHECKMULTISIG;
        const Case ok{twenty};
        CHECK_RESULT(ok.Run({none, ok.Sign(c)}), SCRIPT_ERR_OK);
        const Case too_many{twenty_one};
        CHECK_RESULT(too_many.Run({none, too_many.Sign(c)}), SCRIPT_ERR_PUBKEY_COUNT);

        CScript ops;
        for (int i = 0; i < 180; ++i) ops << OP_NOP;
        ops << OP_1;
        for (int i = 0; i < 20; ++i) ops << c.pubkey;
        ops << 20 << OP_CHECKMULTISIG; // 180 + 1 + 20 = 201
        const Case at_limit{ops};
        CHECK_RESULT(at_limit.Run({none, at_limit.Sign(c)}), SCRIPT_ERR_OK);
        CScript more_ops;
        more_ops << OP_NOP;
        more_ops.insert(more_ops.end(), ops.begin(), ops.end());
        const Case over_limit{more_ops};
        CHECK_RESULT(over_limit.Run({none, over_limit.Sign(c)}), SCRIPT_ERR_OP_COUNT);
    }
}

BOOST_AUTO_TEST_CASE(limits)
{
    // A witness item
    const CScript drop{CScript() << OP_DROP << OP_1};
    CHECK_RESULT(Case{drop}.Run({Bytes(8192, 0x01)}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{drop}.Run({Bytes(8193, 0x01)}), SCRIPT_ERR_PUSH_SIZE);
    // In a witness v0 script the limit is 520 as before.
    CHECK_RESULT(Case(drop, OP_0).Run({Bytes(520, 0x01)}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case(drop, OP_0).Run({Bytes(521, 0x01)}), SCRIPT_ERR_PUSH_SIZE);

    // An item of the script
    CHECK_RESULT(Case{CScript() << Bytes(8192, 0x01) << OP_DROP << OP_1}.Run({}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript() << Bytes(8193, 0x01) << OP_DROP << OP_1}.Run({}), SCRIPT_ERR_PUSH_SIZE);
    // also where it is not executed
    CHECK_RESULT(Case{CScript() << OP_0 << OP_IF << Bytes(8193, 0x01) << OP_ENDIF << OP_1}.Run({}), SCRIPT_ERR_PUSH_SIZE);
    CHECK_RESULT(Case(CScript() << Bytes(521, 0x01) << OP_DROP << OP_1, OP_0).Run({}), SCRIPT_ERR_PUSH_SIZE);

    // An item that the script makes
    const CScript dup_many{CScript() << OP_DUP << OP_DUP << OP_DUP << OP_2DROP << OP_2DROP << OP_1};
    CHECK_RESULT(Case{dup_many}.Run({Bytes(8192, 0x01)}), SCRIPT_ERR_OK);

    // The script
    CHECK_RESULT(Case{ScriptOfSize(65'536)}.Run({}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{ScriptOfSize(65'537)}.Run({}), SCRIPT_ERR_SCRIPT_SIZE);
    {
        // Larger than a witness v0 script can be
        CScript script;
        script << Bytes(8000, 0x01) << OP_DROP << Bytes(8000, 0x01) << OP_DROP << OP_1;
        BOOST_CHECK_GT(script.size(), size_t{MAX_SCRIPT_SIZE});
        CHECK_RESULT(Case{script}.Run({}), SCRIPT_ERR_OK);
    }
    {
        CScript v0_script;
        for (int i = 0; i < 20; ++i) v0_script << Bytes(520, 0x01) << OP_DROP;
        v0_script << OP_1;
        CHECK_RESULT(Case(v0_script, OP_0).Run({}), SCRIPT_ERR_SCRIPT_SIZE);
        CHECK_RESULT(Case(v0_script, OP_2).Run({}), SCRIPT_ERR_OK);
    }

    // 201 opcodes
    CScript ops;
    for (int i = 0; i < 201; ++i) ops << OP_NOP;
    CHECK_RESULT(Case{CScript{ops} << OP_1}.Run({}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript{ops} << OP_NOP << OP_1}.Run({}), SCRIPT_ERR_OP_COUNT);

    // 1,000 items. With an empty script nothing is executed, so the only limit
    // that can show is the one on the witness.
    CHECK_RESULT(Case{CScript{}}.Run(std::vector<Bytes>(1000, Bytes{0x01})), SCRIPT_ERR_CLEANSTACK);
    CHECK_RESULT(Case{CScript{}}.Run(std::vector<Bytes>(1001, Bytes{0x01})), SCRIPT_ERR_STACK_SIZE);
    {
        // 999 drops are more than 201 opcodes, so the items are taken off in the other way:
        // nothing is taken off and one item more does not fit.
        CHECK_RESULT(Case{CScript() << OP_1}.Run(std::vector<Bytes>(1000, Bytes{0x01})), SCRIPT_ERR_STACK_SIZE);
        CHECK_RESULT(Case{CScript() << OP_1}.Run(std::vector<Bytes>(999, Bytes{0x01})), SCRIPT_ERR_CLEANSTACK);
    }
}

BOOST_AUTO_TEST_CASE(reserved_opcodes)
{
    int reserved{0};
    for (int opcode = 0; opcode < 256; ++opcode) {
        BOOST_TEST_CONTEXT("opcode " << opcode) {
            // The opcode stands behind an OP_RETURN, where it would never be executed.
            CScript script;
            script << OP_RETURN;
            script.push_back(static_cast<unsigned char>(opcode));
            const Case c{script};
            if (IsReserved(opcode)) {
                ++reserved;
                CHECK_RESULT(c.Run({}), SCRIPT_ERR_OK);
                CHECK_RESULT(c.Run({Bytes{}, Bytes(8192, 0x01), Bytes{}}), SCRIPT_ERR_OK);
                CHECK_RESULT(c.Run({}, CONSENSUS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS), SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);
                // No limit is left either.
                CHECK_RESULT(c.Run({Bytes(8193, 0x01)}), SCRIPT_ERR_OK);
                CHECK_RESULT(c.Run(std::vector<Bytes>(1001, Bytes{0x01})), SCRIPT_ERR_OK);
            } else if (opcode >= 1 && opcode <= OP_PUSHDATA4) {
                // A push without its data
                CHECK_RESULT(c.Run({}), SCRIPT_ERR_BAD_OPCODE);
            } else {
                CHECK_RESULT(c.Run({}), SCRIPT_ERR_OP_RETURN);
            }
        }
    }
    BOOST_CHECK_EQUAL(reserved, 85);

    // The first of the two decides: a reserved opcode, or a script that cannot be read.
    const Bytes reserved_first{OP_RESERVED, OP_PUSHDATA1, 0x05};
    const Bytes unreadable_first{OP_PUSHDATA1, 0x05, OP_RESERVED};
    CHECK_RESULT(Case{CScript(reserved_first.begin(), reserved_first.end())}.Run({}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript(unreadable_first.begin(), unreadable_first.end())}.Run({}), SCRIPT_ERR_BAD_OPCODE);
    // The data of a push is no opcode.
    CHECK_RESULT(Case{CScript() << Bytes{OP_RESERVED} << OP_DROP << OP_0}.Run({}), SCRIPT_ERR_EVAL_FALSE);
    // The limit on the script is one of the rules that such a script does not have.
    {
        CScript script{ScriptOfSize(65'536)};
        script << OP_NOP;
        CHECK_RESULT(Case{script}.Run({}), SCRIPT_ERR_SCRIPT_SIZE);
        script << OP_RESERVED;
        CHECK_RESULT(Case{script}.Run({}), SCRIPT_ERR_OK);
    }

    // OP_INTERNALKEY and OP_CHECKSIGADD are among them, also with the flags that enable the opcodes of tapscript.
    for (const opcodetype opcode : {OP_INTERNALKEY, OP_CHECKSIGADD}) {
        const Case c{CScript() << opcode << OP_0};
        CHECK_RESULT(c.Run({}, CONSENSUS_FLAGS | SCRIPT_VERIFY_INTERNALKEY | SCRIPT_VERIFY_CHECKSIGFROMSTACK | SCRIPT_VERIFY_OP_CAT), SCRIPT_ERR_OK);
    }
    // In a witness v0 script the same opcodes fail as before.
    CHECK_RESULT(Case(CScript() << OP_CAT << OP_0, OP_0).Run({}), SCRIPT_ERR_DISABLED_OPCODE);
    CHECK_RESULT(Case(CScript() << OP_1 << OP_RESERVED, OP_0).Run({}), SCRIPT_ERR_BAD_OPCODE);

    // OP_CHECKSIGFROMSTACKVERIFY stays OP_NOP5, whatever the flag says.
    const CScript nop5{CScript() << OP_CHECKSIGFROMSTACKVERIFY << OP_1};
    CHECK_RESULT(Case{nop5}.Run({}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{nop5}.Run({}, CONSENSUS_FLAGS | SCRIPT_VERIFY_CHECKSIGFROMSTACK), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{nop5}.Run({}, CONSENSUS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS);
    CHECK_RESULT(Case(nop5, OP_0).Run({}, CONSENSUS_FLAGS | SCRIPT_VERIFY_CHECKSIGFROMSTACK), SCRIPT_ERR_INVALID_STACK_OPERATION);
}

BOOST_AUTO_TEST_CASE(op_cat)
{
    const Bytes a{0x01, 0x02, 0x03};
    const Bytes b{0x04, 0x05};
    const Bytes ab{0x01, 0x02, 0x03, 0x04, 0x05};
    const Bytes ba{0x04, 0x05, 0x01, 0x02, 0x03};

    // The item below the top, then the top
    CHECK_RESULT(Case{CScript() << a << b << OP_CAT << ab << OP_EQUAL}.Run({}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript() << a << b << OP_CAT << ba << OP_EQUAL}.Run({}), SCRIPT_ERR_EVAL_FALSE);
    CHECK_RESULT(Case{CScript() << OP_CAT << ab << OP_EQUAL}.Run({a, b}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript() << OP_CAT << ab << OP_EQUAL}.Run({b, a}), SCRIPT_ERR_EVAL_FALSE);
    // One item is left of the two, and nothing else of the stack is touched
    CHECK_RESULT(Case{CScript() << OP_CAT << OP_DEPTH << OP_2 << OP_EQUALVERIFY << ab << OP_EQUALVERIFY}.Run({Bytes{0x07}, a, b}), SCRIPT_ERR_OK);
    // Empty items
    CHECK_RESULT(Case{CScript() << OP_CAT << a << OP_EQUAL}.Run({a, Bytes{}}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript() << OP_CAT << a << OP_EQUAL}.Run({Bytes{}, a}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript() << OP_CAT << OP_SIZE << OP_0 << OP_EQUALVERIFY << OP_DROP << OP_1}.Run({Bytes{}, Bytes{}}), SCRIPT_ERR_OK);
    // Two items are needed
    CHECK_RESULT(Case{CScript() << OP_CAT}.Run({}), SCRIPT_ERR_INVALID_STACK_OPERATION);
    CHECK_RESULT(Case{CScript() << OP_CAT}.Run({a}), SCRIPT_ERR_INVALID_STACK_OPERATION);
    CHECK_RESULT(Case{CScript() << a << OP_TOALTSTACK << OP_CAT}.Run({b}), SCRIPT_ERR_INVALID_STACK_OPERATION);

    // The result has at most the item size of a PQ script, 8192 bytes
    const CScript sized{CScript() << OP_CAT << OP_SIZE << OP_SWAP << OP_DROP};
    for (const auto& [first, second] : {std::pair{4096, 4096}, std::pair{8192, 0}, std::pair{0, 8192}, std::pair{1, 8191}, std::pair{8191, 1}, std::pair{520, 1}, std::pair{521, 521}}) {
        BOOST_TEST_CONTEXT(first << " and " << second) {
            CHECK_RESULT(Case{CScript{sized} << int64_t{first + second} << OP_EQUAL}.Run({Bytes(first, 0x11), Bytes(second, 0x22)}), SCRIPT_ERR_OK);
        }
    }
    for (const auto& [first, second] : {std::pair{4096, 4097}, std::pair{8192, 1}, std::pair{1, 8192}, std::pair{8192, 8192}}) {
        BOOST_TEST_CONTEXT(first << " and " << second) {
            CHECK_RESULT(Case{sized}.Run({Bytes(first, 0x11), Bytes(second, 0x22)}), SCRIPT_ERR_PUSH_SIZE);
        }
    }
    // Built in steps: 13 doublings of one byte give 8192, one more byte is too much
    {
        CScript doubling;
        doubling << Bytes{0x42};
        for (int i = 0; i < 13; ++i) doubling << OP_DUP << OP_CAT;
        CHECK_RESULT(Case{CScript{doubling} << OP_SIZE << int64_t{8192} << OP_EQUALVERIFY << Bytes(8192, 0x42) << OP_EQUAL}.Run({}), SCRIPT_ERR_OK);
        CHECK_RESULT(Case{CScript{doubling} << OP_1 << OP_CAT}.Run({}), SCRIPT_ERR_PUSH_SIZE);
    }

    // The opcode is one of the at most 201 of a script
    {
        CScript script;
        script << a;
        for (int i = 0; i < 201; ++i) script << OP_0 << OP_CAT;
        CHECK_RESULT(Case{script}.Run({}), SCRIPT_ERR_OK);
        script << OP_0 << OP_CAT;
        CHECK_RESULT(Case{script}.Run({}), SCRIPT_ERR_OP_COUNT);
    }

    // A script with it has the limits of every PQ script, and it is relayed
    const CScript unused{CScript() << OP_0 << OP_IF << OP_CAT << OP_ENDIF << OP_1};
    CHECK_RESULT(Case{unused}.Run({}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{unused}.Run({}, STANDARD_SCRIPT_VERIFY_FLAGS), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript() << a << b << OP_CAT << ab << OP_EQUAL}.Run({}, STANDARD_SCRIPT_VERIFY_FLAGS), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript{unused} << OP_NIP}.Run({Bytes(8193, 0x01)}), SCRIPT_ERR_PUSH_SIZE);
    CHECK_RESULT(Case{unused}.Run(std::vector<Bytes>(1001, Bytes{0x01})), SCRIPT_ERR_STACK_SIZE);
    // The flag of the opcode in tapscript changes nothing here
    CHECK_RESULT(Case{CScript() << a << b << OP_CAT << ab << OP_EQUAL}.Run({}, CONSENSUS_FLAGS | SCRIPT_VERIFY_OP_CAT), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript() << OP_CAT}.Run({}, CONSENSUS_FLAGS | SCRIPT_VERIFY_OP_CAT), SCRIPT_ERR_INVALID_STACK_OPERATION);

    // A witness v0 script: disabled as before, also where it does not run
    CHECK_RESULT(Case(CScript() << a << b << OP_CAT << ab << OP_EQUAL, OP_0).Run({}), SCRIPT_ERR_DISABLED_OPCODE);
    CHECK_RESULT(Case(unused, OP_0).Run({}), SCRIPT_ERR_DISABLED_OPCODE);
}

BOOST_AUTO_TEST_CASE(op_sha512)
{
    BOOST_CHECK_EQUAL(static_cast<int>(OP_SHA512), 240);
    BOOST_CHECK_EQUAL(GetOpName(OP_SHA512), "OP_SHA512");
    // In tapscript the byte is still reserved
    BOOST_CHECK(IsOpSuccess(OP_SHA512));

    // The values of the standard (FIPS 180-4) for no bytes and for "abc"
    const Bytes of_nothing{ParseHex("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e")};
    const Bytes of_abc{ParseHex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")};
    const Bytes abc{'a', 'b', 'c'};
    CHECK_RESULT(Case{CScript() << OP_0 << OP_SHA512 << of_nothing << OP_EQUAL}.Run({}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript() << abc << OP_SHA512 << of_abc << OP_EQUAL}.Run({}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript() << OP_SHA512 << of_abc << OP_EQUAL}.Run({abc}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript() << abc << OP_SHA512 << of_nothing << OP_EQUAL}.Run({}), SCRIPT_ERR_EVAL_FALSE);
    // 64 bytes take the place of the item, and nothing else of the stack is touched
    CHECK_RESULT(Case{CScript() << OP_SHA512 << OP_SIZE << int64_t{64} << OP_EQUALVERIFY << OP_DROP << OP_DEPTH << OP_1 << OP_EQUALVERIFY << Bytes{0x07} << OP_EQUAL}.Run({Bytes{0x07}, abc}), SCRIPT_ERR_OK);
    // An item of the largest size, and the hash of a hash
    {
        const Bytes large(8192, 0x5a);
        Bytes once(64), twice(64);
        CSHA512().Write(large.data(), large.size()).Finalize(once.data());
        CSHA512().Write(once.data(), once.size()).Finalize(twice.data());
        CHECK_RESULT(Case{CScript() << OP_SHA512 << once << OP_EQUAL}.Run({large}), SCRIPT_ERR_OK);
        CHECK_RESULT(Case{CScript() << OP_SHA512 << OP_SHA512 << twice << OP_EQUAL}.Run({large}), SCRIPT_ERR_OK);
    }
    // An item is needed
    CHECK_RESULT(Case{CScript() << OP_SHA512}.Run({}), SCRIPT_ERR_INVALID_STACK_OPERATION);
    CHECK_RESULT(Case{CScript() << abc << OP_TOALTSTACK << OP_SHA512}.Run({}), SCRIPT_ERR_INVALID_STACK_OPERATION);

    // One of the at most 201 opcodes of a script
    {
        CScript script;
        for (int i = 0; i < 201; ++i) script << OP_SHA512;
        // The 100-byte witness item pays for the hashing.
        CHECK_RESULT(Case{script}.Run({Bytes(100, 0x5a)}), SCRIPT_ERR_OK);
        script << OP_SHA512;
        CHECK_RESULT(Case{script}.Run({Bytes(100, 0x5a)}), SCRIPT_ERR_OP_COUNT);
    }

    // With only the script in the witness, 67 + 128 * (n - 1) <= 100 * (1 + 1 + 4 + n) up to n = 23.
    const auto chain = [&](const Bytes& ops) { return Case{BuildScript(abc, CScript(ops.begin(), ops.end()))}.Run({}); };
    CHECK_RESULT(chain(Bytes(23, OP_SHA512)), SCRIPT_ERR_OK);
    CHECK_RESULT(chain(Bytes(24, OP_SHA512)), SCRIPT_ERR_QUANTUM_HASH_BUDGET);
    CHECK_RESULT(chain(Bytes(201, OP_SHA256)), SCRIPT_ERR_OK); // 96 per hash after the first

    // A script with it has the limits of every PQ script, and it is relayed
    const CScript unused{CScript() << OP_0 << OP_IF << OP_SHA512 << OP_ENDIF << OP_1};
    CHECK_RESULT(Case{unused}.Run({}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{unused}.Run({}, STANDARD_SCRIPT_VERIFY_FLAGS), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript() << abc << OP_SHA512 << of_abc << OP_EQUAL}.Run({}, STANDARD_SCRIPT_VERIFY_FLAGS), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript{unused} << OP_NIP}.Run({Bytes(8193, 0x01)}), SCRIPT_ERR_PUSH_SIZE);

    // With OP_CAT: a hash with a tag, as the signature hash of a PQ script begins
    {
        const std::string tag{"Bells/QuantumSighash/v1"};
        Bytes tag_hash(64), expected(64);
        CSHA512().Write(UCharCast(tag.data()), tag.size()).Finalize(tag_hash.data());
        CSHA512().Write(tag_hash.data(), 64).Write(tag_hash.data(), 64).Write(abc.data(), abc.size()).Finalize(expected.data());
        const CScript tagged{CScript() << Bytes(tag.begin(), tag.end()) << OP_SHA512 << OP_DUP << OP_CAT << OP_SWAP << OP_CAT << OP_SHA512 << expected << OP_EQUAL};
        CHECK_RESULT(Case{tagged}.Run({abc}), SCRIPT_ERR_OK);
        CHECK_RESULT(Case{tagged}.Run({Bytes{'a', 'b', 'd'}}), SCRIPT_ERR_EVAL_FALSE);
    }

    // A witness v0 script: an opcode without a meaning, as before; no error where it does not run
    CHECK_RESULT(Case(CScript() << abc << OP_SHA512 << of_abc << OP_EQUAL, OP_0).Run({}), SCRIPT_ERR_BAD_OPCODE);
    CHECK_RESULT(Case(unused, OP_0).Run({}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(hash_budget_exact)
{
    // Keep the witness size fixed and move one byte from the padding to the last hash.
    // OP_HASH160 and OP_HASH256 must each charge only once, for the original item.
    for (const opcodetype op : {OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256, OP_SHA512, OP_CHECKSIGFROMSTACK}) {
        BOOST_TEST_CONTEXT(GetOpName(op)) {
            CScript script{HashBudgetPrefix()};
            if (op == OP_CHECKSIGFROMSTACK) script << Schnorr().pubkey;
            script << op;
            Case c{script};
            for (size_t size : {3U, 4U}) {
                const Bytes message(size, 0x42);
                std::vector<Bytes> stack;
                if (op == OP_CHECKSIGFROMSTACK) stack.push_back(SignMessage(Schnorr(), message));
                stack.push_back(message);
                c.tx.vin[0].scriptWitness = PaddedWitness(script, stack);
                CHECK_RESULT(Verify(c.tx, c.spent, CONSENSUS_FLAGS), size == 3 ? SCRIPT_ERR_OK : SCRIPT_ERR_QUANTUM_HASH_BUDGET);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(hash_budget_exemptions)
{
    const CScript skipped{CScript() << OP_0 << OP_IF << OP_RIPEMD160 << OP_SHA1 << OP_SHA256 << OP_HASH160
                                    << OP_HASH256 << OP_SHA512 << OP_CHECKSIGFROMSTACK << OP_ENDIF};
    CheckHashCost(Case{CScript{skipped} << OP_1}, {}, 0);
    const Bytes message(8192, 0x42);
    CheckHashCost(Case{CScript() << Schnorr().pubkey << OP_CHECKSIGFROMSTACK << OP_NOT}, {Bytes{}, message}, 0);
    CheckHashCost(Case{CScript() << Bytes(2, 0x05) << OP_CHECKSIGFROMSTACK}, {Bytes{0x01}, message}, 0);
}

BOOST_AUTO_TEST_CASE(hash_budget_large_item)
{
    // M3: 78 hashes of the same 8192 bytes. The third is the first that does not fit.
    CScript script{LargeHashItem()};
    script << OP_DUP << OP_DUP;
    for (int i = 0; i < 26; ++i) {
        script << OP_3DUP;
        for (int j = 0; j < 3; ++j) script << OP_SHA512 << OP_DROP;
    }
    script << OP_2DROP;
    BOOST_REQUIRE_EQUAL(script.size(), 201U);
    const Case c{script};
    CheckHashCost(c, {}, 65 + 2 * (64 + 8192), SCRIPT_ERR_QUANTUM_HASH_BUDGET);
    CHECK_RESULT(c.Run({}, CONSENSUS_FLAGS & ~script_verify_flags{SCRIPT_VERIFY_QUANTUM}), SCRIPT_ERR_OK);
}

BOOST_FIXTURE_TEST_CASE(hash_budget_per_input, TestChain100Setup)
{
    const CScript script{HashBudgetPrefix() << OP_SHA256};
    const CScript output{OutputScript(script, OP_2)};
    const CAmount value{(m_coinbase_txns[0]->vout[0].nValue - 100'000) / 2};
    const CMutableTransaction funding{CreateValidMempoolTransaction({m_coinbase_txns[0]}, {COutPoint{m_coinbase_txns[0]->GetHash(), 0}},
        /*input_height=*/1, {coinbaseKey}, {CTxOut{value, output}, CTxOut{value, output}})};
    CreateAndProcessBlock({funding}, CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG);

    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{funding.GetHash(), 0});
    tx.vin.emplace_back(COutPoint{funding.GetHash(), 1});
    tx.vout.emplace_back(2 * value - 100'000, CScript() << OP_0 << Bytes(20, 0x01));
    // The total fits exactly, but the second input cannot use the first one's spare byte.
    tx.vin[0].scriptWitness = PaddedWitness(script, {Bytes(2, 0x42)});
    tx.vin[1].scriptWitness = PaddedWitness(script, {Bytes(4, 0x42)});
    LOCK(cs_main);
    const auto result{m_node.chainman->ProcessTransaction(MakeTransactionRef(tx))};
    BOOST_CHECK(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(result.m_state.GetRejectReason(), "mempool-script-verify-flag-failed (PQ script exceeded its hashing budget)");
    tx.vin[1].scriptWitness = PaddedWitness(script, {Bytes(3, 0x42)});
    BOOST_CHECK(m_node.chainman->ProcessTransaction(MakeTransactionRef(tx)).m_result_type == MempoolAcceptResult::ResultType::VALID);
}

BOOST_AUTO_TEST_CASE(hash_budget_other_versions)
{
    const Bytes item(520, 0x42);
    CScript script;
    for (int i = 0; i < 67; ++i) script << OP_DUP << OP_SHA256 << OP_DROP;
    CHECK_RESULT(Case(script, OP_0).Run({item}), SCRIPT_ERR_OK);
    // Neither legacy nor witness v0 nor tapscript consults a PQ counter, even at zero.
    for (const auto version : {SigVersion::BASE, SigVersion::WITNESS_V0, SigVersion::TAPSCRIPT}) {
        std::vector<Bytes> stack{item};
        ScriptExecutionData execdata;
        execdata.m_hash_budget_left_init = true;
        BOOST_CHECK(EvalScript(stack, script, CONSENSUS_FLAGS, BaseSignatureChecker{}, version, execdata));
        BOOST_CHECK_EQUAL(execdata.m_hash_budget_left, 0);
    }

    // Tapscript can also exceed 100 times the full witness size.
    for (int i = 67; i < 250; ++i) script << OP_DUP << OP_SHA256 << OP_DROP;
    const Bytes leaf(script.begin(), script.end());
    TaprootBuilder builder;
    builder.Add(/*depth=*/0, leaf, TAPROOT_LEAF_TAPSCRIPT, /*track=*/true);
    builder.Finalize(XOnlyPubKey{Schnorr().pubkey});
    const auto controls{builder.GetSpendData().scripts.at({leaf, TAPROOT_LEAF_TAPSCRIPT})};
    CMutableTransaction tx{SpendingTx()};
    tx.vin[0].scriptWitness.stack = {item, leaf, *controls.begin()};
    BOOST_CHECK_GT(250 * (64 + item.size()), 100 * ::GetSerializeSize(tx.vin[0].scriptWitness.stack));
    const CTxOut spent{12'345'678, CScript() << OP_1 << ToByteVector(builder.GetOutput())};
    CHECK_RESULT(Verify(tx, spent, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(hash_budget_intended_uses)
{
    // The eight-key proof from one_of_many_keys, with the Falcon-512 key.
    std::vector<Bytes> leaves;
    leaves.reserve(keys.size() + 1);
    for (const TestKey& key : keys) leaves.push_back(Sha256Of(Sha256Of(key.pubkey)));
    leaves.push_back(Sha256Of(Sha256Of(MakeECKey(0x33, /*schnorr=*/false).pubkey)));
    const KeyTree tree{leaves};
    const Case proof{KeyTreeScript(tree.Root(), 3)};
    const TestKey& delegate{Falcon512()};
    // Falcon signature lengths vary a little. Allow for that in the margins.
    const int64_t proof_cost{64 + 898 + 3 * (64 + 64)};
    const int64_t proof_budget{CheckHashCost(proof, TreeWitness(proof.Sign(delegate), tree.Path(0), delegate.pubkey), proof_cost)};
    BOOST_CHECK_GT(proof_budget, 120 * proof_cost);

    // Delegation from op_checksigfromstack_uses. Only the delegate key is hashed.
    const TestKey& owner{keys[4]};
    const Case grant{CScript() << OP_TUCK << owner.pubkey << OP_CHECKSIGFROMSTACK << OP_VERIFY << OP_CHECKSIG};
    const int64_t grant_cost{64 + 898};
    const int64_t grant_budget{CheckHashCost(grant, {grant.Sign(delegate), SignMessage(owner, delegate.pubkey), delegate.pubkey}, grant_cost)};
    BOOST_CHECK_GT(grant_budget, 900 * grant_cost);
}

BOOST_AUTO_TEST_CASE(op_checksigfromstack)
{
    BOOST_CHECK_EQUAL(static_cast<int>(OP_CHECKSIGFROMSTACK), 204);
    const script_verify_flags relay{STANDARD_SCRIPT_VERIFY_FLAGS};
    const Bytes message{'A', ' ', 'w', 'i', 'n', 's'};
    const Bytes other{'B', ' ', 'w', 'i', 'n', 's'};

    // What is signed: SHA-512 of the tag hash twice and the message. Fixed values, so that a
    // change of the tag or of the construction cannot pass with the signing helper of the test.
    {
        const std::string tag{"Bells/QuantumMessage/v1"};
        Bytes tag_hash(64);
        CSHA512().Write(UCharCast(tag.data()), tag.size()).Finalize(tag_hash.data());
        uint512 expected;
        CSHA512().Write(tag_hash.data(), 64).Write(tag_hash.data(), 64).Write(message.data(), message.size()).Finalize(expected.begin());
        BOOST_CHECK(QuantumMessageHash(message) == expected);
        uint512 of_nothing;
        CSHA512().Write(tag_hash.data(), 64).Write(tag_hash.data(), 64).Finalize(of_nothing.begin());
        BOOST_CHECK(QuantumMessageHash({}) == of_nothing);
        BOOST_CHECK(QuantumMessageHash(message) != QuantumMessageHash(other));
        // The same two values as bytes, computed outside of this code (also in test_framework/script.py)
        const auto hex_of = [](const uint512& hash) { return HexStr(std::span<const unsigned char>{hash.begin(), hash.size()}); };
        BOOST_CHECK_EQUAL(hex_of(QuantumMessageHash({})), "d57cb056ebb55b82e961ed7ef430339dced17932ca14a2b597711a4beb714ee3502a6b1ed17ef8c7fc651432465823fdb537a2049d6ae79aa555ec3bc6e298e0");
        BOOST_CHECK_EQUAL(hex_of(QuantumMessageHash(message)), "40b2a7177213cae3b492080d07300273a3c8f8a3aacf1da4ec730fc75bac0dc59518b31ad6a0412a5d460ecc3cfe8c57d6493c18c1a965f96ba9b65f8583aed0");
    }

    // <signature> <message> <key> OP_CHECKSIGFROMSTACK, for each of the seven kinds of key
    for (const TestKey& key : keys) {
        BOOST_TEST_CONTEXT(key.name) {
            const Case c{CScript() << key.pubkey << OP_CHECKSIGFROMSTACK};
            const Bytes sig{SignMessage(key, message)};
            CHECK_RESULT(c.Run({sig, message}), SCRIPT_ERR_OK);
            CHECK_RESULT(c.Run({sig, message}, relay), SCRIPT_ERR_OK);
            // The three items are taken and one is left
            const Case depth{CScript() << key.pubkey << OP_CHECKSIGFROMSTACK << OP_VERIFY << OP_DEPTH << OP_1 << OP_EQUALVERIFY << Bytes{0x07} << OP_EQUAL};
            CHECK_RESULT(depth.Run({Bytes{0x07}, sig, message}), SCRIPT_ERR_OK);

            // Another message, another key, a changed signature: the script fails
            CHECK_RESULT(c.Run({sig, other}), SCRIPT_ERR_SIG_NULLFAIL);
            CHECK_RESULT(c.Run({sig, Bytes{}}), SCRIPT_ERR_SIG_NULLFAIL);
            Bytes longer{message};
            longer.push_back(0x00);
            CHECK_RESULT(c.Run({sig, longer}), SCRIPT_ERR_SIG_NULLFAIL);
            Bytes changed{sig};
            changed[changed.size() / 2] ^= 0x01;
            CHECK_RESULT(c.Run({changed, message}), SCRIPT_ERR_SIG_NULLFAIL);
            Bytes shorter{sig};
            shorter.pop_back();
            CHECK_RESULT(c.Run({shorter, message}), SCRIPT_ERR_SIG_NULLFAIL);
            // No hash type byte: with one the signature is not valid
            CHECK_RESULT(c.Run({WithHashType(sig), message}), SCRIPT_ERR_SIG_NULLFAIL);
            // The empty signature leaves false and the script goes on
            CHECK_RESULT(c.Run({Bytes{}, message}), SCRIPT_ERR_EVAL_FALSE);
            CHECK_RESULT(Case{CScript() << key.pubkey << OP_CHECKSIGFROMSTACK << OP_NOT}.Run({Bytes{}, message}), SCRIPT_ERR_OK);
            CHECK_RESULT(Case{CScript() << key.pubkey << OP_CHECKSIGFROMSTACK << OP_NOT}.Run({sig, message}), SCRIPT_ERR_EVAL_FALSE);

            // The empty message and one of the largest size
            CHECK_RESULT(c.Run({SignMessage(key, {}), Bytes{}}), SCRIPT_ERR_OK);
            const Bytes large(8192, 0x6d);
            CHECK_RESULT(c.Run({SignMessage(key, large), large}), SCRIPT_ERR_OK);

            // A signature of a message is no signature of a transaction, and the other way round,
            // also when the message is the signature hash of that transaction.
            const Case checksig{CScript() << key.pubkey << OP_CHECKSIG};
            const uint512 sighash{checksig.SigHash(SIGHASH_ALL, checksig.script)};
            const Bytes sighash_bytes(sighash.begin(), sighash.end());
            const Bytes tx_sig{checksig.Sign(key)};
            CHECK_RESULT(checksig.Run({tx_sig}), SCRIPT_ERR_OK);
            CHECK_RESULT(checksig.Run({WithHashType(SignMessage(key, sighash_bytes))}), SCRIPT_ERR_SIG_NULLFAIL);
            const Bytes tx_sig_body(tx_sig.begin(), tx_sig.end() - 1);
            CHECK_RESULT(c.Run({tx_sig_body, sighash_bytes}), SCRIPT_ERR_SIG_NULLFAIL);
            CHECK_RESULT(c.Run({tx_sig, sighash_bytes}), SCRIPT_ERR_SIG_NULLFAIL);
            // An ECDSA or a Schnorr key signs the SHA256 of the 64 bytes; that hash as the message is another message
            const uint256 ec_message{QuantumECMessage(sighash)};
            CHECK_RESULT(c.Run({tx_sig_body, Bytes(ec_message.begin(), ec_message.end())}), SCRIPT_ERR_SIG_NULLFAIL);

            // The signature does not depend on the transaction or on the script around it
            Case elsewhere{CScript() << OP_NOP << key.pubkey << OP_CHECKSIGFROMSTACK};
            elsewhere.tx.nLockTime = 7;
            elsewhere.tx.vout[0].nValue = 1;
            CHECK_RESULT(elsewhere.Run({sig, message}), SCRIPT_ERR_OK);
        }
    }
    // A signature of one key is none of another key of the same kind
    {
        const TestKey second{MakeECKey(0x33, /*schnorr=*/true)};
        CHECK_RESULT(Case{CScript() << second.pubkey << OP_CHECKSIGFROMSTACK}.Run({SignMessage(Schnorr(), message), message}), SCRIPT_ERR_SIG_NULLFAIL);
        CHECK_RESULT(Case{CScript() << second.pubkey << OP_CHECKSIGFROMSTACK}.Run({SignMessage(second, message), message}), SCRIPT_ERR_OK);
    }

    // The rules of an ECDSA signature: strict DER and the lower S only
    {
        const Case c{CScript() << ECDSA().pubkey << OP_CHECKSIGFROMSTACK};
        const Bytes sig{SignMessage(ECDSA(), message)};
        CHECK_RESULT(c.Run({NegateS(sig), message}), SCRIPT_ERR_SIG_NULLFAIL);
        CHECK_RESULT(c.Run({PadR(sig), message}), SCRIPT_ERR_SIG_NULLFAIL);
        // A Schnorr signature has 64 bytes
        const Case s{CScript() << Schnorr().pubkey << OP_CHECKSIGFROMSTACK};
        Bytes sig65{SignMessage(Schnorr(), message)};
        sig65.push_back(0x00);
        CHECK_RESULT(s.Run({sig65, message}), SCRIPT_ERR_SIG_NULLFAIL);
        // A Schnorr signature of the message itself, as OP_CHECKSIGFROMSTACK checks it in tapscript, is none here
        const uint256 raw{uint256::ONE};
        Bytes raw_sig(64);
        BOOST_REQUIRE(Schnorr().ec_key.SignSchnorr(raw, raw_sig, /*merkle_root=*/nullptr, uint256::ONE));
        BOOST_REQUIRE(XOnlyPubKey{Schnorr().pubkey}.VerifySchnorr(raw, raw_sig));
        CHECK_RESULT(s.Run({raw_sig, Bytes(raw.begin(), raw.end())}), SCRIPT_ERR_SIG_NULLFAIL);
    }

    // Keys: the rules of OP_CHECKSIG. A key that is not allowed fails the script, also with no signature.
    const Bytes any_sig{0x01};
    for (const Bytes& bad : {Bytes{}, Bytes(33, 0x04), Bytes(65, 0x04), Bytes(899, 0x07), Bytes(897, 0x07), Bytes(64, 0x09)}) {
        const Case c{CScript() << bad << OP_CHECKSIGFROMSTACK};
        CHECK_RESULT(c.Run({any_sig, message}), SCRIPT_ERR_QUANTUM_PUBKEY);
        CHECK_RESULT(c.Run({Bytes{}, message}), SCRIPT_ERR_QUANTUM_PUBKEY);
    }
    // A key of an allowed form that is no key of its scheme: no signature is valid for it
    {
        const Case c{CScript() << Bytes(898, 0x07) << OP_CHECKSIGFROMSTACK};
        CHECK_RESULT(c.Run({any_sig, message}), SCRIPT_ERR_SIG_NULLFAIL);
        CHECK_RESULT(c.Run({Bytes{}, message}), SCRIPT_ERR_EVAL_FALSE);
    }
    // A key form without a meaning: any signature that is not empty passes, and it is not relayed
    for (const Bytes& unknown : {Bytes(2, 0x05), Bytes(34, 0x02), Bytes(100, 0x0c)}) {
        const Case c{CScript() << unknown << OP_CHECKSIGFROMSTACK};
        CHECK_RESULT(c.Run({any_sig, message}), SCRIPT_ERR_OK);
        CHECK_RESULT(c.Run({Bytes{}, message}), SCRIPT_ERR_EVAL_FALSE);
        CHECK_RESULT(c.Run({any_sig, message}, relay), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
        CHECK_RESULT(c.Run({Bytes{}, message}, relay), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
    }

    // Three items are needed
    const Bytes sig{SignMessage(Falcon512(), message)};
    const Case c{CScript() << Falcon512().pubkey << OP_CHECKSIGFROMSTACK};
    CHECK_RESULT(c.Run({message}), SCRIPT_ERR_INVALID_STACK_OPERATION);
    CHECK_RESULT(c.Run({}), SCRIPT_ERR_INVALID_STACK_OPERATION);
    CHECK_RESULT(Case{CScript() << OP_TOALTSTACK << Falcon512().pubkey << OP_CHECKSIGFROMSTACK}.Run({message, sig}), SCRIPT_ERR_INVALID_STACK_OPERATION);
    // The order of the three: the message under the key, the signature under the message
    CHECK_RESULT(c.Run({message, sig}), SCRIPT_ERR_SIG_NULLFAIL);

    // The flags of the opcode in tapscript change nothing, and the opcode needs none of them
    for (const script_verify_flags extra : {script_verify_flags{SCRIPT_VERIFY_CHECKSIGFROMSTACK}, script_verify_flags{SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS}}) {
        CHECK_RESULT(c.Run({sig, message}, CONSENSUS_FLAGS | extra), SCRIPT_ERR_OK);
        CHECK_RESULT(c.Run({sig, other}, CONSENSUS_FLAGS | extra), SCRIPT_ERR_SIG_NULLFAIL);
    }

    // One of the at most 201 opcodes of a script
    {
        CScript script;
        for (int i = 0; i < 200; ++i) script << OP_NOP;
        script << Falcon512().pubkey;
        CHECK_RESULT(Case{CScript{script} << OP_CHECKSIGFROMSTACK}.Run({sig, message}), SCRIPT_ERR_OK);
        CHECK_RESULT(Case{CScript{script} << OP_NOP << OP_CHECKSIGFROMSTACK}.Run({sig, message}), SCRIPT_ERR_OP_COUNT);
    }

    // OP_CHECKSIGFROMSTACKVERIFY still does nothing: a wrong signature under it is not looked at
    const CScript with_nop5{CScript() << Falcon512().pubkey << OP_CHECKSIGFROMSTACKVERIFY << OP_CHECKSIGFROMSTACK};
    CHECK_RESULT(Case{with_nop5}.Run({sig, message}), SCRIPT_ERR_OK);
    CHECK_RESULT(Case{CScript() << Falcon512().pubkey << OP_CHECKSIGFROMSTACKVERIFY << OP_2DROP << OP_DROP << OP_1}.Run({sig, other}), SCRIPT_ERR_OK);

    // In a witness v0 script the opcode has no meaning, as before
    CHECK_RESULT(Case(CScript() << Schnorr().pubkey << OP_CHECKSIGFROMSTACK, OP_0).Run({SignMessage(Schnorr(), message), message}), SCRIPT_ERR_BAD_OPCODE);
    CHECK_RESULT(Case(CScript() << Schnorr().pubkey << OP_CHECKSIGFROMSTACK, OP_0).Run({SignMessage(Schnorr(), message), message}, CONSENSUS_FLAGS | SCRIPT_VERIFY_CHECKSIGFROMSTACK), SCRIPT_ERR_BAD_OPCODE);
}

/** Two uses of OP_CHECKSIGFROMSTACK, with keys of PQ schemes. The third one, a signed transaction
 *  template, needs a chain: channel_update_with_signed_template. */
BOOST_AUTO_TEST_CASE(op_checksigfromstack_uses)
{
    const script_verify_flags relay{STANDARD_SCRIPT_VERIFY_FLAGS};
    const TestKey& owner{keys[4]};    // ML-DSA-87
    const TestKey& delegate{Falcon512()};
    const TestKey& stranger{MLDSA44()};

    // Delegation: the owner signs a key, and that key signs the transaction.
    // Witness: <delegate's signature of the transaction> <owner's signature of the delegate key> <delegate key>
    {
        const Case c{CScript() << OP_TUCK << owner.pubkey << OP_CHECKSIGFROMSTACK << OP_VERIFY << OP_CHECKSIG};
        const Bytes grant{SignMessage(owner, delegate.pubkey)};
        for (const script_verify_flags flags : {CONSENSUS_FLAGS, relay}) {
            CHECK_RESULT(c.Run({c.Sign(delegate), grant, delegate.pubkey}, flags), SCRIPT_ERR_OK);
        }
        // A key that the owner did not sign, with its own valid signature of the transaction
        CHECK_RESULT(c.Run({c.Sign(stranger), grant, stranger.pubkey}), SCRIPT_ERR_SIG_NULLFAIL);
        // The grant of the stranger to itself
        CHECK_RESULT(c.Run({c.Sign(stranger), SignMessage(stranger, stranger.pubkey), stranger.pubkey}), SCRIPT_ERR_SIG_NULLFAIL);
        // The right key without its signature of the transaction, and with a signature of another transaction
        CHECK_RESULT(c.Run({Bytes{}, grant, delegate.pubkey}), SCRIPT_ERR_EVAL_FALSE);
        Case moved{c.script};
        moved.tx.vout[0].nValue -= 1;
        CHECK_RESULT(c.Run({moved.Sign(delegate), grant, delegate.pubkey}), SCRIPT_ERR_SIG_NULLFAIL);
        // No grant
        CHECK_RESULT(c.Run({c.Sign(delegate), Bytes{}, delegate.pubkey}), SCRIPT_ERR_VERIFY);
        // The owner's signature of the transaction is no grant
        CHECK_RESULT(c.Run({c.Sign(delegate), c.Sign(owner), delegate.pubkey}), SCRIPT_ERR_SIG_NULLFAIL);
        // The grant holds for every coin of this script: it is not bound to a transaction
        Case second{c.script};
        second.tx.vin[0].prevout.n = 9;
        CHECK_RESULT(second.Run({second.Sign(delegate), grant, delegate.pubkey}), SCRIPT_ERR_OK);
    }

    // A payment that an oracle decides: Alice with "A wins" signed by the oracle, Bob with "B wins".
    // Witness: <winner's signature of the transaction> <oracle's signature> <1 for Alice, empty for Bob>
    {
        const TestKey& oracle{keys[3]}; // ML-DSA-65
        const TestKey& alice{Falcon512()};
        const TestKey& bob{keys[1]}; // Falcon-1024
        const Bytes a_wins{'A', ' ', 'w', 'i', 'n', 's'};
        const Bytes b_wins{'B', ' ', 'w', 'i', 'n', 's'};
        const Case c{CScript() << OP_IF
                               << a_wins << oracle.pubkey << OP_CHECKSIGFROMSTACK << OP_VERIFY << alice.pubkey << OP_CHECKSIG
                               << OP_ELSE
                               << b_wins << oracle.pubkey << OP_CHECKSIGFROMSTACK << OP_VERIFY << bob.pubkey << OP_CHECKSIG
                               << OP_ENDIF};
        const Bytes said_a{SignMessage(oracle, a_wins)};
        const Bytes said_b{SignMessage(oracle, b_wins)};
        for (const script_verify_flags flags : {CONSENSUS_FLAGS, relay}) {
            CHECK_RESULT(c.Run({c.Sign(alice), said_a, Bytes{0x01}}, flags), SCRIPT_ERR_OK);
            CHECK_RESULT(c.Run({c.Sign(bob), said_b, Bytes{}}, flags), SCRIPT_ERR_OK);
        }
        // Each with the other's statement, in either branch
        CHECK_RESULT(c.Run({c.Sign(alice), said_b, Bytes{0x01}}), SCRIPT_ERR_SIG_NULLFAIL);
        CHECK_RESULT(c.Run({c.Sign(bob), said_a, Bytes{}}), SCRIPT_ERR_SIG_NULLFAIL);
        CHECK_RESULT(c.Run({c.Sign(alice), said_b, Bytes{}}), SCRIPT_ERR_SIG_NULLFAIL);
        CHECK_RESULT(c.Run({c.Sign(bob), said_a, Bytes{0x01}}), SCRIPT_ERR_SIG_NULLFAIL);
        // A statement that the winner signs for itself, and no statement
        CHECK_RESULT(c.Run({c.Sign(alice), SignMessage(alice, a_wins), Bytes{0x01}}), SCRIPT_ERR_SIG_NULLFAIL);
        CHECK_RESULT(c.Run({c.Sign(alice), Bytes{}, Bytes{0x01}}), SCRIPT_ERR_VERIFY);
        // The statement without the winner's signature: the oracle alone moves nothing
        CHECK_RESULT(c.Run({Bytes{}, said_a, Bytes{0x01}}), SCRIPT_ERR_EVAL_FALSE);
        // Both statements exist: the script pays whoever spends first. The oracle has to say one thing only.
        CHECK_RESULT(c.Run({c.Sign(bob), said_b, Bytes{}}), SCRIPT_ERR_OK);
    }
}

// One of many keys without a list of them: the script holds the root of a hash tree of keys (OP_CAT).
// Witness: <signature> <neighbour> <01 if the path is the left node, else empty> ... (highest level first) <key>
BOOST_AUTO_TEST_CASE(one_of_many_keys)
{
    const script_verify_flags relay{STANDARD_SCRIPT_VERIFY_FLAGS};
    std::vector<TestKey> members{keys};
    members.push_back(MakeECKey(0x33, /*schnorr=*/false));
    BOOST_REQUIRE_EQUAL(members.size(), 8U);
    const TestKey stranger{MakeECKey(0x44, /*schnorr=*/true)};

    // A key is hashed twice, a pair of nodes once.
    std::vector<Bytes> leaves;
    leaves.reserve(members.size());
    for (const TestKey& key : members) leaves.push_back(Sha256Of(Sha256Of(key.pubkey)));
    const KeyTree tree{leaves};
    BOOST_REQUIRE_EQUAL(tree.rows.size(), 4U);
    const Case c{KeyTreeScript(tree.Root(), 3)};
    // 32 bytes of root in place of eight keys, of which the five PQ ones alone have 8,551 bytes
    BOOST_CHECK_EQUAL(c.script.size(), 57U);

    // Every key of the tree spends, each kind with its own signature
    for (size_t i = 0; i < members.size(); ++i) {
        BOOST_TEST_CONTEXT(members[i].name << " at " << i) {
            for (const script_verify_flags flags : {CONSENSUS_FLAGS, relay}) {
                CHECK_RESULT(c.Run(TreeWitness(c.Sign(members[i]), tree.Path(i), members[i].pubkey), flags), SCRIPT_ERR_OK);
            }
        }
    }

    const TestKey& falcon{members[0]};
    const std::vector<TreeStep> path{tree.Path(0)};
    const Bytes sig{c.Sign(falcon)};
    // A key that is not in the tree, with its valid signature, on the path of a member and on a path of its own making
    CHECK_RESULT(c.Run(TreeWitness(c.Sign(stranger), path, stranger.pubkey)), SCRIPT_ERR_EQUALVERIFY);
    CHECK_RESULT(c.Run(TreeWitness(c.Sign(stranger), {{leaves[1], true}, {tree.rows[1][1], true}, {tree.rows[2][1], true}}, stranger.pubkey)), SCRIPT_ERR_EQUALVERIFY);
    // A member on the path of another member
    CHECK_RESULT(c.Run(TreeWitness(c.Sign(members[2]), path, members[2].pubkey)), SCRIPT_ERR_EQUALVERIFY);
    // One side wrong, one neighbour wrong, at each level
    for (size_t level = 0; level < path.size(); ++level) {
        std::vector<TreeStep> other_side{path};
        other_side[level].left = !other_side[level].left;
        CHECK_RESULT(c.Run(TreeWitness(sig, other_side, falcon.pubkey)), SCRIPT_ERR_EQUALVERIFY);
        std::vector<TreeStep> other_neighbour{path};
        other_neighbour[level].neighbour[31] ^= 0x01;
        CHECK_RESULT(c.Run(TreeWitness(sig, other_neighbour, falcon.pubkey)), SCRIPT_ERR_EQUALVERIFY);
        // A side is the empty item or 01
        std::vector<Bytes> two{TreeWitness(sig, path, falcon.pubkey)};
        two[2 + 2 * (path.size() - 1 - level)] = Bytes{0x02};
        CHECK_RESULT(c.Run(two), SCRIPT_ERR_MINIMALIF);
    }
    // The path proves the key, not its use: a member's key with the signature of another member, with none, with one of another transaction
    CHECK_RESULT(c.Run(TreeWitness(c.Sign(members[2]), path, falcon.pubkey)), SCRIPT_ERR_SIG_NULLFAIL);
    CHECK_RESULT(c.Run(TreeWitness(Bytes{}, path, falcon.pubkey)), SCRIPT_ERR_EVAL_FALSE);
    Case moved{c.script};
    moved.tx.vout[0].nValue -= 1;
    CHECK_RESULT(c.Run(TreeWitness(moved.Sign(falcon), path, falcon.pubkey)), SCRIPT_ERR_SIG_NULLFAIL);
    // A level too few in the witness: the signature is taken for a side. A level too many: a side is taken for the signature.
    CHECK_RESULT(c.Run(TreeWitness(sig, {path[0], path[1]}, falcon.pubkey)), SCRIPT_ERR_MINIMALIF);
    CHECK_RESULT(c.Run(TreeWitness(sig, {path[0], path[1], path[2], path[2]}, falcon.pubkey)), SCRIPT_ERR_SIG_NULLFAIL);

    // The 64 bytes below a node of the tree, shown as a key. An item of 64 bytes is a key form without
    // a meaning: its check passes with any signature. Here the item does not reach the root, because the
    // script hashes a fixed number of levels: the item would need one level less than a key.
    for (const opcodetype leaf_hash : {OP_HASH256, OP_SHA256}) {
        std::vector<Bytes> hashed;
        hashed.reserve(members.size());
        for (const TestKey& key : members) hashed.push_back(leaf_hash == OP_HASH256 ? Sha256Of(Sha256Of(key.pubkey)) : Sha256Of(key.pubkey));
        const KeyTree t{hashed};
        const Case fixed{KeyTreeScript(t.Root(), 3, leaf_hash)};
        CHECK_RESULT(fixed.Run(TreeWitness(fixed.Sign(falcon), t.Path(0), falcon.pubkey)), SCRIPT_ERR_OK);
        Bytes inner{hashed[0]};
        inner.insert(inner.end(), hashed[1].begin(), hashed[1].end());
        BOOST_REQUIRE(ClassifyQuantumPubKey(inner) == QuantumKeyForm::RESERVED);
        // Its own path has two levels
        const std::vector<TreeStep> up{t.Path(0, 1)};
        BOOST_REQUIRE_EQUAL(up.size(), 2U);
        CHECK_RESULT(fixed.Run(TreeWitness(Bytes{0x00}, up, inner)), SCRIPT_ERR_MINIMALIF);
        CHECK_RESULT(fixed.Run(TreeWitness(Bytes{0x01}, up, inner)), SCRIPT_ERR_INVALID_STACK_OPERATION);
        // and no third level fits above or below it
        CHECK_RESULT(fixed.Run(TreeWitness(Bytes{0x00}, {up[0], up[1], up[1]}, inner)), SCRIPT_ERR_EQUALVERIFY);
        CHECK_RESULT(fixed.Run(TreeWitness(Bytes{0x00}, {{Bytes{}, true}, up[0], up[1]}, inner)), SCRIPT_ERR_EQUALVERIFY);
    }

    // The opcode limit of 201 gives room for 32 levels, that is 2^32 keys: six opcodes a level and six around them.
    for (const size_t levels : {size_t{32}, size_t{33}}) {
        std::vector<TreeStep> deep;
        Bytes node{leaves[0]};
        for (size_t level = 0; level < levels; ++level) {
            deep.push_back({Bytes(32, static_cast<unsigned char>(level + 1)), level % 3 != 0});
            node = TreeParent(node, deep.back());
        }
        const Case d{KeyTreeScript(node, levels)};
        const std::vector<Bytes> witness{TreeWitness(d.Sign(falcon), deep, falcon.pubkey)};
        if (levels == 32) {
            CHECK_RESULT(d.Run(witness), SCRIPT_ERR_OK);
            CHECK_RESULT(d.Run(witness, relay), SCRIPT_ERR_OK);
            // The proof: 32 neighbours with their sides
            size_t proof{0};
            for (size_t i = 1; i + 1 < witness.size(); ++i) proof += 1 + witness[i].size();
            BOOST_CHECK_EQUAL(proof, 32U * 33U + 32U + 21U);
        } else {
            CHECK_RESULT(d.Run(witness), SCRIPT_ERR_OP_COUNT);
        }
    }
}

// The same with leaves at different depths, so that a key that is used often has a short path. Each
// level is there or not: <neighbour> <side> 01, or the empty item. Now the number of hashes between
// an item and the root is the spender's choice, and the key must be told apart from a pair of nodes.
BOOST_AUTO_TEST_CASE(one_of_many_keys_at_different_depths)
{
    const script_verify_flags relay{STANDARD_SCRIPT_VERIFY_FLAGS};
    const TestKey& often{Falcon512()};
    const TestKey& seldom_1{MLDSA44()};
    const TestKey& seldom_2{Schnorr()};

    for (const opcodetype leaf_hash : {OP_HASH256, OP_SHA256}) {
        BOOST_TEST_CONTEXT((leaf_hash == OP_HASH256 ? "a key is hashed twice" : "a key is hashed once")) {
            const auto leaf = [&](const TestKey& key) { return leaf_hash == OP_HASH256 ? Sha256Of(Sha256Of(key.pubkey)) : Sha256Of(key.pubkey); };
            // root = (often, (seldom_1, seldom_2))
            const Bytes below{Sha256Of(leaf(seldom_1), leaf(seldom_2))};
            const Bytes root{Sha256Of(leaf(often), below)};
            CScript script{CScript() << OP_DUP << OP_TOALTSTACK << leaf_hash};
            for (int level = 0; level < 2; ++level) script << OP_SWAP << OP_IF << OP_SWAP << OP_IF << OP_SWAP << OP_ENDIF << OP_CAT << OP_SHA256 << OP_ENDIF;
            script << root << OP_EQUALVERIFY << OP_FROMALTSTACK << OP_CHECKSIG;
            const Case c{script};
            const Bytes yes{0x01};
            const Bytes no{};

            for (const script_verify_flags flags : {CONSENSUS_FLAGS, relay}) {
                // One level: <signature> <no second level> <neighbour> <left> <level> <key>
                CHECK_RESULT(c.Run({c.Sign(often), no, below, yes, yes, often.pubkey}, flags), SCRIPT_ERR_OK);
                // Two levels: <signature> <neighbour> <right> <level> <neighbour> <side> <level> <key>
                CHECK_RESULT(c.Run({c.Sign(seldom_1), leaf(often), no, yes, leaf(seldom_2), yes, yes, seldom_1.pubkey}, flags), SCRIPT_ERR_OK);
                CHECK_RESULT(c.Run({c.Sign(seldom_2), leaf(often), no, yes, leaf(seldom_1), no, yes, seldom_2.pubkey}, flags), SCRIPT_ERR_OK);
            }
            CHECK_RESULT(c.Run({c.Sign(seldom_1), no, below, yes, yes, seldom_1.pubkey}), SCRIPT_ERR_EQUALVERIFY);

            // The pair of nodes below the root's right side, shown as a key one level up, with a signature of one zero byte
            Bytes pair{leaf(seldom_1)};
            const Bytes right{leaf(seldom_2)};
            pair.insert(pair.end(), right.begin(), right.end());
            BOOST_REQUIRE(ClassifyQuantumPubKey(pair) == QuantumKeyForm::RESERVED);
            const std::vector<Bytes> theft{Bytes{0x00}, no, leaf(often), no, yes, pair};
            if (leaf_hash == OP_HASH256) {
                CHECK_RESULT(c.Run(theft), SCRIPT_ERR_EQUALVERIFY);
                CHECK_RESULT(c.Run(theft, relay), SCRIPT_ERR_EQUALVERIFY);
            } else {
                // Anyone spends the coin in a block. Only the relay rule for key forms without a meaning stands in the way.
                CHECK_RESULT(c.Run(theft), SCRIPT_ERR_OK);
                CHECK_RESULT(c.Run(theft, relay), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(output_form)
{
    const TestKey& key{ECDSA()};
    const Case c{CScript() << key.pubkey << OP_CHECKSIG};
    const Bytes sig{c.Sign(key)};
    const Bytes script_bytes(c.script.begin(), c.script.end());
    const script_verify_flags no_upgrades{SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM};

    const auto run = [&](const CScript& script_sig, const CScript& script_pubkey, const std::vector<Bytes>& witness, script_verify_flags flags) {
        CMutableTransaction tx{c.tx};
        tx.vin[0].scriptSig = script_sig;
        tx.vin[0].scriptWitness.stack = witness;
        return Verify(tx, CTxOut{c.spent.nValue, script_pubkey}, flags);
    };
    const CScript& output{c.spent.scriptPubKey};
    BOOST_CHECK_EQUAL(output.size(), 34U);

    CHECK_RESULT(run({}, output, {sig, script_bytes}, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    CHECK_RESULT(run({}, output, {sig, script_bytes}, CONSENSUS_FLAGS | no_upgrades), SCRIPT_ERR_OK);
    CHECK_RESULT(run({}, output, {}, CONSENSUS_FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY);
    CHECK_RESULT(run({}, output, {sig}, CONSENSUS_FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    Bytes other_script{script_bytes};
    other_script.push_back(OP_NOP);
    CHECK_RESULT(run({}, output, {sig, other_script}, CONSENSUS_FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    CHECK_RESULT(run(CScript() << OP_0, output, {sig, script_bytes}, CONSENSUS_FLAGS), SCRIPT_ERR_WITNESS_MALLEATED);

    // One true item is left.
    CHECK_RESULT(Case{CScript() << OP_1 << OP_1}.Run({}), SCRIPT_ERR_CLEANSTACK);
    CHECK_RESULT(Case{CScript() << OP_0}.Run({}), SCRIPT_ERR_EVAL_FALSE);
    CHECK_RESULT(Case{CScript{}}.Run({}), SCRIPT_ERR_CLEANSTACK);
    CHECK_RESULT(Case{CScript{}}.Run({Bytes{0x01}}), SCRIPT_ERR_OK);

    // Before the activation the output has no rules, and the mempool keeps away from it.
    const script_verify_flags before{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};
    CHECK_RESULT(run({}, output, {Bytes{0x00}}, before), SCRIPT_ERR_OK);
    CHECK_RESULT(run({}, output, {}, before), SCRIPT_ERR_OK);
    CHECK_RESULT(run({}, output, {sig, script_bytes}, before | no_upgrades), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    // The mempool has the flag of the output type at all times, and one more before the activation.
    CHECK_RESULT(run({}, output, {sig, script_bytes}, CONSENSUS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_OP_CAT_DEPLOYMENT), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    CHECK_RESULT(run({}, output, {sig, script_bytes}, STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_DISCOURAGE_OP_CAT_DEPLOYMENT), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    CHECK_RESULT(run({}, output, {sig, script_bytes}, STANDARD_SCRIPT_VERIFY_FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK((STANDARD_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_QUANTUM) != 0);
    BOOST_CHECK((MANDATORY_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_QUANTUM) == 0);

    // The form inside P2SH is not this output type.
    const CScript p2sh{CScript() << OP_HASH160 << ToByteVector(CScriptID{output}) << OP_EQUAL};
    const CScript redeem{CScript() << Bytes(output.begin(), output.end())};
    const script_verify_flags p2sh_flags{CONSENSUS_FLAGS};
    CHECK_RESULT(run(redeem, p2sh, {Bytes{0x00}}, p2sh_flags), SCRIPT_ERR_OK);
    CHECK_RESULT(run(redeem, p2sh, {sig, script_bytes}, p2sh_flags | no_upgrades), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);

    // Neither is version 2 with another size, or another version with this size.
    const uint256 program{uint256{0x33}};
    for (const CScript& other : {CScript() << OP_2 << Bytes(20, 0x33), CScript() << OP_2 << Bytes(33, 0x33), CScript() << OP_2 << Bytes(40, 0x33),
                                 CScript() << OP_3 << ToByteVector(program), CScript() << OP_16 << ToByteVector(program)}) {
        CHECK_RESULT(run({}, other, {Bytes{0x00}}, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        CHECK_RESULT(run({}, other, {Bytes{0x00}}, CONSENSUS_FLAGS | no_upgrades), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }

    // The signature check needs the data of the spent outputs.
    {
        CMutableTransaction tx{c.tx};
        tx.vin[0].scriptWitness.stack = {sig, script_bytes};
        ScriptError err;
        const MutableTransactionSignatureChecker no_data{&tx, 0, c.spent.nValue, MissingDataBehavior::FAIL};
        BOOST_CHECK(!VerifyScript({}, output, &tx.vin[0].scriptWitness, CONSENSUS_FLAGS, no_data, &err));
        CHECK_RESULT(err, SCRIPT_ERR_SIG_NULLFAIL);
    }
}

BOOST_AUTO_TEST_CASE(ecdsa_rules)
{
    const TestKey& key{ECDSA()};
    const CPubKey pubkey{key.pubkey};
    const Case c{CScript() << key.pubkey << OP_CHECKSIG};
    const Bytes good{c.Sign(key)};
    const Bytes der(good.begin(), good.end() - 1);

    // The signed message is the SHA256 of the 64-byte signature hash.
    const uint512 sighash{c.SigHash(SIGHASH_ALL, c.script)};
    uint256 message;
    CSHA256().Write(sighash.begin(), 64).Finalize(message.begin());
    BOOST_CHECK(QuantumECMessage(sighash) == message);
    BOOST_CHECK(pubkey.Verify(message, der));

    // The other S value: a signature for the curve, not for the script.
    const Bytes high_s{NegateS(der)};
    BOOST_CHECK(high_s != der);
    BOOST_CHECK(pubkey.Verify(message, high_s));
    BOOST_CHECK(!CPubKey::CheckLowS(high_s));
    CHECK_RESULT(c.Run({WithHashType(high_s)}), SCRIPT_ERR_SIG_NULLFAIL);

    // An encoding that is not strict DER
    const Bytes padded{PadR(der)};
    BOOST_CHECK(pubkey.Verify(message, padded));
    CHECK_RESULT(c.Run({WithHashType(padded)}), SCRIPT_ERR_SIG_NULLFAIL);

    // A signature for the same script in a witness v0 output
    const uint256 v0_hash{SignatureHash(c.script, c.tx, 0, SIGHASH_ALL, c.spent.nValue, SigVersion::WITNESS_V0)};
    Bytes v0_sig;
    BOOST_REQUIRE(key.ec_key.Sign(v0_hash, v0_sig));
    CHECK_RESULT(c.Run({WithHashType(v0_sig)}), SCRIPT_ERR_SIG_NULLFAIL);
    const Case v0{c.script, OP_0};
    CHECK_RESULT(v0.Run({WithHashType(v0_sig)}), SCRIPT_ERR_OK);
    // and the other way round
    CHECK_RESULT(v0.Run({good}), SCRIPT_ERR_EVAL_FALSE);
}

BOOST_AUTO_TEST_CASE(schnorr_rules)
{
    const TestKey& key{Schnorr()};
    const Case c{CScript() << key.pubkey << OP_CHECKSIG};
    const Bytes good{c.Sign(key)};
    BOOST_CHECK_EQUAL(good.size(), 65U);

    const uint512 sighash{c.SigHash(SIGHASH_ALL, c.script)};
    BOOST_CHECK(XOnlyPubKey{key.pubkey}.VerifySchnorr(QuantumECMessage(sighash), std::span{good}.first(64)));

    // The form of 64 bytes, without the hash type byte, does not exist here.
    const Bytes bare(good.begin(), good.end() - 1);
    CHECK_RESULT(c.Run({bare}), SCRIPT_ERR_SIG_NULLFAIL);
    // Nor does hash type 0.
    CHECK_RESULT(c.Run({WithHashType(bare, 0x00)}), SCRIPT_ERR_SIG_NULLFAIL);

    // A 32-byte key that starts with the prefix of a PQ scheme is a Schnorr key.
    for (unsigned char fill = 0x30; fill < 0x80; ++fill) {
        const TestKey other{MakeECKey(fill, /*schnorr=*/true)};
        if (other.pubkey[0] < 0x02 || other.pubkey[0] > 0x0b) continue;
        const Case with_prefix{CScript() << other.pubkey << OP_CHECKSIG};
        CHECK_RESULT(with_prefix.Run({with_prefix.Sign(other)}), SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(codeseparator)
{
    const TestKey& first{ECDSA()};
    const TestKey& second{Schnorr()};
    const CScript tail{CScript() << second.pubkey << OP_CHECKSIG};
    CScript script;
    script << first.pubkey << OP_CHECKSIGVERIFY << OP_CODESEPARATOR;
    script.insert(script.end(), tail.begin(), tail.end());
    const Case c{script};

    // The second signature covers the script behind the separator only.
    const Bytes sig_first{c.Sign(first, SIGHASH_ALL, script)};
    CHECK_RESULT(c.Run({c.Sign(second, SIGHASH_ALL, tail), sig_first}), SCRIPT_ERR_OK);
    CHECK_RESULT(c.Run({c.Sign(second, SIGHASH_ALL, script), sig_first}), SCRIPT_ERR_SIG_NULLFAIL);
    CHECK_RESULT(c.Run({c.Sign(second, SIGHASH_ALL, tail), c.Sign(first, SIGHASH_ALL, tail)}), SCRIPT_ERR_SIG_NULLFAIL);
}

BOOST_AUTO_TEST_CASE(signature_cache)
{
    for (const TestKey& key : keys) {
        if (!key.info) continue;
        BOOST_TEST_CONTEXT(key.name) {
            SignatureCache cache{1 << 20};
            const Case c{CScript() << key.pubkey << OP_CHECKSIG};
            const Bytes sig{c.Sign(key)};
            const Bytes body(sig.begin(), sig.end() - 1);
            const uint512 sighash{c.SigHash(SIGHASH_ALL, c.script)};

            CMutableTransaction mtx{c.tx};
            mtx.vin[0].scriptWitness.stack = {sig, Bytes(c.script.begin(), c.script.end())};
            const CTransaction tx{mtx};
            PrecomputedTransactionData txdata;
            txdata.Init(tx, std::vector<CTxOut>{c.spent});
            const auto verify = [&](bool store) {
                const CachingTransactionSignatureChecker checker{&tx, 0, c.spent.nValue, store, cache, txdata};
                return VerifyScript({}, c.spent.scriptPubKey, &tx.vin[0].scriptWitness, CONSENSUS_FLAGS, checker);
            };

            uint256 entry;
            cache.ComputeEntryQuantum(entry, sighash, body, key.pubkey);
            BOOST_CHECK(!cache.Get(entry, /*erase=*/false));
            BOOST_CHECK(verify(/*store=*/true));
            BOOST_CHECK(cache.Get(entry, /*erase=*/false));
            BOOST_CHECK(verify(/*store=*/false));

            // The entry is of the hash, of the key and of the signature.
            uint256 other;
            uint512 other_hash{sighash};
            *other_hash.begin() ^= 1;
            cache.ComputeEntryQuantum(other, other_hash, body, key.pubkey);
            BOOST_CHECK(other != entry);
            Bytes other_key{key.pubkey};
            other_key.back() ^= 1;
            cache.ComputeEntryQuantum(other, sighash, body, other_key);
            BOOST_CHECK(other != entry);
            Bytes other_body{body};
            other_body.back() ^= 1;
            cache.ComputeEntryQuantum(other, sighash, other_body, key.pubkey);
            BOOST_CHECK(other != entry);
            // It is not the entry of another kind of signature over the same bytes.
            if (body.size() >= 64) {
                uint256 schnorr_entry;
                cache.ComputeEntrySchnorr(schnorr_entry, uint256{std::span{sighash}.first(32)}, body, XOnlyPubKey{std::span{key.pubkey}.first(32)});
                BOOST_CHECK(schnorr_entry != entry);
            }

            // The cache is asked before the signature is verified: with an entry for it,
            // a signature that is not valid passes.
            Bytes bad_body{body};
            bad_body[bad_body.size() / 2] ^= 0x10;
            CMutableTransaction bad_mtx{c.tx};
            bad_mtx.vin[0].scriptWitness.stack = {WithHashType(bad_body), Bytes(c.script.begin(), c.script.end())};
            const CTransaction bad_tx{bad_mtx};
            PrecomputedTransactionData bad_txdata;
            bad_txdata.Init(bad_tx, std::vector<CTxOut>{c.spent});
            const auto verify_bad = [&] {
                const CachingTransactionSignatureChecker checker{&bad_tx, 0, c.spent.nValue, /*storeIn=*/true, cache, bad_txdata};
                return VerifyScript({}, c.spent.scriptPubKey, &bad_tx.vin[0].scriptWitness, CONSENSUS_FLAGS, checker);
            };
            BOOST_CHECK(!verify_bad());
            uint256 bad_entry;
            cache.ComputeEntryQuantum(bad_entry, sighash, bad_body, key.pubkey);
            BOOST_CHECK(!cache.Get(bad_entry, /*erase=*/false)); // a failed check stores nothing
            cache.Set(bad_entry);
            BOOST_CHECK(verify_bad());
        }
    }
}

BOOST_AUTO_TEST_CASE(sigop_count)
{
    const TestKey& a{MLDSA44()};
    const TestKey& b{ECDSA()};
    const script_verify_flags before{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};

    const auto count = [](const CScript& script, script_verify_flags flags, opcodetype version = OP_2) {
        CScriptWitness witness;
        witness.stack = {Bytes{}, Bytes(script.begin(), script.end())};
        return CountWitnessSigOps({}, OutputScript(script, version), witness, flags);
    };

    const CScript single{CScript() << a.pubkey << OP_CHECKSIG};
    const CScript verify{CScript() << a.pubkey << OP_CHECKSIGVERIFY << b.pubkey << OP_CHECKSIG};
    const CScript multi{CScript() << OP_2 << a.pubkey << b.pubkey << b.pubkey << OP_3 << OP_CHECKMULTISIG};
    const CScript multi_unknown{CScript() << OP_2 << a.pubkey << b.pubkey << OP_DUP << OP_CHECKMULTISIGVERIFY << OP_1};

    // Each signature operation costs 8, whatever its key
    BOOST_CHECK_EQUAL(QUANTUM_SIGOP_COST, 8U);
    BOOST_CHECK_EQUAL(count(single, CONSENSUS_FLAGS), 8U);
    BOOST_CHECK_EQUAL(count(CScript() << b.pubkey << OP_CHECKSIG, CONSENSUS_FLAGS), 8U);
    BOOST_CHECK_EQUAL(count(verify, CONSENSUS_FLAGS), 16U);
    BOOST_CHECK_EQUAL(count(multi, CONSENSUS_FLAGS), 24U);
    BOOST_CHECK_EQUAL(count(multi_unknown, CONSENSUS_FLAGS), 160U);
    // OP_CHECKSIGFROMSTACK is a signature operation of a PQ script, and costs the same
    const CScript from_stack{CScript() << a.pubkey << OP_CHECKSIGFROMSTACK};
    const CScript delegation{CScript() << OP_TUCK << a.pubkey << OP_CHECKSIGFROMSTACK << OP_VERIFY << OP_CHECKSIG};
    BOOST_CHECK_EQUAL(count(from_stack, CONSENSUS_FLAGS), 8U);
    BOOST_CHECK_EQUAL(count(delegation, CONSENSUS_FLAGS), 16U);
    BOOST_CHECK_EQUAL(count(CScript() << OP_0 << OP_IF << OP_CHECKSIGFROMSTACK << OP_ENDIF << OP_CHECKSIGFROMSTACK << OP_CHECKSIGFROMSTACK, CONSENSUS_FLAGS), 24U);
    BOOST_CHECK_EQUAL(from_stack.GetQuantumSigOpCount(), 1U);
    BOOST_CHECK_EQUAL(delegation.GetQuantumSigOpCount(), 2U);
    BOOST_CHECK_EQUAL(multi.GetQuantumSigOpCount(), 3U);
    // The byte of the opcode inside a push is data
    BOOST_CHECK_EQUAL(count(CScript() << Bytes(3, OP_CHECKSIGFROMSTACK) << OP_DROP << OP_1, CONSENSUS_FLAGS), 0U);
    // Counted up to where the script cannot be read, as the other operations are
    {
        CScript unreadable{CScript() << OP_CHECKSIGFROMSTACK << OP_CHECKSIG};
        unreadable.push_back(OP_PUSHDATA1);
        unreadable.push_back(0x05);
        unreadable.push_back(OP_CHECKSIGFROMSTACK);
        BOOST_CHECK_EQUAL(unreadable.GetQuantumSigOpCount(), 2U);
    }
    // Nothing before the activation, in another witness version, or for the flag of the opcode in tapscript
    BOOST_CHECK_EQUAL(count(from_stack, before), 0U);
    BOOST_CHECK_EQUAL(count(from_stack, before | SCRIPT_VERIFY_CHECKSIGFROMSTACK), 0U);
    BOOST_CHECK_EQUAL(count(from_stack, CONSENSUS_FLAGS | SCRIPT_VERIFY_CHECKSIGFROMSTACK, OP_0), 0U);
    BOOST_CHECK_EQUAL(count(from_stack, CONSENSUS_FLAGS | SCRIPT_VERIFY_CHECKSIGFROMSTACK), 8U);
    // OP_CHECKSIGFROMSTACKVERIFY does nothing in a PQ script and is not counted, whatever the flag; in a witness v0 script it is
    const CScript nop5{CScript() << OP_CHECKSIGFROMSTACKVERIFY << OP_1};
    BOOST_CHECK_EQUAL(count(nop5, CONSENSUS_FLAGS | SCRIPT_VERIFY_CHECKSIGFROMSTACK), 0U);
    BOOST_CHECK_EQUAL(count(nop5, CONSENSUS_FLAGS | SCRIPT_VERIFY_CHECKSIGFROMSTACK, OP_0), 1U);
    BOOST_CHECK_EQUAL(nop5.GetQuantumSigOpCount(), 0U);

    // Also one that does not run, and none for a script without any
    BOOST_CHECK_EQUAL(count(CScript() << OP_0 << OP_IF << OP_CHECKSIG << OP_ENDIF << OP_1, CONSENSUS_FLAGS), 8U);
    BOOST_CHECK_EQUAL(count(CScript() << OP_1, CONSENSUS_FLAGS), 0U);
    // The operations are counted as in a witness v0 script, where each costs 1
    for (const CScript& script : {single, verify, multi, multi_unknown}) {
        BOOST_CHECK_EQUAL(count(script, CONSENSUS_FLAGS), 8 * count(script, CONSENSUS_FLAGS, OP_0));
        // Nothing before the activation
        BOOST_CHECK_EQUAL(count(script, before), 0U);
        BOOST_CHECK_EQUAL(count(script, CONSENSUS_FLAGS, OP_3), 0U);
    }

    // Nothing for an empty witness, for another program size and for the form inside P2SH
    BOOST_CHECK_EQUAL(CountWitnessSigOps({}, OutputScript(single, OP_2), CScriptWitness{}, CONSENSUS_FLAGS), 0U);
    CScriptWitness witness;
    witness.stack = {Bytes{}, Bytes(single.begin(), single.end())};
    BOOST_CHECK_EQUAL(CountWitnessSigOps({}, CScript() << OP_2 << Bytes(20, 0x01), witness, CONSENSUS_FLAGS), 0U);
    const CScript output{OutputScript(single, OP_2)};
    const CScript p2sh{CScript() << OP_HASH160 << ToByteVector(CScriptID{output}) << OP_EQUAL};
    BOOST_CHECK_EQUAL(CountWitnessSigOps(CScript() << Bytes(output.begin(), output.end()), p2sh, witness, CONSENSUS_FLAGS), 0U);
}

BOOST_AUTO_TEST_CASE(relay_rules)
{
    const CScript script{CScript() << MLDSA44().pubkey << OP_CHECKSIG};
    const Bytes script_bytes(script.begin(), script.end());
    const CScript output{OutputScript(script, OP_2)};
    const Bytes program(output.begin() + 2, output.end());

    // The output has a type of its own, and the address of its witness program.
    std::vector<Bytes> solutions;
    BOOST_CHECK(Solver(output, solutions) == TxoutType::WITNESS_V2_SCRIPTHASH);
    BOOST_REQUIRE_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(solutions[0] == program);
    BOOST_CHECK_EQUAL(GetTxnOutputType(TxoutType::WITNESS_V2_SCRIPTHASH), "witness_v2_scripthash");
    TxoutType type;
    BOOST_CHECK(IsStandard(output, type));
    BOOST_CHECK(type == TxoutType::WITNESS_V2_SCRIPTHASH);
    CTxDestination dest;
    BOOST_CHECK(ExtractDestination(output, dest));
    const auto* script_hash{std::get_if<WitnessV2ScriptHash>(&dest)};
    BOOST_REQUIRE(script_hash);
    BOOST_CHECK(ToByteVector(*script_hash) == program);
    BOOST_CHECK(*script_hash == WitnessV2ScriptHash{script});
    BOOST_CHECK(IsValidDestination(dest));
    BOOST_CHECK(GetScriptForDestination(dest) == output);

    // The address: bech32m with witness version 2, the same string as before this
    // destination type existed. It decodes to the type again.
    const std::string address{EncodeDestination(dest)};
    BOOST_CHECK_EQUAL(address, EncodeDestination(WitnessUnknown{2, program}));
    // "z" is witness version 2. The unit tests run with Bitcoin's address prefix (setup_common.cpp).
    BOOST_CHECK_EQUAL(address.substr(0, 4), "bc1z");
    BOOST_CHECK_EQUAL(address.size(), 62U);
    const CTxDestination decoded{DecodeDestination(address)};
    BOOST_CHECK(std::holds_alternative<WitnessV2ScriptHash>(decoded));
    BOOST_CHECK(decoded == dest);
    BOOST_CHECK(OutputTypeFromDestination(dest) == OutputType::QUANTUM);
    // Other sizes and versions stay witness programs without a meaning.
    for (const WitnessUnknown& other : {WitnessUnknown{2, Bytes(20, 0x01)}, WitnessUnknown{2, Bytes(33, 0x01)}, WitnessUnknown{3, program}, WitnessUnknown{16, program}}) {
        const CTxDestination other_decoded{DecodeDestination(EncodeDestination(other))};
        BOOST_CHECK(std::holds_alternative<WitnessUnknown>(other_decoded));
        CTxDestination extracted;
        BOOST_CHECK(ExtractDestination(GetScriptForDestination(other), extracted));
        BOOST_CHECK(std::holds_alternative<WitnessUnknown>(extracted));
    }
    // The bech32 checksum of version 0 is not accepted for it.
    {
        std::vector<unsigned char> data{2};
        ConvertBits<8, 5, true>([&](unsigned char c) { data.push_back(c); }, program.begin(), program.end());
        BOOST_CHECK(IsValidDestinationString(bech32::Encode(bech32::Encoding::BECH32M, "bc", data)));
        BOOST_CHECK(!IsValidDestinationString(bech32::Encode(bech32::Encoding::BECH32, "bc", data)));
    }
    // What the RPCs say about it.
    const UniValue described{DescribeAddress(dest)};
    BOOST_CHECK_EQUAL(described["isscript"].get_bool(), true);
    BOOST_CHECK_EQUAL(described["iswitness"].get_bool(), true);
    BOOST_CHECK_EQUAL(described["witness_version"].getInt<int>(), 2);
    BOOST_CHECK_EQUAL(described["witness_program"].get_str(), HexStr(program));
    for (const CScript& other : {CScript() << OP_2 << Bytes(20, 0x01), CScript() << OP_2 << Bytes(33, 0x01), CScript() << OP_3 << program, CScript() << OP_16 << program}) {
        BOOST_CHECK(Solver(other, solutions) == TxoutType::WITNESS_UNKNOWN);
    }

    // Dust: the input that spends the output is counted with an ML-DSA-44 key.
    const CFeeRate rate{DUST_RELAY_TX_FEE};
    BOOST_CHECK_EQUAL(GetDustThreshold(CTxOut{0, output}, rate), 3060);
    BOOST_CHECK_EQUAL(GetDustThreshold(CTxOut{0, OutputScript(script, OP_0)}, rate), 330);
    BOOST_CHECK_EQUAL(GetDustThreshold(CTxOut{0, OutputScript(script, OP_3)}, rate), 330);
    BOOST_CHECK(IsDust(CTxOut{3059, output}, rate));
    BOOST_CHECK(!IsDust(CTxOut{3060, output}, rate));

    // The witness of a spend that is relayed
    CMutableTransaction funding;
    funding.vout = {CTxOut{COIN, output}, CTxOut{COIN, OutputScript(script, OP_0)}};
    CCoinsViewCache coins{&CoinsViewEmpty::Get()};
    AddCoins(coins, CTransaction{funding}, 0);
    const auto relayed = [&](std::vector<Bytes> stack, const Bytes& last, uint32_t n = 0) {
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vin[0].prevout = COutPoint{funding.GetHash(), n};
        tx.vout.resize(1);
        stack.push_back(last);
        tx.vin[0].scriptWitness.stack = std::move(stack);
        const CTransaction spend{tx};
        BOOST_CHECK(ValidateInputsStandardness(spend, coins).IsValid());
        return IsWitnessStandard(spend, coins);
    };
    BOOST_CHECK(relayed({Bytes(4628, 0x01)}, script_bytes));
    BOOST_CHECK(relayed({Bytes(5000, 0x01)}, script_bytes));
    BOOST_CHECK(!relayed({Bytes(5001, 0x01)}, script_bytes));
    BOOST_CHECK(!relayed({Bytes{}, Bytes(5001, 0x01), Bytes{}}, script_bytes));
    BOOST_CHECK(relayed(std::vector<Bytes>(100, Bytes{0x01}), script_bytes));
    BOOST_CHECK(!relayed(std::vector<Bytes>(101, Bytes{0x01}), script_bytes));
    BOOST_CHECK(relayed({}, Bytes(65'536, OP_NOP)));
    BOOST_CHECK(!relayed({}, Bytes(65'537, OP_NOP)));
    // The limits of a witness v0 script are the old ones.
    BOOST_CHECK(relayed({Bytes(80, 0x01)}, script_bytes, 1));
    BOOST_CHECK(!relayed({Bytes(81, 0x01)}, script_bytes, 1));
}

BOOST_FIXTURE_TEST_CASE(spend_through_mempool_and_block, TestChain100Setup)
{
    // On regtest the deployment is active from the first block.
    const CScript coinbase_script{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    const std::vector<TestKey> pq_keys{MakePQKey(pq::kMLDSA44Info), MakePQKey(pq::kFalcon512Info), MakePQKey(pq::kMLDSA87Info)};
    const auto tip = [&] { return WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash()); };
    const auto to_mempool = [&](const CMutableTransaction& tx) {
        LOCK(cs_main);
        return m_node.chainman->ProcessTransaction(MakeTransactionRef(tx));
    };

    // One output for each key, and one more for a signature that is not valid.
    std::vector<CScript> scripts;
    scripts.reserve(pq_keys.size() + 1);
    for (const TestKey& key : pq_keys) scripts.push_back(CScript() << key.pubkey << OP_CHECKSIG);
    scripts.push_back(scripts[0]);
    const CAmount fee{100'000};
    const CAmount value{(m_coinbase_txns[0]->vout[0].nValue - fee) / CAmount(scripts.size())};
    std::vector<CTxOut> outputs;
    outputs.reserve(scripts.size());
    for (const CScript& script : scripts) outputs.emplace_back(value, OutputScript(script, OP_2));
    const CMutableTransaction funding{CreateValidMempoolTransaction({m_coinbase_txns[0]}, {COutPoint{m_coinbase_txns[0]->GetHash(), 0}}, /*input_height=*/1, {coinbaseKey}, outputs)};
    const CBlock funding_block{CreateAndProcessBlock({funding}, coinbase_script)};
    BOOST_CHECK(funding_block.GetHash() == tip());

    SignatureCache& cache{m_node.chainman->m_validation_cache.m_signature_cache};
    const auto spend = [&](uint32_t n, const TestKey& key, bool valid, uint256& cache_entry) {
        Case c{scripts[n]};
        c.spent = funding.vout[n];
        c.tx.vin[0].prevout = COutPoint{funding.GetHash(), n};
        c.tx.nLockTime = 0;
        c.tx.vout = {CTxOut{value - fee, CScript() << OP_0 << Bytes(20, 0x01)}};
        Bytes sig{c.Sign(key)};
        if (!valid) sig[sig.size() / 2] ^= 0x01;
        cache.ComputeEntryQuantum(cache_entry, c.SigHash(SIGHASH_ALL, c.script), std::span{sig}.first(sig.size() - 1), key.pubkey);
        c.tx.vin[0].scriptWitness.stack = {sig, Bytes(c.script.begin(), c.script.end())};
        return c.tx;
    };

    // A signature that is not valid: not in the mempool, not in a block.
    uint256 entry;
    const CMutableTransaction bad{spend(3, pq_keys[0], /*valid=*/false, entry)};
    const MempoolAcceptResult bad_result{to_mempool(bad)};
    BOOST_CHECK(bad_result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(bad_result.m_state.GetRejectReason(), "mempool-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation)");
    BOOST_CHECK(!cache.Get(entry, /*erase=*/false));
    const uint256 tip_before{tip()};
    const CBlock bad_block{CreateAndProcessBlock({bad}, coinbase_script)};
    BOOST_CHECK(tip() == tip_before);
    BOOST_CHECK(bad_block.GetHash() != tip_before);

    // Valid signatures of three schemes: into the mempool, into the signature cache, into a block.
    std::vector<CMutableTransaction> spends;
    for (uint32_t n = 0; n < pq_keys.size(); ++n) {
        BOOST_TEST_CONTEXT(pq_keys[n].name) {
            spends.push_back(spend(n, pq_keys[n], /*valid=*/true, entry));
            BOOST_CHECK(!cache.Get(entry, /*erase=*/false));
            const MempoolAcceptResult result{to_mempool(spends.back())};
            BOOST_CHECK_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID, result.m_state.ToString());
            BOOST_CHECK(cache.Get(entry, /*erase=*/false));

            LOCK(cs_main);
            const CCoinsViewCache& view{m_node.chainman->ActiveChainstate().CoinsTip()};
            const CTransaction tx{spends.back()};
            BOOST_CHECK_EQUAL(GetTransactionSigOpCost(tx, view, STANDARD_SCRIPT_VERIFY_FLAGS), 8);
            BOOST_CHECK_EQUAL(GetTransactionSigOpCost(tx, view, STANDARD_SCRIPT_VERIFY_FLAGS & ~script_verify_flags{SCRIPT_VERIFY_QUANTUM}), 0);
        }
    }
    const CBlock block{CreateAndProcessBlock(spends, coinbase_script)};
    BOOST_CHECK(block.GetHash() == tip());
    BOOST_CHECK_EQUAL(block.vtx.size(), 1U + spends.size());
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
    LOCK(cs_main);
    for (uint32_t n = 0; n < pq_keys.size(); ++n) {
        BOOST_CHECK(!m_node.chainman->ActiveChainstate().CoinsTip().HaveCoin(COutPoint{funding.GetHash(), n}));
    }
    BOOST_CHECK(m_node.chainman->ActiveChainstate().CoinsTip().HaveCoin(COutPoint{funding.GetHash(), 3}));
}

BOOST_FIXTURE_TEST_CASE(vault_with_template_check, TestChain100Setup)
{
    // A vault made of what PQ scripts have today: OP_CHECKTEMPLATEVERIFY, a relative lock time, PQ keys.
    //   vault coin:      the hot key, into the withdrawal transaction only | the cold key, anywhere
    //   withdrawal coin: the hot key, DELAY blocks after the withdrawal    | the cold key, at once
    // Whoever steals the hot key can start a withdrawal and nothing else; the cold key takes the coin back.
    const CScript coinbase_script{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    const TestKey hot{MakePQKey(pq::kFalcon512Info)};
    const TestKey cold{MakePQKey(pq::kMLDSA44Info)};
    constexpr uint32_t DELAY{10};
    constexpr uint32_t NO_DELAY{0xfffffffd};
    const CAmount fee{100'000};
    const CAmount value{(m_coinbase_txns[0]->vout[0].nValue - fee) / 3};

    const CScript withdrawal_script{CScript() << OP_IF << int64_t{DELAY} << OP_CHECKSEQUENCEVERIFY << OP_DROP << hot.pubkey << OP_CHECKSIG
                                              << OP_ELSE << cold.pubkey << OP_CHECKSIG << OP_ENDIF};
    const CTxOut withdrawal_coin{value - fee, OutputScript(withdrawal_script, OP_2)};
    // The template (BIP 119), computed here: version 2, lock time 0, one input with NO_DELAY, the one output.
    const uint256 template_hash{[&] {
        HashWriter sequences, outputs, all;
        sequences << NO_DELAY;
        outputs << withdrawal_coin;
        all << uint32_t{2} << uint32_t{0} << uint32_t{1} << sequences.GetSHA256() << uint32_t{1} << outputs.GetSHA256() << uint32_t{0};
        return all.GetSHA256();
    }()};
    const CScript vault_script{CScript() << OP_IF << ToByteVector(template_hash) << OP_CHECKTEMPLATEVERIFY << OP_DROP << hot.pubkey << OP_CHECKSIG
                                         << OP_ELSE << cold.pubkey << OP_CHECKSIG << OP_ENDIF};
    const CTxOut vault_coin{value, OutputScript(vault_script, OP_2)};
    const CTxOut elsewhere{value - fee, CScript() << OP_0 << Bytes(20, 0x01)};
    const CTxOut elsewhere_after{value - 2 * fee, CScript() << OP_0 << Bytes(20, 0x01)};

    const auto tip = [&] { return WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash()); };
    const auto unspent = [&](const COutPoint& coin) { return WITH_LOCK(cs_main, return m_node.chainman->ActiveChainstate().CoinsTip().HaveCoin(coin)); };
    //! "" when the mempool takes the transaction, or its reason
    const auto mempool = [&](const CMutableTransaction& tx) -> std::string {
        LOCK(cs_main);
        const MempoolAcceptResult result{m_node.chainman->ProcessTransaction(MakeTransactionRef(tx))};
        return result.m_result_type == MempoolAcceptResult::ResultType::VALID ? "" : result.m_state.GetRejectReason();
    };
    //! Whether a block with the transaction becomes the tip
    const auto block_with = [&](const CMutableTransaction& tx) {
        const uint256 before{tip()};
        const CBlock block{CreateAndProcessBlock({tx}, coinbase_script)};
        BOOST_CHECK(tip() == before || tip() == block.GetHash());
        return tip() == block.GetHash();
    };
    //! Refused by the mempool for this reason, and by a block
    const auto refused = [&](const CMutableTransaction& tx, const std::string& reason) {
        BOOST_CHECK_EQUAL(mempool(tx), reason);
        BOOST_CHECK(!block_with(tx));
    };
    //! Taken by the mempool and by a block
    const auto accepted = [&](const CMutableTransaction& tx) {
        BOOST_CHECK_EQUAL(mempool(tx), "");
        BOOST_CHECK(block_with(tx));
        BOOST_CHECK(!unspent(tx.vin[0].prevout));
        BOOST_CHECK(unspent(COutPoint{tx.GetHash(), 0}));
    };
    //! A spend of a coin with one of the two keys, by the first or the second branch of its script
    const auto spend = [&](const CScript& script, const CTxOut& coin, const COutPoint& outpoint, const TestKey& key, bool first_branch, uint32_t sequence, const std::vector<CTxOut>& outputs) {
        Case c{script};
        c.spent = coin;
        c.tx.vin[0].prevout = outpoint;
        c.tx.vin[0].nSequence = sequence;
        c.tx.nLockTime = 0;
        c.tx.vout = outputs;
        c.tx.vin[0].scriptWitness.stack = {c.Sign(key), first_branch ? Bytes{1} : Bytes{}, Bytes(script.begin(), script.end())};
        return c.tx;
    };
    const std::string template_error{"mempool-script-verify-flag-failed (Script failed an OP_CHECKTEMPLATEVERIFY operation)"};
    const std::string signature_error{"mempool-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation)"};
    const std::string delay_error{"mempool-script-verify-flag-failed (Locktime requirement not satisfied)"};

    // Three vault coins
    const CMutableTransaction funding{CreateValidMempoolTransaction({m_coinbase_txns[0]}, {COutPoint{m_coinbase_txns[0]->GetHash(), 0}}, /*input_height=*/1, {coinbaseKey}, {vault_coin, vault_coin, vault_coin})};
    BOOST_REQUIRE(block_with(funding));
    const auto vault = [&](uint32_t n) { return COutPoint{funding.GetHash(), n}; };
    const auto withdraw = [&](uint32_t n) { return spend(vault_script, vault_coin, vault(n), hot, /*first_branch=*/true, NO_DELAY, {withdrawal_coin}); };

    // 1. The hot key alone takes a vault coin nowhere but into the withdrawal transaction, exactly as fixed
    refused(spend(vault_script, vault_coin, vault(0), hot, true, NO_DELAY, {elsewhere}), template_error);
    refused(spend(vault_script, vault_coin, vault(0), hot, true, NO_DELAY, {CTxOut{value - 2 * fee, withdrawal_coin.scriptPubKey}}), template_error);
    refused(spend(vault_script, vault_coin, vault(0), hot, true, NO_DELAY, {CTxOut{value - 2 * fee, withdrawal_coin.scriptPubKey}, CTxOut{fee, elsewhere.scriptPubKey}}), template_error);
    // Another sequence number (a lock time of one block, which the coin has reached)
    refused(spend(vault_script, vault_coin, vault(0), hot, true, 1, {withdrawal_coin}), template_error);
    {
        CMutableTransaction other_version{withdraw(0)};
        other_version.version = 3;
        // Signed again, so that only the template stands against it
        Case c{vault_script};
        c.spent = vault_coin;
        c.tx = other_version;
        c.tx.vin[0].scriptWitness.SetNull();
        other_version.vin[0].scriptWitness.stack[0] = c.Sign(hot);
        BOOST_CHECK(!block_with(other_version));
    }
    // By the branch of the cold key the hot key takes nothing, and the cold key cannot use the branch of the hot key
    refused(spend(vault_script, vault_coin, vault(0), hot, /*first_branch=*/false, NO_DELAY, {elsewhere}), signature_error);
    refused(spend(vault_script, vault_coin, vault(0), cold, /*first_branch=*/true, NO_DELAY, {withdrawal_coin}), signature_error);
    BOOST_CHECK(unspent(vault(0)));

    // 2. The withdrawal, and the hot key after the delay
    const CMutableTransaction withdrawal{withdraw(0)};
    accepted(withdrawal);
    const COutPoint withdrawn{withdrawal.GetHash(), 0};
    const auto hot_takes = [&](uint32_t sequence) { return spend(withdrawal_script, withdrawal_coin, withdrawn, hot, /*first_branch=*/true, sequence, {elsewhere_after}); };
    // At once: the lock time of the input stands against it, and without that lock time the script does
    refused(hot_takes(DELAY), "non-BIP68-final");
    refused(hot_takes(NO_DELAY), delay_error);
    refused(hot_takes(0), delay_error);
    // One block too early: DELAY - 2 blocks on top of the withdrawal, so the next block is the ninth after it
    mineBlocks(DELAY - 2);
    refused(hot_takes(DELAY), "non-BIP68-final");
    // A shorter lock time would be reached, but the script asks for DELAY
    refused(hot_takes(DELAY - 1), delay_error);
    BOOST_CHECK(unspent(withdrawn));
    mineBlocks(1);
    accepted(hot_takes(DELAY));

    // 3. A withdrawal that the owner did not want: the cold key takes the coin back at once
    const CMutableTransaction stolen_withdrawal{withdraw(1)};
    accepted(stolen_withdrawal);
    const COutPoint to_rescue{stolen_withdrawal.GetHash(), 0};
    refused(spend(withdrawal_script, withdrawal_coin, to_rescue, hot, /*first_branch=*/false, NO_DELAY, {elsewhere_after}), signature_error);
    refused(spend(withdrawal_script, withdrawal_coin, to_rescue, cold, /*first_branch=*/true, DELAY, {elsewhere_after}), "non-BIP68-final");
    accepted(spend(withdrawal_script, withdrawal_coin, to_rescue, cold, /*first_branch=*/false, NO_DELAY, {elsewhere_after}));

    // 4. The cold key takes a vault coin directly, anywhere
    accepted(spend(vault_script, vault_coin, vault(2), cold, /*first_branch=*/false, NO_DELAY, {elsewhere}));
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
}

BOOST_FIXTURE_TEST_CASE(channel_update_with_signed_template, TestChain100Setup)
{
    // The third use of OP_CHECKSIGFROMSTACK: two parties sign the hash of a transaction template,
    // and the template check binds the spend to it.
    //   witness: <A's signature of H> <B's signature of H> <H>
    // The signatures name no coin, so a signed state can be put on the first coin of the script or
    // on the coin that an older state made. A whole channel needs more than this script (an order
    // of the states, a delay before the money leaves); this is the part that the opcode gives.
    const CScript coinbase_script{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    const TestKey a{MakePQKey(pq::kFalcon512Info)};
    const TestKey b{MakePQKey(pq::kMLDSA44Info)};
    const TestKey stranger{MakePQKey(pq::kMLDSA65Info)};
    constexpr uint32_t SEQUENCE{0xfffffffd};
    const CAmount fee{100'000};
    const CAmount value{(m_coinbase_txns[0]->vout[0].nValue - fee) / 3};

    const CScript script{CScript() << OP_TUCK << b.pubkey << OP_CHECKSIGFROMSTACK << OP_VERIFY
                                   << OP_TUCK << a.pubkey << OP_CHECKSIGFROMSTACK << OP_VERIFY
                                   << OP_CHECKTEMPLATEVERIFY};
    const CTxOut coin{value, OutputScript(script, OP_2)};
    // The template (BIP 119), computed here: version 2, lock time 0, one input with SEQUENCE, these outputs.
    const auto template_of = [&](const std::vector<CTxOut>& outputs) {
        HashWriter sequences, outs, all;
        sequences << SEQUENCE;
        for (const CTxOut& out : outputs) outs << out;
        all << uint32_t{2} << uint32_t{0} << uint32_t{1} << sequences.GetSHA256() << uint32_t(outputs.size()) << outs.GetSHA256() << uint32_t{0};
        const uint256 hash{all.GetSHA256()};
        return Bytes(hash.begin(), hash.end());
    };
    // State 1 keeps the money in the script. State 2 pays the two parties.
    const std::vector<CTxOut> state1{CTxOut{value - fee, OutputScript(script, OP_2)}};
    const std::vector<CTxOut> state2{CTxOut{(value - 2 * fee) / 4, CScript() << OP_0 << Bytes(20, 0x0a)}, CTxOut{(value - 2 * fee) / 2, CScript() << OP_0 << Bytes(20, 0x0b)}};
    const std::vector<CTxOut> theft{CTxOut{value - 2 * fee, CScript() << OP_0 << Bytes(20, 0x0c)}};
    const Bytes h1{template_of(state1)}, h2{template_of(state2)}, h_theft{template_of(theft)};
    // What the two parties exchange: signatures of the two states, and of nothing else.
    const Bytes a1{SignMessage(a, h1)}, b1{SignMessage(b, h1)}, a2{SignMessage(a, h2)}, b2{SignMessage(b, h2)};

    const auto tip = [&] { return WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash()); };
    const auto unspent = [&](const COutPoint& outpoint) { return WITH_LOCK(cs_main, return m_node.chainman->ActiveChainstate().CoinsTip().HaveCoin(outpoint)); };
    const auto mempool = [&](const CMutableTransaction& tx) -> std::string {
        LOCK(cs_main);
        const MempoolAcceptResult result{m_node.chainman->ProcessTransaction(MakeTransactionRef(tx))};
        return result.m_result_type == MempoolAcceptResult::ResultType::VALID ? "" : result.m_state.GetRejectReason();
    };
    const auto block_with = [&](const CMutableTransaction& tx) {
        const uint256 before{tip()};
        const CBlock block{CreateAndProcessBlock({tx}, coinbase_script)};
        BOOST_CHECK(tip() == before || tip() == block.GetHash());
        return tip() == block.GetHash();
    };
    const auto refused = [&](const CMutableTransaction& tx, const std::string& error) {
        BOOST_CHECK_EQUAL(mempool(tx), "mempool-script-verify-flag-failed (" + error + ")");
        BOOST_CHECK(!block_with(tx));
        BOOST_CHECK(unspent(tx.vin[0].prevout));
    };
    const auto accepted = [&](const CMutableTransaction& tx) {
        BOOST_CHECK_EQUAL(mempool(tx), "");
        BOOST_CHECK(block_with(tx));
        BOOST_CHECK(!unspent(tx.vin[0].prevout));
        BOOST_CHECK(unspent(COutPoint{tx.GetHash(), 0}));
    };
    const auto spend = [&](const COutPoint& outpoint, const std::vector<CTxOut>& outputs, const Bytes& sig_a, const Bytes& sig_b, const Bytes& hash) {
        CMutableTransaction tx;
        tx.version = 2;
        tx.nLockTime = 0;
        tx.vin.resize(1);
        tx.vin[0].prevout = outpoint;
        tx.vin[0].nSequence = SEQUENCE;
        tx.vout = outputs;
        tx.vin[0].scriptWitness.stack = {sig_a, sig_b, hash, Bytes(script.begin(), script.end())};
        return tx;
    };
    const std::string signature_error{"Signature must be zero for failed CHECK(MULTI)SIG operation"};
    const std::string template_error{"Script failed an OP_CHECKTEMPLATEVERIFY operation"};
    const std::string verify_error{"Script failed an OP_VERIFY operation"};

    // Three coins of the script
    const CMutableTransaction funding{CreateValidMempoolTransaction({m_coinbase_txns[0]}, {COutPoint{m_coinbase_txns[0]->GetHash(), 0}}, /*input_height=*/1, {coinbaseKey}, {coin, coin, coin})};
    BOOST_REQUIRE(block_with(funding));
    const COutPoint first{funding.GetHash(), 0}, second{funding.GetHash(), 1}, third{funding.GetHash(), 2};

    // What does not move the coin
    // A transaction that nobody signed, with its own template and the signatures of state 2
    refused(spend(first, theft, a2, b2, h_theft), signature_error);
    // ... or with the template of state 2, which the transaction is not
    refused(spend(first, theft, a2, b2, h2), template_error);
    // One of the two alone: the other signature from a third key, from the same party again, or missing
    refused(spend(first, state2, a2, SignMessage(stranger, h2), h2), signature_error);
    refused(spend(first, state2, a2, a2, h2), signature_error);
    refused(spend(first, state2, SignMessage(b, h2), b2, h2), signature_error);
    refused(spend(first, state2, a2, Bytes{}, h2), verify_error);
    refused(spend(first, state2, Bytes{}, b2, h2), verify_error);
    // One party makes its own template and signs it alone
    refused(spend(first, theft, SignMessage(a, h_theft), b2, h_theft), signature_error);
    // The signatures of the two in the other order, and the signatures of another state
    refused(spend(first, state2, b2, a2, h2), signature_error);
    refused(spend(first, state2, a1, b1, h2), signature_error);

    // State 1 on the first coin, and then state 2 on the coin that state 1 made
    const CMutableTransaction update{spend(first, state1, a1, b1, h1)};
    accepted(update);
    const COutPoint after_update{update.GetHash(), 0};
    refused(spend(after_update, theft, a2, b2, h_theft), signature_error);
    accepted(spend(after_update, state2, a2, b2, h2));

    // The same two signatures put state 2 on a coin of the script directly
    accepted(spend(second, state2, a2, b2, h2));
    // ... and state 1 on any other. The signed states belong to the script and not to one coin:
    // two channels must not have the same pair of keys.
    accepted(spend(third, state1, a1, b1, h1));
}

BOOST_AUTO_TEST_SUITE_END()
