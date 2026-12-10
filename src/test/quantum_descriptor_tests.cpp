// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <addresstype.h>
#include <coins.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <key_io.h>
#include <policy/policy.h>
#include <pq/pq_api.h>
#include <pq/pq_key.h>
#include <pq/pqhd_kdf.h>
#include <pq/pqhd_params.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <serialize.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <optional>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

const std::string SEED_HEX{"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"};
// The first test vector of BIP32.
const std::string XPRV{"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"};
const std::string XPUB{"xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"};

constexpr uint32_t HARDENED{0x80000000U};

std::string Sha256Hex(std::span<const unsigned char> data)
{
    std::array<unsigned char, 32> out{};
    CSHA256().Write(data.data(), data.size()).Finalize(out.data());
    return HexStr(out);
}

CScript OutputScript(const CScript& witness_script)
{
    uint256 hash;
    CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(hash.begin());
    return CScript() << OP_2 << ToByteVector(hash);
}

pq::SecureKeyBytes Seed()
{
    const Bytes seed{ParseHex(SEED_HEX)};
    return {seed.begin(), seed.end()};
}

uint256 SeedID()
{
    const pq::SecureKeyBytes seed{Seed()};
    return pqhd::ComputeSeedID32AsUint256(std::span<const unsigned char, 32>{seed.data(), 32});
}

/** The seed id in a key expression, with a path below it. */
std::string PQHD(const std::string& path) { return "pqhd(" + SeedID().ToString() + ")/" + path; }
std::string PQHDSeed(const std::string& path) { return "pqhdseed(" + SEED_HEX + ")/" + path; }

/** The key of a path, derived here step by step and not by the descriptor. */
QuantumKey DeriveKey(const std::array<uint32_t, 6>& path)
{
    const pq::SecureKeyBytes seed{Seed()};
    const pqhd::Node master{pqhd::MakeMasterNode(std::span<const unsigned char, 32>{seed.data(), 32})};
    const auto leaf{pqhd::DerivePath(master, path)};
    BOOST_REQUIRE(leaf);
    const auto material{pqhd::DeriveLeafMaterialV1(leaf->node_secret, path)};
    BOOST_REQUIRE(material);
    const auto key{QuantumKey::FromKeyMaterial(material->scheme_id, material->stream_key.Span())};
    BOOST_REQUIRE(key);
    return *key;
}

std::array<uint32_t, 6> Path(uint32_t purpose, uint32_t coin, uint32_t scheme, uint32_t account, uint32_t change, uint32_t index)
{
    return {HARDENED | purpose, HARDENED | coin, HARDENED | scheme, HARDENED | account, HARDENED | change, HARDENED | index};
}

std::unique_ptr<Descriptor> ParseOne(const std::string& desc, FlatSigningProvider& keys)
{
    std::string error;
    auto parsed{Parse(desc, keys, error)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, desc.substr(0, 80) + ": " + error);
    return std::move(parsed[0]);
}

std::string ParseError(const std::string& desc)
{
    FlatSigningProvider keys;
    std::string error;
    BOOST_CHECK_MESSAGE(Parse(desc, keys, error).empty(), desc.substr(0, 80));
    return error;
}

std::string WithoutChecksum(const std::string& desc)
{
    BOOST_REQUIRE(desc.size() > 9 && desc[desc.size() - 9] == '#');
    return desc.substr(0, desc.size() - 9);
}

/** Spend the PQ output of `output` with the witness that `provider` can make, and check it as a block does. */
struct Spend {
    CMutableTransaction tx;
    std::vector<CTxOut> spent;

    explicit Spend(const CScript& output)
    {
        tx.version = 2;
        tx.vin.resize(1);
        tx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256{0x55}), 3};
        tx.vout.emplace_back(CAmount{5'000'000}, CScript() << OP_0 << Bytes(20, 0x88));
        spent.emplace_back(CAmount{12'500'000}, output);
    }

    bool Sign(const SigningProvider& provider)
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        const MutableTransactionSignatureCreator creator{tx, 0, spent[0].nValue, &txdata, SignOptions{}};
        SignatureData sigdata;
        const bool complete{ProduceSignature(provider, creator, spent[0].scriptPubKey, sigdata)};
        UpdateInput(tx.vin[0], sigdata);
        return complete;
    }

    ScriptError Verify() const
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent});
        const CTransaction ctx{tx};
        ScriptError error{SCRIPT_ERR_UNKNOWN_ERROR};
        const TransactionSignatureChecker checker{&ctx, 0, spent[0].nValue, txdata, MissingDataBehavior::FAIL};
        VerifyScript(ctx.vin[0].scriptSig, spent[0].scriptPubKey, &ctx.vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS, checker, &error);
        return error;
    }

    /** Size of the witness stack as it is serialized, without the count of its items. */
    int64_t WitnessSize() const
    {
        int64_t size{0};
        for (const Bytes& item : tx.vin[0].scriptWitness.stack) size += GetSizeOfCompactSize(item.size()) + item.size();
        return size;
    }
};

/** Expand at `pos` with `keys`, sign with the secret keys of the descriptor, and verify. */
void CheckSpend(const Descriptor& desc, const FlatSigningProvider& keys, int pos, const CScript& expected_witness_script, bool fixed_size_signatures)
{
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    BOOST_REQUIRE(desc.Expand(pos, keys, scripts, out));
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    BOOST_CHECK(scripts[0] == OutputScript(expected_witness_script));
    CScript found;
    BOOST_REQUIRE(out.GetCScript(CScriptID{expected_witness_script}, found));
    BOOST_CHECK(found == expected_witness_script);

    // Without the secret keys there is no signature.
    Spend unsigned_spend{scripts[0]};
    BOOST_CHECK(!unsigned_spend.Sign(out));

    desc.ExpandPrivate(pos, keys, out);
    Spend spend{scripts[0]};
    BOOST_REQUIRE(spend.Sign(out));
    BOOST_CHECK_EQUAL(ScriptErrorString(spend.Verify()), ScriptErrorString(SCRIPT_ERR_OK));
    BOOST_CHECK(spend.tx.vin[0].scriptWitness.stack.back() == Bytes(expected_witness_script.begin(), expected_witness_script.end()));

    // What the descriptor says about the size of the witness, against the witness itself.
    BOOST_CHECK_EQUAL(*desc.MaxSatisfactionElems(), static_cast<int64_t>(spend.tx.vin[0].scriptWitness.stack.size()));
    for (const bool use_max_sig : {false, true}) {
        const int64_t max_weight{*desc.MaxSatisfactionWeight(use_max_sig)};
        BOOST_CHECK_GE(max_weight, spend.WitnessSize());
        if (fixed_size_signatures && !use_max_sig) BOOST_CHECK_EQUAL(max_weight, spend.WitnessSize());
    }
    BOOST_CHECK_EQUAL(*desc.ScriptSize(), 34);
}

/** The provider of an expansion names the one PQ key of the descriptor with the seed and this path. */
void CheckOrigin(const FlatSigningProvider& out, const std::array<uint32_t, 6>& path)
{
    const Bytes pubkey{DeriveKey(path).GetPubKey().Bytes()};
    BOOST_REQUIRE_EQUAL(out.quantum_origins.size(), 1U);
    const auto& [id, origin]{*out.quantum_origins.begin()};
    BOOST_CHECK(id == QuantumPubKey{pubkey}.GetID());
    BOOST_CHECK(origin == (QuantumKeyOrigin{pubkey, SeedID(), path}));
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(quantum_descriptor_tests, BasicTestingSetup)

// The key that a descriptor gives for a path is the key of the fixed vectors of pqhd_keygen_tests.
BOOST_AUTO_TEST_CASE(keys_of_the_fixed_vectors)
{
    struct Vector {
        std::string path;
        unsigned char prefix;
        std::string pubkey_sha256;
    };
    const std::vector<Vector> vectors{
        {"10002h/762h/7h/0h/0h/0h", 0x07, "d50585e6f8ab3fde2faafa2b1737b699d37c80501a34ba86a9a23109573135e4"},
        {"10002h/762h/8h/0h/0h/0h", 0x08, "7dbd1502db6a617eadc6f39445411825792a7058861586cdcd9970441910bf4b"},
        {"10002h/762h/9h/0h/0h/0h", 0x09, "2bb4f5aaa593907412842a524c56166762b073603e320031241697f585984471"},
        {"10002h/762h/10h/2h/1h/5h", 0x0a, "8c766bc4591a086aefa87e113ad41da67f5349045f8b6de8ec16eb666333bfe8"},
        {"10002h/762h/11h/0h/0h/0h", 0x0b, "9872de585fee7cc7c6d2e994d09c2501c765bb31432c183b45fa0f5e51d7b09a"},
    };
    for (const Vector& vector : vectors) {
        FlatSigningProvider keys;
        const auto desc{ParseOne("qsh(pk(" + PQHDSeed(vector.path) + "))", keys)};
        BOOST_CHECK(!desc->IsRange());
        std::vector<CScript> scripts;
        FlatSigningProvider out;
        // A descriptor without a range gives the same script at every position.
        for (const int pos : {0, 7}) {
            BOOST_REQUIRE(desc->Expand(pos, keys, scripts, out));
            BOOST_REQUIRE_EQUAL(out.scripts.size(), 1U);
            const CScript& witness_script{out.scripts.begin()->second};
            const QuantumScriptTemplate solved{SolveQuantumScript(witness_script)};
            BOOST_REQUIRE(solved.type == QuantumScriptType::ALL_OF);
            BOOST_REQUIRE_EQUAL(solved.keys.size(), 1U);
            BOOST_CHECK_EQUAL(solved.keys[0][0], vector.prefix);
            BOOST_CHECK_EQUAL(Sha256Hex(std::span{solved.keys[0]}.subspan(1)), vector.pubkey_sha256);
            BOOST_CHECK(scripts.at(0) == OutputScript(witness_script));
        }
        // The same with the index as the range: position 5 for the fourth vector, 0 for the others.
        const size_t last_slash{vector.path.rfind('/')};
        const int index{vector.path.substr(last_slash + 1) == "5h" ? 5 : 0};
        FlatSigningProvider ranged_keys;
        const auto ranged{ParseOne("qsh(pk(" + PQHDSeed(vector.path.substr(0, last_slash) + "/*h") + "))", ranged_keys)};
        BOOST_CHECK(ranged->IsRange());
        std::vector<CScript> ranged_scripts;
        FlatSigningProvider ranged_out;
        BOOST_REQUIRE(ranged->Expand(index, ranged_keys, ranged_scripts, ranged_out));
        BOOST_CHECK(ranged_scripts == scripts);
        BOOST_REQUIRE(ranged->Expand(index + 1, ranged_keys, ranged_scripts, ranged_out));
        BOOST_CHECK(ranged_scripts != scripts);
    }
}

// The three string forms, and what a descriptor says about itself.
BOOST_AUTO_TEST_CASE(strings)
{
    const std::string path{"10002h/1h/9h/0h/0h/*h"};
    const std::string pub{"qsh(pk(" + PQHD(path) + "))"};
    const std::string prv{"qsh(pk(" + PQHDSeed(path) + "))"};

    FlatSigningProvider no_keys;
    const auto from_pub{ParseOne(pub, no_keys)};
    BOOST_CHECK(no_keys.quantum_seeds.empty());
    BOOST_CHECK_EQUAL(WithoutChecksum(from_pub->ToString()), pub);
    BOOST_CHECK_EQUAL(from_pub->ToString(), pub + "#" + GetDescriptorChecksum(pub));
    BOOST_CHECK_EQUAL(from_pub->ToCanonicalString(), from_pub->ToString());
    BOOST_CHECK_EQUAL(from_pub->ToString(/*compat_format=*/true), from_pub->ToString());
    BOOST_CHECK(from_pub->IsRange());
    BOOST_CHECK(from_pub->IsSolvable());
    BOOST_CHECK(from_pub->IsSingleType());
    BOOST_CHECK(from_pub->HasScripts());
    BOOST_CHECK(!from_pub->CanSelfExpand());
    BOOST_CHECK(from_pub->GetOutputType() == OutputType::QUANTUM);
    BOOST_CHECK(from_pub->Warnings().empty());
    BOOST_CHECK_EQUAL(from_pub->GetKeyCount(), 1U);
    BOOST_CHECK_EQUAL(from_pub->GetMaxKeyExpr(), 0U);
    BOOST_CHECK(!from_pub->HavePrivateKeys(no_keys));
    std::string str;
    BOOST_CHECK(!from_pub->ToPrivateString(no_keys, str));
    BOOST_CHECK_EQUAL(WithoutChecksum(str), pub);
    BOOST_CHECK(from_pub->ToNormalizedString(no_keys, str));
    BOOST_CHECK_EQUAL(WithoutChecksum(str), pub);
    // Without the seed and without a cache there are no scripts.
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    BOOST_CHECK(!from_pub->Expand(0, no_keys, scripts, out));
    BOOST_CHECK(out.scripts.empty());
    from_pub->ExpandPrivate(0, no_keys, out);
    BOOST_CHECK(out.quantum_keys.empty());

    // The form with the seed: the seed goes to the provider, the descriptor is the same one.
    FlatSigningProvider keys;
    const auto from_prv{ParseOne(prv, keys)};
    BOOST_REQUIRE_EQUAL(keys.quantum_seeds.size(), 1U);
    BOOST_CHECK(keys.quantum_seeds.begin()->first == SeedID());
    BOOST_CHECK(keys.quantum_seeds.begin()->second == Seed());
    BOOST_CHECK_EQUAL(from_prv->ToString(), from_pub->ToString());
    BOOST_CHECK(from_prv->HavePrivateKeys(keys));
    BOOST_CHECK(from_prv->ToPrivateString(keys, str));
    BOOST_CHECK_EQUAL(WithoutChecksum(str), prv);
    BOOST_CHECK_EQUAL(str, prv + "#" + GetDescriptorChecksum(prv));
    // The descriptor read from the public form gives it too, once the seed is at hand.
    BOOST_CHECK(from_pub->HavePrivateKeys(keys));
    BOOST_CHECK(from_pub->ToPrivateString(keys, str));
    BOOST_CHECK_EQUAL(WithoutChecksum(str), prv);
    // The seed of another id is of no use.
    FlatSigningProvider other_keys;
    other_keys.quantum_seeds.emplace(uint256{1}, Seed());
    BOOST_CHECK(!from_pub->HavePrivateKeys(other_keys));
    BOOST_CHECK(!from_pub->Expand(0, other_keys, scripts, out));

    // The apostrophe is read, and written as h.
    FlatSigningProvider tmp;
    BOOST_CHECK_EQUAL(ParseOne("qsh(pk(" + PQHD("10002'/1'/9'/0'/0'/*'") + "))", tmp)->ToString(), from_pub->ToString());
    BOOST_CHECK_EQUAL(ParseOne("qsh(pk(" + PQHD("10002'/1h/9'/0h/0'/*h") + "))", tmp)->ToString(), from_pub->ToString());

    // The checksum is checked.
    std::string error;
    BOOST_CHECK_EQUAL(Parse(from_pub->ToString(), tmp, error, /*require_checksum=*/true).size(), 1U);
    BOOST_CHECK(Parse(pub, tmp, error, /*require_checksum=*/true).empty());
    BOOST_CHECK_EQUAL(error, "Missing checksum");
    BOOST_CHECK(Parse(pub + "#aaaaaaaa", tmp, error).empty());
    BOOST_CHECK(error.starts_with("Provided checksum 'aaaaaaaa' does not match computed checksum"));

    // A PQ public key written out. No secret form.
    const QuantumKey key{DeriveKey(Path(10002, 1, 9, 0, 0, 3))};
    const std::string hex_key{HexStr(key.GetPubKey().Bytes())};
    const auto constant{ParseOne("qsh(pk(" + hex_key + "))", tmp)};
    BOOST_CHECK_EQUAL(WithoutChecksum(constant->ToString()), "qsh(pk(" + hex_key + "))");
    BOOST_CHECK(!constant->IsRange());
    BOOST_CHECK(constant->CanSelfExpand());
    BOOST_CHECK(!constant->HavePrivateKeys(keys));
    BOOST_CHECK(!constant->ToPrivateString(keys, str));
    BOOST_CHECK_EQUAL(WithoutChecksum(str), "qsh(pk(" + hex_key + "))");
    FlatSigningProvider with_key;
    with_key.quantum_keys.emplace(key.GetPubKey().GetID(), key);
    BOOST_CHECK(constant->HavePrivateKeys(with_key));
    BOOST_CHECK(!constant->ToPrivateString(with_key, str));
    BOOST_CHECK(constant->ToNormalizedString(no_keys, str));
    BOOST_CHECK_EQUAL(str, constant->ToString());

    // A secp256k1 key with a PQ key: the secret form is given when one of the two is known,
    // and every key must be known for HavePrivateKeys.
    const std::string hybrid_pub{"qsh(and(" + XPUB + "/0/*," + PQHD("10003h/1h/9h/0h/0h/*h") + "))"};
    const std::string hybrid_prv{"qsh(and(" + XPRV + "/0/*," + PQHDSeed("10003h/1h/9h/0h/0h/*h") + "))"};
    FlatSigningProvider hybrid_keys;
    const auto hybrid{ParseOne(hybrid_prv, hybrid_keys)};
    BOOST_CHECK_EQUAL(WithoutChecksum(hybrid->ToString()), hybrid_pub);
    BOOST_CHECK_EQUAL(hybrid->GetKeyCount(), 2U);
    BOOST_CHECK_EQUAL(hybrid->GetMaxKeyExpr(), 1U);
    BOOST_CHECK(hybrid->IsRange());
    BOOST_CHECK(!hybrid->CanSelfExpand());
    BOOST_CHECK_EQUAL(hybrid_keys.keys.size(), 1U);
    BOOST_CHECK_EQUAL(hybrid_keys.quantum_seeds.size(), 1U);
    BOOST_CHECK(hybrid->HavePrivateKeys(hybrid_keys));
    BOOST_CHECK(hybrid->ToPrivateString(hybrid_keys, str));
    BOOST_CHECK_EQUAL(WithoutChecksum(str), hybrid_prv);
    BOOST_CHECK(hybrid->ToNormalizedString(hybrid_keys, str));
    BOOST_CHECK_EQUAL(WithoutChecksum(str), hybrid_pub);
    FlatSigningProvider seed_only;
    seed_only.quantum_seeds = hybrid_keys.quantum_seeds;
    BOOST_CHECK(!hybrid->HavePrivateKeys(seed_only));
    BOOST_CHECK(hybrid->ToPrivateString(seed_only, str));
    BOOST_CHECK_EQUAL(WithoutChecksum(str), "qsh(and(" + XPUB + "/0/*," + PQHDSeed("10003h/1h/9h/0h/0h/*h") + "))");
    FlatSigningProvider ec_only;
    ec_only.keys = hybrid_keys.keys;
    BOOST_CHECK(!hybrid->HavePrivateKeys(ec_only));
    BOOST_CHECK(hybrid->ToPrivateString(ec_only, str));
    BOOST_CHECK_EQUAL(WithoutChecksum(str), "qsh(and(" + XPRV + "/0/*," + PQHD("10003h/1h/9h/0h/0h/*h") + "))");
    std::set<CPubKey> pubkeys;
    std::set<CExtPubKey> ext_pubs;
    hybrid->GetPubKeys(pubkeys, ext_pubs);
    BOOST_CHECK(pubkeys.empty());
    BOOST_REQUIRE_EQUAL(ext_pubs.size(), 1U);
    BOOST_CHECK_EQUAL(EncodeExtPubKey(*ext_pubs.begin()), XPUB);

    // multi()
    const std::string multi{"qsh(multi(2," + hex_key + "," + XPUB + "/1/*," + PQHD("10002h/1h/7h/0h/0h/*h") + "))"};
    const auto multisig{ParseOne(multi, tmp)};
    BOOST_CHECK_EQUAL(WithoutChecksum(multisig->ToString()), multi);
    BOOST_CHECK_EQUAL(multisig->GetKeyCount(), 3U);
    BOOST_CHECK_EQUAL(multisig->GetMaxKeyExpr(), 2U);
    // One key with a range makes the descriptor ranged; one key that needs the seed makes it need the seed.
    BOOST_CHECK(multisig->IsRange());
    BOOST_CHECK(!multisig->CanSelfExpand());
    const auto one_ranged{ParseOne("qsh(and(" + hex_key + "," + XPUB + "/1/*))", tmp)};
    BOOST_CHECK(one_ranged->IsRange());
    BOOST_CHECK(one_ranged->CanSelfExpand());
    const auto none_ranged{ParseOne("qsh(and(" + hex_key + "," + XPUB + "/1/2))", tmp)};
    BOOST_CHECK(!none_ranged->IsRange());
    BOOST_CHECK_EQUAL(*multisig->MaxSatisfactionElems(), 4);
}

// Scripts, secret keys and signatures of the three script forms.
BOOST_AUTO_TEST_CASE(output_types)
{
    // The names, and the numbers that the wallet database stores.
    BOOST_CHECK(ParseOutputType("quantum") == OutputType::QUANTUM);
    BOOST_CHECK(ParseOutputType("quantum-hybrid") == OutputType::QUANTUM_HYBRID);
    BOOST_CHECK(!ParseOutputType("quantum_hybrid"));
    BOOST_CHECK(!ParseOutputType("Quantum"));
    BOOST_CHECK_EQUAL(FormatOutputType(OutputType::QUANTUM), "quantum");
    BOOST_CHECK_EQUAL(FormatOutputType(OutputType::QUANTUM_HYBRID), "quantum-hybrid");
    BOOST_CHECK_EQUAL(FormatAllOutputTypes(), "\"legacy\", \"p2sh-segwit\", \"bech32\", \"bech32m\", \"quantum\", \"quantum-hybrid\"");
    BOOST_CHECK_EQUAL(FormatDefaultOutputTypes(), "\"legacy\", \"p2sh-segwit\", \"bech32\", \"bech32m\"");
    BOOST_CHECK_EQUAL(static_cast<int>(OutputType::LEGACY), 0);
    BOOST_CHECK_EQUAL(static_cast<int>(OutputType::P2SH_SEGWIT), 1);
    BOOST_CHECK_EQUAL(static_cast<int>(OutputType::BECH32), 2);
    BOOST_CHECK_EQUAL(static_cast<int>(OutputType::BECH32M), 3);
    BOOST_CHECK_EQUAL(static_cast<int>(OutputType::UNKNOWN), 4);
    BOOST_CHECK_EQUAL(static_cast<int>(OutputType::QUANTUM), 5);
    BOOST_CHECK_EQUAL(static_cast<int>(OutputType::QUANTUM_HYBRID), 6);
    BOOST_CHECK(IsQuantumOutputType(OutputType::QUANTUM) && IsQuantumOutputType(OutputType::QUANTUM_HYBRID));
    for (const OutputType type : OUTPUT_TYPES) BOOST_CHECK(!IsQuantumOutputType(type));
    BOOST_CHECK(!IsQuantumOutputType(OutputType::UNKNOWN));
    BOOST_CHECK_EQUAL(ALL_OUTPUT_TYPES.size(), OUTPUT_TYPES.size() + QUANTUM_OUTPUT_TYPES.size());

    const std::string pq1{PQHD("10002h/1h/9h/0h/0h/*h")};
    const std::string pq2{PQHD("10002h/1h/7h/0h/0h/*h")};
    const std::string hy{PQHD("10003h/1h/9h/0h/0h/*h")};
    const std::string hex{HexStr(DeriveKey(Path(10002, 1, 9, 0, 0, 3)).GetPubKey().Bytes())};
    const std::string ec1{XPUB + "/0/*"};
    const std::string ec2{XPUB + "/1/*"};
    const std::optional<OutputType> quantum{OutputType::QUANTUM}, hybrid{OutputType::QUANTUM_HYBRID}, none{};
    const std::vector<std::pair<std::string, std::optional<OutputType>>> cases{
        // Every key a PQ key
        {"qsh(pk(" + pq1 + "))", quantum},
        {"qsh(pk(" + hex + "))", quantum},
        {"qsh(and(" + pq1 + "," + pq2 + "))", quantum},
        {"qsh(multi(1," + pq1 + "," + pq2 + "))", quantum},
        {"qsh(multi(2," + pq1 + "," + hex + "))", quantum},
        // secp256k1 keys among them, and no spending without a PQ signature
        {"qsh(and(" + ec1 + "," + hy + "))", hybrid},
        {"qsh(and(" + hy + "," + ec1 + "))", hybrid},
        {"qsh(and(" + ec1 + "," + ec2 + "," + hy + "))", hybrid},
        {"qsh(multi(2," + ec1 + "," + hy + "))", hybrid},
        {"qsh(multi(2," + ec1 + "," + hy + "," + pq2 + "))", hybrid},
        {"qsh(multi(3," + ec1 + "," + ec2 + "," + hy + "))", hybrid},
        // secp256k1 signatures alone are enough
        {"qsh(multi(1," + ec1 + "," + hy + "))", none},
        {"qsh(multi(2," + ec1 + "," + ec2 + "," + hy + "))", none},
        {"qsh(multi(2," + ec1 + "," + ec2 + "," + hy + "," + pq2 + "))", none},
        {"qsh(pk(" + ec1 + "))", none},
        {"qsh(and(" + ec1 + "," + ec2 + "))", none},
        {"qsh(multi(2," + ec1 + "," + ec2 + "))", none},
    };
    for (const auto& [text, expected] : cases) {
        FlatSigningProvider keys;
        const auto desc{ParseOne(text, keys)};
        BOOST_CHECK_MESSAGE(desc->GetOutputType() == expected, text.substr(0, 40));
        BOOST_CHECK(desc->IsSingleType());
    }

    // A PQ address does not tell its keys: an address descriptor reports the plain type.
    const CTxDestination dest{WitnessV2ScriptHash{CScript() << DeriveKey(Path(10002, 1, 9, 0, 0, 3)).GetPubKey().Bytes() << OP_CHECKSIG}};
    BOOST_CHECK(OutputTypeFromDestination(dest) == OutputType::QUANTUM);
    FlatSigningProvider keys;
    BOOST_CHECK(ParseOne("addr(" + EncodeDestination(dest) + ")", keys)->GetOutputType() == OutputType::QUANTUM);
}

BOOST_AUTO_TEST_CASE(expand_and_sign)
{
    // One key of every scheme, with the keys of two positions.
    for (const pq::SchemeInfo* info : pq::kKnownSchemes) {
        FlatSigningProvider keys;
        const auto desc{ParseOne(strprintf("qsh(pk(%s))", PQHDSeed(strprintf("10002h/1h/%uh/3h/1h/*h", info->prefix))), keys)};
        for (const int pos : {0, 2}) {
            const QuantumKey key{DeriveKey(Path(10002, 1, info->prefix, 3, 1, pos))};
            BOOST_CHECK(key.Scheme() == info);
            const bool fixed_size{info->sig_bytes_max == info->sig_bytes_sign_max};
            CheckSpend(*desc, keys, pos, CScript() << key.GetPubKey().Bytes() << OP_CHECKSIG, fixed_size);
        }
        BOOST_CHECK_EQUAL(*desc->MaxSatisfactionElems(), 2);
        // The size: the witness script with its length, and the signature with its hash type byte and its length.
        // A signer of another program may give the longest signature that the scheme allows.
        const int64_t script_size = 3 + (1 + info->pubkey_bytes) + 1;
        const int64_t own_sig = info->sig_bytes_sign_max + 1, any_sig = info->sig_bytes_max + 1;
        BOOST_CHECK_EQUAL(*desc->MaxSatisfactionWeight(/*use_max_sig=*/false), 3 + script_size + 3 + own_sig);
        BOOST_CHECK_EQUAL(*desc->MaxSatisfactionWeight(/*use_max_sig=*/true), 3 + script_size + 3 + any_sig);
        BOOST_CHECK_GE(any_sig, own_sig);
    }
    {
        // A secp256k1 key alone: 35 bytes of script, and an ECDSA signature of 71 bytes, or 72 from another signer.
        FlatSigningProvider keys;
        const auto desc{ParseOne("qsh(pk(" + XPRV + "/0/*))", keys)};
        BOOST_CHECK_EQUAL(*desc->MaxSatisfactionWeight(/*use_max_sig=*/false), 1 + 35 + 1 + 71);
        BOOST_CHECK_EQUAL(*desc->MaxSatisfactionWeight(/*use_max_sig=*/true), 1 + 35 + 1 + 72);
        CExtKey master{DecodeExtKey(XPRV)};
        CExtKey branch, child;
        BOOST_REQUIRE(master.Derive(branch, 0));
        BOOST_REQUIRE(branch.Derive(child, 6));
        CheckSpend(*desc, keys, 6, CScript() << ToByteVector(child.key.GetPubKey()) << OP_CHECKSIG, /*fixed_size_signatures=*/false);
    }

    // A secp256k1 key and a PQ key: both must sign.
    {
        FlatSigningProvider keys;
        const auto desc{ParseOne("qsh(and(" + XPRV + "/0/*," + PQHDSeed("10003h/1h/9h/0h/0h/*h") + "))", keys)};
        CExtKey master{DecodeExtKey(XPRV)};
        CExtKey branch, child;
        BOOST_REQUIRE(master.Derive(branch, 0));
        BOOST_REQUIRE(branch.Derive(child, 4));
        const QuantumKey key{DeriveKey(Path(10003, 1, 9, 0, 0, 4))};
        const CScript script{CScript() << ToByteVector(child.key.GetPubKey()) << OP_CHECKSIGVERIFY << key.GetPubKey().Bytes() << OP_CHECKSIG};
        CheckSpend(*desc, keys, 4, script, /*fixed_size_signatures=*/false);
        BOOST_CHECK_EQUAL(*desc->MaxSatisfactionElems(), 3);

        // With one of the two secrets there is no complete witness.
        for (const bool with_seed : {false, true}) {
            FlatSigningProvider part;
            if (with_seed) part.quantum_seeds = keys.quantum_seeds; else part.keys = keys.keys;
            std::vector<CScript> scripts;
            FlatSigningProvider out;
            // The public keys of the script still need both secrets here: nothing is cached.
            BOOST_REQUIRE(desc->Expand(4, keys, scripts, out));
            desc->ExpandPrivate(4, part, out);
            BOOST_CHECK_EQUAL(out.quantum_keys.size(), with_seed ? 1U : 0U);
            BOOST_CHECK_EQUAL(out.keys.size(), with_seed ? 0U : 1U);
            Spend spend{scripts.at(0)};
            BOOST_CHECK(!spend.Sign(out));
        }
    }

    // Two of three: a key written out, a secp256k1 key and a key of the seed.
    {
        const QuantumKey written{DeriveKey(Path(10002, 1, 11, 0, 0, 9))};
        FlatSigningProvider keys;
        const auto desc{ParseOne("qsh(multi(2," + HexStr(written.GetPubKey().Bytes()) + "," + XPRV + "/1/*," + PQHDSeed("10002h/1h/9h/0h/0h/*h") + "))", keys)};
        CExtKey master{DecodeExtKey(XPRV)};
        CExtKey branch, child;
        BOOST_REQUIRE(master.Derive(branch, 1));
        BOOST_REQUIRE(branch.Derive(child, 1));
        const QuantumKey key{DeriveKey(Path(10002, 1, 9, 0, 0, 1))};
        const CScript script{CScript() << OP_2 << written.GetPubKey().Bytes() << ToByteVector(child.key.GetPubKey()) << key.GetPubKey().Bytes() << OP_3 << OP_CHECKMULTISIG};
        // The secret of the written key is not known: the two others sign.
        CheckSpend(*desc, keys, 1, script, /*fixed_size_signatures=*/false);
    }

    // The sizes of multi() count the largest signatures.
    {
        const QuantumKey small{DeriveKey(Path(10002, 1, 9, 0, 0, 0))};
        const QuantumKey large{DeriveKey(Path(10002, 1, 11, 0, 0, 0))};
        FlatSigningProvider keys;
        const std::string small_hex{HexStr(small.GetPubKey().Bytes())}, large_hex{HexStr(large.GetPubKey().Bytes())};
        const auto one_of_two{ParseOne("qsh(multi(1," + small_hex + "," + large_hex + "))", keys)};
        const auto reversed{ParseOne("qsh(multi(1," + large_hex + "," + small_hex + "))", keys)};
        const int64_t small_sig = small.Scheme()->sig_bytes_sign_max + 1, large_sig = large.Scheme()->sig_bytes_sign_max + 1;
        // multi(): the two numbers, the two keys and the opcode.
        const int64_t script_size{1 + (3 + 1313) + (3 + 2593) + 1 + 1};
        BOOST_CHECK_EQUAL(*one_of_two->MaxSatisfactionWeight(false), 3 + script_size + 1 + 3 + large_sig);
        BOOST_CHECK_EQUAL(*reversed->MaxSatisfactionWeight(false), *one_of_two->MaxSatisfactionWeight(false));
        BOOST_CHECK_EQUAL(*one_of_two->MaxSatisfactionElems(), 3);
        const auto two_of_two{ParseOne("qsh(multi(2," + small_hex + "," + large_hex + "))", keys)};
        BOOST_CHECK_EQUAL(*two_of_two->MaxSatisfactionWeight(false), 3 + script_size + 1 + 3 + large_sig + 3 + small_sig);
        const auto both{ParseOne("qsh(and(" + small_hex + "," + large_hex + "))", keys)};
        // and(): an opcode after each key and no numbers, one byte less.
        BOOST_CHECK_EQUAL(*both->MaxSatisfactionWeight(false), 3 + (script_size - 1) + 3 + large_sig + 3 + small_sig);
    }
}

// Public keys of a seed come from the cache when the seed is not at hand.
BOOST_AUTO_TEST_CASE(cache)
{
    FlatSigningProvider keys;
    const auto desc{ParseOne("qsh(and(" + XPRV + "/0h/*," + PQHDSeed("10003h/1h/7h/0h/0h/*h") + "))", keys)};
    DescriptorCache cache;
    std::vector<std::vector<CScript>> expected;
    for (int pos = 0; pos < 3; ++pos) {
        std::vector<CScript> scripts;
        FlatSigningProvider out;
        BOOST_REQUIRE(desc->Expand(pos, keys, scripts, out, &cache));
        expected.push_back(scripts);
        CheckOrigin(out, Path(10003, 1, 7, 0, 0, pos));
    }
    // The PQ keys are cached under the index of their key expression, one for each position.
    const auto cached{cache.GetCachedDerivedQuantumPubKeys()};
    BOOST_REQUIRE_EQUAL(cached.size(), 1U);
    BOOST_REQUIRE(cached.contains(1));
    BOOST_CHECK_EQUAL(cached.at(1).size(), 3U);
    for (uint32_t pos = 0; pos < 3; ++pos) {
        BOOST_CHECK(cached.at(1).at(pos) == DeriveKey(Path(10003, 1, 7, 0, 0, pos)).GetPubKey().Bytes());
    }
    // The key before the hardened step of the other key expression is cached as before.
    BOOST_CHECK_EQUAL(cache.GetCachedParentExtPubKeys().size(), 1U);

    for (int pos = 0; pos < 3; ++pos) {
        std::vector<CScript> scripts;
        FlatSigningProvider out;
        BOOST_REQUIRE(desc->ExpandFromCache(pos, cache, scripts, out));
        BOOST_CHECK(scripts == expected[pos]);
        BOOST_CHECK_EQUAL(out.scripts.size(), 1U);
        BOOST_CHECK(out.quantum_keys.empty());
        BOOST_CHECK(out.keys.empty());
        // Where the PQ key comes from is known without the seed
        CheckOrigin(out, Path(10003, 1, 7, 0, 0, pos));
    }
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    BOOST_CHECK(!desc->ExpandFromCache(3, cache, scripts, out));
    BOOST_CHECK(out.scripts.empty());
    BOOST_CHECK(!desc->ExpandFromCache(0, DescriptorCache{}, scripts, out));

    // A cached key of another scheme or of another length is not used.
    DescriptorCache wrong{cache};
    Bytes other{cached.at(1).at(0)};
    other[0] = 0x09;
    wrong.CacheDerivedQuantumPubKey(1, 0, other);
    BOOST_CHECK(!desc->ExpandFromCache(0, wrong, scripts, out));
    BOOST_CHECK(desc->ExpandFromCache(1, wrong, scripts, out));
    other = cached.at(1).at(1);
    other.pop_back();
    wrong.CacheDerivedQuantumPubKey(1, 1, other);
    BOOST_CHECK(!desc->ExpandFromCache(1, wrong, scripts, out));

    // A key without a range has one cached key, used for every position.
    {
        FlatSigningProvider single_keys;
        const auto single{ParseOne("qsh(pk(" + PQHDSeed("10002h/1h/9h/0h/0h/4h") + "))", single_keys)};
        DescriptorCache single_cache;
        std::vector<CScript> first, again;
        FlatSigningProvider single_out;
        BOOST_REQUIRE(single->Expand(7, single_keys, first, single_out, &single_cache));
        CheckOrigin(single_out, Path(10002, 1, 9, 0, 0, 4));
        const auto single_cached{single_cache.GetCachedDerivedQuantumPubKeys()};
        BOOST_REQUIRE_EQUAL(single_cached.size(), 1U);
        BOOST_REQUIRE_EQUAL(single_cached.at(0).size(), 1U);
        BOOST_CHECK(single_cached.at(0).at(0) == DeriveKey(Path(10002, 1, 9, 0, 0, 4)).GetPubKey().Bytes());
        for (const int pos : {0, 7, 100}) {
            FlatSigningProvider cached_out;
            BOOST_REQUIRE(single->ExpandFromCache(pos, single_cache, again, cached_out));
            BOOST_CHECK(again == first);
            CheckOrigin(cached_out, Path(10002, 1, 9, 0, 0, 4));
        }
    }

    // Merging: what is new comes back, what is known stays, a different key is an error.
    DescriptorCache target;
    target.CacheDerivedQuantumPubKey(1, 0, cached.at(1).at(0));
    const DescriptorCache diff{target.MergeAndDiff(cache)};
    const auto diff_keys{diff.GetCachedDerivedQuantumPubKeys()};
    BOOST_REQUIRE_EQUAL(diff_keys.size(), 1U);
    BOOST_CHECK_EQUAL(diff_keys.at(1).size(), 2U);
    BOOST_CHECK(!diff_keys.at(1).contains(0));
    BOOST_CHECK(diff_keys.at(1).at(2) == cached.at(1).at(2));
    BOOST_CHECK_EQUAL(target.GetCachedDerivedQuantumPubKeys().at(1).size(), 3U);
    BOOST_CHECK(target.MergeAndDiff(cache).GetCachedDerivedQuantumPubKeys().empty());
    BOOST_CHECK_THROW(target.MergeAndDiff(wrong), std::runtime_error);
    Bytes key;
    BOOST_CHECK(target.GetCachedDerivedQuantumPubKey(1, 2, key));
    BOOST_CHECK(key == cached.at(1).at(2));
    BOOST_CHECK(!target.GetCachedDerivedQuantumPubKey(0, 2, key));
    BOOST_CHECK(!target.GetCachedDerivedQuantumPubKey(1, 3, key));
}

// From a script back to a descriptor.
BOOST_AUTO_TEST_CASE(infer)
{
    const QuantumKey falcon{DeriveKey(Path(10002, 1, 7, 0, 0, 0))};
    const QuantumKey mldsa{DeriveKey(Path(10002, 1, 10, 0, 0, 0))};
    CKey ec;
    const Bytes secret(32, 0x11);
    ec.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    const Bytes ec_pub{ToByteVector(ec.GetPubKey())};
    const Bytes falcon_pub{falcon.GetPubKey().Bytes()}, mldsa_pub{mldsa.GetPubKey().Bytes()};

    const auto check{[](const CScript& witness_script, const std::string& expected, const FlatSigningProvider& extra = {}) {
        FlatSigningProvider provider{extra};
        provider.scripts.emplace(CScriptID{witness_script}, witness_script);
        const CScript output{OutputScript(witness_script)};
        const auto desc{InferDescriptor(output, provider)};
        BOOST_REQUIRE(desc);
        BOOST_CHECK_EQUAL(WithoutChecksum(desc->ToString()), expected);
        // The descriptor gives the script back, also after it was written and read.
        FlatSigningProvider tmp;
        std::string error;
        auto parsed{Parse(desc->ToString(), tmp, error, /*require_checksum=*/true)};
        BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
        for (const Descriptor* d : {desc.get(), parsed[0].get()}) {
            std::vector<CScript> scripts;
            FlatSigningProvider out;
            BOOST_REQUIRE(d->Expand(0, DUMMY_SIGNING_PROVIDER, scripts, out));
            BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
            BOOST_CHECK(scripts[0] == output);
        }
    }};
    check(CScript() << falcon_pub << OP_CHECKSIG, "qsh(pk(" + HexStr(falcon_pub) + "))");
    check(CScript() << ec_pub << OP_CHECKSIG, "qsh(pk(" + HexStr(ec_pub) + "))");
    check(CScript() << ec_pub << OP_CHECKSIGVERIFY << mldsa_pub << OP_CHECKSIG, "qsh(and(" + HexStr(ec_pub) + "," + HexStr(mldsa_pub) + "))");
    check(CScript() << mldsa_pub << OP_CHECKSIGVERIFY << falcon_pub << OP_CHECKSIGVERIFY << ec_pub << OP_CHECKSIG, "qsh(and(" + HexStr(mldsa_pub) + "," + HexStr(falcon_pub) + "," + HexStr(ec_pub) + "))");
    check(CScript() << OP_1 << falcon_pub << mldsa_pub << OP_2 << OP_CHECKMULTISIG, "qsh(multi(1," + HexStr(falcon_pub) + "," + HexStr(mldsa_pub) + "))");
    check(CScript() << OP_2 << ec_pub << falcon_pub << OP_2 << OP_CHECKMULTISIG, "qsh(multi(2," + HexStr(ec_pub) + "," + HexStr(falcon_pub) + "))");
    {
        // More than 16 keys: the number is a push of one byte.
        CScript script;
        std::string expected{"qsh(multi(17"};
        script << 17;
        for (int i = 0; i < 17; ++i) {
            script << ec_pub;
            expected += "," + HexStr(ec_pub);
        }
        script << 17 << OP_CHECKMULTISIG;
        check(script, expected + "))");
    }
    {
        // The origin of a secp256k1 key that the provider knows.
        FlatSigningProvider with_origin;
        KeyOriginInfo origin;
        origin.fingerprint[0] = 0xd3;
        origin.fingerprint[1] = 0x4d;
        origin.fingerprint[2] = 0xb3;
        origin.fingerprint[3] = 0x3f;
        origin.path = {HARDENED | 44, 5};
        with_origin.origins.emplace(ec.GetPubKey().GetID(), std::make_pair(ec.GetPubKey(), origin));
        check(CScript() << ec_pub << OP_CHECKSIGVERIFY << mldsa_pub << OP_CHECKSIG, "qsh(and([d34db33f/44h/5]" + HexStr(ec_pub) + "," + HexStr(mldsa_pub) + "))", with_origin);
    }

    // What has no form in qsh() is described by its address.
    const auto address_of{[](const CScript& witness_script, bool known_script) {
        FlatSigningProvider provider;
        if (known_script) provider.scripts.emplace(CScriptID{witness_script}, witness_script);
        const CScript output{OutputScript(witness_script)};
        const auto desc{InferDescriptor(output, provider)};
        BOOST_REQUIRE(desc);
        BOOST_CHECK_EQUAL(WithoutChecksum(desc->ToString()), "addr(" + EncodeDestination(WitnessV2ScriptHash{witness_script}) + ")");
    }};
    address_of(CScript() << falcon_pub << OP_CHECKSIG, /*known_script=*/false);
    address_of(CScript() << Bytes(ec_pub.begin() + 1, ec_pub.end()) << OP_CHECKSIG, /*known_script=*/true);
    address_of(CScript() << falcon_pub << OP_CHECKSIGVERIFY, /*known_script=*/true);
    address_of(CScript() << OP_TRUE, /*known_script=*/true);
    {
        // The same witness script under witness version 0 or 3 is not the PQ output type.
        const CScript witness_script{CScript() << ec_pub << OP_CHECKSIG};
        FlatSigningProvider provider;
        provider.scripts.emplace(CScriptID{witness_script}, witness_script);
        CScript v3{OutputScript(witness_script)};
        v3[0] = OP_3;
        BOOST_CHECK(InferDescriptor(v3, provider)->ToString().starts_with("addr("));
        CScript v0{OutputScript(witness_script)};
        v0[0] = OP_0;
        BOOST_CHECK(InferDescriptor(v0, provider)->ToString().starts_with("wsh(pk("));
    }
}

BOOST_AUTO_TEST_CASE(errors)
{
    const std::string id{SeedID().ToString()};
    const std::string pqhd{"pqhd(" + id + ")"};
    const QuantumKey key{DeriveKey(Path(10002, 1, 9, 0, 0, 0))};
    const std::string hex_key{HexStr(key.GetPubKey().Bytes())};
    const std::string ec_key{"03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"};
    std::string many_keys;
    for (int i = 0; i < 21; ++i) many_keys += (i ? "," : "") + ec_key;

    const std::vector<std::pair<std::string, std::string>> cases{
        // The key of a seed
        {"qsh(pk(pqhd(" + id.substr(2) + ")/10002h/1h/9h/0h/0h/*h))", "pk(): pqhd() needs a seed id of 64 hex characters"},
        {"qsh(pk(pqhd(" + id + "00)/10002h/1h/9h/0h/0h/*h))", "pk(): pqhd() needs a seed id of 64 hex characters"},
        {"qsh(pk(pqhd(" + std::string(64, 'g') + ")/10002h/1h/9h/0h/0h/*h))", "pk(): pqhd() needs a seed id of 64 hex characters"},
        {"qsh(pk(pqhdseed(" + SEED_HEX.substr(2) + ")/10002h/1h/9h/0h/0h/*h))", "pk(): pqhdseed() needs a seed of 64 hex characters"},
        {"qsh(pk(" + pqhd + "))", "pk(): pqhd() needs a path of 6 elements, got 0"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/0h/*h))", "pk(): pqhd() needs a path of 6 elements, got 5"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/0h/0h/0h/*h))", "pk(): pqhd() needs a path of 6 elements, got 7"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/0h/0h/*))", "pk(): pqhd() path element '*' is not a hardened index"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/0h/0h/0))", "pk(): pqhd() path element '0' is not a hardened index"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/0/0h/*h))", "pk(): pqhd() path element '0' is not a hardened index"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/12/0h/*h))", "pk(): pqhd() path element '12' is not a hardened index"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/0h/0h/345))", "pk(): pqhd() path element '345' is not a hardened index"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/0h/0h/34x))", "pk(): pqhd() path element '34x' is not a hardened index"},
        {"qsh(pk(" + pqhd + "/10002/1h/9h/0h/0h/*h))", "pk(): pqhd() path element '10002' is not a hardened index"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/*h/0h/0h))", "pk(): pqhd() path element '*h' is not a hardened index"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/0h/0h/2147483648h))", "pk(): pqhd() path element '2147483648h' is not a hardened index"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/0h/0h/-1h))", "pk(): pqhd() path element '-1h' is not a hardened index"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/0h/0h/h))", "pk(): pqhd() path element 'h' is not a hardened index"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/0h/0h/<0;1>h))", "pk(): pqhd() path element '<0;1>h' is not a hardened index"},
        {"qsh(pk(" + pqhd + "/44h/1h/9h/0h/0h/*h))", "pk(): pqhd() purpose 44 is not known"},
        {"qsh(pk(" + pqhd + "/10004h/1h/9h/0h/0h/*h))", "pk(): pqhd() purpose 10004 is not known"},
        {"qsh(pk(" + pqhd + "/10002h/0h/9h/0h/0h/*h))", "pk(): pqhd() coin type must be 762 or 1, got 0"},
        {"qsh(pk(" + pqhd + "/10002h/1h/6h/0h/0h/*h))", "pk(): pqhd() scheme 6 is not known"},
        {"qsh(pk(" + pqhd + "/10002h/1h/12h/0h/0h/*h))", "pk(): pqhd() scheme 12 is not known"},
        {"qsh(pk(" + pqhd + "/10002h/1h/265h/0h/0h/*h))", "pk(): pqhd() scheme 265 is not known"},
        {"qsh(pk(" + pqhd + "/10002h/1h/9h/0h/2h/*h))", "pk(): pqhd() change must be 0 or 1, got 2"},
        {"qsh(pk(pqhdseed(" + SEED_HEX + ")/10002h/1h/9h/0h/2h/*h))", "pk(): pqhdseed() change must be 0 or 1, got 2"},
        // A PQ key written out
        {"qsh(pk(" + hex_key.substr(0, hex_key.size() - 2) + "))", "pk(): Key is not a valid PQ public key"},
        {"qsh(pk(" + hex_key + "00))", "pk(): Key is not a valid PQ public key"},
        {"qsh(pk(0c" + hex_key.substr(2) + "))", "pk(): Key is not a valid PQ public key"},
        // A secp256k1 key
        {"qsh(pk(04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235))", "pk(): Uncompressed keys are not allowed"},
        {"qsh(pk(" + XPUB + "/<0;1>/*))", "pk(): Multipath keys are not supported in qsh()"},
        {"qsh(pk())", "pk(): No key provided"},
        // The script forms
        {"qsh(pkh(" + ec_key + "))", "qsh() needs pk(), and() or multi()"},
        {"qsh(wpkh(" + ec_key + "))", "qsh() needs pk(), and() or multi()"},
        {"qsh(" + ec_key + ")", "qsh() needs pk(), and() or multi()"},
        {"qsh()", "qsh() needs pk(), and() or multi()"},
        {"qsh(pk(" + ec_key + "," + ec_key + "))", "pk() takes one key"},
        {"qsh(and(" + ec_key + "))", "and() takes two keys or more"},
        {"qsh(and(" + many_keys + "))", "and(): 21 keys, the most is 20"},
        {"qsh(multi(1," + many_keys + "))", "multi(): 21 keys, the most is 20"},
        {"qsh(multi(0," + ec_key + "))", "multi(): threshold '0' is not a number from 1 to 20"},
        {"qsh(multi(21," + ec_key + "))", "multi(): threshold '21' is not a number from 1 to 20"},
        {"qsh(multi(a," + ec_key + "))", "multi(): threshold 'a' is not a number from 1 to 20"},
        {"qsh(multi(2," + ec_key + "))", "multi(): threshold 2 is larger than the number of keys (1)"},
        {"qsh(multi(1))", "multi(): no keys"},
        {"qsh(pk(" + ec_key + "),pk(" + ec_key + "))", "qsh(): unexpected ',pk(" + ec_key + ")'"},
        // Only at the top level
        {"sh(qsh(pk(" + ec_key + ")))", "Can only have qsh() at top level"},
        {"wsh(qsh(pk(" + ec_key + ")))", "Can only have qsh() at top level"},
        {"sh(wsh(qsh(pk(" + ec_key + "))))", "Can only have qsh() at top level"},
        // The key of a seed stands inside qsh() only
        {"wpkh(" + pqhd + "/10002h/1h/9h/0h/0h/*h)", "wpkh(): key 'pqhd(" + id + ")' is not valid"},
        {"wsh(pk(" + hex_key + "))", "pk(): Pubkey '" + hex_key + "' is invalid"},
    };
    for (const auto& [desc, expected] : cases) {
        BOOST_CHECK_EQUAL(ParseError(desc), expected);
    }
    // qsh() inside tr() is refused too.
    BOOST_CHECK(!ParseError("tr(" + ec_key.substr(2) + ",qsh(pk(" + ec_key + ")))").empty());
    // The largest forms are accepted.
    FlatSigningProvider keys;
    const std::string twenty{many_keys.substr(0, many_keys.size() - ec_key.size() - 1)};
    BOOST_CHECK_EQUAL(ParseOne("qsh(and(" + twenty + "))", keys)->GetKeyCount(), 20U);
    BOOST_CHECK_EQUAL(ParseOne("qsh(multi(20," + twenty + "))", keys)->GetKeyCount(), 20U);
    BOOST_CHECK_EQUAL(*ParseOne("qsh(multi(20," + twenty + "))", keys)->MaxSatisfactionElems(), 22);
}

// Where the seeds come from.
BOOST_AUTO_TEST_CASE(seed_providers)
{
    const uint256 id{SeedID()};
    FlatSigningProvider flat;
    BOOST_CHECK(!flat.GetQuantumSeed(id));
    BOOST_CHECK(!DUMMY_SIGNING_PROVIDER.GetQuantumSeed(id));
    flat.quantum_seeds.emplace(id, Seed());
    const auto seed{flat.GetQuantumSeed(id)};
    BOOST_REQUIRE(seed);
    BOOST_CHECK_EQUAL(HexStr(seed->Span()), SEED_HEX);
    BOOST_CHECK(!flat.GetQuantumSeed(uint256{1}));
    // A seed of another length is not given out.
    flat.quantum_seeds.emplace(uint256{2}, pq::SecureKeyBytes(31, 0x01));
    BOOST_CHECK(!flat.GetQuantumSeed(uint256{2}));

    FlatSigningProvider merged;
    merged.Merge(FlatSigningProvider{flat});
    BOOST_CHECK(merged.GetQuantumSeed(id));

    BOOST_CHECK(HidingSigningProvider(&flat, /*hide_secret=*/false, /*hide_origin=*/false).GetQuantumSeed(id));
    BOOST_CHECK(!HidingSigningProvider(&flat, /*hide_secret=*/true, /*hide_origin=*/false).GetQuantumSeed(id));

    MultiSigningProvider multi;
    multi.AddProvider(std::make_unique<FlatSigningProvider>());
    BOOST_CHECK(!multi.GetQuantumSeed(id));
    multi.AddProvider(std::make_unique<FlatSigningProvider>(flat));
    BOOST_CHECK(multi.GetQuantumSeed(id));
}

BOOST_AUTO_TEST_SUITE_END()
