// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <coins.h>
#include <crypto/sha256.h>
#include <key.h>
#include <policy/policy.h>
#include <pq/pq_api.h>
#include <pq/pq_key.h>
#include <pq/pqhd_keygen.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <util/translation.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

#define CHECK_RESULT(result, expected) BOOST_CHECK_EQUAL(ScriptErrorString(result), ScriptErrorString(expected))

/** A key of one of the seven kinds that a PQ script knows, with its secret. */
struct SignKey {
    std::string name;
    Bytes pubkey; //!< As it stands in the script
    std::optional<QuantumKey> pq;
    CKey ec;

    void AddTo(FlatSigningProvider& provider) const
    {
        if (pq) {
            provider.quantum_keys.emplace(pq->GetPubKey().GetID(), *pq);
        } else {
            provider.keys.emplace(ec.GetPubKey().GetID(), ec);
        }
    }
};

SignKey MakePQKey(pq::SchemeId scheme, unsigned char fill)
{
    std::array<unsigned char, 64> material;
    material.fill(fill);
    SignKey key;
    key.pq = QuantumKey::FromKeyMaterial(scheme, material);
    BOOST_REQUIRE(key.pq);
    key.name = key.pq->Scheme()->name;
    key.pubkey = key.pq->GetPubKey().Bytes();
    return key;
}

SignKey MakeECKey(unsigned char fill, bool schnorr)
{
    SignKey key;
    key.name = schnorr ? "Schnorr" : "ECDSA";
    const Bytes secret(32, fill);
    key.ec.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    BOOST_REQUIRE(key.ec.IsValid());
    const CPubKey pubkey{key.ec.GetPubKey()};
    if (schnorr) {
        const XOnlyPubKey xonly{pubkey};
        key.pubkey.assign(xonly.begin(), xonly.end());
    } else {
        key.pubkey.assign(pubkey.begin(), pubkey.end());
    }
    return key;
}

struct QuantumSignSetup : public BasicTestingSetup {
    std::vector<SignKey> keys;

    QuantumSignSetup()
    {
        unsigned char fill{0x31};
        for (const pq::SchemeInfo* info : pq::kKnownSchemes) keys.push_back(MakePQKey(info->id, fill++));
        keys.push_back(MakeECKey(0x11, /*schnorr=*/false));
        keys.push_back(MakeECKey(0x22, /*schnorr=*/true));
    }

    const SignKey& Falcon512() const { return keys[0]; }
    const SignKey& MLDSA44() const { return keys[2]; }
    const SignKey& EC() const { return keys[5]; }
    const SignKey& Schnorr() const { return keys[6]; }
};

CScript SingleKeyScript(const SignKey& key) { return CScript() << key.pubkey << OP_CHECKSIG; }

CScript AllOfScript(const std::vector<const SignKey*>& keys)
{
    CScript script;
    for (size_t i = 0; i < keys.size(); ++i) script << keys[i]->pubkey << (i + 1 == keys.size() ? OP_CHECKSIG : OP_CHECKSIGVERIFY);
    return script;
}

CScript MultisigScript(int required, const std::vector<const SignKey*>& keys)
{
    CScript script;
    script << required;
    for (const SignKey* key : keys) script << key->pubkey;
    script << int(keys.size()) << OP_CHECKMULTISIG;
    return script;
}

CScript OutputScript(const CScript& script)
{
    uint256 hash;
    CSHA256().Write(script.data(), script.size()).Finalize(hash.begin());
    return CScript() << OP_2 << ToByteVector(hash);
}

/** A transaction with two inputs. Input 1 spends the PQ output of the script; input 0 spends something else. */
struct Spend {
    static constexpr unsigned int IN{1};
    CScript script;
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    std::map<COutPoint, Coin> coins;

    explicit Spend(const CScript& script_in) : script{script_in}
    {
        tx.version = 2;
        tx.nLockTime = 77;
        tx.vin.resize(2);
        tx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256{0x44}), 0};
        tx.vin[1].prevout = COutPoint{Txid::FromUint256(uint256{0x55}), 3};
        tx.vin[1].nSequence = 0xfffffffd;
        tx.vout.resize(2);
        tx.vout[0] = CTxOut{CAmount{7'000'000}, CScript() << OP_1 << Bytes(32, 0x77)};
        tx.vout[1] = CTxOut{CAmount{5'000'000}, CScript() << OP_0 << Bytes(20, 0x88)};
        spent.emplace_back(CAmount{3'000'000}, CScript() << OP_0 << Bytes(20, 0x99));
        spent.emplace_back(CAmount{12'500'000}, OutputScript(script));
        for (size_t i = 0; i < 2; ++i) coins.emplace(tx.vin[i].prevout, Coin{spent[i], /*nHeightIn=*/10, /*fCoinBaseIn=*/false});
    }

    FlatSigningProvider Provider(const std::vector<const SignKey*>& keys, bool with_script = true) const
    {
        FlatSigningProvider provider;
        if (with_script) provider.scripts.emplace(CScriptID{script}, script);
        for (const SignKey* key : keys) key->AddTo(provider);
        return provider;
    }

    /** One call of ProduceSignature for the PQ input, as the wallet makes it. */
    bool Sign(const SigningProvider& provider, int hash_type = SIGHASH_DEFAULT, SignatureData* sigdata_out = nullptr)
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        const MutableTransactionSignatureCreator creator{tx, IN, spent[IN].nValue, &txdata, SignOptions{.sighash_type = hash_type}};
        SignatureData sigdata{DataFromTransaction(tx, IN, spent[IN], &txdata)};
        const bool complete{ProduceSignature(provider, creator, spent[IN].scriptPubKey, sigdata)};
        BOOST_CHECK_EQUAL(complete, sigdata.complete);
        UpdateInput(tx.vin[IN], sigdata);
        if (sigdata_out) *sigdata_out = sigdata;
        return complete;
    }

    /** SignTransaction, as the RPCs call it. True if the PQ input has no error. */
    bool SignAll(const SigningProvider& provider, int hash_type = SIGHASH_DEFAULT, std::string* error = nullptr)
    {
        std::map<int, bilingual_str> errors;
        SignTransaction(tx, &provider, coins, SignOptions{.sighash_type = hash_type}, errors);
        const auto it{errors.find(IN)};
        if (error) *error = it == errors.end() ? "" : it->second.original;
        return it == errors.end();
    }

    const std::vector<Bytes>& Witness() const { return tx.vin[IN].scriptWitness.stack; }

    /** The script check of a block, with the relay rules. */
    ScriptError Verify() const
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent});
        const CTransaction ctx{tx};
        ScriptError error{SCRIPT_ERR_UNKNOWN_ERROR};
        const TransactionSignatureChecker checker{&ctx, IN, spent[IN].nValue, txdata, MissingDataBehavior::FAIL};
        VerifyScript(ctx.vin[IN].scriptSig, spent[IN].scriptPubKey, &ctx.vin[IN].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS, checker, &error);
        return error;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(quantum_sign_tests, QuantumSignSetup)

// One key of every kind, with every hash type.
BOOST_AUTO_TEST_CASE(single_key_of_every_kind)
{
    BOOST_REQUIRE_EQUAL(keys.size(), 7U);
    for (const SignKey& key : keys) {
        BOOST_TEST_CONTEXT(key.name) {
            const CScript script{SingleKeyScript(key)};
            const Bytes script_bytes{script.begin(), script.end()};
            {
                Spend spend{script};
                SignatureData sigdata;
                BOOST_CHECK(spend.Sign(spend.Provider({&key}), SIGHASH_DEFAULT, &sigdata));
                BOOST_REQUIRE_EQUAL(spend.Witness().size(), 2U);
                BOOST_CHECK(spend.Witness()[1] == script_bytes);
                // Without a choice the hash type is ALL, and the byte is there.
                BOOST_CHECK_EQUAL(spend.Witness()[0].back(), SIGHASH_ALL);
                BOOST_CHECK(spend.tx.vin[Spend::IN].scriptSig.empty());
                CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
                BOOST_CHECK(sigdata.witness);
                BOOST_CHECK(sigdata.witness_script == script);
                BOOST_REQUIRE_EQUAL(sigdata.quantum_signatures.count(key.pubkey), 1U);
                BOOST_CHECK(sigdata.quantum_signatures.at(key.pubkey) == spend.Witness()[0]);
            }
            for (const int hash_type : {0x01, 0x02, 0x03, 0x81, 0x82, 0x83}) {
                Spend spend{script};
                BOOST_CHECK(spend.Sign(spend.Provider({&key}), hash_type));
                BOOST_REQUIRE_EQUAL(spend.Witness().size(), 2U);
                BOOST_CHECK_EQUAL(spend.Witness()[0].back(), hash_type);
                CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
            }
            {
                // The same through SignTransaction.
                Spend spend{script};
                BOOST_CHECK(spend.SignAll(spend.Provider({&key})));
                CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
            }
            {
                // The script is known, the key is not: nothing is written.
                Spend spend{script};
                SignatureData sigdata;
                BOOST_CHECK(!spend.Sign(spend.Provider({}), SIGHASH_DEFAULT, &sigdata));
                BOOST_CHECK(spend.Witness().empty());
                BOOST_CHECK(sigdata.witness_script == script);
                std::string error;
                BOOST_CHECK(!spend.SignAll(spend.Provider({}), SIGHASH_DEFAULT, &error));
                BOOST_CHECK_EQUAL(error, "Witness program was passed an empty witness");
            }
            {
                // The key is known, the script is not.
                Spend spend{script};
                SignatureData sigdata;
                BOOST_CHECK(!spend.Sign(spend.Provider({&key}, /*with_script=*/false), SIGHASH_DEFAULT, &sigdata));
                BOOST_CHECK(spend.Witness().empty());
                BOOST_CHECK(sigdata.missing_witness_script == uint256{std::span{spend.spent[Spend::IN].scriptPubKey}.subspan(2)});
            }
            {
                // A key of the same kind that is not the key of the script does not sign.
                Spend spend{script};
                const SignKey other{key.pq ? MakePQKey(key.pq->Scheme()->id, 0x66) : MakeECKey(0x67, key.pubkey.size() == 32)};
                BOOST_CHECK(!spend.Sign(spend.Provider({&other})));
                BOOST_CHECK(spend.Witness().empty());
            }
        }
    }
}

// Hash types that a PQ script does not know are not signed.
BOOST_AUTO_TEST_CASE(other_hash_types_are_refused)
{
    for (const SignKey* key : {&MLDSA44(), &EC(), &Schnorr()}) {
        for (const int hash_type : {0x04, 0x80, 0x84, 0x41, 0xc1, 0x101}) {
            Spend spend{SingleKeyScript(*key)};
            BOOST_CHECK(!spend.Sign(spend.Provider({key}), hash_type));
            BOOST_CHECK(spend.Witness().empty());
        }
    }
}

// The signature hash covers every spent output. Without them nothing is signed.
BOOST_AUTO_TEST_CASE(needs_the_spent_outputs)
{
    for (const SignKey* key : {&Falcon512(), &EC(), &Schnorr()}) {
        const CScript script{SingleKeyScript(*key)};
        Spend spend{script};
        const FlatSigningProvider provider{spend.Provider({key})};
        const CTxOut& out{spend.spent[Spend::IN]};
        {
            // No precomputed data.
            const MutableTransactionSignatureCreator creator{spend.tx, Spend::IN, out.nValue, SignOptions{}};
            SignatureData sigdata;
            BOOST_CHECK(!ProduceSignature(provider, creator, out.scriptPubKey, sigdata));
            Bytes sig;
            BOOST_CHECK(!creator.CreateQuantumSig(provider, sig, key->pubkey, script));
            BOOST_CHECK(sig.empty());
        }
        {
            // Precomputed data without spent outputs.
            PrecomputedTransactionData txdata;
            txdata.Init(spend.tx, {}, /*force=*/true);
            const MutableTransactionSignatureCreator creator{spend.tx, Spend::IN, out.nValue, &txdata, SignOptions{}};
            SignatureData sigdata;
            BOOST_CHECK(!ProduceSignature(provider, creator, out.scriptPubKey, sigdata));
        }
        {
            // SignTransaction without the coin of the other input.
            Spend missing{script};
            missing.coins.erase(missing.tx.vin[0].prevout);
            std::string error;
            BOOST_CHECK(!missing.SignAll(provider, SIGHASH_DEFAULT, &error));
            BOOST_CHECK(missing.Witness().empty());
        }
        // With everything it signs.
        BOOST_CHECK(spend.SignAll(provider));
        CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
    }
}

// An elliptic-curve key and a PQ key that both sign: the combined address form.
BOOST_AUTO_TEST_CASE(all_of_several_keys)
{
    const CScript script{AllOfScript({&EC(), &MLDSA44()})};
    const Bytes script_bytes{script.begin(), script.end()};
    {
        Spend spend{script};
        BOOST_CHECK(spend.Sign(spend.Provider({&EC(), &MLDSA44()})));
        // The first key of the script takes the last signature of the witness.
        BOOST_REQUIRE_EQUAL(spend.Witness().size(), 3U);
        BOOST_CHECK_EQUAL(spend.Witness()[0].size(), pq::kMLDSA44Info.sig_bytes_max + 1);
        BOOST_CHECK(spend.Witness()[1].size() >= 70 && spend.Witness()[1].size() <= 72);
        BOOST_CHECK(spend.Witness()[2] == script_bytes);
        CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
    }
    for (const bool ec_first : {true, false}) {
        // Two signers, one key each, in both orders, through SignTransaction.
        Spend spend{script};
        const SignKey& first{ec_first ? EC() : MLDSA44()};
        const SignKey& second{ec_first ? MLDSA44() : EC()};
        std::string error;
        BOOST_CHECK(!spend.SignAll(spend.Provider({&first}), SIGHASH_DEFAULT, &error));
        BOOST_CHECK(!error.empty());
        // What the first signer made is in the witness, with an empty item for the other key.
        BOOST_REQUIRE_EQUAL(spend.Witness().size(), 3U);
        BOOST_CHECK_EQUAL(spend.Witness()[0].empty(), ec_first);
        BOOST_CHECK_EQUAL(spend.Witness()[1].empty(), !ec_first);
        BOOST_CHECK(spend.Verify() != SCRIPT_ERR_OK);
        const std::vector<Bytes> partial{spend.Witness()};

        // A signer without a key of the script changes nothing.
        BOOST_CHECK(!spend.SignAll(spend.Provider({&Falcon512()})));
        BOOST_CHECK(spend.Witness() == partial);

        // The second signer does not know the key of the first.
        BOOST_CHECK(spend.SignAll(spend.Provider({&second})));
        BOOST_REQUIRE_EQUAL(spend.Witness().size(), 3U);
        BOOST_CHECK(spend.Witness()[ec_first ? 1 : 0] == partial[ec_first ? 1 : 0]);
        CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);

        // A complete input is left as it is, also by a signer without any key or script.
        const std::vector<Bytes> complete{spend.Witness()};
        BOOST_CHECK(spend.SignAll(FlatSigningProvider{}));
        BOOST_CHECK(spend.Witness() == complete);
        BOOST_CHECK(spend.Sign(FlatSigningProvider{}));
        BOOST_CHECK(spend.Witness() == complete);
    }
    {
        // Three keys of three kinds.
        Spend spend{AllOfScript({&Schnorr(), &Falcon512(), &EC()})};
        BOOST_CHECK(spend.Sign(spend.Provider({&EC(), &Falcon512(), &Schnorr()})));
        BOOST_REQUIRE_EQUAL(spend.Witness().size(), 4U);
        BOOST_CHECK_EQUAL(spend.Witness()[2].size(), 65U); // Schnorr, the first key
        CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
    }
    {
        // A signature made for another transaction is not taken over.
        Spend first{script};
        BOOST_CHECK(!first.SignAll(first.Provider({&EC()})));
        Spend second{script};
        second.tx.nLockTime = 78;
        second.tx.vin[Spend::IN].scriptWitness = first.tx.vin[Spend::IN].scriptWitness;
        BOOST_CHECK(!second.SignAll(second.Provider({&MLDSA44()})));
        BOOST_CHECK(second.Verify() != SCRIPT_ERR_OK);
        // The witness now holds the new signature only.
        BOOST_REQUIRE_EQUAL(second.Witness().size(), 3U);
        BOOST_CHECK(!second.Witness()[0].empty());
        BOOST_CHECK(second.Witness()[1].empty());
    }
}

BOOST_AUTO_TEST_CASE(multisig)
{
    const std::vector<const SignKey*> script_keys{&Falcon512(), &EC(), &MLDSA44()};
    const CScript script{MultisigScript(2, script_keys)};
    const Bytes script_bytes{script.begin(), script.end()};
    {
        // All keys known: the first two sign.
        Spend spend{script};
        SignatureData sigdata;
        BOOST_CHECK(spend.Sign(spend.Provider(script_keys), SIGHASH_DEFAULT, &sigdata));
        BOOST_REQUIRE_EQUAL(spend.Witness().size(), 4U);
        BOOST_CHECK(spend.Witness()[0].empty());
        BOOST_CHECK(spend.Witness()[1].size() > 600); // Falcon-512
        BOOST_CHECK(spend.Witness()[2].size() <= 72); // ECDSA
        BOOST_CHECK(spend.Witness()[3] == script_bytes);
        CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
        // A signature of every key was made, for a later exchange between signers.
        BOOST_CHECK_EQUAL(sigdata.quantum_signatures.size(), 3U);
    }
    for (const auto& [a, b] : std::vector<std::pair<int, int>>{{0, 1}, {0, 2}, {1, 2}, {1, 0}, {2, 0}, {2, 1}}) {
        // Two signers with one key each, in every order.
        BOOST_TEST_CONTEXT("signers " << a << " and " << b) {
            Spend spend{script};
            BOOST_CHECK(!spend.SignAll(spend.Provider({script_keys[a]})));
            BOOST_REQUIRE_EQUAL(spend.Witness().size(), 4U);
            BOOST_CHECK(spend.Witness()[0].empty());
            BOOST_CHECK(!spend.Witness()[1].empty());
            BOOST_CHECK(spend.Witness()[2].empty());
            BOOST_CHECK(spend.Verify() != SCRIPT_ERR_OK);
            BOOST_CHECK(spend.SignAll(spend.Provider({script_keys[b]})));
            BOOST_REQUIRE_EQUAL(spend.Witness().size(), 4U);
            CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
        }
    }
    {
        // One signer of two: not complete, also after a second run of the same signer.
        Spend spend{script};
        BOOST_CHECK(!spend.SignAll(spend.Provider({&EC()})));
        const std::vector<Bytes> partial{spend.Witness()};
        BOOST_CHECK(!spend.SignAll(spend.Provider({&EC()})));
        BOOST_CHECK(spend.Witness() == partial);
    }
    {
        // The signatures of two signers, put together as PSBT will do it.
        Spend first{script}, second{script}, combined{script};
        SignatureData data_first, data_second;
        BOOST_CHECK(!first.Sign(first.Provider({&MLDSA44()}), SIGHASH_DEFAULT, &data_first));
        BOOST_CHECK(!second.Sign(second.Provider({&Falcon512()}), SIGHASH_DEFAULT, &data_second));
        BOOST_CHECK_EQUAL(data_first.quantum_signatures.size(), 1U);
        BOOST_CHECK_EQUAL(data_second.quantum_signatures.size(), 1U);
        SignatureData merged;
        merged.MergeSignatureData(data_first);
        merged.MergeSignatureData(data_second);
        BOOST_CHECK_EQUAL(merged.quantum_signatures.size(), 2U);
        BOOST_CHECK(merged.witness_script == script);
        merged.scriptWitness.stack.clear();
        // No key and no script from the key store: everything comes from the merged data.
        PrecomputedTransactionData txdata;
        txdata.Init(combined.tx, std::vector<CTxOut>{combined.spent}, /*force=*/true);
        const MutableTransactionSignatureCreator creator{combined.tx, Spend::IN, combined.spent[Spend::IN].nValue, &txdata, SignOptions{}};
        BOOST_CHECK(ProduceSignature(FlatSigningProvider{}, creator, combined.spent[Spend::IN].scriptPubKey, merged));
        UpdateInput(combined.tx.vin[Spend::IN], merged);
        BOOST_REQUIRE_EQUAL(combined.Witness().size(), 4U);
        CHECK_RESULT(combined.Verify(), SCRIPT_ERR_OK);
    }
    {
        // 3 of 3 and 1 of 3.
        Spend all{MultisigScript(3, script_keys)};
        BOOST_CHECK(!all.Sign(all.Provider({&Falcon512(), &MLDSA44()})));
        BOOST_CHECK(all.Sign(all.Provider({&EC()})));
        BOOST_REQUIRE_EQUAL(all.Witness().size(), 5U);
        CHECK_RESULT(all.Verify(), SCRIPT_ERR_OK);
        Spend one{MultisigScript(1, script_keys)};
        BOOST_CHECK(one.Sign(one.Provider({&MLDSA44()})));
        BOOST_REQUIRE_EQUAL(one.Witness().size(), 3U);
        CHECK_RESULT(one.Verify(), SCRIPT_ERR_OK);
    }
}

// A version 2 program inside P2SH is not the PQ output type, and is not signed.
BOOST_AUTO_TEST_CASE(not_inside_p2sh)
{
    const CScript script{SingleKeyScript(MLDSA44())};
    Spend spend{script};
    const CScript program{OutputScript(script)};
    spend.spent[Spend::IN].scriptPubKey = GetScriptForDestination(ScriptHash{program});
    spend.coins.at(spend.tx.vin[Spend::IN].prevout).out = spend.spent[Spend::IN];
    FlatSigningProvider provider{spend.Provider({&MLDSA44()})};
    provider.scripts.emplace(CScriptID{program}, program);
    SignatureData sigdata;
    BOOST_CHECK(!spend.Sign(provider, SIGHASH_DEFAULT, &sigdata));
    BOOST_CHECK(spend.Witness().empty());
    BOOST_CHECK(sigdata.quantum_signatures.empty());
    // The input script holds the P2SH script and nothing else, as for any witness program without rules.
    BOOST_CHECK(spend.tx.vin[Spend::IN].scriptSig == (CScript() << Bytes(program.begin(), program.end())));
    {
        Spend unknown{script};
        const CScript v3_program{CScript() << OP_3 << Bytes(32, 0x42)};
        unknown.spent[Spend::IN].scriptPubKey = GetScriptForDestination(ScriptHash{v3_program});
        FlatSigningProvider v3_provider;
        v3_provider.scripts.emplace(CScriptID{v3_program}, v3_program);
        BOOST_CHECK(!unknown.Sign(v3_provider));
        BOOST_CHECK(unknown.tx.vin[Spend::IN].scriptSig == (CScript() << Bytes(v3_program.begin(), v3_program.end())));

        // A witness that was there is treated the same way for both programs.
        unknown.tx.vin[Spend::IN].scriptWitness.stack = {Bytes{0x01}};
        spend.tx.vin[Spend::IN].scriptWitness.stack = {Bytes{0x01}};
        BOOST_CHECK(!unknown.Sign(v3_provider));
        BOOST_CHECK(!spend.Sign(provider));
        BOOST_CHECK(unknown.Witness().empty());
        BOOST_CHECK(spend.Witness().empty());
    }
    BOOST_CHECK(!spend.SignAll(provider));
    BOOST_CHECK(spend.Witness().empty());
}

// The forms of a PQ script that are recognised.
BOOST_AUTO_TEST_CASE(script_forms)
{
    const auto type{[](const CScript& script) { return SolveQuantumScript(script).type; }};
    using enum QuantumScriptType;
    const Bytes ec{EC().pubkey}, pq_key{MLDSA44().pubkey}, xonly{Schnorr().pubkey};

    for (const SignKey& key : keys) {
        const QuantumScriptTemplate tmpl{SolveQuantumScript(SingleKeyScript(key))};
        BOOST_CHECK(tmpl.type == ALL_OF);
        BOOST_CHECK_EQUAL(tmpl.required, 1U);
        BOOST_REQUIRE_EQUAL(tmpl.keys.size(), 1U);
        BOOST_CHECK(tmpl.keys[0] == key.pubkey);
    }
    {
        const QuantumScriptTemplate tmpl{SolveQuantumScript(AllOfScript({&EC(), &MLDSA44(), &Schnorr()}))};
        BOOST_CHECK(tmpl.type == ALL_OF);
        BOOST_CHECK_EQUAL(tmpl.required, 3U);
        BOOST_CHECK((tmpl.keys == std::vector<Bytes>{ec, pq_key, xonly}));
    }
    {
        const QuantumScriptTemplate tmpl{SolveQuantumScript(MultisigScript(2, {&Schnorr(), &MLDSA44(), &EC()}))};
        BOOST_CHECK(tmpl.type == MULTISIG);
        BOOST_CHECK_EQUAL(tmpl.required, 2U);
        BOOST_CHECK((tmpl.keys == std::vector<Bytes>{xonly, pq_key, ec}));
    }
    // 20 keys, not 21.
    std::vector<const SignKey*> twenty(20, &EC());
    BOOST_CHECK(type(AllOfScript(twenty)) == ALL_OF);
    BOOST_CHECK(type(MultisigScript(20, twenty)) == MULTISIG);
    BOOST_CHECK(type(MultisigScript(1, twenty)) == MULTISIG);
    std::vector<const SignKey*> twenty_one(21, &EC());
    BOOST_CHECK(type(AllOfScript(twenty_one)) == NONSTANDARD);
    BOOST_CHECK(type(MultisigScript(1, twenty_one)) == NONSTANDARD);

    // Not recognised.
    BOOST_CHECK(type(CScript{}) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_TRUE) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIGVERIFY) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIG << OP_CHECKSIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIG << OP_NOP) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIGVERIFY << OP_CHECKSIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIGVERIFY << OP_TRUE) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIGVERIFY << pq_key) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKMULTISIG) == NONSTANDARD);
    // Another opcode than OP_CHECKSIGVERIFY between two keys.
    for (const opcodetype between : {OP_DROP, OP_NOP, OP_CHECKMULTISIG, OP_CHECKSIGADD, OP_VERIFY, OP_EQUALVERIFY}) {
        BOOST_CHECK(type(CScript() << ec << between << pq_key << OP_CHECKSIG) == NONSTANDARD);
        BOOST_CHECK(type(CScript() << ec << OP_CHECKSIGVERIFY << xonly << between << pq_key << OP_CHECKSIG) == NONSTANDARD);
    }
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIG << pq_key << OP_CHECKSIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_DUP << ec << OP_CHECKSIG) == NONSTANDARD);
    // Keys of a form that is reserved or forbidden.
    for (const Bytes& bad : {Bytes(34, 0x02), Bytes(31, 0x02), Bytes(65, 0x04), Bytes(33, 0x04), Bytes(pq_key.begin(), pq_key.end() - 1), Bytes(20, 0x0c)}) {
        BOOST_CHECK(type(CScript() << bad << OP_CHECKSIG) == NONSTANDARD);
        BOOST_CHECK(type(CScript() << ec << OP_CHECKSIGVERIFY << bad << OP_CHECKSIG) == NONSTANDARD);
        BOOST_CHECK(type(CScript() << OP_1 << ec << bad << OP_2 << OP_CHECKMULTISIG) == NONSTANDARD);
    }
    // A key that is not pushed in the shortest way.
    {
        CScript script;
        script << OP_PUSHDATA1;
        script.push_back(33);
        script.insert(script.end(), ec.begin(), ec.end());
        script << OP_CHECKSIG;
        BOOST_CHECK(type(script) == NONSTANDARD);
    }
    // Multisig with wrong numbers.
    BOOST_CHECK(type(CScript() << OP_0 << ec << OP_1 << OP_CHECKMULTISIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_2 << ec << OP_1 << OP_CHECKMULTISIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec << OP_2 << OP_CHECKMULTISIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec << pq_key << OP_1 << OP_CHECKMULTISIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << OP_0 << OP_CHECKMULTISIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec << OP_1) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec << OP_1 << OP_CHECKMULTISIGVERIFY) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec << OP_1 << OP_CHECKMULTISIG << OP_NOP) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec << OP_1 << OP_CHECKMULTISIG) == MULTISIG);

    // A script that is not recognised is not signed, even with its key.
    Spend spend{CScript() << OP_DUP << OP_DROP << ec << OP_CHECKSIG};
    BOOST_CHECK(!spend.Sign(spend.Provider({&EC()})));
    BOOST_CHECK(spend.Witness().empty());
}

// The signer that only gives sizes, for fee estimates.
BOOST_AUTO_TEST_CASE(size_estimate)
{
    for (const SignKey& key : keys) {
        BOOST_TEST_CONTEXT(key.name) {
            const CScript script{SingleKeyScript(key)};
            Spend spend{script};
            const FlatSigningProvider provider{spend.Provider({})}; // no secret key
            SignatureData low, high;
            BOOST_CHECK(ProduceSignature(provider, DUMMY_SIGNATURE_CREATOR, spend.spent[Spend::IN].scriptPubKey, low));
            BOOST_CHECK(ProduceSignature(provider, DUMMY_MAXIMUM_SIGNATURE_CREATOR, spend.spent[Spend::IN].scriptPubKey, high));
            BOOST_REQUIRE_EQUAL(low.scriptWitness.stack.size(), 2U);
            BOOST_REQUIRE_EQUAL(high.scriptWitness.stack.size(), 2U);
            const size_t low_size{low.scriptWitness.stack[0].size()}, high_size{high.scriptWitness.stack[0].size()};
            if (key.pq) {
                BOOST_CHECK_EQUAL(low_size, key.pq->Scheme()->sig_bytes_sign_max + 1);
                BOOST_CHECK_EQUAL(high_size, low_size);
            } else if (key.pubkey.size() == 32) {
                BOOST_CHECK_EQUAL(low_size, 65U);
                BOOST_CHECK_EQUAL(high_size, 65U);
            } else {
                BOOST_CHECK_EQUAL(low_size, 71U);
                BOOST_CHECK_EQUAL(high_size, 72U);
            }
            // A real signature is never longer than the estimate.
            for (uint32_t locktime = 0; locktime < 3; ++locktime) {
                Spend real{script};
                real.tx.nLockTime = locktime;
                BOOST_CHECK(real.Sign(real.Provider({&key})));
                BOOST_REQUIRE_EQUAL(real.Witness().size(), 2U);
                BOOST_CHECK(real.Witness()[0].size() <= high_size);
            }
        }
    }
    {
        // 2 of 3: two signatures and the extra item.
        Spend spend{MultisigScript(2, {&Falcon512(), &EC(), &MLDSA44()})};
        SignatureData sigdata;
        BOOST_CHECK(ProduceSignature(spend.Provider({}), DUMMY_MAXIMUM_SIGNATURE_CREATOR, spend.spent[Spend::IN].scriptPubKey, sigdata));
        BOOST_REQUIRE_EQUAL(sigdata.scriptWitness.stack.size(), 4U);
        BOOST_CHECK(sigdata.scriptWitness.stack[0].empty());
        BOOST_CHECK_EQUAL(sigdata.scriptWitness.stack[1].size(), pq::kFalcon512Info.sig_bytes_sign_max + 1);
        BOOST_CHECK_EQUAL(sigdata.scriptWitness.stack[2].size(), 72U);
    }
}

// The key type and the key stores.
BOOST_AUTO_TEST_CASE(key_type_and_providers)
{
    for (const pq::SchemeInfo* info : pq::kKnownSchemes) {
        BOOST_TEST_CONTEXT(info->name) {
            std::array<unsigned char, 64> material;
            material.fill(0x5a);
            const auto key{QuantumKey::FromKeyMaterial(info->id, material)};
            BOOST_REQUIRE(key);
            BOOST_CHECK(key->IsValid());
            BOOST_CHECK(key->Scheme() == info);
            const QuantumPubKey& pubkey{key->GetPubKey()};
            BOOST_CHECK(pubkey.IsValid());
            BOOST_CHECK(pubkey.Scheme() == info);
            BOOST_CHECK_EQUAL(pubkey.Bytes().size(), info->pubkey_bytes + 1);
            BOOST_CHECK_EQUAL(pubkey.Bytes()[0], info->prefix);

            // The same key as the key generation of the wallet path gives.
            std::vector<uint8_t> raw;
            pq::SecureKeyBytes secret;
            BOOST_REQUIRE(pq::KeyGenFromSeed(1, info->id, material, raw, secret));
            BOOST_CHECK(std::equal(raw.begin(), raw.end(), pubkey.Bytes().begin() + 1, pubkey.Bytes().end()));
            BOOST_CHECK(secret == key->Secret());

            // The identifier is the SHA256 of the key with its prefix.
            uint256 hash;
            CSHA256().Write(pubkey.Bytes().data(), pubkey.Bytes().size()).Finalize(hash.begin());
            BOOST_CHECK(pubkey.GetID() == QuantumKeyID{hash});

            // From the secret alone.
            const auto restored{QuantumKey::FromSecret(*info, key->Secret())};
            BOOST_REQUIRE(restored);
            BOOST_CHECK(restored->GetPubKey() == pubkey);
            BOOST_CHECK(!QuantumKey::FromSecret(*info, std::span{key->Secret()}.first(info->seckey_bytes - 1)));
            const pq::SchemeInfo* other{info == &pq::kMLDSA87Info ? &pq::kMLDSA44Info : &pq::kMLDSA87Info};
            BOOST_CHECK(!QuantumKey::FromSecret(*other, key->Secret()));

            // It signs, and the signature belongs to this key only.
            const Bytes msg(64, 0x33);
            Bytes sig;
            BOOST_REQUIRE(key->Sign(msg, sig));
            BOOST_CHECK(pq::VerifyPrefixed(msg, sig, pubkey.Bytes()));
            material.fill(0x5b);
            const auto second{QuantumKey::FromKeyMaterial(info->id, material)};
            BOOST_REQUIRE(second);
            BOOST_CHECK(second->GetPubKey() != pubkey);
            BOOST_CHECK(!pq::VerifyPrefixed(msg, sig, second->GetPubKey().Bytes()));

            // Public keys that are not valid.
            Bytes bytes{pubkey.Bytes()};
            bytes.pop_back();
            BOOST_CHECK(!QuantumPubKey{bytes}.IsValid());
            BOOST_CHECK(QuantumPubKey{bytes}.Scheme() == nullptr);
            bytes = pubkey.Bytes();
            bytes[0] = 0x0c;
            BOOST_CHECK(!QuantumPubKey{bytes}.IsValid());
        }
    }
    BOOST_CHECK(!QuantumPubKey{}.IsValid());
    BOOST_CHECK(!QuantumKey{}.IsValid());
    Bytes sig{1, 2, 3};
    BOOST_CHECK(!QuantumKey{}.Sign(Bytes(64, 0), sig));
    BOOST_CHECK(sig.empty());

    // Key stores.
    const QuantumKey& key{*MLDSA44().pq};
    const QuantumKeyID id{key.GetPubKey().GetID()};
    const QuantumKeyID other_id{Falcon512().pq->GetPubKey().GetID()};
    FlatSigningProvider flat;
    QuantumKey out;
    BOOST_CHECK(!flat.GetQuantumKey(id, out));
    flat.quantum_keys.emplace(id, key);
    BOOST_CHECK(flat.GetQuantumKey(id, out));
    BOOST_CHECK(out.GetPubKey() == key.GetPubKey());
    BOOST_CHECK(!flat.GetQuantumKey(other_id, out));

    FlatSigningProvider merged;
    merged.quantum_keys.emplace(other_id, *Falcon512().pq);
    merged.Merge(FlatSigningProvider{flat});
    BOOST_CHECK(merged.GetQuantumKey(id, out));
    BOOST_CHECK(merged.GetQuantumKey(other_id, out));

    BOOST_CHECK(HidingSigningProvider(&flat, /*hide_secret=*/false, /*hide_origin=*/true).GetQuantumKey(id, out));
    BOOST_CHECK(!HidingSigningProvider(&flat, /*hide_secret=*/true, /*hide_origin=*/false).GetQuantumKey(id, out));

    MultiSigningProvider multi;
    BOOST_CHECK(!multi.GetQuantumKey(id, out));
    multi.AddProvider(std::make_unique<FlatSigningProvider>());
    multi.AddProvider(std::make_unique<FlatSigningProvider>(flat));
    BOOST_CHECK(multi.GetQuantumKey(id, out));
    BOOST_CHECK(!multi.GetQuantumKey(other_id, out));

    BOOST_CHECK(!DUMMY_SIGNING_PROVIDER.GetQuantumKey(id, out));

    // A key store that answers with another key than the one asked for does not get a signature.
    FlatSigningProvider wrong;
    wrong.quantum_keys.emplace(id, *MakePQKey(pq::SchemeId::MLDSA_44, 0x70).pq);
    Spend spend{SingleKeyScript(MLDSA44())};
    wrong.scripts.emplace(CScriptID{spend.script}, spend.script);
    BOOST_CHECK(!spend.Sign(wrong));
    BOOST_CHECK(spend.Witness().empty());
}

BOOST_AUTO_TEST_SUITE_END()
