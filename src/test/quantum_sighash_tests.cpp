// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <uint512.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {

struct HashVector {
    unsigned input;
    uint8_t hash_type;
    std::string hash; //!< Empty: there is no signature hash.
};

CMutableTransaction TestTx(size_t outputs)
{
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{1}), 0}, CScript{}, 0xfffffffe);
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{2}), 1}, CScript{}, 0xfffffffd);
    tx.vout.emplace_back(700, CScript{} << OP_TRUE);
    if (outputs > 1) tx.vout.emplace_back(500, CScript{} << OP_2);
    tx.nLockTime = 17;
    return tx;
}

const std::vector<CTxOut> SPENT{{1000, CScript{} << OP_TRUE}, {2000, CScript{} << OP_2}};

CScript ScriptCode()
{
    std::vector<unsigned char> key(33);
    for (size_t i = 0; i < key.size(); ++i) key[i] = 2 + i;
    return CScript{} << key << OP_CHECKSIG;
}

std::string Hash(const CMutableTransaction& tx, const std::vector<CTxOut>& spent, unsigned input, uint8_t hash_type, const CScript& script_code)
{
    PrecomputedTransactionData data;
    data.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
    uint512 hash;
    if (!SignatureHashQuantum(hash, script_code, tx, input, hash_type, data)) return "";
    return HexStr(hash);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(quantum_sighash_tests, BasicTestingSetup)

// The expected values come from a second implementation, written in Python with
// struct and hashlib only. With Tidecoin's tag that implementation gives the value
// of Tidecoin's fixed test vector for the same transaction.
BOOST_AUTO_TEST_CASE(fixed_vectors)
{
    const HashVector two_outputs[]{
        {0, 0x01,
         "39795e8ee5352e929819f51674e202b042f4dafdd0e4d1c7e5fe743c05897e13"
         "59309c2c9c71868cbae3a4c9d29c4f9e1c1fee67481dabe483f9afc6a482fa93"},
        {0, 0x02,
         "29a4cfa01d2e01ac0e51e13bf9f9e967be56eafc2b2293cc126bdffb468faae9"
         "958d85af3818193a6ab93e081dbe118193cd9985d5c8e544d7b4eec148abc900"},
        {0, 0x03,
         "3d71124996e08290697c500b75ce4db48b31665f4d60d8ba6aa8028623f712d7"
         "9aa6e247dcb3e124805c34171aa002d9fe105e8bcf7a14d9c8f59891ef417d73"},
        {0, 0x81,
         "20bebeea4da6720150ab1cdea91cbd4be6dcdf654ddb174f885771f0c4138d6e"
         "f6887b2ee655208b893938ba93dc3f767bfd8df1b565076ecdc6d551b9d986d2"},
        {0, 0x82,
         "6c72abc5f36cc4bc22b37d3fc3ac0b5169fea7c761cabcd136317fee9834565d"
         "09891b5554f7e49f8f9b4475a4bc0c3aa6c5488ff9d9c244d7ff5b82f70d4488"},
        {0, 0x83,
         "e98ae3c4be2686d984df70fcab0f5d7c93a1a24796954d6d9ae6864d7c74f27c"
         "21c65772142f9dee53a4abfa17dabfaec293fc470c7bb044e9881f8caecb9d40"},
        {1, 0x01,
         "3a6b204f9739d2b99acfd32c655cfb1dddfa6d1eaf2ae58c94595070595fbdc4"
         "d12ebd48d3987e12177bef60417314a1f9d425f63370b1edcc9a056d0ee8d2fe"},
        {1, 0x02,
         "71b5ee20d75c3966b48b1d58f8fb067dc038f3df184df9d56abe7d0ae11c95d8"
         "06af2e103f62f75f1c67ae6984535e924443d4bb8ef5dc322d6c7200aaecdea8"},
        {1, 0x03,
         "a56b4da43641c2da7ab3000e769eb686ce375495ff0301f4e29d7b2a67ce02c1"
         "54c96e4d06ec8bfcd49e700cfdfc6dafa82e47870b0224517b5d07d5707b2a24"},
        {1, 0x81,
         "c2c5aba1909580cb3fa016b943776b1bec5bd11b5878539aa776cf318ee848ab"
         "1409dabe8070421e8d85db48e77d5c617e8929b3552e611ba4106fc2fe760726"},
        {1, 0x82,
         "017f0fa74cb547c76712da22987af2b2af252f644fb0df96c1f7b56560f18b20"
         "a2200f65013cd1e8995102e141bc3feea1af0a29af5d0e33c3d9042a30378818"},
        {1, 0x83,
         "3654c9a028e23a3383106dd8ef2d8f13a1877ff22446051177cff7eb7b803c86"
         "48594fb3ac720ec69d7526fc0534820b7cd7797171efe575b339e784db61a0d9"},
    };
    const HashVector one_output[]{
        {0, 0x01,
         "d9ec9eb5f041e67bfb4b0c40c6dcec097a505748a580a26cd2c726a81fed8d60"
         "a885ed13b46c3f1bcd57b0e584bb5af86b80733c0bb842040c808e6f89989339"},
        {0, 0x02,
         "29a4cfa01d2e01ac0e51e13bf9f9e967be56eafc2b2293cc126bdffb468faae9"
         "958d85af3818193a6ab93e081dbe118193cd9985d5c8e544d7b4eec148abc900"},
        {0, 0x03,
         "3d71124996e08290697c500b75ce4db48b31665f4d60d8ba6aa8028623f712d7"
         "9aa6e247dcb3e124805c34171aa002d9fe105e8bcf7a14d9c8f59891ef417d73"},
        {0, 0x81,
         "96a2c7ab407c6e1af4b07cc452cad84f10455c3770c641d4271a29a0d89bd31b"
         "ee9d4df40924e97c2eb8df95e2abf34458ccbf7b5057d0251b447e8a509b5470"},
        {0, 0x82,
         "6c72abc5f36cc4bc22b37d3fc3ac0b5169fea7c761cabcd136317fee9834565d"
         "09891b5554f7e49f8f9b4475a4bc0c3aa6c5488ff9d9c244d7ff5b82f70d4488"},
        {0, 0x83,
         "e98ae3c4be2686d984df70fcab0f5d7c93a1a24796954d6d9ae6864d7c74f27c"
         "21c65772142f9dee53a4abfa17dabfaec293fc470c7bb044e9881f8caecb9d40"},
        {1, 0x01,
         "c7892215543b48b1197101a35314b56d4d3d536bdeaf9ad475ea8b1ae362f43f"
         "987a25d144773d5dc3ae11b7a97a533a66505fe3e20fb9ab392c20643fcc41bd"},
        {1, 0x02,
         "71b5ee20d75c3966b48b1d58f8fb067dc038f3df184df9d56abe7d0ae11c95d8"
         "06af2e103f62f75f1c67ae6984535e924443d4bb8ef5dc322d6c7200aaecdea8"},
        {1, 0x03,
         ""},
        {1, 0x81,
         "0628cc12defe2e2877d3ea4d70347eb60928f473a3493244f14415ff1373499b"
         "37c24b21cc08843983cbe69cdd80fb548c7114f59493ac8c8fabc2774712ed57"},
        {1, 0x82,
         "017f0fa74cb547c76712da22987af2b2af252f644fb0df96c1f7b56560f18b20"
         "a2200f65013cd1e8995102e141bc3feea1af0a29af5d0e33c3d9042a30378818"},
        {1, 0x83,
         ""},
    };
    for (const auto& v : two_outputs) {
        BOOST_TEST_CONTEXT("two outputs, input " << v.input << ", hash type " << int{v.hash_type}) {
            BOOST_CHECK_EQUAL(Hash(TestTx(2), SPENT, v.input, v.hash_type, ScriptCode()), v.hash);
        }
    }
    for (const auto& v : one_output) {
        BOOST_TEST_CONTEXT("one output, input " << v.input << ", hash type " << int{v.hash_type}) {
            BOOST_CHECK_EQUAL(Hash(TestTx(1), SPENT, v.input, v.hash_type, ScriptCode()), v.hash);
        }
    }
}

BOOST_AUTO_TEST_CASE(hash_types)
{
    const CMutableTransaction tx{TestTx(2)};
    std::vector<std::string> seen;
    for (int hash_type = 0; hash_type < 256; ++hash_type) {
        const bool defined = (hash_type >= 0x01 && hash_type <= 0x03) || (hash_type >= 0x81 && hash_type <= 0x83);
        const std::string hash{Hash(tx, SPENT, 0, hash_type, ScriptCode())};
        BOOST_CHECK_EQUAL(!hash.empty(), defined);
        if (defined) {
            BOOST_CHECK(std::ranges::find(seen, hash) == seen.end());
            seen.push_back(hash);
        }
    }
    BOOST_CHECK_EQUAL(seen.size(), 6U);
}

BOOST_AUTO_TEST_CASE(needs_the_spent_outputs)
{
    const CMutableTransaction tx{TestTx(2)};
    uint512 hash;
    PrecomputedTransactionData none;
    none.Init(tx, {}, /*force=*/true);
    BOOST_CHECK(!none.m_quantum_ready);
    for (const uint8_t hash_type : {0x01, 0x81}) {
        BOOST_CHECK(!SignatureHashQuantum(hash, ScriptCode(), tx, 0, hash_type, none));
    }
    BOOST_CHECK(!SignatureHashQuantum(hash, ScriptCode(), tx, 0, SIGHASH_ALL, PrecomputedTransactionData{}));

    // Without the request of the caller, the hashes are made when an input spends a
    // PQ output with a witness, and only then.
    std::vector<CTxOut> spent{SPENT};
    PrecomputedTransactionData no_pq_input;
    no_pq_input.Init(tx, std::vector<CTxOut>{spent}, /*force=*/false);
    BOOST_CHECK(!no_pq_input.m_quantum_ready);

    spent[1].scriptPubKey = CScript{} << OP_2 << std::vector<unsigned char>(32, 0x55);
    PrecomputedTransactionData no_witness;
    no_witness.Init(tx, std::vector<CTxOut>{spent}, /*force=*/false);
    BOOST_CHECK(!no_witness.m_quantum_ready);

    CMutableTransaction with_witness{tx};
    with_witness.vin[1].scriptWitness.stack.push_back({0x51});
    PrecomputedTransactionData pq_input;
    pq_input.Init(with_witness, std::vector<CTxOut>{spent}, /*force=*/false);
    BOOST_CHECK(pq_input.m_quantum_ready);
    BOOST_CHECK(SignatureHashQuantum(hash, ScriptCode(), with_witness, 1, SIGHASH_ALL, pq_input));
    BOOST_CHECK_EQUAL(HexStr(hash), Hash(with_witness, spent, 1, SIGHASH_ALL, ScriptCode()));

    // The same program with another witness version or another length is not the PQ output type.
    for (const CScript& other : {CScript{} << OP_3 << std::vector<unsigned char>(32, 0x55),
                                 CScript{} << OP_2 << std::vector<unsigned char>(33, 0x55),
                                 CScript{} << OP_2 << std::vector<unsigned char>(20, 0x55)}) {
        spent[1].scriptPubKey = other;
        PrecomputedTransactionData data;
        data.Init(with_witness, std::vector<CTxOut>{spent}, /*force=*/false);
        BOOST_CHECK(!data.m_quantum_ready);
    }
}

BOOST_AUTO_TEST_CASE(what_each_hash_type_covers)
{
    const CMutableTransaction tx{TestTx(2)};
    const CScript script_code{ScriptCode()};
    enum Change { OTHER_AMOUNT, OTHER_SCRIPT, OTHER_PREVOUT, OTHER_SEQUENCE, OWN_AMOUNT, OWN_SEQUENCE, OWN_OUTPUT, OTHER_OUTPUT, SCRIPT_CODE, VERSION, LOCKTIME, NEW_OUTPUT, NUM_CHANGES };
    // Input 0 signs. For every hash type: does the change give another hash?
    const auto covered = [](uint8_t hash_type, Change change) {
        const uint8_t out{static_cast<uint8_t>(hash_type & 3)};
        const bool acp{(hash_type & 0x80) != 0};
        switch (change) {
        case OTHER_AMOUNT: case OTHER_SCRIPT: case OTHER_PREVOUT: return !acp;
        case OTHER_SEQUENCE: return !acp && out == SIGHASH_ALL;
        case OWN_AMOUNT: case OWN_SEQUENCE: case SCRIPT_CODE: case VERSION: case LOCKTIME: return true;
        case OWN_OUTPUT: return out != SIGHASH_NONE;
        case OTHER_OUTPUT: case NEW_OUTPUT: return out == SIGHASH_ALL;
        case NUM_CHANGES: break;
        }
        assert(false);
    };
    for (const uint8_t hash_type : {0x01, 0x02, 0x03, 0x81, 0x82, 0x83}) {
        const std::string original{Hash(tx, SPENT, 0, hash_type, script_code)};
        BOOST_REQUIRE(!original.empty());
        for (int c = 0; c < NUM_CHANGES; ++c) {
            CMutableTransaction changed_tx{tx};
            std::vector<CTxOut> changed_spent{SPENT};
            CScript changed_code{script_code};
            switch (static_cast<Change>(c)) {
            case OTHER_AMOUNT: changed_spent[1].nValue += 1; break;
            case OTHER_SCRIPT: changed_spent[1].scriptPubKey << OP_NOP; break;
            case OTHER_PREVOUT: changed_tx.vin[1].prevout.n += 1; break;
            case OTHER_SEQUENCE: changed_tx.vin[1].nSequence -= 1; break;
            case OWN_AMOUNT: changed_spent[0].nValue += 1; break;
            case OWN_SEQUENCE: changed_tx.vin[0].nSequence -= 1; break;
            case OWN_OUTPUT: changed_tx.vout[0].nValue += 1; break;
            case OTHER_OUTPUT: changed_tx.vout[1].nValue += 1; break;
            case SCRIPT_CODE: changed_code << OP_NOP; break;
            case VERSION: changed_tx.version = 3; break;
            case LOCKTIME: changed_tx.nLockTime += 1; break;
            case NEW_OUTPUT: changed_tx.vout.emplace_back(1, CScript{} << OP_3); break;
            case NUM_CHANGES: break;
            }
            BOOST_TEST_CONTEXT("hash type " << int{hash_type} << ", change " << c) {
                const std::string changed{Hash(changed_tx, changed_spent, 0, hash_type, changed_code)};
                BOOST_REQUIRE(!changed.empty());
                BOOST_CHECK_EQUAL(changed != original, covered(hash_type, static_cast<Change>(c)));
            }
        }
        // The two inputs never have the same hash.
        BOOST_CHECK(Hash(tx, SPENT, 1, hash_type, script_code) != original);
    }
}

BOOST_AUTO_TEST_SUITE_END()
