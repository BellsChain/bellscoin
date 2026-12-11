// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <consensus/amount.h>
#include <crypto/sha256.h>
#include <key.h>
#include <policy/policy.h>
#include <pq/pq_api.h>
#include <pq/pq_key.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/util/random.h>
#include <uint256.h>
#include <uint512.h>

#include <array>
#include <cassert>
#include <map>
#include <optional>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

/** The rules of a block after the activation of the PQ output type. */
constexpr script_verify_flags CONSENSUS_FLAGS{MANDATORY_SCRIPT_VERIFY_FLAGS | OPCAT_DEPLOYMENT_SCRIPT_VERIFY_FLAGS};
/** What relay adds to them. */
constexpr script_verify_flags RELAY_ONLY_FLAGS{STANDARD_SCRIPT_VERIFY_FLAGS & ~CONSENSUS_FLAGS};

/** A key of one of the seven kinds that a PQ script knows. */
struct FuzzKey {
    Bytes pubkey; //!< As it stands in a script
    std::optional<QuantumKey> pq;
    CKey ec;
    bool schnorr{false};

    /** A signature of a 64-byte hash, without a hash type byte. */
    Bytes Sign(const uint512& hash) const
    {
        Bytes sig;
        if (pq) {
            if (!pq->Sign(std::span<const unsigned char>{hash.begin(), hash.size()}, sig)) sig.clear();
        } else if (schnorr) {
            sig.resize(64);
            if (!ec.SignSchnorr(QuantumECMessage(hash), sig, /*merkle_root=*/nullptr, uint256::ONE)) sig.clear();
        } else {
            if (!ec.Sign(QuantumECMessage(hash), sig)) sig.clear();
        }
        return sig;
    }

    void AddTo(FlatSigningProvider& provider) const
    {
        if (pq) {
            provider.quantum_keys.emplace(pq->GetPubKey().GetID(), *pq);
        } else {
            provider.keys.emplace(ec.GetPubKey().GetID(), ec);
            provider.pubkeys.emplace(ec.GetPubKey().GetID(), ec.GetPubKey());
        }
    }
};

/** The keys of the targets. Never destroyed: at exit the locked memory of the secrets is gone first. */
std::vector<FuzzKey>* g_keys_ptr{nullptr};

void initialize_quantum_script()
{
    static ECC_Context ecc_context{};
    static auto* keys{new std::vector<FuzzKey>};
    g_keys_ptr = keys;
    std::vector<FuzzKey>& g_keys{*keys};
    unsigned char fill{0x31};
    for (const pq::SchemeInfo* info : pq::kKnownSchemes) {
        std::array<unsigned char, 64> material;
        material.fill(fill++);
        FuzzKey key;
        key.pq = QuantumKey::FromKeyMaterial(info->id, material);
        assert(key.pq);
        key.pubkey = key.pq->GetPubKey().Bytes();
        g_keys.push_back(std::move(key));
    }
    for (const bool schnorr : {false, true}) {
        FuzzKey key;
        const Bytes secret(32, schnorr ? 0x22 : 0x11);
        key.ec.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
        assert(key.ec.IsValid());
        key.schnorr = schnorr;
        if (schnorr) {
            const XOnlyPubKey xonly{key.ec.GetPubKey()};
            key.pubkey.assign(xonly.begin(), xonly.end());
        } else {
            const CPubKey pubkey{key.ec.GetPubKey()};
            key.pubkey.assign(pubkey.begin(), pubkey.end());
        }
        g_keys.push_back(std::move(key));
    }
}

/** The opcodes of a PQ script that are reserved for upgrades, written out apart from the node's list. */
bool IsReservedOpcode(int opcode)
{
    return opcode == 80 || opcode == 98 || (opcode >= 127 && opcode <= 129) || (opcode >= 131 && opcode <= 134) ||
           (opcode >= 137 && opcode <= 138) || (opcode >= 141 && opcode <= 142) || (opcode >= 149 && opcode <= 153) ||
           (opcode >= 186 && opcode <= 203) || (opcode >= 205 && opcode <= 239) || (opcode >= 241 && opcode <= 254);
}

enum class Shape { PLAIN, RESERVED, UNREADABLE };

/** What decides the fate of a PQ script before it runs, and the places after its OP_CODESEPARATORs. */
Shape ShapeOf(const CScript& script, std::vector<size_t>& after_codeseparator)
{
    CScript::const_iterator pc{script.begin()};
    while (pc < script.end()) {
        opcodetype opcode;
        if (!script.GetOp(pc, opcode)) return Shape::UNREADABLE;
        if (IsReservedOpcode(opcode)) return Shape::RESERVED;
        if (opcode == OP_CODESEPARATOR) after_codeseparator.push_back(pc - script.begin());
    }
    return Shape::PLAIN;
}

/** The signature operations of a PQ script, counted apart from the node's function. */
size_t CountSigOps(const CScript& script)
{
    size_t count{0};
    CScript::const_iterator pc{script.begin()};
    opcodetype last{OP_INVALIDOPCODE};
    while (pc < script.end()) {
        opcodetype opcode;
        if (!script.GetOp(pc, opcode)) break;
        if (opcode == OP_CHECKSIG || opcode == OP_CHECKSIGVERIFY || opcode == OP_CHECKSIGFROMSTACK) {
            ++count;
        } else if (opcode == OP_CHECKMULTISIG || opcode == OP_CHECKMULTISIGVERIFY) {
            count += (last >= OP_1 && last <= OP_16) ? static_cast<size_t>(last - OP_1 + 1) : 20;
        }
        last = opcode;
    }
    return count;
}

CScript OutputScript(const CScript& script)
{
    uint256 hash;
    CSHA256().Write(script.data(), script.size()).Finalize(hash.begin());
    return CScript() << OP_2 << ToByteVector(hash);
}

/** A transaction with one to three inputs, of which input `in_pos` spends `spent[in_pos]`. */
struct FuzzSpend {
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    unsigned int in_pos{0};

    explicit FuzzSpend(FuzzedDataProvider& provider)
    {
        tx.version = provider.ConsumeIntegral<uint32_t>();
        tx.nLockTime = provider.ConsumeIntegral<uint32_t>();
        const size_t inputs{provider.ConsumeIntegralInRange<size_t>(1, 3)};
        in_pos = provider.ConsumeIntegralInRange<unsigned int>(0, inputs - 1);
        for (size_t i = 0; i < inputs; ++i) {
            CTxIn in;
            in.prevout = COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(i + 1)}), provider.ConsumeIntegralInRange<uint32_t>(0, 3)};
            in.nSequence = provider.ConsumeIntegral<uint32_t>();
            tx.vin.push_back(in);
            spent.emplace_back(ConsumeMoney(provider), CScript() << OP_1 << Bytes(32, static_cast<unsigned char>(i)));
        }
        const size_t outputs{provider.ConsumeIntegralInRange<size_t>(0, 3)};
        for (size_t i = 0; i < outputs; ++i) {
            const Bytes script{ConsumeRandomLengthByteVector(provider, 40)};
            tx.vout.emplace_back(ConsumeMoney(provider), CScript{script.begin(), script.end()});
        }
    }

    void SetScript(const CScript& script) { spent[in_pos].scriptPubKey = OutputScript(script); }

    /** The hash that a signature of the input signs, if the hash type has one for this transaction. */
    std::optional<uint512> SigHash(const CScript& script_code, uint8_t hash_type) const
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        uint512 hash;
        if (!SignatureHashQuantum(hash, script_code, tx, in_pos, hash_type, txdata)) return std::nullopt;
        return hash;
    }

    ScriptError Verify(script_verify_flags flags) const
    {
        const CTransaction final_tx{tx};
        PrecomputedTransactionData txdata;
        txdata.Init(final_tx, std::vector<CTxOut>{spent});
        const TransactionSignatureChecker checker{&final_tx, in_pos, spent[in_pos].nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
        ScriptError error{SCRIPT_ERR_UNKNOWN_ERROR};
        const bool ok{VerifyScript(final_tx.vin[in_pos].scriptSig, spent[in_pos].scriptPubKey, &final_tx.vin[in_pos].scriptWitness, flags, checker, &error)};
        assert(ok == (error == SCRIPT_ERR_OK));
        return error;
    }
};

constexpr std::array<uint8_t, 6> HASH_TYPES{SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL | SIGHASH_ANYONECANPAY, SIGHASH_NONE | SIGHASH_ANYONECANPAY, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY};

constexpr std::array<opcodetype, 34> COMMON_OPCODES{
    OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSIGFROMSTACK, OP_CHECKSIGFROMSTACKVERIFY,
    OP_CAT, OP_SHA512, OP_CODESEPARATOR, OP_CHECKTEMPLATEVERIFY, OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY,
    OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF, OP_VERIFY, OP_DUP, OP_2DUP, OP_DROP, OP_SWAP, OP_TUCK, OP_ROT, OP_SIZE,
    OP_EQUAL, OP_EQUALVERIFY, OP_SHA256, OP_HASH256, OP_TOALTSTACK, OP_FROMALTSTACK, OP_NOT, OP_ADD, OP_0, OP_1};

/** The opcodes at both sides of each border between the reserved opcodes and the others. One value
 *  of 256 gives the fuzzer nothing to find it by, so they are offered by name. */
constexpr std::array<uint8_t, 37> BORDER_OPCODES{
    79, 80, 81, 97, 98, 99, 125, 126, 127, 129, 130, 131, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143,
    148, 149, 153, 154, 185, 186, 187, 203, 204, 205, 239, 240, 241, 254, 255};

/** A number that depends on every byte of the input. For choices that the fuzzer has nothing to
 *  steer by, and that would all fall on the first value when the input has run out. */
uint64_t NumberOf(FuzzBufferType buffer)
{
    uint64_t number{0xcbf29ce484222325};
    for (const uint8_t byte : buffer) number = (number ^ byte) * 0x100000001b3;
    return number;
}

void FlipBit(FuzzedDataProvider& provider, Bytes& data)
{
    if (data.empty()) return;
    data[provider.ConsumeIntegralInRange<size_t>(0, data.size() - 1)] ^= static_cast<unsigned char>(1 << provider.ConsumeIntegralInRange<int>(0, 7));
}

} // namespace

// Any PQ script with any witness, with real keys and real signatures where the input asks for them.
// The rules that are checked hold whatever the script is.
FUZZ_TARGET(quantum_script, .init = initialize_quantum_script)
{
    SeedRandomStateForTest(SeedRand::ZEROS);
    const std::vector<FuzzKey>& g_keys{*g_keys_ptr};
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    FuzzSpend spend{provider};

    CScript script;
    LIMITED_WHILE(provider.ConsumeBool(), 48)
    {
        CallOneOf(
            provider,
            [&] { script << static_cast<opcodetype>(provider.ConsumeIntegral<uint8_t>()); },
            [&] { script << provider.PickValueInArray(COMMON_OPCODES); },
            [&] { script << static_cast<opcodetype>(provider.PickValueInArray(BORDER_OPCODES)); },
            [&] { script << PickValue(provider, g_keys).pubkey; },
            [&] {
                Bytes key{PickValue(provider, g_keys).pubkey};
                if (provider.ConsumeBool()) {
                    FlipBit(provider, key);
                } else if (provider.ConsumeBool()) {
                    key.pop_back();
                } else {
                    key.push_back(provider.ConsumeIntegral<uint8_t>());
                }
                script << key;
            },
            [&] { script << ConsumeRandomLengthByteVector(provider, 80); },
            [&] { script << provider.ConsumeIntegralInRange<int64_t>(-1, 21); },
            // around the largest item of a PQ script
            [&] { script << Bytes(provider.ConsumeIntegralInRange<size_t>(8188, 8195), 0x5a) << OP_DROP; });
    }
    if (provider.ConsumeIntegralInRange<int>(0, 31) == 31) {
        // around the largest PQ script
        const size_t target{provider.ConsumeIntegralInRange<size_t>(MAX_QUANTUM_SCRIPT_SIZE - 4, MAX_QUANTUM_SCRIPT_SIZE + 4)};
        while (script.size() + 8200 < target) script << Bytes(8189, 0x42) << OP_DROP;
        if (script.size() + 5 <= target) script << Bytes(target - script.size() - 4, 0x42) << OP_DROP;
    }
    spend.SetScript(script);
    std::vector<size_t> after_codeseparator;
    const Shape shape{ShapeOf(script, after_codeseparator)};

    std::vector<Bytes> stack;
    int signatures{0};
    LIMITED_WHILE(provider.ConsumeBool(), 24)
    {
        CallOneOf(
            provider,
            [&] { stack.push_back(ConsumeRandomLengthByteVector(provider, 80)); },
            [&] { stack.emplace_back(); },
            [&] { stack.push_back(Bytes{0x01}); },
            [&] { stack.push_back(PickValue(provider, g_keys).pubkey); },
            [&] { stack.emplace_back(provider.ConsumeIntegralInRange<size_t>(8188, 8195), uint8_t{0x5a}); },
            [&] {
                // A signature of the transaction, for the whole script or for what follows an OP_CODESEPARATOR
                if (signatures++ >= 6) return;
                const FuzzKey& key{PickValue(provider, g_keys)};
                const uint8_t hash_type{provider.ConsumeBool() ? provider.PickValueInArray(HASH_TYPES) : provider.ConsumeIntegral<uint8_t>()};
                CScript script_code{script};
                if (!after_codeseparator.empty() && provider.ConsumeBool()) {
                    script_code = CScript{script.begin() + PickValue(provider, after_codeseparator), script.end()};
                }
                const auto hash{spend.SigHash(script_code, hash_type)};
                Bytes sig{hash ? key.Sign(*hash) : Bytes{}};
                if (!sig.empty()) sig.push_back(hash_type);
                if (provider.ConsumeBool()) FlipBit(provider, sig);
                stack.push_back(std::move(sig));
            },
            [&] {
                // A signature of a message for OP_CHECKSIGFROMSTACK, and the message
                if (signatures++ >= 6) return;
                const FuzzKey& key{PickValue(provider, g_keys)};
                const Bytes message{ConsumeRandomLengthByteVector(provider, 64)};
                Bytes sig{key.Sign(QuantumMessageHash(message))};
                if (provider.ConsumeBool()) FlipBit(provider, sig);
                stack.push_back(std::move(sig));
                stack.push_back(message);
            });
    }
    bool oversized_item{false};
    for (const Bytes& item : stack) oversized_item |= item.size() > MAX_QUANTUM_SCRIPT_ELEMENT_SIZE;
    stack.emplace_back(script.begin(), script.end());
    spend.tx.vin[spend.in_pos].scriptWitness.stack = stack;

    const script_verify_flags relay_flags{CONSENSUS_FLAGS | (script_verify_flags::from_int(provider.ConsumeIntegral<script_verify_flags::value_type>()) & RELAY_ONLY_FLAGS)};
    const ScriptError in_block{spend.Verify(CONSENSUS_FLAGS)};
    const ScriptError in_relay{spend.Verify(relay_flags)};

    // The same answer every time
    assert(spend.Verify(CONSENSUS_FLAGS) == in_block);
    // What relay accepts, a block accepts
    assert(in_relay != SCRIPT_ERR_OK || in_block == SCRIPT_ERR_OK);
    // Before the activation the output has no rules, and the mempool of that time takes no spend of it
    assert(spend.Verify(CONSENSUS_FLAGS & ~script_verify_flags{SCRIPT_VERIFY_QUANTUM}) == SCRIPT_ERR_OK);
    assert(spend.Verify(relay_flags | SCRIPT_VERIFY_DISCOURAGE_OP_CAT_DEPLOYMENT) == SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);

    // What is decided before the script runs
    switch (shape) {
    case Shape::RESERVED:
        assert(in_block == SCRIPT_ERR_OK);
        assert(in_relay == ((relay_flags & SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS) ? SCRIPT_ERR_DISCOURAGE_OP_SUCCESS : SCRIPT_ERR_OK));
        break;
    case Shape::UNREADABLE:
        assert(in_block == SCRIPT_ERR_BAD_OPCODE);
        assert(in_relay == SCRIPT_ERR_BAD_OPCODE);
        break;
    case Shape::PLAIN:
        if (oversized_item) {
            assert(in_block == SCRIPT_ERR_PUSH_SIZE);
        } else if (script.size() > static_cast<size_t>(MAX_QUANTUM_SCRIPT_SIZE)) {
            assert(in_block == SCRIPT_ERR_SCRIPT_SIZE);
        }
        break;
    }

    // The count towards the block limit depends on the script alone
    const CScriptWitness& witness{spend.tx.vin[spend.in_pos].scriptWitness};
    assert(CountWitnessSigOps(CScript{}, spend.spent[spend.in_pos].scriptPubKey, witness, CONSENSUS_FLAGS) == QUANTUM_SIGOP_COST * CountSigOps(script));
    assert(CountWitnessSigOps(CScript{}, spend.spent[spend.in_pos].scriptPubKey, witness, CONSENSUS_FLAGS & ~script_verify_flags{SCRIPT_VERIFY_QUANTUM}) == 0);
}

// The script forms that the signing code of the node knows, with any of the keys, signed for any
// transaction with a part of the keys: the code says that it is done exactly when it holds enough
// keys, the spend is then valid for blocks and for relay, and it is no longer valid with one bit
// of a signature changed (three places are tried). A spend that is not done is not valid.
FUZZ_TARGET(quantum_script_sign, .init = initialize_quantum_script)
{
    SeedRandomStateForTest(SeedRand::ZEROS);
    const std::vector<FuzzKey>& g_keys{*g_keys_ptr};
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    FuzzSpend spend{provider};
    const int hash_type{provider.PickValueInArray(HASH_TYPES)};

    const size_t num_keys{provider.ConsumeIntegralInRange<size_t>(1, 4)};
    const bool multisig{provider.ConsumeBool()};
    const size_t required{multisig ? provider.ConsumeIntegralInRange<size_t>(1, num_keys) : num_keys};
    FlatSigningProvider keys;
    CScript script;
    size_t held{0};
    std::map<const FuzzKey*, bool> holds;
    if (multisig) script << static_cast<int64_t>(required);
    for (size_t i = 0; i < num_keys; ++i) {
        const FuzzKey& key{PickValue(provider, g_keys)};
        script << key.pubkey;
        if (!multisig) script << (i + 1 < num_keys ? OP_CHECKSIGVERIFY : OP_CHECKSIG);
        // A key that stands twice in the script is held for both places or for none.
        const auto [it, first_time]{holds.try_emplace(&key, false)};
        if (first_time) it->second = provider.ConsumeBool();
        if (it->second) {
            key.AddTo(keys);
            ++held;
        }
    }
    if (multisig) script << static_cast<int64_t>(num_keys) << OP_CHECKMULTISIG;
    spend.SetScript(script);
    keys.scripts.emplace(CScriptID{script}, script);

    PrecomputedTransactionData txdata;
    txdata.Init(spend.tx, std::vector<CTxOut>{spend.spent}, /*force=*/true);
    const MutableTransactionSignatureCreator creator{spend.tx, spend.in_pos, spend.spent[spend.in_pos].nValue, &txdata, SignOptions{.sighash_type = hash_type}};
    SignatureData sigdata;
    const bool complete{ProduceSignature(keys, creator, spend.spent[spend.in_pos].scriptPubKey, sigdata)};
    // SIGHASH_SINGLE has nothing to sign for an input without an output at its place.
    const bool signable{(hash_type & 3) != SIGHASH_SINGLE || spend.in_pos < spend.tx.vout.size()};
    assert(complete == (signable && held >= required));
    UpdateInput(spend.tx.vin[spend.in_pos], sigdata);
    if (!complete) {
        assert(spend.Verify(CONSENSUS_FLAGS) != SCRIPT_ERR_OK);
        return;
    }
    std::vector<Bytes>& stack{spend.tx.vin[spend.in_pos].scriptWitness.stack};
    assert(stack.size() == required + (multisig ? 2 : 1));
    assert(spend.Verify(CONSENSUS_FLAGS) == SCRIPT_ERR_OK);
    assert(spend.Verify(STANDARD_SCRIPT_VERIFY_FLAGS) == SCRIPT_ERR_OK);

    // One bit of one signature, three times. The places come from the whole input, so that they
    // spread over all bits of all signatures.
    const std::vector<Bytes> signed_stack{stack};
    const size_t first_sig{multisig ? 1U : 0U};
    uint64_t number{NumberOf(buffer)};
    for (int round = 0; round < 3; ++round) {
        stack = signed_stack;
        Bytes& sig{stack[first_sig + (number >> 33) % required]};
        assert(!sig.empty());
        number = number * 6364136223846793005 + 1442695040888963407;
        const size_t bit{static_cast<size_t>((number >> 20) % (sig.size() * 8))};
        sig[bit / 8] ^= static_cast<unsigned char>(1 << (bit % 8));
        assert(spend.Verify(CONSENSUS_FLAGS) != SCRIPT_ERR_OK);
    }
}
