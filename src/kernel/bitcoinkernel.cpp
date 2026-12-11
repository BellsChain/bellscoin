// Copyright (c) 2022-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#define BELLSKERNEL_BUILD

#include <kernel/bitcoinkernel.h>

#include <chain.h>
#include <coins.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <kernel/caches.h>
#include <kernel/chainparams.h>
#include <kernel/checks.h>
#include <kernel/context.h>
#include <kernel/notifications_interface.h>
#include <kernel/warning.h>
#include <logging.h>
#include <node/blockstorage.h>
#include <node/chainstate.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/verify_flags.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>
#include <undo.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/result.h>
#include <util/signalinterrupt.h>
#include <util/task_runner.h>
#include <util/time.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>

#include <cstddef>
#include <cstring>
#include <exception>
#include <functional>
#include <limits>
#include <list>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace Consensus {
struct Params;
} // namespace Consensus

using kernel::ChainstateRole;
using util::ImmediateTaskRunner;

// Define G_TRANSLATION_FUN symbol in libbitcoinkernel library so users of the
// library aren't required to export this symbol
extern const TranslateFn G_TRANSLATION_FUN{nullptr};

static const kernel::Context belk_context_static{};

namespace {

//! Size of a serialized block header without an auxpow.
constexpr size_t HEADER_BYTES{80};

bool is_valid_flag_combination(script_verify_flags flags)
{
    if (flags & SCRIPT_VERIFY_CLEANSTACK && ~flags & (SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS)) return false;
    if (flags & SCRIPT_VERIFY_WITNESS && ~flags & SCRIPT_VERIFY_P2SH) return false;
    return true;
}

class WriterStream
{
private:
    belk_WriteBytes m_writer;
    void* m_user_data;

public:
    WriterStream(belk_WriteBytes writer, void* user_data)
        : m_writer{writer}, m_user_data{user_data} {}

    //
    // Stream subset
    //
    void write(std::span<const std::byte> src)
    {
        if (m_writer(src.data(), src.size(), m_user_data) != 0) {
            throw std::runtime_error("Failed to write serialization data");
        }
    }

    template <typename T>
    WriterStream& operator<<(const T& obj)
    {
        ::Serialize(*this, obj);
        return *this;
    }
};

template <typename C, typename CPP>
struct Handle {
    static C* ref(CPP* cpp_type)
    {
        return reinterpret_cast<C*>(cpp_type);
    }

    static const C* ref(const CPP* cpp_type)
    {
        return reinterpret_cast<const C*>(cpp_type);
    }

    template <typename... Args>
    static C* create(Args&&... args)
    {
        auto cpp_obj{std::make_unique<CPP>(std::forward<Args>(args)...)};
        return ref(cpp_obj.release());
    }

    static C* copy(const C* ptr)
    {
        auto cpp_obj{std::make_unique<CPP>(get(ptr))};
        return ref(cpp_obj.release());
    }

    static const CPP& get(const C* ptr)
    {
        return *reinterpret_cast<const CPP*>(ptr);
    }

    static CPP& get(C* ptr)
    {
        return *reinterpret_cast<CPP*>(ptr);
    }

    static void operator delete(void* ptr)
    {
        delete reinterpret_cast<CPP*>(ptr);
    }
};

} // namespace

struct belk_BlockTreeEntry: Handle<belk_BlockTreeEntry, CBlockIndex> {};
struct belk_Block : Handle<belk_Block, std::shared_ptr<const CBlock>> {};
struct belk_BlockValidationState : Handle<belk_BlockValidationState, BlockValidationState> {};
struct belk_TxValidationState : Handle<belk_TxValidationState, TxValidationState> {};

namespace {

BCLog::Level get_bclog_level(belk_LogLevel level)
{
    switch (level) {
    case belk_LogLevel_INFO: {
        return BCLog::Level::Info;
    }
    case belk_LogLevel_DEBUG: {
        return BCLog::Level::Debug;
    }
    case belk_LogLevel_TRACE: {
        return BCLog::Level::Trace;
    }
    }
    assert(false);
}

BCLog::LogFlags get_bclog_flag(belk_LogCategory category)
{
    switch (category) {
    case belk_LogCategory_BENCH: {
        return BCLog::LogFlags::BENCH;
    }
    case belk_LogCategory_BLOCKSTORAGE: {
        return BCLog::LogFlags::BLOCKSTORAGE;
    }
    case belk_LogCategory_COINDB: {
        return BCLog::LogFlags::COINDB;
    }
    case belk_LogCategory_LEVELDB: {
        return BCLog::LogFlags::LEVELDB;
    }
    case belk_LogCategory_MEMPOOL: {
        return BCLog::LogFlags::MEMPOOL;
    }
    case belk_LogCategory_PRUNE: {
        return BCLog::LogFlags::PRUNE;
    }
    case belk_LogCategory_RAND: {
        return BCLog::LogFlags::RAND;
    }
    case belk_LogCategory_REINDEX: {
        return BCLog::LogFlags::REINDEX;
    }
    case belk_LogCategory_VALIDATION: {
        return BCLog::LogFlags::VALIDATION;
    }
    case belk_LogCategory_KERNEL: {
        return BCLog::LogFlags::KERNEL;
    }
    case belk_LogCategory_ALL: {
        return BCLog::LogFlags::ALL;
    }
    }
    assert(false);
}

belk_SynchronizationState cast_state(SynchronizationState state)
{
    switch (state) {
    case SynchronizationState::INIT_REINDEX:
        return belk_SynchronizationState_INIT_REINDEX;
    case SynchronizationState::INIT_DOWNLOAD:
        return belk_SynchronizationState_INIT_DOWNLOAD;
    case SynchronizationState::POST_INIT:
        return belk_SynchronizationState_POST_INIT;
    } // no default case, so the compiler can warn about missing cases
    assert(false);
}

belk_Warning cast_belk_warning(kernel::Warning warning)
{
    switch (warning) {
    case kernel::Warning::UNKNOWN_NEW_RULES_ACTIVATED:
        return belk_Warning_UNKNOWN_NEW_RULES_ACTIVATED;
    case kernel::Warning::LARGE_WORK_INVALID_CHAIN:
        return belk_Warning_LARGE_WORK_INVALID_CHAIN;
    } // no default case, so the compiler can warn about missing cases
    assert(false);
}

struct LoggingConnection {
    std::unique_ptr<std::list<std::function<void(const std::string&)>>::iterator> m_connection;
    void* m_user_data;
    std::function<void(void* user_data)> m_deleter;

    LoggingConnection(belk_LogCallback callback, void* user_data, belk_DestroyCallback user_data_destroy_callback)
    {
        LOCK(cs_main);

        auto connection{LogInstance().PushBackCallback([callback, user_data](const std::string& str) { callback(user_data, str.c_str(), str.length()); })};

        // Only start logging if we just added the connection.
        if (LogInstance().NumConnections() == 1 && !LogInstance().StartLogging()) {
            LogError("Logger start failed.");
            LogInstance().DeleteCallback(connection);
            if (user_data && user_data_destroy_callback) {
                user_data_destroy_callback(user_data);
            }
            throw std::runtime_error("Failed to start logging");
        }

        m_connection = std::make_unique<std::list<std::function<void(const std::string&)>>::iterator>(connection);
        m_user_data = user_data;
        m_deleter = user_data_destroy_callback;

        LogDebug(BCLog::KERNEL, "Logger connected.");
    }

    ~LoggingConnection()
    {
        LOCK(cs_main);
        LogDebug(BCLog::KERNEL, "Logger disconnecting.");

        // Switch back to buffering by calling DisconnectTestLogger if the
        // connection that we are about to remove is the last one.
        if (LogInstance().NumConnections() == 1) {
            LogInstance().DisconnectTestLogger();
        } else {
            LogInstance().DeleteCallback(*m_connection);
        }

        m_connection.reset();
        if (m_user_data && m_deleter) {
            m_deleter(m_user_data);
        }
    }
};

class KernelNotifications final : public kernel::Notifications
{
private:
    belk_NotificationInterfaceCallbacks m_cbs;

public:
    KernelNotifications(belk_NotificationInterfaceCallbacks cbs)
        : m_cbs{cbs}
    {
    }

    ~KernelNotifications()
    {
        if (m_cbs.user_data && m_cbs.user_data_destroy) {
            m_cbs.user_data_destroy(m_cbs.user_data);
        }
        m_cbs.user_data_destroy = nullptr;
        m_cbs.user_data = nullptr;
    }

    kernel::InterruptResult blockTip(SynchronizationState state, const CBlockIndex& index, double verification_progress) override
    {
        if (m_cbs.block_tip) m_cbs.block_tip(m_cbs.user_data, cast_state(state), belk_BlockTreeEntry::ref(&index), verification_progress);
        return {};
    }
    void headerTip(SynchronizationState state, int64_t height, int64_t timestamp, bool presync) override
    {
        if (m_cbs.header_tip) m_cbs.header_tip(m_cbs.user_data, cast_state(state), height, timestamp, presync ? 1 : 0);
    }
    void progress(const bilingual_str& title, int progress_percent, bool resume_possible) override
    {
        if (m_cbs.progress) m_cbs.progress(m_cbs.user_data, title.original.c_str(), title.original.length(), progress_percent, resume_possible ? 1 : 0);
    }
    void warningSet(kernel::Warning id, const bilingual_str& message) override
    {
        if (m_cbs.warning_set) m_cbs.warning_set(m_cbs.user_data, cast_belk_warning(id), message.original.c_str(), message.original.length());
    }
    void warningUnset(kernel::Warning id) override
    {
        if (m_cbs.warning_unset) m_cbs.warning_unset(m_cbs.user_data, cast_belk_warning(id));
    }
    void flushError(const bilingual_str& message) override
    {
        if (m_cbs.flush_error) m_cbs.flush_error(m_cbs.user_data, message.original.c_str(), message.original.length());
    }
    void fatalError(const bilingual_str& message) override
    {
        if (m_cbs.fatal_error) m_cbs.fatal_error(m_cbs.user_data, message.original.c_str(), message.original.length());
    }
};

class KernelValidationInterface final : public CValidationInterface
{
public:
    belk_ValidationInterfaceCallbacks m_cbs;

    explicit KernelValidationInterface(const belk_ValidationInterfaceCallbacks vi_cbs) : m_cbs{vi_cbs} {}

    ~KernelValidationInterface()
    {
        if (m_cbs.user_data && m_cbs.user_data_destroy) {
            m_cbs.user_data_destroy(m_cbs.user_data);
        }
        m_cbs.user_data = nullptr;
        m_cbs.user_data_destroy = nullptr;
    }

protected:
    void BlockChecked(const std::shared_ptr<const CBlock>& block, const BlockValidationState& stateIn) override
    {
        if (m_cbs.block_checked) {
            m_cbs.block_checked(m_cbs.user_data,
                                belk_Block::copy(belk_Block::ref(&block)),
                                belk_BlockValidationState::ref(&stateIn));
        }
    }

    void NewPoWValidBlock(const CBlockIndex* pindex, const std::shared_ptr<const CBlock>& block) override
    {
        if (m_cbs.pow_valid_block) {
            m_cbs.pow_valid_block(m_cbs.user_data,
                                  belk_Block::copy(belk_Block::ref(&block)),
                                  belk_BlockTreeEntry::ref(pindex));
        }
    }

    void BlockConnected(const ChainstateRole& role, const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex) override
    {
        if (m_cbs.block_connected) {
            m_cbs.block_connected(m_cbs.user_data,
                                  belk_Block::copy(belk_Block::ref(&block)),
                                  belk_BlockTreeEntry::ref(pindex));
        }
    }

    void BlockDisconnected(const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex) override
    {
        if (m_cbs.block_disconnected) {
            m_cbs.block_disconnected(m_cbs.user_data,
                                     belk_Block::copy(belk_Block::ref(&block)),
                                     belk_BlockTreeEntry::ref(pindex));
        }
    }
};

struct ContextOptions {
    mutable Mutex m_mutex;
    std::unique_ptr<const CChainParams> m_chainparams GUARDED_BY(m_mutex);
    std::shared_ptr<KernelNotifications> m_notifications GUARDED_BY(m_mutex);
    std::shared_ptr<KernelValidationInterface> m_validation_interface GUARDED_BY(m_mutex);
};

class Context
{
public:
    std::unique_ptr<kernel::Context> m_context;

    std::shared_ptr<KernelNotifications> m_notifications;

    std::unique_ptr<util::SignalInterrupt> m_interrupt;

    std::unique_ptr<ValidationSignals> m_signals;

    std::unique_ptr<const CChainParams> m_chainparams;

    std::shared_ptr<KernelValidationInterface> m_validation_interface;

    Context(const ContextOptions* options, bool& sane)
        : m_context{std::make_unique<kernel::Context>()},
          m_interrupt{std::make_unique<util::SignalInterrupt>()}
    {
        if (options) {
            LOCK(options->m_mutex);
            if (options->m_chainparams) {
                m_chainparams = std::make_unique<const CChainParams>(*options->m_chainparams);
            }
            if (options->m_notifications) {
                m_notifications = options->m_notifications;
            }
            if (options->m_validation_interface) {
                m_signals = std::make_unique<ValidationSignals>(std::make_unique<ImmediateTaskRunner>());
                m_validation_interface = options->m_validation_interface;
                m_signals->RegisterSharedValidationInterface(m_validation_interface);
            }
        }

        if (!m_chainparams) {
            m_chainparams = CChainParams::Main();
        }
        if (!m_notifications) {
            m_notifications = std::make_shared<KernelNotifications>(belk_NotificationInterfaceCallbacks{
                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr});
        }

        if (!kernel::SanityChecks(*m_context)) {
            sane = false;
        }
    }

    ~Context()
    {
        if (m_signals) {
            m_signals->UnregisterSharedValidationInterface(m_validation_interface);
        }
    }
};

//! Helper struct to wrap the ChainstateManager-related Options
struct ChainstateManagerOptions {
    mutable Mutex m_mutex;
    ChainstateManager::Options m_chainman_options GUARDED_BY(m_mutex);
    node::BlockManager::Options m_blockman_options GUARDED_BY(m_mutex);
    std::shared_ptr<const Context> m_context;
    node::ChainstateLoadOptions m_chainstate_load_options GUARDED_BY(m_mutex);
    uint64_t m_db_cache_bytes GUARDED_BY(m_mutex){DEFAULT_KERNEL_CACHE};

    ChainstateManagerOptions(const std::shared_ptr<const Context>& context, const fs::path& data_dir, const fs::path& blocks_dir)
        : m_chainman_options{ChainstateManager::Options{
              .chainparams = *context->m_chainparams,
              .datadir = data_dir,
              .notifications = *context->m_notifications,
              .signals = context->m_signals.get()}},
          m_blockman_options{node::BlockManager::Options{
              .chainparams = *context->m_chainparams,
              .blocks_dir = blocks_dir,
              .notifications = *context->m_notifications,
              .block_tree_db_params = DBParams{
                  .path = data_dir / "blocks" / "index",
                  .cache_bytes = kernel::CacheSizes{DEFAULT_KERNEL_CACHE}.block_tree_db,
              }}},
          m_context{context}, m_chainstate_load_options{node::ChainstateLoadOptions{}}
    {
    }
};

struct ChainMan {
    std::unique_ptr<ChainstateManager> m_chainman;
    std::shared_ptr<const Context> m_context;

    ChainMan(std::unique_ptr<ChainstateManager> chainman, std::shared_ptr<const Context> context)
        : m_chainman(std::move(chainman)), m_context(std::move(context)) {}
};

} // namespace

struct belk_Transaction : Handle<belk_Transaction, std::shared_ptr<const CTransaction>> {};
struct belk_TransactionOutput : Handle<belk_TransactionOutput, CTxOut> {};
struct belk_ScriptPubkey : Handle<belk_ScriptPubkey, CScript> {};
struct belk_LoggingConnection : Handle<belk_LoggingConnection, LoggingConnection> {};
struct belk_ContextOptions : Handle<belk_ContextOptions, ContextOptions> {};
struct belk_Context : Handle<belk_Context, std::shared_ptr<const Context>> {};
struct belk_ChainParameters : Handle<belk_ChainParameters, CChainParams> {};
struct belk_ChainstateManagerOptions : Handle<belk_ChainstateManagerOptions, ChainstateManagerOptions> {};
struct belk_ChainstateManager : Handle<belk_ChainstateManager, ChainMan> {};
struct belk_Chain : Handle<belk_Chain, CChain> {};
struct belk_BlockSpentOutputs : Handle<belk_BlockSpentOutputs, std::shared_ptr<CBlockUndo>> {};
struct belk_TransactionSpentOutputs : Handle<belk_TransactionSpentOutputs, CTxUndo> {};
struct belk_Coin : Handle<belk_Coin, Coin> {};
struct belk_BlockHash : Handle<belk_BlockHash, uint256> {};
struct belk_TransactionInput : Handle<belk_TransactionInput, CTxIn> {};
struct belk_WitnessStack : Handle<belk_WitnessStack, CScriptWitness> {};
struct belk_TransactionOutPoint: Handle<belk_TransactionOutPoint, COutPoint> {};
struct belk_Txid: Handle<belk_Txid, Txid> {};
struct belk_PrecomputedTransactionData : Handle<belk_PrecomputedTransactionData, PrecomputedTransactionData> {};
struct belk_BlockHeader: Handle<belk_BlockHeader, CBlockHeader> {};
struct belk_ConsensusParams: Handle<belk_ConsensusParams, Consensus::Params> {};

belk_Transaction* belk_transaction_create(const void* raw_transaction, size_t raw_transaction_len)
{
    assert(raw_transaction != nullptr || raw_transaction_len == 0);
    try {
        SpanReader stream{std::span{reinterpret_cast<const std::byte*>(raw_transaction), raw_transaction_len}};
        return belk_Transaction::create(std::make_shared<const CTransaction>(deserialize, TX_WITH_WITNESS, stream));
    } catch (...) {
        return nullptr;
    }
}

size_t belk_transaction_count_outputs(const belk_Transaction* transaction)
{
    return belk_Transaction::get(transaction)->vout.size();
}

const belk_TransactionOutput* belk_transaction_get_output_at(const belk_Transaction* transaction, size_t output_index)
{
    const CTransaction& tx = *belk_Transaction::get(transaction);
    assert(output_index < tx.vout.size());
    return belk_TransactionOutput::ref(&tx.vout[output_index]);
}

size_t belk_transaction_count_inputs(const belk_Transaction* transaction)
{
    return belk_Transaction::get(transaction)->vin.size();
}

const belk_TransactionInput* belk_transaction_get_input_at(const belk_Transaction* transaction, size_t input_index)
{
    assert(input_index < belk_Transaction::get(transaction)->vin.size());
    return belk_TransactionInput::ref(&belk_Transaction::get(transaction)->vin[input_index]);
}

uint32_t belk_transaction_get_locktime(const belk_Transaction* transaction)
{
    return belk_Transaction::get(transaction)->nLockTime;
}

const belk_Txid* belk_transaction_get_txid(const belk_Transaction* transaction)
{
    return belk_Txid::ref(&belk_Transaction::get(transaction)->GetHash());
}

belk_Transaction* belk_transaction_copy(const belk_Transaction* transaction)
{
    return belk_Transaction::copy(transaction);
}

int belk_transaction_to_bytes(const belk_Transaction* transaction, belk_WriteBytes writer, void* user_data)
{
    try {
        WriterStream ws{writer, user_data};
        ws << TX_WITH_WITNESS(belk_Transaction::get(transaction));
        return 0;
    } catch (...) {
        return -1;
    }
}

void belk_transaction_destroy(belk_Transaction* transaction)
{
    delete transaction;
}

belk_ScriptPubkey* belk_script_pubkey_create(const void* script_pubkey, size_t script_pubkey_len)
{
    assert(script_pubkey != nullptr || script_pubkey_len == 0);
    auto data = std::span{reinterpret_cast<const uint8_t*>(script_pubkey), script_pubkey_len};
    return belk_ScriptPubkey::create(data.begin(), data.end());
}

int belk_script_pubkey_to_bytes(const belk_ScriptPubkey* script_pubkey_, belk_WriteBytes writer, void* user_data)
{
    const auto& script_pubkey{belk_ScriptPubkey::get(script_pubkey_)};
    return writer(script_pubkey.data(), script_pubkey.size(), user_data);
}

belk_ScriptPubkey* belk_script_pubkey_copy(const belk_ScriptPubkey* script_pubkey)
{
    return belk_ScriptPubkey::copy(script_pubkey);
}

void belk_script_pubkey_destroy(belk_ScriptPubkey* script_pubkey)
{
    delete script_pubkey;
}

belk_TransactionOutput* belk_transaction_output_create(const belk_ScriptPubkey* script_pubkey, int64_t amount)
{
    return belk_TransactionOutput::create(amount, belk_ScriptPubkey::get(script_pubkey));
}

belk_TransactionOutput* belk_transaction_output_copy(const belk_TransactionOutput* output)
{
    return belk_TransactionOutput::copy(output);
}

const belk_ScriptPubkey* belk_transaction_output_get_script_pubkey(const belk_TransactionOutput* output)
{
    return belk_ScriptPubkey::ref(&belk_TransactionOutput::get(output).scriptPubKey);
}

int64_t belk_transaction_output_get_amount(const belk_TransactionOutput* output)
{
    return belk_TransactionOutput::get(output).nValue;
}

void belk_transaction_output_destroy(belk_TransactionOutput* output)
{
    delete output;
}

belk_PrecomputedTransactionData* belk_precomputed_transaction_data_create(
    const belk_Transaction* tx_to,
    const belk_TransactionOutput** spent_outputs_, size_t spent_outputs_len)
{
    try {
        const CTransaction& tx{*belk_Transaction::get(tx_to)};
        auto txdata{belk_PrecomputedTransactionData::create()};
        if (spent_outputs_ != nullptr && spent_outputs_len > 0) {
            assert(spent_outputs_len == tx.vin.size());
            std::vector<CTxOut> spent_outputs;
            spent_outputs.reserve(spent_outputs_len);
            for (size_t i = 0; i < spent_outputs_len; i++) {
                const CTxOut& tx_out{belk_TransactionOutput::get(spent_outputs_[i])};
                spent_outputs.push_back(tx_out);
            }
            belk_PrecomputedTransactionData::get(txdata).Init(tx, std::move(spent_outputs));
        } else {
            belk_PrecomputedTransactionData::get(txdata).Init(tx, {});
        }

        return txdata;
    } catch (...) {
        return nullptr;
    }
}

belk_PrecomputedTransactionData* belk_precomputed_transaction_data_copy(const belk_PrecomputedTransactionData* precomputed_txdata)
{
    return belk_PrecomputedTransactionData::copy(precomputed_txdata);
}

void belk_precomputed_transaction_data_destroy(belk_PrecomputedTransactionData* precomputed_txdata)
{
    delete precomputed_txdata;
}

int belk_script_pubkey_verify(const belk_ScriptPubkey* script_pubkey,
                              const int64_t amount,
                              const belk_Transaction* tx_to,
                              const belk_PrecomputedTransactionData* precomputed_txdata,
                              const unsigned int input_index,
                              const belk_ScriptVerificationFlags flags,
                              belk_ScriptVerifyStatus* status)
{
    // Assert that all specified flags are part of the interface before continuing
    assert((flags & ~belk_ScriptVerificationFlags_ALL) == 0);

    if (!is_valid_flag_combination(script_verify_flags::from_int(flags))) {
        if (status) *status = belk_ScriptVerifyStatus_ERROR_INVALID_FLAGS_COMBINATION;
        return 0;
    }

    const CTransaction& tx{*belk_Transaction::get(tx_to)};
    assert(input_index < tx.vin.size());

    const PrecomputedTransactionData& txdata{precomputed_txdata ? belk_PrecomputedTransactionData::get(precomputed_txdata) : PrecomputedTransactionData(tx)};

    if (flags & belk_ScriptVerificationFlags_TAPROOT && txdata.m_spent_outputs.empty()) {
        if (status) *status = belk_ScriptVerifyStatus_ERROR_SPENT_OUTPUTS_REQUIRED;
        return 0;
    }

    if (status) *status = belk_ScriptVerifyStatus_OK;

    bool result = VerifyScript(tx.vin[input_index].scriptSig,
                               belk_ScriptPubkey::get(script_pubkey),
                               &tx.vin[input_index].scriptWitness,
                               script_verify_flags::from_int(flags),
                               TransactionSignatureChecker(&tx, input_index, amount, txdata, MissingDataBehavior::FAIL),
                               nullptr);
    return result ? 1 : 0;
}

belk_TransactionInput* belk_transaction_input_copy(const belk_TransactionInput* input)
{
    return belk_TransactionInput::copy(input);
}

const belk_TransactionOutPoint* belk_transaction_input_get_out_point(const belk_TransactionInput* input)
{
    return belk_TransactionOutPoint::ref(&belk_TransactionInput::get(input).prevout);
}

uint32_t belk_transaction_input_get_sequence(const belk_TransactionInput* input)
{
    return belk_TransactionInput::get(input).nSequence;
}

const belk_WitnessStack* belk_transaction_input_get_witness_stack(const belk_TransactionInput* input)
{
    return belk_WitnessStack::ref(&belk_TransactionInput::get(input).scriptWitness);
}

int belk_transaction_input_get_script_sig(const belk_TransactionInput* input, belk_WriteBytes writer, void* user_data)
{
    const auto& script_sig{belk_TransactionInput::get(input).scriptSig};
    return writer(script_sig.data(), script_sig.size(), user_data);
}

void belk_transaction_input_destroy(belk_TransactionInput* input)
{
    delete input;
}

size_t belk_witness_stack_count_items(const belk_WitnessStack* witness_stack)
{
    return belk_WitnessStack::get(witness_stack).stack.size();
}

int belk_witness_stack_get_item_at(const belk_WitnessStack* witness_stack, size_t index, belk_WriteBytes writer, void* user_data)
{
    const auto& stack{belk_WitnessStack::get(witness_stack).stack};
    assert(index < stack.size());
    return writer(stack[index].data(), stack[index].size(), user_data);
}

belk_WitnessStack* belk_witness_stack_copy(const belk_WitnessStack* witness_stack)
{
    return belk_WitnessStack::copy(witness_stack);
}

void belk_witness_stack_destroy(belk_WitnessStack* witness_stack)
{
    delete witness_stack;
}

belk_TransactionOutPoint* belk_transaction_out_point_copy(const belk_TransactionOutPoint* out_point)
{
    return belk_TransactionOutPoint::copy(out_point);
}

uint32_t belk_transaction_out_point_get_index(const belk_TransactionOutPoint* out_point)
{
    return belk_TransactionOutPoint::get(out_point).n;
}

const belk_Txid* belk_transaction_out_point_get_txid(const belk_TransactionOutPoint* out_point)
{
    return belk_Txid::ref(&belk_TransactionOutPoint::get(out_point).hash);
}

void belk_transaction_out_point_destroy(belk_TransactionOutPoint* out_point)
{
    delete out_point;
}

belk_Txid* belk_txid_copy(const belk_Txid* txid)
{
    return belk_Txid::copy(txid);
}

void belk_txid_to_bytes(const belk_Txid* txid, unsigned char output[32])
{
    std::memcpy(output, belk_Txid::get(txid).begin(), 32);
}

int belk_txid_equals(const belk_Txid* txid1, const belk_Txid* txid2)
{
    return belk_Txid::get(txid1) == belk_Txid::get(txid2);
}

void belk_txid_destroy(belk_Txid* txid)
{
    delete txid;
}

void belk_logging_set_options(const belk_LoggingOptions options)
{
    LOCK(cs_main);
    LogInstance().m_log_timestamps = options.log_timestamps;
    LogInstance().m_log_time_micros = options.log_time_micros;
    LogInstance().m_log_threadnames = options.log_threadnames;
    LogInstance().m_log_sourcelocations = options.log_sourcelocations;
    LogInstance().m_always_print_category_level = options.always_print_category_levels;
}

void belk_logging_set_level_category(belk_LogCategory category, belk_LogLevel level)
{
    LOCK(cs_main);
    if (category == belk_LogCategory_ALL) {
        LogInstance().SetLogLevel(get_bclog_level(level));
    }

    LogInstance().AddCategoryLogLevel(get_bclog_flag(category), get_bclog_level(level));
}

void belk_logging_enable_category(belk_LogCategory category)
{
    LogInstance().EnableCategory(get_bclog_flag(category));
}

void belk_logging_disable_category(belk_LogCategory category)
{
    LogInstance().DisableCategory(get_bclog_flag(category));
}

void belk_logging_disable()
{
    LogInstance().DisableLogging();
}

belk_LoggingConnection* belk_logging_connection_create(belk_LogCallback callback, void* user_data, belk_DestroyCallback user_data_destroy_callback)
{
    try {
        return belk_LoggingConnection::create(callback, user_data, user_data_destroy_callback);
    } catch (const std::exception&) {
        return nullptr;
    }
}

void belk_logging_connection_destroy(belk_LoggingConnection* connection)
{
    delete connection;
}

belk_ChainParameters* belk_chain_parameters_create(const belk_ChainType chain_type)
{
    switch (chain_type) {
    case belk_ChainType_MAINNET: {
        return belk_ChainParameters::ref(const_cast<CChainParams*>(CChainParams::Main().release()));
    }
    case belk_ChainType_TESTNET: {
        return belk_ChainParameters::ref(const_cast<CChainParams*>(CChainParams::TestNet().release()));
    }
    case belk_ChainType_SIGNET: {
        return belk_ChainParameters::ref(const_cast<CChainParams*>(CChainParams::SigNet().release()));
    }
    case belk_ChainType_REGTEST: {
        return belk_ChainParameters::ref(const_cast<CChainParams*>(CChainParams::RegTest().release()));
    }
    }
    assert(false);
}

belk_ChainParameters* belk_chain_parameters_create_signet(const void* challenge, size_t challenge_len)
{
    assert(challenge != nullptr || challenge_len == 0);
    const uint8_t* p = static_cast<const uint8_t*>(challenge);
    CChainParams::SigNetOptions options{
        .challenge = std::vector<uint8_t>{p, p + challenge_len},
    };
    return belk_ChainParameters::ref(const_cast<CChainParams*>(CChainParams::SigNet(options).release()));
}

belk_ChainParameters* belk_chain_parameters_copy(const belk_ChainParameters* chain_parameters)
{
    return belk_ChainParameters::copy(chain_parameters);
}

const belk_ConsensusParams* belk_chain_parameters_get_consensus_params(const belk_ChainParameters* chain_parameters)
{
    return belk_ConsensusParams::ref(&belk_ChainParameters::get(chain_parameters).GetConsensus());
}

void belk_chain_parameters_destroy(belk_ChainParameters* chain_parameters)
{
    delete chain_parameters;
}

belk_ContextOptions* belk_context_options_create()
{
    return belk_ContextOptions::create();
}

void belk_context_options_set_chainparams(belk_ContextOptions* options, const belk_ChainParameters* chain_parameters)
{
    // Copy the chainparams, so the caller can free it again
    LOCK(belk_ContextOptions::get(options).m_mutex);
    belk_ContextOptions::get(options).m_chainparams = std::make_unique<const CChainParams>(belk_ChainParameters::get(chain_parameters));
}

void belk_context_options_set_notifications(belk_ContextOptions* options, belk_NotificationInterfaceCallbacks notifications)
{
    // The KernelNotifications are copy-initialized, so the caller can free them again.
    LOCK(belk_ContextOptions::get(options).m_mutex);
    belk_ContextOptions::get(options).m_notifications = std::make_shared<KernelNotifications>(notifications);
}

void belk_context_options_set_validation_interface(belk_ContextOptions* options, belk_ValidationInterfaceCallbacks vi_cbs)
{
    LOCK(belk_ContextOptions::get(options).m_mutex);
    belk_ContextOptions::get(options).m_validation_interface = std::make_shared<KernelValidationInterface>(vi_cbs);
}

void belk_context_options_destroy(belk_ContextOptions* options)
{
    delete options;
}

belk_Context* belk_context_create(const belk_ContextOptions* options)
{
    bool sane{true};
    const ContextOptions* opts = options ? &belk_ContextOptions::get(options) : nullptr;
    auto context{std::make_shared<const Context>(opts, sane)};
    if (!sane) {
        LogError("Kernel context sanity check failed.");
        return nullptr;
    }
    return belk_Context::create(context);
}

belk_Context* belk_context_copy(const belk_Context* context)
{
    return belk_Context::copy(context);
}

int belk_context_interrupt(belk_Context* context)
{
    return (*belk_Context::get(context)->m_interrupt)() ? 0 : -1;
}

void belk_context_destroy(belk_Context* context)
{
    delete context;
}

const belk_BlockTreeEntry* belk_block_tree_entry_get_previous(const belk_BlockTreeEntry* entry)
{
    if (!belk_BlockTreeEntry::get(entry).pprev) {
        LogInfo("Genesis block has no previous.");
        return nullptr;
    }

    return belk_BlockTreeEntry::ref(belk_BlockTreeEntry::get(entry).pprev);
}

const belk_BlockTreeEntry* belk_block_tree_entry_get_ancestor(const belk_BlockTreeEntry* block_tree_entry, int32_t height)
{
    const auto* ancestor{belk_BlockTreeEntry::get(block_tree_entry).GetAncestor(height)};
    assert(ancestor);
    return belk_BlockTreeEntry::ref(ancestor);
}

belk_BlockValidationState* belk_block_validation_state_create()
{
    return belk_BlockValidationState::create();
}

belk_BlockValidationState* belk_block_validation_state_copy(const belk_BlockValidationState* state)
{
    return belk_BlockValidationState::copy(state);
}

void belk_block_validation_state_destroy(belk_BlockValidationState* state)
{
    delete state;
}

belk_ValidationMode belk_block_validation_state_get_validation_mode(const belk_BlockValidationState* block_validation_state_)
{
    auto& block_validation_state = belk_BlockValidationState::get(block_validation_state_);
    if (block_validation_state.IsValid()) return belk_ValidationMode_VALID;
    if (block_validation_state.IsInvalid()) return belk_ValidationMode_INVALID;
    return belk_ValidationMode_INTERNAL_ERROR;
}

belk_BlockValidationResult belk_block_validation_state_get_block_validation_result(const belk_BlockValidationState* block_validation_state_)
{
    auto& block_validation_state = belk_BlockValidationState::get(block_validation_state_);
    switch (block_validation_state.GetResult()) {
    case BlockValidationResult::BLOCK_RESULT_UNSET:
        return belk_BlockValidationResult_UNSET;
    case BlockValidationResult::BLOCK_CONSENSUS:
        return belk_BlockValidationResult_CONSENSUS;
    case BlockValidationResult::BLOCK_CACHED_INVALID:
        return belk_BlockValidationResult_CACHED_INVALID;
    case BlockValidationResult::BLOCK_INVALID_HEADER:
        return belk_BlockValidationResult_INVALID_HEADER;
    case BlockValidationResult::BLOCK_MUTATED:
        return belk_BlockValidationResult_MUTATED;
    case BlockValidationResult::BLOCK_MISSING_PREV:
        return belk_BlockValidationResult_MISSING_PREV;
    case BlockValidationResult::BLOCK_INVALID_PREV:
        return belk_BlockValidationResult_INVALID_PREV;
    case BlockValidationResult::BLOCK_TIME_FUTURE:
        return belk_BlockValidationResult_TIME_FUTURE;
    case BlockValidationResult::BLOCK_HEADER_LOW_WORK:
        return belk_BlockValidationResult_HEADER_LOW_WORK;
    } // no default case, so the compiler can warn about missing cases
    assert(false);
}

belk_ChainstateManagerOptions* belk_chainstate_manager_options_create(const belk_Context* context, const char* data_dir, size_t data_dir_len, const char* blocks_dir, size_t blocks_dir_len)
{
    assert(data_dir != nullptr || data_dir_len == 0);
    assert(blocks_dir != nullptr || blocks_dir_len == 0);
    if (data_dir_len == 0 || blocks_dir_len == 0) {
        LogError("Failed to create chainstate manager options: dir must be non-null and non-empty");
        return nullptr;
    }
    try {
        fs::path abs_data_dir{fs::absolute(fs::PathFromString({data_dir, data_dir_len}))};
        fs::create_directories(abs_data_dir);
        fs::path abs_blocks_dir{fs::absolute(fs::PathFromString({blocks_dir, blocks_dir_len}))};
        fs::create_directories(abs_blocks_dir);
        return belk_ChainstateManagerOptions::create(belk_Context::get(context), abs_data_dir, abs_blocks_dir);
    } catch (const std::exception& e) {
        LogError("Failed to create chainstate manager options: %s", e.what());
        return nullptr;
    }
}

void belk_chainstate_manager_options_set_worker_threads_num(belk_ChainstateManagerOptions* opts, int worker_threads)
{
    LOCK(belk_ChainstateManagerOptions::get(opts).m_mutex);
    belk_ChainstateManagerOptions::get(opts).m_chainman_options.worker_threads_num = worker_threads;
}

int belk_chainstate_manager_options_set_database_cache_bytes(belk_ChainstateManagerOptions* chainman_opts, uint64_t database_cache_bytes)
{
    if (database_cache_bytes < MIN_DBCACHE_BYTES || database_cache_bytes > MAX_DBCACHE_BYTES) {
        LogError("Failed to set database cache: size is outside the supported range.");
        return -1;
    }

    auto& opts{belk_ChainstateManagerOptions::get(chainman_opts)};
    LOCK(opts.m_mutex);
    opts.m_db_cache_bytes = database_cache_bytes;
    opts.m_blockman_options.block_tree_db_params.cache_bytes = kernel::CacheSizes{database_cache_bytes}.block_tree_db;
    return 0;
}

void belk_chainstate_manager_options_destroy(belk_ChainstateManagerOptions* options)
{
    delete options;
}

int belk_chainstate_manager_options_set_wipe_dbs(belk_ChainstateManagerOptions* chainman_opts, int wipe_block_tree_db, int wipe_chainstate_db)
{
    if (wipe_block_tree_db == 1 && wipe_chainstate_db != 1) {
        LogError("Wiping the block tree db without also wiping the chainstate db is currently unsupported.");
        return -1;
    }
    auto& opts{belk_ChainstateManagerOptions::get(chainman_opts)};
    LOCK(opts.m_mutex);
    opts.m_blockman_options.block_tree_db_params.wipe_data = wipe_block_tree_db == 1;
    opts.m_chainstate_load_options.wipe_chainstate_db = wipe_chainstate_db == 1;
    return 0;
}

void belk_chainstate_manager_options_update_block_tree_db_in_memory(
    belk_ChainstateManagerOptions* chainman_opts,
    int block_tree_db_in_memory)
{
    auto& opts{belk_ChainstateManagerOptions::get(chainman_opts)};
    LOCK(opts.m_mutex);
    opts.m_blockman_options.block_tree_db_params.memory_only = block_tree_db_in_memory == 1;
}

void belk_chainstate_manager_options_update_chainstate_db_in_memory(
    belk_ChainstateManagerOptions* chainman_opts,
    int chainstate_db_in_memory)
{
    auto& opts{belk_ChainstateManagerOptions::get(chainman_opts)};
    LOCK(opts.m_mutex);
    opts.m_chainstate_load_options.coins_db_in_memory = chainstate_db_in_memory == 1;
}

belk_ChainstateManager* belk_chainstate_manager_create(
    const belk_ChainstateManagerOptions* chainman_opts)
{
    auto& opts{belk_ChainstateManagerOptions::get(chainman_opts)};
    std::unique_ptr<ChainstateManager> chainman;
    try {
        LOCK(opts.m_mutex);
        chainman = std::make_unique<ChainstateManager>(*opts.m_context->m_interrupt, opts.m_chainman_options, opts.m_blockman_options);
    } catch (const std::exception& e) {
        LogError("Failed to create chainstate manager: %s", e.what());
        return nullptr;
    }

    try {
        const auto chainstate_load_opts{WITH_LOCK(opts.m_mutex, return opts.m_chainstate_load_options)};

        const kernel::CacheSizes cache_sizes{WITH_LOCK(opts.m_mutex, return opts.m_db_cache_bytes)};
        auto [status, chainstate_err]{node::LoadChainstate(*chainman, cache_sizes, chainstate_load_opts)};
        if (status != node::ChainstateLoadStatus::SUCCESS) {
            LogError("Failed to load chain state from your data directory: %s", chainstate_err.original);
            return nullptr;
        }
        std::tie(status, chainstate_err) = node::VerifyLoadedChainstate(*chainman, chainstate_load_opts);
        if (status != node::ChainstateLoadStatus::SUCCESS) {
            LogError("Failed to verify loaded chain state from your datadir: %s", chainstate_err.original);
            return nullptr;
        }
        if (auto result = chainman->ActivateBestChains(); !result) {
            LogError("%s", util::ErrorString(result).original);
            return nullptr;
        }
    } catch (const std::exception& e) {
        LogError("Failed to load chainstate: %s", e.what());
        return nullptr;
    }

    return belk_ChainstateManager::create(std::move(chainman), opts.m_context);
}

const belk_BlockTreeEntry* belk_chainstate_manager_get_block_tree_entry_by_hash(const belk_ChainstateManager* chainman, const belk_BlockHash* block_hash)
{
    auto block_index = WITH_LOCK(belk_ChainstateManager::get(chainman).m_chainman->GetMutex(),
                                 return belk_ChainstateManager::get(chainman).m_chainman->m_blockman.LookupBlockIndex(belk_BlockHash::get(block_hash)));
    if (!block_index) {
        LogDebug(BCLog::KERNEL, "A block with the given hash is not indexed.");
        return nullptr;
    }
    return belk_BlockTreeEntry::ref(block_index);
}

const belk_BlockTreeEntry* belk_chainstate_manager_get_best_entry(const belk_ChainstateManager* chainstate_manager)
{
    auto& chainman = *belk_ChainstateManager::get(chainstate_manager).m_chainman;
    return belk_BlockTreeEntry::ref(WITH_LOCK(chainman.GetMutex(), return chainman.m_best_header));
}

void belk_chainstate_manager_destroy(belk_ChainstateManager* chainman)
{
    {
        LOCK(belk_ChainstateManager::get(chainman).m_chainman->GetMutex());
        for (const auto& chainstate : belk_ChainstateManager::get(chainman).m_chainman->m_chainstates) {
            if (chainstate->CanFlushToDisk()) {
                chainstate->ForceFlushStateToDisk();
                chainstate->ResetCoinsViews();
            }
        }
    }

    delete chainman;
}

int belk_chainstate_manager_import_blocks(belk_ChainstateManager* chainman, const char** block_file_paths_data, size_t* block_file_paths_lens, size_t block_file_paths_data_len)
{
    try {
        std::vector<fs::path> import_files;
        import_files.reserve(block_file_paths_data_len);
        for (uint32_t i = 0; i < block_file_paths_data_len; i++) {
            if (block_file_paths_data[i] != nullptr) {
                import_files.emplace_back(std::string{block_file_paths_data[i], block_file_paths_lens[i]}.c_str());
            }
        }
        auto& chainman_ref{*belk_ChainstateManager::get(chainman).m_chainman};
        node::ImportBlocks(chainman_ref, import_files);
        WITH_LOCK(::cs_main, chainman_ref.UpdateIBDStatus());
    } catch (const std::exception& e) {
        LogError("Failed to import blocks: %s", e.what());
        return -1;
    }
    return 0;
}

belk_Block* belk_block_create(const void* raw_block, size_t raw_block_length)
{
    assert(raw_block != nullptr || raw_block_length == 0);
    auto block{std::make_shared<CBlock>()};

    SpanReader stream{std::span{reinterpret_cast<const std::byte*>(raw_block), raw_block_length}};

    try {
        stream >> TX_WITH_WITNESS(*block);
    } catch (...) {
        LogDebug(BCLog::KERNEL, "Block decode failed.");
        return nullptr;
    }

    return belk_Block::create(block);
}

belk_Block* belk_block_copy(const belk_Block* block)
{
    return belk_Block::copy(block);
}

int belk_block_check(const belk_Block* block, const belk_ConsensusParams* consensus_params, belk_BlockCheckFlags flags, belk_BlockValidationState* validation_state)
{
    auto& state = belk_BlockValidationState::get(validation_state);
    state = BlockValidationState{};

    const bool check_pow    = (flags & belk_BlockCheckFlags_POW) != 0;
    const bool check_merkle = (flags & belk_BlockCheckFlags_MERKLE) != 0;

    const bool result = CheckBlock(*belk_Block::get(block), state, belk_ConsensusParams::get(consensus_params), /*fCheckPOW=*/check_pow, /*fCheckMerkleRoot=*/check_merkle);

    return result ? 1 : 0;
}

size_t belk_block_count_transactions(const belk_Block* block)
{
    return belk_Block::get(block)->vtx.size();
}

const belk_Transaction* belk_block_get_transaction_at(const belk_Block* block, size_t index)
{
    assert(index < belk_Block::get(block)->vtx.size());
    return belk_Transaction::ref(&belk_Block::get(block)->vtx[index]);
}

belk_BlockHeader* belk_block_get_header(const belk_Block* block)
{
    const auto& block_ptr = belk_Block::get(block);
    return belk_BlockHeader::create(static_cast<const CBlockHeader&>(*block_ptr));
}

int belk_block_to_bytes(const belk_Block* block, belk_WriteBytes writer, void* user_data)
{
    try {
        WriterStream ws{writer, user_data};
        ws << TX_WITH_WITNESS(*belk_Block::get(block));
        return 0;
    } catch (...) {
        return -1;
    }
}

belk_BlockHash* belk_block_get_hash(const belk_Block* block)
{
    return belk_BlockHash::create(belk_Block::get(block)->GetHash());
}

void belk_block_destroy(belk_Block* block)
{
    delete block;
}

belk_Block* belk_block_read(const belk_ChainstateManager* chainman, const belk_BlockTreeEntry* entry)
{
    auto block{std::make_shared<CBlock>()};
    if (!belk_ChainstateManager::get(chainman).m_chainman->m_blockman.ReadBlock(*block, belk_BlockTreeEntry::get(entry))) {
        LogError("Failed to read block.");
        return nullptr;
    }
    return belk_Block::create(block);
}

belk_BlockHeader* belk_block_tree_entry_get_block_header(const belk_BlockTreeEntry* entry)
{
    // The block index does not hold the auxpow, so this header has none.
    CBlockHeader header;
    static_cast<CPureBlockHeader&>(header) = belk_BlockTreeEntry::get(entry).GetPureHeader();
    return belk_BlockHeader::create(header);
}

int32_t belk_block_tree_entry_get_height(const belk_BlockTreeEntry* entry)
{
    return belk_BlockTreeEntry::get(entry).nHeight;
}

const belk_BlockHash* belk_block_tree_entry_get_block_hash(const belk_BlockTreeEntry* entry)
{
    return belk_BlockHash::ref(belk_BlockTreeEntry::get(entry).phashBlock);
}

int belk_block_tree_entry_equals(const belk_BlockTreeEntry* entry1, const belk_BlockTreeEntry* entry2)
{
    return &belk_BlockTreeEntry::get(entry1) == &belk_BlockTreeEntry::get(entry2);
}

belk_BlockHash* belk_block_hash_create(const unsigned char block_hash[32])
{
    return belk_BlockHash::create(std::span<const unsigned char>{block_hash, 32});
}

belk_BlockHash* belk_block_hash_copy(const belk_BlockHash* block_hash)
{
    return belk_BlockHash::copy(block_hash);
}

void belk_block_hash_to_bytes(const belk_BlockHash* block_hash, unsigned char output[32])
{
    std::memcpy(output, belk_BlockHash::get(block_hash).begin(), 32);
}

int belk_block_hash_equals(const belk_BlockHash* hash1, const belk_BlockHash* hash2)
{
    return belk_BlockHash::get(hash1) == belk_BlockHash::get(hash2);
}

void belk_block_hash_destroy(belk_BlockHash* hash)
{
    delete hash;
}

belk_BlockSpentOutputs* belk_block_spent_outputs_read(const belk_ChainstateManager* chainman, const belk_BlockTreeEntry* entry)
{
    auto block_undo{std::make_shared<CBlockUndo>()};
    if (belk_BlockTreeEntry::get(entry).nHeight < 1) {
        LogDebug(BCLog::KERNEL, "The genesis block does not have any spent outputs.");
        return belk_BlockSpentOutputs::create(block_undo);
    }
    if (!belk_ChainstateManager::get(chainman).m_chainman->m_blockman.ReadBlockUndo(*block_undo, belk_BlockTreeEntry::get(entry))) {
        LogError("Failed to read block spent outputs data.");
        return nullptr;
    }
    return belk_BlockSpentOutputs::create(block_undo);
}

belk_BlockSpentOutputs* belk_block_spent_outputs_copy(const belk_BlockSpentOutputs* block_spent_outputs)
{
    return belk_BlockSpentOutputs::copy(block_spent_outputs);
}

size_t belk_block_spent_outputs_count(const belk_BlockSpentOutputs* block_spent_outputs)
{
    return belk_BlockSpentOutputs::get(block_spent_outputs)->vtxundo.size();
}

const belk_TransactionSpentOutputs* belk_block_spent_outputs_get_transaction_spent_outputs_at(const belk_BlockSpentOutputs* block_spent_outputs, size_t transaction_index)
{
    assert(transaction_index < belk_BlockSpentOutputs::get(block_spent_outputs)->vtxundo.size());
    const auto* tx_undo{&belk_BlockSpentOutputs::get(block_spent_outputs)->vtxundo.at(transaction_index)};
    return belk_TransactionSpentOutputs::ref(tx_undo);
}

void belk_block_spent_outputs_destroy(belk_BlockSpentOutputs* block_spent_outputs)
{
    delete block_spent_outputs;
}

belk_TransactionSpentOutputs* belk_transaction_spent_outputs_copy(const belk_TransactionSpentOutputs* transaction_spent_outputs)
{
    return belk_TransactionSpentOutputs::copy(transaction_spent_outputs);
}

size_t belk_transaction_spent_outputs_count(const belk_TransactionSpentOutputs* transaction_spent_outputs)
{
    return belk_TransactionSpentOutputs::get(transaction_spent_outputs).vprevout.size();
}

void belk_transaction_spent_outputs_destroy(belk_TransactionSpentOutputs* transaction_spent_outputs)
{
    delete transaction_spent_outputs;
}

const belk_Coin* belk_transaction_spent_outputs_get_coin_at(const belk_TransactionSpentOutputs* transaction_spent_outputs, size_t coin_index)
{
    assert(coin_index < belk_TransactionSpentOutputs::get(transaction_spent_outputs).vprevout.size());
    const Coin* coin{&belk_TransactionSpentOutputs::get(transaction_spent_outputs).vprevout.at(coin_index)};
    return belk_Coin::ref(coin);
}

belk_Coin* belk_coin_copy(const belk_Coin* coin)
{
    return belk_Coin::copy(coin);
}

uint32_t belk_coin_confirmation_height(const belk_Coin* coin)
{
    return belk_Coin::get(coin).nHeight;
}

int belk_coin_is_coinbase(const belk_Coin* coin)
{
    return belk_Coin::get(coin).IsCoinBase() ? 1 : 0;
}

const belk_TransactionOutput* belk_coin_get_output(const belk_Coin* coin)
{
    return belk_TransactionOutput::ref(&belk_Coin::get(coin).out);
}

void belk_coin_destroy(belk_Coin* coin)
{
    delete coin;
}

int belk_chainstate_manager_process_block(
    belk_ChainstateManager* chainman,
    const belk_Block* block,
    int* _new_block)
{
    bool new_block;
    auto result = belk_ChainstateManager::get(chainman).m_chainman->ProcessNewBlock(belk_Block::get(block), /*force_processing=*/true, /*min_pow_checked=*/true, /*new_block=*/&new_block);
    if (_new_block) {
        *_new_block = new_block ? 1 : 0;
    }
    return result ? 0 : -1;
}

belk_BlockValidationState* belk_chainstate_manager_process_block_header(
    belk_ChainstateManager* chainstate_manager,
    const belk_BlockHeader* header)
{
    try {
        auto& chainman = belk_ChainstateManager::get(chainstate_manager).m_chainman;

        auto state = belk_BlockValidationState::create();
        bool result{chainman->ProcessNewBlockHeaders({&belk_BlockHeader::get(header), 1}, /*min_pow_checked=*/true, belk_BlockValidationState::get(state))};
        assert(result == belk_BlockValidationState::get(state).IsValid());
        return state;
    } catch (const std::exception& e) {
        LogError("Failed to process block header: %s", e.what());
        return nullptr;
    }
}

const belk_Chain* belk_chainstate_manager_get_active_chain(const belk_ChainstateManager* chainman)
{
    return belk_Chain::ref(&WITH_LOCK(belk_ChainstateManager::get(chainman).m_chainman->GetMutex(), return belk_ChainstateManager::get(chainman).m_chainman->ActiveChain()));
}

int32_t belk_chain_get_height(const belk_Chain* chain)
{
    LOCK(::cs_main);
    return belk_Chain::get(chain).Height();
}

const belk_BlockTreeEntry* belk_chain_get_by_height(const belk_Chain* chain, int32_t height)
{
    LOCK(::cs_main);
    return belk_BlockTreeEntry::ref(belk_Chain::get(chain)[height]);
}

int belk_chain_contains(const belk_Chain* chain, const belk_BlockTreeEntry* entry)
{
    LOCK(::cs_main);
    return belk_Chain::get(chain).Contains(belk_BlockTreeEntry::get(entry)) ? 1 : 0;
}

belk_BlockHeader* belk_block_header_create(const void* raw_block_header, size_t raw_block_header_len)
{
    assert(raw_block_header != nullptr);
    auto header{std::make_unique<CBlockHeader>()};
    SpanReader stream{std::span{reinterpret_cast<const std::byte*>(raw_block_header), raw_block_header_len}};

    try {
        if (raw_block_header_len == HEADER_BYTES) {
            // The header of a merge-mined block is given without its auxpow.
            stream >> static_cast<CPureBlockHeader&>(*header);
        } else {
            // Shorter data fails here. Longer data is a header with its auxpow.
            stream >> *header;
        }
    } catch (...) {
        LogError("Block header decode failed.");
        return nullptr;
    }
    if (!stream.empty()) {
        LogError("Block header decode failed: %d bytes follow the header.", stream.size());
        return nullptr;
    }

    return belk_BlockHeader::ref(header.release());
}

belk_BlockHeader* belk_block_header_copy(const belk_BlockHeader* header)
{
    return belk_BlockHeader::copy(header);
}

belk_BlockHash* belk_block_header_get_hash(const belk_BlockHeader* header)
{
    return belk_BlockHash::create(belk_BlockHeader::get(header).GetHash());
}

const belk_BlockHash* belk_block_header_get_prev_hash(const belk_BlockHeader* header)
{
    return belk_BlockHash::ref(&belk_BlockHeader::get(header).hashPrevBlock);
}

uint32_t belk_block_header_get_timestamp(const belk_BlockHeader* header)
{
    return belk_BlockHeader::get(header).nTime;
}

uint32_t belk_block_header_get_bits(const belk_BlockHeader* header)
{
    return belk_BlockHeader::get(header).nBits;
}

int32_t belk_block_header_get_version(const belk_BlockHeader* header)
{
    return belk_BlockHeader::get(header).nVersion;
}

uint32_t belk_block_header_get_nonce(const belk_BlockHeader* header)
{
    return belk_BlockHeader::get(header).nNonce;
}

int belk_block_header_to_bytes(const belk_BlockHeader* header, unsigned char output[80])
{
    try {
        SpanWriter{std::as_writable_bytes(std::span{output, HEADER_BYTES})} << static_cast<const CPureBlockHeader&>(belk_BlockHeader::get(header));
        return 0;
    } catch (...) {
        return -1;
    }
}

int belk_block_header_has_auxpow(const belk_BlockHeader* header)
{
    return belk_BlockHeader::get(header).auxpow ? 1 : 0;
}

belk_BlockHeader* belk_block_header_get_auxpow_parent_header(const belk_BlockHeader* header)
{
    const auto& auxpow{belk_BlockHeader::get(header).auxpow};
    if (!auxpow) return nullptr;
    // The parent block can be merge-mined itself. Its auxpow is not part of ours.
    CBlockHeader parent;
    static_cast<CPureBlockHeader&>(parent) = auxpow->GetParentBlock();
    return belk_BlockHeader::create(parent);
}

int belk_block_header_to_bytes_with_auxpow(const belk_BlockHeader* header, belk_WriteBytes writer, void* user_data)
{
    const CBlockHeader& block_header{belk_BlockHeader::get(header)};
    // Serialization requires the auxpow that the version of the header announces.
    if (block_header.IsAuxpow() && !block_header.auxpow) return -1;
    try {
        WriterStream ws{writer, user_data};
        if (block_header.IsAuxpow()) {
            ws << block_header;
        } else {
            ws << static_cast<const CPureBlockHeader&>(block_header);
        }
        return 0;
    } catch (...) {
        return -1;
    }
}

belk_BlockHeader* belk_block_header_read(const belk_ChainstateManager* chainman, const belk_BlockTreeEntry* entry)
{
    const auto header{belk_ChainstateManager::get(chainman).m_chainman->m_blockman.ReadBlockHeader(belk_BlockTreeEntry::get(entry))};
    if (!header) {
        LogError("Failed to read block header.");
        return nullptr;
    }
    return belk_BlockHeader::create(*header);
}

void belk_block_header_destroy(belk_BlockHeader* header)
{
    delete header;
}

belk_ValidationMode belk_tx_validation_state_get_validation_mode(const belk_TxValidationState* state_)
{
    const auto& state = belk_TxValidationState::get(state_);
    if (state.IsValid()) return belk_ValidationMode_VALID;
    if (state.IsInvalid()) return belk_ValidationMode_INVALID;
    return belk_ValidationMode_INTERNAL_ERROR;
}

belk_TxValidationState* belk_tx_validation_state_create()
{
    return belk_TxValidationState::create();
}

belk_TxValidationResult belk_tx_validation_state_get_tx_validation_result(const belk_TxValidationState* state_)
{
    switch (belk_TxValidationState::get(state_).GetResult()) {
    case TxValidationResult::TX_RESULT_UNSET:        return belk_TxValidationResult_UNSET;
    case TxValidationResult::TX_CONSENSUS:           return belk_TxValidationResult_CONSENSUS;
    case TxValidationResult::TX_INPUTS_NOT_STANDARD: return belk_TxValidationResult_INPUTS_NOT_STANDARD;
    case TxValidationResult::TX_NOT_STANDARD:        return belk_TxValidationResult_NOT_STANDARD;
    case TxValidationResult::TX_MISSING_INPUTS:      return belk_TxValidationResult_MISSING_INPUTS;
    case TxValidationResult::TX_PREMATURE_SPEND:     return belk_TxValidationResult_PREMATURE_SPEND;
    case TxValidationResult::TX_WITNESS_MUTATED:     return belk_TxValidationResult_WITNESS_MUTATED;
    case TxValidationResult::TX_WITNESS_STRIPPED:    return belk_TxValidationResult_WITNESS_STRIPPED;
    case TxValidationResult::TX_CONFLICT:            return belk_TxValidationResult_CONFLICT;
    case TxValidationResult::TX_MEMPOOL_POLICY:      return belk_TxValidationResult_MEMPOOL_POLICY;
    case TxValidationResult::TX_NO_MEMPOOL:          return belk_TxValidationResult_NO_MEMPOOL;
    case TxValidationResult::TX_RECONSIDERABLE:      return belk_TxValidationResult_RECONSIDERABLE;
    case TxValidationResult::TX_UNKNOWN:             return belk_TxValidationResult_UNKNOWN;
    } // no default case, so the compiler can warn about missing cases
    assert(false);
}

void belk_tx_validation_state_destroy(belk_TxValidationState* state)
{
    delete state;
}

int belk_transaction_check(const belk_Transaction* tx, belk_TxValidationState* validation_state)
{
    auto& state = belk_TxValidationState::get(validation_state);
    state = TxValidationState{};
    const bool ok = CheckTransaction(*belk_Transaction::get(tx), state);
    return ok ? 1 : 0;
}

int belk_set_mock_time(int64_t timestamp)
{
    constexpr int64_t max_time{std::numeric_limits<uint32_t>::max()};
    if (timestamp < 0 || timestamp > max_time) {
        return -1;
    }
    SetMockTime(std::chrono::seconds{timestamp});
    return 0;
}
