// Copyright (c) 2024-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BELLS_KERNEL_BELLSKERNEL_H
#define BELLS_KERNEL_BELLSKERNEL_H

#ifndef __cplusplus
#include <stddef.h>
#include <stdint.h>
#else
#include <cstddef>
#include <cstdint>
#endif // __cplusplus

#ifndef BELLSKERNEL_API
    #ifdef BELLSKERNEL_BUILD
        #if defined(_WIN32)
            #define BELLSKERNEL_API __declspec(dllexport)
        #else
            #define BELLSKERNEL_API __attribute__((visibility("default")))
        #endif
    #else
        #if defined(_WIN32) && !defined(BELLSKERNEL_STATIC)
            #define BELLSKERNEL_API __declspec(dllimport)
        #else
            #define BELLSKERNEL_API
        #endif
    #endif
#endif

/**
 * BELLSKERNEL_WARN_UNUSED_RESULT is a compiler attribute used to indicate
 * that ignoring a function's return value is almost certainly a bug.
 *
 * It is used in cases such as a resource leak (e.g. an owning handle returned
 * by a *_create or *_copy function), or when the returned value is itself an
 * error/status code. It is not used merely because discarding the result is
 * wasteful, e.g. on getters or predicates.
 */
#if defined(__GNUC__)
    #define BELLSKERNEL_WARN_UNUSED_RESULT __attribute__((__warn_unused_result__))
#else
    #define BELLSKERNEL_WARN_UNUSED_RESULT
#endif

/**
 * BELLSKERNEL_ARG_NONNULL is a compiler attribute used to indicate that
 * certain pointer arguments to a function are not expected to be null.
 *
 * Callers must not pass a null pointer for arguments marked with this attribute,
 * as doing so may result in undefined behavior. This attribute should only be
 * used for arguments where a null pointer is unambiguously a programmer error,
 * such as for opaque handles, and not for pointers to raw input data that might
 * validly be null (e.g., from an empty std::span or std::string).
 */
#if !defined(BELLSKERNEL_BUILD) && defined(__GNUC__)
    #define BELLSKERNEL_ARG_NONNULL(...) __attribute__((__nonnull__(__VA_ARGS__)))
#else
    #define BELLSKERNEL_ARG_NONNULL(...)
#endif

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * @page remarks Remarks
 *
 * @section purpose Purpose
 *
 * This header currently exposes an API for interacting with parts of Bitcoin
 * Core's consensus code. Users can validate blocks, iterate the block index,
 * read block and undo data from disk, and validate scripts. The header is
 * unversioned and not stable yet. Users should expect breaking changes. It is
 * also not yet included in releases of Bitcoin Core.
 *
 * @section context Context
 *
 * The library provides a built-in static constant kernel context. This static
 * context offers only limited functionality. It detects and self-checks the
 * correct sha256 implementation, initializes the random number generator and
 * self-checks the secp256k1 static context. It is used internally for
 * otherwise "context-free" operations. This means that the user is not
 * required to initialize their own context before using the library.
 *
 * The user should create their own context for passing it to state-rich validation
 * functions and holding callbacks for kernel events.
 *
 * @section error Error handling
 *
 * Functions communicate an error through their return types, usually returning
 * a nullptr or a status code as documented by the returning function.
 * Additionally, verification functions, e.g. for scripts, may communicate more
 * detailed error information through status code out parameters.
 *
 * Fine-grained validation information is communicated through the validation
 * interface.
 *
 * The kernel notifications issue callbacks for errors. These are usually
 * indicative of a system error. If such an error is issued, it is recommended
 * to halt and tear down the existing kernel objects. Remediating the error may
 * require system intervention by the user.
 *
 * @section pointer Pointer and argument conventions
 *
 * The user is responsible for de-allocating the memory owned by pointers
 * returned by functions. Typically pointers returned by *_create(...) functions
 * can be de-allocated by corresponding *_destroy(...) functions.
 *
 * A function that takes pointer arguments makes no assumptions on their
 * lifetime. Once the function returns the user can safely de-allocate the
 * passed in arguments.
 *
 * Const pointers represent views, and do not transfer ownership. Lifetime
 * guarantees of these objects are described in the respective documentation.
 * Ownership of these resources may be taken by copying. They are typically
 * used for iteration with minimal overhead and require some care by the
 * programmer that their lifetime is not extended beyond that of the original
 * object.
 *
 * Array lengths follow the pointer argument they describe.
 *
 * @section types Type conventions
 *
 * Fixed-width integer types (e.g. int32_t, uint32_t) are used for data values
 * such as heights. Plain int and unsigned int are used for boolean-like values
 * and flags.
 */

/**
 * Opaque data structure for holding a transaction.
 */
typedef struct belk_Transaction belk_Transaction;

/**
 * Opaque data structure for holding a script pubkey.
 */
typedef struct belk_ScriptPubkey belk_ScriptPubkey;

/**
 * Opaque data structure for holding a transaction output.
 */
typedef struct belk_TransactionOutput belk_TransactionOutput;

/**
 * Opaque data structure for holding a logging connection.
 *
 * The logging connection can be used to manually stop logging.
 *
 * Messages that were logged before a connection is created are buffered in a
 * 1MB buffer. Logging can alternatively be permanently disabled by calling
 * @ref belk_logging_disable. Functions changing the logging settings are
 * global and change the settings for all existing belk_LoggingConnection
 * instances.
 */
typedef struct belk_LoggingConnection belk_LoggingConnection;

/**
 * Opaque data structure for holding the chain parameters.
 *
 * These are eventually placed into a kernel context through the kernel context
 * options. The parameters describe the properties of a chain, and may be
 * instantiated for either mainnet, testnet, signet, or regtest.
 */
typedef struct belk_ChainParameters belk_ChainParameters;

/**
 * Opaque data structure for holding options for creating a new kernel context.
 *
 * Once a kernel context has been created from these options, they may be
 * destroyed. The options hold the notification and validation interface
 * callbacks as well as the selected chain type until they are passed to the
 * context. If no options are configured, the context will be instantiated with
 * no callbacks and for mainnet. Their content and scope can be expanded over
 * time.
 */
typedef struct belk_ContextOptions belk_ContextOptions;

/**
 * Opaque data structure for holding a kernel context.
 *
 * The kernel context is used to initialize internal state and hold the chain
 * parameters and callbacks for handling error and validation events. Once
 * other validation objects are instantiated from it, the context is kept in
 * memory for the duration of their lifetimes.
 *
 * The processing of validation events is done through an internal task runner
 * owned by the context. It passes events through the registered validation
 * interface callbacks.
 *
 * A constructed context can be safely used from multiple threads.
 */
typedef struct belk_Context belk_Context;

/**
 * Opaque data structure for holding a block tree entry.
 *
 * This is a pointer to an element in the block index currently in memory of
 * the chainstate manager. It is valid for the lifetime of the chainstate
 * manager it was retrieved from. The entry is part of a tree-like structure
 * that is maintained internally. Every entry, besides the genesis, points to a
 * single parent. Multiple entries may share a parent, thus forming a tree.
 * Each entry corresponds to a single block and may be used to retrieve its
 * data and validation status.
 */
typedef struct belk_BlockTreeEntry belk_BlockTreeEntry;

/**
 * Opaque data structure for holding options for creating a new chainstate
 * manager.
 *
 * The chainstate manager options are used to set some parameters for the
 * chainstate manager.
 */
typedef struct belk_ChainstateManagerOptions belk_ChainstateManagerOptions;

/**
 * Opaque data structure for holding a chainstate manager.
 *
 * The chainstate manager is the central object for doing validation tasks as
 * well as retrieving data from the chain. Internally it is a complex data
 * structure with diverse functionality.
 *
 * Its functionality will be more and more exposed in the future.
 */
typedef struct belk_ChainstateManager belk_ChainstateManager;

/**
 * Opaque data structure for holding a block.
 */
typedef struct belk_Block belk_Block;

/**
 * Opaque data structure for holding the state of a block during validation.
 *
 * Contains information indicating whether validation was successful, and if not
 * which step during block validation failed.
 */
typedef struct belk_BlockValidationState belk_BlockValidationState;

/**
 * Opaque data structure for holding the Consensus Params.
 */
typedef struct belk_ConsensusParams belk_ConsensusParams;

/**
 * Opaque data structure for holding the currently known best-chain associated
 * with a chainstate.
 */
typedef struct belk_Chain belk_Chain;

/**
 * Opaque data structure for holding the state of a transaction during validation.
 *
 * Contains information indicating whether validation was successful, and if not
 * which step during transaction validation failed.
 */
typedef struct belk_TxValidationState belk_TxValidationState;

/**
 * Opaque data structure for holding a block's spent outputs.
 *
 * Contains all the previous outputs consumed by all transactions in a specific
 * block. Internally it holds a nested vector. The top level vector has an
 * entry for each transaction in a block (in order of the actual transactions
 * of the block and without the coinbase transaction). This is exposed through
 * @ref belk_TransactionSpentOutputs. Each belk_TransactionSpentOutputs is in
 * turn a vector of all the previous outputs of a transaction (in order of
 * their corresponding inputs).
 */
typedef struct belk_BlockSpentOutputs belk_BlockSpentOutputs;

/**
 * Opaque data structure for holding a transaction's spent outputs.
 *
 * Holds the coins consumed by a certain transaction. Retrieved through the
 * @ref belk_BlockSpentOutputs. The coins are in the same order as the
 * transaction's inputs consuming them.
 */
typedef struct belk_TransactionSpentOutputs belk_TransactionSpentOutputs;

/**
 * Opaque data structure for holding a coin.
 *
 * Holds information on the @ref belk_TransactionOutput held within,
 * including the height it was spent at and whether it is a coinbase output.
 */
typedef struct belk_Coin belk_Coin;

/**
 * Opaque data structure for holding a block hash.
 *
 * This is a type-safe identifier for a block.
 */
typedef struct belk_BlockHash belk_BlockHash;

/**
 * Opaque data structure for holding a transaction input.
 *
 * Holds information on the @ref belk_TransactionOutPoint, @ref belk_WitnessStack and script_sig held within.
 */
typedef struct belk_TransactionInput belk_TransactionInput;

/**
 * Opaque data structure for holding a witness stack.
 *
 * Holds a sequence of witness stack items.
 */
typedef struct belk_WitnessStack belk_WitnessStack;

/**
 * Opaque data structure for holding a transaction out point.
 *
 * Holds the txid and output index it is pointing to.
 */
typedef struct belk_TransactionOutPoint belk_TransactionOutPoint;

/**
 * Opaque data structure for holding precomputed transaction data.
 *
 * Reusable when verifying multiple inputs of the same transaction.
 * This avoids recomputing transaction hashes for each input.
 *
 * Required when verifying a taproot input.
 */
typedef struct belk_PrecomputedTransactionData belk_PrecomputedTransactionData;

/**
 * Opaque data structure for holding a belk_Txid.
 *
 * This is a type-safe identifier for a transaction.
 */
typedef struct belk_Txid belk_Txid;

/**
 * Opaque data structure for holding a belk_BlockHeader.
 */
typedef struct belk_BlockHeader belk_BlockHeader;

/** Current sync state passed to tip changed callbacks. */
typedef uint8_t belk_SynchronizationState;
#define belk_SynchronizationState_INIT_REINDEX ((belk_SynchronizationState)(0))
#define belk_SynchronizationState_INIT_DOWNLOAD ((belk_SynchronizationState)(1))
#define belk_SynchronizationState_POST_INIT ((belk_SynchronizationState)(2))

/** Possible warning types issued by validation. */
typedef uint8_t belk_Warning;
#define belk_Warning_UNKNOWN_NEW_RULES_ACTIVATED ((belk_Warning)(0))
#define belk_Warning_LARGE_WORK_INVALID_CHAIN ((belk_Warning)(1))

/** Callback function types */

/**
 * Function signature for the global logging callback. All bitcoin kernel
 * internal logs will pass through this callback.
 */
typedef void (*belk_LogCallback)(void* user_data, const char* message, size_t message_len);

/**
 * Function signature for freeing user data.
 */
typedef void (*belk_DestroyCallback)(void* user_data);

/**
 * Function signatures for the kernel notifications.
 */
typedef void (*belk_NotifyBlockTip)(void* user_data, belk_SynchronizationState state, const belk_BlockTreeEntry* entry, double verification_progress);
typedef void (*belk_NotifyHeaderTip)(void* user_data, belk_SynchronizationState state, int64_t height, int64_t timestamp, int presync);
typedef void (*belk_NotifyProgress)(void* user_data, const char* title, size_t title_len, int progress_percent, int resume_possible);
typedef void (*belk_NotifyWarningSet)(void* user_data, belk_Warning warning, const char* message, size_t message_len);
typedef void (*belk_NotifyWarningUnset)(void* user_data, belk_Warning warning);
typedef void (*belk_NotifyFlushError)(void* user_data, const char* message, size_t message_len);
typedef void (*belk_NotifyFatalError)(void* user_data, const char* message, size_t message_len);

/**
 * Function signatures for the validation interface.
 */
typedef void (*belk_ValidationInterfaceBlockChecked)(void* user_data, belk_Block* block, const belk_BlockValidationState* state);
typedef void (*belk_ValidationInterfacePoWValidBlock)(void* user_data, belk_Block* block, const belk_BlockTreeEntry* entry);
typedef void (*belk_ValidationInterfaceBlockConnected)(void* user_data, belk_Block* block, const belk_BlockTreeEntry* entry);
typedef void (*belk_ValidationInterfaceBlockDisconnected)(void* user_data, belk_Block* block, const belk_BlockTreeEntry* entry);

/**
 * Function signature for serializing data.
 *
 * Returns 0 to indicate success.
 */
typedef int (*belk_WriteBytes)(const void* bytes, size_t size, void* userdata);

/**
 * Whether a validated data structure is valid, invalid, or an error was
 * encountered during processing.
 */
typedef uint8_t belk_ValidationMode;
#define belk_ValidationMode_VALID ((belk_ValidationMode)(0))
#define belk_ValidationMode_INVALID ((belk_ValidationMode)(1))
#define belk_ValidationMode_INTERNAL_ERROR ((belk_ValidationMode)(2))

/**
 * A granular "reason" why a block was invalid.
 */
typedef uint32_t belk_BlockValidationResult;
#define belk_BlockValidationResult_UNSET ((belk_BlockValidationResult)(0))           //!< initial value. Block has not yet been rejected
#define belk_BlockValidationResult_CONSENSUS ((belk_BlockValidationResult)(1))       //!< invalid by consensus rules (excluding any below reasons)
#define belk_BlockValidationResult_CACHED_INVALID ((belk_BlockValidationResult)(2))  //!< this block was cached as being invalid and we didn't store the reason why
#define belk_BlockValidationResult_INVALID_HEADER ((belk_BlockValidationResult)(3))  //!< invalid proof of work or time too old
#define belk_BlockValidationResult_MUTATED ((belk_BlockValidationResult)(4))         //!< the block's data didn't match the data committed to by the PoW
#define belk_BlockValidationResult_MISSING_PREV ((belk_BlockValidationResult)(5))    //!< We don't have the previous block the checked one is built on
#define belk_BlockValidationResult_INVALID_PREV ((belk_BlockValidationResult)(6))    //!< A block this one builds on is invalid
#define belk_BlockValidationResult_TIME_FUTURE ((belk_BlockValidationResult)(7))     //!< block timestamp was > 2 hours in the future (or our clock is bad)
#define belk_BlockValidationResult_HEADER_LOW_WORK ((belk_BlockValidationResult)(8)) //!< the block header may be on a too-little-work chain

/**
 * Indicates the reason why a transaction failed validation. The subset of
 * values reachable depends on which validation function was used.
 */
typedef uint32_t belk_TxValidationResult;
#define belk_TxValidationResult_UNSET               ((belk_TxValidationResult)(0))  //!< initial value. Tx has not yet been rejected
#define belk_TxValidationResult_CONSENSUS           ((belk_TxValidationResult)(1))  //!< invalid by consensus rules
#define belk_TxValidationResult_INPUTS_NOT_STANDARD ((belk_TxValidationResult)(2))  //!< inputs (covered by txid) failed policy rules
#define belk_TxValidationResult_NOT_STANDARD        ((belk_TxValidationResult)(3))  //!< otherwise didn't meet local policy rules
#define belk_TxValidationResult_MISSING_INPUTS      ((belk_TxValidationResult)(4))  //!< transaction was missing some of its inputs
#define belk_TxValidationResult_PREMATURE_SPEND     ((belk_TxValidationResult)(5))  //!< transaction spends a coinbase too early, or violates locktime/sequence locks
#define belk_TxValidationResult_WITNESS_MUTATED     ((belk_TxValidationResult)(6))  //!< witness may have been malleated or is prior to SegWit activation
#define belk_TxValidationResult_WITNESS_STRIPPED    ((belk_TxValidationResult)(7))  //!< transaction is missing a witness
#define belk_TxValidationResult_CONFLICT            ((belk_TxValidationResult)(8))  //!< tx already in mempool or conflicts with a tx in the chain
#define belk_TxValidationResult_MEMPOOL_POLICY      ((belk_TxValidationResult)(9))  //!< violated mempool's fee/size/descendant/RBF/etc limits
#define belk_TxValidationResult_NO_MEMPOOL          ((belk_TxValidationResult)(10)) //!< this node does not have a mempool so can't validate the transaction
#define belk_TxValidationResult_RECONSIDERABLE      ((belk_TxValidationResult)(11)) //!< fails some policy, but might be acceptable if submitted in a (different) package
#define belk_TxValidationResult_UNKNOWN             ((belk_TxValidationResult)(12)) //!< transaction was not validated because package failed

/**
 * Holds the validation interface callbacks. The user data pointer may be used
 * to point to user-defined structures to make processing the validation
 * callbacks easier. Note that these callbacks block any further validation
 * execution when they are called.
 */
typedef struct {
    void* user_data;                                              //!< Holds a user-defined opaque structure that is passed to the validation
                                                                  //!< interface callbacks. If user_data_destroy is also defined ownership of the
                                                                  //!< user_data is passed to the created context options and subsequently context.
    belk_DestroyCallback user_data_destroy;                       //!< Frees the provided user data structure.
    belk_ValidationInterfaceBlockChecked block_checked;           //!< Called when a new block has been fully validated. Contains the
                                                                  //!< result of its validation.
    belk_ValidationInterfacePoWValidBlock pow_valid_block;        //!< Called when a new block extends the header chain and has a valid transaction
                                                                  //!< and segwit merkle root.
    belk_ValidationInterfaceBlockConnected block_connected;       //!< Called when a block is valid and has now been connected to the best chain.
    belk_ValidationInterfaceBlockDisconnected block_disconnected; //!< Called during a re-org when a block has been removed from the best chain.
} belk_ValidationInterfaceCallbacks;

/**
 * A struct for holding the kernel notification callbacks. The user data
 * pointer may be used to point to user-defined structures to make processing
 * the notifications easier.
 *
 * If user_data_destroy is provided, the kernel will automatically call this
 * callback to clean up user_data when the notification interface object is destroyed.
 * If user_data_destroy is NULL, it is the user's responsibility to ensure that
 * the user_data outlives the kernel objects. Notifications can
 * occur even as kernel objects are deleted, so care has to be taken to ensure
 * safe unwinding.
 */
typedef struct {
    void* user_data;                        //!< Holds a user-defined opaque structure that is passed to the notification callbacks.
                                            //!< If user_data_destroy is also defined ownership of the user_data is passed to the
                                            //!< created context options and subsequently context.
    belk_DestroyCallback user_data_destroy; //!< Frees the provided user data structure.
    belk_NotifyBlockTip block_tip;          //!< The chain's tip was updated to the provided block entry.
    belk_NotifyHeaderTip header_tip;        //!< A new best block header was added.
    belk_NotifyProgress progress;           //!< Reports on current block synchronization progress.
    belk_NotifyWarningSet warning_set;      //!< A warning issued by the kernel library during validation.
    belk_NotifyWarningUnset warning_unset;  //!< A previous condition leading to the issuance of a warning is no longer given.
    belk_NotifyFlushError flush_error;      //!< An error encountered when flushing data to disk.
    belk_NotifyFatalError fatal_error;      //!< An unrecoverable system error encountered by the library.
} belk_NotificationInterfaceCallbacks;

/**
 * A collection of logging categories that may be encountered by kernel code.
 */
typedef uint8_t belk_LogCategory;
#define belk_LogCategory_ALL ((belk_LogCategory)(0))
#define belk_LogCategory_BENCH ((belk_LogCategory)(1))
#define belk_LogCategory_BLOCKSTORAGE ((belk_LogCategory)(2))
#define belk_LogCategory_COINDB ((belk_LogCategory)(3))
#define belk_LogCategory_LEVELDB ((belk_LogCategory)(4))
#define belk_LogCategory_MEMPOOL ((belk_LogCategory)(5))
#define belk_LogCategory_PRUNE ((belk_LogCategory)(6))
#define belk_LogCategory_RAND ((belk_LogCategory)(7))
#define belk_LogCategory_REINDEX ((belk_LogCategory)(8))
#define belk_LogCategory_VALIDATION ((belk_LogCategory)(9))
#define belk_LogCategory_KERNEL ((belk_LogCategory)(10))

/**
 * The level at which logs should be produced.
 */
typedef uint8_t belk_LogLevel;
#define belk_LogLevel_TRACE ((belk_LogLevel)(0))
#define belk_LogLevel_DEBUG ((belk_LogLevel)(1))
#define belk_LogLevel_INFO ((belk_LogLevel)(2))

/**
 * Options controlling the format of log messages.
 *
 * Set fields as non-zero to indicate true.
 */
typedef struct {
    int log_timestamps;               //!< Prepend a timestamp to log messages.
    int log_time_micros;              //!< Log timestamps in microsecond precision.
    int log_threadnames;              //!< Prepend the name of the thread to log messages.
    int log_sourcelocations;          //!< Prepend the source location to log messages.
    int always_print_category_levels; //!< Prepend the log category and level to log messages.
} belk_LoggingOptions;

/**
 * A collection of status codes that may be issued by the script verify function.
 */
typedef uint8_t belk_ScriptVerifyStatus;
#define belk_ScriptVerifyStatus_OK ((belk_ScriptVerifyStatus)(0))
#define belk_ScriptVerifyStatus_ERROR_INVALID_FLAGS_COMBINATION ((belk_ScriptVerifyStatus)(1)) //!< The flags were combined in an invalid way.
#define belk_ScriptVerifyStatus_ERROR_SPENT_OUTPUTS_REQUIRED ((belk_ScriptVerifyStatus)(2))    //!< The taproot flag was set, so valid spent_outputs have to be provided.

/**
 * Script verification flags that may be composed with each other.
 * Even belk_ScriptVerificationFlags_ALL omits the `quantum_bells` rules for
 * witness version 2 outputs and the opcodes added by Bells.
 */
typedef uint32_t belk_ScriptVerificationFlags;
#define belk_ScriptVerificationFlags_NONE ((belk_ScriptVerificationFlags)(0))
#define belk_ScriptVerificationFlags_P2SH ((belk_ScriptVerificationFlags)(1U << 0))                 //!< evaluate P2SH (BIP16) subscripts
#define belk_ScriptVerificationFlags_DERSIG ((belk_ScriptVerificationFlags)(1U << 2))               //!< enforce strict DER (BIP66) compliance
#define belk_ScriptVerificationFlags_NULLDUMMY ((belk_ScriptVerificationFlags)(1U << 4))            //!< enforce NULLDUMMY (BIP147)
#define belk_ScriptVerificationFlags_CHECKLOCKTIMEVERIFY ((belk_ScriptVerificationFlags)(1U << 9))  //!< enable CHECKLOCKTIMEVERIFY (BIP65)
#define belk_ScriptVerificationFlags_CHECKSEQUENCEVERIFY ((belk_ScriptVerificationFlags)(1U << 10)) //!< enable CHECKSEQUENCEVERIFY (BIP112)
#define belk_ScriptVerificationFlags_WITNESS ((belk_ScriptVerificationFlags)(1U << 11))             //!< enable WITNESS (BIP141)
#define belk_ScriptVerificationFlags_TAPROOT ((belk_ScriptVerificationFlags)(1U << 17))             //!< enable TAPROOT (BIPs 341 & 342)
#define belk_ScriptVerificationFlags_ALL ((belk_ScriptVerificationFlags)(belk_ScriptVerificationFlags_P2SH |                \
                                                                         belk_ScriptVerificationFlags_DERSIG |              \
                                                                         belk_ScriptVerificationFlags_NULLDUMMY |           \
                                                                         belk_ScriptVerificationFlags_CHECKLOCKTIMEVERIFY | \
                                                                         belk_ScriptVerificationFlags_CHECKSEQUENCEVERIFY | \
                                                                         belk_ScriptVerificationFlags_WITNESS |             \
                                                                         belk_ScriptVerificationFlags_TAPROOT))

typedef uint8_t belk_ChainType;
#define belk_ChainType_MAINNET ((belk_ChainType)(0))
#define belk_ChainType_TESTNET ((belk_ChainType)(1))
#define belk_ChainType_SIGNET ((belk_ChainType)(3))
#define belk_ChainType_REGTEST ((belk_ChainType)(4))

/** @name TxValidationState
 *  Introspection for transaction validation state.
 */
///@{

/**
 * Create a new belk_TxValidationState.
 */
BELLSKERNEL_API belk_TxValidationState* BELLSKERNEL_WARN_UNUSED_RESULT belk_tx_validation_state_create();

/**
 * Returns the validation mode from an opaque belk_TxValidationState pointer.
 */
BELLSKERNEL_API belk_ValidationMode belk_tx_validation_state_get_validation_mode(
    const belk_TxValidationState* state) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Returns the validation result from an opaque belk_TxValidationState pointer.
 *
 * belk_transaction_check currently produces only belk_TxValidationResult_UNSET
 * for valid transactions and belk_TxValidationResult_CONSENSUS for invalid
 * ones. Other values remain exposed for forward compatibility with higher-level
 * validation entry points.
 */
BELLSKERNEL_API belk_TxValidationResult belk_tx_validation_state_get_tx_validation_result(
    const belk_TxValidationState* state) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Destroy the belk_TxValidationState.
 */
BELLSKERNEL_API void belk_tx_validation_state_destroy(belk_TxValidationState* state);

///@}

/** @name Transaction
 * Functions for working with transactions.
 */
///@{

/**
 * @brief Create a new transaction from the serialized data.
 *
 * @param[in] raw_transaction     Serialized transaction.
 * @param[in] raw_transaction_len Length of the serialized transaction.
 * @return                        The transaction, or null on error.
 */
BELLSKERNEL_API belk_Transaction* BELLSKERNEL_WARN_UNUSED_RESULT belk_transaction_create(
    const void* raw_transaction, size_t raw_transaction_len);

/**
 * @brief Copy a transaction. Transactions are reference counted, so this just
 * increments the reference count.
 *
 * @param[in] transaction Non-null.
 * @return                The copied transaction.
 */
BELLSKERNEL_API belk_Transaction* BELLSKERNEL_WARN_UNUSED_RESULT belk_transaction_copy(
    const belk_Transaction* transaction) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Serializes the transaction through the passed in callback to bytes.
 * This is consensus serialization that is also used for the P2P network.
 *
 * @param[in] transaction Non-null.
 * @param[in] writer      Non-null, callback to a write bytes function.
 * @param[in] user_data   Holds a user-defined opaque structure that will be
 *                        passed back through the writer callback.
 * @return                0 on success.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_transaction_to_bytes(
    const belk_Transaction* transaction,
    belk_WriteBytes writer,
    void* user_data) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Get the number of outputs of a transaction.
 *
 * @param[in] transaction Non-null.
 * @return                The number of outputs.
 */
BELLSKERNEL_API size_t belk_transaction_count_outputs(
    const belk_Transaction* transaction) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the transaction outputs at the provided index. The returned
 * transaction output is not owned and depends on the lifetime of the
 * transaction.
 *
 * @param[in] transaction  Non-null.
 * @param[in] output_index The index of the transaction output to be retrieved.
 * @return                 The transaction output
 */
BELLSKERNEL_API const belk_TransactionOutput* belk_transaction_get_output_at(
    const belk_Transaction* transaction, size_t output_index) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the transaction input at the provided index. The returned
 * transaction input is not owned and depends on the lifetime of the
 * transaction.
 *
 * @param[in] transaction Non-null.
 * @param[in] input_index The index of the transaction input to be retrieved.
 * @return                 The transaction input
 */
BELLSKERNEL_API const belk_TransactionInput* belk_transaction_get_input_at(
    const belk_Transaction* transaction, size_t input_index) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the number of inputs of a transaction.
 *
 * @param[in] transaction Non-null.
 * @return                The number of inputs.
 */
BELLSKERNEL_API size_t belk_transaction_count_inputs(
    const belk_Transaction* transaction) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get a transaction's nLockTime value.
 *
 * @param[in] transaction Non-null.
 * @return                The nLockTime value.
 */
BELLSKERNEL_API uint32_t belk_transaction_get_locktime(
    const belk_Transaction* transaction) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the txid of a transaction. The returned txid is not owned and
 * depends on the lifetime of the transaction.
 *
 * @param[in] transaction Non-null.
 * @return                The txid.
 */
BELLSKERNEL_API const belk_Txid* belk_transaction_get_txid(
    const belk_Transaction* transaction) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Run context-free consensus validation on a belk_Transaction.
 *
 * Performs basic structural consensus checks (consensus/tx_check::CheckTransaction)
 * without requiring blockchain state.
 *
 * @param[in]  tx               Non-null, the transaction to validate.
 * @param[out] validation_state Non-null, previously created with
 *                              belk_tx_validation_state_create.
 *                              Overwritten in-place with the validation
 *                              result.
 * @return                      1 if valid, 0 if invalid.
 * @note                        Only belk_TxValidationResult_UNSET and
 *                              belk_TxValidationResult_CONSENSUS are
 *                              reachable via this function.
 */
BELLSKERNEL_API int belk_transaction_check(
    const belk_Transaction* tx,
    belk_TxValidationState* validation_state) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the transaction.
 */
BELLSKERNEL_API void belk_transaction_destroy(belk_Transaction* transaction);

///@}

/** @name PrecomputedTransactionData
 * Functions for working with precomputed transaction data.
 */
///@{

/**
 * @brief Create precomputed transaction data for script verification.
 *
 * @param[in] tx_to             Non-null.
 * @param[in] spent_outputs     Nullable for non-taproot verification. Points to an array of
 *                              outputs spent by the transaction.
 * @param[in] spent_outputs_len Length of the spent_outputs array.
 * @return                      The precomputed data, or null on error.
 */
BELLSKERNEL_API belk_PrecomputedTransactionData* BELLSKERNEL_WARN_UNUSED_RESULT belk_precomputed_transaction_data_create(
    const belk_Transaction* tx_to,
    const belk_TransactionOutput** spent_outputs, size_t spent_outputs_len) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Copy precomputed transaction data.
 *
 * @param[in] precomputed_txdata Non-null.
 * @return                       The copied precomputed transaction data.
 */
BELLSKERNEL_API belk_PrecomputedTransactionData* BELLSKERNEL_WARN_UNUSED_RESULT belk_precomputed_transaction_data_copy(
    const belk_PrecomputedTransactionData* precomputed_txdata) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Destroy the precomputed transaction data.
 */
BELLSKERNEL_API void belk_precomputed_transaction_data_destroy(belk_PrecomputedTransactionData* precomputed_txdata);

///@}

/** @name ScriptPubkey
 * Functions for working with script pubkeys.
 */
///@{

/**
 * @brief Create a script pubkey from serialized data.
 * @param[in] script_pubkey     Serialized script pubkey.
 * @param[in] script_pubkey_len Length of the script pubkey data.
 * @return                      The script pubkey.
 */
BELLSKERNEL_API belk_ScriptPubkey* BELLSKERNEL_WARN_UNUSED_RESULT belk_script_pubkey_create(
    const void* script_pubkey, size_t script_pubkey_len);

/**
 * @brief Copy a script pubkey.
 *
 * @param[in] script_pubkey Non-null.
 * @return                  The copied script pubkey.
 */
BELLSKERNEL_API belk_ScriptPubkey* BELLSKERNEL_WARN_UNUSED_RESULT belk_script_pubkey_copy(
    const belk_ScriptPubkey* script_pubkey) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Verify if the input at input_index of tx_to spends the script pubkey
 * under the constraints specified by flags. If the
 * `belk_ScriptVerificationFlags_WITNESS` flag is set in the flags bitfield, the
 * amount parameter is used. If the taproot flag is set, the precomputed data
 * must contain the spent outputs.
 *
 * @warning Even with `belk_ScriptVerificationFlags_ALL`, `belk_script_pubkey_verify`
 * does not enforce the `quantum_bells` rules for 32-byte witness version 2
 * programs or the opcodes added by Bells. It can accept a post-quantum spend
 * without checking the witness. The chainstate manager applies all active
 * consensus rules when validating blocks and their transactions.
 *
 * @param[in] script_pubkey      Non-null, script pubkey to be spent.
 * @param[in] amount             Amount of the script pubkey's associated output. May be zero if
 *                               the witness flag is not set.
 * @param[in] tx_to              Non-null, transaction spending the script_pubkey.
 * @param[in] precomputed_txdata Nullable if the taproot flag is not set. Otherwise, precomputed data
 *                               for tx_to with the spent outputs must be provided.
 * @param[in] input_index        Index of the input in tx_to spending the script_pubkey.
 * @param[in] flags              Bitfield of belk_ScriptVerificationFlags controlling validation constraints.
 * @param[out] status            Nullable, will be set to an error code if the operation fails, or OK otherwise.
 * @return                       1 if the script is valid, 0 otherwise.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_script_pubkey_verify(
    const belk_ScriptPubkey* script_pubkey,
    int64_t amount,
    const belk_Transaction* tx_to,
    const belk_PrecomputedTransactionData* precomputed_txdata,
    unsigned int input_index,
    belk_ScriptVerificationFlags flags,
    belk_ScriptVerifyStatus* status) BELLSKERNEL_ARG_NONNULL(1, 3);

/**
 * @brief Serializes the script pubkey through the passed in callback to bytes.
 *
 * @param[in] script_pubkey Non-null.
 * @param[in] writer        Non-null, callback to a write bytes function.
 * @param[in] user_data     Holds a user-defined opaque structure that will be
 *                          passed back through the writer callback.
 * @return                  0 on success.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_script_pubkey_to_bytes(
    const belk_ScriptPubkey* script_pubkey,
    belk_WriteBytes writer,
    void* user_data) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the script pubkey.
 */
BELLSKERNEL_API void belk_script_pubkey_destroy(belk_ScriptPubkey* script_pubkey);

///@}

/** @name TransactionOutput
 * Functions for working with transaction outputs.
 */
///@{

/**
 * @brief Create a transaction output from a script pubkey and an amount.
 *
 * @param[in] script_pubkey Non-null.
 * @param[in] amount        The amount associated with the script pubkey for this output.
 * @return                  The transaction output.
 */
BELLSKERNEL_API belk_TransactionOutput* BELLSKERNEL_WARN_UNUSED_RESULT belk_transaction_output_create(
    const belk_ScriptPubkey* script_pubkey,
    int64_t amount) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the script pubkey of the output. The returned
 * script pubkey is not owned and depends on the lifetime of the
 * transaction output.
 *
 * @param[in] transaction_output Non-null.
 * @return                       The script pubkey.
 */
BELLSKERNEL_API const belk_ScriptPubkey* belk_transaction_output_get_script_pubkey(
    const belk_TransactionOutput* transaction_output) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the amount in the output.
 *
 * @param[in] transaction_output Non-null.
 * @return                       The amount.
 */
BELLSKERNEL_API int64_t belk_transaction_output_get_amount(
    const belk_TransactionOutput* transaction_output) BELLSKERNEL_ARG_NONNULL(1);

/**
 *  @brief Copy a transaction output.
 *
 *  @param[in] transaction_output Non-null.
 *  @return                       The copied transaction output.
 */
BELLSKERNEL_API belk_TransactionOutput* BELLSKERNEL_WARN_UNUSED_RESULT belk_transaction_output_copy(
    const belk_TransactionOutput* transaction_output) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Destroy the transaction output.
 */
BELLSKERNEL_API void belk_transaction_output_destroy(belk_TransactionOutput* transaction_output);

///@}

/** @name Logging
 * Logging-related functions.
 */
///@{

/**
 * @brief This disables the global internal logger. No log messages will be
 * buffered internally anymore once this is called and the buffer is cleared.
 * This function should only be called once and is not thread or re-entry safe.
 * Log messages will be buffered until this function is called, or a logging
 * connection is created. This must not be called while a logging connection
 * already exists.
 */
BELLSKERNEL_API void belk_logging_disable();

/**
 * @brief Set some options for the global internal logger. This changes global
 * settings and will override settings for all existing @ref
 * belk_LoggingConnection instances.
 *
 * @param[in] options Sets formatting options of the log messages.
 */
BELLSKERNEL_API void belk_logging_set_options(belk_LoggingOptions options);

/**
 * @brief Set the log level of the global internal logger. This does not
 * enable the selected categories. Use @ref belk_logging_enable_category to
 * start logging from a specific, or all categories. This changes a global
 * setting and will override settings for all existing
 * @ref belk_LoggingConnection instances.
 *
 * @param[in] category If belk_LogCategory_ALL is chosen, sets both the global fallback log level
 *                     used by all categories that don't have a specific level set, and also
 *                     sets the log level for messages logged with the belk_LogCategory_ALL category itself.
 *                     For any other category, sets a category-specific log level that overrides
 *                     the global fallback for that category only.

 * @param[in] level    Log level at which the log category is set.
 */
BELLSKERNEL_API void belk_logging_set_level_category(belk_LogCategory category, belk_LogLevel level);

/**
 * @brief Enable a specific log category for the global internal logger. This
 * changes a global setting and will override settings for all existing @ref
 * belk_LoggingConnection instances.
 *
 * @param[in] category If belk_LogCategory_ALL is chosen, all categories will be enabled.
 */
BELLSKERNEL_API void belk_logging_enable_category(belk_LogCategory category);

/**
 * @brief Disable a specific log category for the global internal logger. This
 * changes a global setting and will override settings for all existing @ref
 * belk_LoggingConnection instances.
 *
 * @param[in] category If belk_LogCategory_ALL is chosen, all categories will be disabled.
 */
BELLSKERNEL_API void belk_logging_disable_category(belk_LogCategory category);

/**
 * @brief Start logging messages through the provided callback. Log messages
 * produced before this function is first called are buffered and on calling this
 * function are logged immediately.
 *
 * @param[in] log_callback               Non-null, function through which messages will be logged.
 * @param[in] user_data                  Nullable, holds a user-defined opaque structure. Is passed back
 *                                       to the user through the callback. If the user_data_destroy_callback
 *                                       is also defined it is assumed that ownership of the user_data is passed
 *                                       to the created logging connection.
 * @param[in] user_data_destroy_callback Nullable, function for freeing the user data.
 * @return                               A new kernel logging connection, or null on error.
 */
BELLSKERNEL_API belk_LoggingConnection* BELLSKERNEL_WARN_UNUSED_RESULT belk_logging_connection_create(
    belk_LogCallback log_callback,
    void* user_data,
    belk_DestroyCallback user_data_destroy_callback) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Stop logging and destroy the logging connection.
 */
BELLSKERNEL_API void belk_logging_connection_destroy(belk_LoggingConnection* logging_connection);

///@}

/** @name ChainParameters
 * Functions for working with chain parameters.
 */
///@{

/**
 * @brief Creates a chain parameters struct with default parameters based on the
 * passed in chain type.
 *
 * @param[in] chain_type Controls the chain parameters type created.
 * @return               An allocated chain parameters opaque struct.
 */
BELLSKERNEL_API belk_ChainParameters* BELLSKERNEL_WARN_UNUSED_RESULT belk_chain_parameters_create(
    belk_ChainType chain_type);

/**
 * @brief Create a signet chain parameters struct with a user-provided
 * challenge.
 *
 * @param[in] challenge     The signet challenge value. Blocks must satisfy it in
 *                          order to be valid.
 * @param[in] challenge_len The length of the signet challenge.
 * @return                  An allocated chain parameters opaque struct.
 */
BELLSKERNEL_API belk_ChainParameters* BELLSKERNEL_WARN_UNUSED_RESULT belk_chain_parameters_create_signet(
    const void* challenge, size_t challenge_len);

/**
 * Copy the chain parameters.
 */
BELLSKERNEL_API belk_ChainParameters* BELLSKERNEL_WARN_UNUSED_RESULT belk_chain_parameters_copy(
    const belk_ChainParameters* chain_parameters) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get belk_ConsensusParams from belk_ChainParameters. The returned
 * belk_ConsensusParams pointer is valid only for the lifetime of the
 * belk_ChainParameters object and must not be destroyed by the caller.
 *
 * @param[in] chain_parameters  Non-null.
 * @return                      The belk_ConsensusParams.
 */
BELLSKERNEL_API const belk_ConsensusParams* belk_chain_parameters_get_consensus_params(
    const belk_ChainParameters* chain_parameters) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Destroy the chain parameters.
 */
BELLSKERNEL_API void belk_chain_parameters_destroy(belk_ChainParameters* chain_parameters);

///@}

/** @name ContextOptions
 * Functions for working with context options.
 */
///@{

/**
 * Creates an empty context options.
 */
BELLSKERNEL_API belk_ContextOptions* BELLSKERNEL_WARN_UNUSED_RESULT belk_context_options_create();

/**
 * @brief Sets the chain params for the context options. The context created
 * with the options will be configured for these chain parameters.
 *
 * @param[in] context_options  Non-null, previously created by @ref belk_context_options_create.
 * @param[in] chain_parameters Is set to the context options.
 */
BELLSKERNEL_API void belk_context_options_set_chainparams(
    belk_ContextOptions* context_options,
    const belk_ChainParameters* chain_parameters) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Set the kernel notifications for the context options. The context
 * created with the options will be configured with these notifications.
 *
 * @param[in] context_options Non-null, previously created by @ref belk_context_options_create.
 * @param[in] notifications   Is set to the context options.
 */
BELLSKERNEL_API void belk_context_options_set_notifications(
    belk_ContextOptions* context_options,
    belk_NotificationInterfaceCallbacks notifications) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the validation interface callbacks for the context options. The
 * context created with the options will be configured for these validation
 * interface callbacks. The callbacks will then be triggered from validation
 * events issued by the chainstate manager created from the same context.
 *
 * @param[in] context_options                Non-null, previously created with belk_context_options_create.
 * @param[in] validation_interface_callbacks The callbacks used for passing validation information to the
 *                                           user.
 */
BELLSKERNEL_API void belk_context_options_set_validation_interface(
    belk_ContextOptions* context_options,
    belk_ValidationInterfaceCallbacks validation_interface_callbacks) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Destroy the context options.
 */
BELLSKERNEL_API void belk_context_options_destroy(belk_ContextOptions* context_options);

///@}

/** @name Context
 * Functions for working with contexts.
 */
///@{

/**
 * @brief Create a new kernel context. If the options have not been previously
 * set, their corresponding fields will be initialized to default values; the
 * context will assume mainnet chain parameters and won't attempt to call the
 * kernel notification callbacks.
 *
 * @param[in] context_options Nullable, created by @ref belk_context_options_create.
 * @return                    The allocated context, or null on error.
 */
BELLSKERNEL_API belk_Context* BELLSKERNEL_WARN_UNUSED_RESULT belk_context_create(
    const belk_ContextOptions* context_options);

/**
 * Copy the context.
 */
BELLSKERNEL_API belk_Context* BELLSKERNEL_WARN_UNUSED_RESULT belk_context_copy(
    const belk_Context* context) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Interrupt can be used to halt long-running validation functions like
 * when reindexing, importing or processing blocks.
 *
 * @param[in] context  Non-null.
 * @return             0 if the interrupt was successful, non-zero otherwise.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_context_interrupt(
    belk_Context* context) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Destroy the context.
 */
BELLSKERNEL_API void belk_context_destroy(belk_Context* context);

///@}

/** @name BlockTreeEntry
 * Functions for working with block tree entries.
 */
///@{

/**
 * @brief Returns the previous block tree entry in the tree, or null if the current
 * block tree entry is the genesis block.
 *
 * @param[in] block_tree_entry Non-null.
 * @return                     The previous block tree entry, or null on error or if the current block tree entry is the genesis block.
 */
BELLSKERNEL_API const belk_BlockTreeEntry* belk_block_tree_entry_get_previous(
    const belk_BlockTreeEntry* block_tree_entry) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Return the belk_BlockHeader associated with this entry.
 *
 * The block tree holds the 80 bytes of a header and not its auxpow. The
 * header of a merge-mined block is therefore returned without its auxpow;
 * belk_block_header_read returns it with the auxpow.
 *
 * @param[in] block_tree_entry Non-null.
 * @return                     belk_BlockHeader.
 */
BELLSKERNEL_API belk_BlockHeader* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_tree_entry_get_block_header(
    const belk_BlockTreeEntry* block_tree_entry) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Return the height of a certain block tree entry.
 *
 * @param[in] block_tree_entry Non-null.
 * @return                     The block height.
 */
BELLSKERNEL_API int32_t belk_block_tree_entry_get_height(
    const belk_BlockTreeEntry* block_tree_entry) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Return the block hash associated with a block tree entry.
 *
 * @param[in] block_tree_entry Non-null.
 * @return                     The block hash.
 */
BELLSKERNEL_API const belk_BlockHash* belk_block_tree_entry_get_block_hash(
    const belk_BlockTreeEntry* block_tree_entry) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Check if two block tree entries are equal. Two block tree entries are equal when they
 * point to the same block.
 *
 * @param[in] entry1 Non-null.
 * @param[in] entry2 Non-null.
 * @return           1 if the block tree entries are equal, 0 otherwise.
 */
BELLSKERNEL_API int belk_block_tree_entry_equals(
    const belk_BlockTreeEntry* entry1, const belk_BlockTreeEntry* entry2) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Return the ancestor of a belk_BlockTreeEntry at the given height.
 *
 * @param[in] block_tree_entry Non-null.
 * @param[in] height           The height of the requested ancestor.
 * @return                     The ancestor at the given height.
 */
BELLSKERNEL_API const belk_BlockTreeEntry* belk_block_tree_entry_get_ancestor(
    const belk_BlockTreeEntry* block_tree_entry,
    int32_t height) BELLSKERNEL_ARG_NONNULL(1);

///@}

/** @name ChainstateManagerOptions
 * Functions for working with chainstate manager options.
 */
///@{

/**
 * @brief Create options for the chainstate manager.
 *
 * @param[in] context          Non-null, the created options and through it the chainstate manager will
 *                             associate with this kernel context for the duration of their lifetimes.
 * @param[in] data_directory   Path string of the directory containing the chainstate data. If the directory
 *                             does not exist yet, it will be created.
 * @param[in] blocks_directory Path string of the directory containing the block data. If the directory
 *                             does not exist yet, it will be created.
 * @return                     The allocated chainstate manager options, or null on error (e.g. if a path is invalid).
 */
BELLSKERNEL_API belk_ChainstateManagerOptions* BELLSKERNEL_WARN_UNUSED_RESULT belk_chainstate_manager_options_create(
    const belk_Context* context,
    const char* data_directory,
    size_t data_directory_len,
    const char* blocks_directory,
    size_t blocks_directory_len) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the number of available worker threads used during validation.
 *
 * @param[in] chainstate_manager_options Non-null, options to be set.
 * @param[in] worker_threads             The number of worker threads that should be spawned in the thread pool
 *                                       used for validation. When set to 0 no parallel verification is done.
 *                                       The value range is clamped internally between 0 and 15.
 */
BELLSKERNEL_API void belk_chainstate_manager_options_set_worker_threads_num(
    belk_ChainstateManagerOptions* chainstate_manager_options,
    int worker_threads) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Set the total database cache used by the chainstate manager.
 *
 * The total cache is split internally between the block tree database,
 * chainstate database, and in-memory coins cache. If this function is not
 * called, the total cache defaults to 450 MiB.
 *
 * @param[in] chainstate_manager_options Non-null, options to be set.
 * @param[in] database_cache_bytes       The total database cache size in bytes. Values below 4 MiB are rejected.
 *                                       On 32-bit systems, values above 1 GiB are also rejected.
 * @return                               0 if the set was successful, non-zero if the set failed.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_chainstate_manager_options_set_database_cache_bytes(
    belk_ChainstateManagerOptions* chainstate_manager_options,
    uint64_t database_cache_bytes) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Sets wipe db in the options. In combination with calling
 * @ref belk_chainstate_manager_import_blocks this triggers either a full reindex,
 * or a reindex of just the chainstate database.
 *
 * @param[in] chainstate_manager_options Non-null, created by @ref belk_chainstate_manager_options_create.
 * @param[in] wipe_block_tree_db         Set wipe block tree db. Should only be 1 if wipe_chainstate_db is 1 too.
 * @param[in] wipe_chainstate_db         Set wipe chainstate db.
 * @return                               0 if the set was successful, non-zero if the set failed.
 * @note                                 When a wipe is set, the caller must invoke @ref belk_chainstate_manager_import_blocks
 *                                       on the resulting chainstate manager before using it for anything else.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_chainstate_manager_options_set_wipe_dbs(
    belk_ChainstateManagerOptions* chainstate_manager_options,
    int wipe_block_tree_db,
    int wipe_chainstate_db) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Sets block tree db in memory in the options.
 *
 * @param[in] chainstate_manager_options   Non-null, created by @ref belk_chainstate_manager_options_create.
 * @param[in] block_tree_db_in_memory      Set block tree db in memory.
 */
BELLSKERNEL_API void belk_chainstate_manager_options_update_block_tree_db_in_memory(
    belk_ChainstateManagerOptions* chainstate_manager_options,
    int block_tree_db_in_memory) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Sets chainstate db in memory in the options.
 *
 * @param[in] chainstate_manager_options Non-null, created by @ref belk_chainstate_manager_options_create.
 * @param[in] chainstate_db_in_memory    Set chainstate db in memory.
 */
BELLSKERNEL_API void belk_chainstate_manager_options_update_chainstate_db_in_memory(
    belk_ChainstateManagerOptions* chainstate_manager_options,
    int chainstate_db_in_memory) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Destroy the chainstate manager options.
 */
BELLSKERNEL_API void belk_chainstate_manager_options_destroy(belk_ChainstateManagerOptions* chainstate_manager_options);

///@}

/** @name ChainstateManager
 * Functions for chainstate management.
 */
///@{

/**
 * @brief Create a chainstate manager. This is the main object for many
 * validation tasks as well as for retrieving data from the chain and
 * interacting with its chainstate and indexes.
 *
 * @param[in] chainstate_manager_options Non-null, created by @ref belk_chainstate_manager_options_create.
 * @return                               The allocated chainstate manager, or null on error.
 */
BELLSKERNEL_API belk_ChainstateManager* BELLSKERNEL_WARN_UNUSED_RESULT belk_chainstate_manager_create(
    const belk_ChainstateManagerOptions* chainstate_manager_options) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the belk_BlockTreeEntry whose associated belk_BlockHeader has the most
 * known cumulative proof of work.
 *
 * @param[in] chainstate_manager Non-null.
 * @return                       The belk_BlockTreeEntry, or null if no block headers have been loaded.
 */
BELLSKERNEL_API const belk_BlockTreeEntry* belk_chainstate_manager_get_best_entry(
    const belk_ChainstateManager* chainstate_manager) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Processes and validates the provided belk_BlockHeader.
 *
 * The header of a merge-mined block must hold its auxpow: the proof of work
 * of such a block is in the auxpow, and without it the header is not valid.
 *
 * @param[in] chainstate_manager        Non-null.
 * @param[in] header                    Non-null belk_BlockHeader to be validated.
 * @return                              The belk_BlockValidationState containing validation result, or null on error.
 */
BELLSKERNEL_API belk_BlockValidationState* BELLSKERNEL_WARN_UNUSED_RESULT belk_chainstate_manager_process_block_header(
    belk_ChainstateManager* chainstate_manager,
    const belk_BlockHeader* header) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Triggers the start of a reindex if the wipe options were previously
 * set for the chainstate manager. Can also import an array of existing block
 * files selected by the user.
 *
 * @param[in] chainstate_manager        Non-null.
 * @param[in] block_file_paths_data     Nullable, array of block files described by their full filesystem paths.
 * @param[in] block_file_paths_lens     Nullable, array containing the lengths of each of the paths.
 * @param[in] block_file_paths_data_len Length of the block_file_paths_data and block_file_paths_len arrays.
 * @return                              0 if the import blocks call was completed successfully, non-zero otherwise.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_chainstate_manager_import_blocks(
    belk_ChainstateManager* chainstate_manager,
    const char** block_file_paths_data, size_t* block_file_paths_lens,
    size_t block_file_paths_data_len) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Process and validate the passed in block with the chainstate
 * manager. Processing first does checks on the block, and if these passed,
 * saves it to disk. It then validates the block against the utxo set. If it is
 * valid, the chain is extended with it. The return value is not indicative of
 * the block's validity. Detailed information on the validity of the block can
 * be retrieved by registering the `block_checked` callback in the validation
 * interface.
 *
 * @param[in] chainstate_manager Non-null.
 * @param[in] block              Non-null, block to be validated.
 *
 * @param[out] new_block         Nullable, will be set to 1 if this block was not processed before. Note that this means it
 *                               might also not be 1 if processing was attempted before, but the block was found invalid
 *                               before its data was persisted.
 * @return                       0 if processing the block was successful. Will also return 0 for valid, but duplicate blocks.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_chainstate_manager_process_block(
    belk_ChainstateManager* chainstate_manager,
    const belk_Block* block,
    int* new_block) BELLSKERNEL_ARG_NONNULL(1, 2, 3);

/**
 * @brief Returns the best known currently active chain. Its lifetime is
 * dependent on the chainstate manager. It can be thought of as a view on a
 * vector of block tree entries that form the best chain. The returned chain
 * reference always points to the currently active best chain. However, state
 * transitions within the chainstate manager (e.g., processing blocks) will
 * update the chain's contents. Data retrieved from this chain is only
 * consistent up to the point when new data is processed in the chainstate
 * manager. It is the user's responsibility to guard against these
 * inconsistencies.
 *
 * @param[in] chainstate_manager Non-null.
 * @return                       The chain.
 */
BELLSKERNEL_API const belk_Chain* belk_chainstate_manager_get_active_chain(
    const belk_ChainstateManager* chainstate_manager) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Retrieve a block tree entry by its block hash.
 *
 * @param[in] chainstate_manager Non-null.
 * @param[in] block_hash         Non-null.
 * @return                       The block tree entry of the block with the passed in hash, or null if
 *                               the block hash is not found.
 */
BELLSKERNEL_API const belk_BlockTreeEntry* belk_chainstate_manager_get_block_tree_entry_by_hash(
    const belk_ChainstateManager* chainstate_manager,
    const belk_BlockHash* block_hash) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the chainstate manager.
 */
BELLSKERNEL_API void belk_chainstate_manager_destroy(belk_ChainstateManager* chainstate_manager);

///@}

/** @name Block
 * Functions for working with blocks.
 */
///@{

/**
 * @brief Reads the block the passed in block tree entry points to from disk and
 * returns it.
 *
 * @param[in] chainstate_manager Non-null.
 * @param[in] block_tree_entry   Non-null.
 * @return                       The read out block, or null on error.
 */
BELLSKERNEL_API belk_Block* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_read(
    const belk_ChainstateManager* chainstate_manager,
    const belk_BlockTreeEntry* block_tree_entry) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Parse a serialized raw block into a new block object.
 *
 * @param[in] raw_block     Serialized block.
 * @param[in] raw_block_len Length of the serialized block.
 * @return                  The allocated block, or null on error.
 */
BELLSKERNEL_API belk_Block* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_create(
    const void* raw_block, size_t raw_block_len);

/**
 * @brief Copy a block. Blocks are reference counted, so this just increments
 * the reference count.
 *
 * @param[in] block Non-null.
 * @return          The copied block.
 */
BELLSKERNEL_API belk_Block* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_copy(
    const belk_Block* block) BELLSKERNEL_ARG_NONNULL(1);

/** Bitflags to control context-free block checks (optional). */
typedef uint32_t belk_BlockCheckFlags;
#define belk_BlockCheckFlags_BASE   ((belk_BlockCheckFlags)0)                                                        //!< run the base context-free block checks only
#define belk_BlockCheckFlags_POW    ((belk_BlockCheckFlags)(1U << 0))                                                //!< run CheckProofOfWork via CheckBlockHeader
#define belk_BlockCheckFlags_MERKLE ((belk_BlockCheckFlags)(1U << 1))                                                //!< verify merkle root (and mutation detection)
#define belk_BlockCheckFlags_ALL    ((belk_BlockCheckFlags)(belk_BlockCheckFlags_POW | belk_BlockCheckFlags_MERKLE)) //!< enable all optional context-free block checks

/**
 * @brief Perform context-free validation checks on a belk_Block.
 *
 * Runs the base context-free block checks (size limits, coinbase structure,
 * transaction checks, and sigop limits) using the supplied
 * belk_ConsensusParams. The proof-of-work and merkle-root checks are optional
 * and can be toggled via @p flags. Note that this does not include any
 * transaction script, timestamps, order, or other checks that may require more
 * context.
 *
 * @param[in]     block             Non-null, belk_Block to validate.
 * @param[in]     consensus_params  Non-null, belk_ConsensusParams for validation.
 * @param[in]     flags             Bitmask of belk_BlockCheckFlags controlling the
 *                                  optional POW and merkle-root checks. Use
 *                                  belk_BlockCheckFlags_BASE to run only the base
 *                                  checks.
 * @param[out]    validation_state  Non-null, previously created with
 *                                  belk_block_validation_state_create.
 *                                  Overwritten in-place with the validation
 *                                  result.
 * @return                          1 if the belk_Block passed the checks, 0 otherwise.
 */
BELLSKERNEL_API int belk_block_check(
    const belk_Block* block,
    const belk_ConsensusParams* consensus_params,
    belk_BlockCheckFlags flags,
    belk_BlockValidationState* validation_state) BELLSKERNEL_ARG_NONNULL(1, 2, 4);

/**
 * @brief Count the number of transactions contained in a block.
 *
 * @param[in] block Non-null.
 * @return          The number of transactions in the block.
 */
BELLSKERNEL_API size_t belk_block_count_transactions(
    const belk_Block* block) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the transaction at the provided index. The returned transaction
 * is not owned and depends on the lifetime of the block.
 *
 * @param[in] block             Non-null.
 * @param[in] transaction_index The index of the transaction to be retrieved.
 * @return                      The transaction.
 */
BELLSKERNEL_API const belk_Transaction* belk_block_get_transaction_at(
    const belk_Block* block, size_t transaction_index) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the belk_BlockHeader from the block.
 *
 * Creates a new belk_BlockHeader object from the block's header data.
 *
 * @param[in] block Non-null belk_Block
 * @return          belk_BlockHeader.
 */
BELLSKERNEL_API belk_BlockHeader* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_get_header(
    const belk_Block* block) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Calculate and return the hash of a block.
 *
 * @param[in] block Non-null.
 * @return    The block hash.
 */
BELLSKERNEL_API belk_BlockHash* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_get_hash(
    const belk_Block* block) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Serializes the block through the passed in callback to bytes.
 * This is consensus serialization that is also used for the P2P network.
 *
 * @param[in] block     Non-null.
 * @param[in] writer    Non-null, callback to a write bytes function.
 * @param[in] user_data Holds a user-defined opaque structure that will be
 *                      passed back through the writer callback.
 * @return              0 on success.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_block_to_bytes(
    const belk_Block* block,
    belk_WriteBytes writer,
    void* user_data) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the block.
 */
BELLSKERNEL_API void belk_block_destroy(belk_Block* block);

///@}

/** @name BlockValidationState
 * Functions for working with block validation states.
 */
///@{

/**
 * Create a new belk_BlockValidationState.
 */
BELLSKERNEL_API belk_BlockValidationState* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_validation_state_create();

/**
 * Returns the validation mode from an opaque belk_BlockValidationState pointer.
 */
BELLSKERNEL_API belk_ValidationMode belk_block_validation_state_get_validation_mode(
    const belk_BlockValidationState* block_validation_state) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Returns the validation result from an opaque belk_BlockValidationState pointer.
 */
BELLSKERNEL_API belk_BlockValidationResult belk_block_validation_state_get_block_validation_result(
    const belk_BlockValidationState* block_validation_state) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Copies the belk_BlockValidationState.
 *
 * @param[in] block_validation_state Non-null.
 * @return                           The copied belk_BlockValidationState.
 */
BELLSKERNEL_API belk_BlockValidationState* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_validation_state_copy(
    const belk_BlockValidationState* block_validation_state) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Destroy the belk_BlockValidationState.
 */
BELLSKERNEL_API void belk_block_validation_state_destroy(
    belk_BlockValidationState* block_validation_state);

///@}

/** @name Chain
 * Functions for working with the chain
 */
///@{

/**
 * @brief Return the height of the tip of the chain.
 *
 * @param[in] chain Non-null.
 * @return          The current height.
 */
BELLSKERNEL_API int32_t belk_chain_get_height(
    const belk_Chain* chain) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Retrieve a block tree entry by its height in the currently active chain.
 * Once retrieved there is no guarantee that it remains in the active chain.
 *
 * @param[in] chain        Non-null.
 * @param[in] block_height Height in the chain of the to be retrieved block tree entry.
 * @return                 The block tree entry at a certain height in the currently active chain, or null
 *                         if the height is out of bounds.
 */
BELLSKERNEL_API const belk_BlockTreeEntry* belk_chain_get_by_height(
    const belk_Chain* chain,
    int32_t block_height) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Return true if the passed in chain contains the block tree entry.
 *
 * @param[in] chain            Non-null.
 * @param[in] block_tree_entry Non-null.
 * @return                     1 if the block_tree_entry is in the chain, 0 otherwise.
 *
 */
BELLSKERNEL_API int belk_chain_contains(
    const belk_Chain* chain,
    const belk_BlockTreeEntry* block_tree_entry) BELLSKERNEL_ARG_NONNULL(1, 2);

///@}

/** @name BlockSpentOutputs
 * Functions for working with block spent outputs.
 */
///@{

/**
 * @brief Reads the block spent coins data the passed in block tree entry points to from
 * disk and returns it.
 *
 * @param[in] chainstate_manager Non-null.
 * @param[in] block_tree_entry   Non-null.
 * @return                       The read out block spent outputs, or null on error.
 */
BELLSKERNEL_API belk_BlockSpentOutputs* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_spent_outputs_read(
    const belk_ChainstateManager* chainstate_manager,
    const belk_BlockTreeEntry* block_tree_entry) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Copy a block's spent outputs.
 *
 * @param[in] block_spent_outputs Non-null.
 * @return                        The copied block spent outputs.
 */
BELLSKERNEL_API belk_BlockSpentOutputs* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_spent_outputs_copy(
    const belk_BlockSpentOutputs* block_spent_outputs) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Returns the number of transaction spent outputs whose data is contained in
 * block spent outputs.
 *
 * @param[in] block_spent_outputs Non-null.
 * @return                        The number of transaction spent outputs data in the block spent outputs.
 */
BELLSKERNEL_API size_t belk_block_spent_outputs_count(
    const belk_BlockSpentOutputs* block_spent_outputs) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Returns a transaction spent outputs contained in the block spent
 * outputs at a certain index. The returned pointer is unowned and only valid
 * for the lifetime of block_spent_outputs.
 *
 * @param[in] block_spent_outputs             Non-null.
 * @param[in] transaction_spent_outputs_index The index of the transaction spent outputs within the block spent outputs.
 * @return                                    A transaction spent outputs pointer.
 */
BELLSKERNEL_API const belk_TransactionSpentOutputs* belk_block_spent_outputs_get_transaction_spent_outputs_at(
    const belk_BlockSpentOutputs* block_spent_outputs,
    size_t transaction_spent_outputs_index) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Destroy the block spent outputs.
 */
BELLSKERNEL_API void belk_block_spent_outputs_destroy(belk_BlockSpentOutputs* block_spent_outputs);

///@}

/** @name TransactionSpentOutputs
 * Functions for working with the spent coins of a transaction
 */
///@{

/**
 * @brief Copy a transaction's spent outputs.
 *
 * @param[in] transaction_spent_outputs Non-null.
 * @return                              The copied transaction spent outputs.
 */
BELLSKERNEL_API belk_TransactionSpentOutputs* BELLSKERNEL_WARN_UNUSED_RESULT belk_transaction_spent_outputs_copy(
    const belk_TransactionSpentOutputs* transaction_spent_outputs) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Returns the number of previous transaction outputs contained in the
 * transaction spent outputs data.
 *
 * @param[in] transaction_spent_outputs Non-null
 * @return                              The number of spent transaction outputs for the transaction.
 */
BELLSKERNEL_API size_t belk_transaction_spent_outputs_count(
    const belk_TransactionSpentOutputs* transaction_spent_outputs) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Returns a coin contained in the transaction spent outputs at a
 * certain index. The returned pointer is unowned and only valid for the
 * lifetime of transaction_spent_outputs.
 *
 * @param[in] transaction_spent_outputs Non-null.
 * @param[in] coin_index                The index of the to be retrieved coin within the
 *                                      transaction spent outputs.
 * @return                              A coin pointer.
 */
BELLSKERNEL_API const belk_Coin* belk_transaction_spent_outputs_get_coin_at(
    const belk_TransactionSpentOutputs* transaction_spent_outputs,
    size_t coin_index) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Destroy the transaction spent outputs.
 */
BELLSKERNEL_API void belk_transaction_spent_outputs_destroy(belk_TransactionSpentOutputs* transaction_spent_outputs);

///@}

/** @name Transaction Input
 * Functions for working with transaction inputs.
 */
///@{

/**
 * @brief Copy a transaction input.
 *
 * @param[in] transaction_input Non-null.
 * @return                      The copied transaction input.
 */
BELLSKERNEL_API belk_TransactionInput* BELLSKERNEL_WARN_UNUSED_RESULT belk_transaction_input_copy(
    const belk_TransactionInput* transaction_input) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the transaction out point. The returned transaction out point is
 * not owned and depends on the lifetime of the transaction.
 *
 * @param[in] transaction_input Non-null.
 * @return                      The transaction out point.
 */
BELLSKERNEL_API const belk_TransactionOutPoint* belk_transaction_input_get_out_point(
    const belk_TransactionInput* transaction_input) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get a transaction input's nSequence value.
 *
 * @param[in] transaction_input Non-null.
 * @return                      The nSequence value.
 */
BELLSKERNEL_API uint32_t belk_transaction_input_get_sequence(
    const belk_TransactionInput* transaction_input) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the witness stack of a transaction input. The returned witness
 * stack is not owned and depends on the lifetime of the transaction input.
 *
 * @param[in] transaction_input Non-null.
 * @return                      The witness stack.
 */
BELLSKERNEL_API const belk_WitnessStack* belk_transaction_input_get_witness_stack(
    const belk_TransactionInput* transaction_input) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Serialize the script sig of a transaction input through the passed
 * in callback.
 *
 * @param[in] transaction_input Non-null.
 * @param[in] writer            Non-null, function pointer for writing bytes.
 * @param[in] user_data         Nullable, passed back through the writer callback.
 * @return                      The return value of the writer.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_transaction_input_get_script_sig(
    const belk_TransactionInput* transaction_input,
    belk_WriteBytes writer,
    void* user_data) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the transaction input.
 */
BELLSKERNEL_API void belk_transaction_input_destroy(belk_TransactionInput* transaction_input);

///@}

/** @name Witness Stack
 * Functions for working with witness stacks.
 */
///@{

/**
 * @brief Return the number of items in a witness stack.
 *
 * @param[in] witness_stack Non-null.
 * @return                  The number of witness stack items.
 */
BELLSKERNEL_API size_t belk_witness_stack_count_items(
    const belk_WitnessStack* witness_stack) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Serialize a witness stack item at a given index through the passed in
 * callback.
 *
 * @param[in] witness_stack Non-null.
 * @param[in] index         Index of the item in the witness stack.
 * @param[in] writer        Non-null, function pointer for writing bytes.
 * @param[in] user_data     Nullable, passed back through the writer callback.
 * @return                  The return value of the writer.
 * @pre                    index < belk_witness_stack_count_items(witness_stack)
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_witness_stack_get_item_at(
    const belk_WitnessStack* witness_stack,
    size_t index,
    belk_WriteBytes writer,
    void* user_data) BELLSKERNEL_ARG_NONNULL(1, 3);

/**
 * @brief Copy a witness stack.
 *
 * @param[in] witness_stack Non-null.
 * @return                  The copied witness stack.
 */
BELLSKERNEL_API belk_WitnessStack* BELLSKERNEL_WARN_UNUSED_RESULT belk_witness_stack_copy(
    const belk_WitnessStack* witness_stack) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Destroy the witness stack.
 */
BELLSKERNEL_API void belk_witness_stack_destroy(belk_WitnessStack* witness_stack);

///@}

/** @name Transaction Out Point
 * Functions for working with transaction out points.
 */
///@{

/**
 * @brief Copy a transaction out point.
 *
 * @param[in] transaction_out_point Non-null.
 * @return                          The copied transaction out point.
 */
BELLSKERNEL_API belk_TransactionOutPoint* BELLSKERNEL_WARN_UNUSED_RESULT belk_transaction_out_point_copy(
    const belk_TransactionOutPoint* transaction_out_point) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the output position from the transaction out point.
 *
 * @param[in] transaction_out_point Non-null.
 * @return                          The output index.
 */
BELLSKERNEL_API uint32_t belk_transaction_out_point_get_index(
    const belk_TransactionOutPoint* transaction_out_point) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the txid from the transaction out point. The returned txid is
 * not owned and depends on the lifetime of the transaction out point.
 *
 * @param[in] transaction_out_point Non-null.
 * @return                          The txid.
 */
BELLSKERNEL_API const belk_Txid* belk_transaction_out_point_get_txid(
    const belk_TransactionOutPoint* transaction_out_point) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Destroy the transaction out point.
 */
BELLSKERNEL_API void belk_transaction_out_point_destroy(belk_TransactionOutPoint* transaction_out_point);

///@}

/** @name Txid
 * Functions for working with txids.
 */
///@{

/**
 * @brief Copy a txid.
 *
 * @param[in] txid Non-null.
 * @return         The copied txid.
 */
BELLSKERNEL_API belk_Txid* BELLSKERNEL_WARN_UNUSED_RESULT belk_txid_copy(
    const belk_Txid* txid) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Check if two txids are equal.
 *
 * @param[in] txid1 Non-null.
 * @param[in] txid2 Non-null.
 * @return          0 if the txid is not equal.
 */
BELLSKERNEL_API int belk_txid_equals(
    const belk_Txid* txid1, const belk_Txid* txid2) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Serializes the txid to bytes.
 *
 * @param[in] txid    Non-null.
 * @param[out] output The serialized txid.
 */
BELLSKERNEL_API void belk_txid_to_bytes(
    const belk_Txid* txid, unsigned char output[32]) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the txid.
 */
BELLSKERNEL_API void belk_txid_destroy(belk_Txid* txid);

///@}

/** @name Coin
 * Functions for working with coins.
 */
///@{

/**
 * @brief Copy a coin.
 *
 * @param[in] coin Non-null.
 * @return         The copied coin.
 */
BELLSKERNEL_API belk_Coin* BELLSKERNEL_WARN_UNUSED_RESULT belk_coin_copy(
    const belk_Coin* coin) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Returns the block height where the transaction that
 * created this coin was included in.
 *
 * @param[in] coin Non-null.
 * @return         The block height of the coin.
 */
BELLSKERNEL_API uint32_t belk_coin_confirmation_height(
    const belk_Coin* coin) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Returns whether the containing transaction was a coinbase.
 *
 * @param[in] coin Non-null.
 * @return         1 if the coin is a coinbase coin, 0 otherwise.
 */
BELLSKERNEL_API int belk_coin_is_coinbase(
    const belk_Coin* coin) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Return the transaction output of a coin. The returned pointer is
 * unowned and only valid for the lifetime of the coin.
 *
 * @param[in] coin Non-null.
 * @return         A transaction output pointer.
 */
BELLSKERNEL_API const belk_TransactionOutput* belk_coin_get_output(
    const belk_Coin* coin) BELLSKERNEL_ARG_NONNULL(1);

/**
 * Destroy the coin.
 */
BELLSKERNEL_API void belk_coin_destroy(belk_Coin* coin);

///@}

/** @name BlockHash
 * Functions for working with block hashes.
 */
///@{

/**
 * @brief Create a block hash from its raw data.
 */
BELLSKERNEL_API belk_BlockHash* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_hash_create(
    const unsigned char block_hash[32]) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Check if two block hashes are equal.
 *
 * @param[in] hash1 Non-null.
 * @param[in] hash2 Non-null.
 * @return          0 if the block hashes are not equal.
 */
BELLSKERNEL_API int belk_block_hash_equals(
    const belk_BlockHash* hash1, const belk_BlockHash* hash2) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Copy a block hash.
 *
 * @param[in] block_hash Non-null.
 * @return               The copied block hash.
 */
BELLSKERNEL_API belk_BlockHash* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_hash_copy(
    const belk_BlockHash* block_hash) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Serializes the block hash to bytes.
 *
 * @param[in] block_hash     Non-null.
 * @param[in] output         The serialized block hash.
 */
BELLSKERNEL_API void belk_block_hash_to_bytes(
    const belk_BlockHash* block_hash, unsigned char output[32]) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the block hash.
 */
BELLSKERNEL_API void belk_block_hash_destroy(belk_BlockHash* block_hash);

///@}

/**
 * @name Block Header
 * Functions for working with block headers.
 */
///@{

/**
 * @brief Create a belk_BlockHeader from serialized data.
 *
 * The data is the 80 bytes of a header. The header of a merge-mined block
 * (its version has the bit 0x100) may be given with its auxpow, which follows
 * the 80 bytes as in a block and in the `headers` message of the P2P network.
 * Given as 80 bytes only, such a header holds no auxpow.
 *
 * @param[in] raw_block_header      Non-null, serialized header data
 * @param[in] raw_block_header_len  Length of the data: 80, or more for a header with its auxpow
 * @return                          belk_BlockHeader, or null on error: fewer than 80 bytes, an
 *                                  auxpow that cannot be decoded, or bytes after the header.
 */
BELLSKERNEL_API belk_BlockHeader* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_header_create(
    const void* raw_block_header, size_t raw_block_header_len) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Copy a belk_BlockHeader.
 *
 * @param[in] header    Non-null belk_BlockHeader.
 * @return              Copied belk_BlockHeader.
 */
BELLSKERNEL_API belk_BlockHeader* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_header_copy(
    const belk_BlockHeader* header) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the belk_BlockHash.
 *
 * @param[in] header    Non-null header
 * @return              belk_BlockHash.
 */
BELLSKERNEL_API belk_BlockHash* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_header_get_hash(
    const belk_BlockHeader* header) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the previous belk_BlockHash from belk_BlockHeader. The returned hash
 * is unowned and only valid for the lifetime of the belk_BlockHeader.
 *
 * @param[in] header    Non-null belk_BlockHeader
 * @return              Previous belk_BlockHash
 */
BELLSKERNEL_API const belk_BlockHash* belk_block_header_get_prev_hash(
    const belk_BlockHeader* header) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the timestamp from belk_BlockHeader.
 *
 * @param[in] header    Non-null belk_BlockHeader
 * @return              Block timestamp (Unix epoch seconds)
 */
BELLSKERNEL_API uint32_t belk_block_header_get_timestamp(
    const belk_BlockHeader* header) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the nBits difficulty target from belk_BlockHeader.
 *
 * @param[in] header    Non-null belk_BlockHeader
 * @return              Difficulty target (compact format)
 */
BELLSKERNEL_API uint32_t belk_block_header_get_bits(
    const belk_BlockHeader* header) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the version from belk_BlockHeader.
 *
 * @param[in] header    Non-null belk_BlockHeader
 * @return              Block version
 */
BELLSKERNEL_API int32_t belk_block_header_get_version(
    const belk_BlockHeader* header) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the nonce from belk_BlockHeader.
 *
 * @param[in] header    Non-null belk_BlockHeader
 * @return              Nonce
 */
BELLSKERNEL_API uint32_t belk_block_header_get_nonce(
    const belk_BlockHeader* header) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Serializes the 80 bytes of the belk_BlockHeader, which the block
 * hash covers. An auxpow of the header is not part of them; see
 * belk_block_header_to_bytes_with_auxpow.
 *
 * @param[in] header    Non-null.
 * @param[out] output   The serialized block header (80 bytes).
 * @return              0 on success.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_block_header_to_bytes(
    const belk_BlockHeader* header, unsigned char output[80]) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Whether the belk_BlockHeader holds an auxpow.
 *
 * The header of a merge-mined block has the bit 0x100 in its version. It
 * holds its auxpow when it was created from data with the auxpow, taken from
 * a block, or read with belk_block_header_read.
 *
 * @param[in] header    Non-null.
 * @return              1 if the header holds an auxpow, 0 otherwise.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_block_header_has_auxpow(
    const belk_BlockHeader* header) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Get the header of the parent block from the auxpow of the
 * belk_BlockHeader. The proof of work of a merge-mined block is done on this
 * header of another chain.
 *
 * @param[in] header    Non-null.
 * @return              The header of the parent block, or null if the header holds no auxpow.
 */
BELLSKERNEL_API belk_BlockHeader* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_header_get_auxpow_parent_header(
    const belk_BlockHeader* header) BELLSKERNEL_ARG_NONNULL(1);

/**
 * @brief Serializes the belk_BlockHeader with its auxpow through the passed
 * in callback to bytes: the 80 bytes of the header, followed by the auxpow
 * if the header is that of a merge-mined block. This is the serialization of
 * a header in the `headers` message of the P2P network without the count of
 * transactions that follows each header there.
 *
 * @param[in] header    Non-null.
 * @param[in] writer    Non-null, callback to a write bytes function.
 * @param[in] user_data Holds a user-defined opaque structure that will be
 *                      passed back through the writer callback.
 * @return              0 on success. An error if the header is that of a
 *                      merge-mined block and holds no auxpow.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_block_header_to_bytes_with_auxpow(
    const belk_BlockHeader* header,
    belk_WriteBytes writer,
    void* user_data) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * @brief Reads the belk_BlockHeader of the block tree entry with its auxpow.
 *
 * The auxpow of a merge-mined block is stored with the block only. For the
 * header of such a block this reads from the block file and fails if the
 * data of the block is not there: the block was not received yet (only its
 * header was processed) or was pruned.
 *
 * @param[in] chainstate_manager Non-null.
 * @param[in] block_tree_entry   Non-null.
 * @return                       The header with its auxpow if it has one, or null on error.
 */
BELLSKERNEL_API belk_BlockHeader* BELLSKERNEL_WARN_UNUSED_RESULT belk_block_header_read(
    const belk_ChainstateManager* chainstate_manager,
    const belk_BlockTreeEntry* block_tree_entry) BELLSKERNEL_ARG_NONNULL(1, 2);

/**
 * Destroy the belk_BlockHeader.
 */
BELLSKERNEL_API void belk_block_header_destroy(belk_BlockHeader* header);

///@}

/** @name Testing
 * Functions intended for testing purposes only.
 */
///@{

/**
 * @brief Override the current time with a fixed timestamp for testing.
 *
 * Affects all kernel time reads globally. The caller is responsible
 * for gating usage (e.g. restricting to regtest) if desired.
 *
 * The upper bound (4294967295) matches the maximum value of a block header
 * timestamp.
 *
 * @param[in] timestamp Unix epoch seconds, or 0 to restore the system clock.
 * @return              0 on success, non-zero if timestamp is outside the
 *                      valid [0, 4294967295] range.
 */
BELLSKERNEL_API int BELLSKERNEL_WARN_UNUSED_RESULT belk_set_mock_time(int64_t timestamp);

///@}

#ifdef __cplusplus
} // extern "C"
#endif // __cplusplus

#endif // BELLS_KERNEL_BELLSKERNEL_H
