// Copyright (c) 2014-2020 Daniel Kraft
// Copyright (c) 2026 The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <auxpow.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <pow.h>
#include <primitives/block.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <ios>
#include <memory>
#include <string>
#include <vector>

/* No space between BOOST_AUTO_TEST_SUITE and '(', so that extraction of
   the test-suite name works with grep as done in the Makefile.  */
BOOST_AUTO_TEST_SUITE(auxpow_tests)

using valtype = std::vector<unsigned char>;

/* ************************************************************************** */

/**
 * Tamper with a uint256 (modify it).
 * @param num The number to modify.
 */
static void
tamperWith (uint256& num)
{
  arith_uint256 modifiable = UintToArith256 (num);
  modifiable += 1;
  num = ArithToUint256 (modifiable);
}

/**
 * Helper class that is friend to CAuxPow and makes the internals accessible
 * to the test code.
 */
class CAuxPowForTest : public CAuxPow
{

public:

  explicit inline CAuxPowForTest (CTransactionRef txIn)
    : CAuxPow (std::move (txIn))
  {}

  using CAuxPow::coinbaseTx;
  using CAuxPow::vMerkleBranch;
  using CAuxPow::vChainMerkleBranch;
  using CAuxPow::nChainIndex;
  using CAuxPow::parentBlock;

  using CAuxPow::CheckMerkleBranch;

};

/**
 * Utility class to construct auxpow's and manipulate them.  This is used
 * to simulate various scenarios.
 */
class CAuxpowBuilder
{
public:

  /** The parent block (with coinbase, not just header).  */
  CBlock parentBlock;

  /** The auxpow's merkle branch (connecting it to the coinbase).  */
  std::vector<uint256> auxpowChainMerkleBranch;
  /** The auxpow's merkle tree index.  */
  int auxpowChainIndex{-1};

  /**
   * Initialise everything.
   * @param baseVersion The parent block's base version to use.
   * @param chainId The parent block's chain ID to use.
   */
  CAuxpowBuilder (int baseVersion, int chainId);

  /**
   * Set the coinbase's script.
   * @param scr Set it to this script.
   */
  void setCoinbase (const CScript& scr);

  /**
   * Build the auxpow merkle branch.  The member variables will be
   * set accordingly.  This has to be done before constructing the coinbase
   * itself (which must contain the root merkle hash).  When we have the
   * coinbase afterwards, the member variables can be used to initialise
   * the CAuxPow object from it.
   * @param hashAux The merge-mined chain's block hash.
   * @param h Height of the merkle tree to build.
   * @param index Index to use in the merkle tree.
   * @return The root hash, with reversed endian.
   */
  valtype buildAuxpowChain (const uint256& hashAux, unsigned h, int index);

  /**
   * Build the finished CAuxPow object.  We assume that the auxpowChain
   * member variables are already set.  We use the passed in transaction
   * as the base.  It should (probably) be the parent block's coinbase.
   * @param tx The base tx to use.
   * @return The constructed CAuxPow object.
   */
  CAuxPow get (CTransactionRef tx) const;

  /**
   * Build the finished CAuxPow object from the parent block's coinbase.
   * @return The constructed CAuxPow object.
   */
  inline CAuxPow
  get () const
  {
    assert (!parentBlock.vtx.empty ());
    return get (parentBlock.vtx[0]);
  }

  /**
   * Returns the finished CAuxPow object and returns it as std::unique_ptr.
   */
  inline std::unique_ptr<CAuxPow>
  getUnique () const
  {
    return std::unique_ptr<CAuxPow>(new CAuxPow (get ()));
  }

  /**
   * Build a data vector to be included in the coinbase.  It consists
   * of the aux hash, the merkle tree size and the nonce.  Optionally,
   * the header can be added as well.
   * @param header Add the header?
   * @param auxRoot The aux merkle root hash.
   * @param h Height of the merkle tree.
   * @param nonce The nonce value to use.
   * @return The constructed data.
   */
  static valtype buildCoinbaseData (bool header, const valtype& auxRoot,
                                    unsigned h, int nonce);

};

CAuxpowBuilder::CAuxpowBuilder (int baseVersion, int chainId)
{
  parentBlock.SetBaseVersion(baseVersion, chainId);
}

void
CAuxpowBuilder::setCoinbase (const CScript& scr)
{
  CMutableTransaction mtx;
  mtx.vin.resize (1);
  mtx.vin[0].prevout.SetNull ();
  mtx.vin[0].scriptSig = scr;

  parentBlock.vtx.clear ();
  parentBlock.vtx.push_back (MakeTransactionRef (std::move (mtx)));
  parentBlock.hashMerkleRoot = BlockMerkleRoot (parentBlock);
}

valtype
CAuxpowBuilder::buildAuxpowChain (const uint256& hashAux, unsigned h, int index)
{
  auxpowChainIndex = index;

  /* Just use "something" for the branch.  Doesn't really matter.  */
  auxpowChainMerkleBranch.clear ();
  for (unsigned i = 0; i < h; ++i)
    auxpowChainMerkleBranch.push_back (ArithToUint256 (arith_uint256 (i)));

  const uint256 hash
    = CAuxPowForTest::CheckMerkleBranch (hashAux, auxpowChainMerkleBranch,
                                         index);

  valtype res = ToByteVector (hash);
  std::reverse (res.begin (), res.end ());

  return res;
}

CAuxPow
CAuxpowBuilder::get (const CTransactionRef tx) const
{

  CAuxPowForTest res(tx);
  res.vMerkleBranch = TransactionMerklePath (parentBlock, 0);

  res.vChainMerkleBranch = auxpowChainMerkleBranch;
  res.nChainIndex = auxpowChainIndex;
  res.parentBlock = parentBlock;

  return res;
}

valtype
CAuxpowBuilder::buildCoinbaseData (bool header, const valtype& auxRoot,
                                   unsigned h, int nonce)
{
  valtype res;

  if (header)
    res.insert (res.end (),
                pchMergedMiningHeader,
                pchMergedMiningHeader + sizeof (pchMergedMiningHeader));
  res.insert (res.end (), auxRoot.begin (), auxRoot.end ());

  int size = (1 << h);
  for (int i = 0; i < 4; ++i)
    {
      res.insert (res.end (), size & 0xFF);
      size >>= 8;
    }
  for (int i = 0; i < 4; ++i)
    {
      res.insert (res.end (), nonce & 0xFF);
      nonce >>= 8;
    }

  return res;
}

/* ************************************************************************** */

BOOST_FIXTURE_TEST_CASE (check_auxpow, BasicTestingSetup)
{
  const Consensus::Params& params = Params ().GetConsensus ();
  CAuxpowBuilder builder(5, 42);
  CAuxPow auxpow;

  const uint256 hashAux = ArithToUint256 (arith_uint256(12345));
  const int32_t ourChainId = params.nAuxpowChainId;
  const unsigned height = 30;
  const int nonce = 7;
  int index;

  valtype auxRoot, data;
  CScript scr;

  /* Build a correct auxpow.  The height is the maximally allowed one.  */
  index = CAuxPow::getExpectedIndex (nonce, ourChainId, height);
  auxRoot = builder.buildAuxpowChain (hashAux, height, index);
  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce);
  scr = (CScript () << 2809 << 2013);
  scr = (scr << OP_2 << data);
  builder.setCoinbase (scr);
  BOOST_CHECK (builder.get ().check (hashAux, ourChainId, params));

  /* An auxpow without any inputs in the parent coinbase tx should be
     handled gracefully (and be considered invalid).  */
  CMutableTransaction mtx(*builder.parentBlock.vtx[0]);
  mtx.vin.clear ();
  builder.parentBlock.vtx.clear ();
  builder.parentBlock.vtx.push_back (MakeTransactionRef (std::move (mtx)));
  builder.parentBlock.hashMerkleRoot = BlockMerkleRoot (builder.parentBlock);
  BOOST_CHECK (!builder.get ().check (hashAux, ourChainId, params));

  /* Check that the auxpow is invalid if we change either the aux block's
     hash or the chain ID.  */
  uint256 modifiedAux(hashAux);
  tamperWith (modifiedAux);
  BOOST_CHECK (!builder.get ().check (modifiedAux, ourChainId, params));
  BOOST_CHECK (!builder.get ().check (hashAux, ourChainId + 1, params));

  /* Non-coinbase parent tx should fail.  Note that we can't just copy
     the coinbase literally, as we have to get a tx with different hash.  */
  const CTransactionRef oldCoinbase = builder.parentBlock.vtx[0];
  builder.setCoinbase (scr << 5);
  builder.parentBlock.vtx.push_back (oldCoinbase);
  builder.parentBlock.hashMerkleRoot = BlockMerkleRoot (builder.parentBlock);
  auxpow = builder.get (builder.parentBlock.vtx[0]);
  BOOST_CHECK (auxpow.check (hashAux, ourChainId, params));
  auxpow = builder.get (builder.parentBlock.vtx[1]);
  BOOST_CHECK (!auxpow.check (hashAux, ourChainId, params));

  /* The parent chain can't have the same chain ID if its using auxpow.  */
  CAuxpowBuilder builder2(builder);
  builder2.parentBlock.SetChainId (100);
  builder2.parentBlock.SetAuxpowVersion (true);
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));
  builder2.parentBlock.SetChainId (ourChainId);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));
  // without auxpow parent have whatever it wants in those chain id bits
  builder2.parentBlock.SetAuxpowVersion (false);
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));

  /* Disallow too long merkle branches.  */
  builder2 = builder;
  index = CAuxPow::getExpectedIndex (nonce, ourChainId, height + 1);
  auxRoot = builder2.buildAuxpowChain (hashAux, height + 1, index);
  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height + 1, nonce);
  scr = (CScript () << 2809 << 2013);
  scr = (scr << OP_2 << data);
  builder2.setCoinbase (scr);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  /* Verify that we compare correctly to the parent block's merkle root.  */
  builder2 = builder;
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));
  tamperWith (builder2.parentBlock.hashMerkleRoot);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  /* Build a non-header legacy version and check that it should be rejected, no backwards compat auxpow unlike NMC,
  because bridge smart contracts validates auxpow and doesn't have compat fallback, so Bellscoin consensus needs to enforce.  */
  builder2 = builder;
  index = CAuxPow::getExpectedIndex (nonce, ourChainId, height);
  auxRoot = builder2.buildAuxpowChain (hashAux, height, index);
  data = CAuxpowBuilder::buildCoinbaseData (false, auxRoot, height, nonce);
  scr = (CScript () << 2809 << 2013);
  scr = (scr << OP_2 << data);
  builder2.setCoinbase (scr);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  /* However, various attempts at smuggling two roots in should be detected.  */

  const valtype wrongAuxRoot
    = builder2.buildAuxpowChain (modifiedAux, height, index);
  valtype data2
    = CAuxpowBuilder::buildCoinbaseData (false, wrongAuxRoot, height, nonce);
  builder2.setCoinbase (CScript () << data << data2);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));
  builder2.setCoinbase (CScript () << data2 << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  data2 = CAuxpowBuilder::buildCoinbaseData (true, wrongAuxRoot, height, nonce);
  builder2.setCoinbase (CScript () << data << data2);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));
  builder2.setCoinbase (CScript () << data2 << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce);
  builder2.setCoinbase (CScript () << data << data2);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));
  builder2.setCoinbase (CScript () << data2 << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  data2 = CAuxpowBuilder::buildCoinbaseData (false, wrongAuxRoot,
                                             height, nonce);
  builder2.setCoinbase (CScript () << data << data2);
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));
  builder2.setCoinbase (CScript () << data2 << data);
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));

  /* Verify that the appended nonce/size values are checked correctly.  */

  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce);
  builder2.setCoinbase (CScript () << data);
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));

  data.pop_back ();
  builder2.setCoinbase (CScript () << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height - 1, nonce);
  builder2.setCoinbase (CScript () << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce + 3);
  builder2.setCoinbase (CScript () << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  /* Put the aux hash in an invalid merkle tree position.  */

  auxRoot = builder.buildAuxpowChain (hashAux, height, index + 1);
  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce);
  builder2.setCoinbase (CScript () << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  auxRoot = builder.buildAuxpowChain (hashAux, height, index);
  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce);
  builder2.setCoinbase (CScript () << data);
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));
}

/* ************************************************************************** */

namespace {
/** A block header with a valid auxpow whose parent coinbase has a witness of the given size. */
CBlockHeader HeaderWithAuxpow(size_t witness_size)
{
    CBlockHeader header;
    header.SetBaseVersion(4, CPureBlockHeader::CHAINID);
    header.nBits = 0x200f0f0f;
    header.SetAuxpowVersion(true);

    const unsigned height{2};
    const int nonce{7};
    CAuxpowBuilder builder(5, 42);
    const int index{CAuxPow::getExpectedIndex(nonce, CPureBlockHeader::CHAINID, height)};
    const valtype root{builder.buildAuxpowChain(header.GetHash(), height, index)};
    builder.setCoinbase(CScript() << CAuxpowBuilder::buildCoinbaseData(true, root, height, nonce));
    if (witness_size > 0) {
        // A witness does not change the txid, so the merkle root stays valid.
        CMutableTransaction coinbase{*builder.parentBlock.vtx[0]};
        coinbase.vin[0].scriptWitness.stack.emplace_back(witness_size, 0x42);
        builder.parentBlock.vtx[0] = MakeTransactionRef(std::move(coinbase));
    }
    header.SetAuxpow(builder.getUnique());
    return header;
}
} // namespace

BOOST_FIXTURE_TEST_CASE(header_without_auxpow_serialization, BasicTestingSetup)
{
    CBlockHeader header;
    header.SetBaseVersion(4, CPureBlockHeader::CHAINID);
    header.nBits = 0x200f0f0f;
    BOOST_CHECK(!header.IsAuxpow());
    BOOST_CHECK(!header.auxpow);

    DataStream stream;
    stream << header;
    BOOST_CHECK_EQUAL(stream.size(), 80U);
    BOOST_CHECK_EQUAL(GetSerializeSize(TX_WITH_WITNESS(header)), 80U);
    BOOST_CHECK_EQUAL(GetSerializeSize(TX_NO_WITNESS(header)), 80U);

    // Reading a header without the auxpow flag removes an auxpow.
    CBlockHeader read{HeaderWithAuxpow(0)};
    BOOST_CHECK(read.auxpow);
    stream >> read;
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(!read.auxpow);
    BOOST_CHECK(read.GetHash() == header.GetHash());
}

BOOST_FIXTURE_TEST_CASE(header_with_auxpow_serialization, BasicTestingSetup)
{
    const Consensus::Params& params{Params().GetConsensus()};
    const CBlockHeader header{HeaderWithAuxpow(0)};
    BOOST_CHECK(header.IsAuxpow());
    BOOST_CHECK(header.auxpow->check(header.GetHash(), header.GetChainId(), params));
    BOOST_CHECK(!header.auxpow->hasParentBlockCoinbaseWitness());

    // The 80 header bytes, then the auxpow.
    DataStream stream;
    stream << header;
    BOOST_CHECK_EQUAL(stream.size(), 80 + GetSerializeSize(TX_WITH_WITNESS(*header.auxpow)));
    // Without a witness the three ways to serialize agree.
    BOOST_CHECK_EQUAL(GetSerializeSize(TX_WITH_WITNESS(header)), stream.size());
    BOOST_CHECK_EQUAL(GetSerializeSize(TX_NO_WITNESS(header)), stream.size());

    // The hash covers only the 80 header bytes.
    BOOST_CHECK(header.GetHash() == static_cast<const CPureBlockHeader&>(header).GetHash());

    CBlockHeader read;
    stream >> read;
    BOOST_CHECK(stream.empty());
    BOOST_REQUIRE(read.auxpow);
    BOOST_CHECK(read.GetHash() == header.GetHash());
    BOOST_CHECK(read.auxpow->check(read.GetHash(), read.GetChainId(), params));
    BOOST_CHECK(read.auxpow->getParentBlockHash() == header.auxpow->getParentBlockHash());

    // A copy shares the auxpow.
    // NOLINTNEXTLINE(performance-unnecessary-copy-initialization)
    const CBlockHeader copy{header};
    BOOST_CHECK(copy.auxpow == header.auxpow);
}

BOOST_FIXTURE_TEST_CASE(auxpow_wire_format, BasicTestingSetup)
{
    // A fixed auxpow, byte for byte: the parent coinbase transaction, a zero
    // block hash, an empty merkle branch, index 0, a chain merkle branch of
    // one hash, chain index 1, and the 80 bytes of the parent header.
    const std::string coinbase{"01000000" "01" "0000000000000000000000000000000000000000000000000000000000000000" "ffffffff" "02" "5152" "ffffffff" "00" "00000000"};
    const std::string parent{"01000000" + std::string(64, '0') + std::string(64, '1') + "02000000" "03000000" "04000000"};
    const std::string auxpow_hex{coinbase + std::string(64, '0') + "00" "00000000" "01" + std::string(64, 'a') + "01000000" + parent};
    const std::string header_hex{"04011000" + std::string(64, '0') + std::string(64, '0') + "00000000" "0f0f0f20" "00000000"};

    DataStream stream{ParseHex(header_hex + auxpow_hex)};
    CBlockHeader header;
    stream >> header;
    BOOST_CHECK(stream.empty());
    BOOST_CHECK_EQUAL(header.nVersion, 0x00100104);
    BOOST_REQUIRE(header.auxpow);

    DataStream written;
    written << header;
    BOOST_CHECK_EQUAL(HexStr(written), header_hex + auxpow_hex);

    // Truncated data does not parse.
    auto truncated{ParseHex(header_hex + auxpow_hex)};
    truncated.pop_back();
    DataStream short_stream{truncated};
    CBlockHeader short_header;
    BOOST_CHECK_THROW(short_stream >> short_header, std::ios_base::failure);
}

BOOST_FIXTURE_TEST_CASE(parent_coinbase_witness_serialization, BasicTestingSetup)
{
    const Consensus::Params& params{Params().GetConsensus()};
    const size_t witness_size{100};
    const CBlockHeader plain{HeaderWithAuxpow(0)};
    const CBlockHeader header{HeaderWithAuxpow(witness_size)};
    BOOST_CHECK(header.auxpow->hasParentBlockCoinbaseWitness());
    // The witness is not part of what the auxpow commits to.
    BOOST_CHECK(header.GetHash() == plain.GetHash());
    BOOST_CHECK(header.auxpow->check(header.GetHash(), header.GetChainId(), params));

    // Marker and flag (2), number of stack items (1), length of the item (1) and the item.
    const size_t witness_bytes{2 + 1 + 1 + witness_size};
    const uint64_t stripped{GetSerializeSize(TX_NO_WITNESS(plain))};
    BOOST_CHECK_EQUAL(GetSerializeSize(TX_NO_WITNESS(header)), stripped);
    BOOST_CHECK_EQUAL(GetSerializeSize(TX_WITH_WITNESS(header)), stripped + witness_bytes);

    // A stream that does not say how to serialize transactions keeps the witness.
    DataStream stream;
    stream << header;
    BOOST_CHECK_EQUAL(stream.size(), stripped + witness_bytes);
    CBlockHeader read;
    stream >> read;
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(read.auxpow->hasParentBlockCoinbaseWitness());

    // Written without witness, it is read back without witness, and stays valid.
    stream << TX_NO_WITNESS(header);
    BOOST_CHECK_EQUAL(stream.size(), stripped);
    CBlockHeader read_stripped;
    stream >> TX_NO_WITNESS(read_stripped);
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(!read_stripped.auxpow->hasParentBlockCoinbaseWitness());
    BOOST_CHECK(read_stripped.auxpow->check(read_stripped.GetHash(), read_stripped.GetChainId(), params));

    // Block weight, as in Bells 3.x: the auxpow counts four times, except the
    // witness of the parent coinbase, which counts once.
    CBlock block{header};
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vout.resize(1);
    block.vtx.push_back(MakeTransactionRef(std::move(tx)));
    CBlock plain_block{plain};
    plain_block.vtx = block.vtx;
    BOOST_CHECK_EQUAL(GetSerializeSize(TX_NO_WITNESS(block)), GetSerializeSize(TX_NO_WITNESS(plain_block)));
    BOOST_CHECK_EQUAL(GetBlockWeight(block), GetBlockWeight(plain_block) + static_cast<int64_t>(witness_bytes));
    BOOST_CHECK_EQUAL(GetBlockWeight(plain_block), static_cast<int64_t>(GetSerializeSize(TX_NO_WITNESS(plain_block)) * WITNESS_SCALE_FACTOR));

    // A block is read back whole.
    stream << TX_WITH_WITNESS(block);
    CBlock read_block;
    stream >> TX_WITH_WITNESS(read_block);
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(read_block.auxpow->hasParentBlockCoinbaseWitness());
    BOOST_CHECK_EQUAL(read_block.vtx.size(), 1U);
    BOOST_CHECK(read_block.GetHash() == block.GetHash());
}

BOOST_FIXTURE_TEST_CASE(init_auxpow, BasicTestingSetup)
{
    const Consensus::Params& params{Params().GetConsensus()};
    CBlockHeader header;
    header.SetBaseVersion(4, CPureBlockHeader::CHAINID);
    BOOST_CHECK_EQUAL(header.nVersion, 0x00100004);

    CPureBlockHeader& parent{CAuxPow::initAuxPow(header)};
    BOOST_CHECK(header.IsAuxpow());
    BOOST_CHECK_EQUAL(header.nVersion, 0x00100104);
    BOOST_REQUIRE(header.auxpow);
    BOOST_CHECK_EQUAL(parent.nVersion, 1);
    // The reference is to the parent header inside the auxpow.
    parent.nNonce = 12345;
    BOOST_CHECK(header.auxpow->getParentBlockHash() == parent.GetPoWHash());

    // As in Bells 3.x, the minimal auxpow has no merged mining header in its
    // coinbase, and Bells requires that header. It does not pass the check.
    BOOST_CHECK(!header.auxpow->check(header.GetHash(), header.GetChainId(), params));

    header.SetAuxpow(nullptr);
    BOOST_CHECK(!header.IsAuxpow());
    BOOST_CHECK(!header.auxpow);
    BOOST_CHECK_EQUAL(header.nVersion, 0x00100004);
}

BOOST_AUTO_TEST_CASE(expected_index)
{
    // Values of the formula, computed separately.
    BOOST_CHECK_EQUAL(CAuxPow::getExpectedIndex(0, 16, 0), 0);
    BOOST_CHECK_EQUAL(CAuxPow::getExpectedIndex(7, 16, 3), 5);
    BOOST_CHECK_EQUAL(CAuxPow::getExpectedIndex(0, 16, 30), 809565518);
    BOOST_CHECK_EQUAL(CAuxPow::getExpectedIndex(0xffffffff, 16, 30), 765354725);
    BOOST_CHECK_EQUAL(CAuxPow::getExpectedIndex(0x075bcd15, 16, 16), 48363);
    BOOST_CHECK_EQUAL(CAuxPow::getExpectedIndex(0x075bcd15, 1, 16), 9352);
    BOOST_CHECK_EQUAL(CAuxPow::getExpectedIndex(1, 16, 1), 1);
    BOOST_CHECK_EQUAL(CAuxPow::getExpectedIndex(2, 16, 1), 0);
}

/* ************************************************************************** */

namespace {
/** Search for a nonce with which the scrypt hash of the header meets nBits (ok), or does not (!ok). */
void MineHeader(CPureBlockHeader& header, bool ok, uint32_t nBits, const Consensus::Params& params)
{
    header.nNonce = 0;
    while (CheckProofOfWork(header.GetPoWHash(), nBits, params) != ok) ++header.nNonce;
}
} // namespace

// The checks of CheckProofOfWork(const CBlockHeader&), as in the test
// auxpow_pow of Bells 3.x.
BOOST_FIXTURE_TEST_CASE(auxpow_pow, RegTestingSetup)
{
    const Consensus::Params& params{Params().GetConsensus()};

    const arith_uint256 target{~arith_uint256{0} >> 6};
    CBlockHeader block;
    block.nBits = target.GetCompact();

    // Block versions

    block.nVersion = 1;
    MineHeader(block, true, block.nBits, params);
    BOOST_CHECK(CheckProofOfWork(block, params));

    block.nVersion = 3;
    MineHeader(block, true, block.nBits, params);
    BOOST_CHECK(CheckProofOfWork(block, params));

    block.SetBaseVersion(2, params.nAuxpowChainId);
    MineHeader(block, true, block.nBits, params);
    BOOST_CHECK(CheckProofOfWork(block, params));

    // Another chain ID, without the auxpow flag: not read as a chain ID
    block.SetChainId(params.nAuxpowChainId + 1);
    MineHeader(block, true, block.nBits, params);
    BOOST_CHECK(CheckProofOfWork(block, params));

    // Another chain ID, with the auxpow flag
    block.SetAuxpowVersion(true);
    MineHeader(block, true, block.nBits, params);
    BOOST_CHECK(!CheckProofOfWork(block, params));
    // No auxpow can make a header with another chain ID valid.
    BOOST_CHECK(CheckHeaderProofOfWork(block, params) == ProofOfWorkResult::INVALID_HEADER);

    // The auxpow flag without an auxpow

    block.SetChainId(params.nAuxpowChainId);
    block.SetAuxpowVersion(true);
    MineHeader(block, true, block.nBits, params);
    BOOST_CHECK(!CheckProofOfWork(block, params));
    // The header can be valid with an auxpow.
    BOOST_CHECK(CheckHeaderProofOfWork(block, params) == ProofOfWorkResult::INVALID_AUXPOW);
    block.SetAuxpowVersion(false);
    MineHeader(block, true, block.nBits, params);
    BOOST_CHECK(CheckProofOfWork(block, params));
    MineHeader(block, false, block.nBits, params);
    BOOST_CHECK(!CheckProofOfWork(block, params));
    BOOST_CHECK(CheckHeaderProofOfWork(block, params) == ProofOfWorkResult::INVALID_HEADER);

    // With an auxpow

    CAuxpowBuilder builder(5, 42);
    const int32_t our_chain_id{params.nAuxpowChainId};
    const unsigned height{3};
    const int nonce{7};
    const int index{CAuxPow::getExpectedIndex(nonce, our_chain_id, height)};
    valtype auxRoot, data;

    // The proof of work is that of the parent block. The block's own hash
    // does not need to meet the target.
    block.SetAuxpowVersion(true);
    MineHeader(block, false, block.nBits, params);
    auxRoot = builder.buildAuxpowChain(block.GetHash(), height, index);
    data = CAuxpowBuilder::buildCoinbaseData(true, auxRoot, height, nonce);
    builder.setCoinbase(CScript() << data);
    MineHeader(builder.parentBlock, false, block.nBits, params);
    block.SetAuxpow(builder.getUnique());
    BOOST_CHECK(!CheckProofOfWork(block, params));
    // The same header is valid with the auxpow built below.
    BOOST_CHECK(CheckHeaderProofOfWork(block, params) == ProofOfWorkResult::INVALID_AUXPOW);
    MineHeader(builder.parentBlock, true, block.nBits, params);
    block.SetAuxpow(builder.getUnique());
    BOOST_CHECK(CheckProofOfWork(block, params));
    BOOST_CHECK(CheckHeaderProofOfWork(block, params) == ProofOfWorkResult::VALID);

    // An auxpow on a block without the auxpow flag. SetAuxpow also sets the
    // flag, so the auxpow is built for the hash without it.
    block.SetAuxpowVersion(false);
    const uint256 hashAux{block.GetHash()};
    auxRoot = builder.buildAuxpowChain(hashAux, height, index);
    data = CAuxpowBuilder::buildCoinbaseData(true, auxRoot, height, nonce);
    builder.setCoinbase(CScript() << data);
    MineHeader(builder.parentBlock, true, block.nBits, params);
    block.SetAuxpow(builder.getUnique());
    BOOST_CHECK(hashAux != block.GetHash());
    block.SetAuxpowVersion(false);
    BOOST_CHECK(hashAux == block.GetHash());
    BOOST_CHECK(!CheckProofOfWork(block, params));
    // Without the auxpow the header is judged by its own hash.
    BOOST_CHECK(CheckHeaderProofOfWork(block, params) == ProofOfWorkResult::INVALID_AUXPOW);

    // A change to the block invalidates the auxpow.
    block.SetAuxpowVersion(true);
    auxRoot = builder.buildAuxpowChain(block.GetHash(), height, index);
    data = CAuxpowBuilder::buildCoinbaseData(true, auxRoot, height, nonce);
    builder.setCoinbase(CScript() << data);
    MineHeader(builder.parentBlock, true, block.nBits, params);
    block.SetAuxpow(builder.getUnique());
    BOOST_CHECK(CheckProofOfWork(block, params));
    tamperWith(block.hashMerkleRoot);
    BOOST_CHECK(!CheckProofOfWork(block, params));
    // The auxpow is for another header; this one can have its own.
    BOOST_CHECK(CheckHeaderProofOfWork(block, params) == ProofOfWorkResult::INVALID_AUXPOW);

    // An auxpow for the wrong chain ID in the block's version
    block.SetChainId(params.nAuxpowChainId + 1);
    block.SetAuxpowVersion(true);
    auxRoot = builder.buildAuxpowChain(block.GetHash(), height, index);
    data = CAuxpowBuilder::buildCoinbaseData(true, auxRoot, height, nonce);
    builder.setCoinbase(CScript() << data);
    MineHeader(builder.parentBlock, true, block.nBits, params);
    block.SetAuxpow(builder.getUnique());
    BOOST_CHECK(!CheckProofOfWork(block, params));
    BOOST_CHECK(CheckHeaderProofOfWork(block, params) == ProofOfWorkResult::INVALID_HEADER);
}

// Headers whose auxpow the caller has checked and not kept, as the headers
// sync state returns them.
BOOST_FIXTURE_TEST_CASE(headers_with_checked_auxpow, RegTestingSetup)
{
    const Consensus::Params& params{Params().GetConsensus()};
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    const CBlockIndex* const tip{WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    const auto lookup{[&](const uint256& hash) { return WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(hash)); }};

    // A header for the next block. With auxpow the proof of work is that of
    // the parent block, valid or not; without, it is the header's own.
    uint32_t extra{0};
    const auto make_header{[&](bool with_auxpow, bool valid) {
        CBlockHeader header;
        header.SetBaseVersion(4, params.nAuxpowChainId);
        header.hashPrevBlock = tip->GetBlockHash();
        // Each header is another one.
        header.hashMerkleRoot = uint256{static_cast<uint8_t>(++extra)};
        header.nTime = tip->GetMedianTimePast() + 1;
        header.nBits = GetNextWorkRequired(tip, &header, params);
        if (!with_auxpow) {
            MineHeader(header, valid, header.nBits, params);
            return header;
        }
        header.SetAuxpowVersion(true);
        CAuxpowBuilder builder(5, 42);
        const unsigned height{3};
        const int nonce{7};
        const int index{CAuxPow::getExpectedIndex(nonce, params.nAuxpowChainId, height)};
        const valtype root{builder.buildAuxpowChain(header.GetHash(), height, index)};
        builder.setCoinbase(CScript() << CAuxpowBuilder::buildCoinbaseData(true, root, height, nonce));
        MineHeader(builder.parentBlock, valid, header.nBits, params);
        header.SetAuxpow(builder.getUnique());
        return header;
    }};
    // The header as the headers sync state returns it
    const auto without_auxpow{[](CBlockHeader header) {
        header.auxpow.reset();
        BOOST_REQUIRE(header.IsAuxpow());
        return header;
    }};

    // Without the auxpow the header does not pass the ordinary function,
    // although its auxpow is valid, and nothing is recorded for its hash.
    const CBlockHeader valid{make_header(/*with_auxpow=*/true, /*valid=*/true)};
    BOOST_REQUIRE(CheckProofOfWork(valid, params));
    const CBlockHeader valid_stripped{without_auxpow(valid)};
    BOOST_REQUIRE(valid_stripped.GetHash() == valid.GetHash());
    {
        BlockValidationState state;
        BOOST_CHECK(!chainman.ProcessNewBlockHeaders({{valid_stripped}}, /*min_pow_checked=*/true, state));
        BOOST_CHECK(state.GetResult() == BlockValidationResult::BLOCK_MUTATED);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "high-hash");
        BOOST_CHECK(lookup(valid.GetHash()) == nullptr);
    }
    // The function for checked headers accepts it.
    {
        BlockValidationState state;
        const CBlockIndex* accepted{nullptr};
        BOOST_CHECK(chainman.ProcessNewBlockHeadersAuxpowChecked({{valid_stripped}}, /*min_pow_checked=*/true, state, &accepted));
        BOOST_CHECK(state.IsValid());
        BOOST_REQUIRE(accepted != nullptr);
        BOOST_CHECK(accepted == lookup(valid.GetHash()));
        BOOST_CHECK(WITH_LOCK(cs_main, return accepted->IsValid(BLOCK_VALID_TREE)));
    }

    // That function leaves out nothing else. A header that comes with its
    // auxpow has it checked.
    const CBlockHeader bad_auxpow{make_header(/*with_auxpow=*/true, /*valid=*/false)};
    BOOST_REQUIRE(bad_auxpow.auxpow);
    {
        BlockValidationState state;
        BOOST_CHECK(!chainman.ProcessNewBlockHeadersAuxpowChecked({{bad_auxpow}}, /*min_pow_checked=*/true, state));
        BOOST_CHECK(state.GetResult() == BlockValidationResult::BLOCK_MUTATED);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "high-hash");
        BOOST_CHECK(lookup(bad_auxpow.GetHash()) == nullptr);
    }
    // A header without the auxpow version has its own proof of work checked.
    const CBlockHeader bad_plain{make_header(/*with_auxpow=*/false, /*valid=*/false)};
    BOOST_REQUIRE(!bad_plain.IsAuxpow());
    {
        BlockValidationState state;
        BOOST_CHECK(!chainman.ProcessNewBlockHeadersAuxpowChecked({{bad_plain}}, /*min_pow_checked=*/true, state));
        BOOST_CHECK(state.GetResult() == BlockValidationResult::BLOCK_INVALID_HEADER);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "high-hash");
        BOOST_CHECK(lookup(bad_plain.GetHash()) == nullptr);
    }
    // The other rules for headers apply: here a wrong difficulty.
    CBlockHeader wrong_bits{without_auxpow(make_header(/*with_auxpow=*/true, /*valid=*/true))};
    wrong_bits.nBits -= 1;
    {
        BlockValidationState state;
        BOOST_CHECK(!chainman.ProcessNewBlockHeadersAuxpowChecked({{wrong_bits}}, /*min_pow_checked=*/true, state));
        BOOST_CHECK(state.GetResult() == BlockValidationResult::BLOCK_INVALID_HEADER);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-diffbits");
        BOOST_CHECK(lookup(wrong_bits.GetHash()) == nullptr);
    }
    // A header without the auxpow version passes both functions.
    const CBlockHeader plain{make_header(/*with_auxpow=*/false, /*valid=*/true)};
    {
        BlockValidationState state;
        BOOST_CHECK(chainman.ProcessNewBlockHeadersAuxpowChecked({{plain}}, /*min_pow_checked=*/true, state));
        BOOST_CHECK(lookup(plain.GetHash()) != nullptr);
    }
}

BOOST_AUTO_TEST_SUITE_END()
