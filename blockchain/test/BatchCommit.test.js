// Runs on Hardhat's in-process EVM (a real chain, not a mock):
//   npx hardhat test
const { expect } = require("chai");
const { ethers } = require("hardhat");

const MODE_DIRECT = 1;
const MODE_BATCH_HASH = 2;
const MODE_BATCH_MERKLE = 3;
const HASH_A = "0x" + "11".repeat(32);
const HASH_B = "0x" + "22".repeat(32);
const ZERO_HASH = "0x" + "00".repeat(32);

describe("BatchCommit", function () {
  let contract, owner, aggregator, outsider;

  beforeEach(async function () {
    [owner, aggregator, outsider] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("BatchCommit");
    contract = await Factory.deploy();
    await contract.waitForDeployment();
    await (await contract.connect(owner).setAggregator(aggregator.address, true)).wait();
  });

  it("lets an authorized aggregator commit and stores hash, size and mode", async function () {
    await expect(contract.connect(aggregator).commitBatch(1, HASH_A, 20, MODE_BATCH_MERKLE))
      .to.emit(contract, "BatchCommitted");
    const b = await contract.getBatch(1);
    expect(b.commitHash).to.equal(HASH_A);
    expect(b.batchSize).to.equal(20n);
    expect(b.mode).to.equal(BigInt(MODE_BATCH_MERKLE));
    expect(b.aggregator).to.equal(aggregator.address);
    expect(await contract.totalBatches()).to.equal(1n);
  });

  it("rejects an unauthorized commit", async function () {
    await expect(contract.connect(outsider).commitBatch(1, HASH_A, 20, MODE_BATCH_MERKLE))
      .to.be.revertedWithCustomError(contract, "NotAggregator");
  });

  it("rejects commits after the aggregator is revoked", async function () {
    await (await contract.connect(owner).setAggregator(aggregator.address, false)).wait();
    await expect(contract.connect(aggregator).commitBatch(1, HASH_A, 20, MODE_BATCH_MERKLE))
      .to.be.revertedWithCustomError(contract, "NotAggregator");
  });

  it("only lets the owner manage aggregators", async function () {
    await expect(contract.connect(outsider).setAggregator(outsider.address, true))
      .to.be.revertedWithCustomError(contract, "NotOwner");
  });

  it("rejects overwriting an existing batch ID (duplicate ID)", async function () {
    await (await contract.connect(aggregator).commitBatch(7, HASH_A, 20, MODE_BATCH_MERKLE)).wait();
    await expect(contract.connect(aggregator).commitBatch(7, HASH_B, 20, MODE_BATCH_MERKLE))
      .to.be.revertedWithCustomError(contract, "BatchAlreadyCommitted");
    // identical re-submission is also a duplicate
    await expect(contract.connect(aggregator).commitBatch(7, HASH_A, 20, MODE_BATCH_MERKLE))
      .to.be.revertedWithCustomError(contract, "BatchAlreadyCommitted");
    expect((await contract.getBatch(7)).commitHash).to.equal(HASH_A);
    expect(await contract.totalBatches()).to.equal(1n);
  });

  it("rejects a zero commit hash", async function () {
    await expect(contract.connect(aggregator).commitBatch(1, ZERO_HASH, 20, MODE_BATCH_MERKLE))
      .to.be.revertedWithCustomError(contract, "ZeroCommitHash");
  });

  it("rejects a zero batch size", async function () {
    await expect(contract.connect(aggregator).commitBatch(1, HASH_A, 0, MODE_BATCH_MERKLE))
      .to.be.revertedWithCustomError(contract, "ZeroBatchSize");
  });

  it("rejects batch ID 0", async function () {
    await expect(contract.connect(aggregator).commitBatch(0, HASH_A, 1, MODE_DIRECT))
      .to.be.revertedWithCustomError(contract, "InvalidBatchId");
  });

  it("rejects invalid modes", async function () {
    for (const bad of [0, 4, 255]) {
      await expect(contract.connect(aggregator).commitBatch(1, HASH_A, 1, bad))
        .to.be.revertedWithCustomError(contract, "InvalidMode");
    }
  });

  it("rejects a direct-mode batch whose size is not 1", async function () {
    await expect(contract.connect(aggregator).commitBatch(1, HASH_A, 2, MODE_DIRECT))
      .to.be.revertedWithCustomError(contract, "InvalidBatchSize");
  });

  it("accepts all three valid modes", async function () {
    await (await contract.connect(aggregator).commitBatch(1, HASH_A, 1, MODE_DIRECT)).wait();
    await (await contract.connect(aggregator).commitBatch(2, HASH_A, 20, MODE_BATCH_HASH)).wait();
    await (await contract.connect(aggregator).commitBatch(3, HASH_B, 20, MODE_BATCH_MERKLE)).wait();
    expect(await contract.totalBatches()).to.equal(3n);
  });

  it("reports an empty slot for an uncommitted ID", async function () {
    const b = await contract.getBatch(99);
    expect(b.commitHash).to.equal(ZERO_HASH);
    expect(b.batchSize).to.equal(0n);
  });
});
