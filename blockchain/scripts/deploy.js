const hre = require("hardhat");

// Deploys BatchCommit and, if MCS_AGGREGATOR_ADDRESS is set, authorizes that
// address to commit. The deployer becomes the contract owner.
async function main() {
  const BatchCommit = await hre.ethers.getContractFactory("BatchCommit");
  const contract = await BatchCommit.deploy();
  await contract.waitForDeployment();
  const address = await contract.getAddress();
  console.log("Deployed to:", address);

  const aggregator = (process.env.MCS_AGGREGATOR_ADDRESS || "").trim();
  if (aggregator) {
    const tx = await contract.setAggregator(aggregator, true);
    await tx.wait();
    console.log("Authorized aggregator:", aggregator);
  } else {
    console.log("No MCS_AGGREGATOR_ADDRESS set; call setAggregator(addr, true) before committing.");
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
