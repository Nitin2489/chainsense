// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title BatchCommit
/// @notice Write-once registry of batch commitments (32-byte hashes only;
///         no raw sensing data is ever passed to or stored by this contract).
contract BatchCommit {
    uint8 public constant MODE_DIRECT = 1;
    uint8 public constant MODE_BATCH_HASH = 2;
    uint8 public constant MODE_BATCH_MERKLE = 3;

    struct BatchRecord {
        bytes32 commitHash; // slot 0
        uint32 batchSize;   // slot 1 (packed)
        uint64 timestamp;
        uint8 mode;
        address aggregator;
    }

    address public owner;
    mapping(address => bool) public isAggregator;
    mapping(uint256 => BatchRecord) private _batches;
    uint256 public totalBatches;

    error NotOwner();
    error NotAggregator();
    error ZeroAddress();
    error InvalidBatchId();
    error BatchAlreadyCommitted(uint256 batchId);
    error ZeroCommitHash();
    error ZeroBatchSize();
    error InvalidBatchSize();
    error InvalidMode(uint8 mode);

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event AggregatorSet(address indexed aggregator, bool allowed);
    event BatchCommitted(
        uint256 indexed batchId,
        bytes32 commitHash,
        uint256 batchSize,
        uint8 mode,
        address indexed aggregator
    );

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor() {
        owner = msg.sender;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }

    function setAggregator(address aggregator, bool allowed) external onlyOwner {
        if (aggregator == address(0)) revert ZeroAddress();
        isAggregator[aggregator] = allowed;
        emit AggregatorSet(aggregator, allowed);
    }

    function commitBatch(
        uint256 batchId,
        bytes32 commitHash,
        uint256 batchSize,
        uint8 mode
    ) external {
        if (!isAggregator[msg.sender]) revert NotAggregator();
        if (batchId == 0) revert InvalidBatchId();
        if (commitHash == bytes32(0)) revert ZeroCommitHash();
        if (batchSize == 0) revert ZeroBatchSize();
        if (batchSize > type(uint32).max) revert InvalidBatchSize();
        if (mode < MODE_DIRECT || mode > MODE_BATCH_MERKLE) revert InvalidMode(mode);
        if (mode == MODE_DIRECT && batchSize != 1) revert InvalidBatchSize();
        if (_batches[batchId].commitHash != bytes32(0)) revert BatchAlreadyCommitted(batchId);

        _batches[batchId] = BatchRecord({
            commitHash: commitHash,
            batchSize: uint32(batchSize),
            timestamp: uint64(block.timestamp),
            mode: mode,
            aggregator: msg.sender
        });
        unchecked { totalBatches++; }

        emit BatchCommitted(batchId, commitHash, batchSize, mode, msg.sender);
    }

    /// @notice Returns an all-zero record for an ID that was never committed.
    function getBatch(uint256 batchId)
        external
        view
        returns (
            bytes32 commitHash,
            uint256 batchSize,
            uint256 timestamp,
            uint8 mode,
            address aggregator
        )
    {
        BatchRecord storage b = _batches[batchId];
        return (b.commitHash, b.batchSize, b.timestamp, b.mode, b.aggregator);
    }
}
