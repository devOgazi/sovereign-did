// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/governance/TimelockController.sol";

/**
 * @title DIDTimelock
 * @dev Timelock controller for DID governance
 * Provides time delays for executing governance decisions
 */
contract DIDTimelock is TimelockController {
    
    uint256 public constant MIN_DELAY = 2 days;
    uint256 public constant MAX_DELAY = 30 days;
    uint256 public constant GRACE_PERIOD = 7 days;
    
    event DelayUpdated(uint256 oldDelay, uint256 newDelay);
    event GracePeriodUpdated(uint256 oldGracePeriod, uint256 newGracePeriod);
    
    constructor(
        uint256 minDelay,
        address[] memory proposers,
        address[] memory executors,
        address admin
    ) TimelockController(minDelay, proposers, executors, admin) {
        require(minDelay >= MIN_DELAY && minDelay <= MAX_DELAY, "Invalid delay");
    }
    
    /**
     * @dev Emergency function to cancel operations
     */
    function emergencyCancel(bytes32 id) external {
        require(hasRole(TIMELOCK_ADMIN_ROLE, msg.sender), "Only admin can emergency cancel");
        super.cancel(id);
    }
}
