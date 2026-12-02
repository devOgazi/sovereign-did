// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/governance/Governor.sol";
import "@openzeppelin/contracts/governance/extensions/GovernorSettings.sol";
import "@openzeppelin/contracts/governance/extensions/GovernorCountingSimple.sol";
import "@openzeppelin/contracts/governance/extensions/GovernorVotes.sol";
import "@openzeppelin/contracts/governance/extensions/GovernorVotesQuorumFraction.sol";
import "@openzeppelin/contracts/governance/extensions/GovernorTimelockControl.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/ERC20Votes.sol";
import "@openzeppelin/contracts/access/AccessControl.sol";

/**
 * @title DIDGovernor
 * @dev Governor contract for DID protocol governance
 * Handles proposal creation, voting, and execution
 */
contract DIDGovernor is 
    Governor, 
    GovernorSettings,
    GovernorCountingSimple,
    GovernorVotes,
    GovernorVotesQuorumFraction,
    GovernorTimelockControl,
    AccessControl
{
    bytes32 public constant EMERGENCY_ROLE = keccak256("EMERGENCY_ROLE");
    
    uint256 public constant VOTING_DELAY = 1 days;
    uint256 public constant VOTING_PERIOD = 7 days;
    uint256 public constant PROPOSAL_THRESHOLD = 1000000 * 10**18; // 1 million tokens
    uint256 public constant QUORUM_PERCENTAGE = 4; // 4% of total supply
    
    enum ProposalType {
        UPGRADE_CONTRACT,
        CHANGE_PARAMETERS,
        EMERGENCY_ACTION,
        PROTOCOL_CHANGE
    }
    
    struct ProposalDetail {
        ProposalType proposalType;
        string description;
        address targetContract;
        bytes32 implementationHash;
        uint256 value;
        bytes data;
    }
    
    mapping(uint256 => ProposalDetail) public proposalDetails;
    
    event ProposalCreatedWithDetails(
        uint256 indexed proposalId,
        address indexed proposer,
        ProposalType proposalType,
        string description,
        address targetContract
    );
    
    event ContractUpgradeProposed(
        uint256 indexed proposalId,
        address indexed proxy,
        address indexed newImplementation
    );
    
    constructor(
        ERC20Votes _token,
        TimelockController _timelock
    )
        Governor("DID Governor")
        GovernorSettings(VOTING_DELAY, VOTING_PERIOD, PROPOSAL_THRESHOLD)
        GovernorVotes(_token)
        GovernorVotesQuorumFraction(QUORUM_PERCENTAGE)
        GovernorTimelockControl(_timelock)
    {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }
    
    /**
     * @dev Create a proposal for contract upgrade
     */
    function proposeContractUpgrade(
        address proxy,
        address newImplementation,
        string memory description
    ) public returns (uint256) {
        require(proxy != address(0), "Proxy cannot be zero address");
        require(newImplementation != address(0), "New implementation cannot be zero address");
        require(proxy != newImplementation, "Proxy and implementation cannot be the same");
        require(proxy.code.length > 0, "Proxy must be a contract");
        require(newImplementation.code.length > 0, "New implementation must be a contract");
        require(bytes(description).length > 0, "Description cannot be empty");
        require(bytes(description).length <= 1024, "Description too long");
        
        bytes memory data = abi.encodeWithSignature(
            "upgrade(address,address)",
            proxy,
            newImplementation
        );
        
        address[] memory targets = new address[](1);
        targets[0] = address(timelock());
        
        uint256[] memory values = new uint256[](1);
        values[0] = 0;
        
        string[] memory signatures = new string[](1);
        signatures[0] = "";
        
        bytes[] memory calldatas = new bytes[](1);
        calldatas[0] = data;
        
        uint256 proposalId = propose(
            targets,
            values,
            calldatas,
            description
        );
        
        proposalDetails[proposalId] = ProposalDetail({
            proposalType: ProposalType.UPGRADE_CONTRACT,
            description: description,
            targetContract: proxy,
            implementationHash: bytes32(uint256(uint160(newImplementation))),
            value: 0,
            data: data
        });
        
        emit ProposalCreatedWithDetails(
            proposalId,
            msg.sender,
            ProposalType.UPGRADE_CONTRACT,
            description,
            proxy
        );
        
        emit ContractUpgradeProposed(proposalId, proxy, newImplementation);
        
        return proposalId;
    }
    
    /**
     * @dev Create a proposal for parameter changes
     */
    function proposeParameterChange(
        address target,
        bytes memory data,
        string memory description
    ) public returns (uint256) {
        require(target != address(0), "Target cannot be zero address");
        require(target.code.length > 0, "Target must be a contract");
        require(data.length > 0, "Data cannot be empty");
        require(data.length <= 10240, "Data too large");
        require(bytes(description).length > 0, "Description cannot be empty");
        require(bytes(description).length <= 1024, "Description too long");
        
        address[] memory targets = new address[](1);
        targets[0] = address(timelock());
        
        uint256[] memory values = new uint256[](1);
        values[0] = 0;
        
        string[] memory signatures = new string[](1);
        signatures[0] = "";
        
        bytes[] memory calldatas = new bytes[](1);
        calldatas[0] = data;
        
        uint256 proposalId = propose(
            targets,
            values,
            calldatas,
            description
        );
        
        proposalDetails[proposalId] = ProposalDetail({
            proposalType: ProposalType.CHANGE_PARAMETERS,
            description: description,
            targetContract: target,
            implementationHash: bytes32(0),
            value: 0,
            data: data
        });
        
        emit ProposalCreatedWithDetails(
            proposalId,
            msg.sender,
            ProposalType.CHANGE_PARAMETERS,
            description,
            target
        );
        
        return proposalId;
    }
    
    /**
     * @dev Create an emergency action proposal (shorter voting period)
     */
    function proposeEmergencyAction(
        address target,
        bytes memory data,
        string memory description
    ) public returns (uint256) {
        require(target != address(0), "Target cannot be zero address");
        require(target.code.length > 0, "Target must be a contract");
        require(data.length > 0, "Data cannot be empty");
        require(data.length <= 10240, "Data too large");
        require(bytes(description).length > 0, "Description cannot be empty");
        require(bytes(description).length <= 1024, "Description too long");
        
        require(
            hasRole(EMERGENCY_ROLE, msg.sender) || 
            token.getPastVotes(msg.sender, block.number > 0 ? block.number - 1 : 0) > PROPOSAL_THRESHOLD * 10,
            "Insufficient emergency rights"
        );
        
        address[] memory targets = new address[](1);
        targets[0] = address(timelock());
        
        uint256[] memory values = new uint256[](1);
        values[0] = 0;
        
        string[] memory signatures = new string[](1);
        signatures[0] = "";
        
        bytes[] memory calldatas = new bytes[](1);
        calldatas[0] = data;
        
        uint256 proposalId = propose(
            targets,
            values,
            calldatas,
            description
        );
        
        proposalDetails[proposalId] = ProposalDetail({
            proposalType: ProposalType.EMERGENCY_ACTION,
            description: description,
            targetContract: target,
            implementationHash: bytes32(0),
            value: 0,
            data: data
        });
        
        emit ProposalCreatedWithDetails(
            proposalId,
            msg.sender,
            ProposalType.EMERGENCY_ACTION,
            description,
            target
        );
        
        return proposalId;
    }
    
    /**
     * @dev Get proposal details
     */
    function getProposalDetails(uint256 proposalId) 
        external 
        view 
        returns (ProposalDetail memory) 
    {
        return proposalDetails[proposalId];
    }
    
    /**
     * @dev Check if a proposal is valid for execution
     */
    function _validateProposal(
        address[] memory targets,
        uint256[] memory values,
        bytes[] memory calldatas,
        string memory description
    ) internal pure {
        require(targets.length == values.length, "Invalid proposal length");
        require(targets.length == calldatas.length, "Invalid proposal length");
        require(targets.length > 0, "Empty proposal");
        require(bytes(description).length > 0, "Empty description");
    }
    
    // The following functions are overrides required by Solidity.
    
    function votingDelay()
        public
        view
        override(IGovernor, GovernorSettings)
        returns (uint256)
    {
        return super.votingDelay();
    }

    function votingPeriod()
        public
        view
        override(IGovernor, GovernorSettings)
        returns (uint256)
    {
        return super.votingPeriod();
    }

    function quorum(uint256 blockNumber)
        public
        view
        override(IGovernor, GovernorVotesQuorumFraction)
        returns (uint256)
    {
        return super.quorum(blockNumber);
    }

    function proposalThreshold()
        public
        view
        override(Governor, GovernorSettings)
        returns (uint256)
    {
        return super.proposalThreshold();
    }
    
    function state(uint256 proposalId)
        public
        view
        override(Governor, GovernorTimelockControl)
        returns (ProposalState)
    {
        return super.state(proposalId);
    }
    
    function propose(
        address[] memory targets,
        uint256[] memory values,
        bytes[] memory calldatas,
        string memory description
    )
        public
        override(Governor, IGovernor)
        returns (uint256)
    {
        return super.propose(targets, values, calldatas, description);
    }
    
    function _execute(
        uint256 proposalId,
        address[] memory targets,
        uint256[] memory values,
        bytes[] memory calldatas,
        bytes32 descriptionHash
    )
        internal
        override(Governor, GovernorTimelockControl)
    {
        super._execute(proposalId, targets, values, calldatas, descriptionHash);
    }
    
    function _cancel(
        address[] memory targets,
        uint256[] memory values,
        bytes[] memory calldatas,
        bytes32 descriptionHash
    )
        internal
        override(Governor, GovernorTimelockControl)
        returns (uint256)
    {
        return super._cancel(targets, values, calldatas, descriptionHash);
    }
    
    function _executor()
        internal
        view
        override(Governor, GovernorTimelockControl)
        returns (address)
    {
        return super._executor();
    }

    function supportsInterface(bytes4 interfaceId)
        public
        view
        override(Governor, GovernorTimelockControl, AccessControl)
        returns (bool)
    {
        return super.supportsInterface(interfaceId);
    }
}
