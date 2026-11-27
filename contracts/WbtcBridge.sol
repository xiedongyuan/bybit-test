
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/access/Ownable.sol";

/**
 * @title WbtcBridge
 * @author
 * @notice WBTC 与 BTC 跨链资产兑换合约
 * @dev
 * 继承 ReentrancyGuard：提供重入攻击防护，防止恶意合约
 *      在外部调用过程中重复进入受保护的函数。
 *
 * 继承 Ownable：提供合约所有权管理机制，
 *      通过 onlyOwner 限制管理员权限操作。
 *
 * 主要功能：
 * 1. 用户锁定 WBTC，发起 BTC 跨链兑换请求。
 * 2. 通过多验证者机制确认 BTC 链上交易。
 * 3. 防止重复兑换及 BTC UTXO 重复使用。
 * 4. 支持超时退款及跨链订单状态管理。
 * 5. 记录 WBTC 储备金，进行资产核算。
 */

contract WbtcBridge is ReentrancyGuard, Ownable {

    using SafeERC20 for IERC20;

    // WBTC 合约
    IERC20 public immutable wbtc;

    // 多签验证者数量
    uint256 public validatorCount;

    // 达到多少个验证者确认才能执行
    uint256 public immutable threshold;

    // 兑换超时时间，单位：秒
    uint256 public immutable timeoutPeriod;

    // BTC 至少需要多少个区块确认
    // 实际 BTC 交易确认数由链下验证者检查
    uint256 public immutable minConfirmations;

    // 订单编号
    uint256 public requestCount;

    // ==============================
    // 2. 订单状态
    // ==============================

    enum Status {
        NONE,
        LOCKED,
        COMPLETED,
        REFUNDED
    }

    // 多签决策方向
    enum Resolution {
        NONE,
        PAYMENT,
        REFUND
    }

    struct BridgeRequest {

        address user;

        // WBTC 数量
        // 1 WBTC = 100000000 最小单位
        uint256 amount;

        // BTC 接收地址
        string btcAddress;

        // 创建时间
        uint256 timestamp;

        // 退款截止时间
        uint256 deadline;

        // 当前订单状态
        Status status;

        // 当前多签决策方向
        Resolution resolution;

        // BTC 交易哈希
        bytes32 btcTxId;

        // BTC 交易中的输出索引
        uint32 outputIndex;

        // 已经提交的有效支付确认数
        uint256 paymentVotes;

        // 已经提交的有效退款确认数
        uint256 refundVotes;
    }

    // 订单 ID => 订单信息
    mapping(uint256 => BridgeRequest) public requests;


    // 验证者地址是否有效
    mapping(address => bool) public validators;

    // 每个订单，每个验证者只能投票一次
    mapping(uint256 => mapping(address => bool))
        public hasVoted;



    // BTC 交易输出是否已经被其他订单使用
    // 防止同一个 BTC UTXO 被重复兑换
    mapping(bytes32 => mapping(uint32 => bool))
        public usedBtcOutputs;


    // 尚未完成的订单锁定数量
    uint256 public pendingWbtc;

    // 已完成 BTC 支付、仍然作为储备的 WBTC
    uint256 public backingWbtc;

    // 累计退款数量
    uint256 public totalRefunded;

    // 事件

    event WbtcLocked(
        uint256 indexed requestId,
        address indexed user,
        uint256 amount,
        string btcAddress,
        uint256 deadline
    );

    event PaymentVote(
        uint256 indexed requestId,
        address indexed validator,
        bytes32 btcTxId,
        uint32 outputIndex,
        uint256 votes
    );

    event RefundVote(
        uint256 indexed requestId,
        address indexed validator,
        uint256 votes
    );

    event BtcTransferCompleted(
        uint256 indexed requestId,
        bytes32 btcTxId,
        uint32 outputIndex
    );

    event Refunded(
        uint256 indexed requestId,
        address indexed user,
        uint256 amount
    );

    // 构造函数
    constructor(
        address _wbtc,
        address[] memory _validators,
        uint256 _threshold,
        uint256 _timeoutPeriod,
        uint256 _minConfirmations
    ) Ownable(msg.sender) {

        require(_wbtc != address(0), "Invalid WBTC");

        require(
            IERC20Metadata(_wbtc).decimals() == 8,
            "WBTC decimals must be 8"
        );

        require(
            _threshold > 0 &&
            _threshold <= _validators.length,
            "Invalid threshold"
        );

        require(
            _timeoutPeriod > 0,
            "Invalid timeout"
        );

        require(
            _minConfirmations > 0,
            "Invalid confirmations"
        );

        wbtc = IERC20(_wbtc);

        threshold = _threshold;

        timeoutPeriod = _timeoutPeriod;

        minConfirmations = _minConfirmations;

        // 初始化验证者白名单
        for (uint256 i = 0; i < _validators.length; i++) {

            address validator = _validators[i];

            require(
                validator != address(0),
                "Invalid validator"
            );

            require(
                !validators[validator],
                "Duplicate validator"
            );

            validators[validator] = true;

            validatorCount++;
        }
    }

    // 8.  WBTC

    function lockWbtc(
        uint256 amount,
        string calldata btcAddress
    ) external nonReentrant {

        require(amount > 0, "Invalid amount");

        require(
            bytes(btcAddress).length > 0,
            "Invalid BTC address"
        );

        // 从用户账户转入 WBTC
        wbtc.safeTransferFrom(
            msg.sender,
            address(this),
            amount
        );

        // 创建订单
        uint256 requestId = ++requestCount;

        uint256 deadline = block.timestamp + timeoutPeriod;

        requests[requestId] = BridgeRequest({

            user: msg.sender,

            amount: amount,

            btcAddress: btcAddress,

            timestamp: block.timestamp,

            deadline: deadline,

            status: Status.LOCKED,

            resolution: Resolution.NONE,

            btcTxId: bytes32(0),

            outputIndex: 0,

            paymentVotes: 0,

            refundVotes: 0
        });

        // 增加待处理锁仓数量
        pendingWbtc += amount;

        emit WbtcLocked(
            requestId,
            msg.sender,
            amount,
            btcAddress,
            deadline
        );

        // 检查储备金
        _checkReserve();
    }

    // 验证者确认 BTC 支付

    function confirmBtcPayment(
        uint256 requestId,
        bytes32 btcTxId,
        uint32 outputIndex
    ) external {

        require(
            validators[msg.sender],
            "Not validator"
        );

        BridgeRequest storage request = requests[requestId];

        require(
            request.status == Status.LOCKED,
            "Invalid status"
        );

        require(
            btcTxId != bytes32(0),
            "Invalid BTC txid"
        );

        // 已进入退款决策的订单不能再确认支付
        require(
            request.resolution != Resolution.REFUND,
            "Refund resolution started"
        );

        // 同一个验证者不能重复投票
        require(
            !hasVoted[requestId][msg.sender],
            "Already voted"
        );

        // 第一位验证者确定本次决策方向
        request.resolution = Resolution.PAYMENT;

        // 所有支付验证者必须确认相同的交易输出
        if (request.paymentVotes == 0) {

            request.btcTxId = btcTxId;

            request.outputIndex = outputIndex;

        } else {

            require(
                request.btcTxId == btcTxId &&
                request.outputIndex == outputIndex,
                "BTC output mismatch"
            );
        }

        // 检查 BTC UTXO 是否已经被使用
        require(
            !usedBtcOutputs[btcTxId][outputIndex],
            "BTC output already used"
        );

        // 标记当前验证者已经投票
        hasVoted[requestId][msg.sender] = true;

        // 增加支付确认数
        request.paymentVotes++;

        emit PaymentVote(
            requestId,
            msg.sender,
            btcTxId,
            outputIndex,
            request.paymentVotes
        );

        // 达到多签阈值
        if (request.paymentVotes >= threshold) {

            // 标记 BTC 输出已经使用
            usedBtcOutputs[btcTxId][outputIndex] = true;

            // 订单完成
            request.status = Status.COMPLETED;

            // 待处理锁仓转为已完成储备金
            pendingWbtc -= request.amount;

            backingWbtc += request.amount;

            emit BtcTransferCompleted(
                requestId,
                btcTxId,
                outputIndex
            );

            _checkReserve();
        }
    }

    //  验证者确认可以安全退款

    function confirmRefundSafe(
        uint256 requestId
    ) external {

        require(
            validators[msg.sender],
            "Not validator"
        );

        BridgeRequest storage request = requests[requestId];

        require(
            request.status == Status.LOCKED,
            "Invalid status"
        );

        // 必须超过订单截止时间
        require(
            block.timestamp >= request.deadline,
            "Not expired"
        );

        // 已经进入支付决策的订单不能再退款
        require(
            request.resolution != Resolution.PAYMENT,
            "Payment resolution started"
        );

        // 防止同一验证者重复投票
        require(
            !hasVoted[requestId][msg.sender],
            "Already voted"
        );

        // 锁定退款决策方向
        request.resolution = Resolution.REFUND;

        // 标记验证者已投票
        hasVoted[requestId][msg.sender] = true;

        // 增加退款安全确认数
        request.refundVotes++;

        emit RefundVote(
            requestId,
            msg.sender,
            request.refundVotes
        );

        // 达到多签阈值
        if (request.refundVotes >= threshold) {

            // 修改状态
            request.status = Status.REFUNDED;

            // 减少待处理锁仓
            pendingWbtc -= request.amount;

            // 记录累计退款
            totalRefunded += request.amount;

            // 将 WBTC 退还给用户
            wbtc.safeTransfer(
                request.user,
                request.amount
            );

            emit Refunded(
                requestId,
                request.user,
                request.amount
            );

            _checkReserve();
        }
    }

    // 储备金审计

    function _checkReserve() internal view {

        // 合约实际 WBTC 余额
        uint256 actualBalance = wbtc.balanceOf(address(this));

        // 必须覆盖待处理订单和已完成订单对应的储备金
        uint256 requiredReserve =
            pendingWbtc + backingWbtc;

        require(
            actualBalance >= requiredReserve,
            "Insufficient reserve"
        );
    }

    // 查询实际 WBTC 余额
    function lockedBalance() external view returns (uint256) {

        return wbtc.balanceOf(address(this));
    }

    // 查询需要承担的储备金
    function requiredReserve() external view returns (uint256) {

        return pendingWbtc + backingWbtc;
    }

    // 查询超额储备
    function excessReserve() external view returns (uint256) {

        uint256 actual = wbtc.balanceOf(address(this));

        uint256 required = pendingWbtc + backingWbtc;

        return actual > required ? actual - required : 0;
    }
}
