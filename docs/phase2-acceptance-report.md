# QuantumSafe Phase 2 验收报告

## Implemented

- T0 锁定 Foundry 1.5.1、Solidity `0.8.30+commit.73712a01`、Prague、optimizer 200 runs 和 via IR。核对 EntryPoint `^0.8.23`、OpenZeppelin `^0.8.20`、SKALE `^0.8.24`；固定提交与来源见[依赖清单](dependencies.md)。按规格 §11 建立 `contracts/src/{account,registry,validators}`、`test/` 和 `script/`，新增 `codec/` 承载复用编解码。迁移、恢复及其他后续阶段目录随其功能交付。依赖使用固定提交归档与 SHA-256 校验，满足禁止克隆要求。
- T1 从锁定的 v0.7.0 源码部署本地模板，复用夹具把其 runtime 与构造器重入锁初值挂载到 canonical 地址。脚本同步挂载 runtime 指向的 SenderCreator，验证真正的 `initCode` 路径。验证 `getUserOpHash` 包含 EntryPoint 和 chainId 且排除 signature，并验证 `getNonce(sender,key)` 的二维布局。[v0.7 发布页](https://github.com/eth-infinitism/account-abstraction/releases/tag/v0.7.0) · [锁定 EntryPoint](https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/core/EntryPoint.sol) · [锁定 NonceManager](https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/core/NonceManager.sol)
- T2 实现 `S+0..S+47` 存储原语、稳定 ID 与非零检查。A 保留可导出的公钥副本，B 跳过公钥区。A/T codehash 在两模式共用的位置。
- T3 实现规范 ABI、Envelope v1、11 字签名摘要、`validationData`、OpenZeppelin low-s ECDSA，以及 1–4 号管理载荷和独立 7 字 PoP 摘要。
- T4 实现不可升级的 Legacy 账户与 CREATE2 工厂。初次策略 epoch 为 1。验证和执行均核对当前策略快照，执行期防重入。管理操作与非 Legacy 模式 fail closed。
- T5 通过实际 `EntryPoint.handleOps` 集成与静态 opcode 核查。T6 在独立 Anvil 上广播并核验两笔成功的 `handleOps` 交易。

## Files changed

| 路径 | 文件 |
|---|---|
| 根目录及 `docs/` | `.gitignore`、`dependencies.md`、`phase2-acceptance-report.md` |
| `contracts/` | `foundry.toml` |
| `contracts/src/account/` | `AccountFactory.sol`、`QuantumSafeAccount.sol` |
| `contracts/src/registry/` | `AccountPolicy.sol`、`KeyRegistryStorage.sol` |
| `contracts/src/codec/` | `CanonicalABI.sol`、`ManagementCodec.sol`、`SignatureEnvelopeCodec.sol` |
| `contracts/src/validators/` | `ECDSAValidator.sol` |
| `contracts/test/` | `AccountFactory.t.sol`、`EntryPointFixture.t.sol`、`KeyRegistryStorage.t.sol`、`ManagementCodec.t.sol`、`QuantumSafeAccount.t.sol`、`SignatureEnvelopeCodec.t.sol` |
| `contracts/test/helpers/` | `AnvilTestKeys.sol`、`EntryPointFixture.sol`、`LegacyUserOp.sol` |
| `contracts/script/` | `install-dependencies.ps1`、`ExportEntryPointFixture.s.sol`、`mount-entrypoint.ps1`、`Phase2Demo.s.sol` |

## Commands run

在 `contracts/` 执行 Foundry 命令。Anvil 在编排目录启动，RPC 仅绑定本机回环。

```powershell
foundryup --install 1.5.1
forge --version
cast --version
anvil --version
./script/install-dependencies.ps1 -ArchiveDirectory D:\Codex\quantumsafe-phase2-work\sources
forge fmt --check
forge build --force
forge test
$code = forge inspect QuantumSafeAccount deployedBytecode
cast disassemble $code
anvil --host 127.0.0.1 --port 18548 --chain-id 31337 --hardfork prague --gas-limit 60000000 --silent
./script/mount-entrypoint.ps1 -Port 18548
forge script script/Phase2Demo.s.sol:Phase2Demo --rpc-url http://127.0.0.1:18548 --broadcast --slow
```

`mount-entrypoint.ps1` 调用 `forge script script/ExportEntryPointFixture.s.sol:ExportEntryPointFixture`，核对节点分叉、chain ID、区块 Gas 与初始区块，再经本地 Anvil RPC 写入和读回代码与构造器状态。实跑之后通过 `cast rpc` 读取两笔交易、回执及节点状态，通过 `cast call` 核对账户的 `getNonce` 与 EntryPoint 存款。基线为 `06816fa755bf7574ad84d9ba04f7b87d6d0ffe95`，由本地 `phase1-accepted` 标签指向。

## Tests

评审记录的原始 `forge build --force` 有 **0 条 solc 错误**、**24 条 forge lint 警告**。其中 `encode-packed-collision` 1 条、`environment-read-across-mutation` 2 条、`non-reentrant-not-first` 1 条、`reentrancy-eth` 1 条、`unsafe-typecast` 19 条。Claude 判定这些警告均对应安全写法或为误报。

闭环修订调整了 `executeUserOp` 的修饰器顺序，并按行标注 19 处由 `ABI.uintWord` 上界检查保护的下转型。本机 Foundry 1.5.1 的 `forge build --force` 最终输出 **0 条 solc 错误、0 条 forge lint 警告**。同一环境在修改前也未输出评审所列的 lint 诊断，因此本机警告数只反映本机输出。评审中的其余四处写法保留了原有依据。

- `AccountFactory` 的 CREATE2 哈希拼接使用固定 128 B 的 ABI 参数尾部，边界确定。
- `QuantumSafeAccount` 两处被标记的环境读取涉及 `address(this)` 与 `block.chainid`，这些值在交易期间恒定。
- `QuantumSafeAccount` 的执行期转账受 `nonReentrant` 保护，外部调用后无状态写入。

`forge fmt --check` 通过。`forge test` 共 **41 项通过、0 失败、0 跳过**。四项 fuzz 各 **1,024 runs**，合计 4,096 次，全部通过。

| 测试套件 | 通过 | 覆盖 |
|---|---:|---|
| `EntryPointFixtureTest` | 2 | canonical 挂载、旧地址为空、`getUserOpHash` 和二维 nonce |
| `KeyRegistryStorageTest` | 3 | `testAllSlotsInModeA` 与 `testAllSlotsInModeB` 逐槽 `vm.load`、低位打包、B 的存储读数、A 的公钥长度 |
| `SignatureEnvelopeCodecTest` | 6 | `testEnvelopeBudgetsAndDigests`、字段和时间编码边界、ECDSA 错 signer/recovery/high-s、规范编码与尾偏移 fuzz |
| `ManagementCodecTest` | 9 | 四操作载荷、PoP 位置与长度、七字摘要和 ABI 拒绝用例；复核 448 / 2,880 / 6,688 / 7,108 B 的不同预算口径 |
| `AccountFactoryTest` | 2 | CREATE2 地址、重复调用、初始 epoch、零 owner 和零 EntryPoint；`vm.accesses` 证明工厂零可变存储访问 |
| `QuantumSafeAccountTest` | 19 | 已部署与反事实部署、已有存款与预付款；畸形 ABI、high-s、失败恢复、onlyEntryPoint、禁止自调用、执行重入保护；二维 nonce、两笔同 bundle、验证失败与执行失败的回滚差异；跨链／跨账户／跨 EntryPoint；旧快照、未启用模式与时间窗 |

`testHandleOpsChecksSnapshotAgainAfterFirstExecutionInSameBundle` 由测试夹具在第一条执行时修改测试 epoch，第二条在执行期拒绝旧快照，EntryPoint 已消费两笔 nonce。`testValidationHasNoStorageWritesAndOnlyReadsRegistry` 另验证账户验证帧只读取 `S+0`、`S+1`，零账户存储写入，并原样返回时间字段。

## Evidence

以下为初次验收的 Anvil 和反汇编记录。闭环修订的交易回执及 Gas 数据见编排目录 `delivery-receipt.json`。

本地 chain `31337`、Prague、60,000,000 block gas limit。EntryPoint `0x0000000071727De22E5E9d8BAf0edAc6f37da032` 的本地重编译 runtime 为 11,908 B，Keccak-256 为 `0x72644753f1beba0e8ff74f1c4a218961d4066b7ff77929dee4a500d564083163`。SenderCreator 为 `0xd9003177dC465aAA89e20678675dca7FA5f5CAD5`。发送账户为 `0x0DaFCdE48D72c4fa6d41d3B1A881798A4c3CC733`，两笔执行后其 nonce 为 2，收款地址实收 0.02 ETH。

| `handleOps` 交易哈希 | 区块／状态 | 事件 | 交易 `gasUsed` | UserOp `actualGasUsed` / `actualGasCost` |
|---|---|---|---:|---:|
| `0x7b38121e64f89eb1896d37de31ecab53d6833849d32ceee95e672e91313dc6bb`，`initCode` 首建 | 3 / 1 | `Deposited`、`AccountDeployed`、`BeforeExecution`、`UserOperationEvent(success=true, nonce=0)` | 1,501,390 | 1,523,331 / 2,699,102,886,137,073 wei |
| `0xb33f78fb072a827b6de0e3839367ef70c2762d28d05cf7193f9d035faadde2a4`，普通执行 | 4 / 1 | `Deposited`、`BeforeExecution`、`UserOperationEvent(success=true, nonce=1)` | 116,898 | 142,492 / 239,413,752,460,820 wei |

对应 UserOp 哈希依次为 `0x808d04b90c9071964e99686f958b1e1055eadc722882be68fe2a4872d0bfd263` 和 `0x96a83af30402da907ac8773b12dbc3f0c5a8d9f2ee3a8405ae4cb44e7a73dbe9`。两笔交易各给外层设置 2,500,000 gas limit。首轮普通执行曾因自动估算的外层 Gas 未达到 EntryPoint 转发门槛而以 `AA95` 回滚；显式设置外层预算后，以上两笔在一条全新本地链上成功。观测值使用回执与事件，采用各自的统计口径。[EntryPoint `innerHandleOp` Gas 检查](https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/core/EntryPoint.sol#L325-L340)

`cast disassemble` 解析全部 4,010 条账户运行时指令，`TIMESTAMP` 为 0。其余检查包括 OP-011 环境类指令、`CREATE/CREATE2`、`INVALID`、`SELFDESTRUCT`、`BALANCE/SELFBALANCE` 和 `TLOAD/TSTORE`，均为 0。三条 `GAS` 后紧跟 `CALL`、`CALL` 和 `STATICCALL`。编排目录保留 `forge-test.log`、`account-runtime-disassembly.txt`、`opcode-check.json` 和 `anvil-phase2-evidence.json`。后者包含两笔原始 RPC 回执。[ERC-7562 opcode 规则](https://eips.ethereum.org/EIPS/eip-7562#opcode-rules)

## Known limitations

- 管理能力停留在编解码、PoP 摘要和存储布局。Register、Migrate、Rotate、GuardianConfig 写入、Guardian 恢复与 PoP 验签留待后续阶段。
- 本阶段仅启用 ECDSA Legacy。ML-DSA 链上验签、A/T 部署、混合和 PQ-only 验签、Rust 差分与签名服务均待后续阶段。
- 夹具挂载由 `solc 0.8.30`、optimizer 200 runs、via IR 重编译的 EntryPoint v0.7.0 runtime，大小为 11,908 B。评审核对的链上 canonical runtime 为 16,035 B。按官方构建配置（`solc 0.8.23`、optimizer 1,000,000 runs、via IR）重编译同一份 v0.7.0 源码得到 15,839 B。大小差异来自编译配置，其中剩余约 196 B 与 metadata hash 设置差异相符。
- 该夹具是行为上忠实的替身，字节码与链上部署有差异。Anvil Gas 仅供参考。Phase 4/7 须 fork 链上部署或快照真实 canonical 字节码，并运行真实 Bundler tracer。公共 mempool 准入、Sepolia 与 Fusaka 条件下的 Gas 测量仍待验证。

## Security considerations

- Legacy 账户的授权依赖当前 ECDSA 密钥。摘要绑定链、账户、EntryPoint、UserOp、版本、策略与时间窗。测试和脚本使用公开 Anvil 默认测试密钥。
- 只有锁定 EntryPoint 可以进入验证与执行。验证期由 EntryPoint 判时并处理预付款；格式或快照错误回滚，格式合法的无效 ECDSA 签名返回 `SIG_VALIDATION_FAILED`。执行期复核快照并禁止自调用。
- CREATE2 预算覆盖账户部署与初次验证，工厂不读取可变存储。验证和执行路径的测试与反汇编证明本阶段检查项，实际 Bundler 的逐帧合规结果仍须后续验证。

## Next-stage readiness

Phase 2 的 Legacy 实现、负测、两笔本地实跑与交付证据通过验收，可进入 Phase 3 的 ML-DSA 链下集成。Phase 4 继续使用锁定 SKALE 源码做链上验证、差分与初步 tracer 验证。

`ManagementCodec` 已实现并测试 Register、Migrate、Rotate、GuardianConfig 的载荷编解码与 PoP 摘要。Phase 2 账户尚未接入管理路径，`_checkSnapshot` 会拒绝所有 `operation != 0` 的请求。Phase 3 接线时须在执行期验证 PoP、写入策略与密钥，并递增策略 epoch。编解码测试只覆盖库层能力。
