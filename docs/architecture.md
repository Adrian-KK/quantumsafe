# QuantumSafe 系统架构

依据规格 v2.0（`QuantumSafe_Project_Spec_v2.0.md`）与 Step 1 事实核查包（`step1-fact-check-package.md`）。核查日期为 2026-12-04。本文为 QuantumSafe Phase 1 Step 4 修订稿。

## 范围与推进顺序

本排期假设：Muse 主导 + Codex/Claude 执行的三方协作，顺序执行、不强制按周。每个 Phase 按验收条件完成后再进入下一 Phase。本稿落实规格 §1.1、§3、§5–8、§9.4–9.5、§12 和 §16 的架构初稿。核心路径为 Anvil → 自托管 Rundler + 私有 mempool，Sepolia／公共 Bundler 与候选 L2 用于对照。Phase 4 取得链上 EVM 验签、差分和初步轨迹，Phase 5 验收 Hybrid AND 和时间窗，Phase 6 验收迁移和轮换，Phase 7 验收私有池集成，Phase 8 执行基准。保留真实链上验证、差分、可复现基准与安全负测。界面交付采用最小 CLI，完整恢复可按下文降级。来源为规格 §1.3、§12 和 Step 1 §5–8。

## 模块与调用关系

```mermaid
flowchart LR
  CLI[CLI / Wallet SDK] --> Signer[本地 Rust 签名服务]
  CLI --> Bundler[自托管 Rundler / 私有池]
  Bundler --> EP[EntryPoint v0.7]
  EP --> Wallet[QuantumSafeAccount]
  Wallet --> Secp[ECDSA Validator]
  Wallet --> PQ[SKALE ML-DSA Validator]
  PQ --> Data[预注册 A/T 数据代码]
  Wallet --> Policy[KeyRegistry / Migration / Recovery]
  Setup[准备交易] --> Factory[SKALE MLDSAKeyFactory]
  Factory --> Data
```

| 模块 | 职责 |
|---|---|
| CLI / TypeScript Wallet SDK | 展示实际链上状态与 Hybrid 单钥丢失风险。冻结完整 UserOp 字段后读取 v0.7 `getUserOpHash`，构造规范摘要，通过本地句柄请求签名并向 Bundler 发送已签 UserOp。 |
| Rust 签名服务 | 密钥生成、加密持久化、签名和公钥导出。`fips204 0.5.0` 为 ML-DSA 主实现，RustCrypto `ml-dsa 0.1.2` 用于独立对照。 |
| Rundler / EntryPoint | 估算、验证和打包 UserOp。EntryPoint 负责 nonce、预付 Gas、验证时间窗及执行调用。Alto 为第二实现对照。 |
| AccountFactory / QuantumSafeAccount | 工厂初始化账户为 Legacy。账户锁定 EntryPoint、验证器和 SKALE 工厂引用，校验信封与当前策略。统一入口分发普通交易和管理操作。 |
| ECDSAValidator / MLDSAValidator | 复用 OpenZeppelin ECDSA 严格 low-s。集成固定 SKALE 注册专用路径，完成真实 EVM 验签。 |
| KeyRegistry / MigrationManager / RecoveryManager | 账户内部管理权威槽位和单向状态迁移。Guardian 采用独立恢复授权策略。 |
| Benchmark Engine / Security Suite | 记录 Rust、链上验签、A/B 存储、calldata、Bundler 准入及延迟。覆盖差分、负测、模糊和策略不变量。 |

模块依据规格 §2–4、§6–10 及 Step 1 §2–6。签名编码见 [密码学](cryptography.md)，依赖锁定见 [依赖清单](dependencies.md)。

## ERC-4337 验证与执行

EntryPoint 锁定 v0.7.0（`7af70c8993a6f42973f520ae0752386a5032abe7`），主网与 Sepolia 同址 `0x0000000071727De22E5E9d8BAf0edAc6f37da032`。以最低有效位为 bit 0，`validationData` 的 aggregator / 签名状态占 [0,159]，`validUntil` 占 [160,207]，`validAfter` 占 [208,255]。低 160 位为 `0` 表示验证成功，`1` 表示签名失败，其他值表示聚合器地址。`validUntil = 0` 表示永不过期（解码为 `2^48−1`），`validAfter = 0` 表示立即生效。EntryPoint 接受 `validAfter ≤ block.timestamp ≤ validUntil`。来源为 Step 1 §1。

采用 `validateUserOp(PackedUserOperation, bytes32 userOpHash, uint256 missingAccountFunds) → uint256 validationData`。仅锁定的 EntryPoint 可以调用验证入口。账户检查规范 ABI、当前模式／活跃 keyId／epoch、操作与签名长度，再以 EntryPoint 给出的 `userOpHash` 构造摘要。对可解析的无效签名返回签名失败标志。验证期把签名时间位原样装入返回值，由 EntryPoint 判断时间，账户验证代码不读取 `TIMESTAMP`。账户按 v0.7 处理缺失预付款。`accountGasLimits` 高 128 位为 `verificationGasLimit`，低 128 位为 `callGasLimit`。来源为规格 §8.2–8.3、Step 1 §1 和 §3。

统一使用 `IAccountExecute.executeUserOp(PackedUserOperation,bytes32)` 路由。`userOp.callData` 以该 selector 开头，后接项目操作体，EntryPoint v0.7 据此转发完整 UserOp 与哈希。管理操作的 `newKeyPoP` 位于 `userOp.callData` 的 payload 中，有新钥材料时与其同处；独立 PoP 摘要由 [密码学规范](cryptography.md) 定义。操作体中的预期模式、活跃 keyId、epoch 在验证时与信封和当前状态逐项核对，所有执行进入后再核对当前状态，防止 `handleOps` 先验证同账户多条 UserOp，前一条执行改变策略后，后续旧授权仍触发外部调用。普通执行禁止直接调用账户自身的管理入口，策略写入只经专用分支，执行期设置重入防护。执行失败回滚账户业务写入，EntryPoint 仍可能已经消费 nonce 并计费。来源为规格 §7–8、Step 1 §1。[EntryPoint 锁定源码](https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/core/EntryPoint.sol)

## KeyRegistry 与预计算

采用账户自有 associated storage 为基线。方案 A 冗余保存完整 pk，供导出、诊断使用；方案 B 省略这份副本。A/B 按部署配置固定。两者以同一 `S+3` pkHash 为定位键，在固定工厂与参数集下经 CREATE2 派生地址，由 `MLDSAKeys.verify(factory, ML_DSA_44, pkHash, D, sig)` 读取 A/T runtime。快路径实际验签输入来自 A/T，验证期均不加载或随附完整 pk。两者均校验 active keyId、参数集与 ready 绑定，新钥登记时校验原始 pk 与承诺。每把钥准备 A/T 的成本相同。详见 [ADR-013](adr/ADR-013.md)。来源为规格 §6.2、§9.4、Step 1 §3、§6、§8 与 Step 3 S1。

槽位基址 `S = keccak256(abi.encode(account, keccak256(bytes("QuantumSafe.KeyRegistry.v1"))))`，第二个 ABI 词固定。槽位位于 sender 账户存储上下文，按下表存放。数值以低位编码、未用位为零，公钥按顺序将 1,312 B 拆成 41 个连续 `bytes32`。账户策略模块共享此布局。普通 Legacy 授权的活跃 keyId 恒为零，注册时由账户固定 salt 计算候选 id。

| 槽位 | 内容 |
|---|---|
| `S+0` | 当前 ECDSA 地址，切入 PQ 时清零 |
| `S+1` | mode 低 8 位，policyEpoch 紧接的 64 位 |
| `S+2` | 稳定 PQ keyId，Legacy 中若非零则表示候选。Hybrid／PQ 中为活跃 |
| `S+3` | 当前记录的 `keccak256(pk)` |
| `S+4` | keyVersion 低 64 位，SKALE ParamSet 紧接的 8 位，bit 72 为 ready。44 的 ParamSet 编码为 0 |
| `S+5..S+45` | A 在登记／换钥执行期写入完整 PQ 公钥，导出／诊断时读取；验证期不读。B 不写、不读此区段 |
| `S+46`、`S+47` | A/T runtime codehash，注册执行时从固定工厂派生的地址记录，用于验收、诊断及执行期物料复核 |

SKALE 的 `MLDSAKeyRegistry.keyIdOf` 定义 `keccak256(abi.encode(registrant,salt))`，本项目取 `registrant = account`，salt 为该账户初始化时锁定的 `bytes32`。部署时拒绝派生的零 id。吸收其稳定 id、当前钥授权及版本化轮换机制。原生 Registry 的 `rotate` 用当前钥签 Registry 的 EIP-712 摘要，原生注册及轮换均无新钥 PoP，Registry 的 Storage 也位于独立地址。项目将 Registry 语义放到账户内部，采用账户策略与自己的管理摘要。验证期不调用上游 Registry，避免在轮换中再执行一次上游旧钥验证。来源为 Step 1 §3、§6、§8 和 [SKALE Registry 锁定源码](https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/src/MLDSAKeyRegistry.sol)。

### 准备与授权

1. 通过独立准备交易调用固定的 `MLDSAKeyFactory.registerA`、`registerT`，或分步 `commitA → storeA` 并注册 T。固定工厂、参数集和 pkHash 决定 CREATE2 地址，runtime 为 SSTORE2 风格的 `STOP || 数据`。A 为 12,289 B，T 为 3,137 B。可由任意人准备。承诺由工厂上链计算，`storeA` 必须匹配承诺，准备行为不授予账户权限。
2. 账户在执行期核对新钥格式、固定参数集、pkHash、预计算地址、A/T 完整长度和非空 codehash，确认新的 PoP 后才原子登记。Legacy 可登记一个候选给后续迁移，经当前 ECDSA 与新 PoP 可替换候选。轮换切换同一个 keyId 对应的版本和 pk，未完成准备不能产生 ready 记录。
3. OP-041 约束。Hybrid／PQ 的 `validateUserOp` 仅对 ready 的当前绑定运行锁定源码的 `MLDSAKeys.verify(factory, ML_DSA_44, pkHash, D, sig)`，该入口只取预计算、无慢验回退。未登记、keyId／hash 不符时在任何 A/T 探测前拒绝。快路径依赖不可升级固定工厂及无销毁指令的已部署数据代码。错误配置或状态异常可能仍触发空地址探测，留给 tracer 负测。代码读取与存储槽规则分别核对。

来源为 Step 1 §3、§6、§8 及 [SKALE 工厂与库锁定源码](https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/src/MLDSAKeyFactory.sol)。ERC-7562 对象与结论为：对上游锁定源码与本稿设计路径的静态合规论证通过；项目编译产物的实测验证点列于 Phase 4/7。参见 [ADR-013](adr/ADR-013.md) 的 opcode／槽位分析与 tracer 清单。

## 状态机与管理授权

| 模式 | 普通交易必须满足 | 管理动作与状态转移 |
|---|---|---|
| Legacy | 当前 ECDSA | Phase 6 允许 `ROTATE(targetSlot=1)`，由当前 ECDSA 授权并验证新地址 PoP。候选 PQ 钥通过 `REGISTER` 登记或替换。允许配置 ECDSA／ML-DSA Guardian，并由当前 ECDSA + 候选 ML-DSA 迁移 PoP 进入 Hybrid。 |
| Hybrid | 当前 ECDSA AND 当前 ML-DSA | 可轮换任一单钥，配置 ECDSA／ML-DSA Guardian。进入 PQ 前需三名互异 ML-DSA Guardian。 |
| Post-Quantum（PQ） | 当前 ML-DSA | 只可轮换 PQ 钥及配置 ML-DSA Guardian。ECDSA 主钥路径永久关闭。 |

首次可信绑定依赖迁移前的 ECDSA 密钥安全，应在旧钥仍可信时完成迁移。详见 [头号威胁](threat-model.md)。

模式单向 `Legacy → Hybrid → Post-Quantum`，普通交易与恢复均不能回退。首次或替换候选注册、每次迁移、轮换、恢复完成与 Guardian 组策略更新均原子增加 `policyEpoch`，使用检查溢出的 `uint64` 算术。ML-DSA 公钥首次写入版本 1，后续替换递增 keyVersion。旧策略的信封立即过期。管理操作绑定 nonce、epoch、当前及目标钥标识、版本与候选内容。第一笔成功操作推进 epoch，竞争的同 epoch 操作在执行时失败，旧钥版本和绑定该 epoch 的管理 PoP 随之失效。Hybrid → PQ 采用当前 ML-DSA 不伴随换钥，切除 ECDSA。需换 PQ 钥时另做轮换。来源为规格 §5、§7、§10 与 Step 1 §1、§6、§8。

| 操作 | `validateUserOp` 的当前授权 | `execute` 的新钥 PoP |
|---|---|---|
| Legacy 注册 PQ 公钥（含替换尚未激活的候选钥） | 当前 ECDSA | 候选 ML-DSA 签独立注册 PoP 摘要 |
| Legacy → Hybrid | 当前 ECDSA | 同一候选 ML-DSA 签独立迁移 PoP 摘要 |
| Hybrid → PQ | 当前 ECDSA AND 当前 ML-DSA，签同一迁移摘要 | 沿用当前 ML-DSA，双方已签迁移摘要，无独立新钥 PoP |
| Phase 6 轮换 | Legacy 为当前 ECDSA（仅槽 1，候选 PQ 替换走 `REGISTER`），Hybrid 为当前 ECDSA AND 当前 ML-DSA（槽 1 或 2），PQ 为当前 ML-DSA（仅槽 2） | 拟启用的新密钥签独立轮换 PoP 摘要 |

执行期复核当前快照，再验一次新钥 PoP，通过后更新钥、模式和 epoch；失败回滚账户写入。新钥先签独立 `popDigest`，SDK 将 PoP 放入 `callData` 后冻结 UserOp，再由当前策略签 `D`。v0.7 `userOpHash` 覆盖 `callData`，外部改动 PoP 会改变 `userOpHash` 和 `D`，原有当前授权在验证期即失败，EntryPoint 不消费该操作的 nonce。验证期仍只验当前授权。默认先单独完成 A/T 准备，Legacy 注册只登记候选，再单独签发迁移；轮换为旧钥快验 + 新钥执行期快验，计算小计 `2 × 2.69M = 5.38M`，另计 H。两慢与一快一慢保留作预算对照。来源为规格 §7.3–7.6、§8.3、Step 1 §1、§6 与 Step 3 S2。

### Guardian Recovery

目标设计为三个实际独立的 Guardian、任意两个不同有效身份批准。`approvePQRecovery(request, guardianIndex, approval)` 用索引定位配置公钥并验签，按验签通过的该公钥 `pkHash` 为请求去重。同一 `pkHash` 的重复批准不计数。按同一请求摘要分笔批准，第 2 个有效身份批准时原子排队、启动时间锁，并将当前 `recoveryNonce` 锁定给唯一待执行请求。同 nonce 的另一请求在待执行期间提交即拒绝，即使新钥承诺不同。请求绑定 Guardian 集版本、恢复 nonce、账户、链、当前模式／epoch、替换目标和新钥承诺。时间锁到期、签名时间窗内且当前快照匹配时，恢复完成入口校验新钥材料与承诺并验一次新钥 PoP，原子替换缺失钥、撤销旧钥、递增 epoch。完成、有效取消或超时清理原子移除待执行请求并消费该 nonce；下一请求使用递增后的 nonce。事件记录每个有效批准、排队、取消和完成。

当前账户策略自身授权或当前 2-of-3 Guardian 多数可以取消待执行请求。Guardian 批准须绑定明确的取消动作及该待执行请求，计数沿用按身份去重。Hybrid／PQ 主钥丢失以致无法发普通交易时，Guardian 多数是唯一取消路径。时间锁提供其发现和取消恶意请求的响应窗口。策略变更使旧快照无法完成，仍须有效取消或在到期后清理以释放占位。Hybrid 丢任意一把钥时普通交易停摆，门槛恢复只替换缺失的 ECDSA 或 ML-DSA，保留另一把钥和 Hybrid 模式。Legacy 恢复只可换 ECDSA。PQ 恢复只可换 ML-DSA。

初始化与 `GuardianConfig` 强制三个 Guardian 公钥身份 `pkHash` 两两不等。新增或替换任一钥时，比较其 `pkHash` 与其余已配置的两把钥，任一相等即 revert；初始化完成时检查三组配对。执行期 PQ 迁移门禁要求三名 Guardian 均为人工配置、符合互异检查的 ML-DSA-44 身份，旧批准随策略变更失效。PQ 恢复有效强度 = min(主密钥, Guardian 门槛方案)。完整恢复启用前完成 Guardian 准备与逐个 PoP，现行主策略可经 Guardian 配置域更新单个 Guardian，成功时增加组版本与策略 epoch。若启用 Hybrid 下的 ECDSA Guardian，须逐个升级为 ML-DSA 后才能进入 PQ。

Phase 6 交付链上 `GUARDIAN_CONFIG` 和 PQ 迁移门禁。Guardian 在账户部署后逐个配置。PQ Guardian 使用 1,312 B ML-DSA-44 公钥和 2,420 B PoP。Phase 9R M5 支持 Legacy、Hybrid、PQ 三种模式。三名 Guardian 均须配置独立的 ML-DSA-44 密钥，其中两名分别提交 2,420 B 签名。Legacy 只能恢复槽位 1，PQ 只能恢复槽位 2。Hybrid 每次恢复一个槽位，两把密钥需依次发起两次独立恢复。槽位 1 提交 20 B 地址和 65 B ECDSA PoP，槽位 2 在两种存储模式下均提交 1,312 B 公钥和 2,420 B ML-DSA-44 PoP。本地桥与网页演示支持三种模式。签名服务保管 ML-DSA-44 密钥，负责所有模式的 Guardian 批准与取消，以及槽位 2 的新钥 PoP。槽位 1 的新钥由本地桥通过 CLI 的 ECDSA 密钥库生成并签署 PoP。来源为规格 §5.1、§7.7、§10.2–10.4 和 Step 1 §3、§6。[恢复设计](recovery-design.md)

### Phase 6/9 恢复端到端用例

- Hybrid／PQ 丢主钥：确认普通交易失败且用户无法自行推进 epoch。两名不同有效 Guardian 仍可排队，时间锁到期后用新钥 PoP 完成；核对旧钥撤销、模式保留、epoch 与恢复 nonce 各推进一次。
- 同 nonce 请求竞争：首个请求排队后，提交另一新钥承诺的同 nonce 请求，确认立即拒绝、无第二个待执行请求，且仅首个可完成。另核对有效取消及超时清理分别释放占位、消费 nonce 一次，旧请求不能再次执行。

## 本地常驻签名边界

选择 localhost HTTP，兼容现有 TypeScript CLI 与 Rust，便于跨 Windows 环境接入及复用，不需要逐次拉起子进程。首版仅允许本机原生 CLI，浏览器未来通过独立受信本地桥接评估。服务只绑定数值回环 `127.0.0.1`，精确接受 `Host: 127.0.0.1:<port>`，拒绝其他 Host、带 `Origin` 或 `Sec-Fetch-*` 的浏览器请求、预检与跨站来源，禁用 CORS、cookie 和代理转发。所有受保护接口要求进程启动时由 CSPRNG 生成的会话 Bearer token，经用户专属文件权限或继承的进程通道交给 CLI，轮换后旧 token 作废。签名走 POST JSON，限制长度与速率，日志隐去凭据与签名材料。禁止把 token 放进 URL、浏览器存储或日志。精确 Host 校验与数值地址防 DNS Rebinding，认证在请求处理前执行。

普通接口只收钥匙句柄和待确认交易的结构化字段，服务重建摘要并将账户、链、操作、目标及费用展示给用户确认。只返回公钥、签名或错误，明文私钥始终在进程内。禁止将私钥、种子、助记词写入日志、localStorage、前端状态或远程 API。CSPRNG 生成密钥，本地持久化用经审查的加密存储及 KDF。备份导出只通过用户在可信本地界面明确触发、看到安全警告并确认后的加密文件流程，HTTP 不暴露明文导出。本机用户／服务进程失陷仍是信任边界。来源为规格 §0.1、§4、§6.1、§6.3、§10.4 和 [威胁模型](threat-model.md)。

## Rundler 配置与 Gas 预算

Rundler workspace `0.11.0` 固定 `ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd`。核心私有池对 RPC 访问做鉴权与网络隔离，默认保留 tracer，`--unsafe` 仅允许单独记录的实验对照。将以下环境参数用于后续部署设计。内置 Ethereum 预置仍为 36M，必须覆盖，Anvil 链规则另设为目标硬分叉。`--max_verification_gas` 源码默认 5M，ADR-009 为较慢的验证实验配置 8M。Precheck 比较账户与 paymaster 验证限值之和，单笔实际填值以模拟为准。估算给 builder 预算留 100,000。默认 0.9 最大比率对应约 15.10M builder 预算，0.5 对应约 8.39M 择包目标。16.28M 即使没有超过链上交易 cap，也已高过该默认 builder 预算。来源为 Step 1 §5–6，[ADR-009](adr/ADR-009.md)。

```powershell
$env:MAX_VERIFICATION_GAS = '8000000'
$env:CHAIN_TRANSACTION_GAS_LIMIT = '16777216'
$env:CHAIN_BLOCK_GAS_LIMIT = '60000000'
rundler node --network dev --node_http http://127.0.0.1:8545 --rpc.host 127.0.0.1 --enabled_entry_points v0.7
```

| 验证器 | 固定提交 | ML-DSA-44 / 32 B 单验上游基准 |
|---|---|---|
| SKALE | `088fee22dcacfc788fbf79bcc1b62daf4f26a5cf` | 已预注册 2.69M gas，未预注册 5.76M gas |
| Fireblocks | `cca262b537a5ac2ee55efb427e5c61de0308e566` | 1,226,311 gas（约 1.23M），已部署并核验对应 blob |

来源为 Step 1 §2–3、§8。以上是锁定上游的测量口径，项目差分和 Gas 复测待核实。

| 项目 | Gas 参考值 | 约束与用途 |
|---|---:|---|
| 主网区块 Gas 上限 | 60,000,000（60M） | 2026-12-04 实测口径，区块 26,551,916 为 60,000,000，区块上限可变 |
| 单笔交易 Gas 上限 | 16,777,216（16.78M） | Fusaka / EIP-7825，单个 `handleOps` 也受上限约束 |
| 公共 canonical 验证上限基线 | 500,000 | Fireblocks、SKALE 快／慢、ZKNox 标准主线单验约为 2.45×、5.38×／11.52×、16.2×。公共运营商真实准入需实测 |
| SKALE 准备 A / T | 5.54M / 2.29M，共 7.83M | 可分开，合计约余 8.95M 给 H |
| SKALE `commitA` / `storeA` / `registerT` | 2.88M / 2.88M / 2.29M，共约 8.05M | 可分拆，合计约余 8.73M 给 H |
| Legacy 注册 / Legacy → Hybrid | 准备完成后均为一次快验 2.69M + ECDSA 和 H | 上游算式若把 A/T 与 PoP 算同笔，先准备后快验为 10.52M，先慢验后准备为 13.59M。项目采用分笔 |
| Hybrid → PQ | 2.69M + ECDSA 和 H | 当前两签足够，沿用 ML-DSA，不附带轮换 |
| PQ 钥轮换，已单独准备 A/T | 5.38M + H，Hybrid 另计 ECDSA | 验证 2.69M 与执行 2.69M 分别估算 |
| PQ 钥轮换，计入同笔准备 A/T 的预算对照 | 两快 13.21M / 一快一慢 16.28M / 两慢 19.35M | 余约 3.57M / 0.50M / 超约 2.57M。两慢必须拆分或预注册，一快一慢余量过小 |
| Fireblocks 准备 / 注册带 PoP / 轮换 | 约 4.11M / 5.34M / 6.56M | blob 逐钥部署，helper 和 verifier 一次性部署另算 |
| ZKNox 主线标准 SHAKE / 非标准 Keccak 变体 | 约 8.1M / 约 4.9M | 两种算法口径，4.9M 与 FIPS 204 Pure 不互操作。完整 ACVP 与精确注册 Gas 待核实 |
| arcii99 上界 | 单验 19,900,097，4-of-4 为 79,595,592 | 规格称 79.58M 的 4-of-4 项采用 Step 1 精确值，超 60M 区块上限，单验也超交易上限 |

H 含未计的基础费、calldata、EntryPoint、账户策略、Registry、执行和估算余量。上表依据 Step 1 §3、§5–6、§8，是预算推导。仅计单验加每笔 21,000 基础费，一个 16.78M bundle 的示例为 Fireblocks 13 次（余 814,173）、SKALE 已注册 6 次（余 616,216）、SKALE 未注册 2 次（余 5,236,216，且有 OP-041 条件）、ZKNox 标准 2 次（余约 556,216）。执行、calldata 和 builder 余量会降低实际容量。L2 主要改善经济性，准入是否放宽需实测。来源为规格 §9.5 与 Step 1 §5–6。

Phase 8 在相同输入、编译优化、硬分叉和冷暖条件下，比较 A/B 的完整 pk 冗余写入、槽位、导出／诊断读取与累计成本。两者正常验签共享同一 A/T 数据路径，不将存储策略当成验签基准的主变量。一次性准备的 runtime 共 `12,289 + 3,137 = 15,426 B`，直注册约 `5.54M + 2.29M = 7.83M` gas／钥，两者相同。旧 A 全冷的逐笔额外读为 `41 × 2,100 = 86,100 gas`，修订后为 `0 × 2,100 = 0`。同一未知开销项 `H其他` 下，含一次当前 PQ 快验的 A 验证小计从 `2,690,000 + 86,100 + H其他 = 2,776,100 + H其他` 变为 `2,690,000 + H其他`。预准备轮换的对照由 `5,380,000 + 86,100 + H其他` 变为 `5,380,000 + H其他`。这些式子只扣旧 A 的当前钥冗余读取；上表的上游单验、A/T 准备、轮换算式和 bundle 示例本来就不含这 41 次 SLOAD，H 不再为该读项预算。

按 ECDSA、ML-DSA、Hybrid 分别测验证、执行、calldata、`preVerificationGas` 与交易总成本。普通 PQ 的原始签名为 2,420 B，Hybrid 为 `2,420 + 65 = 2,485 B`，A/B 均不逐笔传公钥。全非零原始签名的 EIP-7623 标准数据项／floor 数据项分别为 `2,420 × 16 = 38,720 gas` 与 `2,420 × 40 = 96,800 gas`，Hybrid 为 `2,485 × 16 = 39,760 gas` 与 `2,485 × 40 = 99,400 gas`。实际使用整笔 ABI、真实零字节分布和执行成本。参见 [密码学规范的分区预算](cryptography.md#envelope-与-calldata-字节预算)。来源为规格 §9.2–9.5、Step 1 §6 与 Step 3 S1。

## 待核实

1. **Rust ↔ Solidity 差分实测**。两款 Rust 库与 SKALE 快／慢路径、Fireblocks 互验及负样例。Step 1 §2–4、§8。
2. **ERC-7562 真实 Bundler tracer**。已部署和未部署依赖的 canonical 验证轨迹，以及实际 opcode、槽位、代码哈希与验证帧归属。Step 1 §3、§5、§8。
3. **ZKNox 完整 ACVP**。主线 ML-DSA-44 完整 ACVP sigVer 及精确注册实测 Gas。Step 1 §3、§6、§8。
4. **Yellowpages 在线服务**。当前公开端点可用性与实际外部时间锚定状态。Step 1 §7–8。
5. **Bundler 端到端收包／打包**。目标链上实际注册、轮换、Gas 余量，以及私有和公共对照下的估算、收包、打包、入块。Step 1 §5–6、§8。
