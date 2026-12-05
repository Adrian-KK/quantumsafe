# QuantumSafe 密码学规范

依据规格 v2.0（`QuantumSafe_Project_Spec_v2.0.md`）与 Step 1 事实核查包（`step1-fact-check-package.md`）。核查日期为 2026-12-04。本文为 QuantumSafe Phase 1 Step 4 修订稿。

## FIPS 204 与算法参数

V1.0 的 PQ 签名为 Pure ML-DSA-44，ctx 为空，标准原始编码为公钥 1,312 B、展开私钥 2,560 B、签名 2,420 B。32 B Ethereum 应用摘要 `D` 是消息 `M`，传给 Pure API 的是原始 `D`，签名与验证接口内部各自得到 `M′ = 00 00 || D`（34 B）。一般形式是 `00 || u8(len(ctx)) || ctx || M`，ctx 最多 255 B。内部还计算 `tr = SHAKE256(pk, 64 B)` 和 `μ = SHAKE256(tr || M′, 64 B)`。HashML-DSA 是不同模式，使用 `01 || u8(len(ctx)) || ctx || DER_OID(PH) || PH(M)`。应用层 Keccak-256 与 ML-DSA 内部 SHAKE128/SHAKE256 各有用途。此设计确认 Pure API 字节互操作，FIPS 204 §5.4.1 的 approved hash/XOF 条件及应用／模块合规需单独评估。来源为规格 §2、§5.3、Step 1 §2–4 与 [NIST FIPS 204 Final 算法 2–5、7–8 和表 2](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf)。

| 验证器 | 固定提交 | ML-DSA-44 / 32 B 单验上游基准 |
|---|---|---|
| SKALE | `088fee22dcacfc788fbf79bcc1b62daf4f26a5cf` | 已预注册 2.69M gas，未预注册 5.76M gas |
| Fireblocks | `cca262b537a5ac2ee55efb427e5c61de0308e566` | 1,226,311 gas（约 1.23M），已部署并核验对应 blob |

来源为 Step 1 §2–3、§8。以上是锁定上游的测量口径，项目差分和 Gas 复测待核实。

### Rust ↔ Solidity 字节与接口对照

| 项 | `fips204 0.5.0`（主） | RustCrypto `ml-dsa 0.1.2`（独立对照） | 固定 Solidity 验证入口 |
|---|---|---|---|
| KeyGen 与 pk | `ml_dsa_44::try_keygen()`，向量可用 `KG::keygen_from_seed`。`SerDes::into_bytes()` 给出 1,312 B | `SigningKey::<MlDsa44>::generate()`（`Generate` trait）或 `from_seed`。`verifying_key().encode()` 导出 1,312 B | SKALE 用标准原始 pk。账户适配器先核对 pkHash 绑定，再以固定工厂和 pkHash 进已预注册验证。Fireblocks 使用同一 pk 派生并经核验的 blob 地址 |
| 默认实现使用的接口 | `sk.try_sign(&digest, &[])` 走 OS RNG（hedged）。可注入 CSPRNG | 普通 `Signer::try_sign(&digest)` 是空 ctx 确定性。hedged 用 `expanded_key().sign_randomized(&digest, &[], rng)` 并启用 `rand_core` | `verify(ML_DSA_44, pk, message, signature)` 的 `message` 为 32 B 原始 D。`IPQVerifier.verify(0x0101, pk, message, signature)` 同样走 Pure/空 ctx，`ParamSet` 的 44 值为 0，与 `0x0101` 分属两套枚举 |
| 可复现向量 | `sk.try_sign_with_seed(&[0u8; 32], &digest, &[])` | `expanded_key().sign_deterministic(&digest, &[])` | 两种签名模式共用验证接口。Fireblocks `verify(pkBlob, message, signature)` 同样传 D |
| 签名与本地验签 | 固定数组 2,420 B，`pk.verify(&digest, &sig, &[])` | `Signature::encode()` 为 2,420 B，`vk.verify_with_context(&digest, &[], &sig)` 或空 ctx 的 `Verifier` | 传同一原始签名字节。Phase 4 用两库的向量验证 SKALE 快／慢、账户适配器和 Fireblocks，并单独改变 D、pk、签名、ctx 及参数集检查拒绝 |
| 编码禁区 | 直接将 32 B byte slice 传入 Pure API | 普通 `Signer` 或显式 Pure 接口 | 禁止传十六进制文本、显式加 `00 00`、EIP-191 前缀、HashML-DSA、内部 `μ` 或自行替换 SHAKE |

生产方向的密钥生成和 hedged 随机数使用 CSPRNG。确定性方式用于可复现样本，同一验证器应接受正常的 hedged 和确定性签名。Phase 4 对照同一固定密钥、D 与签名，随后比较独立 Rust 对每个签名的接受结果。随机签名字节之间无需相等。兼容性为源码对照结论，跨实现运行证据待核实。来源为 Step 1 §2–4、§8。

## SignatureEnvelope v1

逻辑结构按以下顺序编码。`version = 1`。`mode` 使用 Legacy `1`、Hybrid `2`、Post-Quantum `3`。Legacy 的 `keyId` 为零，即使有已登记但未启用的候选钥。Hybrid／PQ 的 `keyId` 为当前活跃的稳定 PQ keyId。`policyEpoch` 必须等于链上当前值。

```text
SignatureEnvelope = (
  uint8   version,
  uint8   mode,
  bytes32 keyId,
  uint64  policyEpoch,
  uint48  validAfter,
  uint48  validUntil,
  bytes   ecdsaSignature,
  bytes   mldsaSignature
)

userOp.signature = abi.encode(SignatureEnvelope envelope)
```

| 位置 | 规范长度及规则 |
|---|---|
| `ecdsaSignature` | Legacy／Hybrid 精确 65 B，PQ 必须为空 |
| `mldsaSignature` | Hybrid／PQ 精确 2,420 B，Legacy 必须为空 |

采用标准 Solidity ABI。顶层一个动态 tuple 偏移，内层八个头部词后依次为两个签名的长度和值，动态尾按 32 B 对齐、零填充。数值为大端、左侧零填充的 32 B ABI 字，`address` 为高 12 B 全零的地址字，`bytes32` 按正常顺序写入。解析首先限制 `userOp.signature` 至多 2,880 B，再按模式收紧。管理 payload 另按操作的规范 ABI 验长。任何动态内存复制前均检查偏移、长度、对齐、边界和溢出，随后检查字段合法性及规范重编码的一致性。拒绝未知版本、mode 与链上策略不符、类型高位填充或动态填充非零、非规范偏移、重叠尾部和多余尾字节。格式错误安全终止，签名错误返回 v0.7 失败标志。`uint48 validAfter` 是对规格 §5.2 的有意扩展，与 EntryPoint 验证时间窗的双端点语义对齐。来源为规格 §5.2、§8.3、Step 1 §1–2 和本稿编码决策。

EntryPoint 锁定 v0.7.0（`7af70c8993a6f42973f520ae0752386a5032abe7`），主网与 Sepolia 同址 `0x0000000071727De22E5E9d8BAf0edAc6f37da032`。以最低有效位为 bit 0，`validationData` 的 aggregator / 签名状态占 [0,159]，`validUntil` 占 [160,207]，`validAfter` 占 [208,255]。低 160 位为 `0` 表示验证成功，`1` 表示签名失败，其他值表示聚合器地址。`validUntil = 0` 表示永不过期（解码为 `2^48−1`），`validAfter = 0` 表示立即生效。EntryPoint 接受 `validAfter ≤ block.timestamp ≤ validUntil`。来源为 Step 1 §1。

时间顺序按解码后的上限校验，传入摘要和 `validationData` 的是信封中原始 48 位数值。两个编码有同等实际截止效果时也不会被签名验证相互替代。等价打包表达式为 `uint256(uint160(aggregator)) | (uint256(validUntil) << 160) | (uint256(validAfter) << 208)`。Phase 5 验收零值、精确两端点、早于／晚于窗口及反向区间，交给 EntryPoint 做可执行时间判定。账户验证帧不读取 `block.timestamp`。独立恢复交易在执行帧自己核对有效窗与时间锁。

## signingDigest 与 ECDSA

账户从锁定的 EntryPoint v0.7 接受 `userOpHash`。其 `getUserOpHash` 绑定 packed UserOp 的非签名字段、EntryPoint 和 chainId。`userOp.signature` 只承载当前授权信封。管理操作的 `newKeyPoP` 与新钥材料同处 `userOp.callData`，由 `userOpHash` 绑定。账户额外明确绑定信封的全部控制字段，按下列 11 个固定 ABI 字编码。域标签为大小写敏感 UTF-8 字符串，`protocolDomain = keccak256(bytes(label))`。具体 label 由受签的操作编号派生。

```text
D = keccak256(abi.encode(
  bytes32 protocolDomain,
  uint256 chainId,
  address account,
  address entryPoint,
  bytes32 userOpHash,
  uint8   version,
  uint8   mode,
  bytes32 keyId,
  uint64  policyEpoch,
  uint48  validAfter,
  uint48  validUntil
))
```

Rust 按同一字段次序拼接 11 个大端、32 B ABI 字（352 B），用 Ethereum Keccak-256，禁止 `abi.encodePacked` 或 SHA3-256 替代。当前授权的 ECDSA 与 ML-DSA 签同一份 32 B `D`，管理操作的新钥签独立的 `popDigest`。ECDSA 用 secp256k1 的 65 B `r || s || v`，要求 `v ∈ {27,28}`、low-s。链上复用 OpenZeppelin `ECDSA.tryRecover(D, signature)`，只接受无错误且非零的预期 signer 地址。拒绝 high-s、紧凑 64 B 和恢复失败，避免重编码或手写恢复逻辑。此处是对 32 B `D` 的应用层 `ecrecover`，EIP-155 适用于交易签名；`v` 不编码 chainId，跨链重放保护来自 `D` 显式绑定的 chainId 及其 `userOpHash`。链下使用可签原始 digest 的接口，签名后可规范化 provider 的 `v` 表示，禁止二次哈希、EIP-191 `personal_sign` 和额外 EIP-712 前缀。来源为规格 §5.2–5.3、Step 1 §1–2 及 [OpenZeppelin ECDSA 源码](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/v5.0.0/contracts/utils/cryptography/ECDSA.sol)。

## 管理操作域分离

`userOp.callData = IAccountExecute.executeUserOp.selector || abi.encode(uint8 operation, uint8 expectedMode, bytes32 expectedKeyId, uint64 expectedEpoch, bytes payload)`。模式、活跃 keyId 和 epoch 出现在操作体和信封中，两处必须匹配链上状态。操作体用固定 selector、类型和同样的规范 ABI 校验。普通操作编号 `0`，域标签为 `QuantumSafe.UserOp.v1`，payload 为 `abi.encode(address to, uint256 value, bytes data)`。管理操作在 payload 中采用下表的固定字段次序。`newKeyPoP` 与新钥材料同处 payload；已有候选钥的迁移通过受签的记录引用候选，无需重传公钥。ML-DSA PoP 精确 2,420 B，ECDSA PoP 精确 65 B，Hybrid → PQ 的 `newKeyPoP` 必须为空。

| 操作与域标签 | payload 与授权 |
|---|---|
| `1` 注册，`QuantumSafe.Register.v1` | `abi.encode(bytes32 candidateKeyId, uint64 expectedCandidateVersion, uint16 newAlgorithm, bytes32 newKeyHash, bytes newPublicKey, bytes newKeyPoP)`。初次登记用版本 0，替换候选用当前候选版本。新算法为 `0x0101`，newKeyHash 为原始 pk 的 Keccak-256。当前 Legacy ECDSA 授权，候选 ML-DSA 签独立注册 PoP 摘要。 |
| `2` 迁移，`QuantumSafe.Migrate.v1` | `abi.encode(uint8 fromMode, uint8 toMode, bytes32 targetKeyId, uint64 targetKeyVersion, bytes32 targetKeyHash, uint64 guardianSetVersion, bytes newKeyPoP)`。Legacy → Hybrid 针对已登记候选，由当前 ECDSA 授权，候选 ML-DSA 签独立迁移 PoP 摘要。Hybrid → PQ 沿用当前 ML-DSA，由当前 ECDSA 与 ML-DSA 签同一 D，且执行时 Guardian 组版本与三名 ML-DSA Guardian 配置须满足算法及 `pkHash` 两两不等的门禁。 |
| `3` 轮换，`QuantumSafe.Rotate.v1` | `abi.encode(uint8 targetSlot, bytes32 currentKeyHash, uint64 expectedPQKeyVersion, uint16 newAlgorithm, bytes32 newKeyHash, bytes newKeyMaterial, bytes newKeyPoP)`。ECDSA 使用槽 1、项目算法 ID `0x0001` 和 20 B 地址，其 hash 为地址的 Keccak-256。ML-DSA 使用槽 2、`0x0101` 与原始 pk。Phase 6 中 Legacy 只许槽 1，由当前 ECDSA 授权，候选 PQ 替换走 `REGISTER`。Hybrid 双签可轮换槽 1 或 2。PQ 只许槽 2，由当前 ML-DSA 授权。新钥均签独立轮换 PoP。 |
| 独立恢复，`QuantumSafe.Recover.v1` | 采用下方独立恢复摘要。2-of-3 Guardian 批准及新主钥 PoP 均使用 `recoveryDigest`，账户按模式、角色和预期状态分别验证。此路径为中继交易。 |

Phase 6 Guardian 配置操作编号为 `4`，域为 `QuantumSafe.GuardianConfig.v1`，payload 为 `abi.encode(uint64 expectedGuardianSetVersion, uint8 guardianIndex, uint16 newAlgorithm, bytes32 newKeyHash, bytes newKeyMaterial, bytes newKeyPoP)`。现行主策略在验证期授权，一次更新一个 Guardian，新 Guardian 在执行期提供独立配置 PoP。算法与材料编码沿用轮换规则，PQ 配置强制 ML-DSA-44。配置成功同时增加 Guardian 集版本和策略 epoch。

### 管理 UserOp 的 PoP 摘要

```text
popDigest = keccak256(abi.encode(
  bytes32 popDomain,
  uint256 chainId,
  address account,
  bytes32 newKeyHash,
  bytes32 targetKeyId,
  uint64 targetKeyVersion,
  uint64 expectedEpoch
))
```

`popDomain = keccak256(bytes(label + ".PoP"))`，其中 `label` 为该操作上文所列的域标签，`.` 及大小写固定。复用 `callData` 的 `expectedEpoch`，使旧策略的 PoP 失效。七个定长 ABI 字共 `7 × 32 = 224 B`。ML-DSA 和 ECDSA 使用上文的原始 32 B 摘要签名规则，新钥哈希、算法和可用签名类型受各操作 payload 与目标角色约束。

| 操作 | `newKeyHash` 来源 | `targetKeyId` | `targetKeyVersion` |
|---|---|---|---|
| 注册 | `newKeyHash` | `candidateKeyId` | `expectedCandidateVersion` |
| Legacy → Hybrid | `targetKeyHash`，须等于登记值 | `targetKeyId` | `targetKeyVersion` |
| 轮换 | `newKeyHash` | ML-DSA 用 `expectedKeyId`；ECDSA 用 `bytes32(0)` 表示 ECDSA 目标槽 | `expectedPQKeyVersion` |
| Guardian 配置 | `newKeyHash` | `bytes32(uint256(guardianIndex))` | `expectedGuardianSetVersion` |

SDK 先计算 `popDigest` 并取得新钥 PoP，再编码 `callData`、冻结 UserOp 并读取 `userOpHash`，最后由当前策略签 `D`。`popDigest` 不含 `userOpHash`，因此 PoP 字节写入 `callData` 不会产生哈希循环；签含 `userOpHash` 的 `D` 才会让该 PoP 依赖自身。外部改动 PoP 字节会改变 `userOpHash` 和 `D`，保留的当前授权在验证期即失败，不消费 EntryPoint nonce。执行期按已认证操作的当前快照验一次新钥 PoP。

### Envelope 与 calldata 字节预算

令 `pad32(n) = 32 × ceil(n / 32)`，动态 `bytes` 尾为 `32 + pad32(n)`。分区按 ABI 头部与数据尾分别计量，数字均为 B。

| 字段 | 逐字段算式 | 修订落点及预算 |
|---|---|---|
| `version`、`mode`、`keyId`、`policyEpoch`、`validAfter`、`validUntil` | `6 × 32 = 192` | `signature` 内层静态字 |
| `ecdsaSignature`、`mldsaSignature` 偏移 | `2 × 32 = 64` | `signature` 内层头部共 `192 + 64 = 256` |
| ECDSA 签名尾 | `32 + pad32(65) = 128`，空值 `32` | `signature` |
| ML-DSA 签名尾 | `32 + pad32(2,420) = 2,464`，空值 `32` | `signature` |
| `envelope` 顶层偏移 | `1 × 32 = 32`；旧三字段头 `3 × 32 = 96` | `signature`，减少 `64` |
| 旧 B 的逐笔验签公钥尾 | `32 + pad32(1,312) = 1,344` | S1 删除；注册／轮换／配置的新钥材料仍在 `callData` |
| 管理操作新钥材料尾 | ML-DSA `32 + 1,312 = 1,344`；ECDSA `32 + pad32(20) = 64` | `callData` 原有材料，迁移引用候选或当前钥 |
| `newKeyPoP` 尾 | ML-DSA `32 + pad32(2,420) = 2,464`；ECDSA `32 + pad32(65) = 128`；空值 `32` | ML-DSA 的 `signature` 尾减少 `2,464`，`callData` 尾增加 `2,464`。管理 payload 新增一个 `32` B 偏移，独立于尾的迁移 |

信封内层最大值（Hybrid）为 `256 + 128 + 2,464 = 2,848`。区分以下长度口径。

- **原评审外层上界 6,752 B** 保留为信封与两段可变材料的保守预算。原式为 `96 + 2,848 + 1,344 + 2,464 = 6,752`；将 PoP 尾分区后，同一账本是 `signature (96 + 2,848 + 1,344 = 4,288) + callData PoP 尾 2,464 = 6,752`。
- **修订后的实际 `signature`** 为 Legacy `32 + 256 + 128 + 32 = 448`、Hybrid `32 + 256 + 128 + 2,464 = 2,880`、PQ `32 + 256 + 32 + 2,464 = 2,784`。分区重算后，实际 `signature` 加新钥材料和 PoP 两段动态尾的上界为 `2,880 + 1,344 + 2,464 = 6,688 ≤ 6,752`。该口径不重复计入旧 B 的验签公钥。
- **实际完整管理 `callData`** 在 payload 之外还有 `4 + 5 × 32 + 32 = 196`，分别为 selector、操作头和 payload 长度字。以下 payload 均已按 32 B 对齐。完整 `signature + callData` 还含操作头和新钥字段偏移，因此 ML-DSA 轮换的 Hybrid 路径可达 7,108 B；完整交易还包含其他字段。

| 管理路径 | payload | 完整 `callData` | 加该模式的 `signature` |
|---|---:|---:|---:|
| Legacy 注册 ML-DSA | `6 × 32 + 1,344 + 2,464 = 4,000` | `196 + 4,000 = 4,196` | `4,196 + 448 = 4,644` |
| Legacy → Hybrid | `7 × 32 + 2,464 = 2,688` | `196 + 2,688 = 2,884` | `2,884 + 448 = 3,332` |
| Hybrid → PQ | `7 × 32 + 32 = 256` | `196 + 256 = 452` | `452 + 2,880 = 3,332` |
| Hybrid／PQ 轮换 ML-DSA | `7 × 32 + 1,344 + 2,464 = 4,032` | `196 + 4,032 = 4,228` | Hybrid `4,228 + 2,880 = 7,108`；PQ `4,228 + 2,784 = 7,012` |
| Hybrid 轮换 ECDSA | `7 × 32 + 64 + 128 = 416` | `196 + 416 = 612` | `612 + 2,880 = 3,492` |
| Guardian 配置 ML-DSA | `6 × 32 + 1,344 + 2,464 = 4,000` | `196 + 4,000 = 4,196` | 最大 `4,196 + 2,880 = 7,076` |
| Guardian 配置 ECDSA（若启用） | `6 × 32 + 64 + 128 = 384` | `196 + 384 = 580` | 最大 `580 + 2,880 = 3,460` |

EIP-7623 对事务的整段 calldata 计 `tokens = 零字节数 + 4 × 非零字节数`，标准数据项为 `4 × tokens`，floor 数据项为 `10 × tokens`。单独搬移同一 PoP 尾不改变零／非零字节的数量，其 floor 贡献不变，按全非零保守估算为 `2,464 × 40 = 98,560 gas`。6,752 B 原分区预算的全非零 floor 数据项仍为 `6,752 × 40 = 270,080 gas`。实际整笔重编码还涉及 S1 删减、偏移、长度及头部的变化，Phase 8 按完整交易真实字节分布重算，基础费与执行项按交易规则比较。

### recoveryDigest 与恢复请求

恢复经独立公开中继交易提交，`recoveryDigest` 不含 `userOpHash`。Guardian 配置前提是初始化与 `GuardianConfig` 强制三个公钥 `pkHash` 两两不等；新增／替换任一公钥时与其余两把钥比较，相等即 revert。`version = 1`，Legacy 的 `activeKeyId` 为零。`targetSlot`、算法和新钥编码同轮换，`newKeyHash` 须与完成时提交的新钥材料一致，新钥仍须独立于其余主钥和 Guardian 身份。`policyEpoch`、`guardianSetVersion`、`recoveryNonce` 须匹配当前策略。`approvePQRecovery` 以 `guardianIndex` 定位已配置公钥并验签；相同恢复摘要按验签通过的公钥 `pkHash` 对 Guardian 身份去重，同一 `pkHash` 再批准不计数。

达门槛的批准原子排队并将 `recoveryNonce` 锁定给唯一待执行请求。同 nonce 的第二个请求在待执行期间提交即拒绝。`executeAfter` 自排队时间起算，批准和完成均适用签名时间窗，完成还须经过时间锁且状态快照仍匹配。完成、有效取消或超时清理原子释放占位并消费 nonce，下一请求用递增后的 nonce。当前账户策略或当前 2-of-3 Guardian 多数授权可取消，Guardian 批准须绑定取消动作和该请求。丢钥而无法用账户现行策略时，由 Guardian 多数在时间锁窗口内响应；策略变更后的旧快照不能完成。

```text
recoveryDigest = keccak256(abi.encode(
  bytes32 keccak256(bytes("QuantumSafe.Recover.v1")),
  uint256 chainId, address account, address entryPoint,
  uint8 version, uint8 mode, bytes32 activeKeyId, uint64 policyEpoch,
  uint64 guardianSetVersion, uint64 recoveryNonce,
  uint8 targetSlot, bytes32 currentKeyHash, uint64 expectedPQKeyVersion,
  uint16 newAlgorithm, bytes32 newKeyHash, uint48 validAfter, uint48 validUntil
))
```

普通和管理 UserOp 共享 EntryPoint nonce 及策略 epoch 防重放。即使同一 keyId 稳定，轮换后的版本、公钥哈希与 epoch 仍会改变。公开准备 A/T 的 CREATE2 发布没有账户授权能力。上游 Registry 的 EIP-712 旧钥轮换域独立于本项目的轮换摘要。来源为规格 §5.3、§7.3–7.8、Step 1 §1–3、§6、§8 及 [系统架构](architecture.md)。

## 待核实

1. **Rust ↔ Solidity 差分实测**。两款 Rust 库与 SKALE 快／慢路径、Fireblocks 互验及负样例。Step 1 §2–4、§8。
2. **ERC-7562 真实 Bundler tracer**。已部署和未部署依赖的 canonical 验证轨迹，以及实际 opcode、槽位、代码哈希与验证帧归属。Step 1 §3、§5、§8。
3. **ZKNox 完整 ACVP**。主线 ML-DSA-44 完整 ACVP sigVer 及精确注册实测 Gas。Step 1 §3、§6、§8。
4. **Yellowpages 在线服务**。当前公开端点可用性与实际外部时间锚定状态。Step 1 §7–8。
5. **Bundler 端到端收包／打包**。目标链上实际注册、轮换、Gas 余量，以及私有和公共对照下的估算、收包、打包、入块。Step 1 §5–6、§8。
