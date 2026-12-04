# QuantumSafe Phase 1 · Step 1 选型与事实核查包

**核查日期：2026-12-04（Asia/Shanghai）**。覆盖规格 §0–2、§5–8、§9.5、§10、§12 Phase 1、§15–16 的 Step 1 事项。下文的「已核实」指直接查得规范、固定提交的实现或测试、维护者发布的测量值，或读取链上数据。Gas 均保留发布者的测量口径。本轮为只读核查，端到端验签、交易打包、差分测试和整条 ERC-7562 调用轨迹留待项目实现后验证。公开规范、发布稿和链上记录以版本、日期、区块或交易标识定位，无 Git 对象时 SHA 记为不适用。

## 1. EntryPoint v0.7 与 EIP-7702（ADR-011 / 012）

**结论：V1.0 使用 v0.7.0 作为 EntryPoint 基线。** `git ls-remote` 将注释标签解析为代码提交 `7af70c8993a6f42973f520ae0752386a5032abe7`。官方发布的 v0.7 地址为 `0x0000000071727De22E5E9d8BAf0edAc6f37da032`。主网和 Sepolia 的链上部署均在这一地址，用公共 RPC 的 `eth_getCode` 读取均返回 16,035 字节。该提交下两份 `deployments/*/EntryPoint.json` 仍记载 v0.6 的 `0x5FF137…2789`，应以发布记录和链上部署为准。核查日期 2026-12-04。[v0.7 官方发布][ep7rel]、[主网部署交易][epL1]、[Sepolia 部署交易][epSep]、[主网旧 artifact][epold1]、[Sepolia 旧 artifact][epold2]、[主网 RPC][node]、[Sepolia RPC][sepnode]

`PackedUserOperation` 按声明顺序有 9 项。账户接口及位布局均来自 v0.7 锁定提交。[结构声明][epstruct]、[IAccount][epaccount]、[UserOperationLib][eplib]、[Helpers][eph]、[EntryPoint][epcore]

| 字段 | Solidity 类型 | 编码 |
|---|---|---|
| `sender` | `address` | 账户地址 |
| `nonce` | `uint256` | EntryPoint nonce |
| `initCode` | `bytes` | 工厂地址与工厂 calldata，已部署普通账户可为空 |
| `callData` | `bytes` | 账户执行数据 |
| `accountGasLimits` | `bytes32` | 高 128 位 `verificationGasLimit`，低 128 位 `callGasLimit` |
| `preVerificationGas` | `uint256` | UserOp 承担的预验证开销 |
| `gasFees` | `bytes32` | 高 128 位 `maxPriorityFeePerGas`，低 128 位 `maxFeePerGas` |
| `paymasterAndData` | `bytes` | 非空时为 20 B paymaster、16 B `paymasterVerificationGasLimit`、16 B `paymasterPostOpGasLimit`、后续数据 |
| `signature` | `bytes` | 账户解释的签名数据 |

```solidity
function validateUserOp(
    PackedUserOperation calldata userOp,
    bytes32 userOpHash,
    uint256 missingAccountFunds
) external returns (uint256 validationData);
```

`validationData` 以最低有效位为 bit 0。**[0,159]** 是 aggregator 或签名状态（`0` 表示账户验签成功，`1` 表示签名失败，其他地址表示聚合器）。**[160,207]** 是 `uint48 validUntil`，编码 0 解码为 `2^48−1`。**[208,255]** 是 `uint48 validAfter`。EntryPoint 的时间判断接受两个端点，即 `validAfter ≤ block.timestamp ≤ validUntil`。`getUserOpHash` 计算 `keccak256(abi.encode(userOp.hash(), address(this), block.chainid))`，已绑定链和 EntryPoint。内层哈希覆盖除 `signature` 外的字段。因此规格中的账户域和签名信封时间仍由账户规则绑定。[Helpers][eph]、[EntryPoint][epcore]、[UserOperationLib][eplib]

EIP-7702 引入类型 `0x04` 的交易，靠 EOA 的 secp256k1 授权元组设置或清除委托。委托指示器为 `0xef0100 || 实现地址`，委托代码可在 EOA 原地址的上下文运行。EntryPoint **v0.8.0**（代码提交 `4cbc06072cdc19fd60f285c5997f4f7f57a588de`，地址 `0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108`）原生处理 `0x7702` 标记、委托地址绑定的 `initCode` 哈希和委托账户初始化，并切换到 EIP-712 UserOp 哈希。v0.7 的工厂初始化和哈希路径没有这些原生语义。链已启用 7702 与 EntryPoint/Bundler 支持上述原生 UserOp 流程是两个检查点。[EIP-7702（固定快照）][e7702]、[v0.8 官方发布][ep8rel]、[v0.8 EntryPoint][ep8core]、[Eip7702Support][ep7702]、[ERC-4337 授权流程][erc4337]

规格的核心实验可在新建智能账户内完成 Legacy → Hybrid → PQ，外部 EOA 用户若需迁入，则部署智能账户并迁移资产或授权。7702 会保留原 EOA 地址，也保留协议层由原 EOA 密钥签发新委托的入口。即使委托账户的 UserOp 已采用 PQ-only，账户策略也无法撤销这项协议权限。若把 EOA 原地址委托提升为研究目标，按项目的两版选项改锁 v0.8，并先验收目标链的 7702 授权交易、Bundler 的授权元组和 v0.8 路由、委托地址绑定与初始化、跨链/重放、旧 ECDSA 密钥仍可重委托的威胁边界。Bundler 单独验证已存在委托代码与原生携带授权的流程。版本选择不依赖「v0.8 工具还不成熟」这类会变化的判断，两款核查对象已有 v0.8 相关实现。[EIP-7702][e7702]、[v0.8 EntryPoint][ep8core]、[Rundler 版本支持][runep]、[Alto v0.8 构建入口][altoroot]

## 2. FIPS 204 与验证器字节级对齐（ADR-010）

**结论：项目的 32 字节应用摘要 D 是 Pure ML-DSA-44 的消息 M，ctx 为空，签名端与验证端的内部消息字节均为 `00 00 || D`，共 34 B。** NIST FIPS 204 Final，2024-08-13，DOI `10.6028/NIST.FIPS.204`，SHA 不适用。核查日期 2026-12-04。[NIST 原文，算法 2–5、7–8 及表 2][nist]

- Pure ML-DSA（算法 2–3）对前缀字节应用 `BytesToBits` 后拼接消息位串。对于字节对齐输入，可写作 `M′ = 0x00 || u8(len(ctx)) || ctx || M`。ctx 是最多 **255 字节**的字节串，长度用单字节表达，空串长度为 0。签名输入超过长度时返回错误，验证算法也检查该条件。
- HashML-DSA（算法 4–5）使用 `M′ = 0x01 || u8(len(ctx)) || ctx || DER_OID(PH) || PH(M)` 的字节序列再转为位串。OID 包括 DER 标签和长度。标准给出 SHA-256、SHA-512、SHAKE128 等例子。两种签名共享 KeyGen，签名域分隔不同。标准的 hedged 模式使用新鲜 32 B `rnd`，确定性模式用 32 个零字节，同一验证接口接受两种模式产生的合法签名。
- ML-DSA-44 的标准原始公钥 **1,312 B**、展开私钥编码 **2,560 B**、签名 **2,420 B**。D 作为 32 个原始字节传递，双方各自的 Pure API 负责加入两个前缀字节。十六进制 ASCII、EIP-191 消息前缀、显式传入 `00 00 || D`、HashML-DSA、直接传入内部 `μ` 都会改变签名输入。验签内部的 `tr = SHAKE256(pk, 64 B)` 和 `μ = SHAKE256(tr || M′, 64 B)` 与应用摘要 Keccak-256 分属不同层。FIPS 204 §5.4.1 对应用层先哈希且要保持同等安全强度规定了 approved hash/XOF 的条件。这里确认的是 FIPS 204 的 Pure 接口和字节互操作，Ethereum Keccak-256 的使用本身不构成整套应用或密码模块的 FIPS 认证。[NIST 原文][nist]

| 锁定验证器 | 外部输入及长度 | 验证侧域分离 |
|---|---|---|
| SKALE `088fee22dcacfc788fbf79bcc1b62daf4f26a5cf` | `verify(ML_DSA_44, pk, message, signature)` 用标准 pk 与签名。`message` 为动态字节串，32 B 为 README 推荐及项目固定长度。也可走 `IPQVerifier` 算法 ID `0x0101`。 | 两个公开 verifier 入口均固定 Pure / 空 ctx。库另有支持非空 ctx 的独立入口。快慢路径对同一消息使用同样前缀。 |
| Fireblocks `cca262b537a5ac2ee55efb427e5c61de0308e566` | `verify(pkBlob, message, signature)`，`signature` 恰为 2,420 B。链上公钥参数换成从同一 1,312 B pk 派生并注册的 blob 地址。`message` 可变长，发布 benchmark 的 `FFI_MSG` 为 32 B。 | `_computeMu` 的输入为 64 B `tr`、两个零字节、原始消息。接口无 ctx 参数。734 B 消息触发等价 SHAKE 路径切换，项目的 32 B 走批量路径。 |

同一份 Rust 标准签名及公钥可配对这两个接口，Fireblocks 额外需要对应 blob。`fips204::ml_dsa_44` 用 `sk.try_sign(&digest, &[])` 或确定性 `sk.try_sign_with_seed(&[0u8; 32], &digest, &[])`。RustCrypto 用 `SigningKey::<MlDsa44>` 的普通 `Signer`，或以 `expanded_key().sign_randomized(&digest, &[], rng)` 得到 hedged 签名。此处兼容性来自源码和标准的逐字节对照，Phase 4 需用同一固定密钥、D、签名在 SKALE 两条路径及 Fireblocks 逐一实测，并用消息、公钥、签名和 ctx 的单项变化检查拒绝行为。[SKALE verifier / 库][skver]、[SKALE MLDSA][sklib]、[Fireblocks verifier][fbver]、[Fireblocks 32 B 测试][fbe2e]、[fips204 Signer][fipstraits]、[RustCrypto SigningKey][rustsign]

## 3. 链上验证器源码与 commit 锁定（ADR-010）

**核查日期 2026-12-04。** 下表 SHA 由 `git ls-remote <url> HEAD` 核对，日期是上游 HEAD 的提交时间（UTC）。锁定用于后续可复现比较，Gate 选择见 §8。基准数字是验签调用或维护者指明的测量段。

| 候选 | 锁定提交、最近提交 | 许可 / 审计 | ML-DSA-44 证据 |
|---|---|---|---|
| SKALE `mldsa-solidity`，规格首选参考 | `088fee22dcacfc788fbf79bcc1b62daf4f26a5cf`，2026-10-08 | MIT，README 声明未审计 | 32 B：预注册 **2.69M**，未注册 **5.76M**。README 报告每增加 136 B 约 +89k gas，`IPQVerifier` 包装增加约 144–184 gas。NIST ACVP sigVer 的 44/65/87、外部 Pure/内部接口及正反样例，另有 dilithium-py 1.4.0 差分。 [README][skread]、[提交][skcommit]、[LICENSE][sklicense]、[测试][sktest]、[Foundry 设置][skfoundry] |
| Fireblocks `evm-ml-dsa-verifier` | `cca262b537a5ac2ee55efb427e5c61de0308e566`，2026-09-02 | 自有实现 MIT，vendored 文件保留各自许可，README 声明未审计及未获独立密码学审查 | 32 B：**1,226,311 gas**，`test_e2e_10` 的验签调用段，solc 0.8.30 via IR / 10,000 runs / Osaka。上游报告 320 个测试，含 ACVP、Wycheproof、KAT、fuzz，另有 Z3/Lean 的算术与编码证明。官方 sigVer 中需非空 ctx 的正例作为本入口的拒绝样例，空 ctx 的接受覆盖来自相应 sigGen 与仓库派生样例。 [README][fbread]、[提交][fbcommit]、[LICENSE][fblicense]、[测试][fbe2e]、[覆盖说明][fbsafety]、[Foundry 设置][fbfoundry] |
| ZKNoxHQ `ETHDILITHIUM` | `f9f4fe1d84e68304b425e054c273c276fe44ba11`，2026-09-16 | MIT，锁定 README 声明实验性、未审计 | **约 8.1M** 对应 NIST/SHAKE 的 `ZKNOX_dilithium`。Fireblocks 同仓编译其 vendored 参考版报告 **8,094,831**。**约 4.9M** 对应改变哈希的 `ZKNOX_ethdilithium`，通过的是 MLDSAETH KAT。两者不同，不能作为同一标准 ML-DSA-44 的区间。NIST 入口有上游自述通过的 NIST MLDSA KAT 和测试代码。锁定主分支 44 的完整 ACVP sigVer 套件通过情况待核实。 [README][zkread]、[提交][zkcommit]、[LICENSE][zklicense]、[基准源码][zkbench]、[KAT][zkkat]、[Fireblocks A/B][fbexpl] |

ZKNox 的额外实验分支 `exp/packed-verifier` 由 `ls-remote` 确认为 `f85ca80c446c2d59fcd68b5efe565275599bb1f9`。主分支 README 对该分支列出标准 44 的较早结果 **1,196,707 gas**，分支 HEAD 的提交说明更新为 **1,189,532 gas**，并报告 70/70 测试。它使用额外的 Keccak-f helper，属于独立实验快照。§6 对主分支的计算使用 8.1M，且列出实验分支口径以便对照。[ZKNox 主 README][zkread]、[实验分支提交][zkexp]、[实验分支测量说明][zkversion]

| 实现 | 预计算、可信来源和存储 | SHAKE 与验签期 EVM 行为 |
|---|---|---|
| SKALE | ML-DSA-44 的 `A` runtime `STOP || Â` **12,289 B**，`T` runtime `STOP || tr || NTT(t1·2^d)` **3,137 B**。用工厂、参数集和 `keccak256(pk)` 派生确定性 CREATE2 地址。`registerA` / `registerT` 工厂计算，约 **5.54M / 2.29M**。`commitA` / `storeA` 约各 **2.88M**，上链计算承诺，提交的 A 数据必须与承诺匹配。87 的 A 因 EIP-170 需分片。 | Solidity/Yul 内置 Keccak-f[1600] 构造 SHAKE128/256。`_verify → MLDSAKeys.load → isRegistered` 首先以 `EXTCODESIZE` 查 T，T 正常时继续查各 A。未部署数据地址是 OP-041 的直接检查点，合约自身仍可回退全量计算。快路径用 `EXTCODECOPY` 读取已部署 runtime；可选 key registry 自身的存储读取和代码读取需另看调用栈。预计算写入路径会部署合约，单独审查验证期创建规则。 [verifier][skver]、[工厂][skfactory]、[库][sklib]、[registry][skregistry] |
| Fireblocks | `prepare.py` 在链下生成 **20,545 B** runtime，其中首字节 STOP，后接 20,544 B payload。payload 的 `tr` 从 offset 0 开始，占 64 B，`t̂1` 从 64 起，`Â` 从 4,160 起，使用四个 64-bit lane 打包。部署约 **4.11M** 每把钥。独立共享的 helper runtime **21,622 B**，verifier **24,032 B**。上游要求注册侧核验 blob 由同一合规公钥正确派生，验证器的长度检查只保证布局长度。上游还记录公钥有效性检查和 PoP 的各自边界。 | 链下扩展用标准 SHAKE，链上用外部展开 Keccak-f[1600] helper 执行 SHAKE256。helper 在构造及每次验签用 `EXTCODEHASH` 校验固定代码哈希，以 `STATICCALL` 无 value 调用，blob 用 `EXTCODESIZE` 检查、`EXTCODECOPY` 读取。对空 blob 或缺失 helper 的验证轨迹可能触发 OP-041，即使合约自行拒绝该输入。 [prepare.py][fbprepare]、[verifier][fbver]、[helper][fbhelper]、[安全模型][fbsafety]、[测量及尺寸][fbexpl] |
| ZKNox 主分支 | `prepare_pk_for_deployment.py` 链下扩展，按 `(bytes aHatEncoded, bytes tr, bytes t1Encoded)` ABI 编码。首尾两个 bytes 分别封装紧凑分组的 `uint256[][][]` / `uint256[][]`；`setKey` 把该数据写入 SSTORE2，调用者以指针选择公钥。`setKey` 没有从标准公钥派生或核对 blob 的步骤，系统侧需建立可信绑定。 | NIST 入口用 Solidity/Yul SHAKE；ETH 变体的链下扩展与链上 challenge/摘要使用 Keccak PRNG。验签的 `SSTORE2.read(pointer)` 沿依赖 `Bytecode.codeAt` 读取合约代码，空/无效指针涉及 `EXTCODESIZE` / `EXTCODECOPY` 的作用域风险。`setKey` 的 CREATE 属注册路径。 [NIST 入口][zkver]、[ETH 入口][zketh]、[SHAKE][zkshake]、[prepare script][zkprep]、[SSTORE2][zksstore]、[Bytecode][zkbytecode] |

对 ERC-7562，`EXTCODE*` 读的是代码，不等于 STO 条款针对的 `SLOAD/SSTORE/TLOAD/TSTORE`。**OP-041** 限制对无代码地址的 `EXTCODE*` / `*CALL`，OP-042 对部署帧内的 sender 有例外。**COD-010** 另要求两次验证间已访问地址代码哈希不变。持久/临时存储须逐帧核对 **STO-010、STO-021/022、STO-031–033**。独立 Registry 的质押是否起作用取决于调用帧的实体身份及槽位条件，仍需实测。这里记录验证器源码触点，完整账户路径、各 Bundler trace 和 canonical 准入作为 Step 2/后续集成的待核实项。[ERC-7562 固定文本][erc7562]

**上界对照：** arcii99 `pqc-wallet` 的 HEAD 为 `8a2cdcd37cf1f41b2a1dcfa8067c79a991d5194c`（2026-06-13 UTC）。论文配套 README 报告 `verify()` 的 20 次均值 **19,900,097 gas**，4-of-4 **79,595,592 gas**。本包按任务把它用于上界对照。[原始基准][arread]、[提交][arcommit]

## 4. Rust ML-DSA 实现与链上配对（ADR-010）

**核查日期 2026-12-04。** 两个候选均提供 ML-DSA-44，公钥编码和签名可供 §2 的两个 verifier 使用。阶段内建议以 `fips204 0.5.0` 的显式 ctx API 作主配对，RustCrypto `ml-dsa 0.1.2` 作独立交叉对照。依据是 API 与测试向量路径，实际互验仍待运行。

| 项 | IntegrityChain `fips204` | RustCrypto `ml-dsa` |
|---|---|---|
| 推荐比对的版本 / 许可 | `0.5.0`，标签 `v0.5.0` → `66129c49273f3daa1338f9634acdf84ee8d1faf8`，MIT 或 Apache-2.0 | `0.1.2`，标签 `ml-dsa/v0.1.2` → `25e6bf946725ace2af69b15874c29131acc7db60`，Apache-2.0 或 MIT |
| 维护快照 | HEAD `a465e122b2a1f2f71b4f7bf824419f11bdfa66ce`，2026-11-20 UTC | monorepo HEAD `c361a24d2360fc07ba6b5107fbf5aa94c5251442`，2026-11-29 UTC。`ml-dsa/` 最近提交 2026-10-31 UTC，即该版本提交 |
| KeyGen / 原始编码 | `ml_dsa_44::try_keygen()` 或 `KG::keygen_from_seed`。`SerDes::into_bytes()` 导出 1,312 B 公钥，签名返回定长字节数组 | `SigningKey::<MlDsa44>::generate()`（需 `Generate` trait）或 `from_seed`，经 `verifying_key().encode()` 导出公钥，`Signature::encode()` 得标准签名 |
| Sign / Verify | `Signer::try_sign(message, ctx)` 默认 OS RNG，`try_sign_with_rng` 可注入 CSPRNG。`try_sign_with_seed([0;32],message,ctx)` 确定性。`pk.verify(message, &sig, ctx)` | 普通 `Signer::try_sign` 走空 ctx 的确定性路径。`expanded_key().sign_deterministic(M, ctx)` 显式确定性，`expanded_key().sign_randomized(M, ctx, rng)` hedged（`rand_core` feature，默认 `getrandom` 启用它）。`vk.verify_with_context(M, ctx, &sig)` 或空 ctx 的 `Verifier` |
| NIST 测试证据 | 仓库有 ACVP keyGen / sigGen / sigVer，含 HashML-DSA 和外部/内部域，另有 Wycheproof 与积累测试。发布 crate 保留 keyGen 向量，完整向量应以仓库为准 | 仓库的 ACVP key-gen / sig-gen / sig-ver 含 ML-DSA-44，查得 sig-ver 对内部接口运行。Cargo 发布包排除相应大 JSON 和测试源码。项目外部 Pure API 仍需差分覆盖 |
| 对 SKALE / Fireblocks | SKALE 直接喂 pk / D / sig。Fireblocks 用同一 pk 生成并核验 blob，验签参数为对应地址 / D / sig | 同左。项目使用 `Signer` / 显式 Pure API。RustCrypto 的 `DigestSigner`、`sign_mu`、`sign_internal` 属不同调用契约，调用方无需构造内部 `μ` 或 `M′` |

源证据：[fips204 标签 Cargo][fipscargo]、[标签 README 与向量说明][fipsread]、[traits][fipstraits]、[HEAD 提交][fipshead]、[RustCrypto 标签 Cargo][rustcargo]、[签名实现][rustsign]、[验签实现][rustverify]、[公钥与签名编码][rustlib]、[ACVP keygen][rustkg]、[ACVP sigGen][rustsg]、[ACVP sigVer][rustsv]、[目录最近提交][rustpath]、[monorepo HEAD][rusthead]、[SKALE 验证接口][skver]、[Fireblocks 验证接口][fbver]。

## 5. 自托管 Bundler（ADR-009）

**结论：建议首轮使用 Rundler 固定提交，Alto 作第二实现对照。** 核查日期 2026-12-04。可在受限 RPC 后运行两者的本地池。Rundler 提供和本项目指标直接对应的 admission / estimation 参数及独立跟踪模式。ERC-7562 快照给 canonical mempool 的常量 **500,000**。三家标准主路径的单次验签已约为该值的 **2.45×、5.38× / 11.52×、16.2×**（Fireblocks、SKALE、ZKNox），还未加入账户逻辑。该规范数值是公共对照基线，实际运营商的 RPC admission 仍须分别观察。[ERC-7562 常量][erc7562]、[上游 Gas：Fireblocks][fbread]、[SKALE][skread]、[ZKNox][zkread]

| 对比项 | Rundler | Alto |
|---|---|---|
| 版本及快照 | workspace `0.11.0`，HEAD `ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd`，2026-12-03 UTC。发布标签 v0.11.0 与所核 HEAD 分列。库 LGPL-3.0，bin GPL-3.0，README 另列 Unicode 许可。支持 v0.7，源码默认仅启用该版本，文档列 v0.8/v0.9 | `@pimlico/alto 0.0.21`（`src/package.json`），HEAD `2fef849bce646e8139846d5ff0cc0c5b4612db7f`，2026-12-02 UTC。GitHub latest release 端点返回 `0.0.19`，与所核源码版本分列。GPL-3.0-or-later。以 `--entrypoints` 指定 v0.7 地址 |
| 验证 Gas 参数 | `--max_verification_gas` / `MAX_VERIFICATION_GAS`，默认 **5,000,000**。`CommonArgs → PrecheckSettings / EstimationSettings`。`crates/sim/src/precheck.rs` 比较 `op.total_verification_gas_limit()`，v0.7 为账户与 paymaster verification limits 的和。估算设置须为 bundle 出执行上限减掉 **100,000** 留余量 | `--simulation-verification-gas-limit` 默认 **10,000,000**，只给 gas estimation 的模拟 UserOp。`--max-gas-per-user-op` 默认 **16,000,000**，是 admission 的整笔预算，`rpcHandler.ts` 对单 op 的 AA95 gas floor 乘 executor multiplier 后检查。`--max-gas-per-bundle` 默认 **16,000,000**，是池选包上限。没有在所查路径发现独立的 `MAX_VERIFICATION_GAS=500000` 硬编码拒收 |
| 私有池及 ERC-7562 | 支持本地池、RPC 绑定、`--mempool_config_path`（每 EntryPoint 一个配置池、过滤器 / 预览替代规则）。`--unsafe`（默认关）跳过 tracer 和 simulation rules 检查。普通私有部署可保留规则跟踪 | 实例自带本地池并可自托管。`--safe-mode` 默认 true，切换 SafeValidator / UnsafeValidator。`false` 是私有对照中可显式切换的模拟行为，RPC 私密访问由部署网络控制 |

源证据：[Rundler Cargo][runcargo]、[HEAD][runcommit]、[发布页][runrel]、[CLI / 设置传播][runcli]、[文档][rundoc]、[precheck][runpre]、[v0.7 累加][runuo]、[池模式][runpool]、[RPC 绑定][runrpc]、[版本支持][runep]、[许可][runread]、[Alto HEAD][altocommit]、[源码版本][altopkg]、[发布页][altorel]、[CLI 参数][altoopt]、[接收上限][altoadmit]、[估算值注入][altoest]、[选包大小][altopool]、[本地池与 verifier 选择][altosetup]、[自托管说明][altoself]。

Rundler 建议配置如下。`8,000,000` 是单次 SKALE 慢路径加账户开销的起始上限，亦覆盖快路径和 Fireblocks。只用 Fireblocks 或 SKALE 快路径时默认 5M 可作首轮对照。ZKNox 主分支 8.1M 对照建议从 `10,000,000` 开始。填入 UserOp 的限值须由实际模拟决定。注册/轮换的执行期 PoP 还需独立估算 `callGasLimit`。固定源码的 Ethereum 预置仍写 `block_gas_limit = 36000000`，`transaction_gas_limit` 未设时回落到 block 值，因此做 Fusaka 口径实验应覆盖交易 cap。默认最大 bundle 比率 0.9 给出约 **15.10M** 的 builder 预算，目标比率 0.5 给出约 **8.39M** 的择包目标。两者都独立于链上 cap。[参数][runcli]、[chain spec 合并][runchains]、[Ethereum 内置配置][runeth]、[Gas cap 回退和比率][runchaincode]

```powershell
$env:CHAIN_TRANSACTION_GAS_LIMIT = '16777216'
$env:CHAIN_BLOCK_GAS_LIMIT = '60000000'
$env:MAX_VERIFICATION_GAS = '8000000'
rundler node --network dev --node_http http://127.0.0.1:8545 --rpc.host 127.0.0.1 --enabled_entry_points v0.7
```

上例假设 Anvil 已按目标硬分叉启动、部署官方 v0.7 地址的 EntryPoint，且已用 Rundler 的 `--signer.private_keys` 或其他本地 signer 配置注资 executor。`CHAIN_*` 只改 Rundler 模型，Anvil 需分别设置区块/交易规则。默认保留追踪，先观察已登记数据合约的路径。若做 SKALE 未登记纯计算的独立私有对照，明确记录追踪开启时的拒绝和替代模拟策略的结果。Alto 的对应配置为 `--entrypoints <v0.7 地址> --simulation-verification-gas-limit 10000000 --max-gas-per-user-op 16000000 --max-gas-per-bundle 16000000 --safe-mode true`，并在相应版本配置 v0.7 executor、utility、RPC 与私有访问。两款 Bundler 的实际收包、发包与 Gas 余量待项目链验证。 [Rundler 本地模式][rundoc]、[Rundler 签名/部署说明][rundeploy]、[Alto 参数][altoopt]、[Alto 自托管文档][altoself]

## 6. 注册、轮换、验签及打包的 Gas 约束

**核查日期 2026-12-04。** 主网约 **60,000,000 gas/块**。`gaslimit.pics` 本次读到最近值 **60,000,000**、24 小时均值 **59,994,505**。主网区块 **26,551,916**（2026-12-03 20:09:35 UTC）记录 **60,000,000**，稍后公共 RPC 读取的 **26,551,929** 是 **59,999,943**。区块 limit 是可变字段，EIP-7935 定 60M 客户端默认值。EIP-7825 的 **16,777,216 gas/交易（2^24）** 是交易声明的 gas limit 上限，并由 Fusaka 激活。一个 `handleOps` bundle 作为一笔交易，区块余量无法替代其交易余量。[gaslimit.pics][gaspics]、[链上区块数据][chainblocks]、[RPC][node]、[EIP-7935][e7935]、[EIP-7825][e7825]、[Fusaka 公告][fusaka]

下表以 ML-DSA-44 为基线。单次验签和部署报价来自 §3，额外一次 PoP 按一次验签记。`H` 为 21,000 交易基础费、calldata、EntryPoint、账户策略、Registry、执行及配置余量中尚未计入的总量；下表 H 可容纳额度按行为列举。和的结果仅是发行方口径上的预算推导。SKALE 取已公布的四舍五入数值，Fireblocks blob 部署用约值。 [SKALE 数字][skread]、[Fireblocks 数字][fbread]、[ZKNox 数字][zkread]、[ERC-4337 入口][epcore]

| 操作 | 基准预算 | 单笔 16,777,216 | 60M 空块 |
|---|---:|---|---|
| SKALE 注册 A / T 分开，或 A+T 同笔 | 5.54M / 2.29M，合计 **7.83M** | 分开及合计均有余量；合计可留约 8.95M 给 H | 这些单笔预算均小于区块级数值 |
| SKALE Legacy 注册、带新钥 PoP | A+T 后用快验，**10.52M**；若同笔先慢验、后 A+T，**13.59M** | 分别留约 6.26M / 3.19M 给 H | 两种均有区块预算 |
| SKALE 轮换（旧钥授权 + 新钥 PoP + 新 A/T） | 两次快验 **13.21M**；一快一慢 **16.28M**；两次慢验 **19.35M** | 分别留约 3.57M / 0.50M；两慢超约 **2.57M**，链上须拆分准备步骤或降低同笔工作量才能满足 cap | 19.35M 单看区块可容纳，但该单笔仍超交易 cap |
| SKALE `commitA + storeA + registerT` | 同笔约 **8.05M**，分开各约 2.88M / 2.88M / 2.29M | 同笔仍有约 8.73M；分开时检查各自余量 | 区块有余量 |
| Fireblocks 注册 / 带 PoP / 轮换 | blob 部署约 **4.11M**；加一次 PoP 约 **5.34M**；加旧钥和新钥两次验签约 **6.56M** | 都有明显余量，轮换约余 **10.21M**。helper 和 verifier 按上游部署顺序是另计的一次性基础设施 | 这些组合均低于区块值 |
| ZKNox 主分支注册 / 轮换 | 单验约 **8.1M**。先准备唯一新 blob，注册加一验；两次验签约 **16.2M**（Fireblocks 同仓基线合计 16,189,662） | 注册预算留约 **8.68M** 给部署和 H。两验留约 **0.58M**，如再同笔部署 blob，则仅 200 gas/B 的代码存放下界已远超余量。预先发布 blob 后，两验仍需实测。按打包数组尺寸推导约 22,401 B runtime，精确注册 gas 待核实 | 两验和部署的数量级可低于 60M，但超过单笔 cap 的组合需拆分 |
| 单验（SKALE / Fireblocks / ZKNox 主 / arcii99） | **2.69M / 5.76M**、**1.226M**、**8.1M**、**19,900,097** | 前三家单验的计算量可装入；arcii99 验签段已超 **3,122,881**，加基础费后至少超 **3,143,881** | arcii99 单验的数字小于区块值，交易仍不入块 |
| arcii99 4-of-4 上界 | **79,595,592** | 至少超 **62,818,376** | 至少超 **19,595,592** |

SKALE 的 `MLDSAKeyRegistry.rotate` 上游流程是旧钥签名加新钥写入，其 87→87 发布数字与本项目 44 + 新钥 PoP、预计算的预算不同。ZKNox 主分支 blob 尺寸约值由 4×4×32 与 4×32 个 ABI 词、动态数组及 bytes 包装、64 B `tr` 和 STOP 前缀推导。发布到代码的 cost 仅用于说明同笔超限，实际注册和轮换开销待测。[SKALE README][skread]、[ZKNox 打包器][zkprep]、[ZKNox 验证器][zkver]、[EIP-170][e170]、[Ethereum Yellow Paper 合约创建计价][yellow]

**整包计算。** 下表只加每笔外层交易一次的 21,000 基础费，用公开单验 Gas 作线性近似。剩余量需容纳所有 calldata、`handleOps`、签名信封、policy、资金结算、执行与 estimator buffer。不同 cold/warm 访问和批处理优化会改变成本。

| 验签路径 | 单个 `handleOps` 的验签数示例 | 在交易 cap 下的余量 / 超限 | 区块层结论 |
|---|---:|---|---|
| Fireblocks | 13 次 → 15,963,043 | 余 **814,173**；14 次超 **412,138** | 14 次的原始工作量小于 60M，可用多笔 bundle 分摊 |
| SKALE 已注册 | 6 次 → 16,161,000 | 余 **616,216**；7 次超 **2,073,784** | 7 次的原始工作量小于 60M，需多笔 |
| SKALE 未注册 | 2 次 → 11,541,000 | 余 **5,236,216**；3 次超 **523,784** | 3 次的原始工作量小于 60M；另外有 OP-041 准入条件 |
| ZKNox 标准主分支 | 2 次 → 约 16,221,000 | 余约 **556,216**；3 次超约 **7,543,784** | 3 次原始工作量小于 60M，需多笔 |
| ZKNox 实验分支 | 14 次 → 16,674,448 | 余 **102,768**；15 次超 **1,086,764** | 15 次的原始工作量小于 60M，需多笔 |

规格的每笔 ML-DSA 签名 **2,420 B**，按方案可另加公钥 **1,312 B**，Hybrid 再带 65 B 的 ECDSA，另算 ABI 和 envelope。EIP-7623 中零/非零字节分别为 1/4 calldata tokens，标准项为 4 gas/token，floor 为 10 gas/token + 基础费，并与执行项取较大值。以全部非零字节为例，2,420 B 的标准 data 项上界 38,720，floor data 项 96,800；3,732 B 分别为 59,712 和 149,280，floor 不作为第二笔加算。`preVerificationGas` 是 Bundler 分摊估算，需与验证 Gas、全包 floor 及交易 cap 分开采样。多笔 bundle 的实际 gasUsed 之和仍受当期区块可用 gas 约束。[FIPS 204 表 2][nist]、[EIP-7623][e7623]、[Rundler calldata 检查][runpre]、[Alto 单 op 预算][altoadmit]

## 7. Project Eleven Yellowpages 与迁移信任起点

**核查日期 2026-12-04。** Yellowpages 是比特币地址与 PQ 地址的链下所有权登记与证明。白皮书 v1.0.0 §2–4 提议在仍能认证旧钥的阶段证明对旧 Bitcoin 地址及新 PQ 地址的控制。白皮书的示例让两套钥交叉签署地址，再把材料交给证明引擎。白皮书讨论 TEE 和 ZK 路径，以及为先前的授权留存可验证时间记录的选项。IPFS 加 Bitcoin 链上承诺在白皮书是候选登记方案。[白皮书 v1.0.0][ypwhite]、[项目上线公告][yplaunch]

已发布的 proof service 在固定提交 `0485a71f4da4a542dc36a79ad18ebb41b75313ef`（2026-03-19 UTC）有更具体的实现。AWS Nitro Enclave 内重建绑定三个地址的消息，校验 Bitcoin、ML-DSA-44 和 SLH-DSA-SHA2-128s 所有权，生成嵌入地址的 TEE 证明文档并上传服务的数据层。客户端与 enclave 之间的 PQ 安全通道使用 ML-KEM 与 AES-GCM。实际部署证据指向 TEE attestation。白皮书讨论的 ZK 与 Bitcoin 锚定作为方案研究，未核实此服务按那些路径部署。仓库 API 显示服务已归档，当前公开端点可用性待核实。 [服务说明][ypread]、[prove.rs][ypprove]、[归档标志][ypmeta]、[归档提交][ypcommit]

**为什么使用链下证明。** 它允许运行旧签名验证，同时使有能力恢复公钥的证明材料保留在隔离环境里。若 Bitcoin 公钥原本未公开，广播可恢复该公钥的传统签名会带来额外暴露。登记证据可提前准备，无需先花费 UTXO 或等 Bitcoin 改共识，而且可在未来迁移或恢复程序中使用。真正迁移或转移仍需协议或接纳方认可。TEE 路线的可信边界包括硬件、attestation、代码与发布/时间证据，时间证明在真实部署里的具体外部锚定状态待核实。[白皮书 §4.2–4.3][ypwhite]、[实现][ypprove]

**对 QuantumSafe §7.1 的启示。** 可比较的是在旧钥可信时先独立提交可验证、可排序的新钥绑定。这类历史证据若在失陷前已被可靠时间戳固定，且未来授权方接受它，才有机会在事后区分先前登记。QuantumSafe 当前由 ECDSA 授权首次 PQ 注册，PoP 只证明对新钥的控制，无法独立证明原账户持有人身份。若 ECDSA 先失陷，链下换一个提交渠道或增加普通 PoP 仍无法补足该信任起点。Yellowpages 的 Bitcoin 公钥隐私收益也不能直接套用于公钥已公开的账户。[白皮书][ypwhite]、[本地规格 §7.1][localspec]

**项目近况。** Yellowpages 的应用方向是 Bitcoin。Project Eleven 官方 2026-01-14 公告确认 **2,000 万美元 A 轮**，同时明确列 Bitcoin、Ethereum 等方向。其后还发布支持 ERC-4337 和 Bitcoin 的 Quantum Vault / libqc 参考实现，以及 2026-10-09 的 Strongpoint 数字资产托管公告。证据支持用 Yellowpages 作为 Bitcoin 链下迁移参考，无法支持「公司已全面退出 Ethereum」这一表述。[公司融资公告][ypfund]、[Quantum Vault / libqc][ypvault]、[Strongpoint][ypstrong]

## 8. Gate 决策表 · SKALE vs Fireblocks

**核查日期 2026-12-04。** 以下为两个固定提交的事实和取舍，选择由 Muse 在 Gate 记录。

| 维度 | SKALE · `088fee22dcacfc788fbf79bcc1b62daf4f26a5cf` | Fireblocks · `cca262b537a5ac2ee55efb427e5c61de0308e566` |
|---|---|---|
| 44 / 32 B 验签 Gas | 已注册 **2.69M**，未注册 **5.76M**，`IMLDSAVerifier`；两路径可比较 | **1,226,311**，预计算 blob 已部署时的单次调用；无无 blob 的标准慢路径 |
| 参数集 / 互操作 | **44 / 65 / 87**（87 opt-in），`IMLDSAVerifier` 与 `IPQVerifier`；空 ctx Pure | **仅 44**，空 ctx Pure；独立 blob 地址 ABI |
| 每钥准备 / 信任 | 链上计算、或先承诺再提交 A 数据；44 的 A/T 一次准备合计约 **7.83M**。可信工厂、参数集、pk 哈希约束数据 runtime 的确定性地址 | 在链下从 pk 派生并验证 blob，注册方负责真正的公钥与 blob 内容绑定，部署约 **4.11M**。上游另要求检查公钥有效性并把经过核验的 blob 按代码哈希绑定；verifier 测的是 blob 长度 |
| blob / helper 依赖 | A **12,289 B**、T **3,137 B**（44）。内置 SHAKE，无共享 Keccak helper。慢路径接收原始 1,312 B pk。 | blob **20,545 B**，共享 helper **21,622 B**，verifier **24,032 B**。helper 外层生成可从仓库提供的核心二进制复现，上游没有给出从源码重建原始核心的路径。构造和每次验证都绑定 helper codehash |
| 许可 / 审计 | MIT；上游声明未审计。NIST ACVP、差分与回归测试 | 自有实现 MIT，vendor 许可逐项保留；上游声明未审计。ACVP 等测试及部分算术 / 编码证明 |
| ERC-7562 验证期 | 已部署 A/T 走 `EXTCODESIZE` / `EXTCODECOPY`，空 CREATE2 地址的探测是 OP-041 检查点。注册和首次写入有单独创建路径 | 已部署 blob 和 helper 依赖 `EXTCODESIZE/EXTCODECOPY/EXTCODEHASH` 与 `STATICCALL`。空地址检查有 OP-041 风险，helper / blob / registry 的完整访问轨迹待测 |
| 研究取舍 | 自带无预计算与已预计算两组基线，参数更广，能观察链上准备和摊销。慢路径验证预算高，链上准备较贵，空地址探测可能使 canonical 慢路径无样本 | 每次验签和每钥部署基准更低，默认每条路径依赖先发布数据、验证链下派生来源以及固定二进制 helper。没有同 verifier 的无预计算基线 |

[SKALE README][skread]、[SKALE 工厂][skfactory]、[SKALE verifier][skver]、[Fireblocks README][fbread]、[Fireblocks verifier][fbver]、[Fireblocks 安全说明][fbsafety]、[辅助合约复现范围][fbhelperread]、[ERC-7562][erc7562]。

**待核实项目归档。** Rust 两库与两款 verifier 的实测字节差分；目标链上实际注册、轮换、Gas 余量和 Bundler 收包/打包；已部署和未部署依赖的 canonical ERC-7562 trace；ZKNox 主线完整 44 ACVP sigVer 与注册实测 Gas；Yellowpages 当前公开服务可用性和实际时间锚定。以上对应 Step 1 仍未取得的运行证据，Git 锁定与来源落在本包各节。

[ep7rel]: https://github.com/eth-infinitism/account-abstraction/releases/tag/v0.7.0
[epL1]: https://etherscan.io/tx/0x5c81ea86f6c54481d3e21c78675b4f1d985c1fa62b678dcdfdf7934ddd6e127e
[epSep]: https://sepolia.etherscan.io/tx/0x0c0bc6a92965094232ed1a3788646890b8d6f4c3006eeda5db377d62f9a830eb
[epold1]: https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/deployments/mainnet/EntryPoint.json
[epold2]: https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/deployments/sepolia/EntryPoint.json
[node]: https://ethereum-rpc.publicnode.com/
[sepnode]: https://ethereum-sepolia-rpc.publicnode.com/
[epstruct]: https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/interfaces/PackedUserOperation.sol
[epaccount]: https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/interfaces/IAccount.sol
[eplib]: https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/core/UserOperationLib.sol
[eph]: https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/core/Helpers.sol
[epcore]: https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/core/EntryPoint.sol
[e7702]: https://github.com/ethereum/EIPs/blob/edba685d7f9a99910c0b5bb5d8c99ffd58e9f56d/EIPS/eip-7702.md
[ep8rel]: https://github.com/eth-infinitism/account-abstraction/releases/tag/v0.8.0
[ep8core]: https://github.com/eth-infinitism/account-abstraction/blob/4cbc06072cdc19fd60f285c5997f4f7f57a588de/contracts/core/EntryPoint.sol
[ep7702]: https://github.com/eth-infinitism/account-abstraction/blob/4cbc06072cdc19fd60f285c5997f4f7f57a588de/contracts/core/Eip7702Support.sol
[erc4337]: https://github.com/ethereum/ERCs/blob/d2a890e9f118f2faf784d842fb9b8cc0c9645836/ERCS/erc-4337.md
[runep]: https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/docs/architecture/entry_point.md
[altoroot]: https://github.com/pimlicolabs/alto/blob/2fef849bce646e8139846d5ff0cc0c5b4612db7f/package.json
[nist]: https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf
[skver]: https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/src/MLDSAVerifier.sol
[sklib]: https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/src/MLDSA.sol
[fbver]: https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/src/MLDSA44Verifier.sol
[fbe2e]: https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/test/E2E.t.sol
[fipstraits]: https://github.com/integritychain/fips204/blob/66129c49273f3daa1338f9634acdf84ee8d1faf8/src/traits.rs
[rustsign]: https://github.com/RustCrypto/signatures/blob/25e6bf946725ace2af69b15874c29131acc7db60/ml-dsa/src/signing.rs
[skread]: https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/README.md
[skcommit]: https://github.com/skalenetwork/mldsa-solidity/commit/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf
[sklicense]: https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/LICENSE
[sktest]: https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/test/MLDSAVerifier.t.sol
[skfoundry]: https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/foundry.toml
[fbread]: https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/README.md
[fbcommit]: https://github.com/fireblocks-labs/evm-ml-dsa-verifier/commit/cca262b537a5ac2ee55efb427e5c61de0308e566
[fblicense]: https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/LICENSE
[fbsafety]: https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/docs/SAFETY.md
[fbfoundry]: https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/foundry.toml
[zkread]: https://github.com/ZKNoxHQ/ETHDILITHIUM/blob/f9f4fe1d84e68304b425e054c273c276fe44ba11/README.md
[zkcommit]: https://github.com/ZKNoxHQ/ETHDILITHIUM/commit/f9f4fe1d84e68304b425e054c273c276fe44ba11
[zklicense]: https://github.com/ZKNoxHQ/ETHDILITHIUM/blob/f9f4fe1d84e68304b425e054c273c276fe44ba11/LICENSE
[zkbench]: https://github.com/ZKNoxHQ/ETHDILITHIUM/blob/f9f4fe1d84e68304b425e054c273c276fe44ba11/test/benchmarks.t.sol
[zkkat]: https://github.com/ZKNoxHQ/ETHDILITHIUM/blob/f9f4fe1d84e68304b425e054c273c276fe44ba11/test/dilithiumKATS.t.sol
[fbexpl]: https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/docs/EXPLAINER.md
[zkexp]: https://github.com/ZKNoxHQ/ETHDILITHIUM/commit/f85ca80c446c2d59fcd68b5efe565275599bb1f9
[zkversion]: https://github.com/ZKNoxHQ/ETHDILITHIUM/blob/f85ca80c446c2d59fcd68b5efe565275599bb1f9/VERSION.md
[skfactory]: https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/src/MLDSAKeyFactory.sol
[skregistry]: https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/src/MLDSAKeyRegistry.sol
[fbprepare]: https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/prepare/prepare.py
[fbhelper]: https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/src/FastKeccak170.sol
[zkver]: https://github.com/ZKNoxHQ/ETHDILITHIUM/blob/f9f4fe1d84e68304b425e054c273c276fe44ba11/src/ZKNOX_dilithium.sol
[zketh]: https://github.com/ZKNoxHQ/ETHDILITHIUM/blob/f9f4fe1d84e68304b425e054c273c276fe44ba11/src/ZKNOX_ethdilithium.sol
[zkshake]: https://github.com/ZKNoxHQ/ETHDILITHIUM/blob/f9f4fe1d84e68304b425e054c273c276fe44ba11/src/ZKNOX_shake.sol
[zkprep]: https://github.com/ZKNoxHQ/ETHDILITHIUM/blob/f9f4fe1d84e68304b425e054c273c276fe44ba11/pythonref/prepare_pk_for_deployment.py
[zksstore]: https://github.com/0xsequence/sstore2/blob/0a28fe61b6e81de9a05b462a24b9f4ba8c70d5b7/contracts/SSTORE2.sol
[zkbytecode]: https://github.com/0xsequence/sstore2/blob/0a28fe61b6e81de9a05b462a24b9f4ba8c70d5b7/contracts/utils/Bytecode.sol
[erc7562]: https://github.com/ethereum/ERCs/blob/d2a890e9f118f2faf784d842fb9b8cc0c9645836/ERCS/erc-7562.md
[arread]: https://github.com/arcii99/pqc-wallet/blob/8a2cdcd37cf1f41b2a1dcfa8067c79a991d5194c/README.md
[arcommit]: https://github.com/arcii99/pqc-wallet/commit/8a2cdcd37cf1f41b2a1dcfa8067c79a991d5194c
[fipscargo]: https://github.com/integritychain/fips204/blob/66129c49273f3daa1338f9634acdf84ee8d1faf8/Cargo.toml
[fipsread]: https://github.com/integritychain/fips204/blob/66129c49273f3daa1338f9634acdf84ee8d1faf8/README.md
[fipshead]: https://github.com/integritychain/fips204/commit/a465e122b2a1f2f71b4f7bf824419f11bdfa66ce
[rustcargo]: https://github.com/RustCrypto/signatures/blob/25e6bf946725ace2af69b15874c29131acc7db60/ml-dsa/Cargo.toml
[rustverify]: https://github.com/RustCrypto/signatures/blob/25e6bf946725ace2af69b15874c29131acc7db60/ml-dsa/src/verifying.rs
[rustlib]: https://github.com/RustCrypto/signatures/blob/25e6bf946725ace2af69b15874c29131acc7db60/ml-dsa/src/lib.rs
[rustkg]: https://github.com/RustCrypto/signatures/blob/25e6bf946725ace2af69b15874c29131acc7db60/ml-dsa/tests/key-gen.rs
[rustsg]: https://github.com/RustCrypto/signatures/blob/25e6bf946725ace2af69b15874c29131acc7db60/ml-dsa/tests/sig-gen.rs
[rustsv]: https://github.com/RustCrypto/signatures/blob/25e6bf946725ace2af69b15874c29131acc7db60/ml-dsa/tests/sig-ver.rs
[rustpath]: https://github.com/RustCrypto/signatures/commit/25e6bf946725ace2af69b15874c29131acc7db60
[rusthead]: https://github.com/RustCrypto/signatures/commit/c361a24d2360fc07ba6b5107fbf5aa94c5251442
[runcargo]: https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/Cargo.toml
[runcommit]: https://github.com/alchemyplatform/rundler/commit/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd
[runrel]: https://github.com/alchemyplatform/rundler/releases/tag/v0.11.0
[runcli]: https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/bin/rundler/src/cli/mod.rs
[rundoc]: https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/docs/cli.md
[runpre]: https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/crates/sim/src/precheck.rs
[runuo]: https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/crates/types/src/user_operation/v0_7.rs
[runpool]: https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/docs/architecture/pool.md
[runrpc]: https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/bin/rundler/src/cli/rpc.rs
[runread]: https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/README.md
[altocommit]: https://github.com/pimlicolabs/alto/commit/2fef849bce646e8139846d5ff0cc0c5b4612db7f
[altopkg]: https://github.com/pimlicolabs/alto/blob/2fef849bce646e8139846d5ff0cc0c5b4612db7f/src/package.json
[altorel]: https://github.com/pimlicolabs/alto/releases/tag/%40pimlico/alto%400.0.19
[altoopt]: https://github.com/pimlicolabs/alto/blob/2fef849bce646e8139846d5ff0cc0c5b4612db7f/src/cli/config/options.ts
[altoadmit]: https://github.com/pimlicolabs/alto/blob/2fef849bce646e8139846d5ff0cc0c5b4612db7f/src/rpc/rpcHandler.ts#L221-L249
[altoest]: https://github.com/pimlicolabs/alto/blob/2fef849bce646e8139846d5ff0cc0c5b4612db7f/src/rpc/methods/eth_estimateUserOperationGas.ts
[altopool]: https://github.com/pimlicolabs/alto/blob/2fef849bce646e8139846d5ff0cc0c5b4612db7f/src/mempool/mempool.ts
[altosetup]: https://github.com/pimlicolabs/alto/blob/2fef849bce646e8139846d5ff0cc0c5b4612db7f/src/cli/setupServer.ts
[altoself]: https://docs.pimlico.io/infra/bundler/self-host
[runchains]: https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/docs/architecture/chain_spec.md
[runeth]: https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/bin/rundler/chain_specs/ethereum.toml
[runchaincode]: https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/crates/types/src/chain.rs
[rundeploy]: https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/docs/docker.md
[gaspics]: https://gaslimit.pics/
[chainblocks]: https://eth.blockscout.com/api/v2/blocks?type=block
[e7935]: https://github.com/ethereum/EIPs/blob/edba685d7f9a99910c0b5bb5d8c99ffd58e9f56d/EIPS/eip-7935.md
[e7825]: https://github.com/ethereum/EIPs/blob/edba685d7f9a99910c0b5bb5d8c99ffd58e9f56d/EIPS/eip-7825.md
[fusaka]: https://blog.ethereum.org/2025/11/06/fusaka-mainnet-announcement
[e170]: https://github.com/ethereum/EIPs/blob/edba685d7f9a99910c0b5bb5d8c99ffd58e9f56d/EIPS/eip-170.md
[yellow]: https://ethereum.github.io/yellowpaper/paper.pdf
[e7623]: https://github.com/ethereum/EIPs/blob/edba685d7f9a99910c0b5bb5d8c99ffd58e9f56d/EIPS/eip-7623.md
[ypwhite]: https://www.yellowpages.xyz/whitepaper/v1.0.0.pdf
[yplaunch]: https://www.projecteleven.com/blog/hello-yellowpages
[ypread]: https://github.com/p-11/yellowpages-proof-service/blob/0485a71f4da4a542dc36a79ad18ebb41b75313ef/README.md
[ypprove]: https://github.com/p-11/yellowpages-proof-service/blob/0485a71f4da4a542dc36a79ad18ebb41b75313ef/src/prove.rs#L79-L146
[ypmeta]: https://api.github.com/repos/p-11/yellowpages-proof-service
[ypcommit]: https://github.com/p-11/yellowpages-proof-service/commit/0485a71f4da4a542dc36a79ad18ebb41b75313ef
[localspec]: ./QuantumSafe_Project_Spec_v2.0.md
[ypfund]: https://www.projecteleven.com/blog/announcing-project-elevens-series-a
[ypvault]: https://www.projecteleven.com/blog/quantum-vault---an-audited-reference-implementation-for-account-abstraction
[ypstrong]: https://www.projecteleven.com/blog/introducing-strongpoint
[fbhelperread]: https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/helpers/README.md

