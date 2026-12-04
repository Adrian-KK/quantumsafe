---
account_abstraction: ERC-4337
document_type: AI-readable project specification and implementation
  handoff
language: zh-CN
last_updated: 2026-12-04
primary_chain: Ethereum
primary_networks:
- Anvil
- Self-hosted Bundler (private mempool)
- Ethereum Sepolia (对照)
project: QuantumSafe
project_stage: research-prototype
signature_scheme:
  legacy: ECDSA-secp256k1
  post_quantum: ML-DSA-44
status: proposed
version: 2
supersedes: QuantumSafe_Project_Spec_v1.0.md
---

# QuantumSafe

## A Post-Quantum Wallet Migration & Benchmarking Framework （V2.0 修订版）

> **项目定位：** 基于 Ethereum ERC-4337 Account Abstraction
> 的混合密码学智能钱包研究原型。支持传统 ECDSA 与 NIST 标准化 ML-DSA
> 签名，研究钱包迁移、链上验签成本、密钥管理和安全性。
>
> **核心目标：** 不只是创建一个能生成 ML-DSA 密钥的钱包，而是研究现有
> Web3
> 智能账户如何安全地从传统签名体系迁移到后量子签名体系，并用可复现的实验数据衡量代价。

------------------------------------------------------------------------

# 修订说明（V1.0 → V2.0）

本节逐条列出 V2.0 相对 V1.0 的改动，说明改了哪一节、为什么改、依据是什么。改动的两个依据来源为：

- **评审一**（第一轮评审，9 条优化建议，附核实过的 Gas / 版本 / 项目状态数据）；
- **评审二**（第二轮可行性评估，逐条判定 8 项「必须实现」并给出"保三砍三"的排期结论）。

未被下表列出的章节与 V1.0 保持一致。所有引用的 Gas 数值、版本号、项目状态均来自上述两轮评审已核实的来源；两轮数据不一致处以区间给出并标注「待核实」。

| # | 改动章节 | 改了什么 | 为什么改 | 依据 |
|---|---------|---------|---------|------|
| 1 | §1.1、§9.5、§12（Phase 10）、§14、§16（ADR-009） | 交付环境从"公共 Bundler + Sepolia"改为"自托管 Bundler + 私有 mempool（+候选 L2）"，公共 mempool/Sepolia 降级为对照实验；并在 Phase 1 以 ADR-009 定下这一 Gas 约束 | 链上 ML-DSA-44 验签成本（1.2M–8M gas）相对公共 mempool 的 `MAX_VERIFICATION_GAS = 500,000` 上限超出 2.5×–16×，公共 Bundler 几乎必然拒绝；把这个判定留到 Phase 10 才"记录失败"，等于把最大不确定性拖到最后 | 评审一建议 1；评审二 §3.a、§5 | 
| 2 | §15.1、§16（ADR-010）、§17 | 链上验证器首选参考改为 skalenetwork/mldsa-solidity 等经 ACVP 测试的实现，新增 ZKNox/ETHDILITHIUM 与 Fireblocks 优化实现作为候选；arcii99/pqc-wallet 降级为"仅作 Gas 对照/上界参考"；Project Eleven 参考范围改为"链下 PQ 迁移证明思路" | 文档原首选参考 arcii99/pqc-wallet 单次验签 19.9M gas、仅 2 次提交、为在投论文配套代码，直接用会导致确定性拒绝并近乎占满区块；Project Eleven 已于 2026-01 完成 $20M A 轮并全面转向 Bitcoin，ERC-4337/EVM 相关性下降 | 评审一建议 2、§2.2.3、§5.2；评审二 §3.a | 
| 3 | §7.7、§10.4、§13、§16（ADR-003 附注） | Guardian 在 PQ-only 下必须使用 ML-DSA（或等强度 PQ 方案），从"建议"升级为硬性要求；恢复有效安全强度定义为 min(主密钥, Guardian 门槛方案) | PQ-only 模式下 Guardian 可覆盖 ML-DSA 主密钥；若 Guardian 仍用 ECDSA，量子攻击者攻破 2 个 ECDSA Guardian 即可夺取号称"后量子安全"的账户，使 PQ-only 承诺失效 | 评审一建议 3、§3.2 | 
| 4 | §7.1（开头）、§7.8、§10.4、§14 | 把"迁移授权完全依赖 ECDSA 未被攻破"提升为头号安全假设，写进第 7.1 节开头与威胁模型；新增一条威胁"攻击者在迁移完成前已掌握 ECDSA 私钥，用其授权注册攻击者自己的 ML-DSA 公钥" | 整个迁移链条安全性 100% 建立在"迁移发生时 ECDSA 尚未被攻破"之上，原文只在 §7.8 末尾一笔带过，威胁模型未单列 | 评审一建议 4、§3.1 | 
| 5 | §6.2（Scheme A）、§8.3、§12（Phase 1）、§16（ADR-013） | 补充 ERC-7562 验证期存储访问约束；要求 KeyRegistry 存储布局为账户 associated storage，或将 Registry 设为 staked entity；Phase 1 验收加入"已验证选定公钥存储方案符合 ERC-7562 验证作用域规则" | 验证期从独立 KeyRegistry 读公钥很可能违反 mempool 存储访问规则而被 Bundler 拒绝（即使 Gas 可接受），而把 Gas 压低的预注册方案恰恰最容易踩这个坑 | 评审一建议 5、§3.4 | 
| 6 | §9.2、§9.4、§6.2 | calldata 指标拆分为"签名固定开销（2,420 B，两方案都有）/ 公钥可选开销（1,312 B，仅 Scheme B）/ preVerificationGas 增量"，并纳入 EIP-7623 calldata floor 定价 | 原文仅笼统列"Per-operation calldata size"，未区分两方案结构，也未把 calldata 成本映射到 ERC-4337 的 `preVerificationGas` 维度与 EIP-7623 下限计费 | 评审一建议 6、§4；评审二 §3.b | 
| 7 | §7.8、§16（ADR-011、ADR-012） | EntryPoint 版本锁定与 EIP-7702 取舍各写成一条 ADR：ADR-011 默认锁 v0.7，ADR-012 说明 V1.0 暂不纳入 EIP-7702 的理由及其替代方案 | 原文把 EIP-7702 笼统归为"未来方向"，却与 §7.8"EOA 同一地址迁移"需求自相矛盾；版本选择牵涉 Bundler 生态成熟度与 7702 原生支持，必须显式决策 | 评审一建议 7、§2.2.1–2.2.2；评审二 §3.d | 
| 8 | §5.2、§5.1（新增 availability 小节） | Signature Envelope 补 ECDSA low-s（EIP-2 malleability）强制要求，并对齐 `validUntil` 与 ERC-4337 `validationData` 时间语义；§5.1 Mode 2 新增 Hybrid 单密钥丢失的可用性/活性分析 | 原文未规定 low-s，也未说明两套时间语义如何对齐，且完全没有讨论 Hybrid 下丢失任意一把密钥即无法发起普通交易的 liveness trade-off | 评审一建议 8、§3.3、§3.5 | 
| 9 | §12（Phase 1、Phase 4）、§17 | 把"Solidity 验证器选型 + ERC-7562 合规 + Gas 可行性判定"从 Phase 4 前移到 Phase 1；Phase 4 收敛为"纯集成 + 差分测试 + Gas 记录" | 选型本应是 Phase 1（Research & Architecture）的产物；原 Phase 4 两周要同时完成选型+集成+差分+Gas，最可能超时 | 评审一建议 9、§1；评审二 §2、§3.a | 
| 10 | §12（Phase 2–10 排期与"保三砍三"）、§1.3、§13 | 按可行性评估调整排期：明确"保三"（链上真实验证+差分测试、Hybrid AND+可复现 benchmark、安全负测与不变量）与"砍三"（精致前端→最小 CLI/脚本 Demo、Guardian 2-of-3 完整恢复→设计文档+接口占位、公共 Bundler 端到端→自托管或仅 Anvil 并如实记录） | 10–12 周对单人装不下全部范围；瓶颈集中在 Phase 4（极高）、Phase 6（高）、Phase 7/10（Bundler 接受度） | 评审二 §2、§4、§5 | 
| 11 | §2.3、§4 | 补充说明 liboqs 适合链下 Rust 引擎但不提供 Solidity 链上验证器；Rust↔TypeScript 集成以"本地常驻服务"为 V1.0 主路径，WASM 推后 | 原文易让人误以为 liboqs 能覆盖链上；Rust→WASM 存在 getrandom/CSPRNG、包体积、NTT 性能等现实摩擦 | 评审一 §2.2.4；评审二 §3.c | 

------------------------------------------------------------------------

# 0. 给 AI 编码代理的首要说明

本文件是 QuantumSafe 项目的主规格文档（Project Source of Truth），为 V2.0 修订版，取代 V1.0。任何
AI 编码代理、开发者或协作者开始工作前，都应先阅读本文件。

## 0.1 执行规则

1.  **严格按阶段推进。**
    一次只实施当前阶段已经批准的任务，不得未经确认跳到后续阶段。
2.  **先理解，再修改。**
    修改架构、接口、密码学算法、签名格式、账户状态机前，先说明影响并等待项目负责人确认。
3.  **不虚构实现结果。**
    没有实际运行测试，不得声称测试通过；没有部署，不得声称已部署；没有审计，不得声称安全或生产可用。
4.  **不自行实现密码学原语。** 优先使用维护良好、经过公开测试的 ML-DSA
    实现。不得自行编写格密码核心算法作为项目主实现。
5.  **区分链上与链下验证。** 只有在 EVM 合约执行过程中实际验证 ML-DSA
    签名，才可以称为"链上 ML-DSA 验证"。链下验证后再提交结果不等价。
6.  **所有密码学输入必须有明确编码规范。**
    明确字节序列、长度、版本、domain
    separation、哈希方式和签名模式，禁止依赖隐式序列化。
7.  **私钥不得发送到服务器。**
    开发环境也不得把明文私钥、助记词或种子写入日志、分析服务或远程 API。
8.  **所有依赖必须锁版本。** 记录 Solidity compiler、Foundry、Rust
    crate、Node package、EntryPoint、Bundler 和密码学库版本。
9.  **先本地测试，再测试网。** Anvil
    上通过单元测试、集成测试和安全测试后，才进入自托管 Bundler，最后才进入 Sepolia 对照实验。
10. **研究原型不等于生产钱包。**
    在完成独立安全审计、密钥管理评估和正式威胁分析前，不得存放真实资产。
11. **（V2.0 新增）交付环境已在架构层确定为自托管 Bundler + 私有 mempool（+候选 L2）。**
    公共 Bundler / Sepolia 的接受度实验只作为对照数据点，不作为核心交付验收条件。见 ADR-009。

## 0.2 每个开发阶段的交付格式

每个阶段结束时，AI 编码代理必须提交：

-   `Implemented`：实际完成的功能。
-   `Files changed`：新增、修改、删除的文件。
-   `Commands run`：实际执行的命令。
-   `Tests`：测试名称、结果、未通过项。
-   `Evidence`：测试日志、截图、交易哈希或 benchmark 原始数据。
-   `Known limitations`：尚未解决的问题。
-   `Security considerations`：本阶段新增的安全风险。
-   `Next-stage readiness`：是否满足进入下一阶段的验收标准。

未满足验收标准时，应修复当前阶段，不得把失败项默认为通过。

------------------------------------------------------------------------

# 1. 项目概况

## 1.1 基本信息

  -----------------------------------------------------------------------
  项目                                决策
  ----------------------------------- -----------------------------------
  项目名称                            QuantumSafe

  完整名称                            A Post-Quantum Wallet Migration &
                                      Benchmarking Framework

  项目类型                            Web3 Infrastructure / Blockchain
                                      Security / Applied Cryptography

  首要生态                            Ethereum

  账户架构                            ERC-4337 Smart Account

  传统签名                            ECDSA over secp256k1

  后量子签名                          ML-DSA-44，符合 NIST FIPS 204

  开发网络                            Anvil 本地链 → 自托管 Bundler + 私有
                                      mempool（核心交付环境）→ Ethereum
                                      Sepolia + 公共 Bundler（仅作对照）

  交付环境                            （V2.0 变更）自托管 Bundler + 私有
                                      mempool，可调高 `MAX_VERIFICATION_GAS`；
                                      候选 L2 作为降低 Gas 单价的对比环境；
                                      详见 §9.5、ADR-009

  项目定位                            研究型工程原型，可进一步产品化

  预计开发周期                        10--12 周，按阶段验收；范围按"保三砍三"
                                      调整（见 §12）

  当前状态                            Proposed；尚未开始实现
  -----------------------------------------------------------------------

**V2.0 交付环境说明：** V1.0 曾把公共 Bundler + Sepolia 作为核心交付环境，并计划在最后阶段"测试公共 Bundler 是否接受"。经可行性评估，链上 ML-DSA-44 验签成本（见 §9.5 表）相对公共 mempool `MAX_VERIFICATION_GAS = 500,000` 的参考上限超出数倍到十余倍，公共 Bundler 的接受在立项时就能判定为"几乎必然拒绝"。因此 V2.0 把核心交付环境改为**自托管 Bundler + 私有 mempool**（可自行调高验证阶段 gas 上限），把公共 Bundler / Sepolia 保留为**对照实验**，并要求在 Phase 1 以 ADR-009 固定这一决策。

## 1.2 核心问题

当前大量区块链账户依赖椭圆曲线数字签名。足够强大的容错量子计算机未来可能通过
Shor 算法威胁基于椭圆曲线离散对数问题的签名体系。

然而，直接把 ECDSA 替换为 ML-DSA 并不简单：

-   ML-DSA 公钥和签名明显大于 ECDSA。
-   EVM 链上验签可能消耗大量 Gas——且该成本相对公共 mempool 验证上限是**数量级**的确定性冲突，而非"可能偏高"。
-   现有钱包、智能账户和交易基础设施需要兼容。
-   密钥注册、轮换、恢复和迁移需要防止攻击。
-   ERC-4337 Bundler 对验证成本和验证规则（含 ERC-7562 验证期存储/opcode 作用域）有约束。

QuantumSafe 要围绕这些实际问题构建可运行、可测试、可比较的原型。

## 1.3 项目目标

### 必须实现（V1.0）

1.  ERC-4337 智能账户能够通过 ECDSA 验证交易。
2.  使用标准 ML-DSA-44 实现生成密钥、签名和验签。
3.  在 EVM 合约中真实验证 ML-DSA-44 签名（交付环境为自托管 Bundler；公共 mempool 仅作对照）。
4.  实现 ECDSA + ML-DSA 的 Hybrid AND 签名策略。
5.  实现 Legacy → Hybrid → Post-Quantum 的账户策略迁移。
6.  实现公钥注册、密钥轮换和基本恢复流程。
7.  建立可复现的 Gas、签名大小、延迟和交易成本 benchmark。
8.  对签名伪造、重放、降级、未授权迁移等情况进行测试。

> **（V2.0 范围说明）** 第 3、5、6 条是不可替代的研究核心（"保三"）；若 10–12 周排期受限，第 6 条的 Guardian 2-of-3 **完整恢复**可降级为"设计文档 + 接口占位"，第 7 条前端可降级为最小 CLI/脚本 Demo（见 §12 的"保三砍三"）。核心的"链上真实验证 + Rust↔Solidity 差分 + Hybrid AND + 可复现 benchmark + 安全负测"不得砍。

### 暂不实现（明确的非目标）

-   不开发新的 Layer 1 或共识机制。
-   不重新设计 ML-DSA 数学算法。
-   不在 V1.0 支持所有后量子算法。
-   不把 ML-KEM 当作交易签名算法；ML-KEM 是密钥封装机制，不是数字签名。
-   不承诺生产级安全或通过正式审计。
-   不在 V1.0 支持 Bitcoin、Solana 等多链。
-   不以精美 UI 作为第一阶段目标；V2.0 进一步明确前端默认降级为最小 Demo。
-   不把链下验签伪装成链上验签。
-   不在未验证安全性的情况下处理真实资产。
-   不把 EIP-7702 的"EOA 原地升级"纳入 V1.0 核心范围（见 ADR-012），但以 ADR 形式记录其取舍，并可作为可选实验分支。

------------------------------------------------------------------------

# 2. 密码学基线与关键参数

## 2.1 V1.0 算法选择

  ------------------------------------------------------------------------
  用途                    算法                    说明
  ----------------------- ----------------------- ------------------------
  传统账户签名            ECDSA secp256k1         Ethereum 传统签名基线

  后量子账户签名          ML-DSA-44               NIST FIPS 204 标准

  哈希 / domain           Keccak-256              用于构造 Ethereum
  separation                                      账户域分离摘要；不代表
                                                  ML-DSA 本身只依赖 Keccak

  交易授权                ERC-4337 UserOperation  账户授权和执行对象

  账户抽象                ERC-4337                自定义账户验证逻辑
  ------------------------------------------------------------------------

**（V2.0 注）** ML-DSA 内部使用 SHAKE128/SHAKE256，与 Ethereum 账户域分离用的 Keccak-256 是两回事，不得混淆。严禁为降低链上 Gas 而把 ML-DSA 内部的 SHAKE 替换为 Keccak 的"EVM-friendly 变体"充当"标准 ML-DSA 验证"——该变体与标准签名器不可互操作，违反 §5.3.4 与本节的 FIPS 204 合规要求（见 §9.5）。

## 2.2 ML-DSA-44 的标准尺寸

以下是 ML-DSA-44 的标准编码尺寸，实际实现必须以所选库和 NIST FIPS 204
为准：

  对象                  大小
  ------------ -------------
  Public key     1,312 bytes
  Secret key     2,560 bytes
  Signature      2,420 bytes

ECDSA 在 Ethereum 常见签名编码通常为 65 bytes（包含 recovery
参数）；某些紧凑表示为 64 bytes。Benchmark
必须明确采用哪一种编码，不能混用。

## 2.3 密码学实现要求

-   以 NIST FIPS 204 为规范依据。
-   选用有公开测试向量、维护状态良好、可复现构建的 ML-DSA 实现。
-   在选定实现前，检查许可证、维护状态、平台支持、随机数来源、已知问题和测试覆盖。
-   `liboqs` 可以作为候选研究库，但不得未经评估就宣称其构建满足 FIPS 140
    验证或生产合规要求。**（V2.0 补充）** liboqs / Open Quantum Safe 提供的是**链下 Rust 引擎**的 ML-DSA 实现，它**不提供 Solidity 链上验证器**；链上验证器需单独选型（见 §15.1、ADR-010），二者是两套完全不同的东西，不要混为一谈。
-   使用 NIST Known Answer Tests（KAT）或等效测试向量。
-   Rust 与 Solidity / 其他实现之间进行 Differential Testing。
-   不自行编写格密码核心算法。
-   所有随机数必须来自密码学安全随机数生成器（CSPRNG）。
-   私钥不得打印、上传或写入明文日志。

------------------------------------------------------------------------

# 3. 系统总体架构

## 3.1 逻辑架构

``` text
User
 |
 v
QuantumSafe Web Wallet
(Next.js / React / TypeScript)   ← V2.0 默认降级为最小 CLI/脚本 Demo
 |
 v
Wallet SDK
 |------------------------------|
 |                              |
 v                              v
ECDSA Signer                 ML-DSA Signer
secp256k1                    Rust ML-DSA engine
                             （本地常驻服务，私钥不出本地）
 |                              |
 |---------- Signature ---------|
                |
                v
       UserOperation Builder
                |
                v
       ERC-4337 Bundler
       （V2.0：自托管 Bundler + 私有 mempool）
                |
                v
          EntryPoint (v0.7, 见 ADR-011)
                |
                v
       QuantumSafe Account
                |
     |----------|-----------|
     |          |           |
     v          v           v
 ECDSA      ML-DSA       Migration /
 Validator  Validator    Policy / Recovery
     |          |           |
     |----------|-----------|
                |
                v
         Ethereum EVM
       Anvil / 自托管 / (Sepolia 对照)
```

独立的研究与测量环境：

``` text
Benchmark Harness
 |-- Rust cryptographic benchmark
 |-- Foundry gas benchmark
 |-- Storage-cost benchmark
 |-- Bundler integration benchmark (自托管 + 公共对照)
 |-- Python analysis and plots
 |
 v
Raw results + reproducible report
```

## 3.2 模块划分

  模块                主要职责
  ------------------- -------------------------------------------
  Frontend            创建账户、查看状态、签名、迁移、展示结果（V2.0 默认最小化）
  Wallet SDK          统一账户操作、签名器和 UserOperation 流程
  ECDSA Provider      传统签名和验证接口
  ML-DSA Provider     ML-DSA 密钥生成、签名和验签（本地常驻服务）
  Smart Account       执行 ERC-4337 账户验证和交易
  ECDSA Validator     验证传统签名
  ML-DSA Validator    在 EVM 中验证 ML-DSA 签名
  Key Registry        注册和管理公钥（存储布局须符合 ERC-7562，见 §6.2、§8.3）
  Migration Manager   管理签名策略状态和迁移
  Recovery Manager    管理 Guardian 和恢复流程（V2.0 可降级为设计+接口占位）
  Benchmark Engine    测量链下与链上性能
  Security Suite      Fuzz、Invariant、静态分析和差分测试

------------------------------------------------------------------------

# 4. 技术栈

  --------------------------------------------------------------------------
  层级                    建议技术                说明
  ----------------------- ----------------------- --------------------------
  Frontend                Next.js + React +       钱包界面（V2.0 默认最小化）
                          TypeScript              

  Wallet SDK              TypeScript              钱包操作、签名和
                                                  UserOperation

  PQC engine              Rust                    ML-DSA 实现封装

  PQC library             经评估的 FIPS 204 实现  不自行实现算法

  Smart contracts         Solidity                账户、验证器、迁移和恢复

  Account Abstraction     ERC-4337 (EntryPoint    自定义 Smart Account
                          v0.7, 见 ADR-011)       

  Bundler                 自托管 Bundler          私有 mempool，可调高
                          （如 Voltaire /         `MAX_VERIFICATION_GAS`；
                          Rundler / 等）          公共 Bundler 仅作对照

  Contract tooling        Foundry                 编译、测试、部署、Gas 测量

  Local EVM               Anvil                   本地开发和集成测试

  Testnet                 Ethereum Sepolia        真实测试网对照验证

  Static analysis         Slither                 Solidity 静态分析

  Symbolic / invariant    Halmos、Foundry         状态与安全属性验证（Halmos
  testing                 invariant tests         对 ML-DSA 验证器本身跑不动，
                                                  见 §10.3）

  Data analysis           Python                  benchmark 分析和图表

  Version control         Git + GitHub            源代码与协作
  --------------------------------------------------------------------------

**版本锁定要求：** ERC-4337 EntryPoint 版本（默认 v0.7，见 ADR-011）、Bundler 版本、Solidity
compiler、Foundry、Rust dependencies
和密码学库（含链上验证器 commit）都必须在项目启动时锁定。不得在开发过程中无记录地升级。

**（V2.0 补充）Rust → TypeScript 集成路径：** 第一版集成以**本地常驻服务（localhost HTTP/IPC）**为 V1.0 主路径——常驻进程无 per-call spawn 开销、私钥始终留在本地、满足第 0.1 节规则 7；CLI 可作为 Phase 3 的临时过渡。**WASM 推后到 Phase 7 之后、有余力再做**：Rust ML-DSA crate → WASM 存在 `getrandom` 需 js feature、CSPRNG 来源、包体积、NTT 性能等现实摩擦，不应占用关键路径时间。无论采用哪种方式，私钥都必须留在用户控制的本地环境。

------------------------------------------------------------------------

# 5. Hybrid Smart Wallet

## 5.1 三种签名模式

### Mode 1：Legacy

只使用 ECDSA。

``` text
Valid = Verify_ECDSA(message, signature)
```

用途：传统兼容和初始迁移状态。

### Mode 2：Hybrid

ECDSA 和 ML-DSA 必须同时验证通过（AND policy）。

``` text
Valid =
    Verify_ECDSA(message, ecdsaSignature)
    AND
    Verify_MLDSA(message, mldsaSignature)
```

设计理由：在两个算法密钥独立、签名绑定完全相同的消息、两套验证实现正确且没有共同失效原因的前提下，AND
策略避免仅攻破其中一种算法就能单独授权交易。

不得将 AND 误写为 OR。OR
策略会使攻击者只需攻破其中较弱的一套签名即可通过授权。

#### （V2.0 新增）Hybrid 可用性 / 活性分析

AND 策略在**安全**上正确，但有一项必须显式记录的**活性（liveness）代价**：在 Hybrid 状态下，丢失或损坏**任意一把**密钥（ECDSA 私钥或 ML-DSA 私钥其中之一），账户立即**无法发起任何普通交易**，只能走 Guardian 恢复路径。

因此 V2.0 要求：

1.  在用户文档与 UI（或 CLI 提示）中明确告知"Hybrid 下任一密钥不可用即无法正常交易"。
2.  §7.7 恢复流程必须显式定义"Hybrid 单密钥丢失"的恢复语义（例如：由 Guardian 门槛授权，重新注册缺失的那一把密钥，而非强制整体回退或整体轮换）。
3.  benchmark/安全测试应包含"Hybrid 缺任一密钥 → 普通交易被拒 → 走恢复"的端到端用例。

### Mode 3：Post-Quantum

只使用 ML-DSA。

``` text
Valid = Verify_MLDSA(message, mldsaSignature)
```

进入该模式后，ECDSA 不得再作为单独授权路径。

## 5.2 Signature Envelope

建议使用版本化签名封装。以下为逻辑字段示意，不是最终 ABI：

``` solidity
struct SignatureEnvelope {
    uint8 version;
    uint8 mode;
    bytes32 keyId;
    uint64 policyEpoch;
    uint48 validUntil;
    bytes ecdsaSignature;
    bytes mldsaSignature;
}
```

字段含义：

-   `version`：签名封装版本。
-   `mode`：Legacy、Hybrid 或 Post-Quantum。
-   `keyId`：当前授权公钥标识。
-   `policyEpoch`：签名策略版本，用于拒绝旧策略签名。
-   `validUntil`：可选的签名有效截止时间。
-   `ecdsaSignature`：ECDSA 签名数据。
-   `mldsaSignature`：ML-DSA 签名数据。

必须定义严格的长度、字段顺序、编码和解析规则。畸形或超长输入必须安全失败。

#### （V2.0 新增）两项正确性要求

1.  **ECDSA 签名可塑性（low-s / EIP-2 malleability）必须强制处理。** Hybrid 下若不强制 low-s，攻击者可对 ECDSA 部分做可塑性变换。虽然 AND + userOpHash 绑定使其难以直接利用，但标准做法是强制要求 low-s —— 建议直接复用 OpenZeppelin 的 ECDSA 库（内置 low-s 校验），不要手写恢复逻辑。
2.  **`validUntil` 必须与 ERC-4337 `validationData` 的时间语义对齐。** ERC-4337 的 `validationData` 本身按 `validAfter`/`validUntil` 时间区间打包返回。本封装内的 `validUntil` 必须与 `validateUserOp` 返回的 `validationData` 时间区间保持一致，否则会出现"合约内有效但 EntryPoint 判过期"或反之的不一致。Phase 5 必须对这两套时间语义的一致性加测试。

## 5.3 签名消息与 Domain Separation

所有签名必须绑定同一份、明确编码的消息。建议构造包含以下字段的账户授权摘要：

-   协议标识和版本；
-   `chainId`；
-   `account` 地址；
-   `EntryPoint` 地址；
-   `userOpHash`；
-   `policyEpoch`；
-   必要时加入有效期或操作类型。

示意：

``` text
signingDigest = keccak256(
    encode(
        protocolDomain,
        chainId,
        accountAddress,
        entryPointAddress,
        userOpHash,
        policyEpoch
    )
)
```

注意事项：

1.  应优先使用 ERC-4337 EntryPoint 提供的 `userOpHash`，不要自行随意重建
    UserOperation 哈希。
2.  需要验证所选 EntryPoint 版本（v0.7）的 `userOpHash` 是否已经绑定 chainId 和
    EntryPoint；额外 domain separation 应明确且不能产生歧义。此项须在 Phase 1 核实清楚。
3.  ECDSA 和 ML-DSA 必须签署同一份规范化消息。
4.  ML-DSA 的消息输入方式必须与所选 FIPS 204
    实现一致。不得在某一端对消息额外哈希而另一端没有（这同样禁止用 Keccak 变体冒充标准 ML-DSA，见 §2.1、§9.5）。
5.  所有迁移、密钥轮换和恢复操作也必须有独立的 domain separation
    和明确的授权消息格式。

------------------------------------------------------------------------

# 6. 密钥管理与公钥注册

## 6.1 Key Manager 接口

SDK 层可先定义如下抽象接口：

``` typescript
interface PQCKeyManager {
  generateKeyPair(): Promise<KeyPair>;

  sign(
    privateKey: Uint8Array,
    message: Uint8Array
  ): Promise<Uint8Array>;

  verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array
  ): Promise<boolean>;

  exportPublicKey(): Uint8Array;
}
```

`KeyPair` 必须明确私钥、公钥的数据类型、编码格式和所有权。不得把私钥放入
React state、日志或远程 API 请求。本地常驻签名服务应只接收消息、返回签名，私钥不离开服务进程边界。

## 6.2 公钥存储方案

实现并比较两种方案。

### 方案 A：链上存储完整 ML-DSA 公钥

``` text
Register public key
       |
       v
Store full public key
       |
       v
Future UserOperation references keyId
       |
       v
Contract loads public key and verifies signature
```

优点：后续交易不必重复传输完整公钥。

缺点：一次性 Storage Gas 成本较高。

#### （V2.0 关键约束）ERC-7562 验证期存储访问

方案 A 在 `validateUserOp` 期间"从链上加载完整公钥并验签"，会撞上 **ERC-7562（ERC-4337 验证作用域规则）** 对验证阶段可访问存储的限制：原则上验证期只能访问账户自身的 associated storage，或已 stake 实体的存储。若公钥存放在独立的 `KeyRegistry.sol`（§8.1），在验证期跨合约读取很可能**违反 mempool 存储访问规则而被 Bundler 拒绝——即使 Gas 可接受**。把 Gas 压低的"预注册 + 从独立 data 合约读预计算值"模式恰恰最容易踩这个坑。

因此 V2.0 硬性要求（任选其一并在 Phase 1 验证）：

1.  **KeyRegistry 的存储布局设计为账户的 associated storage**（例如槽位以账户地址为前缀 / 映射 key 以账户地址为第一维），使验证期读取落在允许范围内；或
2.  **把 KeyRegistry 设为 staked entity**，以满足 ERC-7562 对已 stake 实体存储访问的放宽。

此约束与自托管 Bundler 的决策相互独立：即便在私有 mempool 放宽了 gas 上限，仍应验证存储访问合规，以便公共 mempool 对照实验有意义，并为未来产品化保留路径。

### 方案 B：链上存储公钥 Hash

``` text
Register public key hash
       |
       v
Store keccak256(publicKey)
       |
       v
UserOperation includes public key
       |
       v
Contract checks public key hash
       |
       v
Contract verifies ML-DSA signature
```

优点：注册时链上存储更小；公钥随 calldata 传入，验证期不跨合约读存储，ERC-7562 压力更小。

缺点：每笔交易都要传输公钥（1,312 B），增加 calldata，且受 EIP-7623 calldata floor 影响（见 §9.4）。

两种方案必须在同一实验环境中比较：

-   Registration Gas
-   Storage Gas
-   Per-operation calldata size（按 §9.4 拆分口径）
-   Per-operation verification Gas
-   Total cost over different transaction counts
-   ERC-7562 验证作用域合规性（方案 A 重点）

## 6.3 私钥保护要求

-   使用 CSPRNG 生成密钥。
-   私钥默认只在用户本地生成和使用；本地常驻签名服务不得把私钥暴露到服务进程之外。
-   禁止明文写入 `localStorage`、日志、数据库或远程 API。
-   如需本地持久化，必须使用经过审查的加密存储和密钥派生方案。
-   不自行设计 KDF 或加密格式。
-   导出私钥必须由用户明确触发，并有安全警告。
-   V1.0 不承诺硬件钱包支持。

------------------------------------------------------------------------

# 7. Wallet Migration Engine

## 7.1 迁移状态机

> **头号安全假设（V2.0 置顶）：整个迁移链条的安全性 100% 建立在"迁移发生时 ECDSA 私钥尚未被攻破"这一前提上。** Legacy→Hybrid 的注册与迁移完全由当前 ECDSA 密钥授权（§7.4）；新 ML-DSA 密钥的 proof-of-possession **防不住**已掌握 ECDSA 私钥的攻击者——攻击者可用偷来的 ECDSA 授权、同时注册**自己的** ML-DSA 公钥并提供合法 PoP，从而把账户迁移到其控制的后量子密钥。因此：迁移必须在传统算法仍可信时**提前完成**；项目**不承诺**在旧 ECDSA 私钥已被攻破（含 harvest-now-decrypt-later 场景）后仍能安全迁移或恢复。该假设在威胁模型 §10.4 中单列。

``` text
LEGACY (ECDSA)
      |
      | ECDSA authorization
      | + new ML-DSA key proof-of-possession
      v
HYBRID (ECDSA AND ML-DSA)
      |
      | both current-policy signatures authorize transition
      v
POST_QUANTUM (ML-DSA ONLY)
```

状态只能按定义的方向迁移。V1.0 不允许普通用户操作从 Post-Quantum 回退到
Legacy。

## 7.2 各状态的授权规则

  状态           普通交易授权       允许的管理操作
  -------------- ------------------ -----------------------------
  Legacy         ECDSA              注册 PQ 公钥、进入 Hybrid
  Hybrid         ECDSA AND ML-DSA   轮换密钥、进入 PQ-only
  Post-Quantum   ML-DSA             PQ 密钥轮换、符合策略的恢复

## 7.3 注册 ML-DSA 公钥

注册时必须同时验证：

1.  当前 Legacy ECDSA 账户对注册操作的授权。
2.  新 ML-DSA 私钥对注册挑战的 proof-of-possession。
3.  新公钥格式、长度和算法参数合法。
4.  keyId 与公钥绑定正确。
5.  迁移状态和 policyEpoch 满足预期。

只写入一个公钥 Hash 不足以证明用户拥有对应私钥。**注意：PoP 只证明注册者持有所注册公钥对应的私钥，并不能证明该公钥属于账户真正的所有者——在 ECDSA 已被攻破的前提下，PoP 无法阻止攻击者注册自己的 PQ 公钥（见 §7.1 头号假设）。**

## 7.4 迁移到 Hybrid

迁移操作由当前 Legacy ECDSA 授权，并要求新 ML-DSA 密钥对同一迁移消息提供
proof-of-possession。成功后：

-   注册 ML-DSA 公钥；
-   policy mode 改为 Hybrid；
-   policyEpoch 单调递增；
-   旧的 Legacy-only 签名立即失效；
-   后续普通交易必须同时提供两种签名。

## 7.5 迁移到 Post-Quantum

从 Hybrid 迁移到 Post-Quantum 时，迁移操作必须由当前 Hybrid 策略授权，即
ECDSA 和 ML-DSA 双方都签署同一迁移消息。

成功后：

-   policy mode 改为 Post-Quantum；
-   policyEpoch 递增；
-   ECDSA-only 授权永久失效；
-   后续交易只能使用当前 ML-DSA 密钥。

## 7.6 Key Rotation

密钥轮换必须：

-   由当前账户策略授权；
-   新密钥提供 proof-of-possession；
-   递增 key version 或 policyEpoch；
-   使旧密钥不能继续授权普通交易；
-   防止并发轮换和旧签名重放。

## 7.7 Guardian Recovery

V1.0 可实现 2-of-3 Guardian 作为研究型恢复方案：

-   Guardian A
-   Guardian B
-   Guardian C

至少两方批准后才能启动恢复。恢复应包含：

-   时间锁；
-   事件日志；
-   新密钥 proof-of-possession；
-   旧密钥撤销；
-   恢复后 policyEpoch 递增；
-   恢复规则在 Legacy、Hybrid 和 Post-Quantum 模式下的差异定义；
-   **（V2.0 新增）Hybrid 单密钥丢失的恢复语义**（见 §5.1）。

### （V2.0 硬性要求）PQ-only 模式下 Guardian 必须为 ML-DSA

在 Post-Quantum 模式下，恢复流程可以覆盖 ML-DSA 主密钥，因此账户真实安全下限 = `min(ML-DSA 主密钥, Guardian 门槛方案)`。V2.0 把 V1.0 的提醒语气升级为**硬性要求**：

- **在 Post-Quantum 模式下，Guardian 的认证密钥必须为 ML-DSA（或等强度 PQ 方案），不得为 ECDSA。** 否则量子攻击者只需攻破 2 个 ECDSA Guardian 即可夺取号称"后量子安全"的账户，使整个 PQ-only 承诺失效（这是 PQ-only 的隐形后门）。
- 恢复流程的有效安全强度必须在威胁模型（§10.4）中显式记录为 `min(主密钥, Guardian 门槛方案)`。
- Hybrid 模式下 Guardian 可暂用 ECDSA，但一旦进入 PQ-only，Guardian 密钥必须已切换为 PQ 方案，否则禁止进入 PQ-only。

### （V2.0 范围说明）排期受限时的降级

Guardian 2-of-3 的**完整实现**（时间锁 + 事件日志 + PoP + 旧钥撤销 + 各模式差异 + Hybrid 单钥恢复）是本项目最复杂且最非核心的子系统。若排期受限（见 §12 保三砍三），允许降级为"**设计文档 + 合约接口占位（含上述 PQ-only 硬约束的接口签名）**"，但不得在未实现的情况下声称恢复已完成。

## 7.8 迁移限制

-   普通 Ethereum EOA 地址不能仅通过部署 ERC-4337 Smart Account
    自动保持原地址。
-   传统 EOA 迁移到新 Smart Account 通常需要部署新账户并转移资产或授权。
-   已有 Smart Account
    是否可以保持同一地址，取决于其账户代码是否预先设计为可升级或模块化。
-   **EIP-7702** 是解决"EOA 原地址升级为 Smart Account"的现成机制，且 EntryPoint v0.8 已原生支持。V2.0 将其取舍写成独立 ADR-012：V1.0 默认**不纳入** 7702 核心范围（理由见 ADR-012），但以 ADR 记录其取舍，并可作为**可选实验分支**；若把"7702 原地升级"提升为研究重点，则需同时改锁 EntryPoint v0.8（见 ADR-011/ADR-012）。
-   如果旧 ECDSA
    私钥已经被攻击者掌握，依靠旧密钥授权迁移可能不再安全（见 §7.1 头号安全假设）。迁移应在传统算法仍可信时提前完成，不能承诺在旧密钥已被攻破后仍能安全恢复。

------------------------------------------------------------------------

# 8. ERC-4337 合约设计

## 8.1 建议合约组件

  合约                       职责
  -------------------------- --------------------
  `QuantumSafeAccount.sol`   Smart Account 主体
  `ECDSAValidator.sol`       ECDSA 验证（强制 low-s）
  `MLDSAValidator.sol`       ML-DSA 验证（集成选定的链上验证器，见 ADR-010）
  `KeyRegistry.sol`          公钥注册和索引（存储布局须符合 ERC-7562，见 §6.2）
  `MigrationManager.sol`     迁移状态机
  `RecoveryManager.sol`      Guardian 和恢复（V2.0 可降级为接口占位）
  `AccountFactory.sol`       Smart Account 部署

## 8.2 ERC-4337 入口

账户应实现所选 ERC-4337 版本对应的账户接口。V2.0 默认锁定 **EntryPoint v0.7**（见 ADR-011），其 `validateUserOp` 使用 `PackedUserOperation`：

``` solidity
function validateUserOp(
    PackedUserOperation calldata userOp,
    bytes32 userOpHash,
    uint256 missingAccountFunds
) external returns (uint256 validationData);
```

v0.7 把 `verificationGasLimit`（账户验证）与 `paymasterVerificationGasLimit` 分离，对本项目"验证阶段极贵"的场景 gas 语义更清晰、更易调试。实际实现必须核对 v0.7 官方接口和验证规则，不得复制不匹配版本的函数签名。

## 8.3 验证流程

``` text
validateUserOp
      |
      v
Check trusted EntryPoint
      |
      v
Decode signature envelope
      |
      v
Check version, mode, keyId, policyEpoch
      |
      v
Build canonical signing digest
      |
      +-----------------------------+
      |                             |
      v                             v
  ECDSA verify (low-s)          ML-DSA verify
      |                             |
      +--------------+--------------+
                     |
                     v
              Apply policy
                     |
                     v
             Valid / Invalid
```

必须检查：

-   只有可信 EntryPoint 可以调用账户验证入口。
-   mode 必须与链上当前 policy 一致（闭合"用 Legacy envelope 绕过 ML-DSA"的降级攻击）。
-   keyId 必须指向当前有效公钥。
-   policyEpoch 必须匹配。
-   nonce 和 UserOperation 哈希必须遵循 EntryPoint 规则。
-   签名长度、解析和内存边界必须安全。
-   ECDSA 验证必须强制 low-s（见 §5.2）。
-   `validationData` 返回的时间区间必须与封装 `validUntil` 对齐（见 §5.2）。
-   验证失败必须返回符合 ERC-4337 v0.7 规范的失败结果。
-   缺失的账户 Gas 付款必须按规范处理。
-   验证器模块不可由不可信用户任意替换。
-   **（V2.0 新增）验证期的所有存储访问必须符合 ERC-7562 作用域规则**（公钥读取见 §6.2）。即便在自托管 Bundler 放宽后，也应记录是否符合公共 mempool 规则，供对照实验使用。

------------------------------------------------------------------------

# 9. PQC Benchmarking Engine

这是项目的主要研究贡献之一。所有性能结论都必须有原始数据和可复现脚本支持。

## 9.1 实验组

  实验组   算法                验证环境
  -------- ------------------- -----------------------
  A        ECDSA               EVM
  B        ML-DSA-44           EVM Solidity verifier
  C        ECDSA + ML-DSA-44   EVM hybrid verifier

另行测量链下 Rust 实现的 key generation、signing 和 verification。

## 9.2 指标

### Cryptographic metrics

-   Key generation time
-   Signing time
-   Off-chain verification time
-   Public key size
-   Secret key size
-   Signature size

### Blockchain metrics

-   Verifier Gas
-   Account deployment Gas
-   Key registration Gas
-   Key rotation Gas
-   Recovery Gas
-   Calldata bytes（**V2.0 拆分**，见 §9.4）
-   `preVerificationGas` 增量（**V2.0 新增**，calldata 成本映射维度）
-   Total UserOperation cost
-   Bundler acceptance / rejection（自托管 vs 公共对照）

### System metrics

-   End-to-end latency
-   Validation failure rate
-   Throughput under a defined load
-   Resource usage
-   Test repeatability

## 9.3 实验方法

每个 benchmark 必须记录：

-   CPU / machine details
-   OS
-   compiler version
-   optimizer settings
-   EVM fork / chain configuration
-   EntryPoint version（v0.7）
-   Bundler version（自托管 / 公共，及其 `MAX_VERIFICATION_GAS` 配置）
-   Solidity verifier commit（见 ADR-010）
-   Rust PQC library and version
-   test input count
-   warm-up policy
-   repetitions
-   median、mean、standard deviation 或 percentile（按指标选择）
-   raw result files

建议先使用固定测试数据和相同交易负载，避免把不同输入、不同编译参数的结果直接比较。

TPS
必须通过定义清晰的并发或负载测试得出，不能把单次本地交易耗时简单换算成网络
TPS。

## 9.4 公钥存储实验（V2.0 扩展 calldata 口径）

比较：

-   Full public key on-chain（方案 A）
-   Public key hash on-chain + public key in calldata（方案 B）

**calldata 指标必须按以下三项拆分，而非笼统的"calldata bytes"：**

1.  **签名固定开销：ML-DSA 签名 2,420 B（两方案都有，每笔交易都在 calldata 里）**；Hybrid 再 +65 B（ECDSA）。
2.  **公钥可选开销：ML-DSA 公钥 1,312 B（仅方案 B，每笔都重传）。**
3.  **对应的 `preVerificationGas` 增量**：calldata 成本在 ERC-4337 中计入 `preVerificationGas`，这是与验证阶段 500k 上限**相互独立**的另一笔开销，必须单独测量与报告。

**计价需纳入 EIP-7623 calldata floor：** 大 calldata 交易会被按字节数设一个 gas 下限（floor），对"每笔都重传公钥"的方案 B 尤其不利。参考数量级：非零字节 16 gas、零字节 4 gas，方案 B 单笔 公钥+签名 ≈ 3,732 B 的 calldata 开销约在数万 gas 量级（相对 1.2M+ 的验证本身不是主要瓶颈，但在 EIP-7623 floor 下对多笔交易的累计成本有实质影响，具体数值以实测为准，待核实）。

输出：

-   注册成本；
-   单笔交易 calldata（按上述三项拆分）；
-   单笔验证成本；
-   `preVerificationGas` 增量；
-   不同交易次数下的累计成本曲线（方案 A 一次性注册成本高但后续不重传；方案 B 注册便宜但每笔重传）。

## 9.5 Gas 约束（V2.0：从"风险"升级为"设计约束"）

链上 ML-DSA Solidity 验证的成本相对公共 mempool 的验证上限，是一个**在立项时即可量化的设计约束**，不是"执行期才发现的风险"。

### 已核实的 Gas 量级（来源见 §15 及两轮评审）

| 实现 | ML-DSA-44 单次验签 Gas | 对比公共 mempool `MAX_VERIFICATION_GAS = 500,000` | 备注 |
|---|---|---|---|
| Fireblocks（声称最优，2026） | ~1.23M | ~2.5× 超 | 把 SHAKE-256 从 ~3M 压到 ~400K，无需协议改动 |
| skalenetwork/mldsa-solidity（预注册密钥） | 2.69M | ~5.4× 超 | FIPS 204、ACVP 测试通过、Yul 写 SHAKE |
| skalenetwork（无预计算） | 5.76M | ~11.5× 超 | |
| ZKNox/ETHDILITHIUM | ~4.9M–8.09M（两轮来源不一，待核实） | ~10×–16× 超 | 开源、NIST 可互操作；SOTA 基线 |
| arcii99/pqc-wallet（原 §15.1 #2 参考，V2.0 降级） | 19.9M | ~40× 超 | 仅作上界对照；4-of-4 多签达 ~79.58M，超单区块 gas 上限（~30–36M） |
| EIP-8051 / EIP-7885 预编译（提案中，未上链） | ~5.73M | ~11.5× 超 | V1.0 不能依赖 |
| "EVM-friendly" Keccak 变体 | ~0.85M | ~1.7× 超 | **与标准签名器不可互操作，禁止冒充标准 ML-DSA** |

Hybrid 模式还要在此之上再叠加一次 ECDSA 验证。

### 结论与分层测试

1.  **公共 Bundler / 共享 mempool：基本不可能走通。** 最优实现 1.23M 也超 500k 上限 2.5 倍，FIPS 合规实现 2.69M–8M 超 5–16 倍。
2.  **自托管 Bundler / 私有 mempool（V2.0 核心交付环境）：** 可调高 `MAX_VERIFICATION_GAS` 绕过 admission 规则，单次 2.69M–5.76M 可进单个区块；但 Guardian 多签、多次 ML-DSA 验签很快冲破 30–36M 区块上限（参考 arcii99 的 ~79.58M 4-of-4），恢复流程设计必须控制单笔验签次数。
3.  **L2：** 只降低 Gas 单价、改善经济性，**不改变 Bundler 的验证上限策略与区块 gas 上限的性质**；作为候选对比环境，不作为绕过验证规则的手段。
4.  **ERC-7562 作用域是独立于 Gas 的另一道关卡**（见 §6.2、§8.3）：纯计算的 ML-DSA 验签在 opcode 层面通常合规，但"从外部 Registry 读公钥"会触雷。

必须分层测试（顺序）：

1.  Solidity verifier 在 Anvil 上正确运行（用选定实现，见 ADR-010）。
2.  Foundry 记录实际 Gas（本地可随意调高 `verificationGasLimit`，所以本地一定能跑通）。
3.  检查 ERC-7562 验证作用域合规（存储/opcode）。
4.  自托管 Bundler（调高 `MAX_VERIFICATION_GAS`）接受 UserOperation。
5.  公共 Bundler / Sepolia 作为**对照实验**，记录其拒绝原因与具体限制。

不得把链下 ML-DSA
验签结果作为链上签名验证的替代品，却仍然宣称账户已实现链上 PQC 验证。

## 9.6 后续优化研究

-   Solidity / Yul 优化（尤其 SHAKE 的实现）；
-   多项式 / NTT 运算优化；
-   calldata 和 storage 成本优化；
-   更适合的 L2 执行环境；
-   ML-DSA 验证预编译（EIP-8051 / EIP-7885）进展跟踪；
-   基于哈希的证明系统或 STARK 证明辅助验证。

任何 ZK 辅助方案都必须单独分析证明系统本身的量子安全性。不能默认所有
SNARK 都具有抗量子安全性。

------------------------------------------------------------------------

# 10. Security Verification 与 Threat Model

## 10.1 必测攻击场景

  测试                           预期结果
  ------------------------------ ------------------------------
  修改 ML-DSA 签名               验证失败
  错误 ML-DSA 公钥               验证失败
  公钥替换                       验证失败
  重放旧 UserOperation           拒绝
  跨链重放                       拒绝
  旧 policyEpoch 签名            拒绝
  Hybrid 缺少 ECDSA 签名         拒绝
  Hybrid 缺少 ML-DSA 签名        拒绝
  PQ-only 使用 ECDSA-only 签名   拒绝
  未授权迁移                     拒绝
  未授权密钥轮换                 拒绝
  Guardian 未达到门槛            拒绝
  PQ-only 下 ECDSA Guardian      拒绝/禁止进入 PQ-only（V2.0 新增）
  ECDSA 可塑性（high-s）变换     拒绝/规范化（V2.0 新增）
  畸形或超长签名输入             安全失败，不发生意外状态改变
  不可信 EntryPoint 调用         拒绝

## 10.2 核心不变量

``` text
Invariant 1:
If mode == POST_QUANTUM,
ECDSA-only authorization must never succeed.

Invariant 2:
A UserOperation executes only if the current policy's
required signature set is valid.

Invariant 3:
A signature from an old policyEpoch must not authorize
an operation under the current policy.

Invariant 4:
A public-key update requires authorization by the
current policy and proof-of-possession of the new key.

Invariant 5:
A successful migration must monotonically increase
policyEpoch and must not silently revert the mode.

Invariant 6:
Only the configured EntryPoint may invoke the
account validation entry point.

Invariant 7 (V2.0):
In POST_QUANTUM mode, no Guardian authenticated solely
by an ECDSA key may contribute to a successful recovery.
```

## 10.3 工具

-   Foundry unit tests
-   Foundry fuzz tests
-   Foundry invariant tests
-   Slither
-   Halmos（**注意：Halmos 符号执行跑不动 ML-DSA 验证器本身——NTT+SHAKE 对符号引擎太重；只用于状态机/策略层不变量，不要期望它验证验证器内部**）
-   NIST ML-DSA test vectors
-   Differential testing between independent implementations（Rust ↔ 链上 Solidity）
-   Manual threat-model review

## 10.4 威胁模型必须覆盖

-   **（V2.0 头号）攻击者在迁移完成前已掌握 ECDSA 私钥，用其授权注册攻击者自己的 ML-DSA 公钥**——项目明确不承诺在此情形（含 harvest-now-decrypt-later）下的安全性（见 §7.1）；
-   恶意交易构造者；
-   重放攻击者；
-   公钥替换攻击者；
-   恶意或失陷 Guardian，**以及 PQ-only 下仍用 ECDSA 的 Guardian 被量子攻击者攻破**（恢复有效强度 = min(主密钥, Guardian 门槛方案)，见 §7.7）；
-   恶意 Bundler / Paymaster；
-   浏览器恶意代码；
-   私钥泄漏；
-   随机数质量不足；
-   合约升级权限滥用；
-   验证器实现错误；
-   算法降级攻击（含用 Keccak 变体冒充标准 ML-DSA）；
-   旧签名与旧策略复用。

------------------------------------------------------------------------

# 11. GitHub 仓库结构

``` text
quantumsafe/
|
|-- apps/
|   |-- web/                (V2.0 默认最小化，可先为 CLI/脚本)
|       |-- app/
|       |-- components/
|       |-- hooks/
|       |-- providers/
|
|-- packages/
|   |-- sdk/
|       |-- wallet/
|       |-- signer/
|       |-- userop/
|       |-- migration/
|       |-- types/
|
|-- crypto/
|   |-- ml-dsa-rs/          (链下 Rust 引擎 + 本地常驻服务)
|       |-- src/
|       |-- tests/
|       |-- Cargo.toml
|
|-- contracts/
|   |-- src/
|   |   |-- account/
|   |   |-- validators/     (含选定的链上 ML-DSA 验证器，见 ADR-010)
|   |   |-- migration/
|   |   |-- registry/
|   |   |-- recovery/
|   |-- test/
|   |-- script/
|   |-- foundry.toml
|
|-- bundler/               (V2.0 新增：自托管 Bundler 配置)
|
|-- benchmark/
|   |-- crypto/
|   |-- gas/
|   |-- storage/
|   |-- bundler/
|   |-- results/
|
|-- security/
|   |-- fuzzing/
|   |-- invariants/
|   |-- reports/
|
|-- docs/
|   |-- architecture.md
|   |-- cryptography.md
|   |-- migration.md
|   |-- benchmark.md
|   |-- threat-model.md
|
|-- scripts/
|-- .github/
|   |-- workflows/
|
|-- README.md
|-- LICENSE
|-- CONTRIBUTING.md
```

可以根据第一阶段实际需要调整目录，但必须保持密码学、合约、SDK、前端、benchmark
和安全测试之间的职责边界。

------------------------------------------------------------------------

# 12. 10--12 周开发路线图与阶段验收（V2.0 调整）

开发按阶段推进。每个阶段都有明确输入、任务、交付和退出条件。阶段未验收，不进入下一阶段。

> **（V2.0 "保三砍三"原则）** 单人在 10–12 周内装不下全部范围，瓶颈集中在 Phase 4（极高）、Phase 6（高）、Phase 7/10（Bundler 接受度）。排期按以下优先级执行：
> - **保三（不可砍）：** (1) 链上真实验证 ML-DSA + Rust↔Solidity 差分测试通过；(2) Hybrid AND + 可复现 Gas/尺寸/延迟 benchmark（含方案 A/B 对比）；(3) 针对伪造/重放/降级/策略 epoch 的负测与不变量。
> - **砍三（排期受限时降级）：** (1) 精致 Next.js 前端 → 最小 CLI/脚本 Demo；(2) Guardian 2-of-3 完整恢复 → 设计文档 + 接口占位；(3) 公共 Bundler + Sepolia 端到端 → 自托管 Bundler 或仅 Anvil 跑通，并按 §9.5 如实记录受限原因。

## Phase 0 --- Project Bootstrap（可在 Week 1 前完成）

### 任务

-   创建 GitHub 仓库。
-   确定许可证。
-   建立分支策略。
-   建立 issue / milestone。
-   锁定基础工具版本。
-   建立 CI。

### 交付

-   可构建的空项目。
-   README。
-   版本锁定文件。
-   CI 初始工作流。

### 验收

-   新环境可以按文档安装依赖。
-   CI 能够执行基础检查。
-   没有提交私钥或敏感凭据。

## Phase 1 --- Research & Architecture（Week 1--2）（V2.0 强化：选型与可行性判定前移到此）

### 任务

-   阅读 ERC-4337 对应版本规范，**锁定 EntryPoint v0.7**（ADR-011）。
-   研究并**选定自托管 Bundler 方案**（ADR-009），确定 `MAX_VERIFICATION_GAS` 调整策略。
-   阅读 NIST FIPS 204。
-   评估 ML-DSA Rust 实现（链下引擎）。
-   **选定链上 ML-DSA Solidity 验证器实现并锁定 commit**（优先 skalenetwork/mldsa-solidity 等经 ACVP 测试的实现；ADR-010），**确认其 Gas 量级、ERC-7562 存储/opcode 约束**。
-   研究链下 PQ 迁移证明思路（如 Project Eleven Yellowpages）作为对比参考。
-   完成账户架构和签名编码设计（含 low-s、validUntil 对齐、ERC-7562 兼容的 KeyRegistry 布局）。
-   完成初版 threat model（含 §7.1 头号安全假设与 §7.7 Guardian PQ 硬约束）。
-   **就 EIP-7702 取舍写出 ADR-012。**

### 交付

-   `docs/architecture.md`
-   `docs/cryptography.md`
-   `docs/threat-model.md`
-   ADR（含 ADR-009 ~ ADR-013）
-   依赖与版本清单（含链上验证器 commit）

### 验收

-   EntryPoint（v0.7）和 Bundler（自托管方案）版本已锁定。
-   ML-DSA 链下库与**链上验证器实现均已选定并锁定 commit，已知其 Gas 量级与 mempool/存储约束**。
-   签名消息、签名封装、公钥格式已定义（含 low-s、validUntil 对齐）。
-   **已验证选定公钥存储方案符合 ERC-7562 验证作用域规则。**
-   账户状态机已定义。
-   主要风险、头号安全假设和非目标已记录。

## Phase 2 --- Basic Smart Account（Week 3）

### 任务

-   Foundry 项目初始化。
-   Anvil 本地链启动。
-   实现基础 ERC-4337 Smart Account（v0.7 接口，可基于官方 SimpleAccount 模板）。
-   实现 ECDSA Validator（强制 low-s）。
-   完成一笔 ECDSA UserOperation。

### 交付

-   可运行的 ECDSA Smart Account。
-   单元测试。
-   本地交易记录。

### 验收

-   正确签名可成功执行。
-   错误签名（含 high-s 可塑性变换）被拒绝。
-   只有可信 EntryPoint 可以调用验证入口。
-   基本 nonce 和 replay 测试通过。

## Phase 3 --- ML-DSA Integration（Week 4）

### 任务

-   Rust 集成 ML-DSA-44。
-   实现 key generation、sign、verify。
-   完成 NIST 测试向量（KAT）。
-   定义 SDK 接口，**搭建本地常驻签名服务**（CLI 可作临时过渡；WASM 推后）。
-   完成 Rust 单元测试和错误处理。

### 交付

-   Rust ML-DSA 模块 + 本地常驻服务。
-   TypeScript 调用接口。
-   测试向量报告。

### 验收

-   公钥、私钥和签名尺寸符合标准。
-   测试向量通过。
-   签名可在独立调用中验证。
-   错误输入安全失败。
-   私钥不出现在日志中、不离开签名服务进程。

## Phase 4 --- On-chain ML-DSA Verification（Week 5--6）（V2.0 收敛为纯集成+差分+Gas）

### 任务

-   **集成 Phase 1 已选定并锁定 commit 的 Solidity ML-DSA Verifier**（不再在本阶段做选型）。
-   实现 MLDSAValidator。
-   实现公钥注册（按 ERC-7562 兼容布局，见 §6.2）。
-   完成链上验签。
-   与 Rust 做差分测试。
-   记录初步 Gas。

### 交付

-   EVM 上真实 ML-DSA 验签。
-   Solidity 测试 + Rust↔Solidity 差分测试。
-   初步 Gas 报告。

### 验收

-   Rust 生成的合法签名可以被 Solidity 验证（差分测试通过）。
-   修改签名或公钥后验证失败。
-   使用独立测试向量交叉验证。
-   记录实际 Gas 和代码来源（commit）。
-   记录 ERC-7562 验证作用域合规情况。
-   如果 Gas 超出可行范围（相对自托管 Bundler 配置），提交明确的技术风险报告，不得假装已解决。

## Phase 5 --- Hybrid Signature（Week 7）

### 任务

-   实现 Signature Envelope（含 low-s、validUntil 对齐）。
-   实现 Hybrid AND 策略。
-   实现 Policy Epoch。
-   统一 ECDSA 和 ML-DSA 的签名消息。
-   测试缺少任一签名的情况（含 §5.1 可用性用例）。

### 交付

-   Hybrid Smart Account。
-   Hybrid 测试集。

### 验收

-   两种签名都正确时交易成功。
-   任意一份签名无效时交易失败。
-   两种签名绑定同一 UserOperation 和账户域。
-   旧 policyEpoch 签名失效。
-   `validUntil` 与 `validationData` 时间语义一致。

## Phase 6 --- Migration Engine（Week 8）

### 任务

-   Legacy → Hybrid。
-   Hybrid → Post-Quantum。
-   Key Rotation。
-   Guardian Recovery 初版（排期受限时降级为设计+接口占位，见 §7.7）。
-   防降级和防重放测试。

### 交付

-   Migration Manager。
-   状态迁移测试。
-   恢复流程测试（或设计文档+接口占位）。

### 验收

-   状态只能按授权方向迁移。
-   PQ-only 状态拒绝 ECDSA-only 授权。
-   PQ-only 下拒绝纯 ECDSA Guardian（Invariant 7）。
-   未授权密钥替换失败。
-   policyEpoch 单调递增。
-   Recovery 不能绕过配置的门槛和时间锁。
-   头号安全假设（§7.1）在文档/测试注释中显式标注。

## Phase 7 --- Frontend & Integration（Week 9）（V2.0 默认最小化）

### 任务

-   钱包基础 UI（默认降级为最小 CLI/脚本 Demo；有余力再做 Next.js）。
-   创建和导入测试账户。
-   签名模式展示。
-   UserOperation 提交。
-   迁移状态展示。
-   集成**自托管 Bundler**。

### 交付

-   完整本地端到端 Demo（CLI 或最小 UI）。

### 验收

-   能发起真实本地交易（经自托管 Bundler）。
-   能展示签名模式和账户状态。
-   失败信息清楚。
-   私钥不上传服务器。
-   UI/CLI 状态与链上状态一致。

## Phase 8 --- Benchmark（Week 10）

### 任务

-   ECDSA / ML-DSA / Hybrid 对比。
-   公钥存储方案 A/B 对比（含 calldata 三项拆分、preVerificationGas、EIP-7623 floor，见 §9.4）。
-   Gas 和 calldata 测量。
-   链下签名延迟测量。
-   生成原始数据和图表。

### 交付

-   `docs/benchmark.md`
-   原始数据文件。
-   可复现 benchmark 脚本。

### 验收

-   测量环境和版本完整记录。
-   所有结论可以通过脚本复现。
-   不把单次测试当作普遍结论。
-   不把本地测试 TPS 冒充真实网络 TPS。

## Phase 9 --- Security Testing（Week 11）

### 任务

-   Fuzz testing。
-   Invariant testing（含 Invariant 7）。
-   Slither。
-   Halmos（仅状态机/策略层，不期望验证验证器内部）。
-   Differential testing。
-   安全问题修复。

### 交付

-   `security/reports/`
-   测试日志。
-   已知问题清单。

### 验收

-   核心安全测试通过。
-   所有未修复问题明确记录。
-   不得把自动化工具运行结果描述成正式安全审计。

## Phase 10 --- Deployment & Documentation（Week 12）（V2.0：自托管为主，公共网对照）

### 任务

-   在 Anvil 完成全流程。
-   **在自托管 Bundler + 私有 mempool 上完成端到端验证（核心交付）。**
-   在 Sepolia + 公共 Bundler 上做**对照实验**，记录接受/拒绝及原因。
-   完善 README 和技术文档。
-   录制演示。

### 交付

-   V1.0 Research Prototype。
-   部署记录和交易哈希（自托管环境；公共网若受限则记录原因）。
-   Demo。
-   Technical Report。

### 验收

-   本地 + 自托管全流程可复现。
-   公共 Bundler / Sepolia 结果如实记录；若受 Gas 或 mempool 规则限制无法完成，必须说明（这是预期结果，见 §9.5）。
-   文档能够让第三方开发者复现。
-   明确标注研究原型，不用于真实资产。

------------------------------------------------------------------------

# 13. 项目验收总表

  功能             最终验收标准
  ---------------- ------------------------------------
  ECDSA Account    能执行有效交易（强制 low-s）
  ML-DSA Account   EVM 实际验证 ML-DSA 签名 + Rust↔Solidity 差分通过
  Hybrid Mode      两种签名必须都通过；含可用性语义
  Migration        三阶段迁移可运行；头号安全假设已记录
  Key Registry     公钥注册和轮换可测试；存储布局符合 ERC-7562
  Recovery         Guardian 门槛和时间锁可测试；PQ-only 下 Guardian 必为 ML-DSA（或降级为设计+接口占位）
  Security         核心负面测试和不变量（含 Invariant 7）通过
  Benchmark        数据可复现；含方案 A/B 与 calldata 拆分
  Frontend         能完成本地端到端流程（最小 Demo 即可）
  Documentation    架构、威胁模型和实验过程完整
  Deployment       本地+自托管完整运行；公共网结果如实记录

本表是工程原型验收，不是生产级安全认证。

------------------------------------------------------------------------

# 14. 主要技术风险与应对（V2.0 更新）

  ----------------------------------------------------------------------------------------------------------
  风险                           级别                    应对
  ------------------------------ ----------------------- ---------------------------------------------------
  链上 ML-DSA 验证成本超公共      High（已量化为设计约束）先完成正确性；交付环境默认自托管 Bundler（调高
  mempool 上限                                           `MAX_VERIFICATION_GAS`）；公共 mempool 仅作对照；
                                                         评估 L2/预编译（ADR-009、§9.5）

  迁移窗口期 ECDSA 已被攻破       High（头号安全假设）    明确不承诺此情形安全；要求在传统算法可信时提前迁移；
                                                         写入 §7.1 与威胁模型 §10.4

  Rust 与 Solidity 结果不一致     High                    KAT、差分测试、严格编码规范、锁定验证器 commit

  公共 Bundler 拒绝高成本验证     High（预期结果）        默认自托管 Bundler；公共 Bundler 仅作对比数据点，
                                                         如实记录拒绝原因

  ERC-7562 验证期存储访问违规     High                    KeyRegistry 布局为 associated storage 或 Registry
                                                         staked；Phase 1 验证（§6.2、§8.3）

  密钥存储不安全                 High                    本地密钥管理，私钥不离开本地签名服务进程

  迁移过程被抢先或替换           High                    双重授权、proof-of-possession、nonce、policyEpoch

  账户降级                       High                    单向状态迁移、PQ-only 禁止 ECDSA 授权、mode 一致性检查

  PQ-only 下 Guardian 仍用 ECDSA High（V2.0 硬约束）     PQ-only 下 Guardian 必须为 ML-DSA；Invariant 7；
                                                         安全强度 = min(主密钥, Guardian)

  Guardian 失陷                  Medium/High             门槛、多方独立密钥、时间锁和恢复限制

  参考代码存在漏洞或许可证问题   Medium/High             独立审查、固定 commit、检查许可证和测试；弃用
                                                         arcii99 作首选（§15.1）

  排期不足以覆盖全部范围         Medium/High             保三砍三（§12）：保核心研究，砍前端/完整恢复/公共网

  Halmos 无法验证验证器内部      Medium                  只用于状态机/策略层不变量，提前降级预期

  UI 与链上状态不一致            Medium                  以链上状态为准，加入状态同步测试
  ----------------------------------------------------------------------------------------------------------

------------------------------------------------------------------------

# 15. 参考项目与资料

这些项目用于学习架构和实现，不代表可以直接作为生产依赖。使用前必须核对当前版本、许可证、审计范围、维护状态和实际支持的算法。

## 15.1 参考实现（V2.0 调整）

### 链上 ML-DSA 验证器（V2.0 首选，经 ACVP/测试向量验证）

1.  **skalenetwork/mldsa-solidity（V2.0 首选参考）**
    -   https://github.com/skalenetwork/mldsa-solidity
    -   FIPS 204、ACVP 测试通过、Yul 实现 SHAKE；预注册密钥 ~2.69M gas、无预计算 ~5.76M gas。
    -   作为链上验证器首选候选；Phase 1 评估并锁定 commit，核对许可证与 ERC-7562 兼容性。
2.  **ZKNoxHQ/ETHDILITHIUM（候选）**
    -   https://github.com/ZKNoxHQ/ETHDILITHIUM
    -   开源、NIST 可互操作的 Solidity ML-DSA 实现；Gas 约 4.9M–8.09M（两来源不一，待核实）。
3.  **Fireblocks 2026 优化实现（候选 / Gas 下界参考）**
    -   把 FIPS 204 合规验证降到 ~1.23M gas（6.6× 提升，主要优化 SHAKE-256）。
    -   核对其是否开源可用、许可证与互操作性。
4.  **arcii99/pqc-wallet（V2.0 降级为 Gas 上界对照参考）**
    -   https://github.com/arcii99/pqc-wallet
    -   单次验签 ~19.9M gas、仅 2 次提交、为在投论文配套代码；4-of-4 多签 ~79.58M gas（超单区块上限）。
    -   **不得作为首选集成对象**；仅作 Gas 上界/对照参考。不得把论文或 README 的测试数据当作独立审计结论。

### 架构 / SDK / 迁移思路参考

5.  **Project Eleven / Yellowpages（V2.0 调整参考范围）**
    -   https://www.projecteleven.com/
    -   已于 2026-01 完成 $20M A 轮并全面转向 Bitcoin（Yellowpages）；其生产级公开成果为比特币地址链接，**作为 ERC-4337/EVM 智能账户的架构参考相关性已下降**。
    -   V2.0 将其参考范围限定为"**链下 PQ 迁移证明（Yellowpages）思路**"，可对比其为何用链下 PQ 证明而非链上 ECDSA 授权做迁移（呼应 §7.1）。
6.  **Pali Wallet**
    -   https://docs.paliwallet.com/docs/users/post-quantum-signer
    -   参考 Post-Quantum Signer、Smart Account 和恢复设计；核对其当前算法参数和 Alpha 限制。
7.  **Quantum Wallet**
    -   https://docs.quantum.phd/wallet/overview
    -   参考 ML-DSA 钱包和 ERC-4337 产品原型；核对当前测试网络、合约和功能状态。
8.  **Ethereum Post-Quantum Research**
    -   https://pq.ethereum.org/
    -   参考 Ethereum 长期后量子迁移研究。

## 15.2 标准和协议

1.  NIST FIPS 204 --- Module-Lattice-Based Digital Signature Standard:
    -   https://csrc.nist.gov/pubs/fips/204/final
2.  ERC-4337:
    -   https://eips.ethereum.org/EIPS/eip-4337
3.  ERC-7562 --- Account Abstraction Validation Scope Rules:
    -   https://ercs.ethereum.org/ERCS/erc-7562
4.  EIP-7623 --- Increase calldata cost (calldata floor):
    -   https://eips.ethereum.org/EIPS/eip-7623
5.  EIP-7702 --- Set EOA account code:
    -   https://eips.ethereum.org/EIPS/eip-7702
6.  EIP-8051 / EIP-7885 --- ML-DSA verification precompile（提案中，待核实进展）
7.  Ethereum Post-Quantum Research:
    -   https://pq.ethereum.org/

在具体实现前，必须再次阅读规范原文和当前版本文档。本文不是规范的替代品。

------------------------------------------------------------------------

# 16. 架构决策记录（ADR）（V2.0 扩充）

以下决策作为 V2.0 默认配置。若需要更改，必须创建新
ADR，说明原因、替代方案、风险和迁移影响。

  --------------------------------------------------------------------------------------
  ID                      决策                    理由
  ----------------------- ----------------------- --------------------------------------
  ADR-001                 首先支持 Ethereum       聚焦账户和 EVM 验证问题

  ADR-002                 使用 ERC-4337           自定义智能账户验证逻辑

  ADR-003                 ML-DSA-44 作为首个 PQC  NIST 标准化、参数较小、便于建立基线；
                          算法                    PQ-only 下 Guardian 亦须用 ML-DSA（§7.7）

  ADR-004                 ECDSA + ML-DSA Hybrid   防止仅攻破一种签名算法即可授权
                          使用 AND                

  ADR-005                 Anvil + 自托管 Bundler  本地可控、绕过公共 mempool 验证上限；
                          +（Sepolia 对照）       Sepolia/公共 Bundler 仅作对照

  ADR-006                 Rust 封装 PQC +         复用成熟实现；私钥留本地；WASM 推后
                          本地常驻签名服务        

  ADR-007                 先做研究型原型          优先验证安全性和可行性

  ADR-008                 先做正确性，再做 Gas    避免优化掩盖算法实现错误
                          优化                    

  ADR-009（V2.0 新增）    链上 PQC 验证交付目标    ML-DSA 验签成本（1.2M–8M）远超公共
                          为自托管 Bundler +       mempool `MAX_VERIFICATION_GAS=500k`，
                          私有 mempool；公共       公共 Bundler 几乎必然拒绝；把可行性
                          mempool 仅作对照         判定前移，避免最后才"记录失败"

  ADR-010（V2.0 新增）    链上验证器首选           arcii99（19.9M/2 commits）不可直接用；
                          skalenetwork/mldsa-      skalenetwork 经 ACVP 测试、2.69M gas；
                          solidity（经 ACVP），    Phase 1 选型并锁 commit，核对 ERC-7562
                          arcii99 降级为对照       

  ADR-011（V2.0 新增）    EntryPoint 默认锁 v0.7   §8.2 示意即 PackedUserOperation（v0.7/
                                                  v0.8）；v0.7 分离 verificationGasLimit，
                                                  Bundler 生态最成熟；v0.6 legacy 不选；
                                                  v0.8 更新但工具滞后、复杂度高——仅在
                                                  把 EIP-7702 提升为研究重点时才改锁 v0.8

  ADR-012（V2.0 新增）    V1.0 暂不纳入 EIP-7702   7702 可解决"EOA 原地址升级"（§7.8）且
                          的 EOA 原地升级          v0.8 原生支持，但 V1.0 核心是迁移状态机
                                                  与链上验签成本研究；7702 会引入 v0.8 的
                                                  额外不确定性。替代方案：部署新 Smart
                                                  Account 并转移资产/授权。保留为可选实验
                                                  分支：若提升为重点则改锁 v0.8（ADR-011）

  ADR-013（V2.0 新增）    KeyRegistry 存储布局须   验证期跨合约读公钥会违反 ERC-7562 被
                          符合 ERC-7562（账户      Bundler 拒绝（即使 Gas 可接受）；Phase 1
                          associated storage 或    必须验证合规（§6.2、§8.3）
                          Registry staked）        
  --------------------------------------------------------------------------------------

------------------------------------------------------------------------

# 17. 第一阶段的具体启动任务（V2.0 更新）

项目启动后，第一件事不是写钱包 UI，也不是直接复制 Solidity ML-DSA
验证器。

第一阶段（Research & Architecture）应按以下顺序完成：

1.  建立 GitHub 仓库和基础目录。
2.  阅读并锁定 ERC-4337 EntryPoint 版本（默认 v0.7，ADR-011）。
3.  选定匹配该版本的**自托管 Bundler** 方案与开发工具，确定 `MAX_VERIFICATION_GAS` 调整策略（ADR-009）。
4.  阅读 NIST FIPS 204，确认 ML-DSA-44 参数和编码。
5.  评估 Rust ML-DSA 库（链下引擎）的许可证、维护状态、测试向量和 API。
6.  **评估并选定链上 ML-DSA Solidity 验证器**（优先 skalenetwork/mldsa-solidity，固定 commit、核对许可证、确认 Gas 量级与 ERC-7562 约束；ADR-010）；研究 arcii99 作对照、Project Eleven Yellowpages 的链下迁移证明思路。
7.  定义 Signature Envelope（含 low-s、validUntil 对齐）。
8.  定义 signing digest 和 domain separation。
9.  定义 Legacy / Hybrid / Post-Quantum 状态机，写明 §7.1 头号安全假设。
10. 完成 threat model（含迁移窗口期 ECDSA 已被攻破、PQ-only Guardian 硬约束）。
11. 验证选定公钥存储方案符合 ERC-7562（ADR-013）。
12. 写出第一版架构文档和 ADR（ADR-009 ~ ADR-013）。
13. 提交 Phase 1 验收报告。

**Phase 1 的最终产物是经过确认的技术规格（含链上验证器选型、Gas 可行性判定与交付环境决策），不是一个尚未理解的代码仓库。**

------------------------------------------------------------------------

# 18. 项目成功标准

QuantumSafe V1.0 的成功不以 UI
是否漂亮、代码行数多少或是否使用了最新技术作为标准。

真正的成功标准是：

1.  第三方开发者能够复现项目。
2.  ML-DSA 签名确实在 EVM 合约中得到验证，并与 Rust 实现差分测试一致。
3.  Hybrid AND 策略和迁移状态机有明确安全语义（含头号安全假设与 PQ-only Guardian 硬约束）。
4.  关键攻击场景有自动化测试。
5.  Gas、签名大小和延迟有真实测量数据（含方案 A/B 与 calldata 拆分）。
6.  所有设计取舍、失败实验和局限性均被记录（含公共 Bundler 的拒绝）。
7.  项目不夸大安全性，不把研究原型包装成生产级钱包。

------------------------------------------------------------------------

# 19. 可直接交给 AI 编码代理的项目指令

你是 QuantumSafe 项目的技术负责人和资深 Blockchain Security
Engineer。请先完整阅读本文件（V2.0），并把它视为项目的主规格。

你的工作方式：

-   严格按阶段推进；
-   当前阶段未验收，不得擅自实现下一阶段；
-   开始编码前先检查仓库现状和现有依赖；
-   对所有密码学实现优先复用经过验证的库（链上验证器用 ADR-010 选定实现）；
-   不自行编写 ML-DSA 数学核心；
-   不得将链下验签描述为链上验签；
-   不得用 Keccak 变体冒充标准 ML-DSA；
-   不得把未经审计的参考代码当作可信生产代码；
-   交付环境默认自托管 Bundler，公共 Bundler 仅作对照；
-   所有关键接口、签名编码、状态迁移都必须有测试；
-   所有测试结果必须真实运行并记录；
-   任何架构变更先提出 ADR；
-   私钥不得上传服务器或写入日志、不得离开本地签名服务；
-   对安全问题优先于功能进度；
-   排期受限时按"保三砍三"（§12）取舍，并如实记录被砍项；
-   每阶段结束按第 0.2 节格式汇报。

**当前允许执行的任务：Phase 1 --- Research & Architecture。**

在项目负责人明确验收 Phase 1 并批准 Phase 2
前，不要开始实现完整智能账户、ML-DSA Solidity 验证器或钱包前端。

------------------------------------------------------------------------

## 文档结束

本文件定义 QuantumSafe V2.0
的目标、架构、技术边界、阶段计划和验收标准。所有未在本文中明确批准的功能，默认不属于
V1.0 范围。本修订版在 V1.0 基础上落实了两轮评审的全部关键结论（见开头"修订说明"）。
