# QuantumSafe 威胁模型

依据规格 v2.0（`QuantumSafe_Project_Spec_v2.0.md`）与 Step 1 事实核查包（`step1-fact-check-package.md`）。核查日期为 2026-12-04。本文为 QuantumSafe Phase 1 Step 4 修订稿。

## 安全假设与保护对象

头号威胁是 **ECDSA 在迁移完成前已被攻破**。在 Legacy 阶段，控制旧 ECDSA 的攻击者可以授权注册自己控制的新 ML-DSA 公钥，提供合法 PoP 并先于原持有人迁移。PoP 只证明新钥的控制权。迁移与恢复的安全承诺以前置旧钥仍可信为条件。在该条件失效时，包括 harvest-now-decrypt-later 所指的先收集暴露材料、后利用量子能力的情境，项目不承诺迁移或恢复安全。在 Hybrid 阶段，针对已正确绑定的 PQ 钥，仅取到 ECDSA 仍无法满足现行 AND 策略。来源为规格 §5.1、§7.1、§7.8、§10.4 和 Step 1 §7。

保护对象包括账户资产的操作权限、当前策略和密钥绑定、本地签名密钥以及迁移和恢复的可用性。外部边界包括 CLI 与签名服务、Bundler／Paymaster、可信 EntryPoint、锁定的验证器／Factory 及其数据代码。验证器尚未审计。ERC-7562 对上游锁定源码与本稿设计路径的静态合规论证通过；项目编译产物的实测验证点列于 Phase 4/7。下表是后续预期结果。来源为规格 §0.1、§3、§6–10 与 Step 1 §1–5。

## §10.1 攻击场景与预期结果

| # | 攻击场景 | 预期结果与判据 |
|---:|---|---|
| 1 | 修改 ML-DSA 签名 | EVM 验签失败，当前授权无效。对管理 UserOp 外部篡改新钥 PoP 的验证期判据见场景 17。 |
| 2 | 错误 ML-DSA 公钥 | A/B 均以权威 pkHash 定位 A/T。绑定不符时在探测数据地址前拒绝；换用其他公钥签署的当前授权无法通过。 |
| 3 | 公钥替换 | keyId、版本、pkHash、现行授权和操作签名约束替换。擅自写入候选指针或替换 A/T 不能激活新钥。 |
| 4 | 重放旧 UserOperation | EntryPoint nonce 拒绝已消费操作。同 bundle 的旧策略快照在执行前被拒绝。 |
| 5 | 跨链重放 | chainId 与 EntryPoint 域绑定，链变化后摘要不同，签名验证失败。 |
| 6 | 旧 policyEpoch 签名 | 信封与操作体快照不符则拒绝。同一 bundle 内先切换策略时，由执行入口再次拒绝旧 epoch。 |
| 7 | Hybrid 缺少 ECDSA 签名 | 拒绝。ECDSA 丢失时普通交易停摆，若启用恢复则由 Guardian 门槛恢复 ECDSA。 |
| 8 | Hybrid 缺少 ML-DSA 签名 | 拒绝。ML-DSA 丢失时普通交易停摆，若启用恢复则由 Guardian 门槛恢复 ML-DSA。 |
| 9 | PQ-only 使用 ECDSA-only 签名 | 因签名集不满足 PQ 策略而拒绝。ECDSA 不得单独触发执行或管理。 |
| 10 | 未授权迁移 | 不满足源模式、当前授权、候选新钥迁移 PoP 或 PQ Guardian 门禁时，根据所在阶段拒绝，模式和 epoch 保持。 |
| 11 | 未授权密钥轮换 | 缺当前策略授权、缺新钥 PoP 或期望旧版本不符均拒绝。两笔竞争操作只有先实施的合法者可改变记录。 |
| 12 | Guardian 未达到门槛 | 少于两个不同有效 Guardian 身份时不启动计时。索引仅定位验签钥，按验签通过的公钥 `pkHash` 去重；同一身份重复批准不计数。时间锁或 PoP 缺失时无法完成。 |
| 13 | PQ-only 下使用 ECDSA Guardian | 百分之百 ML-DSA Guardian 配置是进入 PQ 的门禁。ECDSA 签名在 PQ 恢复分支不可计数。 |
| 14 | ECDSA high-s 可塑性变换 | OpenZeppelin ECDSA 拒绝 high-s 与非法 v，账户无有效授权。 |
| 15 | 畸形或超长签名输入 | 解析在固定边界内安全失败。不变更账户资产、策略、密钥绑定。校验 `signature` 的各模式边界及管理 `callData` 的规范长度，外部篡改 PoP 见场景 17。 |
| 16 | 不可信 EntryPoint 调用 | 账户验证／执行入口拒绝，测试验证取款、通用执行与管理入口都无绕过路径。 |
| 17 | 外部篡改管理 UserOp 的 PoP，保留当前授权签名 | `callData` 变化使 `userOpHash` 和 `D` 变化，原授权在验证期即被拒绝，不消费 EntryPoint nonce。 |
| 18 | 重复或同一身份 Guardian 批准 | 同一 `pkHash` 的有效批准最多计一次。初始化及配置新增／替换出现重复 pkHash 时 revert；重复批准不能启动时间锁。 |

来源为规格 §5、§6.2、§7、§8.3、§10.1 和 Step 1 §1–3。

### 验证与执行阶段的负测边界

| 操作 | `validateUserOp` 的当前授权 | `execute` 的新钥 PoP |
|---|---|---|
| Legacy 注册 PQ 公钥（含替换尚未激活的候选钥） | 当前 ECDSA | 候选 ML-DSA 签独立注册 PoP 摘要 |
| Legacy → Hybrid | 当前 ECDSA | 同一候选 ML-DSA 签独立迁移 PoP 摘要 |
| Hybrid → PQ | 当前 ECDSA AND 当前 ML-DSA，签同一迁移摘要 | 沿用当前 ML-DSA，双方已签迁移摘要，无独立新钥 PoP |
| Phase 6 轮换 | Legacy 为当前 ECDSA（仅槽 1，候选 PQ 替换走 `REGISTER`），Hybrid 为当前 ECDSA AND 当前 ML-DSA（槽 1 或 2），PQ 为当前 ML-DSA（仅槽 2） | 拟启用的新密钥签独立轮换 PoP 摘要 |

主体签名在验证期，A/B 共享由 `pkHash` 定位已预注册 A/T 的快验路径。管理 PoP 位于 `callData` 并签不含 `userOpHash` 的独立 `popDigest`。当前授权 `D` 通过 `userOpHash` 覆盖 PoP 字节；PoP 本身在执行期校验一次。验证通过但执行回滚的用例限于授权者确实签过无效的 PoP、快照改变等执行失败条件，另检查回执与状态。提前分笔准备 A/T，Legacy 注册记录候选，迁移或轮换再提交授权操作。轮换同笔计入 A/T 的两快 13.21M、一快一慢 16.28M、两慢 19.35M 对照 16,777,216 cap，最后一种超限，一快一慢仅约余 0.50M。来源为规格 §6–8、Step 1 §1、§3、§6 和 [ADR-013](adr/ADR-013.md)。

`validUntil = 0` 表示永不过期（解码为 `2^48−1`），`validAfter = 0` 表示立即生效。接受条件包含两端 `validAfter ≤ block.timestamp ≤ validUntil`。测试两时间字段中任何一个被篡改即改变 D，过早、过晚或反向区间都不能执行。跨账户、跨 EntryPoint、签名版本、模式、keyId 或操作域被更改均须拒绝。来源为规格 §5.2–5.3、Step 1 §1 和 [密码学](cryptography.md)。

### Phase 6/9 恢复端到端测试清单

- 丢钥（场景 7、8 与 PQ 主钥丢失）：普通交易无法推进 `policyEpoch`，但两个不同身份批准后，合法恢复仍能经时间锁完成。核对只替换丢失钥、旧钥撤销、模式保留及 nonce／epoch 各前进一次。
- 竞争请求（场景 12、18）：达到门槛排队时，`recoveryNonce` 即锁定给唯一待执行请求；即使不同新钥承诺，第二个同 nonce 请求提交即拒绝。只有首个能完成。分别核对完成、有效取消、超时清理才消费 nonce 并释放占位，下一请求须使用下一 nonce；策略快照过期的旧请求不能完成。

## §10.2 核心不变量

| # | 必须保持的性质 | 检查方法 |
|---:|---|---|
| 1 | PQ 模式中 ECDSA-only 授权永远不成功。 | 对普通交易、迁移、轮换、恢复及直接入口分别构造授权缺失。 |
| 2 | UserOp 只有满足当前策略要求的签名集才可执行。 | 对 Legacy、Hybrid AND、PQ 与同 bundle 策略改变做正负例。检查验证和执行的相同快照。 |
| 3 | 旧 policyEpoch 的签名不能授权当前策略下的操作。 | 重用注册、迁移、两类轮换、恢复前的旧操作与旧 PoP。 |
| 4 | 更新公钥须由现行适用策略授权并验证新钥 PoP。 | 常规管理用主策略，启用恢复时用模式限定的 Guardian 策略。测试缺任一授权、重复批准、预注册抢先和只写哈希的情况。 |
| 5 | 成功迁移必单调增加 policyEpoch，模式不暗中回退。 | 遍历允许转移、非法反向、执行失败、竞争交易和整数上界，查状态与事件。 |
| 6 | 只有配置的 EntryPoint 能调用账户验证入口。 | 外部账户、其他 EntryPoint 和代理直接调用均须失败。 |
| 7 | PQ 模式中，只有 ECDSA 认证的 Guardian 无法贡献任何成功恢复。 | PQ 迁移检查三名 ML-DSA Guardian。初始化及 `GuardianConfig` 检查公钥 `pkHash` 两两不等，新增／替换与其余两把钥比较，相等即 revert。按验签通过的 `pkHash` 去重，索引只定位。占位版本检查入口 fail closed 和同一 PQ 门禁。 |

用 Foundry 单测和 fuzz 覆盖输入、时间、权限，invariant tests 覆盖状态序列。Slither 检查权限与调用，Halmos 仅验证策略层，ML-DSA 内部用 NIST 向量与独立差分。来源为规格 §7、§8、§10.2–10.3 和 Step 1 §2–4。

## §10.4 威胁方与残余影响

| 威胁方或失效来源 | 防护与残余影响 |
|---|---|
| 迁移完成前掌握 ECDSA 的攻击者 | 旧钥可信时提前建立并激活可靠绑定。Legacy 的首次信任仍依赖 ECDSA。失陷后新钥 PoP 可能由攻击者合法提供。 |
| 恶意交易构造者 | 规范编码、当前模式、链／账户／EntryPoint／nonce 与操作域绑定。本地签名器展示来源、目标、费用和状态变化。用户错误确认仍可授权恶意交易。 |
| 重放攻击者 | EntryPoint nonce、域、时间、epoch、keyVersion、Guardian 集版本及恢复 nonce。重组可影响可见状态，应按目标链记录确认状态。 |
| 公钥替换攻击者 | 同一账户的稳定 keyId、pkHash、源策略与 PoP。所有预计算使用固定 Factory、参数集与 CREATE2 地址。 |
| 恶意或失陷 Guardian、量子攻击者 | 独立 2-of-3、时间锁、事件、取消、撤销与 PoP。待执行请求可由当前账户策略自身授权或当前 2-of-3 Guardian 多数取消，Guardian 签名绑定取消动作及该请求。Hybrid／PQ 丢钥而无法发普通交易时，Guardian 多数是唯一取消路径，时间锁提供发现和响应窗口。PQ 门禁排除 ECDSA Guardian。恢复有效强度 = min(主密钥, Guardian 门槛方案)。两名有效 Guardian 同时失陷会威胁恢复安全。 |
| 恶意 Bundler／Paymaster | 不能替代账户签名。可丢弃、重排、扣留、拒绝赞助或导致 Gas／延迟问题。无 paymaster 自付是基线，区分模拟通过、纳入 bundle、执行成功及完成确认。 |
| 浏览器恶意代码 | 采用系统下述回环服务边界，浏览器无 token 或密钥访问。恶意网页可以诱导用户批准错误摘要，可信本地确认显示原始操作字段。 |
| 私钥外泄 | 进程隔离、受审查的本地加密存储、敏感字段清理与密钥轮换。主机或签名进程失陷超出隔离保护。 |
| 随机数质量不足 | OS CSPRNG，取随机数失败须中止。确定性测试签名保持测试用途。审查各实现构建的 RNG 同源风险。 |
| 合约升级权限滥用 | 账户绑固定 EntryPoint、验证器／工厂和策略。V1.0 基线无可升级的验证路径或可变指针。新构建或未来升级须重新检查信任与 COD-010。 |
| 验证器实现错误 | 锁定 commit、测试向量、跨库差分、拒绝样例和真实 trace。上游 ACVP 与内建测试覆盖有限，运行集成仍留待后续。 |
| 算法降级攻击 | 检查当前链上 mode、版本和标准算法，Hybrid 固定 AND，PQ 不接受 ECDSA-only，Keccak 内部哈希变体不进入标准 ML-DSA 路径。 |
| 旧签名和旧策略复用 | 所有策略写入成功同步推进 epoch，执行期再校验快照，稳定 keyId 后面的旧版本无法继续授权。 |

依据规格 §5–8、§10.4 与 Step 1 §1–8。混合签名安全性假定密钥独立、算法及实现无共同失效，Hybrid 任一密钥不可用会中断普通交易。Guardian 完整实现可降级为设计与接口占位，届时恢复入口关闭、显示其未实现状态，PQ 迁移仍检查三名 `pkHash` 两两不等的 ML-DSA Guardian。来源为规格 §5.1、§7.7、§12。

## 本地签名服务与浏览器攻击

V1.0 选择 localhost HTTP 支持 Rust 与原生 TypeScript CLI，监听 `127.0.0.1`，校验精确的数值 `Host` 和端口。拒绝携带 `Origin`／`Sec-Fetch-*` 的浏览器请求、跨站预检及代理转发，禁用 CORS 和 cookie。数值 Host 白名单用于防 DNS Rebinding，鉴权前均不处理签名。原生 CLI 通过受用户权限保护的文件或继承通道拿一次服务会话 token。受保护 API 校验 Bearer token，签名用 POST JSON 并限制大小与速率。普通 API 只返回公钥、签名或错误。日志、localStorage、前端状态、远程 API 均禁止包含私钥、种子或助记词。备份仅在用户明确触发并确认安全警告后导出加密文件，明文私钥停留在签名服务进程内。残余风险来自同用户恶意进程、浏览器诱导、本机权限扩大和备份口令失陷。按规格 §4、§6.3、§10.4 验证该边界，具体架构见 [系统架构](architecture.md)。

## Project Eleven Yellowpages 对比

Yellowpages 白皮书 v1.0.0 §2–4 描述链下所有权登记与证明，绑定 Bitcoin 地址和 PQ 地址。旧、新钥交叉签名用于证明双边控制。固定提交 `0485a71f4da4a542dc36a79ad18ebb41b75313ef` 的 proof service 在 AWS Nitro Enclave 内检查 Bitcoin、ML-DSA-44 和 SLH-DSA-SHA2-128s 三类地址所有权，生成嵌入地址的 TEE attestation。客户端到 enclave 使用 ML-KEM 与 AES-GCM 保护会话。可信边界包括 enclave 代码、硬件与验证 attestation 的一方。白皮书还讨论 ZK、IPFS、Bitcoin 锚定和时间证据。公开服务当前可用性、实际外部时间锚定待核实。来源为 Step 1 §7。[Yellowpages 白皮书](https://www.yellowpages.xyz/whitepaper/v1.0.0.pdf) · [锁定的证明服务源码](https://github.com/p-11/yellowpages-proof-service/blob/0485a71f4da4a542dc36a79ad18ebb41b75313ef/src/prove.rs)

可借鉴在旧钥可信时独立提交可验证、可排序的新钥绑定。如果未来接纳方认可且登记有可信的时间记录，先于失陷的历史绑定可保留区分度。QuantumSafe 首次 PQ 登记由 ECDSA 授权，PoP 只证明对新钥的控制，无法独立证明原账户持有人身份。Yellowpages 保留可能暴露 Bitcoin 公钥的证明材料于隔离环境，其收益针对尚未公开公钥的地址，不能直接套用于公钥已公开的账户。来源为 Step 1 §7 和规格 §7.1。

对 ERC-4337 架构，Step 1 §7 核实 Project Eleven 另有经审计的 Quantum Vault / libqc 参考实现，支持 ERC-4337 与 Bitcoin。规格 v2.0 修订 #2／§15.1 关于 ERC-4337／EVM 相关性下降的判断与该证据不符。可用 Quantum Vault / libqc 作账户抽象架构参考，Yellowpages 对应 Bitcoin 链下迁移证明。来源为 [Step 1 §7](archive/phase1/step1-fact-check-package.md#7-project-eleven-yellowpages-与迁移信任起点) 和 [Quantum Vault 发布说明](https://www.projecteleven.com/blog/quantum-vault---an-audited-reference-implementation-for-account-abstraction)。

## Phase 1 无法验证的残余风险

1. **Rust ↔ Solidity 差分实测**。两款 Rust 库与 SKALE 快／慢路径、Fireblocks 互验及负样例。Step 1 §2–4、§8。
2. **ERC-7562 真实 Bundler tracer**。已部署和未部署依赖的 canonical 验证轨迹，以及实际 opcode、槽位、代码哈希与验证帧归属。Step 1 §3、§5、§8。
3. **ZKNox 完整 ACVP**。主线 ML-DSA-44 完整 ACVP sigVer 及精确注册实测 Gas。Step 1 §3、§6、§8。
4. **Yellowpages 在线服务**。当前公开端点可用性与实际外部时间锚定状态。Step 1 §7–8。
5. **Bundler 端到端收包／打包**。目标链上实际注册、轮换、Gas 余量，以及私有和公共对照下的估算、收包、打包、入块。Step 1 §5–6、§8。
