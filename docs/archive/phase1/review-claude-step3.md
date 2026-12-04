已读完全部输入（Step 1 事实核查包、架构/密码学/威胁模型/依赖四篇、ADR-009~013、规格 v2.0 全文）。以下是对抗性评审结论，按严重度分档。先说明：多处核心算术与绑定我做了独立复核，**是对的**，不重复表扬，只在相关条目里点名确认，避免你误以为我没查。

---

# 一、必须改（否则 Phase 1 不能验收）

### M1. Guardian 2-of-3 去重口径与配置期不变量自相矛盾，单把钥即可自满门槛
**位置：** `threat-model.md` §10.1 场景 12（"按 Guardian 索引去重"）对 §10.2 不变量 7（"恢复计数只接受独立有效 ML-DSA 身份"）；`architecture.md` → Guardian Recovery 节；`cryptography.md` → recoveryDigest。
**问题：** 批准计数被描述为"按 Guardian **索引**去重"，而配置只要求"三个格式正确且各异的 ML-DSA 身份"，但**没有规定在配置期强制三把公钥两两 pkHash 不同、也没规定批准按身份去重**。若同一把 ML-DSA 公钥被登记到索引 0 和 1（或实现只查"格式正确"而不查跨槽重复），攻击者只需攻破/持有**一把**钥，就能以"两个不同索引"提交两份批准，凑满 2-of-3。
**为什么重要：** 这直接击穿恢复子系统的信任根；整个 PQ-only "有效强度 = min(主钥, Guardian 门槛)" 的承诺归零。即使 Phase 1 把恢复降级为"设计 + 接口占位"，占位的**语义必须正确**，否则后续按此实现必错。
**改成什么：** 明确两条硬规则并进不变量 7 的检查项：(a) 配置/`GuardianConfig` 入口强制三把 Guardian 公钥 pkHash **两两不等**（新增或替换时与其余两把比对，相等则 revert）；(b) 批准计数**按 Guardian 身份（pkHash）去重，而非仅按索引**。把场景 12 的"按索引去重"改写为"按身份去重，索引仅作定位"。

---

# 二、应改

### S1. 方案 A/B 的"公钥存储差异"在 pkHash→A/T 快路径下大体是冗余开销，且会使核心 A/B benchmark 失真
**位置：** `architecture.md` → KeyRegistry 与预计算（S+5..S+45；B 随附 1,312 B pk）；`ADR-013` 决策段与"替代方案 B"。
**问题：** 设计选定的验证入口是 `MLDSAKeys.verify(factory, ML_DSA_44, **pkHash**, D, sig)`，它靠 pkHash 的 CREATE2 定位并 `EXTCODECOPY` 读取 A（`STOP||Â`）与 T（`STOP||tr||NTT(t1·2^d)`）。**验签所需的 Â、t1、tr 全部来自 A/T 数据合约，不需要原始 1,312 B 公钥。** 由此：
- 方案 A 在验证期 SLOAD `S+5..S+45`（41 个槽、约 ~86k gas/笔）去取一把**快路径根本不消费**的公钥；
- 方案 B 每笔在 calldata 重传 1,312 B 公钥，其唯一用途是 `keccak(pk)==S+3` 这个**与直接用 S+3 定位 A/T 完全重复**的校验。
而两方案**共享**的真实大头是一次性部署 A(12,289 B)+T(3,137 B)，这部分 A、B 完全相同。
**为什么重要：** (1) 方案 A 每笔白烧 ~86k gas 且平白扩大 ERC-7562 存储触面；方案 B 的 calldata/EIP-7623 floor 成本是纯浪费。(2) "保三"里的可复现 A/B 对比（Phase 8）会把一个**与验签数据源正交**的存储策略当成主变量来比，结论站不住。规格 §6.2 的 A/B 框架诞生于"合约加载 pk 自行验签"的旧模型，未与 SKALE 预计算现实对账。
**改成什么：** 明确写出"快路径的真实验签输入是 A/T，pkHash 是定位键"；据此：方案 A 验证期**不再** SLOAD 41 个 pk 词（如需交叉校验只重算一次 pkHash 即可，或干脆不存完整 pk）；重新定义 A/B 对比口径为"完整 pk 冗余存储 vs 不存"的**存储/诊断**差异，而非验签差异，并说明 A/T 部署成本两者相同。若坚持保留完整 pk（为导出/诊断），注明它不进验证读路径。

### S2. newKeyPoP 不在 userOpHash 覆盖内 + 只在执行期校验 ⇒ 任意提交者可对每个管理操作稳定 griefing（烧 nonce+gas），"SDK 提交前校验"挡不住
**位置：** `cryptography.md` → signingDigest/管理操作域分离；`architecture.md` → 状态机"PoP 走 callGasLimit…SDK 提交前校验"；`threat-model.md` §10.1 场景 15。
**问题：** 当前授权签名与 newKeyPoP 都在 `userOp.signature`（v0.7 userOpHash 不覆盖）。当前授权签名在**验证期**对 D 校验，被篡改即验证失败、不消费 nonce——这没问题。但 newKeyPoP **只在执行期**校验，于是：注册/迁移/轮换/恢复完成这类操作，攻击者（恶意 Bundler 或抢先复制 UserOp 的 mempool 观察者）把 PoP 改坏 → 验证期当前授权仍合法 → **验证通过、消费 nonce、计费** → 执行期 PoP 失败回滚。SDK 校验跑在诚实用户侧，对这个对抗面无效。初稿自己也承认此情形只"Phase 7 记录"。
**为什么重要：** 这是对每个管理操作可重复触发的活性攻击；而本项目的全部安全建立在"趁 ECDSA 可信**尽快迁移**"上，反复 griefing 可拖延迁移。虽然核心交付是私有池（鉴权提交），对抗面被运营性削弱，但设计层存在"验证期必然放行一个执行期必然失败的操作"的不对称，且修法几乎零成本。
**改成什么：** 给 PoP 一个**独立的、不含 userOpHash 的 PoP 摘要**（绑定 account、chainId、域标签、newKeyHash、targetKeyId/version），并把 **newKeyPoP 字节放进 callData**（与 newPublicKey 同处），从而被 userOpHash 覆盖、受当前授权签名（签 D⊇userOpHash）在**验证期**保护；执行期仍只做一次 PoP 验签、无额外验证期成本、无哈希循环（PoP 摘要不含 userOpHash，故不自指）。初稿担心的"哈希循环"只针对"PoP 去签含 userOpHash 的 D"，与"PoP 字节入 callData"无关，二者可兼得。

### S3. 威胁模型 16 场景/7 不变量缺两条攻击面
**位置：** `threat-model.md` §10.1、§10.2。
**问题：** (a) 上面 S2 的"管理操作 PoP 被篡改 → 验证放行 → 执行失败烧 nonce/gas"只在场景 15 以"仍可能计费"一笔带过，未作为独立对抗场景；(b) M1 的"Guardian 身份不互异 → 单钥满门槛"没有对应场景/不变量。
**为什么重要：** 这两条分别对应活性攻击与恢复根信任，缺项会让 Phase 6/9 负测漏掉。
**改成什么：** 新增场景"管理操作 PoP 被外部篡改（不改当前授权）"→ 预期"验证期即拒绝、不消费 nonce"（配合 S2 修法后成立）；新增场景"重复/同一身份 Guardian 批准"→ 预期"按身份去重、不计数"；并把 M1 的 pairwise 互异纳入不变量 7 的检查方法。

### S4. recovery 请求在时间锁窗口内的竞争与失效语义需定死并测试
**位置：** `architecture.md` → Guardian Recovery；`cryptography.md` → recoveryDigest（绑定 policyEpoch/guardianSetVersion/recoveryNonce，不绑定 userOpHash）。
**问题：** 恢复为中继交易、不走 userOpHash，重放保护依赖 recoveryNonce+guardianSetVersion+policyEpoch。初稿说"状态升级使旧请求失效""当前策略可取消请求"，但：Hybrid/PQ 丢钥时用户本就发不了普通交易（无法自行 bump epoch 作废恶意请求），而恶意 Guardian 可在同一 nonce 下并发排队一个竞争请求（不同 newKeyHash → 不同摘要）。这些都在 2-of-3 信任内，但边界未写清。
**为什么重要：** 恢复是丢钥用户的唯一出路，竞争/失效规则含糊会导致实现期歧义或可被拖延。
**改成什么：** 明确：recoveryNonce 在"启动待执行请求"时即锁定为单一活跃请求（同 nonce 不得并存第二个待执行请求），或明确"同 nonce 多请求以先达门槛+时间锁者为准、其余随 nonce 消费作废"；并补一条端到端测试（丢钥 → 无法 bump epoch → 恢复仍可完成；以及竞争请求只一胜出）。

---

# 三、可改可不改

### N1. validAfter 相对规格 §5.2 为新增字段，应显式标注
规格 §5.2 原 struct 只有 `validUntil`。初稿加入 `uint48 validAfter` 并绑进 D、对齐 `validationData[208,255]`——这是**正确的增强**（与 EntryPoint 双端点语义对齐），但按"偏离规格须注明"的口径，应在 `cryptography.md` 一句话注明这是对 §5.2 的有意扩展。顺带确认：外层上界 **6,752 B** 我按标准 ABI 逐字段算过（外层头 96 + 信封 2,848 + pk 1,344 + PoP 2,464 = 6,752），**正确**；`S+5..S+45` 的 41 词正好 1,312 B，**正确**。

### N2. "静态审计通过"措辞应收口径
`ADR-013` / `threat-model.md` 用"静态审计通过"。项目自身合约尚不存在，当前能"通过"的只是**锁定上游源码 + 设计级不变量论证**。建议统一改为"对上游锁定源码与本稿设计路径的静态合规论证通过；项目编译产物的实测验证点列于 Phase 4/7"。初稿其实已处处声明"待核实/预期结果"，只是标题性措辞略越界。另：OP-041/COD-010/STO-010/021/022/031–033 的静态结论本身**站得住**（账户自存走 STO-010、A/T 不可自毁+非升级保证 COD-010、ready 前置+codehash 原子登记阻断未注册回退），无"把静态写成已验证"的实质越界。

### N3. ECDSA v∈{27,28} 与 EIP-155：无冲突，可加一句说明
这是对 32 B 摘要 D 的**应用层** ecrecover，不是 EIP-155 交易签名，v 不编码 chainId；跨链重放由 D 内的 chainId（及 userOpHash）绑定，不靠 v。初稿做法正确，建议加一句点明"应用摘要签名非交易签名，故与 EIP-155 无关"，免得后续误加 155 偏移。

### N4. Yellowpages 结论准确，但低估了 Project Eleven 的 EVM 相关参考
`threat-model.md` 的 Yellowpages 对比核心结论**准确**（链下预绑定可留时间区分度；PoP 不能独立证明原持有人；对已公开公钥账户无隐私收益），且**没有**照搬规格 §15.1/修订#2 "全面转向 Bitcoin"的过头表述。但 Step 1 §7 已核实 Project Eleven 另发布了**经审计的 ERC-4337 参考实现 Quantum Vault/libqc**——比 Yellowpages 更直接对口本项目。建议把它列为架构参考，并在引用规格"ERC-4337 相关性下降"处注明该表述与 Step 1 事实不符。

### N5. 跨端互操作当前仅源码级对齐（符合规格，提示保留为 Phase 4 硬门）
`fips204 0.5.0` 默认 `try_sign(&d,&[])` 为 hedged、RustCrypto 普通 `Signer` 为确定性空 ctx，两者产物字节不等但同一验签接受——`00 00 || D`(34 B) 与 SKALE 双入口、Fireblocks `_computeMu` 一致，**字节级无缺口**。唯一提醒：`fips204` 显式 ctx API 与 RustCrypto 的 `DigestSigner/sign_mu/sign_internal` 是不同契约，初稿已列入"编码禁区"，保持 Phase 4 以同一固定 (pk,D,sig) 四路实测 + 单项变异负测即可。

---

# 结论

**带修改通过。** 架构、签名编码、域分离、状态机、Gas 预算（含 13.21/16.28/19.35M 对 16.78M cap、16.28M>15.10M builder 预算、6,752 B 上界、整包验签计数）这些硬骨头初稿**算得对、绑得全、ERC-7562 静态论证站得住**，Phase 1 的技术判定质量够格。但必须先改掉 **M1（Guardian 2-of-3 去重按身份、配置期强制互异）** 这一处会击穿恢复根信任的设计缺陷；并强烈建议在本阶段一并落实 **S1（A/B 公钥冗余 + benchmark 失真）** 与 **S2（PoP 未被 userOpHash 覆盖的 griefing，修法近乎零成本）**，因为二者分别关系到核心 A/B 交付的有效性和迁移活性，拖到后续阶段返工代价更大。
