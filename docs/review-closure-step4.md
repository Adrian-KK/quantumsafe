# QuantumSafe Phase 1 Step 4 评审闭环

逐条对照 [Claude Step 3 评审](archive/phase1/review-claude-step3.md) 和 Step 4 任务简报。处置针对设计文档，实测安排见 [Phase 1 验收报告](phase1-acceptance-report.md)。

| 编号 | 评审意见 | 处置 | 修订内容 | 文件与位置 | 自查方法与结果 |
|---|---|---|---|---|---|
| M1 | Guardian 配置及计数可将一个身份当成两个 | 已修（验收阻塞项） | 初始化和更新强制公钥 `pkHash` 两两不等。新增／替换与其余钥比较，相等即 revert。索引取钥验签，同一请求按验签通过的 `pkHash` 去重 | [architecture.md · Guardian Recovery](architecture.md#guardian-recovery)；[cryptography.md · recoveryDigest 与恢复请求](cryptography.md#recoverydigest-与恢复请求)；[threat-model.md · §10.1 场景 12／18、§10.2 不变量 7](threat-model.md#102-核心不变量) | 对照三文档的配置入口、计数身份、重复批准及门槛启动条件，含占位模式的 PQ 门禁 |
| S1 | 验证期读取 A 的完整 pk、B 逐笔携带 pk 扭曲比较 | 已修 | 两组以 `pkHash` 定位同一 A/T 路径。A 保留副本用于导出／诊断，B 省略副本。Phase 8 以写入、槽位占用、导出／诊断和摊销比较 A/B | [architecture.md · KeyRegistry 与预计算、Rundler 配置与 Gas 预算](architecture.md#keyregistry-与预计算)；[ADR-013.md · 决策、替代方案、实测验证点](adr/ADR-013.md#决策)；[dependencies.md · 固定版本](dependencies.md#固定版本)；[cryptography.md · SignatureEnvelope v1](cryptography.md#signatureenvelope-v1)；[threat-model.md · 场景 2](threat-model.md#101-攻击场景与预期结果) | 检索旧公钥字段和读取描述。复算 `41 × 2,100 = 86,100` gas，当前钥快验小计 `2,776,100 → 2,690,000`，轮换小计 `5,466,100 → 5,380,000`，均另计账户等开销 |
| S2 | 外部改动签名区 PoP 可能使合法操作进入执行失败路径 | 已修 | 新钥签独立 `popDigest`，PoP 字节与新钥材料同放管理 `callData`。当前授权签含 `userOpHash` 的 `D`，外部篡改在验证期拒绝且 nonce 保留。执行期验一次 PoP | [cryptography.md · 管理操作域分离、PoP 摘要、字节预算](cryptography.md#管理操作域分离)；[architecture.md · ERC-4337 验证与执行、状态机](architecture.md#erc-4337-验证与执行)；[threat-model.md · 场景 17、验证与执行负测](threat-model.md#验证与执行阶段的负测边界)；[ADR-011.md · 决策](adr/ADR-011.md#决策)；[ADR-013.md · 决策、实测验证点](adr/ADR-013.md#决策) | 对照摘要字段、三份授权表及签署顺序。逐字段编码复算，用相同 PoP 尾对照分区和 EIP-7623 token 计数 |
| S3 | 缺独立的 PoP 篡改与 Guardian 身份重复场景 | 已修 | 追加场景 17／18。不变量 7 增加公钥互异检查和身份去重。原 1–16 的编号和标题保留，场景 1、2、12、15 的判据随 M1／S1／S2 更新 | [threat-model.md · §10.1、§10.2](threat-model.md#101-攻击场景与预期结果) | 比对前后场景行，确认编号连续 1–18、不变量 1–7，原行仅上述四条改判据 |
| S4 | 时间锁内同 nonce 竞争和丢钥取消路径未定 | 已修 | 排队时锁定单一待执行请求，完成／有效取消／超时清理时消费 nonce。可由当前账户策略或当前 Guardian 多数取消，丢钥时由后者使用时间锁窗口响应。列入两条 Phase 6/9 端到端用例 | [architecture.md · Guardian Recovery、Phase 6/9 用例](architecture.md#phase-69-恢复端到端用例)；[cryptography.md · recoveryDigest](cryptography.md#recoverydigest-与恢复请求)；[threat-model.md · Phase 6/9 清单、§10.4](threat-model.md#phase-69-恢复端到端测试清单) | 对照启动锁定、第二请求拒绝、释放条件与取消授权，逐条核对丢钥不能推进 epoch 和同 nonce 竞争的预期结果 |
| N1 | `validAfter` 相对规格 §5.2 的新增字段应注明 | 已修 | 标注有意扩展，与 v0.7 双端点对齐 | [cryptography.md · SignatureEnvelope v1](cryptography.md#signatureenvelope-v1) | 对照本地规格 §5.2、Step 1 §1 和文中 `validationData[208,255]` 布局 |
| N2 | 静态证据口径应限定在锁定上游源码和设计路径 | 已修 | 统一 ERC-7562 结论范围，项目编译产物进入 Phase 4/7 实测 | [architecture.md · 准备与授权](architecture.md#准备与授权)；[ADR-013.md · 静态合规论证、实测验证点](adr/ADR-013.md#erc-7562-静态合规论证)；[threat-model.md · 安全假设与保护对象](threat-model.md#安全假设与保护对象) | 全文检索旧口径为零处，核对 OP-041、COD-010、STO-010／021／022／031–033 与 tracer 清单 |
| N3 | 澄清应用摘要 `v` 与 EIP-155 交易签名的关系 | 已修 | 说明对 32 B `D` 使用应用层 ecrecover，链由 `D` 中的 chainId 与 `userOpHash` 绑定 | [cryptography.md · signingDigest 与 ECDSA](cryptography.md#signingdigest-与-ecdsa) | 对照 11 字 ABI、`v ∈ {27,28}` 与 Step 1 §1 的链域绑定 |
| N4 | 补充 Project Eleven 的 ERC-4337 架构参考 | 已修 | 补经审计的 Quantum Vault / libqc，注明规格相关性判断与 Step 1 证据不符 | [threat-model.md · Project Eleven Yellowpages 对比](threat-model.md#project-eleven-yellowpages-对比) | 核对 Step 1 §7 的 ERC-4337／Bitcoin 支持和规格修订 #2／§15.1 |
| N5 | 确认 Pure ML-DSA 字节对齐及 Phase 4 实测门槛 | 已确认，无需修改 | 评审确认 hedged 与确定性签名字节无须相等，均可按 Pure／空 ctx 验证。`00 00 \|\| D` 为 34 B，SKALE 两入口与 Fireblocks `_computeMu` 对齐。沿用固定 `(pk, D, sig)` 四路实测和单项变异负测 | [cryptography.md · Rust ↔ Solidity 字节与接口对照](cryptography.md#rust--solidity-字节与接口对照)（原节） | 对照 Step 1 §2–4 与评审 N5，并比较修订前后的互操作章节，文本一致 |

## 一致性自查

1. 用 `rg -n --glob '*.md'` 检索 `docs` 内的旧索引计数、旧 PoP 预算理由、旧审计措辞、逐笔验签 pk 字段和新钥签旧摘要等表述，结果为零处。Step 1 核查包、Step 3 评审和规格保留各自历史口径。
2. 以独立 JavaScript ABI 序列化逐项验证签名、长度字、偏移及管理 payload。原分区 `96 + 2,848 + 1,344 + 2,464 = 6,752 B`。单独迁移 `2,464 B` PoP 尾时 EIP-7623 token 不变。修订后 `signature` 最大 `2,880 B`，加新钥材料和 PoP 尾为 `6,688 B`。含完整操作头时 Hybrid 的 ML-DSA 轮换为 `4,228 + 2,880 = 7,108 B`。[Envelope 分区表](cryptography.md#envelope-与-calldata-字节预算)
3. 独立复算 `(45 − 5 + 1) × 32 = 1,312 B` 和 A 旧冷读 `41 × 2,100 = 86,100 gas`。A、B 共享 A/T runtime `12,289 + 3,137 = 15,426 B`，直注册约 `5.54M + 2.29M = 7.83M`。对照 Step 1 §6 重算三组轮换为 `13,210,000 / 16,280,000 / 19,350,000`，相对 `16,777,216` 余量为 `3,567,216 / 497,216 / −2,572,784`。另复核 `0.9 × 16,777,216 ≈ 15.10M` 和 Step 1 整包验签容量。
4. 逐份对照 Guardian 规则。架构给出配置和批准入口，密码学定义摘要的配置前提和 nonce 绑定，威胁模型为场景 12／18 与不变量 7 指定结果。三者均用两两互异的公钥 `pkHash`、索引定位、身份计数和单一待执行请求。
5. 比较三份当前授权与新钥 PoP 表、EntryPoint 锁定行、SKALE 与 Fireblocks 的版本／基准行及 Rundler 环境配置块。核对 Step 1、规格、评审输入与 ADR-009／010／012 的 SHA-256，均与修订前相同。
