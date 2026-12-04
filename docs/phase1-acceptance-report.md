# QuantumSafe Phase 1 验收报告

对应本地规格 v2.0 §0.2 与 §12。Phase 1 设计交付已具备用户验收条件。Phase 2 的启动需项目负责人验收并明确批准。[QuantumSafe 规格 v2.0](archive/phase1/QuantumSafe_Project_Spec_v2.0.md)

## Implemented

| 步骤 | 已交付工作 |
|---|---|
| Step 1 · 事实核查 | 以固定源码、上游基准、规范与已记录部署证据核定 EntryPoint v0.7、FIPS 204 Pure 与 Rust 配对、验证器和 Bundler、Gas 与 ERC-7562 约束，以及 Yellowpages。Gate 选定 SKALE 主验证器、Fireblocks 对照、v0.7 和 Rundler 私有池。 |
| Step 2 · 技术初稿 | 架构定义账户入口、KeyRegistry、状态机和恢复边界。密码学定义签名域、ABI、时间窗和 low-s。威胁模型记录迁移的 ECDSA 信任前提与安全不变量。依赖清单与 ADR-009–013 记录版本及取舍。 |
| Step 3 · 独立评审 | Claude Opus 给出「带修改通过」，独立复核 ABI、槽位容量、轮换预算及 ERC-7562 的静态路径，提出 1 条阻塞项、4 条应改项和 5 条可选项。 |
| Step 4 · 修订与核对 | 按 [闭环表](review-closure-step4.md) 处置 10 条，9 条修订、1 条确认无需修改。固定 Guardian 互异与按身份去重，明确恢复的单请求锁定与取消，移除 A/B 验证读冗余并落实受当前授权覆盖的管理 PoP。威胁模型共 18 场景、7 不变量。 |

规格 §6.2 与 §9.4 的 A/B 源自「合约加载完整 pk 验签」的模型。本稿为适配 SKALE 预计算路径，有意把 A/B 改为「保留完整 pk 副本供导出／诊断」与「省略副本」。两者共同使用 `pkHash → A/T`，Phase 8 继续交付 A/B 对照，但以存储、诊断与摊销为比较项。Phase 2 立项时须向用户说明该规格偏离。密码学规范同时标注了对 §5.2 的 `validAfter` 扩展。

## Files changed

以下为 Step 1–4 全部交付文件的最终字节数，含本报告和交付收据。规格 v2.0 和 Step 4 简报为输入。阶段内无删除。

| 工作区相对路径 | 交付状态 | 字节数 |
|---|---|---:|
| `step1-fact-check-package.md` | Step 1 交付 | 47,528 |
| `review-claude-step3.md` | Step 3 交付 | 11,569 |
| `docs/architecture.md` | Step 4 原地修订 | 23,815 |
| `docs/cryptography.md` | Step 4 原地修订 | 20,000 |
| `docs/threat-model.md` | Step 4 原地修订 | 15,786 |
| `docs/dependencies.md` | Step 4 原地修订 | 6,441 |
| `docs/adr/ADR-009.md` | Step 2 交付 | 3,398 |
| `docs/adr/ADR-010.md` | Step 2 交付 | 3,551 |
| `docs/adr/ADR-011.md` | Step 4 原地修订 | 3,159 |
| `docs/adr/ADR-012.md` | Step 2 交付 | 2,215 |
| `docs/adr/ADR-013.md` | Step 4 原地修订 | 10,388 |
| `docs/review-closure-step4.md` | Step 4 新增 | 7,677 |
| `docs/phase1-acceptance-report.md` | Step 4 新增 | 9,197 |
| `delivery-receipt.json` | Step 4 新增 | 3,264 |

## Commands run

- `rg --files --hidden -g '!.git'` 盘点工作区，并以 `*.sol`、`*.rs`、`*.ts` 筛查源码。
- `Get-Content -Encoding UTF8 -LiteralPath …` 和 `[IO.File]::ReadAllText(…)` 读取简报、评审、原稿、Step 1 包与本地规格副本。
- `rg -n --glob '*.md' … docs` 检查旧措辞和积极规则。对架构、密码学、威胁模型及 ADR 分别定位签名、恢复、Gas 和 ERC-7562 对应段落。
- 工具执行环境用 JavaScript 编码 ABI 头尾与长度字，独立复算 EIP-7623 token、SLOAD、轮换及打包容量，并比较场景行、管理授权表和 Gate 配置。
- `Get-FileHash -LiteralPath …` 与修订前 SHA-256 对照。`Get-Item -LiteralPath …` 与 UTF-8 字节计数对照交付清单。`git status --short` 显示当前目录未初始化为 Git 仓库。

## Tests

| 验证方式 | 结果 |
|---|---|
| Step 1 事实核查、本轮本地复核 | 对照本地核查包、规格与评审，版本、地址、许可、验签输入及 Gas 取值均按各自证据口径记录。本轮复核使用存档证据。 |
| Step 3 独立红队评审与 Step 4 文档核对 | 评审的文档修订项已逐条处置。Guardian 三文档规则一致，原有 16 条场景编号保留并新增两条。检索旧设计措辞零处。 |
| ABI 与 Gas 独立复算 | 原 Envelope 分区 `96 + 2,848 + 1,344 + 2,464 = 6,752 B`，PoP 转移的动态尾为 `2,464 B`。修订签名最大 `2,880 B`，签名加两段动态尾为 `6,688 B`，含操作头的最大管理组合为 `7,108 B`。旧 A 全冷读 `41 × 2,100 = 86,100 gas`，修订后为 0。两次快验加共同准备约 `2 × 2.69M + 7.83M = 13.21M`，其余组合和 cap 余量见闭环表。 |
| ERC-7562 静态合规论证 | 对上游锁定源码与本稿设计路径的静态合规论证通过。项目编译产物的实测验证点列于 Phase 4/7，见 ADR-013。 |
| 合约与端到端测试 | 本阶段无合约代码，故无合约测试。Phase 6/9 恢复和 PoP 负测为测试设计，等待实现。 |

## Evidence

- [Step 1 事实核查包](archive/phase1/step1-fact-check-package.md) §1–8 已归档来源版本、链上部署证据、上游测试与测量口径。
- [Step 3 红队评审](archive/phase1/review-claude-step3.md) 记录独立判定与各项修订依据。
- [系统架构](architecture.md)、[密码学规范](cryptography.md) 与 [Step 4 闭环表](review-closure-step4.md) 分别提供 S1 Gas 算式、分区 ABI 明细和复核结果。
- [威胁模型](threat-model.md) 与 [ADR-013](adr/ADR-013.md) 记录恢复用例、ERC-7562 条款及 Phase 4/7 tracer 证据要求。项目交易回执、基准原始数据和 tracer 由后续阶段产生。

## Known limitations

前五项来自 Step 1 §8 的待核实归档，其余为 Step 2/3 明确留待实现或运行复核的事项。

1. Phase 4 Rust ↔ Solidity 互操作：两库、SKALE 快／慢路径、账户适配器及 Fireblocks 的固定向量和单项变异负测。
2. Phase 4/7 ERC-7562：项目编译产物及已部署／未部署依赖的 opcode、槽位、地址、codehash、调用帧与 Bundler 真实轨迹。
3. ZKNox 主线：ML-DSA-44 完整 ACVP sigVer、精确注册 Gas，以及 4.9M 非标准 Keccak 与约 8.09M 标准 SHAKE 的不同来源和条件下的复测。
4. Yellowpages：当前公开端点可用性及实际外部时间锚定。
5. Phase 6–8 目标链注册、轮换、Gas 余量和 Bundler 估算、收包、复验、打包、入块。覆盖私有池、Alto、公共 canonical／Sepolia 和候选 L2 对照。
6. Phase 8 可复现基准：Fireblocks 1,226,311 gas（约 1.23M）的上游单验下界参考、blob／helper 绑定成本，及 SKALE 快／慢、A/B 存储、完整 calldata floor、preVerificationGas、整包和延迟。
7. Phase 5/6/9 合约测试：时间窗、Hybrid AND、迁移与轮换、PoP 篡改、恢复丢钥与同 nonce 竞争，以及保持 fail closed 的占位版；完整恢复交付依排期决定。
8. 实施阶段锁定 Solidity、OpenZeppelin、Foundry／Anvil、Node／TypeScript 与传递依赖，完成本地签名安全边界和 FIPS 204 §5.4.1 及应用／模块合规评估。

ZKNox 的约 4.9M 来自非标准 Keccak 变体，约 8.09M 来自 Fireblocks 同仓编译标准 SHAKE 参考版的 8,094,831 gas。Step 1 另记录 ZKNox 维护者约 8.1M 的标准主线口径和独立的实验分支。后续复测应分别保留 commit、算法及部署条件。Fireblocks 约 1.23M 取自已部署 blob 条件下的单验测量，项目端的准备、验证、执行、整包与摊销分别测量。[Step 1 §3、§6、§8](archive/phase1/step1-fact-check-package.md)

## Security considerations

- **M1 · 恢复信任根。** 计数单位必须是验签通过的公钥身份。同一钥的多个索引会虚增门槛，因此配置期以两两互异阻止重复登记，批准期再次以 `pkHash` 去重。恢复安全仍依赖 Guardian 密钥和人员的独立性。丢钥时由多数 Guardian 在时间锁窗口内取消可疑待执行请求。
- **S2 · 恶意提交者导致的 griefing。** v0.7 的签名区排除在 `userOpHash` 外，执行期才验的 PoP 若留在那里，外部篡改即可造成执行失败和 nonce／Gas 损耗。移入 `callData` 后，原当前授权在验证期约束 PoP 字节。独立 PoP 摘要使 SDK 可以先签新钥、再固定 UserOp 和当前授权。执行期继续检查真实 PoP 和策略快照。
- **信任前提。** 迁移前旧 ECDSA 必须仍可信。PoP 证明的是新钥控制权。Hybrid 丢一钥会中断普通交易，PQ 的恢复安全下限是 `min(主密钥, Guardian 门槛方案)`。本阶段产物服务研究原型。

## Next-stage readiness

Phase 1 文件和文档级证据已备齐，提交项目负责人验收。规格末尾要求项目负责人明确验收 Phase 1 并批准 Phase 2 后才开始实现。

Phase 2 首先按规格搭建 Foundry／Anvil、锁定的 v0.7 基础账户与 low-s ECDSA 验证，以本地 ECDSA UserOp 验收入口、nonce 和重放约束。按修订后的架构优先实现账户内 KeyRegistry 布局及管理操作的 `newKeyPoP` 落点和编码约定；PQ 验签集成及完整管理／恢复实测沿阶段计划推进。立项时向用户确认 A/B 的有意规格偏离，并说明 6,752 B 是分区预算，完整管理 ABI 另有界限。
