# QuantumSafe 依赖与版本清单

依据规格 v2.0（`QuantumSafe_Project_Spec_v2.0.md`）与 Step 1 事实核查包（`step1-fact-check-package.md`）。核查日期为 2026-12-04。本文为 QuantumSafe Phase 1 Step 4 修订稿。

## 固定版本

### Phase 2 工具链

| 依赖 | 精确版本 | Solidity 兼容核对 |
|---|---|---|
| Foundry（forge、cast、anvil） | `1.5.1-v1.5.1`，`b0a9dd9ceda36f63e2326ce530c10e6916f4b8a2`，maxperf | Windows 通过 `foundryup --install 1.5.1` 安装并验证签名证明。[发布页](https://github.com/foundry-rs/foundry/releases/tag/v1.5.1) |
| Solidity | `0.8.30+commit.73712a01` | `prague`、optimizer 开启、200 runs、via IR。Windows 编译器 SHA-256 为 `ccbd3ed44d5fbd26fe039702d403421f1212d2e8752e3cbe3bfd074986911586`。[官方编译器清单](https://raw.githubusercontent.com/ethereum/solc-bin/gh-pages/windows-amd64/list.json) |
| account-abstraction | `v0.7.0`，`7af70c8993a6f42973f520ae0752386a5032abe7` | EntryPoint 及 SenderCreator `^0.8.23`。编译通过。[EntryPoint](https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/core/EntryPoint.sol) |
| OpenZeppelin Contracts | `v5.3.0`，`e4f70216d759d8e6a64144a9e1f7bbeed78e7079`（MIT） | ECDSA 与 ReentrancyGuard `^0.8.20`。编译通过。[ECDSA](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/e4f70216d759d8e6a64144a9e1f7bbeed78e7079/contracts/utils/cryptography/ECDSA.sol) · [ReentrancyGuard](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/e4f70216d759d8e6a64144a9e1f7bbeed78e7079/contracts/utils/ReentrancyGuard.sol) |
| SKALE（Phase 4 来源） | `088fee22dcacfc788fbf79bcc1b62daf4f26a5cf` | 固定快照 `src/**/*.sol` 均采用 `^0.8.24`，满足 `0.8.30`。其上游复现配置固定 `0.8.37`。Phase 2 核对源码 pragma。[Factory](https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/src/MLDSAKeyFactory.sol) · [上游配置](https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/foundry.toml) |
| forge-std（仅测试／脚本） | `v1.10.0`，`8bbcf6e3f8f62f419e5429a0bd89331c85c37824` | [发布页](https://github.com/foundry-rs/forge-std/releases/tag/v1.10.0) |

Anvil 固定 Prague、60,000,000 block gas limit。Prague 与编译目标一致并支持 EIP-7623 calldata floor，Phase 2 的本地交易仅采用此分叉的 Gas 规则。[EIP-7623](https://eips.ethereum.org/EIPS/eip-7623)

从 `contracts/` 运行 `./script/install-dependencies.ps1`。安装器按完整提交下载并核对 SHA-256，提取至被 Git 忽略的 `lib/`。归档安装遵循禁止克隆的交付要求。项目源码通过 remapping 引用上游接口与库，GPL-3.0 EntryPoint 实现仅由测试和脚本依赖。

### Phase 1 基线与后续依赖

下列「已核实」指 Step 1 核对的源码、标签、许可证或上游测试描述。部署、端到端接收及项目差分结论使用独立的后续证据。

| 依赖 | 版本和固定提交 | 许可证 | 用途 | 核实状态与来源 |
|---|---|---|---|---|
| eth-infinitism/account-abstraction | EntryPoint v0.7.0，`7af70c8993a6f42973f520ae0752386a5032abe7` | EntryPoint 源码与仓库许可证为 GPL-3.0。同提交 npm 清单字段为 ISC，引用具体文件应以相应源码许可证标识为准 | v0.7 的 PackedUserOperation 验证、执行与 Gas 结算。主网与 Sepolia 同址 `0x0000000071727De22E5E9d8BAf0edAc6f37da032` | 已核实标签解引用、地址、链上代码和协议布局。Step 1 §1。[EntryPoint 源码](https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/core/EntryPoint.sol) · [LICENSE](https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/LICENSE) · [package.json](https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/package.json) |
| skalenetwork/mldsa-solidity | 固定源码快照，`088fee22dcacfc788fbf79bcc1b62daf4f26a5cf`（2026-10-08 UTC） | MIT | 主验证器，44 账户路径、44／65／87 上游支持，A/T 链上预计算，稳定 keyId 和轮换参考，`IPQVerifier` | 已核实固定提交、上游 ACVP 报告和接口，未审计，项目差分及真实 trace 待核实。Step 1 §2–3、§8。[LICENSE](https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/LICENSE) |
| fireblocks-labs/evm-ml-dsa-verifier | 固定源码快照，`cca262b537a5ac2ee55efb427e5c61de0308e566`（2026-09-02 UTC） | 自有代码 MIT，vendor 保留逐文件许可 | Phase 8 标准 ML-DSA-44 基准，提高对 blob、helper、注册与单验成本的可比性 | 已核实上游基准、接口与测量条件，未审计，项目对照待核实。Step 1 §2–3、§8。[LICENSE](https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/LICENSE) |
| alchemyplatform/rundler | workspace `0.11.0`，`ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd`（2026-12-03 UTC）。发布标签 `v0.11.0` 与本快照分列 | 库 LGPL-3.0，二进制 GPL-3.0，另有 Unicode 许可 | 主 Bundler、私有池、v0.7 路由、8M 验证预算与真实 tracer | 已核实锁定配置、Gas 限制与 v0.7 默认启用，项目收包／打包待核实。Step 1 §5–6。[README 许可](https://github.com/alchemyplatform/rundler/blob/ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd/README.md) |
| pimlicolabs/alto | 源码 `@pimlico/alto 0.0.21`，`2fef849bce646e8139846d5ff0cc0c5b4612db7f`（2026-12-02 UTC）。Step 1 查得发布 `0.0.19`，与本快照分列 | GPL-3.0-or-later | 第二 Bundler 对照，测试 v0.7、私有池及安全模式准入 | 已核实快照、参数和本地池入口，项目收包／打包待核实。Step 1 §5–6。[源码版本和许可](https://github.com/pimlicolabs/alto/blob/2fef849bce646e8139846d5ff0cc0c5b4612db7f/src/package.json) |
| IntegrityChain `fips204` | `0.5.0`（`v0.5.0`），`66129c49273f3daa1338f9634acdf84ee8d1faf8` | MIT 或 Apache-2.0 | Rust 主签名、显式 Pure ctx API 和测试向量 | 已核实标签、许可与 API，锁定仓库含 ACVP keyGen／sigGen／sigVer，相对发布 crate 有更完整向量。项目差分待核实。Step 1 §2、§4。[Cargo.toml](https://github.com/integritychain/fips204/blob/66129c49273f3daa1338f9634acdf84ee8d1faf8/Cargo.toml) |
| RustCrypto `ml-dsa` | `0.1.2`（`ml-dsa/v0.1.2`），`25e6bf946725ace2af69b15874c29131acc7db60` | Apache-2.0 或 MIT | `SigningKey::<MlDsa44>` 独立对照和差分 | 已核实标签、许可与 API，以及仓库的 ACVP 覆盖。项目外部 Pure API 差分待核实。Step 1 §2、§4。[Cargo.toml](https://github.com/RustCrypto/signatures/blob/25e6bf946725ace2af69b15874c29131acc7db60/ml-dsa/Cargo.toml) |

| 验证器 | 固定提交 | ML-DSA-44 / 32 B 单验上游基准 |
|---|---|---|
| SKALE | `088fee22dcacfc788fbf79bcc1b62daf4f26a5cf` | 已预注册 2.69M gas，未预注册 5.76M gas |
| Fireblocks | `cca262b537a5ac2ee55efb427e5c61de0308e566` | 1,226,311 gas（约 1.23M），已部署并核验对应 blob |

来源为 Step 1 §2–3、§8。以上是锁定上游的测量口径，项目差分和 Gas 复测待核实。

所列提交作为实验复现基线。部署引用 v0.7 官方发布地址，旧 `deployments/*.json` 中的 v0.6 地址 `0x5FF137…2789` 仅用于识别误配。Phase 1 的 OpenZeppelin ECDSA low-s 接口以 [v5.0.0 库源码](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/v5.0.0/contracts/utils/cryptography/ECDSA.sol) 为设计引用（MIT）。Node／TypeScript 工具链和后续传递依赖在相关实施阶段锁定。来源为规格 §0.1、§4、§5.2 和 Step 1 §1–5。

Phase 8 的账户存储对照中，方案 A 保留完整 pk 供导出／诊断，方案 B 省略副本。两者同用 `pkHash` 定位 SKALE A/T 快验，共享每钥 A/T 部署与普通交易输入。验证器 Gas 基准单独控制输入、预计算状态、编译优化、硬分叉和冷暖访问条件；A/B 记录写入、占用、导出／诊断及摊销。详见 [ADR-013](adr/ADR-013.md)。

## 待核实

1. **Rust ↔ Solidity 差分实测**。两款 Rust 库与 SKALE 快／慢路径、Fireblocks 互验及负样例。Step 1 §2–4、§8。
2. **ERC-7562 真实 Bundler tracer**。已部署和未部署依赖的 canonical 验证轨迹，以及实际 opcode、槽位、代码哈希与验证帧归属。Step 1 §3、§5、§8。
3. **ZKNox 完整 ACVP**。主线 ML-DSA-44 完整 ACVP sigVer 及精确注册实测 Gas。Step 1 §3、§6、§8。
4. **Yellowpages 在线服务**。当前公开端点可用性与实际外部时间锚定状态。Step 1 §7–8。
5. **Bundler 端到端收包／打包**。目标链上实际注册、轮换、Gas 余量，以及私有和公共对照下的估算、收包、打包、入块。Step 1 §5–6、§8。
