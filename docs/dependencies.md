# QuantumSafe 依赖与版本清单

依据规格 v2.0（`QuantumSafe_Project_Spec_v2.0.md`）与 Step 1 事实核查包（`step1-fact-check-package.md`）。核查日期为 2026-12-04。本文为 QuantumSafe Phase 1 Step 4 修订稿。

## 固定版本

### Phase 2–4 Solidity 工具链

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

Linux 使用 `bash script/install-dependencies.sh [archive-directory]`。两个平台使用相同的归档、提交、SHA-256 与 `.pinned-commit` 标记。

### Phase 4 归档与源码核对

| 归档 | 完整提交 | codeload tar.gz SHA-256 |
|---|---|---|
| `skalenetwork/mldsa-solidity` | `088fee22dcacfc788fbf79bcc1b62daf4f26a5cf` | `6392a5357cae43c435057943c1a66e8d08004113b6aabfd53757a0f47addd65c` |
| `skalenetwork/pq-verifier-interface` | `6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02` | `e0a57f257ccb7714544977bb8d716ef0f703af18a4af7c615aaa2bf8d206640b` |

- `MLDSAKeyFactory.sol` 同时定义 `MLDSAKeys`。`registerA(ParamSet,bytes)` 与 `registerT(ParamSet,bytes)` 返回数据合约地址，地址已有代码时直接返回。`commitA(ParamSet,bytes)` 返回 `bytes32`，已有承诺时复用。`storeA(ParamSet,bytes32,bytes)` 返回 A 地址，缺少承诺或数据不匹配时回滚，A 已存储时直接返回。准备器额外拒绝非零但尺寸不符的 runtime。固定快照中的重复准备直接返回，简报中关于重复部署回滚的推论与源码行为有出入。
- `addressesOf(factory,set,pkHash)` 使用 `CREATE2` 的 `0xff || factory || salt || keccak256(DATA_INITCODE)`。A 与 T 的 salt 分别以 `MLDSA.A_hat` 和 `MLDSA.tr_t_hat` 域分隔，包含 `set` 和 `pkHash`。ML-DSA-44 的 `ParamSet.unwrap(ML_DSA_44) == 0`。预计算 runtime 为 `STOP || Â`（12,289 B）与 `STOP || tr || t̂`（3,137 B）。
- `MLDSAKeys.verify(address,ParamSet,bytes32,bytes memory,bytes memory)` 调用 `verifyPrecomputed`，其 Pure 入口内部构建 `00 00 || message`。不存在 A/T 或签名无效时返回 `false`。`MLDSAVerifier` 在没有准备数据时改走慢路径。其 `IPQVerifier.sol` 来自锁定 gitlink，只用于独立对照；它的 ML-DSA-44 算法 ID 是 `0x0101`。
- 项目固定 `0.8.30 / prague / optimizer 200 / via IR`，上游固定 `0.8.37 / optimizer 200 / via IR`。锁定源码在项目配置下编译成功，`MLDSA.sol` 对两个内部函数给出 `pure` 可用性提示。字节码和 Gas 采用项目口径。

Phase 4 锁定四项决策。A/T 由独立准备交易部署，注册 UserOp 只读核验并写入账户。Legacy 只有一个候选槽，替换须版本严格相等且公钥哈希不同，每次成功登记推进 epoch，Legacy 活跃 keyId 恒为零。独立且无存储的不可升级适配器固定工厂，账户仅走快路径。Phase 4 只集成 SKALE，ADR-010 中的 Fireblocks 差分与基准延期至 Phase 8。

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

## Phase 3 off-chain dependencies

Phase 3 used Rust 1.98.0 (rustc `88d9e12ae`, cargo `797e8a9bc`) and Node.js 26.1.0 with npm 11.13.0. As of Phase 7 T3, the root npm manifest accepts Node.js `^26.1.0` and npm `^11.13.0`, covering the original runtime and the Windows verification environment. The Rust and Node.js distributions are MIT / Apache-2.0 and MIT plus bundled notices, respectively. npm is Artistic-2.0.

Phase 3 uses Argon2id and AES-256-GCM, with a fresh salt and 96-bit nonce per encrypted record. A separate salt gives each record its own derived AES key. AES-GCM is supported by the locked RustCrypto implementation on both target platforms. The encrypted plaintext is the 2,560-byte expanded key.

The NIST ACVP source commit and SHA-256 of every original and committed archive are in the [ACVP manifest](../crypto/ml-dsa-rs/tests/fixtures/acvp/manifest.json). The [connectivity probe](../connectivity-probe.json) records the exact fetched IntegrityChain and RustCrypto archives. The public NIST test material is archived in gzip inside AES-256-GCM so plaintext expanded keys are absent from Git. Its public archive key is reproducible from the label in the test decoder. This archive key is unrelated to the keystore and offers no confidentiality for public test data.

### Rust registry lock

| Crate | Version | SHA-256 | License | Purpose |
|---|---|---|---|---|
| `adler2` | `2.0.1` | `320119579fcad9c21884f5c4861d16174d0e06250625266f50fe6898340abefa` | 0BSD OR MIT OR Apache-2.0 | Locked transitive dependency |
| `aead` | `0.5.2` | `d122413f284cf2d62fb1b7db97e02edb8cda96d769b16e443a4f6195e35662b0` | MIT OR Apache-2.0 | Locked transitive dependency |
| `aes` | `0.8.4` | `b169f7a6d4742236a0a00c541b845991d0ac43e546831af1249753ab4c3aa3a0` | MIT OR Apache-2.0 | Locked transitive dependency |
| `aes-gcm` | `0.10.3` | `831010a0f742e1209b3bcea8fab6a8e149051ba6099432c8cb2cc117dec3ead1` | Apache-2.0 OR MIT | AES-256-GCM authenticated keystore and backup encryption |
| `anyhow` | `1.0.105` | `2cb931c189b85683d69a5cfad41d4d418671e1ac413dd209f3f2fc31e3cfd902` | MIT OR Apache-2.0 | Locked transitive dependency |
| `argon2` | `0.5.3` | `3c3610892ee6e0cbce8ae2700349fcf8f98adb0dbfbee85aec3c9179d29cc072` | MIT OR Apache-2.0 | Argon2id password derivation |
| `atomic-waker` | `1.1.2` | `1505bd5d3d116872e7271a6d4e16d81d0c8570876c8de68093a09ac269d8aac0` | Apache-2.0 OR MIT | Locked transitive dependency |
| `autocfg` | `1.5.1` | `f2032f911046de80f0a198e0901378627c33f59ea0ac00e363d481118bd70a53` | Apache-2.0 OR MIT | Locked transitive dependency |
| `base64ct` | `1.8.3` | `2af50177e190e07a26ab74f8b1efbfe2ef87da2116221318cb1c2e82baf7de06` | Apache-2.0 OR MIT | Locked transitive dependency |
| `bitflags` | `2.13.2` | `3ded4057c258ba199e2d26386d3af3780957ecaee6c4ef4041c6b4b8b97c0b06` | MIT OR Apache-2.0 | Locked transitive dependency |
| `blake2` | `0.10.6` | `46502ad458c9a52b69d4d4d32775c788b7a1b85e8bc9d482d92250fc0e3f8efe` | MIT OR Apache-2.0 | Locked transitive dependency |
| `block-buffer` | `0.10.4` | `3078c7629b62d3f0439517fa394996acacc5cbc91c5a20d8c658e77abd503a71` | MIT OR Apache-2.0 | Locked transitive dependency |
| `block-buffer` | `0.12.1` | `d2f6c7dbe95a6ed67ad9f18e57daf93a2f034c524b99fd2b76d18fdfeb6660aa` | MIT OR Apache-2.0 | Locked transitive dependency |
| `bytes` | `1.12.2` | `776dfebd015e2d8732c684a2c71003674ccb49457b539b9e82151ba38e96dd7c` | MIT | Locked transitive dependency |
| `cfg-if` | `1.0.5` | `4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600` | MIT OR Apache-2.0 | Locked transitive dependency |
| `cipher` | `0.4.4` | `773f3b9af64447d2ce9850330c473515014aa235e6a783b02db81ff39e4a3dad` | MIT OR Apache-2.0 | Locked transitive dependency |
| `cmov` | `0.5.4` | `0c9ea0ac24bc397ab3c98583a3c9ba74fa56b09a4449bbe172b9b1ddb016027a` | Apache-2.0 OR MIT | Locked transitive dependency |
| `const-oid` | `0.10.3` | `be95d4a884358a21a199689323c29e9256b4a1b315e22f183d155422041d3a9a` | Apache-2.0 OR MIT | Locked transitive dependency |
| `cpufeatures` | `0.2.17` | `59ed5838eebb26a2bb2e58f6d5b5316989ae9d08bab10e0e6d103e656d1b0280` | MIT OR Apache-2.0 | Locked transitive dependency |
| `cpufeatures` | `0.3.1` | `5ca28b0ae3115b884660db4118d803791fd6756b6e88f39c0f3f7859060d7566` | MIT OR Apache-2.0 | Locked transitive dependency |
| `crc32fast` | `1.5.6` | `fd9ae8fcb3ea71b0b26338b4ffb13006bb175de8fd07921089a906ce7e5e6945` | MIT OR Apache-2.0 | Locked transitive dependency |
| `crunchy` | `0.2.4` | `460fbee9c2c2f33933d720630a6a0bac33ba7053db5344fac858d4b8952d77d5` | MIT | Locked transitive dependency |
| `crypto-common` | `0.1.7` | `78c8292055d1c1df0cce5d180393dc8cce0abec0a7102adb6c7b1eef6016d60a` | MIT OR Apache-2.0 | Locked transitive dependency |
| `crypto-common` | `0.2.2` | `ce6e4c961d6cd6c9a86db418387425e8bdeaf05b3c8bc1411e6dca4c252f1453` | MIT OR Apache-2.0 | Locked transitive dependency |
| `ctr` | `0.9.2` | `0369ee1ad671834580515889b80f2ea915f23b8be8d0daa4bbaf2ac5c7590835` | MIT OR Apache-2.0 | Locked transitive dependency |
| `ctutils` | `0.4.8` | `261af4dc7a06ea8a527a8717d8cbba3417530d6ea14e1edb3de6b67806be474f` | Apache-2.0 OR MIT | Locked transitive dependency |
| `der` | `0.8.3` | `6a996a108feb8b427a6e12fcf6af4aa83409b79d72c15337d7741368131ee004` | Apache-2.0 OR MIT | Locked transitive dependency |
| `digest` | `0.10.7` | `9ed9a281f7bc9b7576e61468ba615a66a5c8cfdff42420a70aa82701a3b1e292` | MIT OR Apache-2.0 | Locked transitive dependency |
| `digest` | `0.11.3` | `f1dd6dbb5841937940781866fa1281a1ff7bd3bf827091440879f9994983d5c2` | MIT OR Apache-2.0 | Locked transitive dependency |
| `equivalent` | `1.0.3` | `00d174d5400e5e8fd687ad1049e2f578285fa914201b1af7e8b112a4546bd826` | Apache-2.0 OR MIT | Locked transitive dependency |
| `errno` | `0.3.15` | `e35d6e78f4cebb90e51d543db8fe41528851d6deeef6ef21ebd4bfdc1e784776` | MIT OR Apache-2.0 | Locked transitive dependency |
| `fastrand` | `2.5.0` | `da7c62ceae207dd37ea5b845da6a0696c799f85e97da1ab5b7910be3c1c80223` | Apache-2.0 OR MIT | Locked transitive dependency |
| `fips204` | `0.5.0` | `a823e139c2d539b1b735d31cdce8b0b356671585eac3d54dec79d1d15052093b` | MIT OR Apache-2.0 | Production Pure ML-DSA-44 |
| `flate2` | `1.1.9` | `843fba2746e448b37e26a819579957415c8cef339bf08564fe8b7ddbd959573c` | MIT OR Apache-2.0 | Test-only ACVP archive decompression |
| `foldhash` | `0.1.5` | `d9c4f5dac5e15c24eb999c26181a6ca40b39fe946cbe4c263c7209467bc83af2` | Zlib | Locked transitive dependency |
| `futures-channel` | `0.3.34` | `b1f9e3d69d39e4862ffed03ed071a76f9a13ba1d9109d355b0f0aa6b15e393c4` | MIT OR Apache-2.0 | Locked transitive dependency |
| `futures-core` | `0.3.34` | `92d699e522242e69e3003b94ecc1f960f3a5e015aa7c5d7486e65ad01dd94f5e` | MIT OR Apache-2.0 | Locked transitive dependency |
| `generic-array` | `0.14.7` | `85649ca51fd72272d7821adaf274ad91c288277713d9c18820d8499a7ff69e9a` | MIT | Locked transitive dependency |
| `getrandom` | `0.2.17` | `ff2abc00be7fca6ebc474524697ae276ad847ad0a6b3faa4bcb027e9a4614ad0` | MIT OR Apache-2.0 | Locked transitive dependency |
| `getrandom` | `0.4.1` | `139ef39800118c7683f2fd3c98c1b23c09ae076556b435f8e9064ae108aaeeec` | MIT OR Apache-2.0 | OS randomness for salt, nonce, key handles and session tokens |
| `ghash` | `0.5.1` | `f0d8a4362ccb29cb0b265253fb0a2728f592895ee6854fd9bc13f2ffda266ff1` | Apache-2.0 OR MIT | Locked transitive dependency |
| `hashbrown` | `0.15.5` | `9229cfe53dfd69f0609a49f65461bd93001ea1ef889cd5529dd176593f5338a1` | MIT OR Apache-2.0 | Locked transitive dependency |
| `hashbrown` | `0.17.2` | `735eaa21a6a5ffb2e84362faaeb90c05ba8e19797ca30428478cb6ea3a4921bc` | MIT OR Apache-2.0 | Locked transitive dependency |
| `heck` | `0.5.0` | `2304e00983f87ffb38b55b444b5e3b60a884b5d30c0fca7d82fe33449bbe55ea` | MIT OR Apache-2.0 | Locked transitive dependency |
| `hex` | `0.4.3` | `7f24254aa9a54b5c858eaee2f5bccdb46aaf0e486a595ed5fd8f86ba55232a70` | MIT OR Apache-2.0 | Strict byte-boundary hex encoding |
| `http` | `1.6.0` | `a07dc2d082802d1782faa5b3c8ac252f3a4fc89f51e76c3f37dc2d1a5b857c05` | MIT OR Apache-2.0 | Locked transitive dependency |
| `http-body` | `1.1.0` | `ca2a8f2913ee65f60facd6a5905613afaa448497a0230cc41ce022d93290bc2c` | MIT | Locked transitive dependency |
| `http-body-util` | `0.1.3` | `b021d93e26becf5dc7e1b75b1bed1fd93124b374ceb73f43d4d4eafec896a64a` | MIT | HTTP response bodies and bounded request streams |
| `httparse` | `1.10.1` | `6dbf3de79e51f3d586ab4cb9d5c3e2c14aa28ed23d180cf89b4df0454a69cc87` | MIT OR Apache-2.0 | Locked transitive dependency |
| `httpdate` | `1.0.3` | `df3b46402a9d5adb4c86a0cf463f42e19994e3ee891101b1841f30a545cb49a9` | MIT OR Apache-2.0 | Locked transitive dependency |
| `hybrid-array` | `0.4.15` | `27f864f10dfb56725ce5ce5472bc52252c8f93a4ab86327122cebf62c5f59a17` | MIT OR Apache-2.0 | Locked transitive dependency |
| `hyper` | `1.8.1` | `2ab2d4f250c3d7b1c9fcdff1cece94ea4e2dfbec68614f7b87cb205f24ca9d11` | MIT | HTTP/1 request parsing |
| `hyper-util` | `0.1.20` | `96547c2556ec9d12fb1578c4eaf448b04993e7fb79cbaad930a656880a6bdfa0` | MIT | Tokio HTTP transport and timer adapters |
| `id-arena` | `2.3.0` | `3d3067d79b975e8844ca9eb072e16b31c3c1c36928edf9c6789548c524d0d954` | MIT/Apache-2.0 | Locked transitive dependency |
| `indexmap` | `2.14.2` | `cc4e190f5d26ca7051642629da2c52fc03bde85a03197c99408dcd291734c855` | Apache-2.0 OR MIT | Locked transitive dependency |
| `inout` | `0.1.4` | `879f10e63c20629ecabbb64a8010319738c66a5cd0c29b02d63d272b03751d01` | MIT OR Apache-2.0 | Locked transitive dependency |
| `itoa` | `1.0.19` | `3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4` | MIT OR Apache-2.0 | Locked transitive dependency |
| `keccak` | `0.1.6` | `cb26cec98cce3a3d96cbb7bced3c4b16e3d13f27ec56dbd62cbc8f39cfb9d653` | Apache-2.0 OR MIT | Locked transitive dependency |
| `keccak` | `0.2.2` | `d8f198d1db720e4940b5a493201d199d9f24f568f8f746bd13706243a2f71598` | Apache-2.0 OR MIT | Locked transitive dependency |
| `leb128fmt` | `0.1.0` | `09edd9e8b54e49e587e4f6295a7d29c3ea94d469cb40ab8ca70b288248a81db2` | MIT OR Apache-2.0 | Locked transitive dependency |
| `libc` | `0.2.191` | `65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a` | MIT OR Apache-2.0 | Locked transitive dependency |
| `linux-raw-sys` | `0.12.1` | `32a66949e030da00e8c7d4434b251670a91556f4144941d37452769c25d58a53` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `log` | `0.4.35` | `5d15f86d12da44cd8d4ec3c73984537eb7f4cadcb9776a575a0a8a05ca11005c` | MIT OR Apache-2.0 | Locked transitive dependency |
| `memchr` | `2.8.3` | `cf8baf1c55e62ffcace7a9f06f4bd9cd3f0c4beb022d3b367256b91b87513d98` | Unlicense OR MIT | Locked transitive dependency |
| `miniz_oxide` | `0.8.9` | `1fa76a2c86f704bdb222d66965fb3d63269ce38518b83cb0575fca855ebb6316` | MIT OR Zlib OR Apache-2.0 | Locked transitive dependency |
| `mio` | `1.2.5` | `20521a903f02b0a573cd6840e9d0a5a0cc043d361fe924092cd70f8556cc9c4a` | MIT | Locked transitive dependency |
| `ml-dsa` | `0.1.2` | `6f6d49c3f3f0e10e18ca975ffda66f8da0ec36521c1d911adcbc521bf0743f5c` | Apache-2.0 OR MIT | Independent test-only Pure ML-DSA-44 oracle |
| `module-lattice` | `0.2.4` | `c4a1e412c8ee83a1c678f427806219c49c96b2511b9f07497514f0e43fb26155` | Apache-2.0 OR MIT | Locked transitive dependency |
| `num-traits` | `0.2.19` | `071dfc062690e90b734c0b2273ce72ad0ffa95f0c74596bc250dcfd960262841` | MIT OR Apache-2.0 | Locked transitive dependency |
| `once_cell` | `1.21.4` | `9f7c3e4beb33f85d45ae3e3a1792185706c8e16d043238c593331cc7cd313b50` | MIT OR Apache-2.0 | Locked transitive dependency |
| `opaque-debug` | `0.3.1` | `c08d65885ee38876c4f86fa503fb49d7b507c2b62552df7c70b2fce627e06381` | MIT OR Apache-2.0 | Locked transitive dependency |
| `password-hash` | `0.5.0` | `346f04948ba92c43e8469c1ee6736c7563d71012b17d40745260fe106aac2166` | MIT OR Apache-2.0 | Locked transitive dependency |
| `pin-project-lite` | `0.2.19` | `f120c8d5021b34abd2f2ffd7ee96687cbcd6c54a3e68d86b6169f4a5cd480ffe` | Apache-2.0 OR MIT | Locked transitive dependency |
| `pin-utils` | `0.1.1` | `13bee6c73da26345c729282832b60b0363cf3dd9f4bfd81d8551b7a1c889a113` | MIT OR Apache-2.0 | Locked transitive dependency |
| `pkcs8` | `0.11.0` | `451913da69c775a56034ea8d9003d27ee8948e12443eae7c038ba100a4f21cb7` | Apache-2.0 OR MIT | Locked transitive dependency |
| `polyval` | `0.6.2` | `9d1fe60d06143b2430aa532c94cfe9e29783047f06c0d7fd359a9a51b729fa25` | Apache-2.0 OR MIT | Locked transitive dependency |
| `prettyplease` | `0.2.37` | `479ca8adacdd7ce8f1fb39ce9ecccbfe93a3f1344b3d0d97f20bc0196208f62b` | MIT OR Apache-2.0 | Locked transitive dependency |
| `proc-macro2` | `1.0.107` | `985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9` | MIT OR Apache-2.0 | Locked transitive dependency |
| `quote` | `1.0.47` | `1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001` | MIT OR Apache-2.0 | Locked transitive dependency |
| `r-efi` | `5.3.0` | `69cdb34c158ceb288df11e18b4bd39de994f6657d83847bdffdbd7f346754b0f` | MIT OR Apache-2.0 OR LGPL-2.1-or-later | Locked transitive dependency |
| `rand_core` | `0.10.0` | `0c8d0fd677905edcbeedbf2edb6494d676f0e98d54d5cf9bda0b061cb8fb8aba` | MIT OR Apache-2.0 | Dev-only deterministic ACVP randomness adapter |
| `rand_core` | `0.6.4` | `ec0be4795e2f6a28069bec0b5ff3e2ac9bafc99e6a9a7dc3547996c5c816922c` | MIT OR Apache-2.0 | Locked transitive dependency |
| `rustix` | `1.1.6` | `e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `semver` | `1.0.28` | `8a7852d02fc848982e0c167ef163aaff9cd91dc640ba85e263cb1ce46fae51cd` | MIT OR Apache-2.0 | Locked transitive dependency |
| `serde` | `1.0.228` | `9a8e94ea7f378bd32cbbd37198a4a91436180c5bb472411e48b5ec2e2124ae9e` | MIT OR Apache-2.0 | Typed schema serialization |
| `serde_core` | `1.0.228` | `41d385c7d4ca58e59fc732af25c3983b67ac852c1a25000afe1175de458b67ad` | MIT OR Apache-2.0 | Locked transitive dependency |
| `serde_derive` | `1.0.228` | `d540f220d3187173da220f885ab66608367b6574e925011a9353e4badda91d79` | MIT OR Apache-2.0 | Locked transitive dependency |
| `serde_json` | `1.0.149` | `83fc039473c5595ace860d8c4fafa220ff474b3fc6bfdb4293327f1a37e94d86` | MIT OR Apache-2.0 | JSON wire format and fixture parsing |
| `sha2` | `0.10.9` | `a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283` | MIT OR Apache-2.0 | Test-only ACVP source and fixture SHA-256 |
| `sha3` | `0.10.9` | `77fd7028345d415a4034cf8777cd4f8ab1851274233b45f84e3d955502d93874` | MIT OR Apache-2.0 | Locked transitive dependency |
| `shake` | `0.1.0` | `09057cb2149ad4cbd2da1e26b351f9a4c354219421229c69c3063e6f61947c4a` | MIT OR Apache-2.0 | Locked transitive dependency |
| `signal-hook-registry` | `1.4.8` | `c4db69cba1110affc0e9f7bcd48bbf87b3f4fc7c61fc9155afd4c469eb3d6c1b` | MIT OR Apache-2.0 | Locked transitive dependency |
| `signature` | `3.0.0` | `28d567dcbaf0049cb8ac2608a76cd95ff9e4412e1899d389ee400918ca7537f5` | Apache-2.0 OR MIT | Locked transitive dependency |
| `simd-adler32` | `0.3.10` | `3a219298ac11a56ea9a6d2120044824d6f01aeb034955e7af7bc16858527deea` | MIT | Locked transitive dependency |
| `smallvec` | `1.16.6` | `3244542535d5de959d90ec55d1b5ff0fd2bb7b1310223907d5f11932847f7b59` | MIT OR Apache-2.0 | Locked transitive dependency |
| `socket2` | `0.6.5` | `c3d1e2c7f27f8d4cb10542a02c49005dbd6e93095799d6f3be745fae9f8fedd4` | MIT OR Apache-2.0 | Locked transitive dependency |
| `spki` | `0.8.1` | `7ef958a98b9d5da290cfc78946e9f3e61e1e62a18db0d92cac0b83cc161491a9` | Apache-2.0 OR MIT | Locked transitive dependency |
| `sponge-cursor` | `0.1.0` | `3a0219bd7d979d58245a4f41f695e1ac9f8befdffadd7f61f1bae9e39abc6620` | MIT OR Apache-2.0 | Locked transitive dependency |
| `subtle` | `2.6.1` | `13c2bddecc57b384dee18652358fb23172facb8a2c51ccc10d74c157bdea3292` | BSD-3-Clause | Constant-time token comparison |
| `syn` | `2.0.119` | `872831b642d1a07999a962a351ed35b955ea2cfc8f3862091e2a240a84f17297` | MIT OR Apache-2.0 | Locked transitive dependency |
| `tempfile` | `3.26.0` | `82a72c767771b47409d2345987fda8628641887d5466101319899796367354a0` | MIT OR Apache-2.0 | Same-directory atomic publication |
| `tiny-keccak` | `2.0.2` | `2c9d3793400a45f954c52e73d068316d76b6f4e36977e3fcebb13a2721e80237` | CC0-1.0 | Ethereum Keccak-256 |
| `tokio` | `1.50.0` | `27ad5e34374e03cfffefc301becb44e9dc3c17584f414349ebe29ed26661822d` | MIT | Local async I/O, timers and shutdown |
| `tokio-macros` | `2.6.1` | `5c55a2eff8b69ce66c84f85e1da1c233edc36ceb85a2058d11b0d6a3c7e7569c` | MIT | Locked transitive dependency |
| `typenum` | `1.20.1` | `b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20` | MIT OR Apache-2.0 | Locked transitive dependency |
| `unicode-ident` | `1.0.27` | `a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563` | (MIT OR Apache-2.0) AND Unicode-3.0 | Locked transitive dependency |
| `unicode-xid` | `0.2.6` | `ebc1c04c71510c7f702b52b7c350734c9ff1295c464a03335b00bb84fc54f853` | MIT OR Apache-2.0 | Locked transitive dependency |
| `universal-hash` | `0.5.1` | `fc1de2c688dc15305988b563c3854064043356019f97a4b46276fe734c4f07ea` | MIT OR Apache-2.0 | Locked transitive dependency |
| `version_check` | `0.9.5` | `0b928f33d975fc6ad9f86c8f283853ad26bdd5b10b7f1542aa2fa15e2289105a` | MIT/Apache-2.0 | Locked transitive dependency |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | `ccf3ec651a847eb01de73ccad15eb7d99f80485de043efb2f370cd654f4ea44b` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `wasip2` | `1.0.4+wasi-0.2.12` | `b67efb37e106e55ce722a510d6b5f9c17f083e5fc79afc2badeb12cc313d9487` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `wasip3` | `0.4.0+wasi-0.3.0-rc-2026-01-06` | `5428f8bf88ea5ddc08faddef2ac4a67e390b88186c703ce6dbd955e1c145aca5` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `wasm-encoder` | `0.244.0` | `990065f2fe63003fe337b932cfb5e3b80e0b4d0f5ff650e6985b1048f62c8319` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `wasm-metadata` | `0.244.0` | `bb0e353e6a2fbdc176932bbaab493762eb1255a7900fe0fea1a2f96c296cc909` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `wasmparser` | `0.244.0` | `47b807c72e1bac69382b3a6fb3dbe8ea4c0ed87ff5629b8685ae6b9a611028fe` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `windows-link` | `0.2.1` | `f0805222e57f7521d6a62e36fa9163bc891acd422f971defe97d64e70d0a4fe5` | MIT OR Apache-2.0 | Locked transitive dependency |
| `windows-sys` | `0.61.2` | `ae137229bcbd6cdf0f7b80a31df61766145077ddf49416a728b02cb3921ff3fc` | MIT OR Apache-2.0 | Windows current-user ACL and OS calls |
| `wit-bindgen` | `0.51.0` | `d7249219f66ced02969388cf2bb044a09756a083d0fab1e566056b04d9fbcaa5` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `wit-bindgen` | `0.57.1` | `1ebf944e87a7c253233ad6766e082e3cd714b5d03812acc24c318f549614536e` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `wit-bindgen-core` | `0.51.0` | `ea61de684c3ea68cb082b7a88508a8b27fcc8b797d738bfc99a82facf1d752dc` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `wit-bindgen-rust` | `0.51.0` | `b7c566e0f4b284dd6561c786d9cb0142da491f46a9fbed79ea69cdad5db17f21` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `wit-bindgen-rust-macro` | `0.51.0` | `0c0f9bfd77e6a48eccf51359e3ae77140a7f50b1e2ebfe62422d8afdaffab17a` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `wit-component` | `0.244.0` | `9d66ea20e9553b30172b5e831994e35fbde2d165325bec84fc43dbf6f4eb9cb2` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `wit-parser` | `0.244.0` | `ecc8ac4bc1dc3381b7f59c34f00b67e18f910c2c0f50015669dde7def656a736` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Locked transitive dependency |
| `zeroize` | `1.8.2` | `b97154e67e32c85465826e8bcc1c59429aaaf107c1e4a9e53c8d8ccd5eff88d0` | Apache-2.0 OR MIT | Secret wiping on drop |
| `zeroize_derive` | `1.5.0` | `3c50655cbb0fe3fc43170059e702f1ce5e19b84cec58dc87b037a09935c2f328` | Apache-2.0 OR MIT | Locked transitive dependency |
| `zmij` | `1.0.23` | `29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b` | MIT | Locked transitive dependency |

### npm registry lock

The SHA-256 column records each fetched registry tarball. The npm lockfile independently pins its resolved URL and SHA-512 Subresource Integrity.

| Package | Version | SHA-256 | License | Purpose |
|---|---|---|---|---|
| `@noble/curves` | `2.0.1` | `1271ac0dfa27c93e464e64b65ff2a255eea52c449ca86c149cfb0b9786dd9029` | MIT | Phase 7 SDK in-memory secp256k1 signing and recovery. Installed size is 1,239,653 bytes. It shares the existing `@noble/hashes@2.0.1` dependency, so the total added dependency size is 1,239,653 bytes. |
| `@noble/hashes` | `2.0.1` | `638ffb3053a7e7478c9e54a6e297f3601299ee570a41112e501af7050d086a0a` | MIT | SDK Ethereum Keccak-256 |
| `@oxlint/darwin-arm64` | `1.32.0` | `e6d941390bc426e8945609a1e89cd39cb23402d30125f24ee05dc9e44253e0f7` | MIT | Locked optional platform package |
| `@oxlint/darwin-x64` | `1.32.0` | `0a0e9bbc522c647c7e949338300ca2a7093877a4ad336fe63f8e3bb0d4bd3786` | MIT | Locked optional platform package |
| `@oxlint/linux-arm64-gnu` | `1.32.0` | `0b2eae0232db53d5c598c2a34fd4d4ba344393551f23edeec2c05337b8d70fd0` | MIT | Locked optional platform package |
| `@oxlint/linux-arm64-musl` | `1.32.0` | `5c94b250451eb3a899a5d89de60a7396cb96d538d1a4b5712c41448129d7bad3` | MIT | Locked optional platform package |
| `@oxlint/linux-x64-gnu` | `1.32.0` | `83cfd3be36d90a1c94230f2988f43036f92a0d01c5f61e4595e9696f77113266` | MIT | Locked optional platform package |
| `@oxlint/linux-x64-musl` | `1.32.0` | `3d3faad0bd2259ef46e8c6ec7492ebbf0f0f7a28ce49ba68572204e4976aadc4` | MIT | Locked optional platform package |
| `@oxlint/win32-arm64` | `1.32.0` | `beb2afa835a521700ecd07830a52a8bae0c976098af311ce17ef7ddf651f0216` | MIT | Locked optional platform package |
| `@oxlint/win32-x64` | `1.32.0` | `8f3a4109517de0fa1940a6c8bf2e6815e947293f19f60a69132692f9ad912b87` | MIT | Locked optional platform package |
| `@types/node` | `26.0.0` | `83c390bd0d78a23f12c11930bc1e192365c0b443369d30ac90e23b6707ab530f` | MIT | Node type declarations |
| `oxlint` | `1.32.0` | `2f717144a59a9c483ec079d23e4825647a7d9a911ee3fabacb49612c2a4ca065` | MIT | SDK lint |
| `typescript` | `5.9.3` | `10e108c9cf7d5f2879053dff18515fb405abf2ccef63eaaf017d9c571687a1d3` | Apache-2.0 | SDK type checking |
| `undici-types` | `8.3.0` | `07a721cb2cd0dd798c24757de34d14e8b640ff8fddef85d662e00b392562a1f2` | MIT | Locked transitive dependency |
