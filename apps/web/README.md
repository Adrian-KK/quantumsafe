# QuantumSafe Web（方向 C「钥匙圈」· live 桥模式 + mock 回退）

原生零依赖静态页：`index.html` + `styles.css` + `app.js`，无构建步骤、无第三方依赖。

有两种模式：

- **live（真实本地链）**：由本地桥 `apps/bridge/` 同源托管本目录（只绑 127.0.0.1）。浏览器只发**意图**，状态来自 `GET /status`，结构与 CLI `--json` 一致。
- **mock（演示）**：纯前端模拟，不接私钥、不真实签名、不上链。没有桥（静态托管、`file://`）时自动进入 mock，行为与原演示层一致。

## 红线

- **私钥零进浏览器**：页面上没有私钥或助记词的输入框，也没有签名逻辑。各操作的请求字段见下方接口表。
- 前端只改 `apps/web/`；不改 `apps/bridge/`、`contracts/`、`crypto/`、`apps/cli/`。
- 零依赖、原生 JS、无构建。
- live 模式区分真实交易和本地模拟丢失。mock 模式不展示真实恢复状态。

## 启动

### live（推荐）

按 `apps/bridge/` 的说明启动演示，打开终端打印的地址（默认 `http://127.0.0.1:4173/?profile=demo`）。桥每次启动都生成新 token 并注入页面，设置 `QS_BRIDGE_TOKEN` 会导致启动失败。

临时签名服务生成并保管 ML-DSA 私钥，演示不提供备份或导出功能。按 Ctrl+C 停止演示时，ML-DSA 私钥销毁，本地 profile 和 ECDSA 密钥库文件保留。重启后本地链和签名服务都会重置，请使用新 profile 从头创建账户。若已有 profile 的账户尚未部署，页面会提供重新部署按钮。若创建时报 `PROFILE_MISMATCH` 或 `MLDSA_MISMATCH`，请用未使用过的名称重新打开页面，例如 `?profile=demo-2`。

### Legacy、Hybrid 和 PQ 账户恢复（仅 live）

1. 创建账户后，可停留在 Legacy，或挂上抗量子钥匙并启用 Hybrid。在同一签名会话中，前往 Guardian 页配置 3 位不同的 ML-DSA-44 守护人。若要演示 PQ，再从 Hybrid 卸下 ECDSA。先发送一笔验证原钥匙可用。
2. 在「账户恢复」中点击「模拟丢失主钥匙」。本地桥在内存中按 profile 暂停发送和管理，旧私钥并未擦除。重启桥或成功恢复会清除标记。
3. Legacy 只替换 ECDSA，PQ 只替换 ML-DSA。Hybrid 须选择要替换的一把钥匙，另一把保持不变。点击「发起恢复」，守护人 0 和 1 批准后进入 48 小时时间锁。倒计时按最新区块时间更新。点击「快进本地链时间」只会推进本地 Anvil 31337 上所有账户的链时间，真实默认等待期仍为 48 小时。
4. 解锁后确认替换钥匙，确认新钥匙已启用后即可再次发送。也可由两位守护人取消请求，或在过期后清理请求。取消和清理均不会解除模拟丢失。

三种模式的守护人都用 ML-DSA-44 批准或取消。临时签名服务保管全部 ML-DSA 钥匙，负责守护人签名和槽位 2 的新钥匙持有证明。槽位 1 由本地桥通过 CLI 的 ECDSA 密钥库生成新钥匙并签署持有证明。实际使用时，守护人须独立操作并在各自本地签名。有效安全强度 = min(主钥匙策略, Guardian 门限方案)。桥内置的中继器仅负责支付 gas，先模拟再提交，合约独立验证。

在完成构建且端口空闲的 Windows 仓库根目录运行 `node scripts/phase9_recovery_e2e.ts --shots`。脚本自行启动 WSL 环境，用四个新账户覆盖 Legacy、Hybrid 两个槽位和 PQ，把 `e2e-3mode.json` 和 `shots/` 写入 `../signer-bridge-3mode-out/`。截图需要 Python Playwright 和 Chrome，可省略 `--shots` 跳过截图。

### mock（无桥）

```bash
python3 -m http.server 8000 --directory apps/web
# 或直接双击 apps/web/index.html（file:// 下自动 mock）
```

### URL 参数

| 参数 | 作用 |
|---|---|
| `?mock=1` | 强制 mock。如果后台探测到桥，演示条上会出现「切到真实本地链」 |
| `?live=1` | 强制 live。连不上桥时显示「连接中断，正在重试」，每 5 秒重试一次 |
| `?profile=demo` | 选择本地 profile，默认为 `demo` |

页面先读取 `window.__QS_BRIDGE_TOKEN__`，再读取 `<meta name="qs-bridge-token" content="…">`。有 token 时通过 `X-QS-Token` 请求头发送。页面会在启动和切换模式时清除网址中的 token 参数。

除非显式选择 `?mock=1`，有注入 token 的页面会直接进入 live。首次读取状态超时（2.5 秒）、网络失败或返回非 JSON 时，页面显示连接错误和重试按钮，每 5 秒自动重试。没有注入 token 时，页面根据状态或错误 JSON 识别本地桥，探测失败则默认进入 mock。

## 接口（同源路径；POST 带 `Content-Type: application/json`）

| 界面动作 | 请求 | 请求体 |
|---|---|---|
| 页面加载 / 约每 5 秒轮询 / 刷新 | `GET /status?profile=demo` | — |
| 创建演示账户或尝试重新部署（`deployed: false`） | `POST /account/create` | `{profile, mode:"B", deploy:true}` |
| 挂上抗量子钥匙 | `POST /register` | `{profile}` |
| 启用双签（registered → Hybrid） | `POST /migrate` | `{profile, expectedMode:"LEGACY"}` |
| 卸下 ECDSA（Hybrid → PQ，红边确认） | `POST /migrate` | `{profile, expectedMode:"HYBRID"}` |
| 轮换 ML-DSA（红边确认） | `POST /rotate` | `{profile, algorithm:"ml-dsa-44"}` |
| 发送（独立确认步） | `POST /send` | `{profile, to, valueWei}`（value 为 wei 十进制字符串，用 BigInt 换算） |
| 添加 Guardian | `POST /guardian` | `{profile, index, algorithm:"ml-dsa-44"}`（index 取第一个未配置的槽位） |
| 三种模式的恢复状态 | `GET /recovery/status?profile=demo` | — |
| 发起恢复 | `POST /recovery/start` | Hybrid 发送 `{profile, slot}`，整数 1 表示 ECDSA，2 表示 ML-DSA。Legacy 与 PQ 发送 `{profile}` |
| 模拟丢失、完成、取消、清理 | `POST /recovery/{simulate-lost,finalize,cancel,expire}` | `{profile}` |
| 快进本地链时间 | `POST /recovery/time-warp` | `{profile, seconds}` |

非 2xx 的错误会解析 `{code, reason}`，也兼容 `{error}` 和纯文本，界面上显示「reason + code」。已知错误码 PQ_GUARDIANS_NOT_READY 会附带「去 Guardian 页」入口。

## 链上语义（live 与 mock 的差异）

- UI 阶段由链上 mode 推出：
  - LEGACY，且 pkHash 为零或 ready=false → Legacy
  - LEGACY，且 ready=true → 已挂上 · 未启用
  - HYBRID → Hybrid
  - POST_QUANTUM → PQ
- 指纹：ECDSA 取 `ecdsaSigner` 的前 4 位，ML-DSA 取 `pkHash` 的前 4 位（大写）。红边确认仍要求输入指纹。
- Guardian：链上固定 3 个槽位，没有移除，也没有门限设置。live 模式显示每个槽位的真实状态和 `pqGuardiansReady`；3 个 ML-DSA Guardian 就绪后才能迁到 PQ。mock 模式保留添加、移除和门限。
- 余额、地址、EntryPoint、nonce、deposit、区块高度都来自 status。余额由 wei 换算成 ETH，用 BigInt 计算，最多显示 6 位小数。
- 写操作进行中，全局 busy 锁会锁定所有操作入口和页签，并暂停轮询。完成后立刻刷新 status 再恢复轮询。
  - 成功：记一条活动（操作名 · txHash · actualGasUsed · 区块）。
  - 失败：显示错误，状态以链上为准，不记活动。
- gas 数值为参考值，来自 Phase 8 benchmark 校准值（T5 proposal gas，即打包预估上限）：send-legacy 690,370；send-hybrid / send-pq ~4,330,000；register ~5,070,000；guardian/rotate 的 receipt gasUsed 最高 5,855,273。live 模式下实际消耗以 receipt 的 `actualGasUsed` 为准。mock 模式按演示 gas price 10 gwei 扣减余额。

## mock 演示走查（与原版一致）

1. 用演示条一键切换 **Legacy / Hybrid / PQ** 三个状态。
2. Legacy：点「＋ 挂上抗量子钥匙」，进入「已挂上 · 未参与签名」；再点「启用双签」，进入 Hybrid。
3. Hybrid：卸下 ECDSA，走红边确认（前后钥匙圈对照 + 输入 4 位指纹，焦点锁在弹窗内，Esc 关闭），进入 PQ。轮换 ML-DSA 同样走红边确认。
4. 发送：校验地址和余额 → 独立确认步 → 钥匙依次亮起 → 扣减 mock 余额并写入活动记录。
5. Guardian：添加、移除，设置门限；人数不足门限时显示警告色。
6. 检查器底部显示 ModePath；窄屏（≤820px）下检查器变为底部弹出面板。

界面为中文，术语保留英文（Legacy / Hybrid / PQ / Guardian / EntryPoint / ModePath）。
