# QuantumSafe Web（演示层 · 方向 C「钥匙圈」）

原生零依赖静态页：`index.html` + `styles.css` + `app.js`，无构建步骤、无第三方依赖。

**红线**：纯演示层 mock —— 不接私钥、不真实签名、不上链；不改 `contracts/`、`crypto/`、`apps/cli/`。
gas 为占位标注（T5 实测口径，待 Phase 8 benchmark 校准）。

## 启动

在仓库根目录执行（任选其一）：

```bash
python3 -m http.server 8000 --directory apps/web
# 或
npx --yes serve apps/web   # 若本机已有 Node；非必需
```

浏览器打开 http://localhost:8000/

也可以直接双击打开 `apps/web/index.html`（file:// 亦可运行，复制地址功能可能受浏览器限制）。

## 演示走查

1. 顶部演示条一键切换 mock 三状态：**Legacy / Hybrid / PQ**，走完整生命周期。
2. Legacy：左侧黄色虚线槽「＋ 挂上抗量子钥匙」(register) → 进入边界态「已挂上 · 未参与签名」（空心青绿卡）→「启用双签」进 Hybrid。
3. Hybrid：ECDSA 卡「卸下」→ 红边确认（后果文案 + 前后钥匙圈对照 + 输入 4 位指纹）→ PQ。ML-DSA「轮换钥匙」同样走红边确认。
4. 发送页：填收款地址与金额 → 左侧参与签名的钥匙依次亮起 → 模拟成功 + 活动记录（不上链）。
5. Guardian 页：头像 + 虚线空位、门限自然语言（「N 人中 M 人同意即可恢复」）、mock 添加/移除；不足门限标警告色。
6. 检查器底部 `ModePath` 面包屑：Legacy › Hybrid › PQ。
7. 移动端（≤820px）：对象区在上、检查器堆叠为底部圆角面板。

界面中文、术语保留英文（Legacy / Hybrid / PQ / Guardian / EntryPoint / ModePath）。

## 数据接口（预留）

`app.js` 中 `getAccountState()` 为只读状态接口占位，后续可换 CLI `status --json` / SDK 只读调用，界面不感知。
