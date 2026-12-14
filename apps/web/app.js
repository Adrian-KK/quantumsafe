"use strict";
/* QuantumSafe 演示层（mock）：不接私钥、不真实签名、不上链。
   数据接口 getAccountState() 预留，后续可换 CLI status --json / SDK 只读调用。 */

const ACCOUNT = {
  name: "日常账户",
  address: "0x7A3F 9C21 4B8E 02D6 51F0 AA37 8C4D 19E2 6B50 3F81",
  entryPoint: "0x0000 0071 7208 2De2 2E5E 9d8B AF0e dAc6 f37d a032",
  balanceEth: 1.284,
};
const KEYS = {
  ecdsa: { id: "ecdsa", name: "ECDSA 钥匙", en: "ECDSA", fp: "7A3F", desc: "传统签名 · 量子计算机未来可破解" },
  mldsa: { id: "mldsa", name: "ML-DSA 抗量子钥匙", en: "ML-DSA", fp: "C21E", desc: "后量子签名 · 抗量子攻击" },
};
const GUARDIAN_COLORS = ["#1F6F5C", "#FFB547", "#1F9D8A", "#8D96A8", "#E07A5F", "#5B7DB1"];
/* T5 实测占位数值，待 Phase 8 benchmark 校准。
   send-legacy / send-hybrid / send-pq / register 为 T5 归档 proposal.gas
   （打包预估上限，非 receipt 实耗），其中 send-hybrid / send-pq / register 为约数（~）；
   仅 guardian/rotate 最高 5,855,273 为真实 receipt gasUsed。 */
const GAS_T5 = {
  sendLegacy: { gas: 690370, approx: false, label: "send-legacy" },
  sendHybrid: { gas: 4330000, approx: true, label: "send-hybrid" },
  sendPq: { gas: 4330000, approx: true, label: "send-pq" },
  register: { gas: 5070000, approx: true, label: "register" },
  guardianRotateMax: { gas: 5855273, approx: false, label: "guardian/rotate 最高" },
};
const GAS_NOTE = "T5 实测占位，待 Phase 8 校准";
const MOCK_GAS_PRICE_GWEI = 10; // 演示假设的 gas price，仅用于把 proposal gas 换算成 mock 费用扣减
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/; // 0x + 40 位十六进制

// phase: legacy | registered（已挂上·未参与签名）| hybrid | pq
let state = null;
let sending = false; // 发送模拟进行中：锁定界面 + doSend 重入 guard
function freshState(phase) {
  return {
    phase,
    tab: "account",
    guardians: phase === "legacy"
      ? []
      : [{ name: "妈妈", note: "家人" }, { name: "阿哲", note: "朋友" }],
    threshold: 2,
    balanceEth: ACCOUNT.balanceEth, // mock 余额随 state：发送成功扣减，演示切换重置
    activity: [],
    signing: null, // 正在亮起的 key id
    signed: [],    // 已亮起的 key id
    sendResult: null,
    sendStep: "form", // form | confirm（独立确认步）
    sendDraft: null,  // 待确认的发送草稿 {to, amt, phase, gas, approx, feeEth, signerIds}
    mldsaFp: KEYS.mldsa.fp, // ML-DSA 指纹随 state：演示切换重置，轮换只更新 state 内指纹
  };
}
function getAccountState() {
  return { account: ACCOUNT, phase: state.phase, balanceEth: state.balanceEth,
    guardians: state.guardians, threshold: state.threshold };
}
/* Guardian 唯一数据来源：左栏条、账户页、Guardian 页都从这里取人数/门限，保证一致 */
function guardianSummary() {
  const n = state.guardians.length, t = state.threshold;
  return { n, t, enough: n >= t,
    countLabel: `${n}/${t}`,
    sentence: n < t ? `需 ${t} 人同意，当前仅 ${n} 人，无法恢复账户。`
                    : `${n} 人中 ${t} 人同意即可恢复账户。` };
}
/* 清除发送的瞬时状态（成功态/草稿/钥匙亮起）：切换阶段或页签时调用，避免跨阶段残留 */
function clearSendTransient() {
  state.sendResult = null; state.sendDraft = null; state.sendStep = "form";
  state.signed = []; state.signing = null;
}
function switchTab(tab) {
  if (state.tab !== tab) { clearSendTransient(); state.tab = tab; }
  render(); // 全量渲染：同时清掉钥匙圈上 signed 亮起的残留
}
function sendGas(phase) {
  const g = phase === "hybrid" ? GAS_T5.sendHybrid
    : phase === "pq" ? GAS_T5.sendPq : GAS_T5.sendLegacy; // legacy/registered 均只有 ECDSA 签名
  return { ...g, feeEth: g.gas * MOCK_GAS_PRICE_GWEI / 1e9 };
}
const fmtGas = (g) => `${g.approx ? "~" : ""}${g.gas.toLocaleString("en-US")}`;
const fmtEth = (n) => String(Number(n.toFixed(6)));

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function modeLabel(phase) {
  return { legacy: "Legacy", registered: "已挂上 · 未启用", hybrid: "Hybrid", pq: "PQ" }[phase];
}
function signingKeys(phase) {
  if (phase === "hybrid") return ["ecdsa", "mldsa"];
  if (phase === "pq") return ["mldsa"];
  return ["ecdsa"]; // legacy / registered：仍只有 ECDSA 参与签名
}
function whoLine(phase) {
  return {
    legacy: "谁能动这个账户：只有 ECDSA 一把钥匙签名。",
    registered: "谁能动这个账户：仍只有 ECDSA 签名——ML-DSA 已挂上，但未参与签名。",
    hybrid: "谁能动这个账户：ECDSA + ML-DSA 共同签名，缺一不可。",
    pq: "谁能动这个账户：只有 ML-DSA 抗量子钥匙签名。",
  }[phase];
}
function toast(msg) {
  const t = $("#toast"); t.textContent = msg; t.hidden = false;
  clearTimeout(toast._h); toast._h = setTimeout(() => { t.hidden = true; }, 3200);
}

/* ---------- 左栏：钥匙圈 ---------- */
function keyCard(id, opts = {}) {
  const k = KEYS[id];
  const fp = id === "mldsa" ? state.mldsaFp : k.fp;
  const cls = ["key-card", id, opts.registered ? "registered" : "",
    state.signing === id ? "signing" : "", state.signed.includes(id) ? "signed" : ""].join(" ");
  const tag = opts.registered
    ? '<span class="tag wait">已挂上 · 未参与签名</span>'
    : '<span class="tag on">参与签名</span>';
  return `<article class="${cls}" data-key="${id}">
    <span class="key-icon" aria-hidden="true">🗝️</span>
    <div><h3>${k.name}</h3><p>${k.desc}</p><p class="mono">指纹 ${fp}</p></div>
    <div class="spacer">${tag}<div class="row" style="justify-content:flex-end;margin-top:8px">${opts.actions || ""}</div></div>
  </article>`;
}
function renderKeyring() {
  const p = state.phase; let html = "";
  if (p !== "pq") {
    const actions = p === "hybrid"
      ? `<button class="btn btn-ghost btn-sm" data-act="remove-ecdsa">卸下 ECDSA</button>` : "";
    html += keyCard("ecdsa", { actions });
  }
  if (p === "legacy") {
    html += `<button type="button" class="next-slot" data-act="register">＋ 挂上抗量子钥匙
      <small>register：先把 ML-DSA 登记到账户上，此时还不参与签名</small></button>`;
  } else if (p === "registered") {
    html += keyCard("mldsa", { registered: true,
      actions: `<button class="btn btn-sun btn-sm" data-act="enable-hybrid">启用双签</button>` });
  } else {
    html += keyCard("mldsa", {
      actions: `<button class="btn btn-ghost btn-sm" data-act="rotate-mldsa">轮换钥匙</button>` });
  }
  $("#keyring").innerHTML = html;
}
function renderGuardiansStrip() {
  const { n, t, enough, countLabel } = guardianSummary();
  $("#guardianCount").textContent = `${countLabel} · 恢复门限`;
  let html = state.guardians.map((g, i) =>
    `<span class="g-avatar" style="background:${GUARDIAN_COLORS[i % GUARDIAN_COLORS.length]}" title="${esc(g.name)}">${esc(g.name[0])}</span>`).join("");
  for (let i = n; i < Math.max(t, 2); i++)
    html += `<button type="button" class="g-slot" data-act="goto-guardian" aria-label="添加 Guardian">＋</button>`;
  $("#guardianStrip").innerHTML = html;
  const warn = $("#guardianWarn");
  if (!enough) {
    warn.hidden = false;
    warn.textContent = `⚠️ Guardian 不足（${countLabel}）：钥匙丢失时可能无法恢复账户。`;
  } else warn.hidden = true;
}
function renderModePath() {
  const order = ["legacy", "hybrid", "pq"];
  const nowIdx = state.phase === "registered" ? 0 : order.indexOf(state.phase);
  $("#modePath").innerHTML = "<span>迁移进度 ModePath：</span>" + order.map((m, i) => {
    const cls = i < nowIdx ? "done" : i === nowIdx ? "now" : "";
    const label = m === "legacy" && state.phase === "registered" ? "Legacy（已挂上 ML-DSA）" : modeLabel(m);
    return `${i ? '<span class="arrow">›</span>' : ""}<span class="step ${cls}">${label}</span>`;
  }).join("");
}

/* ---------- 右栏：检查器 ---------- */
function panelAccount() {
  const g = guardianSummary();
  return `<h2>账户状态</h2>
    <p class="who">${whoLine(state.phase)}</p>
    <dl class="kv">
      <dt>余额</dt><dd id="panelBalance">${fmtEth(state.balanceEth)} ETH</dd>
      <dt>地址</dt><dd><span class="mono">${ACCOUNT.address}</span>
        <button class="btn btn-ghost btn-sm" data-act="copy">复制</button></dd>
      <dt>模式 Mode</dt><dd>${modeLabel(state.phase)}</dd>
      <dt>签名钥匙</dt><dd>${signingKeys(state.phase).map((id) => KEYS[id].en).join(" + ")}</dd>
      <dt>Guardian</dt><dd id="panelGuardian">${g.n} 人 · 门限 ${g.t} 人同意（${g.sentence}）</dd>
    </dl>
    <details><summary>高级：EntryPoint（ERC-4337）</summary>
      <p class="mono">${ACCOUNT.entryPoint}</p>
      <p><small>演示层只读展示，不连接链上状态。</small></p></details>
    <details><summary>gas 参考（${GAS_NOTE}）</summary>
      <p><small>T5 proposal gas（打包预估上限）：send-legacy ${fmtGas(GAS_T5.sendLegacy)} · send-hybrid ${fmtGas(GAS_T5.sendHybrid)} ·
      send-pq ${fmtGas(GAS_T5.sendPq)} · register ${fmtGas(GAS_T5.register)}；
      guardian/rotate receipt gasUsed 最高 ${fmtGas(GAS_T5.guardianRotateMax)}。${GAS_NOTE}。</small></p></details>
    ${state.activity.length ? `<h3>活动记录（模拟）</h3><ul class="activity">${state.activity.map((a) =>
      `<li>${esc(a)}</li>`).join("")}</ul>` : "<p><small>暂无活动记录。发送一笔模拟交易后会显示在这里。</small></p>"}`;
}
function panelSend() {
  const signers = signingKeys(state.phase).map((id) => KEYS[id].en).join(" + ");
  const gas = sendGas(state.phase);
  if (state.sendStep === "confirm" && state.sendDraft) {
    const d = state.sendDraft;
    const dSigners = d.signerIds.map((id) => KEYS[id].en).join(" + ");
    return `<h2 id="sendConfirmTitle" tabindex="-1">确认发送</h2>
    <p>请核对以下内容，确认后才开始模拟签名（钥匙依次亮起）。</p>
    <dl class="kv" id="sendConfirmStep">
      <dt>收款地址</dt><dd class="mono" id="confirmTo">${esc(d.to)}</dd>
      <dt>金额</dt><dd id="confirmAmt">${fmtEth(d.amt)} ETH</dd>
      <dt>预估 gas</dt><dd id="confirmGas">${fmtGas(d)} proposal gas（打包预估上限）· 费用约 ${fmtEth(d.feeEth)} ETH
        <small>（${GAS_NOTE}；${esc(d.label)}，演示 gas price ${MOCK_GAS_PRICE_GWEI} gwei）</small></dd>
      <dt>合计扣减</dt><dd id="confirmTotal">${fmtEth(d.amt + d.feeEth)} ETH（余额 ${fmtEth(state.balanceEth)} ETH）</dd>
      <dt>参与签名钥匙</dt><dd id="confirmSigners">${dSigners}</dd>
    </dl>
    <p id="sendError" class="warn" hidden></p>
    <p id="sendStatus" class="ok" hidden></p>
    <div class="row">
      <button class="btn btn-ghost" type="button" id="sendBack">返回修改</button>
      <button class="btn btn-sun" type="button" id="sendConfirmBtn">确认签名并发送（模拟）</button>
    </div>`;
  }
  const d = state.sendDraft;
  return `<h2>发送</h2>
    <p>签名方式：<strong>${signers}</strong>（${whoLine(state.phase)}）</p>
    <p>当前余额：<strong id="sendBalance">${fmtEth(state.balanceEth)} ETH</strong>（mock，发送成功后扣减金额 + gas 费用）</p>
    <form id="sendForm" novalidate>
      <label class="field">收款地址 <small>（0x + 40 位十六进制）</small>
        <input id="sendTo" class="mono" placeholder="0x…" autocomplete="off" spellcheck="false"
          value="${esc(d ? d.to : "0x9B1C44D208F73A6E5C0D1E2F30415263748596A7")}" required></label>
      <label class="field">金额（ETH）
        <input id="sendAmt" type="number" min="0" step="0.001" value="${d ? d.amt : "0.05"}" required></label>
      <p>预估 gas：<strong id="gasEstimate">${fmtGas(gas)}</strong> proposal gas（打包预估上限）· 费用约 ${fmtEth(gas.feeEth)} ETH
        <small>（${GAS_NOTE}；${gas.label}，演示 gas price ${MOCK_GAS_PRICE_GWEI} gwei）</small></p>
      <p id="sendError" class="warn" role="alert" hidden></p>
      <button class="btn btn-sun" type="submit" id="sendBtn">下一步：确认发送</button>
    </form>
    <div id="sendResult">${state.sendResult ? `<div class="success-box"><strong>✅ 模拟发送成功</strong>
      <p>${esc(state.sendResult)}</p><p><small>未上链、未真实签名。参与签名的钥匙已在左侧依次亮起。</small></p></div>` : ""}</div>`;
}
function panelGuardian() {
  const { n, t, enough, sentence } = guardianSummary();
  return `<h2>Guardian 守护人</h2>
    <p id="guardianSentence" class="${enough ? "ok" : "warn"}">${sentence}</p>
    <ul class="g-list">${state.guardians.map((g, i) => `<li>
      <span class="g-avatar" style="background:${GUARDIAN_COLORS[i % GUARDIAN_COLORS.length]}">${esc(g.name[0])}</span>
      <div><strong>${esc(g.name)}</strong><br><small>${esc(g.note || "Guardian")}</small></div>
      <span style="margin-left:auto"><button class="btn btn-ghost btn-sm" data-act="remove-guardian" data-i="${i}">移除</button></span>
    </li>`).join("") || "<li>暂无 Guardian，点击下方添加（mock）。</li>"}</ul>
    <form id="gForm" class="row">
      <input id="gName" placeholder="新 Guardian 名字（mock）" style="flex:1;min-width:180px" required>
      <button class="btn" type="submit">添加 Guardian</button>
    </form>
    <label class="field">恢复门限 threshold
      <select id="gThreshold">${[1, 2, 3].map((v) =>
        `<option value="${v}" ${v === t ? "selected" : ""}>${v} 人同意</option>`).join("")}</select></label>
    <p><small>移除 Guardian 若使人数低于门限，将标警告色提示恢复风险（mock，不上链）。</small></p>`;
}
function renderPanel() {
  document.querySelectorAll(".tabs button").forEach((b) =>
    b.classList.toggle("active", b.dataset.tab === state.tab));
  $("#panel").innerHTML =
    state.tab === "send" ? panelSend() : state.tab === "guardian" ? panelGuardian() : panelAccount();
  bindPanel();
}
function render() {
  const p = state.phase;
  for (const el of [$("#modeBadge"), $("#acctMode")]) {
    el.textContent = modeLabel(p); el.className = "badge " + p;
  }
  $("#topBalance").textContent = fmtEth(state.balanceEth) + " ETH";
  $("#acctBalance").textContent = fmtEth(state.balanceEth);
  $("#acctAddrShort").textContent = ACCOUNT.address.slice(0, 14) + "…";
  $("#whoLine").textContent = whoLine(p);
  document.querySelectorAll("[data-demo]").forEach((b) =>
    b.classList.toggle("active", b.dataset.demo === p));
  renderKeyring(); renderGuardiansStrip(); renderModePath(); renderPanel();
}

/* ---------- 防错确认（红边 + 前后对照 + 4 位指纹） ---------- */
let pendingConfirm = null;
let confirmTrigger = null; // 打开弹窗的元素：关闭后焦点返回此处
function miniRing(phase) {
  const keys = phase === "pq" ? ["mldsa"] : phase === "legacy" ? ["ecdsa"] : ["ecdsa", "mldsa"];
  return keys.map((id) => `<span class="mini-key ${id}">🗝️ ${KEYS[id].en}</span>`).join("");
}
function returnConfirmFocus() {
  const t = confirmTrigger; confirmTrigger = null;
  if (t && document.contains(t)) { t.focus(); return; }
  // 触发元素已被重渲染移除（如卸下 ECDSA 后按钮消失）：找同动作按钮，否则回账户卡
  const act = t && t.dataset ? t.dataset.act : null;
  const same = act ? document.querySelector(`[data-act="${act}"]`) : null;
  (same || $("#accountCard")).focus();
}
function closeConfirm() {
  $("#confirmOverlay").hidden = true;
  pendingConfirm = null;
  returnConfirmFocus();
}
function openConfirm({ title, body, fromPhase, toPhase, fp, onOk, trigger }) {
  pendingConfirm = onOk;
  confirmTrigger = trigger || document.activeElement;
  $("#confirmTitle").textContent = title;
  $("#confirmBody").textContent = body;
  $("#beforeRing").innerHTML = miniRing(fromPhase);
  $("#afterRing").innerHTML = miniRing(toPhase);
  $("#fpExpected").textContent = fp;
  $("#fpInput").value = ""; $("#fpError").hidden = true;
  $("#confirmOk").disabled = true;
  $("#confirmOverlay").hidden = false;
  $("#fpInput").focus();
  $("#fpInput").oninput = (e) => {
    const v = e.target.value.trim().toUpperCase();
    $("#confirmOk").disabled = v !== fp;
    $("#fpError").hidden = !(v.length === 4 && v !== fp);
  };
}
$("#confirmCancel").onclick = closeConfirm;
$("#confirmOk").onclick = () => {
  $("#confirmOverlay").hidden = true;
  const cb = pendingConfirm; pendingConfirm = null;
  if (cb) cb();
  returnConfirmFocus();
};
/* 焦点锁定：监听挂 document（点击遮罩后焦点落 body 时 Esc/Tab 仍生效）；
   弹窗打开（未 hidden）时 Tab 只在弹窗内循环，Esc 关闭 */
document.addEventListener("keydown", (e) => {
  if ($("#confirmOverlay").hidden) return;
  if (e.key === "Escape") { e.preventDefault(); closeConfirm(); return; }
  if (e.key !== "Tab") return;
  const focusables = [...$("#confirmOverlay").querySelectorAll("button, input, select, [tabindex]")]
    .filter((el) => !el.disabled && el.offsetParent !== null);
  if (!focusables.length) return;
  const first = focusables[0], last = focusables[focusables.length - 1];
  if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  else if (!focusables.includes(document.activeElement)) { e.preventDefault(); first.focus(); }
});

/* ---------- 动作 ---------- */
function showSendError(msg) {
  const err = $("#sendError");
  if (err) { err.hidden = false; err.textContent = msg; }
}
/* 发送校验：地址 0x+40 位十六进制、金额 >0、金额+gas 费用不超过余额。返回错误文案或 null */
function validateSend(to, amt, feeEth) {
  if (!ADDRESS_RE.test(to))
    return "收款地址不合法：须为 0x + 40 位十六进制（共 42 个字符），请检查后重试。";
  if (!Number.isFinite(amt) || !(amt > 0)) return "金额须大于 0。";
  if (amt + feeEth > state.balanceEth)
    return `余额不足：金额 ${fmtEth(amt)} ETH + gas 费用约 ${fmtEth(feeEth)} ETH，超过当前余额 ${fmtEth(state.balanceEth)} ETH（mock 校验，已拦截）。`;
  return null;
}
function bindPanel() {
  const sf = $("#sendForm");
  if (sf) sf.onsubmit = (e) => {
    e.preventDefault();
    if (sending) return;
    const to = $("#sendTo").value.trim(), amt = Number($("#sendAmt").value);
    const gas = sendGas(state.phase);
    const problem = validateSend(to, amt, gas.feeEth);
    $("#sendTo").setAttribute("aria-invalid", String(!ADDRESS_RE.test(to)));
    if (problem) { showSendError(problem); return; } // 非法地址/余额不足：不进入确认步
    state.sendResult = null; state.signed = [];
    state.sendDraft = { to, amt, phase: state.phase, ...gas, signerIds: signingKeys(state.phase) };
    state.sendStep = "confirm";
    renderKeyring(); // 进确认步清除上次发送钥匙 .signed 亮起残留（第二次发送）
    renderPanel();
    const title = $("#sendConfirmTitle"); if (title) title.focus();
  };
  const back = $("#sendBack");
  if (back) back.onclick = () => {
    if (sending) return;
    state.sendStep = "form"; renderPanel(); // 草稿保留，表单回填
    const btn = $("#sendBtn"); if (btn) btn.focus();
  };
  const confirmBtn = $("#sendConfirmBtn");
  if (confirmBtn) confirmBtn.onclick = () => { doSend(); };
  const gf = $("#gForm");
  if (gf) gf.onsubmit = (e) => {
    e.preventDefault();
    const name = $("#gName").value.trim(); if (!name) return;
    state.guardians.push({ name, note: "mock 添加" });
    toast(`已添加 Guardian「${name}」（mock）`); render();
  };
  const gt = $("#gThreshold");
  if (gt) gt.onchange = () => { state.threshold = Number(gt.value); render(); };
}
function setSendLock(locked) {
  document.querySelectorAll("[data-demo], [data-tab]").forEach((b) => { b.disabled = locked; });
}
/* 确认步之后才执行：钥匙依次亮起 → 扣减 mock 余额（金额+gas）→ 成功态 */
async function doSend() {
  if (sending) return; // 重入 guard：连按/重复点击不并发第二次发送
  const d = state.sendDraft;
  if (!d || state.sendStep !== "confirm") return;
  const problem = validateSend(d.to, d.amt, d.feeEth); // 确认时再校验一次（余额可能已变）
  if (problem) { showSendError(problem); return; }
  const sendState = state;
  sending = true; setSendLock(true); // 异步期间禁用演示状态切换条与页签
  const err = $("#sendError"); if (err) err.hidden = true;
  for (const id of ["#sendConfirmBtn", "#sendBack"]) { const b = $(id); if (b) b.disabled = true; }
  const status = $("#sendStatus");
  if (status) { status.hidden = false; status.textContent = "模拟签名中，钥匙依次亮起…"; }
  sendState.signed = []; sendState.sendResult = null;
  try {
    for (const id of d.signerIds) {   // 参与签名的钥匙依次亮起
      sendState.signing = id; if (state === sendState) renderKeyring();
      await new Promise((r) => setTimeout(r, 650));
      sendState.signed.push(id); sendState.signing = null; if (state === sendState) renderKeyring();
    }
    sendState.balanceEth = Math.max(0, Number((sendState.balanceEth - d.amt - d.feeEth).toFixed(9)));
    const signers = d.signerIds.map((id) => KEYS[id].en).join(" + ");
    sendState.sendResult = `向 ${d.to} 发送 ${fmtEth(d.amt)} ETH · gas 费用约 ${fmtEth(d.feeEth)} ETH · ` +
      `已扣减 ${fmtEth(d.amt + d.feeEth)} ETH，新余额 ${fmtEth(sendState.balanceEth)} ETH · 由 ${signers} 签名（模拟）`;
    sendState.activity.unshift(sendState.sendResult);
    sendState.sendStep = "form"; sendState.sendDraft = null;
    if (state === sendState) { render(); toast("模拟发送成功（未上链）"); }
  } finally {
    sending = false; setSendLock(false);
  }
}
document.addEventListener("click", (e) => {
  const demo = e.target.closest("[data-demo]");
  const tabBtn = e.target.closest("[data-tab]");
  const el = e.target.closest("[data-act]");
  if (sending && (demo || tabBtn || el)) { toast("正在模拟发送，请稍候…"); return; }
  if (demo) { const tab = state.tab; state = freshState(demo.dataset.demo); state.tab = tab; render(); return; }
  if (tabBtn) { switchTab(tabBtn.dataset.tab); return; }
  if (!el) return;
  const act = el.dataset.act;
  if (act === "register") {
    clearSendTransient(); state.phase = "registered"; render();
    toast("ML-DSA 已挂上（register，mock）——尚未参与签名");
  } else if (act === "enable-hybrid") {
    clearSendTransient(); state.phase = "hybrid"; render();
    toast("已启用双签 Hybrid（mock）：ECDSA + ML-DSA 共同签名");
  } else if (act === "remove-ecdsa") {
    openConfirm({
      title: "⚠️ 卸下 ECDSA 钥匙？",
      body: "卸下后进入 PQ 模式：只有 ML-DSA 能签名，ECDSA 将无法再动这个账户。此为演示 mock，不上链；真实操作前请确认 ML-DSA 钥匙已妥善备份。",
      fromPhase: "hybrid", toPhase: "pq", fp: KEYS.ecdsa.fp, trigger: el,
      onOk: () => { clearSendTransient(); state.phase = "pq"; render(); toast("已卸下 ECDSA，进入 PQ（mock）"); },
    });
  } else if (act === "rotate-mldsa") {
    openConfirm({
      title: "⚠️ 轮换 ML-DSA 钥匙？",
      body: "轮换后旧 ML-DSA 钥匙失效，新钥匙接管签名。此为演示 mock，不生成真实密钥；真实操作前请确认新钥匙已备份。",
      fromPhase: state.phase, toPhase: state.phase, fp: state.mldsaFp, trigger: el,
      onOk: () => { state.mldsaFp = "D84B"; render(); toast(`ML-DSA 已轮换，新指纹 ${state.mldsaFp}（mock）`); },
    });
  } else if (act === "remove-guardian") {
    const i = Number(el.dataset.i), g = state.guardians[i];
    const after = state.guardians.length - 1;
    if (after < state.threshold &&
        !confirm(`移除「${g.name}」后 Guardian 将不足门限（${after}/${state.threshold}），钥匙丢失时可能无法恢复。仍要移除（mock）？`)) return;
    state.guardians.splice(i, 1); render(); toast(`已移除 Guardian「${g.name}」（mock）`);
  } else if (act === "goto-guardian") {
    switchTab("guardian");
    document.querySelector(".inspector").scrollIntoView({ behavior: "smooth" });
  } else if (act === "copy") {
    const done = () => toast("地址已复制");
    if (navigator.clipboard) navigator.clipboard.writeText(ACCOUNT.address.replace(/\s/g, "")).then(done, done);
    else done();
  }
});
$("#topSend").onclick = () => {
  if (sending) return;
  switchTab("send");
  document.querySelector(".inspector").scrollIntoView({ behavior: "smooth" });
};
$("#accountCard").onclick = () => { if (sending) return; switchTab("account"); };

state = freshState("legacy");
render();
