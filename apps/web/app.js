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
    activity: [],
    signing: null, // 正在亮起的 key id
    signed: [],    // 已亮起的 key id
    sendResult: null,
    mldsaFp: KEYS.mldsa.fp, // ML-DSA 指纹随 state：演示切换重置，轮换只更新 state 内指纹
  };
}
function getAccountState() { return { account: ACCOUNT, phase: state.phase, guardians: state.guardians }; }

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
  const n = state.guardians.length;
  $("#guardianCount").textContent = `${n}/${state.threshold} · 恢复门限`;
  let html = state.guardians.map((g, i) =>
    `<span class="g-avatar" style="background:${GUARDIAN_COLORS[i % GUARDIAN_COLORS.length]}" title="${esc(g.name)}">${esc(g.name[0])}</span>`).join("");
  for (let i = n; i < Math.max(state.threshold, 2); i++)
    html += `<button type="button" class="g-slot" data-act="goto-guardian" aria-label="添加 Guardian">＋</button>`;
  $("#guardianStrip").innerHTML = html;
  const warn = $("#guardianWarn");
  if (n < state.threshold) {
    warn.hidden = false;
    warn.textContent = `⚠️ Guardian 不足（${n}/${state.threshold}）：钥匙丢失时可能无法恢复账户。`;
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
  return `<h2>账户状态</h2>
    <p class="who">${whoLine(state.phase)}</p>
    <dl class="kv">
      <dt>余额</dt><dd>${ACCOUNT.balanceEth} ETH</dd>
      <dt>地址</dt><dd><span class="mono">${ACCOUNT.address}</span>
        <button class="btn btn-ghost btn-sm" data-act="copy">复制</button></dd>
      <dt>模式 Mode</dt><dd>${modeLabel(state.phase)}</dd>
      <dt>签名钥匙</dt><dd>${signingKeys(state.phase).map((id) => KEYS[id].en).join(" + ")}</dd>
    </dl>
    <details><summary>高级：EntryPoint（ERC-4337）</summary>
      <p class="mono">${ACCOUNT.entryPoint}</p>
      <p><small>演示层只读展示，不连接链上状态。</small></p></details>
    ${state.activity.length ? `<h3>活动记录（模拟）</h3><ul class="activity">${state.activity.map((a) =>
      `<li>${esc(a)}</li>`).join("")}</ul>` : "<p><small>暂无活动记录。发送一笔模拟交易后会显示在这里。</small></p>"}`;
}
function panelSend() {
  const signers = signingKeys(state.phase).map((id) => KEYS[id].en).join(" + ");
  return `<h2>发送</h2>
    <p>签名方式：<strong>${signers}</strong>（${whoLine(state.phase)}）</p>
    <form id="sendForm">
      <label class="field">收款地址 <small>（演示：任意 0x 开头即可）</small>
        <input id="sendTo" class="mono" placeholder="0x…" value="0x9B1C 44D2 08F7 3A6E" required></label>
      <label class="field">金额（ETH）
        <input id="sendAmt" type="number" min="0" step="0.001" value="0.05" required></label>
      <p>预估费用 gas：<strong>占位</strong> <small>（T5 实测口径标注，待 Phase 8 benchmark 校准；演示层不估算真实费用）</small></p>
      <p id="sendError" class="warn" hidden></p>
      <button class="btn btn-sun" type="submit" id="sendBtn">签名并发送（模拟）</button>
    </form>
    <div id="sendResult">${state.sendResult ? `<div class="success-box"><strong>✅ 模拟发送成功</strong>
      <p>${esc(state.sendResult)}</p><p><small>未上链、未真实签名。参与签名的钥匙已在左侧依次亮起。</small></p></div>` : ""}</div>`;
}
function panelGuardian() {
  const n = state.guardians.length, t = state.threshold;
  const sentence = n < t
    ? `需 ${t} 人同意，当前仅 ${n} 人，无法恢复账户。`
    : `${n} 人中 ${t} 人同意即可恢复账户。`;
  return `<h2>Guardian 守护人</h2>
    <p class="${n < t ? "warn" : "ok"}">${sentence}</p>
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
  $("#topBalance").textContent = ACCOUNT.balanceEth + " ETH";
  $("#acctBalance").textContent = ACCOUNT.balanceEth;
  $("#acctAddrShort").textContent = ACCOUNT.address.slice(0, 14) + "…";
  $("#whoLine").textContent = whoLine(p);
  document.querySelectorAll("[data-demo]").forEach((b) =>
    b.classList.toggle("active", b.dataset.demo === p));
  renderKeyring(); renderGuardiansStrip(); renderModePath(); renderPanel();
}

/* ---------- 防错确认（红边 + 前后对照 + 4 位指纹） ---------- */
let pendingConfirm = null;
function miniRing(phase) {
  const keys = phase === "pq" ? ["mldsa"] : phase === "legacy" ? ["ecdsa"] : ["ecdsa", "mldsa"];
  return keys.map((id) => `<span class="mini-key ${id}">🗝️ ${KEYS[id].en}</span>`).join("");
}
function openConfirm({ title, body, fromPhase, toPhase, fp, onOk }) {
  pendingConfirm = onOk;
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
$("#confirmCancel").onclick = () => { $("#confirmOverlay").hidden = true; pendingConfirm = null; };
$("#confirmOk").onclick = () => {
  $("#confirmOverlay").hidden = true;
  if (pendingConfirm) pendingConfirm();
  pendingConfirm = null;
};

/* ---------- 动作 ---------- */
function bindPanel() {
  const sf = $("#sendForm");
  if (sf) sf.onsubmit = (e) => { e.preventDefault(); doSend(); };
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
async function doSend() {
  if (sending) return; // 重入 guard：连按 Enter / 重复提交不并发第二次发送
  const to = $("#sendTo").value.trim(), amt = Number($("#sendAmt").value);
  const err = $("#sendError");
  if (!/^0x/i.test(to) || !(amt > 0) || amt > ACCOUNT.balanceEth) {
    err.hidden = false;
    err.textContent = amt > ACCOUNT.balanceEth ? "金额超过余额（演示校验）。" : "请填写 0x 开头的收款地址与大于 0 的金额。";
    return;
  }
  const phaseAtStart = state.phase; // 签名者按发送开始时的 phase 记录，中途界面变化不影响本次记录
  const signerIds = signingKeys(phaseAtStart);
  const sendState = state;
  sending = true; setSendLock(true); // 异步期间禁用演示状态切换条与页签
  err.hidden = true; $("#sendBtn").disabled = true;
  sendState.signed = []; sendState.sendResult = null;
  try {
    for (const id of signerIds) {   // 参与签名的钥匙依次亮起
      sendState.signing = id; if (state === sendState) renderKeyring();
      await new Promise((r) => setTimeout(r, 650));
      sendState.signed.push(id); sendState.signing = null; if (state === sendState) renderKeyring();
    }
    const signers = signerIds.map((id) => KEYS[id].en).join(" + ");
    sendState.sendResult = `向 ${to} 发送 ${amt} ETH · 由 ${signers} 签名（模拟）`;
    sendState.activity.unshift(sendState.sendResult);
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
  if (tabBtn) { state.tab = tabBtn.dataset.tab; renderPanel(); return; }
  if (!el) return;
  const act = el.dataset.act;
  if (act === "register") {
    state.phase = "registered"; render();
    toast("ML-DSA 已挂上（register，mock）——尚未参与签名");
  } else if (act === "enable-hybrid") {
    state.phase = "hybrid"; render();
    toast("已启用双签 Hybrid（mock）：ECDSA + ML-DSA 共同签名");
  } else if (act === "remove-ecdsa") {
    openConfirm({
      title: "⚠️ 卸下 ECDSA 钥匙？",
      body: "卸下后进入 PQ 模式：只有 ML-DSA 能签名，ECDSA 将无法再动这个账户。此为演示 mock，不上链；真实操作前请确认 ML-DSA 钥匙已妥善备份。",
      fromPhase: "hybrid", toPhase: "pq", fp: KEYS.ecdsa.fp,
      onOk: () => { state.phase = "pq"; render(); toast("已卸下 ECDSA，进入 PQ（mock）"); },
    });
  } else if (act === "rotate-mldsa") {
    openConfirm({
      title: "⚠️ 轮换 ML-DSA 钥匙？",
      body: "轮换后旧 ML-DSA 钥匙失效，新钥匙接管签名。此为演示 mock，不生成真实密钥；真实操作前请确认新钥匙已备份。",
      fromPhase: state.phase, toPhase: state.phase, fp: state.mldsaFp,
      onOk: () => { state.mldsaFp = "D84B"; render(); toast(`ML-DSA 已轮换，新指纹 ${state.mldsaFp}（mock）`); },
    });
  } else if (act === "remove-guardian") {
    const i = Number(el.dataset.i), g = state.guardians[i];
    const after = state.guardians.length - 1;
    if (after < state.threshold &&
        !confirm(`移除「${g.name}」后 Guardian 将不足门限（${after}/${state.threshold}），钥匙丢失时可能无法恢复。仍要移除（mock）？`)) return;
    state.guardians.splice(i, 1); render(); toast(`已移除 Guardian「${g.name}」（mock）`);
  } else if (act === "goto-guardian") {
    state.tab = "guardian"; renderPanel();
    document.querySelector(".inspector").scrollIntoView({ behavior: "smooth" });
  } else if (act === "copy") {
    const done = () => toast("地址已复制");
    if (navigator.clipboard) navigator.clipboard.writeText(ACCOUNT.address.replace(/\s/g, "")).then(done, done);
    else done();
  }
});
$("#topSend").onclick = () => {
  if (sending) return;
  state.tab = "send"; renderPanel();
  document.querySelector(".inspector").scrollIntoView({ behavior: "smooth" });
};
$("#accountCard").onclick = () => { if (sending) return; state.tab = "account"; renderPanel(); };

state = freshState("legacy");
render();
