"use strict";
/* QuantumSafe 钥匙圈前端：mock 演示 + live（同源本地桥 apps/bridge，只绑 127.0.0.1）。
   私钥零进浏览器：浏览器只发意图，ML-DSA 私钥由临时签名服务生成和保管。
   mock 模式：不接私钥、不真实签名、不上链（与基线行为一致）。 */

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
/* Phase 8 benchmark 校准数值。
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
const GAS_NOTE = "Phase 8 benchmark 校准值";
const MOCK_GAS_PRICE_GWEI = 10; // 演示假设的 gas price，仅用于把 proposal gas 换算成 mock 费用扣减
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/; // 0x + 40 位十六进制
const FOOT_MOCK = "演示层：所有操作均为 mock 模拟，不接私钥、不真实签名、不上链。gas 数值：Phase 8 benchmark 校准值。";
const KEY_NOTICE = "ML-DSA 私钥由临时签名服务生成和保管，无法备份或导出。按 Ctrl+C 停止演示时，私钥随即销毁。重启后请用新 profile 重新创建账户。";
const FOOT_LIVE = "真实本地链：操作通过本地桥（127.0.0.1）发到 Anvil 链，私钥不进浏览器。" + KEY_NOTICE
  + "gas 参考值为 Phase 8 benchmark 校准值，实际消耗以 receipt actualGasUsed 为准。";

/* ---------- live 配置与状态 ---------- */
const Q = new URLSearchParams(location.search);
const PROFILE = Q.get("profile") || "demo";
const ZERO_HASH_RE = /^0x0*$/i;
const GUARDIAN_SLOTS = 3;
const POLL_MS = 5000, PROBE_MS = 2500, GET_TIMEOUT_MS = 10000, POST_TIMEOUT_MS = 900000;
let env = "mock";        // mock | live
let bridgeSeen = false;  // 是否探测到本地桥（mock 模式下决定是否显示「切到真实本地链」）
let liveGen = 0;         // 模式切换代数：切换后丢弃过期的异步结果
let pollTimer = null, refreshing = null;
const live = {
  status: null, sig: "", missing: false, loadError: null,
  connLost: false, connReason: "", busy: null, error: null, activity: [],
};
const isLive = () => env === "live";
const hasLiveAccount = () => live.status && live.status.deployed !== false;

// phase: legacy | registered（已挂上·未参与签名）| hybrid | pq
let state = null;
let sending = false; // mock 发送模拟进行中：锁定界面 + doSend 重入 guard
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
    sendDraft: null,  // 待确认的发送草稿
    mldsaFp: KEYS.mldsa.fp, // ML-DSA 指纹随 state：演示切换重置，轮换只更新 state 内指纹
  };
}
function getAccountState() {
  return { account: ACCOUNT, phase: state.phase, balanceEth: state.balanceEth,
    guardians: state.guardians, threshold: state.threshold };
}
/* Guardian 唯一数据来源（mock）：左栏条、账户页、Guardian 页都从这里取人数/门限，保证一致 */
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

/* ---------- 大整数 / 金额（BigInt，禁止浮点乘法；不用 n 字面量以免旧浏览器整页语法错误） ---------- */
const B = (x) => BigInt(x);
const WEI_PER_ETH = () => B(10) ** B(18);
function big(v) {
  if (v === null || v === undefined || v === "") return null;
  if (typeof v === "bigint") return v;
  if (typeof v === "number") return Number.isFinite(v) ? B(Math.trunc(v)) : null;
  const s = String(v).trim();
  if (/^0x[0-9a-f]+$/i.test(s)) return B(s);
  if (/^-?\d+$/.test(s)) return B(s);
  if (/^-?\d+(\.\d+)?(e[+-]?\d+)?$/i.test(s)) { const n = Number(s); return Number.isFinite(n) ? B(Math.trunc(n)) : null; }
  return null;
}
/* wei → ETH 字符串，至多 6 位小数（截断），无法解析返回 null */
function fmtWei(v) {
  const b = big(v); if (b === null) return null;
  const neg = b < B(0), a = neg ? -b : b, W = WEI_PER_ETH();
  const frac = (a % W).toString().padStart(18, "0").slice(0, 6).replace(/0+$/, "");
  return (neg ? "-" : "") + (a / W).toString() + (frac ? "." + frac : "");
}
/* ETH 十进制字符串 → wei 十进制字符串（纯字符串/BigInt 运算），非法返回 null */
function ethToWei(str) {
  const m = /^(\d*)(?:\.(\d*))?$/.exec(String(str).trim());
  if (!m || (!m[1] && !m[2])) return null;
  const frac = m[2] || "";
  if (frac.length > 18) return null;
  return (B(m[1] || "0") * WEI_PER_ETH() + B((frac + "0".repeat(18)).slice(0, 18))).toString();
}
const fmtInt = (b) => b.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
const val = (x) => (x === undefined || x === null || x === "" ? "—" : esc(String(x)));
const num = (x) => { const b = big(x); return b !== null ? b.toString() : val(x); };
const short = (h) => { const s = String(h || ""); return s.length > 18 ? s.slice(0, 10) + "…" + s.slice(-6) : (s || "—"); };

/* ---------- 链上语义映射 ---------- */
function chainMode(s) {
  let m = s && s.mode;
  if (typeof m === "number" || /^\d+$/.test(String(m))) m = ["LEGACY", "HYBRID", "POST_QUANTUM"][Number(m)];
  m = String(m || "LEGACY").toUpperCase();
  if (m.startsWith("POST") || m === "PQ") return "POST_QUANTUM";
  if (m.startsWith("HYB")) return "HYBRID";
  return "LEGACY";
}
function livePhase(s) {
  const m = chainMode(s);
  if (m === "POST_QUANTUM") return "pq";
  if (m === "HYBRID") return "hybrid";
  const pk = s && s.pkHash;
  const zero = pk !== undefined && pk !== null && ZERO_HASH_RE.test(String(pk));
  const ready = s && (s.ready === true || s.ready === "true");
  return !zero && ready ? "registered" : "legacy";
}
function liveGuardians() {
  const raw = live.status && Array.isArray(live.status.guardians) ? live.status.guardians : [];
  const out = [];
  for (let i = 0; i < GUARDIAN_SLOTS; i++) {
    const g = raw.find((x) => x && x.index !== undefined && Number(x.index) === i)
      || (raw[i] && raw[i].index === undefined ? raw[i] : null) || {};
    const name = String(g.algorithmName || g.algorithm || "");
    const configured = g.configured !== undefined ? g.configured === true || g.configured === "true"
      : (!!name && name.toUpperCase() !== "UNCONFIGURED");
    out.push({ index: i, configured, alg: configured ? (name || "已配置") : "UNCONFIGURED",
      ml: configured && /ML-?DSA/i.test(name), pkHash: g.pkHash, addr: g.ecdsaAddress });
  }
  return out;
}
function guardianInfo() {
  const s = live.status || {}, gs = liveGuardians();
  const n = gs.filter((g) => g.configured).length, ml = gs.filter((g) => g.ml).length;
  const r = s.pqGuardiansReady;
  const ready = r !== undefined && r !== null ? r === true || r === "true" : ml === GUARDIAN_SLOTS;
  return { gs, n, ml, ready, free: gs.findIndex((g) => !g.configured) };
}
function keyFp(id) {
  if (!isLive()) return id === "mldsa" ? state.mldsaFp : KEYS[id].fp;
  const s = live.status || {};
  const h = String((id === "mldsa" ? s.pkHash : s.ecdsaSigner) || "").replace(/^0x/i, "").slice(0, 4).toUpperCase();
  return /^[0-9A-F]{4}$/.test(h) ? h : "0000";
}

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

/* ---------- 本地桥 API ---------- */
function getToken() {
  if (typeof window.__QS_BRIDGE_TOKEN__ === "string" && window.__QS_BRIDGE_TOKEN__) return window.__QS_BRIDGE_TOKEN__;
  return document.querySelector('meta[name="qs-bridge-token"]')?.content || "";
}
function reqHeaders(json) {
  const h = {};
  if (json) h["Content-Type"] = "application/json";
  const tok = getToken(); if (tok) h["X-QS-Token"] = tok;
  return h;
}
function qsErr(code, reason) {
  const e = new Error(reason); e.code = code; e.reason = reason; return e;
}
function parseJson(text) { try { return JSON.parse(text); } catch (_) { return undefined; } }
function errFrom(status, data, text) {
  const o = data && typeof data === "object" ? data : null;
  const inner = o && o.error && typeof o.error === "object" ? o.error : null;
  const code = (o && o.code) || (inner && inner.code) || `HTTP_${status}`;
  let reason = (o && (o.reason || o.message)) || (inner && (inner.reason || inner.message))
    || (o && typeof o.error === "string" && o.error) || "";
  if (!reason) reason = (typeof data === "string" ? data : String(text || "")).replace(/<[^>]*>/g, " ")
    .replace(/\s+/g, " ").trim().slice(0, 200) || `HTTP ${status}`;
  return qsErr(String(code), String(reason));
}
const looksStatus = (s) => !!s && typeof s === "object" && !Array.isArray(s)
  && ("account" in s || "mode" in s || "deployed" in s || "profile" in s);
const statusPath = () => `/status?profile=${encodeURIComponent(PROFILE)}`;
async function api(method, path, body, timeout) {
  const ctl = new AbortController(), post = body !== undefined;
  const timer = setTimeout(() => ctl.abort(), timeout ?? (post ? POST_TIMEOUT_MS : GET_TIMEOUT_MS));
  let res, text;
  try {
    res = await fetch(path, { method, headers: reqHeaders(post), body: post ? JSON.stringify(body) : undefined,
      signal: ctl.signal, cache: "no-store" });
    text = await res.text();
  } catch (e) {
    const aborted = e && e.name === "AbortError";
    throw qsErr("NETWORK", aborted ? (post ? "请求超时：结果未知，请刷新状态核对" : "请求超时，本地桥未响应")
      : "无法连接本地桥（127.0.0.1）");
  } finally { clearTimeout(timer); }
  const data = parseJson(text);
  if (!res.ok) throw errFrom(res.status, data, text);
  if (!data || typeof data !== "object") throw qsErr("BAD_RESPONSE", "本地桥返回的不是 JSON 对象：" + String(text).slice(0, 120));
  return data;
}
/* 仅在没有注入 token 时探测本地桥，探测不到则默认使用 mock。 */
async function probe() {
  if (location.protocol === "file:") return null;
  const ctl = new AbortController(), timer = setTimeout(() => ctl.abort(), PROBE_MS);
  try {
    const res = await fetch(statusPath(), { headers: reqHeaders(false), signal: ctl.signal, cache: "no-store" });
    const text = await res.text(), data = parseJson(text);
    if (!data || typeof data !== "object") return null;
    if (res.ok) return looksStatus(data) ? { kind: "ok", data } : null;
    if (data.code || data.error || data.reason) return { kind: "err", err: errFrom(res.status, data, text) };
    return null;
  } catch (_) { return null; } finally { clearTimeout(timer); }
}
function applyStatus(s) {
  const sig = JSON.stringify(s);
  if (sig === live.sig) return false;
  live.sig = sig; live.status = s;
  const p = livePhase(s);
  if (p !== state.phase) { clearSendTransient(); state.phase = p; }
  return true;
}
function refreshStatus(opts = {}) {
  if (refreshing) return refreshing;
  const gen = liveGen;
  refreshing = (async () => {
    let changed = false;
    try {
      const s = await api("GET", statusPath(), undefined, opts.timeout);
      if (gen !== liveGen) return;
      if (!looksStatus(s)) throw qsErr("BAD_RESPONSE", "status 返回结构无法识别");
      if (s.deployed) {
        try { s.recovery = await api("GET", "/recovery" + statusPath()); }
        catch (error) { s.recoveryError = error.reason || "恢复状态暂不可用"; }
        if (gen !== liveGen) return;
      }
      changed = applyStatus(s) || live.missing || !!live.loadError;
      live.missing = false; live.loadError = null; live.connLost = false; live.connReason = ""; bridgeSeen = true;
    } catch (e) {
      if (gen !== liveGen) return;
      if (e.code === "PROFILE_NOT_FOUND") {
        changed = !live.missing || !!live.status;
        live.missing = true; live.status = null; live.sig = ""; live.connLost = false; live.loadError = null;
      } else {
        live.connLost = true; live.connReason = `${e.reason}（${e.code}）`;
        if (!live.status) { changed = true; live.missing = false; live.loadError = e; }
      }
    } finally { refreshing = null; }
    if (gen === liveGen && isLive()) {
      if (changed || opts.force) render({ keep: !!opts.keep }); else renderEnv();
    }
  })();
  return refreshing;
}
function startPoll() {
  stopPoll();
  pollTimer = setInterval(() => { if (isLive() && !live.busy) refreshStatus({ keep: true }); }, POLL_MS);
}
function stopPoll() { if (pollTimer) clearInterval(pollTimer); pollTimer = null; }
function activityLine(cn, res, r) {
  const parts = [`${new Date().toLocaleTimeString("zh-CN", { hour12: false })} ${cn}`];
  const tx = r.txHash || r.transactionHash;
  if (tx) parts.push(`tx ${short(tx)}`);
  if (big(r.actualGasUsed) !== null) parts.push(`actualGasUsed ${fmtInt(big(r.actualGasUsed))}`);
  if (big(r.blockNumber) !== null) parts.push(`区块 #${big(r.blockNumber)}`);
  if (res.before && res.after && res.before.mode && res.after.mode) parts.push(`${res.before.mode} → ${res.after.mode}`);
  if (!tx && res.account) parts.push(`账户 ${short(res.account)}`);
  return parts.join(" · ");
}
/* 写操作：全局 busy 锁 + 暂停轮询 → 成功记活动/刷新 status；失败显示 reason+code，状态保持操作前 */
async function runOp({ op, path, body, cn, after }) {
  if (!isLive() || live.busy) return;
  const gen = liveGen;
  live.busy = op; live.error = null; stopPoll(); render();
  try {
    const res = await api("POST", path, Object.assign({ profile: PROFILE }, body || {}));
    const r = res.receipt && typeof res.receipt === "object" ? res.receipt : res;
    if (r.success === false || r.success === "false")
      throw qsErr("EXECUTION_REVERTED", `UserOperation 已打包但执行失败（success=false${r.txHash ? "，tx " + short(r.txHash) : ""}）`);
    if (gen !== liveGen) return;
    if (res.txHashes?.length) r.txHash = res.txHashes.at(-1);
    const localOnly = op === "simulate-lost" || op === "time-warp";
    if (!localOnly) live.activity.unshift(activityLine(cn, res, r));
    if (after) after(res, r);
    toast(localOnly ? `${cn}：本地演示已更新` : `${cn}：成功上链`);
  } catch (e) {
    if (gen !== liveGen) return;
    live.error = { opKey: op, op: cn, code: e.code || "ERROR", reason: e.reason || e.message || String(e) };
    toast(live.error.code === "PQ_GUARDIANS_NOT_READY"
      ? "需 3 个 ML-DSA Guardian 就绪才能迁入 PQ：请先到 Guardian 页添加" : `${cn} 失败（${live.error.code}）`);
  } finally {
    if (gen === liveGen) {
      live.busy = null;
      if (refreshing) await refreshing;
      await refreshStatus({ force: true });
      startPoll();
    }
  }
}

/* ---------- 左栏：钥匙圈 ---------- */
function keyCard(id, opts = {}) {
  const k = KEYS[id];
  const fp = keyFp(id);
  const cls = ["key-card", id, opts.registered ? "registered" : "",
    state.signing === id ? "signing" : "", state.signed.includes(id) ? "signed" : ""].join(" ");
  const tag = isLive() && live.status?.recovery?.simulatedLost
    ? '<span class="tag wait">签名已暂停</span>' : opts.registered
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
  applyLock();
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
function renderGuardiansStripLive() {
  const { gs, n, ml, ready } = guardianInfo();
  $("#guardianCount").textContent = `${n}/${GUARDIAN_SLOTS} 槽已配置 · 链上固定 3 槽`;
  $("#guardianStrip").innerHTML = gs.map((g) => g.configured
    ? `<span class="g-avatar" style="background:${GUARDIAN_COLORS[g.index]}" title="槽位 #${g.index} · ${esc(g.alg)}">${g.ml ? "M" : "E"}</span>`
    : `<button type="button" class="g-slot" data-act="goto-guardian" aria-label="槽位 #${g.index} 空位，去添加 Guardian">＋</button>`).join("");
  const warn = $("#guardianWarn");
  warn.hidden = ready || state.phase === "pq";
  warn.textContent = `⚠️ ML-DSA Guardian ${ml}/${GUARDIAN_SLOTS}：3 个 ML-DSA Guardian 全部就绪后才能卸下 ECDSA 迁入 PQ。`;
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

/* ---------- 右栏：检查器（mock） ---------- */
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
      <p><small>${gasRefText()}</small></p></details>
    ${state.activity.length ? `<h3>活动记录（模拟）</h3><ul class="activity">${state.activity.map((a) =>
      `<li>${esc(a)}</li>`).join("")}</ul>` : "<p><small>暂无活动记录。发送一笔模拟交易后会显示在这里。</small></p>"}`;
}
function gasRefText() {
  return `T5 proposal gas（打包预估上限）：send-legacy ${fmtGas(GAS_T5.sendLegacy)} · send-hybrid ${fmtGas(GAS_T5.sendHybrid)} ·
      send-pq ${fmtGas(GAS_T5.sendPq)} · register ${fmtGas(GAS_T5.register)}；
      guardian/rotate receipt gasUsed 最高 ${fmtGas(GAS_T5.guardianRotateMax)}。${GAS_NOTE}。`;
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

/* ---------- 右栏：检查器（live） ---------- */
function panelAccountLive() {
  const s = live.status, gi = guardianInfo();
  const bal = fmtWei(s.ethBalance), dep = fmtWei(s.deposit);
  return `<h2>账户状态</h2>
    <p class="who">${whoLine(state.phase)}</p>
    <dl class="kv">
      <dt>余额</dt><dd id="panelBalance">${bal !== null ? bal + " ETH" : "—"}</dd>
      <dt>地址</dt><dd><span class="mono">${val(s.account)}</span>
        ${s.account ? '<button class="btn btn-ghost btn-sm" data-act="copy">复制</button>' : ""}</dd>
      <dt>模式 Mode</dt><dd>${modeLabel(state.phase)} <small class="mono">（链上 ${esc(chainMode(s))}）</small></dd>
      <dt>签名钥匙</dt><dd>${signingKeys(state.phase).map((id) => KEYS[id].en).join(" + ")}</dd>
      <dt>部署</dt><dd>${s.deployed === false ? "未部署" : s.deployed === true ? "已部署" : "—"}</dd>
      <dt>Guardian</dt><dd id="panelGuardian">${gi.n}/${GUARDIAN_SLOTS} 槽已配置（ML-DSA ${gi.ml}）· ${gi.ready
        ? "pqGuardiansReady：可迁入 PQ" : "pqGuardiansReady 未就绪：暂不能迁入 PQ"}</dd>
      <dt>policyEpoch</dt><dd>${num(s.policyEpoch)} · keyVersion ${num(s.keyVersion)} · guardianSetVersion ${num(s.guardianSetVersion)}</dd>
    </dl>
    <details><summary>高级：链上参数（ERC-4337）</summary><dl class="kv">
      <dt>EntryPoint</dt><dd class="mono">${val(s.entryPoint)}</dd>
      <dt>chainId</dt><dd>${num(s.chainId)}</dd>
      <dt>blockNumber</dt><dd>${num(s.blockNumber)}</dd>
      <dt>nonce</dt><dd>${num(s.nonce)}</dd>
      <dt>deposit</dt><dd>${dep !== null ? dep + " ETH" : "—"}</dd>
      <dt>ecdsaSigner</dt><dd class="mono">${val(s.ecdsaSigner)}</dd>
      <dt>keyId</dt><dd class="mono">${val(s.keyId)}</dd>
      <dt>pkHash</dt><dd class="mono">${val(s.pkHash)}</dd>
      <dt>profile</dt><dd>${val(s.profile || PROFILE)} · storageMode ${val(s.storageMode)}</dd></dl></details>
    <details><summary>gas 参考（${GAS_NOTE}）</summary>
      <p><small>${gasRefText()} 实际消耗以每笔 receipt 的 actualGasUsed 为准。</small></p></details>
    ${live.activity.length ? `<h3>活动记录（链上）</h3><ul class="activity">${live.activity.map((a) =>
      `<li>${esc(a)}</li>`).join("")}</ul>` : "<p><small>暂无活动记录。操作成功上链后会显示在这里。</small></p>"}`;
}
function sendErrHtml() {
  const e = live.error && live.error.opKey === "send" ? live.error : null;
  return `<p id="sendError" class="warn" role="alert"${e ? "" : " hidden"}>${e ? `发送失败：${esc(e.reason)}（${esc(e.code)}）` : ""}</p>`;
}
function panelSendLive() {
  const s = live.status, bal = fmtWei(s.ethBalance);
  const signers = signingKeys(state.phase).map((id) => KEYS[id].en).join(" + ");
  const gas = sendGas(state.phase);
  const gasRef = `<strong id="gasEstimate">${fmtGas(gas)}</strong> gas 参考值
    <small>（${GAS_NOTE}；${gas.label} proposal gas 打包预估上限）· 实际以 receipt actualGasUsed 为准</small>`;
  if (state.sendStep === "confirm" && state.sendDraft) {
    const d = state.sendDraft;
    return `<h2 id="sendConfirmTitle" tabindex="-1">确认发送</h2>
    <p>请核对以下内容。确认后将按账户策略在本地签名并真实上链（chainId ${num(s.chainId)}）。</p>
    <dl class="kv" id="sendConfirmStep">
      <dt>收款地址</dt><dd class="mono" id="confirmTo">${esc(d.to)}</dd>
      <dt>金额</dt><dd id="confirmAmt">${esc(d.amtStr)} ETH <small class="mono">（${esc(d.wei)} wei）</small></dd>
      <dt>预估 gas</dt><dd id="confirmGas">${gasRef}</dd>
      <dt>当前余额</dt><dd id="confirmTotal">${bal !== null ? bal + " ETH" : "—"}</dd>
      <dt>参与签名钥匙</dt><dd id="confirmSigners">${d.signerIds.map((id) => KEYS[id].en).join(" + ")}</dd>
    </dl>
    ${sendErrHtml()}
    <p id="sendStatus" class="ok"${live.busy === "send" ? "" : " hidden"}>正在上链：send…（本地签名并等待 receipt）</p>
    <div class="row">
      <button class="btn btn-ghost" type="button" id="sendBack">返回修改</button>
      <button class="btn btn-sun" type="button" id="sendConfirmBtn">确认签名并发送</button>
    </div>`;
  }
  const d = state.sendDraft, r = state.sendResult;
  return `<h2>发送</h2>
    <p>签名方式：<strong>${signers}</strong>（${whoLine(state.phase)}）</p>
    <p>当前余额：<strong id="sendBalance">${bal !== null ? bal + " ETH" : "—"}</strong>（链上实时，约每 5 秒同步）</p>
    <form id="sendForm" novalidate>
      <label class="field">收款地址 <small>（0x + 40 位十六进制）</small>
        <input id="sendTo" class="mono" placeholder="0x…" autocomplete="off" spellcheck="false"
          value="${esc(d ? d.to : "0x9B1C44D208F73A6E5C0D1E2F30415263748596A7")}" required></label>
      <label class="field">金额（ETH）
        <input id="sendAmt" inputmode="decimal" autocomplete="off" value="${esc(d ? d.amtStr : "0.05")}" required></label>
      <p>预估 gas：${gasRef}</p>
      ${sendErrHtml()}
      <button class="btn btn-sun" type="submit" id="sendBtn">下一步：确认发送</button>
    </form>
    <div id="sendResult">${r && typeof r === "object" ? `<div class="success-box"><strong>✅ 已上链 · 发送成功</strong>
      <p>向 <span class="mono">${esc(r.to)}</span> 发送 ${esc(r.amt)} ETH · 由 ${r.signers.map((id) => KEYS[id].en).join(" + ")} 签名</p>
      <p>txHash：<span class="mono">${val(r.tx)}</span></p>
      <p>actualGasUsed：${big(r.gas) !== null ? fmtInt(big(r.gas)) : "—"} · 区块 ${big(r.block) !== null ? "#" + big(r.block) : "—"}</p></div>` : ""}</div>`;
}
function panelGuardianLive() {
  const { gs, ml, ready, free } = guardianInfo();
  return `<h2>Guardian 守护人</h2>
    <p id="guardianSentence" class="${ready ? "ok" : "warn"}">${ready
      ? "pqGuardiansReady：3 个 ML-DSA Guardian 已就绪，可以卸下 ECDSA 迁入 PQ。"
      : `pqGuardiansReady 未就绪（ML-DSA ${ml}/${GUARDIAN_SLOTS}）：链上要求 3 个槽位全部配置为 ML-DSA Guardian，才能卸下 ECDSA 迁入 PQ。`}</p>
    <ul class="g-list">${gs.map((g) => {
      const detail = g.ml ? g.pkHash : (g.addr || g.pkHash);
      return `<li>
      <span class="g-avatar" style="background:${g.configured ? GUARDIAN_COLORS[g.index] : "#C9CED8"}">${g.configured ? (g.ml ? "M" : "E") : g.index + 1}</span>
      <div><strong>槽位 #${g.index} · ${g.configured ? esc(g.alg) : "空位"}</strong><br>
        <small class="mono">${g.configured ? (detail ? (g.ml ? "pkHash " : "地址 ") + esc(short(detail)) : "—") : "UNCONFIGURED"}</small></div>
      <span style="margin-left:auto">${g.configured ? "" : `<button class="btn btn-sm" type="button" data-act="add-guardian-live"${
        g.index === free ? "" : ' data-off="1" disabled title="按槽位顺序配置"'}>添加 ML-DSA Guardian</button>`}</span></li>`;
    }).join("")}</ul>
    <p><small>链上固定 3 个槽位：不支持移除，门限不可在此设置（由合约固定）。添加时 index 取第一个空槽位，algorithm 固定 ml-dsa-44。Guardian 私钥由临时签名服务生成和保管，不进浏览器。</small></p>`;
}
function liveEmptyHtml(where) {
  const err = live.error;
  const undeployed = live.status?.deployed === false;
  if (live.missing || undeployed) {
    const label = undeployed ? "尝试重新部署账户" : "创建演示账户";
    if (where !== "panel") return `<button type="button" class="next-slot" data-act="create-account">＋ ${label}
      <small>POST /account/create：部署 ERC-4337 智能账户（storage mode B）</small></button>`;
    return `<h2>${label}</h2>
      <p>${undeployed
        ? `本地已保存 profile「${esc(PROFILE)}」，但账户尚未部署到当前链。演示重启后，本地链和临时签名服务都会重置。若创建时提示 PROFILE_MISMATCH 或 MLDSA_MISMATCH，请用未使用过的名称重新打开页面，例如 <code>?profile=demo-2</code>。`
        : `本地还没有 profile「${esc(PROFILE)}」。点击下方按钮创建并部署 ERC-4337 智能账户（storage mode B）。`}</p>
      <p>${KEY_NOTICE}私钥不会进入浏览器。</p>
      ${err ? `<p class="warn" role="alert">创建失败：${esc(err.reason)}（${esc(err.code)}）</p>` : ""}
      <button type="button" class="btn btn-sun" data-act="create-account">${live.busy ? "正在创建并部署…" : label}</button>`;
  }
  const head = where === "panel" ? "<h2>账户状态</h2>" : "";
  if (live.loadError) return `${head}<p class="warn" role="alert">无法读取链上状态：${esc(live.loadError.reason)}（${esc(live.loadError.code)}）</p>
    <button type="button" class="btn btn-ghost btn-sm" data-act="refresh">重试</button>`;
  return `${head}<p>${live.connLost ? "无法连接本地桥，正在重试…" : "正在连接本地桥，读取链上状态…"}</p>`;
}

/* ---------- 渲染 ---------- */
function snapInputs() {
  const panel = $("#panel"), a = document.activeElement, vals = {};
  panel.querySelectorAll("input[id], select[id]").forEach((i) => { vals[i.id] = i.value; });
  let sel = null;
  try { sel = a && a.id ? [a.selectionStart, a.selectionEnd] : null; } catch (_) { sel = null; }
  return { vals, focus: a && a.id && panel.contains(a) ? a.id : null, sel };
}
function restoreInputs(s) {
  for (const id of Object.keys(s.vals)) {
    const i = document.getElementById(id); if (i && $("#panel").contains(i)) i.value = s.vals[id];
  }
  const f = s.focus && document.getElementById(s.focus);
  if (f) { f.focus(); try { if (s.sel && s.sel[0] != null) f.setSelectionRange(s.sel[0], s.sel[1]); } catch (_) { /* number 输入不支持选区 */ } }
}
function panelRecovery() {
  const s = live.status;
  const r = s?.recovery;
  if (!isLive() || !hasLiveAccount() || !r) {
    const hint = !isLive() ? "仅在真实本地链（live）开放，mock 不展示恢复数据。"
      : s?.recoveryError || "请先创建账户并配置 3 位 ML-DSA-44 守护人。";
    return `<h2>账户恢复</h2><p class="placeholder-card">${esc(hint)}</p>`;
  }
  const { phase, simulatedLost, recoveryState: queue } = r;
  const done = phase === "finalized", queued = phase === "queued", ready = phase === "ready";
  const labels = { idle: "尚未发起", collecting: "收集批准中", queued: "等待时间锁", ready: "可以完成恢复",
    expired: "请求已过期", finalized: "恢复完成" };
  const remaining = Math.max(0, queue.executeAfter - r.now);
  const clock = [Math.floor(remaining / 3600), Math.floor(remaining / 60) % 60, remaining % 60]
    .map(v => String(v).padStart(2, "0")).join(":");
  const button = (act, text, off = false, style = "btn-ghost") =>
    `<button type="button" class="btn ${style}" data-act="recover-${act}" data-off="${off ? 1 : 0}">${text}</button>`;
  const unlock = new Date(queue.executeAfter * 1000).toISOString();
  const pending = queued || ready || phase === "expired";
  const mode = chainMode(r);
  const label = { LEGACY: "Legacy", HYBRID: "Hybrid", POST_QUANTUM: "PQ" }[mode];
  const slotName = { 1: "ECDSA", 2: "ML-DSA" };
  const target = r.targetSlot ?? (mode === "LEGACY" ? 1 : mode === "POST_QUANTUM" ? 2 : null);
  const replacement = r.replacementAddress || r.replacementPkHash;
  const choice = mode === "HYBRID" && !pending && !target;
  const progress = [0, 1, 2].map(i => `<span class="${i < r.approvals ? "approved" : ""}">守护人 #${i}
    ${i < r.approvals ? "✓ 已批准" : "· 未参与"}</span>`).join("");
  return `<section class="recovery" data-recovery-phase="${esc(phase)}">
    <div class="row"><h2>${label} 账户恢复</h2><span class="tag ${done || ready ? "on" : "wait"}">${esc(labels[phase])}</span></div>
    <div class="recovery-card ${done ? "complete" : ""}">
      ${done ? `<strong class="active-key">新 ${slotName[r.finalizedSlot]} 钥匙已启用</strong><p>链上已确认替换，现可使用新钥匙发送。</p>`
        : queued ? `<small>距离解锁 · 按最新区块时间计算</small><time datetime="${unlock}">${clock}</time>
          <p>可执行时间　${unlock.slice(0, 19).replace("T", " ")} UTC</p>`
        : `<strong>${ready ? "时间锁已解除，请确认新钥匙" : phase === "expired" ? "清理过期请求后可重新发起" :
          simulatedLost ? "旧主钥匙已停用" : "通过守护人替换主钥匙"}</strong>`}
      ${mode !== "POST_QUANTUM" ? `<div class="recovery-key">当前 ECDSA 地址 <code title="${esc(r.ecdsaSigner)}">${esc(short(r.ecdsaSigner))}</code></div>` : ""}
      ${mode !== "LEGACY" ? `<div class="recovery-key">当前 ML-DSA 公钥哈希 <code title="${esc(r.pkHash)}">${esc(short(r.pkHash))}</code></div>` : ""}
      ${replacement ? `<div class="recovery-key">新 ${slotName[target]} ${target === 1 ? "地址" : "公钥哈希"} <code title="${esc(replacement)}">${esc(short(replacement))}</code></div>` : ""}
    </div>
    ${choice ? `<label class="field">选择要替换的钥匙
      <select id="recoverySlot"><option value="">请选择一把钥匙</option>
        <option value="1">替换 ECDSA 钥匙</option><option value="2">替换 ML-DSA 钥匙</option>
      </select></label>` : target && !done ? `<p>恢复目标 · ${slotName[target]} 钥匙</p>` : ""}
    <h3>守护人批准　${num(r.approvals)} / 3 <small>须 2 人同意</small></h3>
    <div class="votes">${pending && !replacement ? "外部请求已达到批准门限，本地没有对应的替换钥匙。" : progress}</div>
    <p><small>恢复 nonce ${num(queue.recoveryNonce)}　策略版本 ${num(r.policyEpoch)}　钥匙版本 ${num(r.keyVersion)}</small></p>
    ${simulatedLost ? '<p class="warn">模拟丢失中，发送和管理已暂停。</p>' : ""}
    ${!r.guardiansRecorded ? '<p class="warn">未记录匹配的守护人，请在同一签名会话中通过演示配置 3 位守护人。</p>' : ""}
    <div class="row">
      ${pending ? `${queued ? button("time-warp", "快进本地链时间", false, "btn-sun") : ""}
        ${phase === "expired" ? button("expire", "清理过期请求", !replacement, "")
          : button("finalize", "完成恢复", !ready || !replacement, "")}
        ${button("cancel", "守护人取消", !replacement || !r.guardiansRecorded)}`
        : `${done ? '<button type="button" class="btn btn-sun" data-tab="send">用新钥匙发送</button>' : ""}
          ${button("simulate-lost", "模拟丢失主钥匙", simulatedLost || !r.guardiansRecorded)}
          ${button("start", phase === "collecting" ? "继续收集批准" : "发起恢复", !r.guardiansRecorded, done ? "btn-ghost" : "")}`}
    </div>
    <div class="recovery-note">真实默认等待期为 48 小时。快进仅改变本地 Anvil 链时间，影响该链全部账户。
      模拟丢失只让本地桥拒绝旧主钥匙签名，私钥并未擦除。<br>
      所有模式都需要 3 位 ML-DSA-44 守护人。演示中，临时签名服务保管全部 ML-DSA 钥匙，ECDSA 钥匙保存在本地密钥库。实际使用时，守护人应独立签名。
      有效安全强度 = min(主钥匙策略, Guardian 门限方案)。</div>
  </section>`;
}

function renderPanel(keep) {
  document.querySelectorAll(".tabs button").forEach((b) =>
    b.classList.toggle("active", b.dataset.tab === state.tab));
  const saved = keep ? snapInputs() : null;
  let html;
  if (state.tab === "recovery") html = panelRecovery();
  else if (isLive()) html = !hasLiveAccount() ? liveEmptyHtml("panel")
    : state.tab === "send" ? panelSendLive() : state.tab === "guardian" ? panelGuardianLive() : panelAccountLive();
  else html = state.tab === "send" ? panelSend() : state.tab === "guardian" ? panelGuardian() : panelAccount();
  $("#panel").innerHTML = html;
  if (saved) restoreInputs(saved);
  bindPanel(); applyLock();
}
function renderOpBar() {
  const bar = $("#opBar");
  if (!isLive()) { bar.hidden = true; bar.innerHTML = ""; return; }
  if (live.busy) {
    bar.hidden = false; bar.className = "op-bar busy";
    if (["simulate-lost", "time-warp"].includes(live.busy)) {
      bar.textContent = "正在更新本地演示…";
      return;
    }
    bar.innerHTML = `<span>⏳ 正在上链：${esc(live.busy)}…（本地签名并等待 receipt，请勿关闭页面）</span>`;
  } else if (live.error) {
    const e = live.error;
    bar.hidden = false; bar.className = "op-bar error";
    bar.innerHTML = `<span role="alert">❌ ${esc(e.op)} 失败：${esc(e.reason)} <code class="mono">${esc(e.code)}</code></span>
      ${e.code === "PQ_GUARDIANS_NOT_READY" ? '<button type="button" class="btn btn-sm" data-act="goto-guardian">去 Guardian 页添加</button>' : ""}
      <button type="button" class="btn btn-ghost btn-sm" data-act="dismiss-error">知道了</button>`;
  } else { bar.hidden = true; bar.innerHTML = ""; }
}
function renderEnv() {
  const L = isLive();
  document.body.classList.toggle("is-live", L); document.body.classList.toggle("is-mock", !L);
  const pill = $("#envPill");
  pill.className = "env-pill " + (L ? "live" : "mock");
  pill.textContent = L ? "真实本地链 · 127.0.0.1" : "mock 演示";
  $("#brandSub").textContent = L ? "我的钥匙圈 · 真实本地链（live）" : "我的钥匙圈 · 演示层（mock）";
  $("#footNote").textContent = L ? FOOT_LIVE : FOOT_MOCK;
  document.querySelectorAll(".mock-only").forEach((e) => { e.hidden = L; });
  document.querySelectorAll(".live-only").forEach((e) => { if (e.id !== "connFlag") e.hidden = !L; });
  const cf = $("#connFlag"); cf.hidden = !(L && live.connLost); cf.title = live.connReason || "";
  const ms = $("#modeSwitch"); ms.hidden = !(L || bridgeSeen);
  ms.textContent = L ? "切到 mock 演示" : "切到真实本地链";
  renderOpBar();
}
/* 统一锁：mock 发送中只锁演示条/页签（基线行为）；live 写操作中锁定全部操作按钮 */
function applyLock() {
  const liveBusy = isLive() && !!live.busy;
  document.querySelectorAll("[data-demo], [data-tab]").forEach((b) => { b.disabled = sending || liveBusy; });
  if (!isLive()) {
    $("#topSend").disabled = false; $("#modeSwitch").disabled = sending; $("#refreshBtn").disabled = false;
    return;
  }
  document.querySelectorAll("#keyring button, #guardianStrip button, #panel button, #panel input, #panel select, #topSend, #refreshBtn, #modeSwitch, #opBar button")
    .forEach((b) => {
      const blocked = live.status?.recovery?.simulatedLost && b.matches("#topSend, #sendBtn, #sendConfirmBtn, [data-act='rotate-mldsa'], [data-act='add-guardian-live']");
      b.disabled = liveBusy || b.dataset.off === "1" || !!blocked;
    });
}
function renderLiveEmpty() {
  const undeployed = live.status?.deployed === false;
  for (const el of [$("#modeBadge"), $("#acctMode")]) { el.textContent = undeployed ? "未部署" : live.missing ? "未创建" : "—"; el.className = "badge"; }
  $("#topBalance").textContent = "—"; $("#acctBalance").textContent = "—"; $("#acctAddrShort").textContent = "";
  $("#whoLine").textContent = undeployed ? `profile「${PROFILE}」的账户尚未部署到当前链。`
    : live.missing ? `本地链上还没有 profile「${PROFILE}」的账户。` : "尚未读取到链上状态。";
  $("#keyring").innerHTML = liveEmptyHtml("keyring");
  $("#guardianStrip").innerHTML = ""; $("#guardianCount").textContent = "";
  $("#guardianWarn").hidden = true; $("#modePath").innerHTML = "";
  renderPanel();
}
function render(opts = {}) {
  renderEnv();
  $("#topName").textContent = isLive() ? `${ACCOUNT.name} · ${PROFILE}` : ACCOUNT.name;
  $("#acctName").textContent = ACCOUNT.name;
  if (isLive() && !hasLiveAccount()) { renderLiveEmpty(); applyLock(); return; }
  const p = state.phase;
  for (const el of [$("#modeBadge"), $("#acctMode")]) {
    el.textContent = modeLabel(p); el.className = "badge " + p;
  }
  if (isLive()) {
    const s = live.status, bal = fmtWei(s.ethBalance), addr = String(s.account || "");
    $("#topBalance").textContent = bal !== null ? bal + " ETH" : "—";
    $("#acctBalance").textContent = bal !== null ? bal : "—";
    $("#acctAddrShort").textContent = addr ? addr.slice(0, 10) + "…" + addr.slice(-4) : "";
  } else {
    $("#topBalance").textContent = fmtEth(state.balanceEth) + " ETH";
    $("#acctBalance").textContent = fmtEth(state.balanceEth);
    $("#acctAddrShort").textContent = ACCOUNT.address.slice(0, 14) + "…";
  }
  $("#whoLine").textContent = isLive() && live.status?.recovery?.simulatedLost
    ? "模拟丢失主钥匙 · 请前往账户恢复" : whoLine(p);
  document.querySelectorAll("[data-demo]").forEach((b) =>
    b.classList.toggle("active", b.dataset.demo === p));
  renderKeyring();
  if (isLive()) renderGuardiansStripLive(); else renderGuardiansStrip();
  renderModePath(); renderPanel(opts.keep);
  applyLock();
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
  $("#confirmOk").textContent = isLive() ? "确认执行（将上链）" : "确认执行（mock）";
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

/* ---------- 动作（mock） ---------- */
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
  if (isLive()) { bindPanelLive(); return; }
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
  $("#modeSwitch").disabled = locked;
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

/* ---------- 动作（live：只发意图，不碰私钥） ---------- */
function validateSendLive(to, amtStr) {
  if (!ADDRESS_RE.test(to))
    return { error: "收款地址不合法：须为 0x + 40 位十六进制（共 42 个字符），请检查后重试。" };
  const wei = ethToWei(amtStr);
  if (wei === null) return { error: "金额格式不正确：请输入十进制数字（如 0.05），最多 18 位小数。" };
  if (!(B(wei) > B(0))) return { error: "金额须大于 0。" };
  const bal = big(live.status && live.status.ethBalance);
  if (bal !== null && B(wei) > bal)
    return { error: `余额不足：金额 ${amtStr} ETH 超过当前链上余额 ${fmtWei(bal)} ETH，已拦截。` };
  return { wei };
}
function bindPanelLive() {
  const sf = $("#sendForm");
  if (sf) sf.onsubmit = (e) => {
    e.preventDefault();
    if (live.busy) return;
    const to = $("#sendTo").value.trim(), amtStr = $("#sendAmt").value.trim();
    const v = validateSendLive(to, amtStr);
    $("#sendTo").setAttribute("aria-invalid", String(!ADDRESS_RE.test(to)));
    if (v.error) { showSendError(v.error); return; }
    if (live.error && live.error.opKey === "send") { live.error = null; renderOpBar(); }
    state.sendResult = null; state.signed = [];
    state.sendDraft = { to, amtStr, wei: v.wei, signerIds: signingKeys(state.phase) };
    state.sendStep = "confirm";
    renderKeyring(); renderPanel();
    const title = $("#sendConfirmTitle"); if (title) title.focus();
  };
  const back = $("#sendBack");
  if (back) back.onclick = () => {
    if (live.busy) return;
    state.sendStep = "form"; renderPanel();
    const btn = $("#sendBtn"); if (btn) btn.focus();
  };
  const confirmBtn = $("#sendConfirmBtn");
  if (confirmBtn) confirmBtn.onclick = () => { doSendLive(); };
}
function doSendLive() {
  const d = state.sendDraft;
  if (live.busy || !d || state.sendStep !== "confirm") return;
  const v = validateSendLive(d.to, d.amtStr); // 确认时再校验（余额可能已被轮询更新）
  if (v.error) { showSendError(v.error); return; }
  const signerIds = d.signerIds.slice();
  runOp({ op: "send", path: "/send", body: { to: d.to, valueWei: v.wei }, cn: `发送 ${d.amtStr} ETH → ${short(d.to)}`,
    after: (res, r) => {
      state.sendResult = { to: d.to, amt: d.amtStr, tx: r.txHash || r.transactionHash, gas: r.actualGasUsed,
        block: r.blockNumber, signers: signerIds };
      state.sendStep = "form"; state.sendDraft = null; state.signed = signerIds;
    } });
}
function liveAct(act, el) {
  const s = live.status || {};
  if (act.startsWith("recover-") && s.recovery) {
    const op = act.slice(8);
    const labels = { "simulate-lost": "模拟丢失主钥匙", start: "发起恢复", "time-warp": "快进本地链时间",
      finalize: "启用新钥匙", cancel: "取消恢复", expire: "清理过期请求" };
    const body = op === "time-warp" ? { seconds: s.recovery.recoveryState.executeAfter - s.recovery.now + 1 } : {};
    if (op === "start" && chainMode(s.recovery) === "HYBRID") {
      const slot = s.recovery.targetSlot ?? Number($("#recoverySlot")?.value);
      if (slot !== 1 && slot !== 2) {
        $("#recoverySlot")?.focus();
        alert("请选择要替换的 ECDSA 或 ML-DSA 钥匙。");
        return true;
      }
      body.slot = slot;
    }
    const replacement = s.recovery.replacementAddress || s.recovery.replacementPkHash;
    if (op === "finalize" && !confirm(`确认启用新钥匙 ${short(replacement)}？旧钥匙将失效。`)) return true;
    runOp({ op, path: "/recovery/" + op, cn: labels[op], body });
    return true;
  }
  if (act === "create-account") {
    runOp({ op: "account/create", path: "/account/create", body: { mode: "B", deploy: true }, cn: "创建演示账户",
      after: (res) => { if (looksStatus(res)) { live.missing = false; applyStatus(res); } } });
  } else if (act === "refresh") {
    refreshStatus({ force: true, keep: true });
  } else if (act === "dismiss-error") {
    live.error = null; render({ keep: true });
  } else if (act === "register") {
    runOp({ op: "register", path: "/register", cn: "挂上抗量子钥匙（register）" });
  } else if (act === "enable-hybrid") {
    runOp({ op: "migrate", path: "/migrate", body: { expectedMode: "LEGACY" }, cn: "启用双签（migrate → Hybrid）" });
  } else if (act === "remove-ecdsa") {
    const ready = guardianInfo().ready;
    openConfirm({
      title: "⚠️ 卸下 ECDSA 钥匙？",
      body: "此操作将真实上链。进入 PQ 模式后，只有 ML-DSA 能签名，ECDSA 将无法再操作这个账户。" + KEY_NOTICE
        + (ready ? "" : "注意：3 个 ML-DSA Guardian 尚未全部就绪，链上将拒绝（PQ_GUARDIANS_NOT_READY），请先到 Guardian 页添加。"),
      fromPhase: "hybrid", toPhase: "pq", fp: keyFp("ecdsa"), trigger: el,
      onOk: () => { runOp({ op: "migrate", path: "/migrate", body: { expectedMode: "HYBRID" }, cn: "卸下 ECDSA（migrate → PQ）" }); },
    });
  } else if (act === "rotate-mldsa") {
    openConfirm({
      title: "⚠️ 轮换 ML-DSA 钥匙？",
      body: "此操作将真实上链。轮换后旧 ML-DSA 钥匙失效，新 ML-DSA-44 钥匙接管签名。" + KEY_NOTICE,
      fromPhase: state.phase, toPhase: state.phase, fp: keyFp("mldsa"), trigger: el,
      onOk: () => { runOp({ op: "rotate", path: "/rotate", body: { algorithm: "ml-dsa-44" }, cn: "轮换 ML-DSA（rotate）" }); },
    });
  } else if (act === "add-guardian-live") {
    const idx = guardianInfo().free;
    if (idx < 0) { toast("3 个 Guardian 槽位均已配置（链上固定 3 槽）"); return true; }
    runOp({ op: "guardian", path: "/guardian", body: { index: idx, algorithm: "ml-dsa-44" },
      cn: `添加 ML-DSA Guardian（槽位 #${idx}）` });
  } else return false;
  void s;
  return true;
}

/* ---------- 事件 ---------- */
document.addEventListener("click", (e) => {
  const demo = e.target.closest("[data-demo]");
  const tabBtn = e.target.closest("[data-tab]");
  const el = e.target.closest("[data-act]");
  if (sending && (demo || tabBtn || el)) { toast("正在模拟发送，请稍候…"); return; }
  if (isLive() && live.busy && (demo || tabBtn || el)) { toast(`正在上链：${live.busy}…，请稍候`); return; }
  if (demo) {
    if (isLive()) return;
    const tab = state.tab; state = freshState(demo.dataset.demo); state.tab = tab; render(); return;
  }
  if (tabBtn) { switchTab(tabBtn.dataset.tab); return; }
  if (!el) return;
  const act = el.dataset.act;
  if (isLive() && liveAct(act, el)) return;
  if (act === "register") {
    clearSendTransient(); state.phase = "registered"; render();
    toast("ML-DSA 已挂上（register，mock）——尚未参与签名");
  } else if (act === "enable-hybrid") {
    clearSendTransient(); state.phase = "hybrid"; render();
    toast("已启用双签 Hybrid（mock）：ECDSA + ML-DSA 共同签名");
  } else if (act === "remove-ecdsa") {
    openConfirm({
      title: "⚠️ 卸下 ECDSA 钥匙？",
      body: "本次仅模拟进入 PQ 模式，不上链。卸下后只有 ML-DSA 能签名。在真实本地链演示中，" + KEY_NOTICE,
      fromPhase: "hybrid", toPhase: "pq", fp: KEYS.ecdsa.fp, trigger: el,
      onOk: () => { clearSendTransient(); state.phase = "pq"; render(); toast("已卸下 ECDSA，进入 PQ（mock）"); },
    });
  } else if (act === "rotate-mldsa") {
    openConfirm({
      title: "⚠️ 轮换 ML-DSA 钥匙？",
      body: "本次仅模拟用新钥匙替换旧钥匙，不生成真实密钥。在真实本地链演示中，" + KEY_NOTICE,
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
    const addr = isLive() ? String((live.status && live.status.account) || "") : ACCOUNT.address.replace(/\s/g, "");
    const done = () => toast("地址已复制");
    if (navigator.clipboard && addr) navigator.clipboard.writeText(addr).then(done, done);
    else done();
  }
});
$("#topSend").onclick = () => {
  if (sending || (isLive() && live.busy)) return;
  switchTab("send");
  document.querySelector(".inspector").scrollIntoView({ behavior: "smooth" });
};
$("#accountCard").onclick = () => { if (sending || (isLive() && live.busy)) return; switchTab("account"); };
$("#refreshBtn").onclick = async () => {
  if (!isLive() || live.busy) return;
  await refreshStatus({ force: true, keep: true });
  if (isLive() && !live.connLost && !live.loadError) toast("已同步链上状态");
};
$("#modeSwitch").onclick = () => {
  if (sending || (isLive() && live.busy)) return;
  if (isLive()) { enterMock(); setQuery("mock"); toast("已切到 mock 演示（不上链）"); }
  else { enterLive(null); setQuery("live"); toast("已切到真实本地链"); }
};

/* ---------- 模式切换与启动 ---------- */
function setQuery(mode) {
  try {
    const u = new URL(location.href);
    u.searchParams.delete("token");
    if (mode) {
      u.searchParams.delete("mock"); u.searchParams.delete("live"); u.searchParams.set(mode, "1");
    }
    history.replaceState(history.state, "", u.toString());
  } catch (_) { /* file:// 等环境忽略 */ }
}
function enterMock() {
  stopPoll(); liveGen++; env = "mock"; live.busy = null;
  if ($("#confirmOverlay").hidden === false) closeConfirm();
  const tab = state.tab; state = freshState("legacy"); state.tab = tab;
  render();
}
function enterLive(p, timeout) {
  stopPoll(); liveGen++; env = "live";
  if ($("#confirmOverlay").hidden === false) closeConfirm();
  const tab = state.tab; state = freshState("legacy"); state.tab = tab;
  Object.assign(live, { status: null, sig: "", missing: false, loadError: null, connLost: false, connReason: "", busy: null, error: null });
  if (p && p.kind === "ok") applyStatus(p.data);
  else if (p && p.kind === "err") { if (p.err.code === "PROFILE_NOT_FOUND") live.missing = true; else live.loadError = p.err; }
  render();
  if (!p) refreshStatus({ force: true, timeout });
  startPoll();
}
async function init() {
  if (Q.has("token")) { Q.delete("token"); setQuery(); }
  state = freshState("legacy");
  // 注入的 token 已表明页面来自本地桥。首次探测也走 live 的错误提示和重试流程。
  if (getToken()) {
    bridgeSeen = true;
    if (Q.get("mock") === "1") render();
    else enterLive(null, PROBE_MS);
    return;
  }
  render(); // 先渲染 mock：无桥/file:// 时立即可用，不白屏
  const p = await probe();
  if (p) bridgeSeen = true;
  if (Q.get("mock") === "1") { renderEnv(); applyLock(); return; }
  if (p || Q.get("live") === "1") enterLive(p);
  else { renderEnv(); applyLock(); }
}
init();
