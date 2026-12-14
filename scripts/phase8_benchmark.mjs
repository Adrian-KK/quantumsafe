// Windows Node 26. One isolated T5 chain per lane. See docs/benchmark.md.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, rename, rm, writeFile } from "node:fs/promises";
import { resolve, join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as wait } from "node:timers/promises";
import { stripVTControlCharacters } from "node:util";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { binarySha, profile } from "./phase7_e2e_stack.ts";
import { LoopbackRpcClient, RpcTransportError } from "../packages/sdk/bundler/index.ts";
import { signerBinary, startDaemon } from "../packages/sdk/signer/test-daemon.ts";
import { PQCSignerClient } from "../packages/sdk/signer/index.ts";
import { getUserOpHash, toRpcUserOperation } from "../packages/sdk/userop/index.ts";
import { bytes } from "../packages/sdk/userop/abi.ts";

const [kind, mode, roundText, ratioText, laneText] = process.argv.slice(2);
const round = Number(roundText), ratio = Number(ratioText), lane = Number(laneText);
const manual = kind==="mixed" || kind==="tuned";
assert((manual || ["control", "tier", "sweep"].includes(kind)) && ["A","B"].includes(mode));
assert(kind==="mixed" || kind==="tier" || ratio===0.5);
assert([0.5,0.55,0.6,0.75].includes(ratio) && Number.isInteger(lane) && Number.isInteger(round));
const name = [kind,mode,round,ratio].join("-");
const directory = resolve("docs/archive/phase8");
await mkdir(directory, { recursive: true });
const file = join(directory, name + ".json");
const root = process.cwd();
const cwd = await mkdtemp(resolve("target/phase8-"));
const ep = "0x0000000071727de22e5e9d8baf0edac6f37da032";
const target = Math.floor(16_777_216 * ratio), hardCap = 15_099_494;
const url = port => "http://127.0.0.1:" + (port + lane);
const bundler = new LoopbackRpcClient(url(3000), 150000);
const sha = async path => createHash("sha256").update(await readFile(path)).digest("hex");
const env = {
  node: process.version, chainId: 31337, hardfork: "Prague", blockGasLimit: 60000000,
  entryPoint: ep, entryPointVersion: "0.7", transactionCap: 16777216, hardCap, ratio, target,
  rundler: { version: "0.11.0", commit: "ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd", profile },
  signer: { name: "quantumsafe-mldsa", version: "0.1.0", binarySha256: await sha(signerBinary) },
  chainSpecSha256: await sha("bundler/rundler/chain-spec.local.toml"),
};
const records = [], proposals = [], failures = [];
const data = { kind, mode, round, started: new Date().toISOString(), environment: env, records, failures };
async function save() {
  const tmp = join(cwd, "result.json");
  await writeFile(tmp, JSON.stringify(data, null, 2) + "\n");
  await rename(tmp, file);
}
function errorInfo(e) {
  const sanitize = s => String(s).replace(/(?:0x)?[a-f0-9]{32,}/gi,"[redacted]").split("\n")[0].slice(0,180);
  return { code: e.decoded?.entryPointCode ?? e.code, message: sanitize(e.decoded?.originalMessage ?? e.message),
    where: e.stack?.match(/phase8_benchmark[\w.]*:\d+/)?.[0] };
}

// Same one-to-one proposal/selection rule as T5, extended to ordered lists.
async function stack(run) {
  const p = spawn("wsl.exe", ["-d","Ubuntu","-u","root","-e","python3","-B",
    "scripts/phase8_benchmark.py",String(lane),String(ratio),manual?"mixed":kind], { cwd: root, windowsHide: true });
  p.stdin.on("error",()=>{});
  const closed = once(p,"close"), ready = Promise.withResolvers();
  let pending, invalid = false;
  for (const input of [p.stdout,p.stderr]) {
    createInterface({ input }).on("line", raw => {
      const line = stripVTControlCharacters(raw).trim();
      if (line.startsWith("Experiment ")) Object.assign(env, JSON.parse(line.slice(11)));
      if (line.startsWith("Resolved RUNDLER_BIN_SHA256: ")) env.rundler.binarySha256 = line.split(" ").at(-1);
      if (line.startsWith("Local stack ready.")) ready.resolve();
      const m = /Bundle proposal after gas limit had (\d+) ops and (\d+) gas limit/.exec(line);
      if (m) {
        if (pending) invalid = true;
        pending = { count: +m[1], gas: +m[2], timestamp: line.split(/\s+/)[0] };
      }
      if (line.includes("Selected bundle for")) {
        const ops = [...line.matchAll(/\((0x[\da-f]{40}), (0x[\da-f]{64})\)/ig)]
          .map(([,sender,hash])=>({sender:sender.toLowerCase(), hash:hash.toLowerCase()}));
        if (!pending || !ops.length || pending.count < ops.length ||
            (!manual && pending.count!==ops.length)) invalid = true;
        else if (pending.count===ops.length) proposals.push({ ...pending, ops });
        else {
          // The gas-limit log precedes final selection. In manual mode it can
          // cover a larger set. Do not assign that gas to a mined subset.
          proposals.push({count:ops.length,gas:null,ops,candidate:pending});
        }
        pending = undefined;
      }
      if (/^(\w*Error:|Cannot bind|Timed out waiting)/.test(line)) console.error(errorInfo(new Error(line)));
    });
  }
  const timer = setTimeout(()=>ready.reject(new Error("stack timeout")),80000);
  try {
    await Promise.race([ready.promise, closed.then(()=>{throw new Error("T1 exited before readiness")})]);
    assert.equal(env.rundler.binarySha256, binarySha);
    assert.equal(+env.profile.TARGET_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO, ratio);
    await run();
    assert.equal(p.exitCode,null);
  } finally {
    clearTimeout(timer);
    p.stdin.end("q");
    await closed;
  }
  assert(!invalid && !pending, "unpaired builder logs");
  assert.equal(proposals.reduce((n,b)=>n+b.count,0),records.length);
}

const event = "0x"+Buffer.from(keccak_256(Buffer.from(
  "UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)"))).toString("hex");
const limits = x => ({ verificationGasLimit: Number(x.verificationGasLimit),
  callGasLimit: Number(x.callGasLimit), preVerificationGas: Number(x.preVerificationGas) });
const stages = ["send-legacy","register/A","register/T","register",
  ...["guardian-0","guardian-1","guardian-2","rotation"].flatMap(x=>["A","T"].map(a=>"prepare/"+x+"/"+a)),
  "migrate-hybrid","send-hybrid","guardian-0","guardian-1","guardian-2","migrate-pq","send-pq","rotate"];

async function run(signer) {
  const { Chain } = await import("../apps/cli/chain.ts");
  const { Actions } = await import("../apps/cli/actions.ts");
  const chain = new Chain(url(8545),url(3000));
  const actions = new Actions(chain,signer);
  const read = async (method,params) => {
    try { return await chain.rpc.call(method,params); }
    catch(e) {
      if (!(e instanceof RpcTransportError) || e.code !== "network") throw e;
      await wait(300);
      return chain.rpc.call(method,params);
    }
  };
  for (let n=0;;n++) {
    try { await chain.assertLocal(); await chain.assertBundler(); break; }
    catch(e) {
      if (!(e instanceof RpcTransportError) || n>=20) throw e;
      await wait(500);
    }
  }
  env.anvil = await read("web3_clientVersion",[]);
  assert.equal(Number(await read("eth_blockNumber",[])),0);
  const call = (method,...args)=>bundler.call(method,args);
  async function prepare(step,stage,estimateGas=true) {
    const {userOperation:u,userOpHash:hash} = step;
    assert.equal(getUserOpHash(u,ep,31337n), hash);
    const op = toRpcUserOperation(u);
    const {verificationGasLimit,callGasLimit,preVerificationGas,...request}=op;
    const signedLimits = limits({verificationGasLimit,callGasLimit,preVerificationGas});
    const estimate = estimateGas ? limits(await call("eth_estimateUserOperationGas",request,ep)) : null;
    const signature = bytes(op.signature), calldata = bytes(op.callData);
    const lengthAt = (buf,base,slot)=>buf.readUInt32BE(base+buf.readUInt32BE(base+slot*32+28)+28);
    const keyIndex = stage==="rotate" ? 5 : /^(guardian-\d|register)$/.test(stage) ? 4 : null;
    return {stage, sender:u.sender, userOpHash:hash, nonce:Number(u.nonce), signedLimits, estimate,
      callBytes:calldata.length, envelopeBytes:signature.length,
      ecdsaBytes:lengthAt(signature,32,6), mlDsaBytes:lengthAt(signature,32,7),
      keyBytes:keyIndex===null ? 0 : lengthAt(calldata,196,keyIndex) };
  }

  async function measure(row) {
    const hash = row.userOpHash;
    const r = await call("eth_getUserOperationReceipt",hash);
    assert.equal(r.userOpHash, hash);
    assert.equal(r.sender.toLowerCase(),row.sender);
    assert.equal(Number(r.nonce),row.nonce);
    const txHash = r.receipt.transactionHash;
    const tx = await read("eth_getTransactionByHash",[txHash]);
    const receipt = await read("eth_getTransactionReceipt",[txHash]);
    assert.equal(tx.to,ep);
    assert.equal(tx.hash,txHash);
    assert.equal(receipt.transactionHash,txHash);
    assert.equal(receipt.blockHash,r.receipt.blockHash);
    assert.equal(Number(receipt.status),1);
    const events = receipt.logs.filter(l=>l.address===ep && l.topics[0]===event);
    const ops = events.map(l=>({sender:"0x"+l.topics[2].slice(-40),hash:l.topics[1]}));
    const matches = proposals.filter(p=>p.ops.some(o=>o.hash===hash));
    assert.equal(matches.length,1,"exact proposal pairing");
    const proposal = matches[0];
    assert.deepEqual(proposal.ops,ops);
    const log = events.find(l=>l.topics[1]===hash);
    assert.equal(Number("0x"+log.data.slice(-64)),Number(r.actualGasUsed));
    assert.equal(Boolean(Number("0x"+log.data.slice(66,130))),r.success);
    const gas = Number(tx.gas), used = Number(receipt.gasUsed);
    assert.equal(used, Number(r.receipt.gasUsed));
    assert(used<=gas && gas<=hardCap);
    const input = bytes(tx.input), zeros = input.filter(x=>x===0).length;
    const floor = 21000 + 10*(zeros+4*(input.length-zeros));
    assert(used>floor,"floor may bind, investigate charge");
    const trace = await read("debug_traceTransaction",[txHash,{tracer:"callTracer"}]);
    const frames = [];
    function visit(c) {
      if (c.to?.toLowerCase()===row.sender && c.from?.toLowerCase()===ep) {
        frames.push({selector:c.input.slice(0,10),gas:Number(c.gas),gasUsed:Number(c.gasUsed),error:c.error});
      }
      for (const sub of c.calls??[]) visit(sub);
    }
    visit(trace);
    const result = {...row,txHash,blockNumber:Number(tx.blockNumber),success:r.success,proposal,
      intrinsicCorrection:21000, corrected:proposal.gas===null?null:proposal.gas+21000,
      rawMargin:proposal.gas===null?null:target-proposal.gas,
      correctedMargin:proposal.gas===null?null:target-proposal.gas-21000,
      outerGasLimit:gas, hardCapMargin:hardCap-gas,
      receiptGasUsed:used,actualGasUsed:Number(r.actualGasUsed),unusedTxGas:gas-used,
      outerBytes:input.length,zeroBytes:zeros,floor,floorSurcharge:0,frames};
    records.push(result);
    await save();
    console.log(name,row.stage,proposal.gas,used,frames.map(f=>f.gasUsed),new Date().toISOString());
    return result;
  }
  const context = {chain,actions,signer,mode,name,call,read,prepare,measure,save,data,errorInfo,proposals,ep};
  if (manual || kind==="sweep") {
    const experiments = await import("./phase8_benchmark.experiments.mjs");
    if (manual) await experiments.mixed(context,kind==="tuned"?[2900000,3200000]:null);
    else await experiments.sweep(context);
    return;
  }
  const submit = chain.submit.bind(chain);
  chain.submit = async step => {
    const row = await prepare(step,stages[records.length]);
    const result = await submit(step);
    const measured = await measure(row);
    assert.equal(result.receipt.txHash,measured.txHash);
    assert(measured.success && measured.proposal.count===1);
    return result;
  };
  const demo = await actions.demo(mode,undefined,"bench");
  assert.equal(demo.status.keyVersion,2n);
  assert(demo.status.pqGuardiansReady && demo.status.mode==="POST_QUANTUM");
  assert.equal(records.length,stages.length);
  data.account = demo.created.account;
  data.finalMode = demo.status.mode;
  data.negativeControls = demo.negative.map(n=>n.control);
}

delete process.env.QS_ECDSA_KEY;
delete process.env.QS_NEW_ECDSA_KEY;
try {
  process.chdir(cwd); // CLI resolves its local keystore at import time
  await stack(async ()=>{
    const daemon = await startDaemon({root:join(cwd,"signer"),ttl:7200});
    try { await run(new PQCSignerClient(daemon.host,daemon.tokenFile)); }
    finally { await daemon.stop(); }
  });
  data.complete = true;
} catch(e) {
  failures.push({after:records.length,...errorInfo(e)});
  console.error(name,failures.at(-1));
  process.exitCode = 1;
} finally {
  data.finished = new Date().toISOString();
  await save();
  process.chdir(root);
  await rm(cwd,{recursive:true,force:true});
}
