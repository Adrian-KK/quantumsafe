import assert from "node:assert/strict";
import { setTimeout as wait } from "node:timers/promises";
import { options, executeStep } from "../apps/cli/chain.ts";
import { addressWord, bytes, dynamic, hex, selector, tuple, word } from "../packages/sdk/userop/abi.ts";
import { ML_DSA_44 } from "../packages/sdk/types/index.ts";
import { decodeRevert } from "../packages/sdk/bundler/index.ts";

const beneficiary = "0x000000000000000000000000000000000000beef";
function handleOps(u) {
  return hex(Buffer.concat([
    selector("handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)"),
    word(64),addressWord(beneficiary),word(1),word(32),
    tuple(addressWord(u.sender),word(u.nonce),dynamic(bytes(u.initCode)),dynamic(bytes(u.callData)),
      bytes(u.accountGasLimits),word(u.preVerificationGas),bytes(u.gasFees),dynamic(bytes(u.paymasterAndData)),
      dynamic(bytes(u.signature))),
  ]));
}

// Only unmeasured setup uses direct Anvil handleOps. Check EntryPoint success
// before allowing the CLI to move to the next state. No setup row enters a sample.
async function setup(ctx, name, count, pq=false) {
  const {actions,chain,signer,mode,ep} = ctx;
  const submit = chain.submit;
  chain.submit = async step=>{
    const tx = await chain.setupTx(ep,handleOps(step.userOperation));
    const log = tx.logs.find(l=>l.address===ep && l.topics[1]===step.userOpHash);
    assert(log && Number("0x"+log.data.slice(66,130))===1,"setup did not succeed");
    return {receipt:{userOpHash:step.userOpHash}};
  };
  try {
    await actions.create(name,mode,true,{});
    const profile = await actions.profile(name), keys = [];
    if (count>0) {
      await actions.manage("register",name);
      const s = await chain.read(profile.account);
      await actions.authorize(s,{},async auth=>{
        for (let i=0;i<count;i++) {
          const key = await signer.createKey();
          await actions.prepareAT(profile,s,key,auth);
          keys.push({algorithm:ML_DSA_44,keyHandle:key.keyHandle});
        }
      });
      await actions.manage("migrate",name);
      if (pq) {
        for (let index=0;index<3;index++) {
          await actions.manage("guardian",name,{index,keyHandle:keys[index].keyHandle});
        }
        await actions.manage("migrate",name);
      }
    }
    return {profile,keys};
  } finally { chain.submit=submit; }
}

async function build(ctx, account, stage, limits, priority) {
  const {chain,actions,signer} = ctx;
  const {profile:p,keys} = account;
  const s = await chain.read(p.account);
  return actions.authorize(s,{},async auth=>{
    if (stage.startsWith("send")) return executeStep(s,beneficiary,1n,p,signer,auth);
    const opt = options(s,p,auth,"proof");
    if (limits) {
      opt.gas.verificationGasLimit = BigInt(limits[0]);
      opt.gas.callGasLimit = BigInt(limits[1]);
    }
    if (priority) opt.gas.maxPriorityFeePerGas = BigInt(priority);
    const manager = chain.orchestrator(p,signer);
    return stage==="rotate" ? manager.rotateKey(keys[3],opt) :
      manager.configureGuardian(0,keys[0],opt);
  });
}

async function mined(ctx,row) {
  const deadline = Date.now()+155000;
  while (Date.now()<deadline) {
    if (await ctx.chain.bundler.getUserOperationReceipt(row.userOpHash)) return ctx.measure(row);
    await wait(400);
  }
  throw new Error("No receipt for "+row.stage);
}

// Manual mode makes the whole candidate set available before the first build.
// Higher tip on the dual proof fixes its rank without changing its gas limits.
export async function mixed(ctx,limits) {
  const {call,chain,data,ep,prepare,save} = ctx;
  data.modeResponse = await call("debug_bundler_setBundlingMode","manual");
  data.batches = [];
  const small = [await setup(ctx,"first",0),await setup(ctx,"second",0)];
  for (const size of [2,3]) {
    const big = await setup(ctx,"heavy"+size,1);
    const batch = {size,submitted:[],builds:[]};
    data.batches.push(batch);
    const queue = [];
    for (let i=0;i<size;i++) {
      const stage=i===0?"guardian-0":"send-legacy";
      const step = await build(ctx,i===0?big:small[i-1],stage,limits,i===0?1200000000:null);
      const row = await prepare(step,stage,false);
      row.batchSize=size;
      const hash = await chain.bundler.sendUserOperation(step.userOperation,ep);
      assert.equal(hash,row.userOpHash);
      batch.submitted.push(hash);
      queue.push(row);
      await save();
    }
    while (queue.length) {
      const before=ctx.proposals.length;
      const sent = await call("debug_bundler_sendBundleNow");
      await wait(400);
      assert.equal(ctx.proposals.length,before+1,"proposal count before "+before+" after "+ctx.proposals.length);
      const chosen=ctx.proposals[before].ops.map(o=>o.hash);
      const selected=queue.filter(r=>chosen.includes(r.userOpHash));
      assert(selected.length && selected.length===chosen.length);
      for (const row of selected) queue.splice(queue.indexOf(row),1);
      batch.builds.push({sent,chosen,deferred:queue.map(r=>r.userOpHash)});
      for (const row of selected) assert((await mined(ctx,row)).success);
    }
  }
}

// Independent axes, then boundary probes in 100k increments. Values in thousands.
// Each trial starts from an unused guardian slot and the first PQ rotation.
const grid = [
  [4000,4000], [4000,3500], [4000,3000],
  [3500,4500], [3000,4500], [2800,4500], [2600,4500],
  [2900,3200], [2900,3100], [2900,3000], [2900,2900], [2900,2800],
  [2900,2600], [2700,3200], [2900,3300],
];

async function simulate(ctx,step) {
  const data = handleOps(step.userOperation);
  const trace = await ctx.read("debug_traceCall",[{to:ctx.ep,data,gas:"0xe00000"},"latest",{tracer:"callTracer"}]);
  const frames = [], nestedFailures = [];
  function visit(f,depth=0) {
    if (depth && f.error) nestedFailures.push({depth,selector:f.input?.slice(0,10),
      gas:Number(f.gas),gasUsed:Number(f.gasUsed),error:f.error});
    if (f.to?.toLowerCase()===step.userOperation.sender && f.from?.toLowerCase()===ctx.ep) {
      frames.push({selector:f.input.slice(0,10),gas:Number(f.gas),gasUsed:Number(f.gasUsed),error:f.error});
    }
    for (const sub of f.calls??[]) visit(sub,depth+1);
  }
  visit(trace);
  const reason = decodeRevert(trace.output)?.reason;
  return {frames,reason,error:trace.error,...(nestedFailures.length && {nestedFailures})};
}

export async function sweep(ctx) {
  const {chain,data,prepare,ep,errorInfo,save} = ctx;
  data.attempts=[];
  const pair = grid[data.round-1].map(x=>x*1000);
  for (const stage of ["guardian-0","rotate"]) {
    const pq = stage==="rotate";
    const account = await setup(ctx,pq?"rotation":"guardian",pq?4:1,pq);
    const step = await build(ctx,account,stage,pair);
    const row = await prepare(step,stage,false);
    const replay = await simulate(ctx,step);
    const attempt = {stage,userOpHash:row.userOpHash,signedLimits:row.signedLimits,replay};
    data.attempts.push(attempt);
    await save();
    try {
      const hash = await chain.bundler.sendUserOperation(step.userOperation,ep);
      assert.equal(hash,row.userOpHash);
    } catch(e) {
      if (!e.decoded) throw e;
      attempt.rejection = errorInfo(e);
      attempt.outcome = replay.reason ?? attempt.rejection.code;
      attempt.proposal = null;
      await save();
      continue;
    }
    const result = await mined(ctx,row);
    assert.equal(result.proposal.count,1);
    attempt.proposal = result.proposal.gas;
    attempt.outcome = result.success ? "success" : result.frames.at(-1)?.error ?? "execution reverted";
    await save();
  }
}
