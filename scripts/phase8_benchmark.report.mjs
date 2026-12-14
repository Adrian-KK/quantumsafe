// Offline aggregation + deterministic figures. --check compares with the committed artifacts.
import assert from "node:assert/strict";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const dir="docs/archive/phase8";
const read=file=>JSON.parse(readFileSync(join(dir,file),"utf8"));
const emit=(file,text)=>{
  if (process.argv.includes("--check")) assert.equal(readFileSync(file,"utf8"),text,file);
  else writeFileSync(file,text);
};
const runs=readdirSync(dir).filter(f=>/^(control|tier|sweep|mixed|tuned)-.*\.json$/.test(f))
  .sort().map(file=>({file,...read(file)}));
const sign=read("sign.json");
const complete=runs.filter(d=>d.complete);
assert(runs.every(d=>d.finished),"unfinished run in archive");
const pick=kind=>complete.filter(d=>d.kind===kind);
const rows=runs=>runs.flatMap(d=>d.records.map(r=>({...r,mode:d.mode,round:d.round})));
const controls=pick("control"), baseline=rows(controls);
const modes=["A","B"], ratios=[0.5,0.55,0.6,0.75];
const env=controls[0].environment;
const cap=env.hardCap, target=env.target, block=env.blockGasLimit;
const dual=r=>/^guardian-\d$|^rotate$/.test(r.stage);
const proof=baseline.filter(dual);
const max=(a,fn)=>Math.max(...a.map(fn)), min=(a,fn)=>Math.min(...a.map(fn));
function stats(xs) {
  const s=xs.toSorted((a,b)=>a-b);
  assert(s.length && s.every(Number.isFinite));
  return {min:s[0],median:(s[Math.floor((s.length-1)/2)]+s[Math.floor(s.length/2)])/2,max:s.at(-1)};
}
const stat=(a,f)=>stats(a.map(f));
const uniq=a=>[...new Set(a)];
const stages=controls[0].records.map(r=>r.stage);
const metric=(a,fields)=>Object.fromEntries(fields.map(k=>[k,stat(a,r=>r[k])]));
const components=["verificationGasLimit","callGasLimit","preVerificationGas"];
function distribution(a) {
  return {n:a.length,signedLimits:metric(a.map(r=>r.signedLimits),components),
    estimate:metric(a.map(r=>r.estimate),components),proposal:stat(a,r=>r.proposal.gas),
    ...metric(a,["corrected","rawMargin","correctedMargin","outerGasLimit","receiptGasUsed",
      "actualGasUsed","unusedTxGas","hardCapMargin","callBytes","envelopeBytes","outerBytes","floor"]),
    verificationFrame:stat(a,r=>r.frames[0].gasUsed),callFrame:stat(a,r=>r.frames[1].gasUsed)};
}
assert.equal(controls.length,10);
assert.equal(uniq(controls.map(d=>d.account)).length,10);
for (const mode of modes) assert.deepEqual(controls.filter(d=>d.mode===mode).map(d=>d.round),[1,2,3,4,5]);
assert.equal(stages.length,20);
assert.equal(sign.binarySha256,env.signer.binarySha256);
assert(sign.n>=100 && sign.n===sign.timesMs.length);
for (const p of [50,95]) assert.equal(sign["p"+p],sign.timesMs.toSorted((a,b)=>a-b)[Math.ceil(sign.n*p/100)-1]);
for (const d of complete) {
  const e=d.environment;
  assert(!d.failures.length);
  for (const k of ["anvil","anvilSha256","hardfork","fixtureSha256","entryPoint","transactionCap",
    "hardCap","chainSpecSha256","node","blockGasLimit","chainId","signer","rundler"]) assert.deepEqual(e[k],env[k]);
  assert.equal(e.target,Math.floor(e.ratio*e.transactionCap));
  assert.equal(e.ratio,+e.profile.TARGET_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO);
  assert.equal(+e.profile.MAX_VERIFICATION_GAS,8000000);
  if (d.kind==="control" || d.kind==="tier") {
    assert.deepEqual(d.records.map(r=>r.stage),stages);
    assert(d.records.every(r=>r.sender===d.account && r.success && r.proposal.count===1));
    assert.equal(d.finalMode,"POST_QUANTUM");
    assert.equal(d.negativeControls.length,4);
    for (const [i,r] of d.records.entries()) {
      assert.deepEqual(r.signedLimits,baseline[i].signedLimits);
      assert(components.every(k=>Number.isFinite(r.estimate[k])));
    }
  }
  for (const r of d.records) {
    const peers=d.records.filter(x=>x.txHash===r.txHash);
    assert.equal(peers.length,r.proposal.ops.length);
    for (const x of peers) {
      assert.deepEqual(x.proposal,r.proposal);
      assert(r.proposal.ops.some(o=>o.sender===x.sender && o.hash===x.userOpHash));
    }
    assert(r.outerGasLimit<=cap && r.receiptGasUsed>r.floor && r.floorSurcharge===0);
    assert.equal(r.floor,21000+10*(r.zeroBytes+(r.outerBytes-r.zeroBytes)*4));
    assert.equal(r.unusedTxGas,r.outerGasLimit-r.receiptGasUsed);
    assert.equal(r.hardCapMargin,cap-r.outerGasLimit);
    assert.equal(r.intrinsicCorrection,21000);
    if (r.proposal.gas===null) {
      assert(["mixed","tuned"].includes(d.kind) && r.proposal.candidate.count>peers.length);
      assert.deepEqual([r.rawMargin,r.correctedMargin,r.corrected],[null,null,null]);
    } else {
      assert.equal(r.corrected,r.proposal.gas+r.intrinsicCorrection);
      assert.equal(r.rawMargin,e.target-r.proposal.gas);
      assert.equal(r.correctedMargin,e.target-r.corrected);
    }
    if (r.success) {
      assert.equal(r.frames[0].gas,r.signedLimits.verificationGasLimit);
      assert.equal(r.frames[1].gas,r.signedLimits.callGasLimit);
    }
  }
}
const byStage=Object.fromEntries(stages.map(stage=>[stage,Object.fromEntries([...modes,"pooled"].map(mode=>
  [mode,distribution(baseline.filter(r=>r.stage===stage && (mode==="pooled" || r.mode===mode)))]))]));
const peak=baseline.toSorted((a,b)=>b.proposal.gas-a.proposal.gas)[0];
const crossings=baseline.filter(r=>r.rawMargin<0);
assert.deepEqual(crossings,proof);
assert.deepEqual(baseline.filter(r=>r.correctedMargin<0),proof);
assert(proof.every(r=>r.keyBytes===1312 && r.mlDsaBytes===2420 &&
  r.signedLimits.verificationGasLimit===4000000 && r.signedLimits.callGasLimit===4500000));
assert(baseline.filter(r=>r.stage==="register").every(r=>r.keyBytes===1312));
assert.equal(uniq(rows(complete).map(r=>r.userOpHash)).length,rows(complete).length);

const percent=x=>Number((x*100).toFixed(3));
const gas=x=>x.toLocaleString("en-US");
const triplet=s=>[s.min,s.median,s.max].map(gas).join(" / ");
const sumSigned=r=>r.signedLimits.verificationGasLimit+r.signedLimits.callGasLimit+r.signedLimits.preVerificationGas;
const safety=r=>({
  verification:percent(r.signedLimits.verificationGasLimit/r.frames[0].gasUsed-1),
  call:percent(r.signedLimits.callGasLimit/r.frames[1].gasUsed-1),
  accounting:percent(sumSigned(r)/r.actualGasUsed-1),
});
const worst=pool=>({verification:max(pool,r=>r.frames[0].gasUsed),call:max(pool,r=>r.frames[1].gasUsed)});
const peakFrames=worst(proof);
const floorToGrid=n=>Math.ceil(1.05*n/100000)*100000;
const gridMinimum={verification:floorToGrid(peakFrames.verification),call:floorToGrid(peakFrames.call)};
const sweep=pick("sweep").map(d=>{
  assert.equal(d.attempts.length,2);
  const [v,c]=components.slice(0,2).map(k=>d.attempts[0].signedLimits[k]);
  const trials=d.attempts.map(a=>{
    const r=d.records.find(x=>x.userOpHash===a.userOpHash);
    assert.equal(a.signedLimits.verificationGasLimit,v);
    assert.equal(a.signedLimits.callGasLimit,c);
    if (!r) {
      assert(a.rejection && a.proposal===null);
      return {stage:a.stage,outcome:a.outcome,proposal:null};
    }
    assert.equal(a.proposal,r.proposal.gas);
    return {stage:a.stage,outcome:a.outcome,proposal:a.proposal,correctedMargin:r.correctedMargin,
      actualGasUsed:r.actualGasUsed,frames:r.frames.map(f=>f.gasUsed),headroom:r.success?safety(r):null};
  });
  const pass=trials.every(t=>t.outcome==="success" && t.correctedMargin>=0 &&
    Object.values(t.headroom).every(n=>n>=5)) &&
    v>=1.05*peakFrames.verification && c>=1.05*peakFrames.call;
  return {file:d.file,mode:d.mode,v,c,trials,pass};
}).sort((a,b)=>b.v-a.v || b.c-a.c);
const candidates=sweep.filter(x=>x.pass && x.mode==="A" && sweep.some(y=>y.pass && y.mode==="B" && y.v===x.v && y.c===x.c));
const best=candidates.toSorted((a,b)=>a.v+a.c-b.v-b.c)[0];
assert(best,"No shared passing limit pair, revisit the decision");
assert(best.v-100000<peakFrames.verification*1.05 && best.c-100000<peakFrames.call*1.05,
  "Boundary not established on the 100k grid");
const tiers=ratios.map(ratio=>{
  const runs=(ratio===0.5?controls:pick("tier")).filter(d=>d.environment.ratio===ratio);
  const singles=rows(runs);
  assert.equal(singles.length,ratio===0.5?200:40);
  const t=runs[0].environment.target;
  const multi=pick("mixed").find(d=>d.environment.ratio===ratio);
  assert(multi && multi.records.length===5 && multi.records.every(r=>r.success));
  const batches=multi.batches.map(b=>{
    const submitted=b.submitted.toSorted(), selected=b.builds.flatMap(build=>build.chosen).toSorted();
    assert.equal(b.size,submitted.length);
    assert.deepEqual(selected,submitted);
    assert.deepEqual(submitted,multi.records.filter(r=>r.batchSize===b.size).map(r=>r.userOpHash).sort());
    const builds=b.builds.map(build=>{
      const r=multi.records.find(x=>x.userOpHash===build.chosen[0]);
      assert.deepEqual(build.chosen,r.proposal.ops.map(o=>o.hash));
      assert.equal(build.sent,r.txHash);
      return {selected:build.chosen.length,deferred:build.deferred.length,
        candidateGas:r.proposal.candidate?.gas??r.proposal.gas,proposal:r.proposal.gas,
        corrected:r.corrected,outer:r.outerGasLimit,charged:r.receiptGasUsed,capMargin:r.hardCapMargin,
        outerShare:percent(r.outerGasLimit/block),chargedShare:percent(r.receiptGasUsed/block)};
    });
    return {size:b.size,builds};
  });
  return {ratio,target:t,targetShare:percent(t/block),n:singles.length,exceeded:singles.filter(r=>r.corrected>t).length,
    peakCorrected:max(singles,r=>r.corrected),margin:min(singles,r=>r.correctedMargin),
    maxOuter:max(singles,r=>r.outerGasLimit),singleCapMargin:min(singles,r=>r.hardCapMargin),
    mixedCapMargin:min(multi.records,r=>r.hardCapMargin),batches};
});
const tier=tiers.find(x=>!x.exceeded && x.batches.every((b,i)=>b.builds.length<=tiers[0].batches[i].builds.length));
const oneBuild=tiers.find(t=>t.batches.every(b=>b.builds.length===1));
const allWithin=tiers.find(t=>t.batches.every(b=>b.builds.length===1 && b.builds[0].corrected<=t.target));
const tuned=pick("tuned")[0];
assert(tuned && tuned.records.length===5 && tuned.records.every(r=>r.success && r.correctedMargin>=0));
const combined=tuned.batches.map(b=>{
  const group=tuned.records.filter(r=>r.batchSize===b.size);
  const heavy=group.find(dual);
  assert.equal(heavy.signedLimits.verificationGasLimit,best.v);
  assert.equal(heavy.signedLimits.callGasLimit,best.c);
  assert.equal(b.builds.length,1);
  assert.equal(b.builds[0].sent,heavy.txHash);
  assert.deepEqual(b.builds[0].chosen,heavy.proposal.ops.map(o=>o.hash));
  assert.deepEqual(b.submitted.toSorted(),b.builds[0].chosen.toSorted());
  return {size:b.size,corrected:heavy.corrected,margin:heavy.correctedMargin,
    outer:heavy.outerGasLimit,charged:heavy.receiptGasUsed};
});
const sends=modes.flatMap(mode=>["send-legacy","send-pq","send-hybrid"].map(stage=>{
  const a=baseline.filter(r=>r.mode===mode && r.stage===stage);
  const r=a[0], s=byStage[stage][mode];
  assert(a.every(x=>x.keyBytes===0 && x.callBytes===r.callBytes && x.envelopeBytes===r.envelopeBytes));
  return {mode,stage,callBytes:r.callBytes,envelopeBytes:r.envelopeBytes,ecdsa:r.ecdsaBytes,mlDsa:r.mlDsaBytes,
    keyBytes:r.keyBytes,outerBytes:r.outerBytes,pvg:r.signedLimits.preVerificationGas,
    estimate:s.estimate.preVerificationGas.median,receipt:s.receiptGasUsed.median,actual:s.actualGasUsed.median,
    floor:s.floor.median};
}));
const ab=sends.slice(0,3).map((a,i)=>({stage:a.stage,estimateDelta:sends[3+i].estimate-a.estimate,
  signedDelta:sends[3+i].pvg-a.pvg,bytesDelta:sends[3+i].outerBytes-a.outerBytes}));
assert(ab.every(x=>x.signedDelta===0 && x.bytesDelta===0));
assert(sends.every(x=>x.mlDsa===(x.stage==="send-legacy"?0:sign.signatureBytes)));
const summary={
  sourceRuns:complete.map(d=>d.file),excluded:runs.filter(d=>!d.complete).map(d=>d.file),
  n:baseline.length,dual:proof.length,above:crossings.length,peak,peakFrames,gridMinimum,
  smallestRawExcess:-max(proof,r=>r.rawMargin),minimumIncludedCapMargin:min(baseline,r=>r.hardCapMargin),
  floor:stat(baseline,r=>r.floor),minFloorGap:min(baseline,r=>r.receiptGasUsed-r.floor),
  floorSurcharge:max(baseline,r=>r.floorSurcharge),
  bOnlyModel:{key:1312,standardMin:1312*4,standardMax:1312*16,floorMin:1312*10,floorMax:1312*40},
  byStage,sends,ab,sweep,tiers,best,tier:tier?.ratio,oneBuild:oneBuild.ratio,allWithin:allWithin.ratio,combined,
};
emit(join(dir,"summary.json"),JSON.stringify(summary,null,2)+"\n");

// SVGs use explicit scales and text, with exact numbers alongside compact marks.
const ink="#173247",teal="#06776d",rust="#b53e22",muted="#52687a",rule="#cfdae1";
const text=(x,y,label,size=16,color=ink,anchor="start",weight=400)=>
  '<text x="'+x+'" y="'+y+'" font-size="'+size+'" fill="'+color+'" text-anchor="'+anchor+'" font-weight="'+weight+'">'+label+'</text>';
const line=(x,y,x2,y2,color=rule,width=1,dash="none")=>
  '<line x1="'+x+'" y1="'+y+'" x2="'+x2+'" y2="'+y2+'" stroke="'+color+'" stroke-width="'+width+'" stroke-dasharray="'+dash+'"/>';
const dot=(x,y,c,r=5)=>'<circle cx="'+x+'" cy="'+y+'" r="'+r+'" fill="'+c+'"/>';
function figure(file,title,subtitle,height,body) {
  emit(join(dir,file+".svg"),[
    '<svg xmlns="http://www.w3.org/2000/svg" width="1100" height="'+height+'" viewBox="0 0 1100 '+height+'">',
    '<title>'+title+'</title><desc>'+subtitle+'</desc>',
    '<rect width="100%" height="100%" fill="#fcfdff"/>',
    '<g font-family="Segoe UI, Arial, sans-serif" style="font-variant-numeric:tabular-nums">',
    text(34,43,title,26,ink,"start",700),text(34,74,subtitle,16,muted),...body,"</g></svg>","",
  ].join("\n"));
}
{
  const x=n=>265+46*n/1e6;
  const body=[text(34,116,"Lifecycle step",16,muted),text(1058,116,"Min   /   median   /   max   (gas)",16,muted,"end")];
  for (const k of [0,2,4,6,8]) body.push(line(x(k*1e6),126,x(k*1e6),784),
    text(x(k*1e6),116,k+"M",14,muted,"middle"));
  stages.forEach((stage,i)=>{
    const s=byStage[stage].pooled.corrected, y=147+i*33, color=s.max>target?rust:teal;
    body.push(text(34,y+5,stage,16),line(265,y,x(s.median),y,color,3),dot(x(s.median),y,color),
      text(1058,y+5,triplet(s),16,color,"end",600));
  });
  body.push(line(x(target),125,x(target),789,ink,2,"5 4"),
    text(x(target),813,"Target "+gas(target),15,ink,"middle",600));
  figure("distribution","Which proposals exceed the selection target?",
    "Corrected gas per single operation, pooled across modes. Dots show medians. Each row includes ten observations.",837,body);
}
{
  const x=m=>108+(m-2.5)*438,y=g=>446-(g-6.8e6)/1e6*136;
  const body=[];
  for (const n of [7,7.5,8,8.5,9]) body.push(text(88,y(n*1e6)+5,n+"M",15,muted,"end"),
    line(103,y(n*1e6),1000,y(n*1e6)));
  for (const n of [2.5,3,3.5,4,4.5]) body.push(text(x(n),478,n.toFixed(1)+"M",15,muted,"middle"));
  body.push(line(103,y(target),1000,y(target),rust,2,"6 5"),
    text(1020,y(target)+19,"Target",14,rust,"end"),text(550,510,"Signed limit on varied axis (gas)",16,ink,"middle"));
  for (const [axis,color] of [["v",teal],["c",ink]]) {
    const points=sweep.filter(r=>r.mode==="A" && (axis==="c"?r.v===4e6:r.c===4.5e6))
      .filter(r=>r.trials.every(t=>t.proposal)).map(r=>[r[axis]/1e6,max(r.trials,t=>t.proposal)+21000]);
    points.push([axis==="c"?4.5:4,max(proof.filter(r=>r.mode==="A"),r=>r.corrected)]);
    points.sort((a,b)=>a[0]-b[0]);
    for (const [i,[n,g]] of points.entries()) {
      if (i) body.push(line(x(points[i-1][0]),y(points[i-1][1]),x(n),y(g),color,3));
      body.push(dot(x(n),y(g),color,6));
    }
  }
  body.push(line(97,105,133,105,teal,4),text(146,111,"Vary verification, call fixed at 4.5M"),
    line(540,105,576,105,ink,4),text(589,111,"Vary call, verification fixed at 4M"));
  figure("limits","How signed limits affect proposal gas",
    "Mode A peak corrected gas by tested limit. Points require a builder proposal for both operations. See outcomes below.",535,body);
}
{
  const x=g=>125+g/1e6*54;
  const body=[text(38,123,"Ratio",16,muted),text(1055,123,"First build · pair / triple",16,muted,"end")];
  for (const k of [0,3,6,9,12]) body.push(line(x(k*1e6),135,x(k*1e6),444),text(x(k*1e6),123,k+"M",15,muted,"middle"));
  tiers.forEach((t,i)=>{
    const y=167+80*i;
    body.push(text(38,y+6,t.ratio.toFixed(2),18),line(125,y,x(t.target),y,"#a6c7da",18),
      line(x(t.peakCorrected),y-17,x(t.peakCorrected),y+17,t.margin>=0?teal:rust,5),
      text(1055,y+5,t.batches.map(b=>b.builds[0].selected+" of "+b.size).join("   /   "),18,ink,"end",600));
  });
  body.push(line(130,475,170,475,"#a6c7da",14),text(183,481,"Target gas"),
    line(340,463,340,487,teal,5),text(354,481,"Peak within target"),line(555,463,555,487,rust,5),text(569,481,"Peak over target"));
  figure("ratios","Ratio tiers and mixed selection",
    "Bars show the configured target. Markers show the largest corrected single proposal. Counts cover the first manual build.",510,body);
}

const table=(headers,lines)=>[headers,headers.map((_,i)=>i?"---:":"---"),...lines]
  .map(cells=>"| "+cells.join(" | ")+" |").join("\n");
const distTable=table(["Stage","Raw proposal · min / median / max","Corrected maximum","Lowest corrected margin"],
  stages.map(stage=>{
    const s=byStage[stage].pooled;
    return ["\x60"+stage+"\x60",triplet(s.proposal),gas(s.corrected.max),gas(s.correctedMargin.min)];
  }));
const describe=t=>{
  if (t.proposal===null) return String(t.outcome)+" (no proposal)";
  return [gas(t.proposal),gas(t.correctedMargin),t.outcome==="success"?
    Math.min(...Object.values(t.headroom)).toFixed(2)+"%":t.outcome.startsWith("out of gas")?"OOG":t.outcome].join(" / ");
};
const sweepTable=table(["Mode","Verification","Call","Guardian · raw / margin / spare","Rotate · raw / margin / spare","Pass"],
  sweep.map(x=>[x.mode,gas(x.v),gas(x.c),...x.trials.map(describe),x.pass?"yes":"no"]));
const ratioTable=table(["Ratio","Target","Block share","Singles over / total","Worst margin","Min cap gap · single","Min cap gap · mixed"],
  tiers.map(t=>[t.ratio,gas(t.target),t.targetShare+"%",t.exceeded+" / "+t.n,gas(t.margin),gas(t.singleCapMargin),gas(t.mixedCapMargin)]));
const mixedTable=table(["Ratio","Queued","Selected per tx","First candidate gas","Outer limits","Outer % of block","Charged % of block"],
  tiers.flatMap(t=>t.batches.map(b=>[t.ratio,b.size,b.builds.map(x=>x.selected).join(" + "),
    gas(b.builds[0].candidateGas),b.builds.map(x=>gas(x.outer)).join(" / "),
    b.builds.map(x=>x.outerShare).join(" / "),b.builds.map(x=>x.chargedShare).join(" / ")])));
const sendsTable=table(["Mode / EXECUTE","ECDSA + ML-DSA (B)","Envelope (B)","Outer (B)","PVG signed / estimated","Floor","Tx gas used","UserOp gas used"],
  sends.map(s=>[s.mode+" / "+s.stage.slice(5),s.ecdsa+" + "+s.mlDsa,gas(s.envelopeBytes),gas(s.outerBytes),
    gas(s.pvg)+" / "+gas(s.estimate),gas(s.floor),gas(s.receipt),gas(s.actual)]));
const chosen=sweep.filter(r=>r.v===best.v && r.c===best.c).flatMap(x=>x.trials);
const minSpare=min(chosen,r=>Math.min(...Object.values(r.headroom)));
const worstMargin=min(chosen,t=>t.correctedMargin);
const model=summary.bOnlyModel;
const proposed=gas(best.v)+" verification and "+gas(best.c)+" call gas";
const result=gas(peak.proposal.gas)+" raw and "+gas(peak.corrected)+" corrected";
const bestTier=tier.ratio;
const dates=uniq(complete.map(d=>d.started.slice(0,10)));
const measuredTrials=pick("sweep").flatMap(d=>d.attempts);
const validationFailure=measuredTrials.find(a=>a.stage==="guardian-0" && a.rejection &&
  a.replay.nestedFailures?.some(f=>f.error==="out of gas"));
const callFailure=measuredTrials.find(a=>a.stage==="guardian-0" && a.outcome?.startsWith("out of gas"));
assert(validationFailure && callFailure);
assert.equal(best.v,gridMinimum.verification);
assert.equal(best.c,gridMinimum.call);
const versions="Anvil "+env.anvil.split("/")[1]+" Prague, Rundler "+env.rundler.version+" ("+env.rundler.commit.slice(0,8)+"), Node "+env.node;
const cmd=d=>"node scripts/phase8_benchmark.mjs "+[d.kind,d.mode,d.round,d.environment.ratio,0].join(" ");
const archiveLink="[summary archive](archive/phase8/summary.json)";
const clauses=[
  "# Phase 8 · Bundler selection and signed gas limits",
  "**Recommendation (a) · Keep the "+env.ratio+" ratio.** For ML-DSA guardian configuration and PQ rotation, sign "+
    proposed+" with preVerificationGas (PVG) unchanged at "+gas(peak.signedLimits.preVerificationGas)+
    ". Across the paired A/B trials, the smallest measured spare capacity was "+minSpare.toFixed(2)+
    "% and the narrowest corrected selection margin was **+"+gas(worstMargin)+" gas**. This is the smallest common passing pair on the tested grid. SDK, CLI and bundler defaults remain unchanged.",
  "## Decision",
  "- **(a) Tighten both limits.** This preserves the target and passed the per-frame and aggregate checks below. The sample covers fresh local accounts, so remeasure for other validators, calldata and chain settings.\n"+
  "- **(b) Keep signed limits.** "+bestTier+" is the smallest tested ratio with every single proposal inside target and no extra transactions for either mixed batch versus control. It raises the target from "+tiers[0].targetShare+"% to "+tier.targetShare+"% of a block. Mixed proposals can still cross this soft target.\n"+
  "- **(c) Accept the crossings.** All "+baseline.length+" control operations mined successfully. The smallest gap between an outer limit and the builder hard cap was "+gas(summary.minimumIncludedCapMargin)+" gas. This is viable for inclusion on this setup, but leaves "+crossings.length+" single proposals over target and can defer other senders. Prefer (a) when target compliance matters.",
  "## Reproduction and distribution",
  "Each of five fresh accounts per storage mode completed the CLI demo, including three guardians, key rotation and four negative controls. The CLI and [T5 archive](archive/phase7/bundler-gas-comparison.json) both sign "+gas(peak.signedLimits.verificationGasLimit)+" verification and "+gas(peak.signedLimits.callGasLimit)+" call gas on the dual-proof path. The brief's 3,500,000 verification value is a sweep point. Each estimate omits only the three gas fields, as in T5. This changes the simulated hash. The original signed operation is submitted unchanged.",
  "All "+proof.length+" dual-proof controls exceeded the raw target by at least "+gas(summary.smallestRawExcess)+" gas. Every other stage stayed inside it. The peak was Mode "+peak.mode+", round "+peak.round+", "+peak.stage+" at "+result+". Against "+gas(target)+" the margins were **"+gas(peak.rawMargin)+" raw** and **"+gas(peak.correctedMargin)+" corrected**. Even the signed verification and call limits alone sum to "+gas(peak.signedLimits.verificationGasLimit+peak.signedLimits.callGasLimit)+", above target. The repeated crossings are structural.",
  "![Distribution of corrected proposals against target](archive/phase8/distribution.svg)",
  "The table pools both modes. The "+archiveLink+" also gives per-mode min, median and max for all three limits and estimates, both proposals, frame usage, outer gas, receipt and UserOp usage, and unused transaction gas.",
  distTable,
  "The raw value comes from Rundler’s pre-buffer gas-limit log. The T6 comparison adds "+gas(peak.intrinsicCorrection)+" intrinsic gas once per transaction. Margin is target minus proposal on the indicated basis. The outer limit is the buffered transaction gas field. Unused transaction gas is outer limit minus receipt gasUsed. EntryPoint actualGasUsed is separate UserOp accounting that includes PVG and can exceed charged transaction gas.",
  "## Signed-limit sweep",
  "![Independent call and verification sweeps](archive/phase8/limits.svg)",
  "Each row tests both operations with fresh keys. The control above supplies the starting pair. The two axes are reduced independently, then tested together near observed use in 100,000-gas increments. Mode A screens the grid and Mode B checks the boundary. The tests use first-slot guardian configuration and first PQ rotation. Anvil handleOps transactions establish prerequisite state outside measurement. Each measured attempt is freshly signed, traced by debug_traceCall and sent to Rundler. An admitted call can still fail execution. Rejected submissions have no proposal.",
  "A pass requires successful inclusion, nonnegative corrected margin, and at least 5% over each measured account frame and over actualGasUsed using all three signed fields together. Spare is the minimum of those three limit / usage ratios minus one. Both frame limits must also exceed the respective worst control frames by at least 5% ("+gas(peakFrames.verification)+" verification, "+gas(peakFrames.call)+" execution). These are EntryPoint-to-account callTracer frames. They exclude EntryPoint work outside the account. Estimates are reported separately and can exceed the chosen limits.",
  sweepTable,
  "Rounding the two control frame maxima up after applying the safety factor gives "+gas(gridMinimum.verification)+" and "+gas(gridMinimum.call)+" gas on this grid. At "+gas(validationFailure.signedLimits.verificationGasLimit)+" verification gas the guardian was rejected with "+validationFailure.rejection.code+". Its replay shows a nested out-of-gas failure. At "+gas(callFailure.signedLimits.callGasLimit)+" call gas the guardian was included but ran out of gas (OOG) during execution. Generic reverts retain their observed labels.",
  "In a separate Mode A replay at ratio "+env.ratio+" with the proposed limits, the guardian and one transfer shared one transaction. The guardian and two transfers also shared one transaction. Corrected proposals were "+combined.map(b=>gas(b.corrected)).join(" and ")+" gas respectively. These trials are excluded from the unchanged-limit comparison.",
  "## Ratio tiers and mixed selection",
  "![Selection targets and mixed inclusion by ratio](archive/phase8/ratios.svg)",
  "The control reuses all baseline rounds. Each higher tier repeats the same full stage list once per mode with unchanged limits. The selection target uses the floor of ratio × "+gas(env.transactionCap)+". The builder hard cap stays at "+gas(cap)+" gas. Block shares use Anvil’s "+gas(block)+" gas limit.",
  ratioTable,mixedTable,
  "The smallest tier that packed both batches in one transaction each was "+oneBuild.ratio+". Its three-operation proposal still exceeded the corrected target by "+gas(oneBuild.batches[1].builds[0].corrected-oneBuild.target)+" gas. Requiring both complete batches to fit the corrected target raises that threshold to "+allWithin.ratio+". These are stricter criteria than avoiding degradation versus the control.",
  "For each ratio, a separate loopback-only builder in manual mode queued a Hybrid guardian at a higher tip ahead of one or two legacy transfers from distinct accounts. All submissions were admitted before the build. A split records deferral to a later transaction. Every selected hash was matched in order to EntryPoint events, with the Bundler receipt cross-checked against Anvil. Percentages show reserved outer gas and charged receipt gas per transaction.",
  "Rundler logs candidate gas before final selection. When only a subset is selected, the archive keeps candidate gas separately and leaves the selected subset’s proposal and margins null. It never attributes a full candidate total to a subset or infers a proposal from an outer limit. The first two manual control attempts failed a strict count check on this split. Both remain archived and excluded from aggregates. The subsequent control run reconciled all selected hashes.",
  "## Same transfer, storage and signing",
  "Each send transfers one wei to the same destination with "+gas(sends[0].callBytes)+" bytes of account callData. The tables give medians across fresh rounds. Nonces, policy state, fees charged for validation and signed budgets vary by path.",
  sendsTable,
  "The ML-DSA signature is fixed at "+gas(sign.signatureBytes)+" bytes. Both deployed modes use verifyRegistered with precomputed data. The EXECUTE envelopes contain **zero public-key bytes** in both modes. REGISTER, guardian configuration and rotation carry "+gas(peak.keyBytes)+" key bytes in both. Mode B minus A estimated PVG medians are "+ab.map(x=>x.stage.slice(5)+" "+gas(x.estimateDelta)).join(", ")+". Signed PVG and outer byte deltas are zero. Byte composition and fresh keys can change the estimates.",
  "The specification’s B-only key is a counterfactual for this implementation. Appending "+gas(model.key)+" unframed key bytes would add "+gas(model.standardMin)+"–"+gas(model.standardMax)+" ordinary calldata gas or "+gas(model.floorMin)+"–"+gas(model.floorMax)+" to the floor, depending on zero bytes. These bounds exclude ABI framing and are not measured PVG deltas.",
  "For the mined handleOps input the EIP-7623 floor is 21,000 + 10 × (zero bytes + 4 × nonzero bytes). Control floors spanned "+gas(summary.floor.min)+"–"+gas(summary.floor.max)+" gas. The smallest gap between a receipt and its corresponding floor was "+gas(summary.minFloorGap)+" gas. The additional floor charge was zero throughout. The receipt column shows actual charges in gas.",
  "The local debug service wraps ML-DSA from fips204. [Loopback signing samples](archive/phase8/sign.json) time "+sign.n+" sequential SDK signUserOp calls with distinct hashes after "+sign.warmup+" warm-ups. Nearest-rank **p50 "+sign.p50.toFixed(3)+" ms** and **p95 "+sign.p95.toFixed(3)+" ms** include local HTTP and SDK processing. These timings do not measure network throughput.",
  "## Reproduce and verify",
  dates.join(", ")+" UTC · "+versions+". The [T1 prerequisites](../bundler/README.md) and [CLI artifacts](../apps/cli/README.md) must already exist. Each chain run records its ADR-009 parameters, ports, versions and binary hashes. The T1 launcher verifies the fixture and chain. The harness verifies the T5 Rundler hash, recomputes the submitted operation hash and checks transaction identity, status, actualGasUsed and receipt gas against Anvil.",
  "Use Windows Node from the checkout root in a disposable copy. Each command writes its own result file. The last argument offsets the three local ports for isolated concurrent runs. Zero works sequentially. The two excluded historical failures are retained in the archive. Regenerate the report with the same outcome conditions, or use the final command alone to verify the archived report and figures offline.",
  "\x60\x60\x60powershell\n"+complete.map(cmd).join("\n")+"\nnode scripts/phase8_benchmark.sign.mjs\nnode scripts/phase8_benchmark.report.mjs\nnode scripts/phase8_benchmark.report.mjs --check\n\x60\x60\x60",
];
emit("docs/benchmark.md",clauses.join("\n\n")+"\n");
console.log({verified:complete.length,attempts:measuredTrials.length,chosen:proposed,worstMargin,minSpare,bestTier});
