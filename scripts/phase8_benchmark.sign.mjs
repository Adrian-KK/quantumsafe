// Run separately with an idle measurement host. Time the public SDK boundary.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpus } from "node:os";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { PQCSignerClient } from "../packages/sdk/signer/index.ts";
import { phase2 } from "../packages/sdk/signer/fixtures.ts";
import { startDaemon, signerBinary } from "../packages/sdk/signer/test-daemon.ts";

const daemon = await startDaemon({ttl:1800});
try {
  const client = new PQCSignerClient(daemon.host,daemon.tokenFile);
  const key = await client.createKey();
  const timesMs = [], warmup=5;
  for (let i=0;i<warmup+120;i++) {
    const request = {...phase2.userOp.request,userOpHash:createHash("sha256").update("bench-"+i).digest("hex")};
    const start = process.hrtime.bigint();
    const result = await client.signUserOp(key.keyHandle,request);
    const dt = Number(process.hrtime.bigint()-start)/1e6;
    assert.equal(result.signature.length,2420);
    if (i>=warmup) timesMs.push(dt);
  }
  const sorted = timesMs.toSorted((a,b)=>a-b);
  const percentile = p=>sorted[Math.ceil(sorted.length*p)-1];
  const data = {
    time:new Date().toISOString(),node:process.version,platform:process.platform,cpu:cpus()[0].model,
    signer:"quantumsafe-mldsa 0.1.0 debug, wrapped fips204",binarySha256:createHash("sha256")
      .update(await readFile(signerBinary)).digest("hex"),
    method:"PQCSignerClient.signUserOp on loopback, one fresh key, distinct hashes, sequential, nearest rank",
    warmup,n:timesMs.length,signatureBytes:2420,p50:percentile(0.5),p95:percentile(0.95),timesMs,
  };
  await mkdir("docs/archive/phase8",{recursive:true});
  await writeFile("docs/archive/phase8/sign.json",JSON.stringify(data,null,2)+"\n");
  console.log(data.n,data.p50,data.p95);
} finally { await daemon.stop(); }
