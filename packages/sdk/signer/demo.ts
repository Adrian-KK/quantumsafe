import { PQCSignerClient } from "./index.ts";
import { phase2 } from "./fixtures.ts";
import { independentVerify, startDaemon } from "./test-daemon.ts";

const daemon = await startDaemon();
try {
  const client = new PQCSignerClient(daemon.host, daemon.tokenFile);
  const key = await client.createKey();
  const userOp = await client.signUserOp(key.keyHandle, phase2.userOp.request);
  const pop = await client.signPoP(key.keyHandle, {
    ...phase2.pops[0]!.request, pkHash: Buffer.from(key.pkHash).toString("hex"),
  });
  for (const signed of [userOp, pop]) {
    const digest = Buffer.from(signed.digest).toString("hex");
    const verified = await independentVerify({
      publicKey: Buffer.from(key.publicKey).toString("hex"), message: digest,
      signature: Buffer.from(signed.signature).toString("hex"),
    });
    console.log(JSON.stringify({ digest, confirmation: signed.confirmation, verified }));
  }
  const tampered = Buffer.from(userOp.signature);
  tampered[0] = tampered[0]! ^ 1;
  console.log(JSON.stringify({ tamperedSignatureAccepted: await client.verify(key.publicKey, userOp.digest, tampered) }));
  try {
    await client.verify(key.publicKey, new Uint8Array(31), userOp.signature);
    throw new Error("Malformed digest unexpectedly accepted");
  } catch (error) {
    if (!(error instanceof Error) || !("code" in error) || error.code !== "invalid_fields") throw error;
    console.log(JSON.stringify({ malformedDigestRejected: true }));
  }
} finally {
  await daemon.stop();
}
