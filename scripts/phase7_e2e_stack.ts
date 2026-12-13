// Windows Node 26, WSL Ubuntu. Use the T1 launcher without exposing signer credentials
// to Node or writing Rundler logs to disk. Closing stdin stops only our own stack.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { stripVTControlCharacters } from "node:util";
import { setTimeout as delay } from "node:timers/promises";

export const binarySha = "c9cfd5f3aa7b8adaa0ff3392c6702d5e1c4f492c6c3efb6bb33c52f9d28af255";
export const profile = "env.adr009.example";
const launcher = `
import json, os, subprocess, sys, threading
wallet = json.loads(subprocess.check_output(['/root/.foundry/bin/cast','wallet','new','--json']))[0]
env = dict(SIGNER_PRIVATE_KEYS=wallet['private_key'], DEV_SIGNER_ADDRESS=wallet['address'],
           RUST_LOG='info,rundler_builder=debug')
p = subprocess.Popen([sys.executable,'-B','bundler/rundler/start_local.py','--profile',sys.argv[1]],
                     stdin=subprocess.DEVNULL, env=env)
def shutdown():
    os.read(0, 1)
    p.terminate()
threading.Thread(target=shutdown, daemon=True).start()
sys.exit(p.wait())
`;

export type Proposal = { gas: number; sender: string; hash: string; timestamp: string };

export async function withStack(run: (proposals: Proposal[]) => Promise<void>) {
  const child = spawn("wsl.exe", ["-d", "Ubuntu", "-u", "root", "-e", "python3", "-B", "-c", launcher, profile],
    { windowsHide: true });
  child.stdin.on("error", () => {});
  const closed = once(child, "close");
  const proposals: Proposal[] = [];
  const ready = Promise.withResolvers<void>();
  let pending: Pick<Proposal, "gas" | "timestamp"> | undefined;
  let invalid = false, verified = false;
  for (const input of [child.stdout, child.stderr]) {
    createInterface({ input }).on("line", raw => {
      const line = stripVTControlCharacters(raw).trim();
      if (line.startsWith("Resolved RUNDLER_BIN_SHA256: ")) verified = line.endsWith(binarySha);
      if (line.startsWith("Local stack ready.") && verified) ready.resolve();
      // T2 pairing rule: one proposal followed by one selection, then verify against
      // the actual ordered receipt hashes. Never infer proposal gas from tx.gas.
      const proposal = /Bundle proposal after gas limit had (\d+) ops and (\d+) gas limit/.exec(line);
      if (proposal) {
        if (pending || proposal[1] !== "1") invalid = true;
        pending = { gas: Number(proposal[2]), timestamp: line.split(/\s+/)[0]! };
      }
      if (line.includes("Selected bundle for")) {
        const pair = /Ops: \[\((0x[\da-f]{40}), (0x[\da-f]{64})\)\]/i.exec(line);
        if (!pending || !pair) invalid = true;
        else proposals.push({ ...pending, sender: pair[1]!.toLowerCase(), hash: pair[2]!.toLowerCase() });
        pending = undefined;
      }
    });
  }
  const timer = new AbortController();
  try {
    await Promise.race([ready.promise, closed.then(() => { throw new Error("T1 exited before verified readiness"); }),
      delay(80000, undefined, { signal: timer.signal }).then(() => { throw new Error("T1 readiness timeout"); })]);
    await run(proposals);
    if (child.exitCode !== null) throw new Error("Premature stack exit");
  } finally {
    timer.abort();
    child.stdin.end("q");
    await closed;
  }
  if (invalid || pending) throw new Error("Unpaired proposal");
}
