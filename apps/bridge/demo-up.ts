import { execFile, spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { stat } from "node:fs/promises";
import { createServer } from "node:net";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { profile, withStack } from "../../scripts/phase7_e2e_stack.ts";
import { signerBinary, startDaemon } from "../../packages/sdk/signer/test-daemon.ts";
import { configuration, host, root, shutdownSignal, TokenOverrideError } from "./config.ts";

const build = String.raw`npm ci
$env:RUSTFLAGS = '-C target-feature=+crt-static'
cargo build --locked --bin quantumsafe-mldsa
.\contracts\script\install-dependencies.ps1
Push-Location contracts
forge build
forge script script/ExportEntryPointFixture.s.sol:ExportEntryPointFixture
Pop-Location`;

class StartupError extends Error {}

async function checkPorts(ports: number[], wsl: boolean) {
  for (const port of ports) {
    const probe = createServer();
    try {
      probe.listen(port, host);
      await once(probe, "listening");
    } catch {
      throw new StartupError("Loopback port " + port + " is busy or unavailable.");
    } finally { probe.close(); }
  }
  if (wsl) {
    // WSL listeners need not already have a Windows forwarding socket.
    const result = spawnSync("wsl.exe", ["-d", "Ubuntu", "-u", "root", "-e", "python3", "-B", "-c", `
import socket
for port in (8545, 3000, 8080):
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try: s.bind(("127.0.0.1", port))
        except OSError:
            print(port)
            exit(1)
`], { encoding: "utf8", windowsHide: true, timeout: 15000 });
    if (result.status !== 0) {
      const port = result.stdout?.trim();
      if (/^(8545|3000|8080)$/u.test(port)) throw new StartupError("WSL loopback port " + port + " is busy.");
      throw new StartupError("Check WSL Ubuntu and Python 3.");
    }
  }
}

async function preflight() {
  if (process.cwd() !== root) throw new StartupError("Run the wrapper from a QuantumSafe checkout.");
  if (process.versions.node.split(".")[0] !== "26") throw new StartupError("Use Node 26.");
  const required = [
    ["node_modules", "node_modules/@noble/curves/package.json"],
    ["contracts/out", ...["AccountFactory", "MLDSAKeyFactory", "MLDSAValidator"].map(name =>
      "contracts/out/" + name + ".sol/" + name + ".json")],
    ["EntryPoint fixture", "contracts/cache/phase2-entrypoint.json"],
    ["ML-DSA signer", signerBinary],
  ] as const;
  const missing: string[] = [];
  for (const [label, ...files] of required) {
    for (const file of files) {
      const info = await stat(file).catch(() => undefined);
      if (!info?.isFile() || !info.size) { missing.push(label); break; }
    }
  }
  if (missing.length) throw new StartupError("Missing " + missing.join(", ") +
    ". Follow README step 1 in x64 Developer PowerShell:\n" + build);
}

async function withNativeStack(run: (exited: Promise<void>) => Promise<void>) {
  // Keep cast output in memory. start_local.py owns and reaps Anvil and Rundler on SIGTERM.
  const { stdout } = await promisify(execFile)("cast", ["wallet", "new", "--json"], { timeout: 15000 });
  const [wallet] = JSON.parse(stdout);
  const child = spawn("python3", ["-B", "bundler/rundler/start_local.py", "--profile", profile], {
    detached: true, stdio: ["ignore", "pipe", "ignore"],
    env: { PATH: process.env.PATH, ANVIL_BIN: process.env.ANVIL_BIN, RUNDLER_BIN: process.env.RUNDLER_BIN,
      SIGNER_PRIVATE_KEYS: wallet.private_key, DEV_SIGNER_ADDRESS: wallet.address },
  });
  const closed = once(child, "close");
  const ready = Promise.withResolvers<void>();
  createInterface({ input: child.stdout }).on("line", line => {
    if (line.startsWith("Local stack ready.")) ready.resolve();
  });
  const timer = setTimeout(() => ready.reject(new StartupError("Native stack readiness timeout.")), 80000);
  try {
    const exited = closed.then(() => { throw new StartupError("Native stack exited unexpectedly."); });
    await Promise.race([ready.promise, exited]);
    // Let the bridge and daemon unwind before checking for free ports, even on a stack crash.
    await run(closed.then(() => {}));
    if (child.exitCode !== null || child.signalCode !== null) throw new StartupError("Native stack exited unexpectedly.");
  } finally {
    clearTimeout(timer);
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
    await closed;
  }
}

async function main() {
  const done = shutdownSignal();
  const config = configuration();
  await preflight();
  const ports = [8545, 3000, 8080, config.port];
  if (new Set(ports).size !== ports.length) throw new StartupError("Bridge port conflicts with stack port " + config.port);
  const wsl = process.platform === "win32" || !spawnSync("wsl.exe", ["--status"], { stdio: "ignore", timeout: 5000 }).error;
  await checkPorts(ports, wsl);
  // Load CLI and its npm dependencies only after the missing-build diagnostic.
  const { startBridge } = await import("./index.ts");
  const run = async (shutdown: Promise<void>) => {
    const daemon = await startDaemon({ ttl: 3600 });
    try {
      const bridge = await startBridge(config, { QS_SIGNER_ENDPOINT: daemon.host, QS_SIGNER_TOKEN_FILE: daemon.tokenFile });
      try {
        const health = await fetch(config.url + "status?profile=demo", {
          headers: { "x-qs-token": config.token }, redirect: "error", signal: AbortSignal.timeout(15000),
        });
        const body = await health.json() as { code?: string };
        if (!health.ok && !(health.status === 404 && body.code === "PROFILE_NOT_FOUND")) {
          throw new StartupError("Bridge status check failed.");
        }
        console.log("QuantumSafe demo: " + config.url + "?profile=demo");
        console.log("x-qs-token: " + config.token);
        console.log("Ctrl+C stops the bridge, signer and local chain.");
        await Promise.race([shutdown, daemon.exited.then(() => { throw new StartupError("Signer exited unexpectedly."); })]);
      } finally { await bridge.stop(); }
    } finally { await daemon.stop(); }
  };
  try {
    if (wsl) await withStack(() => run(done));
    else await withNativeStack(exited => run(Promise.race([done, exited])));
  } finally {
    await verifyShutdown(ports, wsl);
  }
}

// WSL forwarding can briefly outlive the guest listener.
async function verifyShutdown(ports: number[], wsl: boolean) {
  for (let attempt = 0; ; attempt++) {
    try { await checkPorts(ports, wsl); break; }
    catch (error) {
      if (attempt >= 10) throw error;
      await delay(500);
    }
  }
  console.log("Demo ports free: " + ports.join(", "));
}

try { await main(); }
catch (error) {
  console.error(error instanceof StartupError || error instanceof TokenOverrideError ? error.message :
    "Demo failed. Check bridge settings, local signer, Cast, Anvil and Rundler per README.");
  process.exitCode = 1;
}
