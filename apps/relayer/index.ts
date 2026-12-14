import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import { LoopbackRpcClient } from "../../packages/sdk/bundler/transport.ts";
import { bytes, hex } from "../../packages/sdk/userop/abi.ts";
import { gasAccount } from "./gas.ts";
import { createRelay, RelayError } from "./relay.ts";
import type { Options } from "./relay.ts";

const host = "127.0.0.1";
const limit = 16 * 1024;

export function configuration(env: NodeJS.ProcessEnv) {
  const key = env.QS_RELAYER_KEY;
  delete env.QS_RELAYER_KEY;
  if (env.QS_RELAYER_TOKEN !== undefined) throw new Error("Token override forbidden");
  const port = env.QS_RELAYER_PORT ?? "4174";
  const gas = env.QS_RELAYER_GAS_LIMIT ?? "5000000";
  if (!/^[1-9]\d{0,4}$/u.test(port) || Number(port) > 65535 ||
      !/^[1-9]\d{0,7}$/u.test(gas) || Number(gas) > 60_000_000) throw new Error("Invalid port or gas limit");
  const accounts = env.QS_RELAYER_ALLOWLIST?.trim();
  const allow = new Set(accounts ? accounts.split(",").map(x => hex(bytes(x.trim(), 20))) : []);
  const rpc = new LoopbackRpcClient(env.QS_RELAYER_RPC_URL ?? "http://127.0.0.1:8545");
  return { port: Number(port), rpc, allow, gasLimit: BigInt(gas), gas: gasAccount(env.QS_RELAYER_FROM, key) };
}

// Mirror the bridge's local transport guards without sharing its lifecycle or credentials.
async function readBody(req: IncomingMessage) {
  if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/iu.test(req.headers["content-type"] ?? "") ||
      req.headersDistinct["content-type"]?.length !== 1) throw new RelayError(415, "json_required");
  if (Number(req.headers["content-length"]) > limit) throw new RelayError(413, "body_too_large");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > limit) throw new RelayError(413, "body_too_large");
    chunks.push(chunk);
  }
  try { return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks))) as unknown; }
  catch { throw new RelayError(400, "invalid_json"); }
}

function json(res: ServerResponse, status: number, value: unknown) {
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff", "Cross-Origin-Resource-Policy": "same-origin" });
  res.end(JSON.stringify(value));
}

export function createRelayer(options: Options) {
  const relay = createRelay(options);
  const token = randomBytes(32).toString("hex");
  const secret = Buffer.from(token);
  let started = performance.now();
  let count = 0;
  async function handle(req: IncomingMessage) {
    const { host: authority, origin } = req.headers;
    const port = req.socket.localPort;
    if (req.headersDistinct.host?.length !== 1 ||
      (authority !== host + ":" + port && authority !== "localhost:" + port) ||
      (origin !== undefined && origin !== "http://" + authority)) throw new RelayError(403, "forbidden");
    const supplied = Buffer.from(req.headers["x-qs-token"]?.toString() ?? "");
    if (supplied.length !== secret.length || !timingSafeEqual(secret, supplied)) throw new RelayError(401, "unauthorized");
    if (performance.now() - started >= 10_000) { started = performance.now(); count = 0; }
    if (++count > 60) throw new RelayError(429, "rate_limited");
    const url = req.url ?? "";
    const status = /^\/recovery\/status\?account=(0x[0-9a-fA-F]{40})$/u.exec(url);
    if (req.method === "GET" && status && !req.headers["transfer-encoding"] && !Number(req.headers["content-length"] ?? 0)) {
      return relay.status(status[1]!);
    }
    const route = /^\/recovery\/(approve|finalize|cancel|expire)$/u.exec(url);
    if (req.method !== "POST" || !route) throw new RelayError(404, "not_found");
    return relay.mutate(route[1]!, await readBody(req));
  }

  const server = createServer({ headersTimeout: 10_000, requestTimeout: 30_000 }, (req, res) => {
    handle(req).then(value => json(res, 200, value)).catch(error => {
      if (!req.complete) res.setHeader("Connection", "close");
      req.resume();
      const issue = error instanceof RelayError ? error : new RelayError(502, "rpc_failure");
      json(res, issue.status, { error: { code: issue.message, ...issue.details } });
    });
  });
  return {
    token,
    listen(port: number) {
      return new Promise<number>((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, host, () => {
          const address = server.address();
          if (address && typeof address !== "string") resolve(address.port);
        });
      });
    },
    async stop() {
      await new Promise<void>(resolve => server.close(() => resolve()));
      await relay.drain();
      options.gas.destroy();
    },
  };
}

if (import.meta.main) {
  try {
    const config = configuration(process.env);
    const app = createRelayer(config);
    await app.listen(config.port);
    console.log(JSON.stringify({ url: "http://" + host + ":" + config.port, token: app.token }));
    const stop = () => { void app.stop(); };
    process.once("SIGINT", stop);
    process.once("SIGTERM", stop);
  } catch {
    console.error("Relayer startup failed. Check gas account, RPC, port, allowlist and unset QS_RELAYER_TOKEN.");
    process.exitCode = 1;
  }
}
