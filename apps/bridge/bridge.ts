import { timingSafeEqual } from "node:crypto";
import { readFile, realpath, stat } from "node:fs/promises";
import { createServer } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import { extname, join, sep } from "node:path";
import type { Actions } from "../cli/actions.ts";
import { networkError } from "../cli/chain.ts";
import { address, CliError, profileName, reportError, storageMode, wei } from "../cli/local.ts";
import type { RecoveryAction } from "./recovery.ts";

type Intent = {
  [K in "create" | "send" | "manage"]: (...args: Parameters<Actions[K]>) => Promise<unknown>;
} & {
  status(name: string): Promise<{ mode: string; deployed: boolean }>;
};
type Dependencies = {
  actions: Intent;
  recovery: {
    status(name: string): Promise<unknown>;
    mutate(name: string, action: RecoveryAction, seconds?: number, slot?: 1 | 2): Promise<unknown>;
    isLost(name: string): boolean;
  };
  assertBundler: () => Promise<void>;
  token: string;
  webRoot: string;
};

const fields = {
  "/account/create": ["mode", "deploy"],
  "/send": ["to", "valueWei"],
  "/guardian": ["index", "algorithm"],
  "/rotate": ["algorithm"],
  "/register": [],
  "/migrate": ["expectedMode"],
  "/recovery/start": ["slot"],
  "/recovery/finalize": [],
  "/recovery/cancel": [],
  "/recovery/expire": [],
  "/recovery/simulate-lost": [],
  "/recovery/time-warp": ["seconds"],
};
type Route = keyof typeof fields;
const limit = 16 * 1024;
const bad = () => new CliError("INVALID_REQUEST", "Expected a JSON object with only the documented fields.");
const missing = () => new CliError("NOT_FOUND", "Route not found.");

async function readBody(req: IncomingMessage, allowed: string[]) {
  if (!/^application\/json(?:\s*;\s*charset\s*=\s*"?utf-8"?)?$/iu.test(req.headers["content-type"] ?? "")) {
    throw new CliError("JSON_REQUIRED", "Use application/json.");
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > limit) throw new CliError("BODY_TOO_LARGE", "Request exceeds 16 KiB.");
    chunks.push(chunk);
  }
  let body: unknown;
  try { body = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks))); }
  catch { throw bad(); }
  if (!body || typeof body !== "object" || Array.isArray(body) ||
      Object.keys(body).some(key => key !== "profile" && !allowed.includes(key))) throw bad();
  return body as Record<string, unknown>;
}

function profile(value: unknown = "demo") {
  if (typeof value !== "string") throw bad();
  return profileName(value);
}

// Validate before joining the queue. No input object is forwarded as a key source.
function mutation({ actions, recovery }: Dependencies, route: Route, body: Record<string, unknown>) {
  const name = profile(body.profile);
  const { mode = "B", deploy = true, to, valueWei, index, algorithm = "ml-dsa-44" } = body;
  switch (route) {
    case "/recovery/start": {
      const { slot } = body;
      if (slot !== undefined && slot !== 1 && slot !== 2) {
        throw new CliError("INVALID_SLOT", "Recovery slot must be the integer 1 or 2.");
      }
      return () => recovery.mutate(name, "start", undefined, slot);
    }
    case "/recovery/finalize": case "/recovery/cancel":
    case "/recovery/expire": case "/recovery/simulate-lost": case "/recovery/time-warp": {
      const seconds = body.seconds;
      if (route === "/recovery/time-warp" && (typeof seconds !== "number" || !Number.isSafeInteger(seconds) ||
          seconds < 1 || seconds > 2592001)) throw bad();
      return () => recovery.mutate(name, route.slice(10) as RecoveryAction, seconds as number | undefined);
    }
    case "/account/create": {
      if (typeof deploy !== "boolean") throw bad();
      const storage = storageMode(mode);
      return () => actions.create(name, storage, deploy, {});
    }
    case "/send": {
      if (typeof to !== "string" || typeof valueWei !== "string") throw bad();
      let target, amount;
      try { target = address(to); }
      catch { throw new CliError("INVALID_ADDRESS", "Expected a 20-byte address."); }
      try { amount = wei(valueWei); }
      catch (error) {
        if (error instanceof CliError) throw error;
        throw new CliError("INVALID_VALUE", "Value exceeds uint256.");
      }
      return () => actions.send(name, target, amount, {});
    }
    case "/register": return () => actions.manage("register", name, {});
    case "/migrate": {
      const { expectedMode } = body;
      if (expectedMode !== "LEGACY" && expectedMode !== "HYBRID") {
        throw new CliError("INVALID_REQUEST", "expectedMode must be LEGACY or HYBRID.");
      }
      // Read inside the queue so a previous tab's migration is already visible.
      return async () => {
        const status = await actions.status(name);
        if (!status.deployed) throw new CliError("ACCOUNT_NOT_DEPLOYED", "Deploy this account before migrating.");
        if (status.mode !== expectedMode) {
          throw new CliError("MODE_MISMATCH", "Account mode changed. Refresh status before migrating.");
        }
        return actions.manage("migrate", name, {});
      };
    }
    case "/guardian":
    case "/rotate":
      if (algorithm !== "ml-dsa-44" && algorithm !== "ecdsa") {
        throw new CliError("INVALID_ALGORITHM", "Select ml-dsa-44 or ecdsa.");
      }
      if (route === "/rotate") return () => actions.manage("rotate", name, { algorithm });
      if (index !== 0 && index !== 1 && index !== 2) {
        throw new CliError("INVALID_GUARDIAN", "Guardian index must be 0, 1 or 2.");
      }
      return () => actions.manage("guardian", name, { index, algorithm });
  }
}

const mime = new Map(Object.entries({
  ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png",
  ".ico": "image/x-icon", ".jpg": "image/jpeg", ".webp": "image/webp", ".woff2": "font/woff2",
}));

async function serve(res: ServerResponse, raw: string, { webRoot, token }: Dependencies) {
  try {
    const name = raw === "/" ? "index.html" : decodeURIComponent(raw.slice(1));
    if (!raw.startsWith("/") || name.split("/").some(part =>
      !/^[\w-][\w.-]*$/u.test(part) || part.endsWith(".") || /^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/iu.test(part))) throw missing();
    const type = mime.get(extname(name));
    if (!type) throw missing();
    const root = await realpath(webRoot);
    const file = await realpath(join(root, name));
    if (!file.startsWith(root + sep) || !(await stat(file)).isFile()) throw missing();
    const bytes = await readFile(file);
    res.setHeader("Content-Type", type);
    if (name !== "index.html") return res.end(bytes);
    const html = bytes.toString("utf8");
    const placeholder = "__QS_BRIDGE_TOKEN__";
    const meta = '<meta name="qs-bridge-token" content="' + token + '">';
    res.end(html.includes(placeholder) ? html.replaceAll(placeholder, token) : html.replace(/<\/head>/iu, meta + "\n$&"));
  } catch { throw missing(); }
}

function httpStatus(code: string) {
  switch (code) {
    case "UNAUTHORIZED": return 401;
    case "FORBIDDEN": return 403;
    case "NOT_FOUND": case "PROFILE_NOT_FOUND": return 404;
    case "BODY_TOO_LARGE": return 413;
    case "JSON_REQUIRED": return 415;
    case "network": case "transport": case "timeout": case "token_file": case "unauthorized":
    case "rate_limited": case "SIGNER_CONFIG": case "LOCAL_ANVIL_REQUIRED": case "ENTRYPOINT":
    case "MISSING_ARTIFACT": case "SETUP_TIMEOUT": case "RECEIPT_TIMEOUT": return 503;
    case "invalid_response": case "http_status": case "response_too_large": return 502;
    case "CLI_FAILURE": case "KEYSTORE_PERMISSIONS": return 500;
    default: return code.startsWith("INVALID_") ? 400 : 409;
  }
}

function json(res: ServerResponse, status: number, value: unknown) {
  const data = JSON.stringify(value, (key, v: unknown) =>
    ["mldsaKeyHandle", "keyHandle", "guardianKeys", "pendingRecovery"].includes(key) ? undefined :
      typeof v === "bigint" ? v.toString() : v);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(data);
}

function failure(res: ServerResponse, error: unknown) {
  const result = reportError(networkError(error));
  // Upstream RPC messages may contain arbitrary text, including local paths.
  if ("rpcCode" in result || /[\\/\r\n]|[0-9a-f]{64}/iu.test(result.reason)) {
    result.reason = "Local operation failed. Check the error code.";
  }
  json(res, httpStatus(result.code), result);
}

export function createBridge(deps: Dependencies) {
  if (!/^(?:[0-9a-f]{2}){32,}$/iu.test(deps.token)) throw new Error("Invalid bridge token");
  const secret = Buffer.from(deps.token);
  let queue = Promise.resolve();
  async function handle(req: IncomingMessage, res: ServerResponse) {
    const { host, origin } = req.headers;
    const port = req.socket.localPort;
    if (req.headersDistinct.host?.length !== 1 ||
        (host !== "127.0.0.1:" + port && host !== "localhost:" + port) ||
        (origin !== undefined && origin !== "http://" + host)) {
      throw new CliError("FORBIDDEN", "Invalid Host or Origin.");
    }
    const [path = "", query] = (req.url ?? "").split(/\?(.*)/su);
    const status = req.method === "GET" && (path === "/status" || path === "/recovery/status");
    if (!status && req.method === "GET") return serve(res, path, deps);
    if (!status && (req.method !== "POST" || !Object.hasOwn(fields, path))) throw missing();
    const supplied = Buffer.from(req.headers["x-qs-token"]?.toString() ?? "");
    if (supplied.length !== secret.length || !timingSafeEqual(supplied, secret)) {
      throw new CliError("UNAUTHORIZED", "A valid bridge token is required.");
    }
    if (status) {
      const params = new URLSearchParams(query);
      if (params.size > 1 || (params.size && !params.has("profile")) || req.headers["transfer-encoding"] ||
          Number(req.headers["content-length"] ?? 0) !== 0) throw bad();
      const name = profile(params.get("profile") ?? undefined);
      return json(res, 200, path === "/status" ? await deps.actions.status(name) : await deps.recovery.status(name));
    }
    if (query !== undefined) throw bad();
    const route = path as Route;
    const body = await readBody(req, fields[route]);
    const run = mutation(deps, route, body);
    const result = queue.then(async () => {
      if (!route.startsWith("/recovery/")) {
        if (route !== "/account/create" && deps.recovery.isLost(profile(body.profile))) {
          throw new CliError("MAIN_KEY_LOST", "Simulated lost main key. Complete recovery before sending or managing this account.");
        }
        await deps.assertBundler();
      }
      return run();
    });
    queue = result.then(() => {}, () => {});
    json(res, 200, await result);
  }

  // Limit receipt of headers/body only. Losing a socket must never cancel an accepted UserOp.
  const server = createServer({ headersTimeout: 10_000, requestTimeout: 30_000 }, (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    handle(req, res).catch(error => {
      if (!req.complete) res.setHeader("Connection", "close");
      req.resume();
      failure(res, error);
    });
  });
  return {
    server,
    async stop() {
      await new Promise<void>(resolve => server.close(() => resolve()));
      await queue;
    },
  };
}
