import { randomBytes } from "node:crypto";
import { resolve } from "node:path";

export const root = resolve(import.meta.dirname, "../..");
export const host = "127.0.0.1";

export function configuration() {
  delete process.env.QS_ECDSA_KEY;
  delete process.env.QS_NEW_ECDSA_KEY;
  const configured = process.env.QS_BRIDGE_TOKEN;
  const token = configured ?? randomBytes(32).toString("hex");
  delete process.env.QS_BRIDGE_TOKEN;
  const raw = process.env.QS_BRIDGE_PORT ?? "4173";
  if (!/^[1-9]\d{0,4}$/u.test(raw) || Number(raw) > 65535) throw new Error("Invalid QS_BRIDGE_PORT");
  if (!/^(?:[0-9a-f]{2}){32,}$/iu.test(token)) throw new Error("Invalid QS_BRIDGE_TOKEN");
  return { token, generated: configured === undefined, port: Number(raw), url: "http://" + host + ":" + raw + "/" };
}

export function shutdownSignal() {
  const stop = Promise.withResolvers<void>();
  process.on("SIGINT", () => stop.resolve());
  process.on("SIGTERM", () => stop.resolve());
  // Some Windows terminal hosts suppress Ctrl+C in a child process group.
  if (process.platform === "win32") process.on("SIGBREAK", () => stop.resolve());
  return stop.promise;
}
