import { randomBytes } from "node:crypto";
import { resolve } from "node:path";

export const root = resolve(import.meta.dirname, "../..");
export const host = "127.0.0.1";

export class TokenOverrideError extends Error {
  constructor() {
    super("Unset QS_BRIDGE_TOKEN. The bridge generates a fresh token on each launch.");
  }
}

export function configuration() {
  delete process.env.QS_ECDSA_KEY;
  delete process.env.QS_NEW_ECDSA_KEY;
  if (process.env.QS_BRIDGE_TOKEN !== undefined) {
    delete process.env.QS_BRIDGE_TOKEN;
    throw new TokenOverrideError();
  }
  const raw = process.env.QS_BRIDGE_PORT ?? "4173";
  if (!/^[1-9]\d{0,4}$/u.test(raw) || Number(raw) > 65535) throw new Error("Invalid QS_BRIDGE_PORT");
  return { token: randomBytes(32).toString("hex"), port: Number(raw), url: "http://" + host + ":" + raw + "/" };
}

export function shutdownSignal() {
  const stop = Promise.withResolvers<void>();
  process.on("SIGINT", () => stop.resolve());
  process.on("SIGTERM", () => stop.resolve());
  // Some Windows terminal hosts suppress Ctrl+C in a child process group.
  if (process.platform === "win32") process.on("SIGBREAK", () => stop.resolve());
  return stop.promise;
}
