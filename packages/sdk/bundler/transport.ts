import { request } from "node:http";
import { decodeBundlerError, object } from "./errors.ts";
import type { DecodedRpcError } from "./errors.ts";

export type TransportCode = "timeout" | "network" | "http_status" | "response_too_large" | "invalid_response";

export class RpcTransportError extends Error {
  readonly code: TransportCode;
  readonly method: string;
  readonly status: number | undefined;

  constructor(method: string, code: TransportCode, status?: number) {
    super(`${method}: ${code}${status === undefined ? "" : ` (${status})`}`);
    this.name = "RpcTransportError";
    this.code = code;
    this.method = method;
    this.status = status;
  }
}

export class RpcError extends Error {
  readonly method: string;
  readonly code: number;
  readonly decoded: DecodedRpcError;

  constructor(method: string, decoded: DecodedRpcError) {
    super(`${method}: ${decoded.message}`);
    this.name = "RpcError";
    this.method = method;
    this.code = decoded.code;
    this.decoded = decoded;
  }
}

export interface RpcClient {
  call(method: string, params: readonly unknown[]): Promise<unknown>;
}

const maxBytes = 2 * 1024 * 1024;

export class LoopbackRpcClient implements RpcClient {
  readonly #port: string;
  readonly #path: string;
  readonly #timeoutMs: number;
  #id = 0;

  constructor(endpoint: string, timeoutMs = 15_000) {
    const url = new URL(endpoint);
    if (!/^http:\/\/127\.0\.0\.1(?=[:/?]|$)/u.test(endpoint) || url.hostname !== "127.0.0.1" ||
      url.protocol !== "http:" || url.username || url.password || url.hash) {
      throw new TypeError("RPC endpoint must use HTTP at 127.0.0.1");
    }
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2_147_483_647) {
      throw new RangeError("Invalid RPC timeout");
    }
    this.#port = url.port || "80";
    this.#path = url.pathname + url.search;
    this.#timeoutMs = timeoutMs;
  }

  async call(method: string, params: readonly unknown[]): Promise<unknown> {
    const id = ++this.#id;
    const body = JSON.stringify({ jsonrpc: "2.0", id, method, params });
    const response = await new Promise<unknown>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout>;
      const fail = (code: TransportCode, status?: number) => {
        clearTimeout(timer);
        reject(new RpcTransportError(method, code, status));
      };
      const req = request({
        hostname: "127.0.0.1", port: this.#port, path: this.#path, method: "POST", agent: false,
        headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) },
      }, (res) => {
        const status = res.statusCode ?? 0;
        if (status < 200 || status >= 300) {
          fail("http_status", status);
          res.destroy();
          return;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > maxBytes) {
            fail("response_too_large");
            res.destroy();
            return;
          }
          chunks.push(chunk);
        });
        res.on("error", () => fail("network"));
        res.on("aborted", () => fail("network"));
        res.on("end", () => {
          clearTimeout(timer);
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
          } catch {
            fail("invalid_response");
          }
        });
      });
      timer = setTimeout(() => {
        fail("timeout");
        req.destroy();
      }, this.#timeoutMs);
      req.on("error", () => fail("network"));
      req.end(body);
    });

    const payload = object(response);
    if (payload?.jsonrpc !== "2.0" || payload.id !== id ||
      Object.hasOwn(payload, "result") === Object.hasOwn(payload, "error")) {
      throw new RpcTransportError(method, "invalid_response");
    }
    if (Object.hasOwn(payload, "result")) return payload.result;
    const error = object(payload.error);
    if (typeof error?.code !== "number" || !Number.isSafeInteger(error.code) || typeof error.message !== "string") {
      throw new RpcTransportError(method, "invalid_response");
    }
    throw new RpcError(method, decodeBundlerError({ code: error.code, message: error.message, data: error.data }));
  }
}
