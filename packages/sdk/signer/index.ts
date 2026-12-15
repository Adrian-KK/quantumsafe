import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { request as httpRequest } from "node:http";

import { ML_DSA_44, PUBLIC_KEY_BYTES, SIGNATURE_BYTES } from "../types/index.ts";
import type {
  KeyHandle, KeyInfo, PopConfirmation, PopRequest, SignatureResult, UserOpConfirmation, UserOpRequest,
} from "../types/index.ts";
import { decodeHex, operationDomain, pkHash, popDigest, signingDigest } from "./digest.ts";
import { recoveryCancelDigest, recoveryDigest } from "../recovery/index.ts";
import type { RecoveryCancelRequest, RecoveryContext, RecoveryRequest } from "../recovery/index.ts";

export type RecoverySigningInput = { context: RecoveryContext } & (
  | { kind: "guardian-approve" | "replacement-pop"; request: RecoveryRequest }
  | { kind: "guardian-cancel"; cancelRequest: RecoveryCancelRequest; queuedRequest: RecoveryRequest }
);

export type RecoveryConfirmation = RecoveryContext & {
  recoveryNonce: string; validAfter: number; validUntil: number;
} & (
  | { kind: "guardian-approve" | "replacement-pop"; newKeyHash: string }
  | { kind: "guardian-cancel"; queuedDigest: string }
);

export { encodePoP, encodeUserOp, pkHash, popDigest, signingDigest } from "./digest.ts";

const ERROR_CODES = [
  "invalid_request", "invalid_fields", "invalid_host", "browser_request_rejected", "json_required",
  "body_too_large", "unauthorized", "rate_limited", "invalid_handle", "key_not_found",
  "already_exists", "backup_confirmation_required", "invalid_keystore_record", "operation_failed",
  "key_hash_mismatch", "route_not_found", "invalid_response", "digest_mismatch", "transport", "token_file",
] as const;
export type SignerErrorCode = (typeof ERROR_CODES)[number];

export class SignerError extends Error {
  readonly code: SignerErrorCode;
  readonly status: number | undefined;

  constructor(code: SignerErrorCode, status?: number) {
    super(code.replaceAll("_", " "));
    this.name = "SignerError";
    this.code = code;
    this.status = status;
  }
}

function object(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new SignerError("invalid_response");
  }
  return value as Record<string, unknown>;
}

function responseBytes(value: unknown, size: number): Buffer {
  try {
    return decodeHex(value, size);
  } catch {
    throw new SignerError("invalid_response");
  }
}

function input<T>(parse: () => T): T {
  try {
    return parse();
  } catch {
    throw new SignerError("invalid_fields");
  }
}

function handleText(handle: KeyHandle): string {
  try {
    return decodeHex(handle, 16).toString("hex");
  } catch {
    throw new SignerError("invalid_handle");
  }
}

function keyInfo(value: unknown): KeyInfo {
  const item = object(value);
  const keyHandle = responseBytes(item.keyHandle, 16).toString("hex");
  const publicKey = responseBytes(item.publicKey, PUBLIC_KEY_BYTES);
  const hash = responseBytes(item.pkHash, 32);
  if (item.algorithm !== ML_DSA_44 || !pkHash(publicKey).equals(hash)) {
    throw new SignerError("invalid_response");
  }
  return { keyHandle, publicKey, pkHash: hash, algorithm: ML_DSA_44 };
}

function confirmationResult<T extends object>(
  value: unknown, expectedDigest: Buffer, expectedConfirmation: T,
): SignatureResult<T> {
  const response = object(value);
  const digest = responseBytes(response.digest, 32);
  const signature = responseBytes(response.signature, SIGNATURE_BYTES);
  if (!digest.equals(expectedDigest)) throw new SignerError("digest_mismatch");
  const displayed = object(response.confirmation);
  if (Object.entries(expectedConfirmation).some(([name, value]) => displayed[name] !== value)
    || Object.keys(expectedConfirmation).length !== Object.keys(displayed).length) {
    throw new SignerError("invalid_response");
  }
  return { digest, signature, confirmation: expectedConfirmation };
}

function binaryHex(value: Uint8Array, size: number): string {
  if (!(value instanceof Uint8Array) || value.byteLength !== size) {
    throw new SignerError("invalid_fields");
  }
  return Buffer.from(value).toString("hex");
}

async function readToken(path: string): Promise<string> {
  let raw: Buffer | undefined;
  try {
    const noFollow = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
    const file = await open(path, constants.O_RDONLY | noFollow);
    try {
      const info = await file.stat();
      if (!info.isFile() || info.size !== 64
        || (process.platform !== "win32" && (info.mode & 0o077) !== 0)) {
        throw new SignerError("token_file");
      }
      raw = await file.readFile();
      const value = raw.toString("latin1");
      if (value.length !== 64 || /[^0-9a-f]/u.test(value)) throw new SignerError("token_file");
      return value;
    } finally {
      await file.close();
    }
  } catch {
    throw new SignerError("token_file");
  } finally {
    raw?.fill(0);
  }
}

export class PQCSignerClient {
  #port: number;
  #tokenFile: string;

  constructor(endpoint: string, tokenFile: string) {
    const match = /^127\.0\.0\.1:([1-9][0-9]{0,4})$/u.exec(endpoint);
    const port = Number(match?.[1]);
    if (match?.[0] !== endpoint || !Number.isInteger(port) || port > 65535) throw new SignerError("invalid_host");
    this.#port = port;
    this.#tokenFile = tokenFile;
  }

  async health(): Promise<void> {
    if (object(await this.#request("GET", "/health")).status !== "ok") {
      throw new SignerError("invalid_response");
    }
  }

  async createKey(): Promise<KeyInfo> {
    return keyInfo(await this.#request("POST", "/v1/keys", {}));
  }

  async getKey(keyHandle: KeyHandle): Promise<KeyInfo> {
    const handle = handleText(keyHandle);
    const info = keyInfo(await this.#request("GET", "/v1/keys/" + handle));
    if (info.keyHandle !== handle) throw new SignerError("invalid_response");
    return info;
  }

  async listKeys(): Promise<KeyInfo[]> {
    const response = await this.#request("GET", "/v1/keys");
    if (!Array.isArray(response)) throw new SignerError("invalid_response");
    return response.map(keyInfo);
  }

  async signUserOp(keyHandle: KeyHandle, request: UserOpRequest): Promise<SignatureResult<UserOpConfirmation>> {
    const digest = input(() => signingDigest(request));
    const confirmation = {
      operation: operationDomain(request.operation), account: request.account, chainId: request.chainId,
      entryPoint: request.entryPoint, userOpHash: request.userOpHash, keyId: request.keyId,
      version: request.version, mode: request.mode,
      policyEpoch: request.policyEpoch, validAfter: request.validAfter, validUntil: request.validUntil,
    };
    return confirmationResult(await this.#request("POST", "/v1/sign/userop", {
      keyHandle: handleText(keyHandle), request,
    }), digest, confirmation);
  }

  async signPoP(keyHandle: KeyHandle, request: PopRequest): Promise<SignatureResult<PopConfirmation>> {
    const digest = input(() => popDigest(request));
    const confirmation = {
      operation: operationDomain(request.operation), account: request.account, chainId: request.chainId,
      pkHash: request.pkHash, targetKeyId: request.targetKeyId, targetKeyVersion: request.targetKeyVersion,
      policyEpoch: request.policyEpoch,
    };
    return confirmationResult(await this.#request("POST", "/v1/sign/pop", {
      keyHandle: handleText(keyHandle), request,
    }), digest, confirmation);
  }

  async signRecovery(keyHandle: KeyHandle, value: RecoverySigningInput): Promise<SignatureResult<RecoveryConfirmation>> {
    const body = input(() => structuredClone(value));
    const digest = input(() => {
      if (Object.keys(body).length !== (body.kind === "guardian-cancel" ? 4 : 3)) throw new TypeError();
      // Guardian votes always use ML-DSA. Slot 1 possession is proved locally.
      if (body.kind === "replacement-pop" && body.request.targetSlot !== 2) throw new TypeError();
      switch (body.kind) {
        case "guardian-cancel":
          if (body.queuedRequest.mode !== body.cancelRequest.mode ||
            body.queuedRequest.recoveryNonce !== body.cancelRequest.recoveryNonce ||
            recoveryDigest(body.context, body.queuedRequest).toString("hex") !== body.cancelRequest.queuedRecoveryDigest) {
            throw new TypeError();
          }
          return recoveryCancelDigest(body.context, body.cancelRequest);
        case "guardian-approve": case "replacement-pop": return recoveryDigest(body.context, body.request);
        default: throw new TypeError();
      }
    });
    const { recoveryNonce, validAfter, validUntil } = body.kind === "guardian-cancel" ? body.cancelRequest : body.request;
    const confirmation: RecoveryConfirmation = {
      ...body.context, recoveryNonce, validAfter, validUntil,
      ...(body.kind === "guardian-cancel"
        ? { kind: body.kind, queuedDigest: body.cancelRequest.queuedRecoveryDigest }
        : { kind: body.kind, newKeyHash: body.request.newKeyHash }),
    };
    return confirmationResult(await this.#request("POST", "/v1/sign/recovery", {
      keyHandle: handleText(keyHandle), ...body,
    }), digest, confirmation);
  }

  async verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
    const result = object(await this.#request("POST", "/v1/verify", {
      publicKey: binaryHex(publicKey, PUBLIC_KEY_BYTES), message: binaryHex(message, 32),
      signature: binaryHex(signature, SIGNATURE_BYTES),
    }));
    if (typeof result.valid !== "boolean") throw new SignerError("invalid_response");
    return result.valid;
  }

  async exportEncryptedBackup(keyHandle: KeyHandle, confirm: "export encrypted backup"): Promise<string> {
    const handle = handleText(keyHandle);
    const value = object(await this.#request("POST", "/v1/keys/" + handle + "/backup", { confirm }));
    if (value.encryptedBackup !== handle + ".qsbak") throw new SignerError("invalid_response");
    return value.encryptedBackup;
  }

  async #request(method: "GET" | "POST", path: string, body?: object): Promise<unknown> {
    const token = await readToken(this.#tokenFile);
    const bytes = body === undefined ? undefined : input(() => Buffer.from(JSON.stringify(body)));
    if (bytes && bytes.length > 64 * 1024) throw new SignerError("body_too_large");
    const response = await new Promise<{ status: number; body: unknown }>((resolve, reject) => {
      const request = httpRequest({
        hostname: "127.0.0.1", port: this.#port, path, method, agent: false,
        signal: AbortSignal.timeout(15000),
        headers: {
          authorization: "Bearer " + token, "content-type": "application/json",
          ...(bytes === undefined ? {} : { "content-length": bytes.length }),
        },
      }, (response) => {
        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > 1024 * 1024) {
            reject(new SignerError("invalid_response"));
            response.destroy();
            return;
          }
          chunks.push(chunk);
        });
        response.on("error", () => reject(new SignerError("transport")));
        response.on("end", () => {
          if (response.headers["content-type"] !== "application/json") {
            reject(new SignerError("invalid_response"));
            return;
          }
          try {
            resolve({ status: response.statusCode ?? 0, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) });
          } catch {
            reject(new SignerError("invalid_response"));
          }
        });
      });
      request.on("error", () => reject(new SignerError("transport")));
      request.end(bytes);
    });
    if (response.status < 200 || response.status >= 300) {
      const error = object(object(response.body).error).code;
      const code = ERROR_CODES.find((candidate) => candidate === error) ?? "invalid_response";
      throw new SignerError(code, response.status);
    }
    return response.body;
  }
}
