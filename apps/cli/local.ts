import { randomBytes, randomUUID } from "node:crypto";
import { mkdir, open, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { SignerError } from "../../packages/sdk/signer/index.ts";
import { decodeHex } from "../../packages/sdk/signer/digest.ts";
import { createLocalEcdsaSigner } from "../../packages/sdk/wallet/index.ts";
import { bytes, hex, quantity, rpcQuantity, uint } from "../../packages/sdk/userop/abi.ts";
import type { RpcHex } from "../../packages/sdk/types/index.ts";

export type StorageMode = "A" | "B";
export type LocalSigner = ReturnType<typeof createLocalEcdsaSigner>;
export const profileFields = [
  "account", "storageMode", "chainId", "entryPoint", "factory", "validator",
  "mldsaKeyHandle", "mldsaPkHash", "ecdsaAddress",
] as const;

export interface Profile {
  account: RpcHex;
  storageMode: StorageMode;
  chainId: RpcHex;
  entryPoint: RpcHex;
  factory: RpcHex;
  validator: RpcHex;
  mldsaKeyHandle: string | null;
  mldsaPkHash: RpcHex;
  ecdsaAddress: RpcHex;
}

export class CliError extends Error {
  readonly code: string;
  readonly details: object | undefined;

  constructor(code: string, message: string, details?: object) {
    super(message);
    this.code = code;
    this.details = details;
  }
}

export const address = (value: unknown) => hex(bytes(value, 20));
export const hash = (value: unknown) => hex(bytes(value, 32));
export const handle = (value: unknown) => decodeHex(value, 16).toString("hex");
export function storageMode(value: unknown): StorageMode {
  if (value !== "A" && value !== "B") throw new CliError("INVALID_MODE", "Storage mode must be A or B.");
  return value;
}

export function wei(value: string): bigint {
  if (!/^(?:0|[1-9][0-9]{0,77})$/u.test(value)) {
    throw new CliError("INVALID_VALUE", "Value must be a nonnegative decimal integer in wei.");
  }
  return uint(BigInt(value));
}

export function profileName(value: string): string {
  if (!/^[a-z0-9][a-z0-9_-]{0,63}$/u.test(value) ||
      /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])$/u.test(value)) {
    throw new CliError("INVALID_PROFILE", "Use a lowercase profile name with letters, digits, underscores or hyphens.");
  }
  return value;
}

export const localRoot = resolve(".quantumsafe-local");
const profiles = join(localRoot, "profiles");
const keys = join(localRoot, "keystore");
const profilePath = (name: string) => join(profiles, profileName(name) + ".json");
const keyPath = (owner: RpcHex) => join(keys, address(owner) + ".key");

export function parseProfile(value: unknown): Profile {
  const p = value as Record<string, unknown> | null;
  if (!p || typeof p !== "object" || Object.keys(p).length !== profileFields.length ||
      !profileFields.every((field) => Object.hasOwn(p, field))) {
    throw new CliError("INVALID_PROFILE", "Expected the public profile fields.");
  }
  return {
    account: address(p.account), storageMode: storageMode(p.storageMode), chainId: rpcQuantity(quantity(p.chainId)),
    entryPoint: address(p.entryPoint), factory: address(p.factory), validator: address(p.validator),
    mldsaKeyHandle: p.mldsaKeyHandle === null ? null : handle(p.mldsaKeyHandle),
    mldsaPkHash: hash(p.mldsaPkHash), ecdsaAddress: address(p.ecdsaAddress),
  };
}

async function atomicJson(path: string, value: object) {
  const staging = path + "." + randomUUID() + ".tmp";
  try {
    await writeFile(staging, JSON.stringify(value, null, 2) + "\n", { flag: "wx", mode: 0o600 });
    await rename(staging, path);
  } finally {
    await rm(staging, { force: true });
  }
}

export async function readProfile(name: string): Promise<Profile | undefined> {
  try {
    return parseProfile(JSON.parse(await readFile(profilePath(name), "utf8")));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw new CliError("INVALID_PROFILE", "The local profile could not be read.");
  }
}

export async function saveProfile(name: string, profile: Profile) {
  await mkdir(profiles, { recursive: true, mode: 0o700 });
  await atomicJson(profilePath(name), parseProfile(profile));
}

function decodeSecret(value: string) {
  const key = value.trim().replace(/^0x/iu, "").toLowerCase();
  if (!/^[\da-f]{64}$/u.test(key)) throw new CliError("INVALID_ECDSA", "Expected a 32-byte test ECDSA key.");
  return Buffer.from(key, "hex");
}

async function keyFile(path: string) {
  const file = await open(path, "r");
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.size > 70 || (process.platform !== "win32" && (stat.mode & 0o077) !== 0)) {
      throw new CliError("INVALID_KEY_FILE", "Use a private, local test-key file.");
    }
    const body = await file.readFile();
    try { return decodeSecret(body.toString("ascii")); } finally { body.fill(0); }
  } finally {
    await file.close();
  }
}

async function stdinKey() {
  if (process.stdin.isTTY) throw new CliError("INVALID_ECDSA", "Pipe the test key to --ecdsa-stdin.");
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for await (const raw of process.stdin) {
      const chunk = Buffer.from(raw);
      chunks.push(chunk);
      size += chunk.length;
      if (size > 70) throw new CliError("INVALID_ECDSA", "Expected one 32-byte test key on stdin.");
    }
    const body = Buffer.concat(chunks);
    try { return decodeSecret(body.toString("ascii")); } finally { body.fill(0); }
  } finally {
    for (const chunk of chunks) chunk.fill(0);
  }
}

export async function withEcdsa<T>(
  options: { stdin?: boolean | undefined; file?: string | undefined; expected?: RpcHex; generate?: boolean; replacement?: boolean },
  action: (signer: LocalSigner) => Promise<T>,
): Promise<T> {
  const env = options.replacement ? "QS_NEW_ECDSA_KEY" : "QS_ECDSA_KEY";
  const value = process.env[env];
  if (Number(Boolean(value)) + Number(Boolean(options.stdin)) + Number(Boolean(options.file)) > 1) {
    throw new CliError("ECDSA_SOURCE", "Select one test ECDSA source.");
  }
  let key: Uint8Array;
  try {
    key = options.stdin ? await stdinKey() : options.file ? await keyFile(options.file) : value !== undefined
      ? decodeSecret(value) : options.expected ? await keyFile(keyPath(options.expected))
        : options.generate ? secp256k1.utils.randomSecretKey()
          : (() => { throw new CliError("ECDSA_SOURCE", "Supply a local test ECDSA signing source."); })();
  } catch (error) {
    if (error instanceof CliError) throw error;
    throw new CliError("ECDSA_SOURCE", "The local test ECDSA signing source could not be opened.");
  }
  let signer: LocalSigner | undefined;
  try {
    signer = createLocalEcdsaSigner(key);
    if (options.expected && signer.address !== options.expected) {
      throw new CliError("ECDSA_MISMATCH", "The test ECDSA key does not match the on-chain signer.");
    }
    if (options.generate) {
      await mkdir(keys, { recursive: true, mode: 0o700 });
      try {
        await writeFile(keyPath(signer.address), Buffer.from(key).toString("hex") + "\n", { flag: "wx", mode: 0o600 });
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      }
    }
    return await action(signer);
  } finally {
    signer?.destroy();
    key.fill(0);
  }
}

export function newSalt(p: Pick<Profile, "mldsaKeyHandle">) {
  return Buffer.concat([Buffer.from(handle(p.mldsaKeyHandle), "hex"), Buffer.alloc(16)]);
}

export const factoryFile = (mode: StorageMode) => join(localRoot, "factory-" + mode + ".json");
export async function rememberFactory(mode: StorageMode, factory: RpcHex) {
  await mkdir(localRoot, { recursive: true, mode: 0o700 });
  await atomicJson(factoryFile(mode), { factory });
}

export async function knownFactory(mode: StorageMode): Promise<RpcHex | undefined> {
  try {
    return address(JSON.parse(await readFile(factoryFile(mode), "utf8")).factory);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw new CliError("INVALID_FACTORY", "The saved local factory address is invalid.");
  }
}

export const disposableName = () => "demo-" + randomBytes(8).toString("hex");

export function reportError(error: unknown) {
  if (error instanceof CliError) {
    return { code: error.code, reason: error.message, ...error.details };
  }
  if (error instanceof SignerError) return { code: error.code, reason: error.message };
  return { code: "CLI_FAILURE", reason: "Invalid input or an unexpected local CLI error." };
}
