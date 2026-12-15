import { execFile } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdir, open, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { SignerError } from "../../packages/sdk/signer/index.ts";
import { recoveryContext, recoveryDigest } from "../../packages/sdk/recovery/index.ts";
import type { RecoveryRequest } from "../../packages/sdk/recovery/index.ts";
import { decodeHex, keccak } from "../../packages/sdk/signer/digest.ts";
import { createLocalEcdsaSigner } from "../../packages/sdk/wallet/index.ts";
import { bytes, hex, quantity, rpcQuantity, uint } from "../../packages/sdk/userop/abi.ts";
import type { RpcHex } from "../../packages/sdk/types/index.ts";

export type StorageMode = "A" | "B";
export type LocalSigner = ReturnType<typeof createLocalEcdsaSigner>;
export const profileFields = [
  "account", "storageMode", "chainId", "entryPoint", "factory", "validator",
  "mldsaKeyHandle", "mldsaPkHash", "ecdsaAddress",
] as const;

type PendingRecovery = { request: RecoveryRequest; approvals: number } &
  ({ keyHandle: string } | { ecdsaAddress: RpcHex });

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
  guardianKeys?: ({ keyHandle: string; pkHash: RpcHex } | null)[];
  pendingRecovery?: PendingRecovery;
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

const restrictWindowsKeystore = String.raw`
$ErrorActionPreference = 'Stop'
$user = [Security.Principal.WindowsIdentity]::GetCurrent().User
$sid = '*' + $user.Value
$icacls = Join-Path $env:SystemRoot 'System32/icacls.exe'

function Test-OwnerOnly($acl, $flags) {
  $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
  return ($acl.GetOwner([Security.Principal.SecurityIdentifier]) -eq $user -and $acl.AreAccessRulesProtected -and
    $rules.Count -eq 1 -and $rules[0].IdentityReference -eq $user -and $rules[0].AccessControlType -eq 'Allow' -and
    $rules[0].FileSystemRights -eq 'FullControl' -and $rules[0].InheritanceFlags.ToString() -eq $flags -and
    $rules[0].PropagationFlags -eq 'None')
}

function Set-OwnerOnly($path, $directory) {
  $item = Get-Item -LiteralPath $path -Force
  if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.PSIsContainer -ne $directory) {
    throw 'Unexpected keystore entry type'
  }
  $acl = Get-Acl -LiteralPath $path
  $flags = if ($directory) { 'ContainerInherit, ObjectInherit' } else { 'None' }
  if (Test-OwnerOnly $acl $flags) { return }
  if ($acl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $user) {
    & $icacls $path /setowner $sid /L /Q
    if ($LASTEXITCODE -ne 0) { throw 'Cannot set keystore owner' }
  }

  $rules = @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))
  $otherSids = @($rules | Where-Object { $_.IdentityReference -ne $user } |
    ForEach-Object { '*' + $_.IdentityReference.Value } | Sort-Object -Unique)
  if ($rules | Where-Object { $_.IdentityReference -eq $user -and $_.AccessControlType -eq 'Deny' }) {
    & $icacls $path /remove:d $sid /L /Q
    if ($LASTEXITCODE -ne 0) { throw 'Cannot replace keystore deny rules' }
  }
  $rights = if ($directory) { '(OI)(CI)F' } else { 'F' }
  $arguments = @($path, '/inheritance:r', '/grant:r', ($sid + ':' + $rights), '/L', '/Q')
  if ($otherSids.Count) { $arguments += @('/remove') + $otherSids }
  & $icacls @arguments
  if ($LASTEXITCODE -ne 0) { throw 'Cannot restrict keystore permissions' }

  if (!(Test-OwnerOnly (Get-Acl -LiteralPath $path) $flags)) {
    throw 'Keystore ACL is not owner-only'
  }
}

if ($env:QS_ACL_NEW_FILE) {
  Set-OwnerOnly $env:QS_ACL_NEW_FILE $false
} else {
  [void][IO.Directory]::CreateDirectory($env:QS_ACL_ROOT)
  Set-OwnerOnly $env:QS_ACL_ROOT $true
  $keystore = Join-Path $env:QS_ACL_ROOT 'keystore'
  [void][IO.Directory]::CreateDirectory($keystore)
  Set-OwnerOnly $keystore $true
  foreach ($file in Get-ChildItem -LiteralPath $keystore -Force) {
    if ($file.Name -match '^0x[0-9a-f]{40}\.key$') { Set-OwnerOnly $file.FullName $false }
  }
}
`;

async function protectWindowsKeystore(newFile?: string) {
  const systemRoot = process.env.SystemRoot;
  const env = { ...process.env, QS_ACL_ROOT: localRoot, QS_ACL_NEW_FILE: newFile };
  for (const name of Object.keys(env)) {
    if (/^QS_(?:NEW_)?ECDSA_KEY$/iu.test(name)) delete (env as NodeJS.ProcessEnv)[name];
  }
  try {
    if (!systemRoot) throw new Error();
    await promisify(execFile)(join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
      ["-NoProfile", "-NonInteractive", "-Command", restrictWindowsKeystore], {
        // Allow the full owner-only ACL pass to finish under local proof-generation load.
        windowsHide: true, timeout: 120_000, env,
      });
  } catch {
    throw new CliError("KEYSTORE_PERMISSIONS", "Could not set owner-only Windows permissions on the local test keystore.");
  }
}

async function saveGeneratedKey(owner: RpcHex, key: Uint8Array) {
  if (process.platform === "win32") await protectWindowsKeystore();
  else await mkdir(keys, { recursive: true, mode: 0o700 });

  const path = keyPath(owner);
  let file;
  try {
    file = await open(path, "wx", 0o600);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") return;
    throw error;
  }
  try {
    try {
      if (process.platform === "win32") await protectWindowsKeystore(path);
      await file.writeFile(Buffer.from(key).toString("hex") + "\n");
    } finally {
      await file.close();
    }
  } catch (error) {
    await rm(path, { force: true });
    throw error;
  }
}

export function parseProfile(value: unknown): Profile {
  const p = value as Record<string, unknown> | null;
  const allowed = new Set<string>([...profileFields, "guardianKeys", "pendingRecovery"]);
  if (!p || typeof p !== "object" || Object.keys(p).some(k => !allowed.has(k)) ||
      !profileFields.every((field) => Object.hasOwn(p, field))) {
    throw new CliError("INVALID_PROFILE", "Expected the public profile fields.");
  }
  const profile: Profile = {
    account: address(p.account), storageMode: storageMode(p.storageMode), chainId: rpcQuantity(quantity(p.chainId)),
    entryPoint: address(p.entryPoint), factory: address(p.factory), validator: address(p.validator),
    mldsaKeyHandle: p.mldsaKeyHandle === null ? null : handle(p.mldsaKeyHandle),
    mldsaPkHash: hash(p.mldsaPkHash), ecdsaAddress: address(p.ecdsaAddress),
  };
  if ("guardianKeys" in p) {
    if (!Array.isArray(p.guardianKeys) || p.guardianKeys.length !== 3) throw new TypeError("Guardian slots");
    profile.guardianKeys = p.guardianKeys.map(key => {
      if (key === null) return null;
      if (Object.keys(key).length !== 2) throw new TypeError("Guardian binding");
      return { keyHandle: handle(key.keyHandle), pkHash: hash(key.pkHash) };
    });
  }
  if ("pendingRecovery" in p) {
    const pending = p.pendingRecovery as PendingRecovery;
    if (!pending || typeof pending !== "object" || Array.isArray(pending) || Object.keys(pending).length !== 3 ||
        !Object.hasOwn(pending, "request") || !Object.hasOwn(pending, "approvals") ||
        ![0, 1, 2].includes(pending.approvals)) throw new TypeError("Pending recovery");
    const { request, approvals } = pending;
    recoveryDigest(recoveryContext({ ...profile, chainId: quantity(profile.chainId) }), request);
    if (request.targetSlot === 1 && "ecdsaAddress" in pending && Object.hasOwn(pending, "ecdsaAddress")) {
      const ecdsaAddress = address(pending.ecdsaAddress);
      if (keccak(bytes(ecdsaAddress, 20)).toString("hex") !== request.newKeyHash) throw new TypeError("Replacement address");
      profile.pendingRecovery = { ecdsaAddress, request, approvals };
    } else if (request.targetSlot === 2 && "keyHandle" in pending && Object.hasOwn(pending, "keyHandle")) {
      profile.pendingRecovery = { keyHandle: handle(pending.keyHandle), request, approvals };
    } else throw new TypeError("Replacement binding");
  }
  return profile;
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
  options: {
    stdin?: boolean | undefined; file?: string | undefined; expected?: RpcHex; generate?: boolean; replacement?: boolean;
    keySupplyHint?: string;
  },
  action: (signer: LocalSigner) => Promise<T>,
): Promise<T> {
  const env = options.replacement ? "QS_NEW_ECDSA_KEY" : "QS_ECDSA_KEY";
  const value = process.env[env];
  if (Number(Boolean(value)) + Number(Boolean(options.stdin)) + Number(Boolean(options.file)) > 1) {
    throw new CliError("ECDSA_SOURCE", "Select one test ECDSA source.");
  }
  let key: Uint8Array;
  let generated = false;
  try {
    if (options.stdin) key = await stdinKey();
    else if (options.file) key = await keyFile(options.file);
    else if (value !== undefined) key = decodeSecret(value);
    else if (options.expected) {
      if (process.platform === "win32") await protectWindowsKeystore();
      try {
        key = await keyFile(keyPath(options.expected));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        const hint = options.keySupplyHint ?? "--ecdsa-stdin, --ecdsa-file, or QS_ECDSA_KEY";
        throw new CliError("ECDSA_KEY_NOT_STORED",
          `No local test ECDSA key is stored for ${options.expected}. Supply the matching key via ${hint}.`);
      }
    } else if (options.generate) {
      key = secp256k1.utils.randomSecretKey();
      generated = true;
    } else {
      throw new CliError("ECDSA_SOURCE", "Supply a local test ECDSA signing source.");
    }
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
    if (generated) await saveGeneratedKey(signer.address, key);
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
