import { randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { decodeHex } from "../signer/digest.ts";
import type { KeyHandle, RpcHex } from "../types/index.ts";
import { bytes, hex, quantity, rpcQuantity } from "../userop/abi.ts";

/** An ignored directory in this checkout, reserved for test account profiles. */
export const profileDirectory = fileURLToPath(new URL("../../../target/phase7-sdk-profiles/", import.meta.url));

export interface TestAccountProfile {
  chainId: RpcHex;
  account: RpcHex;
  entryPoint: RpcHex;
  mldsaKeyHandle?: KeyHandle;
}

function publicProfile(value: unknown): TestAccountProfile {
  if (typeof value !== "object" || value === null ||
    (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
    throw new TypeError("Expected a public test account profile");
  }
  const permitted = new Set(["chainId", "account", "entryPoint", "mldsaKeyHandle"]);
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Reflect.ownKeys(descriptors).some((field) =>
    typeof field !== "string" || !permitted.has(field) || !Object.hasOwn(descriptors[field]!, "value"))) {
    throw new TypeError("Test account profile contains an unsupported field");
  }
  const profile = {
    chainId: rpcQuantity(quantity(descriptors.chainId?.value)),
    account: hex(bytes(descriptors.account?.value, 20)),
    entryPoint: hex(bytes(descriptors.entryPoint?.value, 20)),
  };
  return Object.hasOwn(descriptors, "mldsaKeyHandle")
    ? { ...profile, mldsaKeyHandle: decodeHex(descriptors.mldsaKeyHandle?.value, 16).toString("hex") }
    : profile;
}

function profilePath(chainId: RpcHex, account: RpcHex): string {
  return join(profileDirectory, `${rpcQuantity(quantity(chainId))}-${hex(bytes(account, 20))}.json`);
}

export async function saveTestAccountProfile(profile: TestAccountProfile): Promise<TestAccountProfile> {
  const publicData = publicProfile(profile);
  const path = profilePath(publicData.chainId, publicData.account);
  await mkdir(profileDirectory, { recursive: true, mode: 0o700 });
  const staging = `${path}.${randomUUID()}.tmp`;
  try {
    await writeFile(staging, JSON.stringify(publicData) + "\n", { flag: "wx", mode: 0o600 });
    await rename(staging, path);
  } finally {
    await rm(staging, { force: true });
  }
  return publicData;
}

export async function loadTestAccountProfile(chainId: RpcHex, account: RpcHex): Promise<TestAccountProfile> {
  const path = profilePath(chainId, account);
  const result = publicProfile(JSON.parse(await readFile(path, "utf8")));
  if (path !== profilePath(result.chainId, result.account)) throw new TypeError("Test account profile identity mismatch");
  return result;
}
