import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { createLocalEcdsaSigner } from "../../packages/sdk/wallet/index.ts";

const local = new URL("./local.ts", import.meta.url).href;
const actions = new URL("./actions.ts", import.meta.url).href;
const types = new URL("../../packages/sdk/types/index.ts", import.meta.url).href;

async function workspace(t: TestContext) {
  const root = resolve(".quantumsafe-local");
  await mkdir(root, { recursive: true, mode: 0o700 });
  const cwd = await mkdtemp(join(root, "key-test-"));
  t.after(() => rm(cwd, { recursive: true, force: true }));
  return cwd;
}

function runProgram(cwd: string, program: string, input?: string, environment?: Record<string, string>) {
  const env = { ...process.env };
  delete env.QS_ECDSA_KEY;
  delete env.QS_NEW_ECDSA_KEY;
  return spawnSync(process.execPath, ["--input-type=module", "--eval", program], {
    cwd, env: { ...env, ...environment }, input, encoding: "utf8", windowsHide: true, timeout: 30_000,
  });
}

function runWithEcdsa(cwd: string, options: object, input?: string, environment?: Record<string, string>) {
  const program = `import { reportError, withEcdsa } from ${JSON.stringify(local)};
    try {
      await withEcdsa(${JSON.stringify(options)}, async (signer) => console.log(signer.address));
    } catch (error) {
      console.error(JSON.stringify(reportError(error)));
      process.exitCode = 1;
    }`;
  return runProgram(cwd, program, input, environment);
}

function useKey(cwd: string, options: object, input?: string, environment?: Record<string, string>) {
  const child = runWithEcdsa(cwd, options, input, environment);
  assert.equal(child.status, 0, "ECDSA signing source must open successfully");
  assert.equal(child.stderr.length, 0);
  assert.match(child.stdout.trim(), /^0x[0-9a-f]{40}$/u);
  return child.stdout.trim();
}

function disposableKey() {
  const key = Buffer.from(secp256k1.utils.randomSecretKey());
  const signer = createLocalEcdsaSigner(key);
  const value = key.toString("hex") + "\n";
  key.fill(0);
  signer.destroy();
  return { address: signer.address, value };
}

for (const source of ["stdin", "file", "env", "replacement file", "replacement env"] as const) {
  test(`external ECDSA via ${source} is used without persisting a copy`, async (t) => {
    const cwd = await workspace(t);
    const { address, value } = disposableKey();
    const replacement = source.startsWith("replacement");
    const file = source.endsWith("file") ? join(cwd, "input.key") : undefined;
    if (file) await writeFile(file, value, { mode: 0o600 });
    const environment = source.endsWith("env") ? { [replacement ? "QS_NEW_ECDSA_KEY" : "QS_ECDSA_KEY"]: value } : undefined;
    assert.equal(useKey(cwd, { generate: true, replacement, file, stdin: source === "stdin" },
      source === "stdin" ? value : undefined, environment), address);
    assert.deepEqual((await readdir(cwd)).sort(), file ? ["input.key"] : [], "external key must not create CLI storage");
  });
}

test("missing supplied ECDSA key reports its address and how to supply it again", async (t) => {
  const cwd = await workspace(t);
  const { address, value } = disposableKey();
  assert.equal(useKey(cwd, { generate: true, stdin: true }, value), address);

  const child = runWithEcdsa(cwd, { expected: address });
  assert.equal(child.status, 1);
  assert.ok(!(child.stdout + child.stderr).toLowerCase().includes(value.trim()), "error must not leak the key");
  assert.equal(child.stdout, "");
  const failure = JSON.parse(child.stderr);
  assert.equal(failure.code, "ECDSA_KEY_NOT_STORED", failure.reason);
  for (const detail of [address, "--ecdsa-stdin", "--ecdsa-file", "QS_ECDSA_KEY"]) {
    assert.ok(failure.reason.includes(detail), `error must include ${detail}`);
  }
});

test("demo missing ECDSA key reports its address and only the environment supply method", async (t) => {
  const cwd = await workspace(t);
  const { address, value } = disposableKey();
  assert.equal(useKey(cwd, { generate: true, stdin: true }, value), address);

  const child = runWithEcdsa(cwd, { expected: address, keySupplyHint: "QS_ECDSA_KEY" });
  assert.equal(child.status, 1);
  assert.ok(!(child.stdout + child.stderr).toLowerCase().includes(value.trim()), "error must not leak the key");
  assert.equal(child.stdout, "");
  const failure = JSON.parse(child.stderr);
  assert.equal(failure.code, "ECDSA_KEY_NOT_STORED", failure.reason);
  assert.equal(failure.reason,
    `No local test ECDSA key is stored for ${address}. Supply the matching key via QS_ECDSA_KEY.`);
});

test("demo stages report only QS_ECDSA_KEY for a missing stored ECDSA key", async (t) => {
  const cwd = await workspace(t);
  const { address, value } = disposableKey();
  assert.equal(useKey(cwd, { generate: true, stdin: true }, value), address);

  const stages = ["send-legacy", "bad-signature", "register", "prepare-public-key-data"];
  const program = `import { Actions } from ${JSON.stringify(actions)};
    import { reportError } from ${JSON.stringify(local)};
    import { Mode } from ${JSON.stringify(types)};
    const address = ${JSON.stringify(address)};
    const snapshot = { registry: { mode: Mode.Legacy, ecdsaSigner: address } };
    const chain = { read: async () => snapshot, orchestrator: () => ({}) };
    const failures = [];
    for (const stage of ${JSON.stringify(stages)}) {
      const demo = new Actions(chain, {});
      demo.create = async () => {};
      demo.profile = async () => ({ account: address });
      if (stage === "bad-signature") {
        // Advance to the negative control without submitting the preceding transaction.
        demo.send = async () => {};
      }
      if (stage === "register") {
        // Advance to register without submitting the preceding transactions.
        demo.send = async () => {};
        demo.negative = async () => {};
      }
      if (stage === "prepare-public-key-data") {
        // Advance to key preparation without submitting the preceding transactions.
        demo.send = async () => {};
        demo.negative = async () => {};
        demo.manage = async () => {};
      }
      try {
        await demo.demo("A", undefined, "missing-key");
      } catch (error) {
        failures.push(reportError(error));
      }
    }
    console.error(JSON.stringify(failures));
    if (failures.length > 0) process.exitCode = 1;`;
  const child = runProgram(cwd, program);
  assert.equal(child.status, 1);
  assert.ok(!(child.stdout + child.stderr).toLowerCase().includes(value.trim()), "errors must not leak the key");
  assert.equal(child.stdout, "");
  assert.deepEqual(JSON.parse(child.stderr), stages.map((stage) => ({
    code: "ECDSA_KEY_NOT_STORED",
    reason: `No local test ECDSA key is stored for ${address}. Supply the matching key via QS_ECDSA_KEY.`,
    stage,
    profile: "missing-key",
  })));
});

test("CLI-generated ECDSA is persisted and can be loaded by address", async (t) => {
  const cwd = await workspace(t);
  const address = useKey(cwd, { generate: true });
  const keys = join(cwd, ".quantumsafe-local", "keystore");
  assert.deepEqual(await readdir(keys), [address + ".key"]);
  assert.equal(useKey(cwd, { expected: address }), address);
});

function windows(command: string, cwd: string) {
  const child = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", command], {
    cwd, encoding: "utf8", windowsHide: true, timeout: 30_000,
  });
  assert.equal(child.status, 0, "Windows ACL inspection or setup must succeed");
  return child.stdout.trim();
}

test("Windows restricts the keystore, including legacy keys, to its owner", { skip: process.platform !== "win32" }, async (t) => {
  const cwd = await workspace(t);
  const keys = join(cwd, ".quantumsafe-local", "keystore");
  const { address, value } = disposableKey();
  const keyFile = join(keys, address + ".key");
  await mkdir(keys, { recursive: true });
  await writeFile(keyFile, value, { flag: "wx" });
  const paths = `'.quantumsafe-local', '.quantumsafe-local/keystore', '.quantumsafe-local/keystore/${address}.key'`;
  windows(`foreach ($path in @(${paths})) {
    & icacls.exe $path /grant '*S-1-1-0:(R)' /Q
    if ($LASTEXITCODE -ne 0) { exit 1 }
  }`, cwd);
  assert.equal(useKey(cwd, { expected: address }), address);
  const generated = useKey(cwd, { generate: true });
  assert.equal(windows(`$ErrorActionPreference = 'Stop'
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach ($path in @(${paths}, '.quantumsafe-local/keystore/${generated}.key')) {
      $acl = Get-Acl -LiteralPath $path
      $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
      if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $user -or
          $rules.Count -ne 1 -or $rules[0].IdentityReference.Value -ne $user -or
          $rules[0].AccessControlType -ne 'Allow' -or $rules[0].FileSystemRights -ne 'FullControl') {
        'unexpected ACL'; exit 0
      }
      if ($path -eq '.quantumsafe-local' -and !$acl.AreAccessRulesProtected) {
        'unexpected ACL inheritance'; exit 0
      }
    }
    'owner-only'`, cwd), "owner-only");
  assert.ok((await readFile(keyFile, "utf8")) === value, "legacy key contents must be preserved");
});
