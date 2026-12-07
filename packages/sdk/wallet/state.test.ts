import assert from "node:assert/strict";
import { test } from "node:test";
import type { RpcClient } from "../bundler/transport.ts";
import { addressWord, bytes, hex, rpcQuantity, selector, tuple, word } from "../userop/abi.ts";
import { WalletStateReader } from "./state.ts";

const account = hex(Buffer.alloc(20, 1));
const point = hex(Buffer.alloc(20, 2));
const owner = hex(Buffer.alloc(20, 3));
const validator = hex(Buffer.alloc(20, 4));
const factory = hex(Buffer.alloc(20, 5));
const keyId = hex(Buffer.alloc(32, 6));
const keyHash = hex(Buffer.alloc(32, 7));
const a = hex(Buffer.alloc(32, 8));
const tHash = hex(Buffer.alloc(32, 9));

function fixture() {
  let version = 0;
  const calls: { method: string; params: readonly unknown[] }[] = [];
  const client: RpcClient = {
    async call(method, params) {
      calls.push({ method, params });
      if (method === "eth_getBlockByNumber") {
        assert.deepEqual(params, ["latest", false]);
        version++;
        return { hash: hex(word(version)), number: rpcQuantity(BigInt(version)) };
      }
      if (method === "eth_chainId") return "0x7a69";
      assert.deepEqual(params[1], { blockHash: hex(word(version)), requireCanonical: true });
      if (method === "eth_getBalance") {
        assert.equal(params[0], account);
        return "0xff";
      }
      assert.equal(method, "eth_call");
      const { to, data } = params[0] as { to: string; data: string };
      const entries = [
        [account, "registryState()", hex(tuple(addressWord(owner), word(2), word(version), bytes(keyId),
          bytes(keyHash), word(9), word(0), word(1)))],
        [account, "precomputedCodeHashes()", hex(tuple(bytes(a), bytes(tHash)))],
        [account, "derivedKeyId()", keyId],
        [account, "guardianSetVersion()", hex(word(11))],
        [account, "entryPoint()", hex(addressWord(point))],
        [account, "mldsaValidator()", hex(addressWord(validator))],
        [validator, "mldsaKeyFactory()", hex(addressWord(factory))],
        [point, "getNonce(address,uint192)", hex(word((2n << 64n) | BigInt(version))), addressWord(account), word(2)],
        [point, "balanceOf(address)", hex(word(250)), addressWord(account)],
        ...[0, 1, 2].map((index) => [account, "guardianState(uint8)", hex(tuple(word(index + 1), word(257),
          word(1), word(0), bytes(a), bytes(tHash))), word(index)]),
      ] as [string, string, string, ...Buffer[]][];
      for (const [target, signature, result, ...args] of entries) {
        if (target === to && data === hex(Buffer.concat([selector(signature), ...args]))) return result;
      }
      assert.fail(`Unexpected wallet query ${data}`);
    },
  };
  return { client, calls };
}

test("wallet reads and decodes every fixture field in a single canonical block and never caches", async () => {
  const { client, calls } = fixture();
  const reader = new WalletStateReader(client);
  const first = await reader.readSnapshot(account, point, 2n);
  assert.deepEqual(first, {
    account, entryPoint: point, chainId: 31337n, blockHash: hex(word(1)), blockNumber: 1n,
    registry: { ecdsaSigner: owner, mode: 2, keyId, publicKeyHash: keyHash, policyEpoch: 1n,
      keyVersion: 9n, paramSet: 0, ready: true },
    precomputedCodeHashes: { a, t: tHash }, derivedKeyId: keyId, mldsaKeyFactory: factory,
    guardianSetVersion: 11n, guardians: [0, 1, 2].map((index) => ({
      pkHash: hex(word(index + 1)), algorithm: 257, configured: true, ecdsaAddress: hex(Buffer.alloc(20)),
      aCodeHash: a, tCodeHash: tHash,
    })),
    nonce: (2n << 64n) | 1n, deposit: 250n, ethBalance: 255n,
  });
  const next = await reader.readSnapshot(account, point, 2n);
  assert.equal(next.registry.policyEpoch, 2n);
  assert.equal(next.nonce, (2n << 64n) | 2n);
  assert.notEqual(next.blockHash, first.blockHash);
  for (const [method, count] of [
    ["eth_getBlockByNumber", 2], ["eth_chainId", 2], ["eth_call", 24], ["eth_getBalance", 2],
  ]) assert.equal(calls.filter((call) => call.method === method).length, count);
});

test("wallet rejects malformed ABI data", async () => {
  const { client } = fixture();
  const rpc: RpcClient = {
    call(method, params) {
      const target = params[0] as { data?: string } | undefined;
      if (method === "eth_call" && target?.data === hex(selector("registryState()"))) return Promise.resolve("0x01");
      return client.call(method, params);
    },
  };
  await assert.rejects(new WalletStateReader(rpc).readSnapshot(account, point, 2n), /byte length/u);
});
