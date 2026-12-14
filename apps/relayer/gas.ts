import type { RpcClient } from "../../packages/sdk/bundler/transport.ts";
import { keccak } from "../../packages/sdk/signer/digest.ts";
import type { RpcHex } from "../../packages/sdk/types/index.ts";
import { bigEndian, bytes, hex, quantity, word } from "../../packages/sdk/userop/abi.ts";
import { createLocalEcdsaSigner } from "../../packages/sdk/wallet/ecdsa.ts";

export type Transaction = { from: RpcHex; to: RpcHex; data: RpcHex; gas: RpcHex };

// Canonical RLP for the flat list of byte strings in a legacy EIP-155 transaction.
function minimal(n: bigint) {
  const input = word(n);
  const start = input.findIndex(b => b !== 0);
  return start < 0 ? Buffer.alloc(0) : input.subarray(start);
}

function prefix(payload: Buffer, base: number) {
  if (payload.length < 56) return Buffer.concat([Buffer.from([base + payload.length]), payload]);
  const length = minimal(BigInt(payload.length));
  return Buffer.concat([Buffer.from([base + 55 + length.length]), length, payload]);
}

function rlp(fields: (bigint | Buffer)[]) {
  return prefix(Buffer.concat(fields.map(field => {
    const data = typeof field === "bigint" ? minimal(field) : field;
    return data.length === 1 && data[0]! < 128 ? data : prefix(data, 128);
  })), 192);
}

export function gasAccount(from: string | undefined, key: string | undefined) {
  if ((from === undefined) === (key === undefined)) throw new Error("Choose exactly one gas account");
  if (from !== undefined) {
    const address = hex(bytes(from, 20));
    return {
      address, destroy() {},
      send(rpc: RpcClient, tx: Transaction, _chainId: bigint) {
        return rpc.call("eth_sendTransaction", [tx]);
      },
    };
  }
  const secret = bytes(key, 32);
  const signer = (() => {
    try { return createLocalEcdsaSigner(secret); }
    finally { secret.fill(0); }
  })();

  // All accounts share the gas EOA. Serialize pending nonce selection through broadcast.
  let tail = Promise.resolve();
  async function broadcast(rpc: RpcClient, tx: Transaction, chainId: bigint) {
    const nonce = quantity(await rpc.call("eth_getTransactionCount", [signer.address, "pending"]), 64);
    const price = quantity(await rpc.call("eth_gasPrice", []));
    const fields = [nonce, price, quantity(tx.gas), bytes(tx.to, 20), 0n, bytes(tx.data)];
    const sig = signer.signDigest(keccak(rlp([...fields, chainId, 0n, 0n])));
    const v = chainId * 2n + 35n + BigInt(sig[64]! - 27);
    const raw = rlp([...fields, v, bigEndian(sig.subarray(0, 32)), bigEndian(sig.subarray(32, 64))]);
    return rpc.call("eth_sendRawTransaction", [hex(raw)]);
  }
  return {
    address: signer.address, destroy: signer.destroy,
    send(rpc: RpcClient, tx: Transaction, chainId: bigint) {
      const sent = tail.then(() => broadcast(rpc, tx, chainId));
      tail = sent.then(() => {}, () => {});
      return sent;
    },
  };
}
