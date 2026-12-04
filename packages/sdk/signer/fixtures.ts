import { readFileSync } from "node:fs";
import type { PopRequest, UserOpRequest } from "../types/index.ts";

interface CodecCase<T> {
  request: T;
  encoding: string;
  digest: string;
}

interface Phase2Fixture {
  keccakEmpty: string;
  domains: { operation: number; domain: string }[];
  pkHashes: { material: string; pkHash: string }[];
  userOp: CodecCase<UserOpRequest>;
  pops: CodecCase<PopRequest>[];
}

export const phase2 = JSON.parse(readFileSync(
  new URL("../../../crypto/ml-dsa-rs/tests/fixtures/phase2-digests.json", import.meta.url), "utf8",
)) as Phase2Fixture;
