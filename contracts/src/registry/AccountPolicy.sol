// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

enum StorageMode {
    A,
    B
}

uint8 constant LEGACY = 1;
uint8 constant HYBRID = 2;
uint8 constant PQ = 3;
uint64 constant INITIAL_POLICY_EPOCH = 1;
