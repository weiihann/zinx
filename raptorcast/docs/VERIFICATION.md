# Verification framework

This document describes the correctness verification framework implemented for the Zig rewrite of Monad's networking stack.

Reference implementation pinned for wire parity and differential testing: `/mnt/disk0/repos/monad-bft` commit `d008766007e5e8e5560ccad9e1831ad2b8ce369c`.
Pinned Zig toolchain: `0.16.0` via [zig/download.sh](../zig/download.sh), matching TigerBeetle's pinned toolchain.

## Covered networking stack

The rewrite and verification suite cover seven protocol modules plus shared `stdx`, `rlp`, and `crypto` libraries:

1. `raptor` (`src/raptor.zig`): non-systematic RFC 5053 R10 erasure coding over GF(2) XOR (`monad-raptor`).
2. `merkle` (`src/merkle.zig`): complete binary heap Merkle trees with 20-byte truncated BLAKE3 hashes (`monad-merkle`).
3. `wireauth` (`src/wireauth.zig`): `Noise_IKpsk2_secp256k1_AEGIS128L_BLAKE3` authenticated UDP, cookies, TAI64N, and sliding replay window (`monad-wireauth`).
4. `leanudp` (`src/leanudp.zig`): 6-byte DirectUDP fragmentation and 3-tier reassembly pools (`monad-leanudp`).
5. `peer_discovery` (`src/peer_discovery.zig`): signed `MonadNameRecord` V2 and V3 RLP envelopes, Ping and Pong liveness, lookups, and pruning (`monad-peer-discovery`).
6. `raptorcast` (`src/raptorcast.zig`): V0 `Regular` and V1 `Deterministic25` Primary and Secondary broadcast, stake-weighted chunk assignment, equivocation commitment, lazy decoding, rebroadcast batching, and full-node group lifecycle (`monad-raptorcast`).
7. `dataplane` (`src/dataplane.zig`): TCP `SSNC` 16-byte framing, UDP pacing queues, trusted and banned address lists, and explicit error-propagating UDP socket boundaries (`monad-dataplane`).

All cryptographic operations (`Blake3`, `Aegis128L`, `Secp256k1`, `ecdsa`, `ChaCha20`) come from Zig `0.16.0` `std.crypto`. The Zig runtime build has zero third-party dependencies.

## Core verification data shapes

Every protocol module separates pure state transitions from IO, time, randomness, and memory allocation so the same production code runs in unit tests, fuzzers, and the simulator:

- `StaticAllocator` (`src/stdx/static_allocator.zig`): allocates upfront from a fixed buffer and exposes `seal()`. Any allocation, resize, or free after `seal()` panics immediately.
- `Clock` (`src/stdx/clock.zig`): supplies `unix_ts_ms: u64` and `monotonic_ns: u64`. Protocol code never reads OS clocks.
- `Prng` (`src/stdx/prng.zig`): deterministic seeded generator for fuzzing, simulation, and local eviction. Wire-visible V1 shuffling lives in `src/raptorcast/assigner.zig` matching `rand_chacha 0.3.1` and `rand 0.8.6`.
- `PacketSimulator` (`src/testing/packet_simulator.zig`): discrete-event network model supporting configurable drop, delay, jitter, reordering, duplication, bit corruption, asymmetric partitions, and node crash and restart.
- `OracleClient` (`src/testing/oracle_client.zig`): length-prefixed binary pipe client talking to `tools/oracle`.
- `TraceHash` (`src/testing/trace_hash.zig`): rolling BLAKE3 digest over simulation ticks, events, and final state to prove bit-exact seed determinism.

## Verification layers

### Layer 0: Structural TigerStyle gate

Command: `./zig/zig build check-style`

Enforces mechanical rules from [TIGERSTYLE.md](TIGERSTYLE.md) via [tools/tidy.zig](../tools/tidy.zig) and `zig fmt --check`:

- Formatting matches `zig fmt`.
- Line length is at most 100 columns with no tabs, no CR endings, and no trailing whitespace.
- Filenames use `snake_case`.
- Every function spans at most 70 lines.
- No direct recursive calls (including `self.fn_name`).
- No `usize` anywhere inside `src/` struct field types (including compound types such as `?usize` or `[]usize`).
- Assertion density across `src/` functions averages at least 2 assertions per function.
- Zero dynamic allocation or free after initialization, enforced at runtime via `StaticAllocator.seal()`.

### Layer 1: Rust differential oracle and snapshot vectors

Command: `./zig/zig build test-oracle`

A standalone Rust binary ([tools/oracle](../tools/oracle/src/main.rs)) depends on local `/mnt/disk0/repos/monad-bft` crates (`monad-raptor`, `monad-merkle`, `monad-crypto`, `monad-secp`, `monad-wireauth`, `monad-leanudp`, `rand 0.8.6`, `rand_chacha 0.3.1`) outside the Zig build graph. Zig drives `tools/oracle` over stdin and stdout using `[u32 payload_len][u16 opcode][payload...]`.

Implemented live differential opcodes exercised by [src/oracle_self_test.zig](../src/oracle_self_test.zig):

- `0x0001 Ping`: verifies binary framing and process lifecycle.
- `0x0101 RaptorParams`: compares `K`, `S`, `H`, `L`, `L_prime`, and `J(K)` across `K = 1, 2, 3, 4, 5, 17, 64, 100, 1024, 4096, 8192` against `monad-raptor`.
- `0x0102 RaptorEncode` and `0x0103 RaptorDecode`: verifies byte-exact symbol parity and bidirectional cross-language decoding (Rust to Zig and Zig to Rust).
- `0x0201 MerkleBuild`: verifies 20-byte roots and top-to-bottom sibling proofs across depths `1..=7` against `monad-merkle`.
- `0x0301 ChaChaShuffle`: verifies bit-exact validator index permutations for counts `1..=300` against `rand_chacha 0.3.1` and `rand 0.8.6`.
- `0x0401 VerifyV0Packets` and `0x0402 VerifyV1Packets`: parses raw V0 `Regular` and V1 `Deterministic25` packets emitted by Zig `raptorcast.MessageBuilder` in Rust, verifying `monad-secp` `RaptorcastChunk` signatures, `monad-merkle` proofs, and `monad-raptor` payload reconstruction.
- `0x0501 SecpVerify` and `0x0502 SecpSign`: verifies bidirectional secp256k1 recoverable signatures across all three signing domains and byte-exact `ecdh` against `monad-secp`.
- `0x0503 WireAuthRespInit` and `0x0504 WireAuthRespData`: runs a live bidirectional Noise `IKpsk2_secp256k1_AEGIS128L_BLAKE3` handshake and encrypted data exchange between Zig `wireauth.Manager` and Rust `monad-wireauth::API`.
- `0x0601 LeanUdpEncode` and `0x0602 LeanUdpDecode`: verifies byte-exact 6-byte wire headers and cross-language fragment reassembly against `monad-leanudp`.

In addition, inline unit tests decode and re-encode committed Monad `insta` snapshot vectors for `monad-wireauth` (`complete_handshake_trace.snap`, `cookie_handshake_trace.snap`), `monad-peer-discovery` (all 6 message snapshots plus `name_record_encoded.snap`), and `monad-raptorcast` (`no_conf_encoded.snap`, `participation_report_encoded.snap`).

Every intentional divergence from Rust is recorded in [DIVERGENCES.md](DIVERGENCES.md).

### Layer 2: Deterministic fuzzers

Command: `./zig/zig build fuzz -- --target=<name> --seed=<u64> --events-max=<u64>`

Default target `all` executes all 11 seed-reproducible fuzzers under sealed `StaticAllocator` instances: `smoke`, `merkle`, `leanudp` (including `DIV-001` and `DIV-002` adversarial fragments), `r10` (with `ManagedDecoder.check()` and duplicate ESIs), `wireauth`, `dataplane`, `peer_discovery`, `packet` (mutating valid V1 packets), `assigner` (`shuffle_indices` and skewed `u256` `StakePartition`), `decoder_cache`, and `secondary_group`.

### Layer 3: Deterministic VOPR network simulator

Command: `./zig/zig build sim` (default runs seeds `42`, `7`, and `1337`; pass `-- --seed=<u64> --ticks-max=<u64>` for a single seed)

Runs 5 real Zig `raptorcast.UdpState` validator nodes over `PacketSimulator` with 14,000-byte payloads (exercising `LazyDecoder` deferred staging), a real round-robin `ProposerSchedule`, per-node clock skew, epoch switches, packet loss, delay jitter, duplication, bit flips, node crash and restart, asymmetric partitions, an unauthorized proposer injection round, a Byzantine equivocation round, a Byzantine corrupted-global-Merkle-root round, and a healed recovery round. Verifies all six invariants (zero post-init allocation, authenticity and integrity, equivocation and taint resistance, rebroadcast discipline, bounded static pools, and recovery liveness plus bit-exact two-run `TraceHash` determinism).

### Layer 4: Live Rust and Zig kernel UDP loopback interop

Command: `./zig/zig build test-interop`

Spawns `tools/oracle --udp-interop` bound on a real `127.0.0.1` kernel UDP socket and runs Zig `dataplane.UdpSocket`, `wireauth.Manager`, `leanudp.Encoder`, and `raptor.Encoder` against Rust `monad-wireauth`, `monad-leanudp`, and `monad-raptor` over live UDP datagrams.

## Single verification gate

Command: `./zig/zig build verify` (and `./zig/zig build verify -Drelease` for `ReleaseSafe`)

Runs Layer 0 (`check-style`), all unit tests (`test`), Layer 1 (`test-oracle`), Layer 2 (`fuzz`), Layer 3 (`sim` across 3 seeds), and Layer 4 (`test-interop`) in sequence.
