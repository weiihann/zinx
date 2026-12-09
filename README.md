# zinx-raptorcast

Pure-Zig rewrite of Monad's networking stack (`monad-raptor`, `monad-merkle`,
`monad-wireauth`, `monad-leanudp`, `monad-peer-discovery`, `monad-raptorcast`,
and `monad-dataplane`) built under [docs/TIGERSTYLE.md](docs/TIGERSTYLE.md)
with zero runtime third-party dependencies outside Zig `0.16.0`.

## Architecture

Every protocol component allocates its working buffers upfront during
initialization and runs with zero dynamic heap allocations or frees afterward
(verified under `stdx.StaticAllocator.seal()`).

| Module | Source | Scope |
| --- | --- | --- |
| R10 erasure coding | [src/raptor.zig](src/raptor.zig) | Non-systematic RFC 5053 parameters (`K = 1..8192`), `@Vector(32, u8)` SIMD XOR encoder, peeling plus inactivation GF(2) Gaussian decoder |
| Merkle trees | [src/merkle.zig](src/merkle.zig) | 20-byte truncated BLAKE3 heap trees and sibling proofs |
| WireAuth | [src/wireauth.zig](src/wireauth.zig) | Noise `IKpsk2_secp256k1_AEGIS128L_BLAKE3` handshake, cookies, TAI64N replay guard, 8,192-bit replay filter, priority peer eviction |
| LeanUDP | [src/leanudp.zig](src/leanudp.zig) | Fragmentation and 3-tier reassembly pools with per-identity slot caps |
| PeerDiscovery | [src/peer_discovery.zig](src/peer_discovery.zig) | V2 and V3 `MonadNameRecord` RLP and signing, Ping/Pong, peer lookups, IPv4 filtering, isolated validator rate limiters |
| RaptorCast | [src/raptorcast.zig](src/raptorcast.zig) | V0 unicast and V1 Deterministic25 Primary/Secondary packet builders and parsers, `ChaCha20Rng` chunk assigners, equivocation `RoundInfoCache`, 3-tier `DecoderCache`, O(1) keyed `SignatureCache`, Secondary `Publisher` and `Client` |
| Dataplane | [src/dataplane.zig](src/dataplane.zig) | 16-byte `SSNC` TCP stream framing, dual global and per-peer pacing queue, `Addrlist`, blocking UDP sockets, and non-blocking Linux `io_uring` UDP/TCP runtime |
| MultiRouter and node | [src/router.zig](src/router.zig), [src/node.zig](src/node.zig) | Pure zero-syscall `Router` coordinator and standalone Linux `io_uring` node binary (`--smoke` and `--mainnet`) |
| Visualizer | [viz/index.html](viz/index.html), [src/viz.zig](src/viz.zig) | Interactive browser visualizer for RaptorCast 2-level stake broadcast, R10 erasure matrix, V1 Merkle proofs, and live Zig `/api/trace` engine |

## Prerequisites

- Linux x86_64 with `io_uring` support (verified on Linux 7.0.0)
- Pinned Zig `0.16.0` (fetch locally with `./zig/download.sh`)
- Cargo and `/mnt/disk0/repos/monad-bft` at commit `d00876600` for differential Rust oracle checks (`test-oracle` and `test-interop`)

## Commands

Run the full verification gate (TigerStyle AST lint, unit tests across all 12
modules, live Rust differential oracle, 11 fuzzers, combined 7-node VOPR
cluster simulator, live loopback UDP Zig-to-Rust interop, and 2-node Linux
`io_uring` smoke test):

```bash
./zig/zig build verify
./zig/zig build verify -Drelease
```

Connect live to Monad Mainnet (`chain_id = 143`) over Linux `io_uring` or the
one-shot CLI client:

```bash
./zig/zig build node -Drelease -- --mainnet --exit-after-discovery
./zig/zig build connect -Drelease
```

Run the standalone 2-node Linux `io_uring` loopback test:

```bash
./zig/zig build node -Drelease -- --smoke
```

Run the interactive RaptorCast visualizer (embedded HTML + live Zig R10/Merkle backend on `http://127.0.0.1:8787`):

```bash
./zig/zig build viz -Drelease
```

Run extended fuzzing, multi-seed VOPR simulation, and benchmarks:

```bash
./zig/zig build fuzz -Drelease -- --target=all --seed=42 --events-max=25000
./zig/zig build sim -Drelease -- --seed=42
./zig/zig build bench -Drelease -- --runs 7
```

## Wire compatibility and divergences

- [docs/DIVERGENCES.md](docs/DIVERGENCES.md) documents mandatory Monad wire matches (`MATCH-001` through `MATCH-005`) and intentional safety hardenings (`DIV-001` through `DIV-022`).
- ZSTD router payload decompression is omitted by design (`DIV-015`) to keep zero external C dependencies; Monad itself disables ZSTD decompression by default.
