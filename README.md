# zinx

Pure-Zig `0.16.0` monorepo rewriting Monad's core networking and storage subsystems under [docs/TIGERSTYLE.md](docs/TIGERSTYLE.md) with zero runtime third-party dependencies.

## Monorepo layout

| Package | Directory | Scope | Status |
| --- | --- | --- | --- |
| **common** | [common/src/](common/src/) | Shared zero-dependency TigerStyle primitives: `stdx` (`StaticAllocator`, `assert`, `Clock`, `Prng`), Ethereum `rlp`, deterministic `testing` | Complete |
| **raptorcast** | [raptorcast/](raptorcast/) | Full Monad networking stack (`raptor`, `merkle`, `wireauth`, `leanudp`, `peer_discovery`, `raptorcast`, `dataplane`, `router`, Linux `io_uring` `node`, VOPR `sim`, `fuzz`, `bench`, and interactive visualizer `viz`) | Complete & verified against Monad Mainnet |
| **monaddb** | [monaddb/](monaddb/) | MonadDB asynchronous `io_uring` direct-I/O storage pool and versioned Merkle Patricia Trie (`category/async` + `category/mpt`) | Initialized (verification-first) |
| **tools** | [tools/tidy.zig](tools/tidy.zig) | TigerStyle AST linter enforcing 70-line fn limit, 100-column limit, and `>= 2` assertions/fn across all packages | Active |

Every component allocates its working buffers upfront during initialization and runs with zero dynamic heap allocations or frees afterward (verified under `stdx.StaticAllocator.seal()`).

## Prerequisites

- Linux x86_64 with `io_uring` support (verified on Linux 7.0.0)
- Pinned Zig `0.16.0` (fetch locally with `./zig/download.sh`)
- Cargo + `/mnt/disk0/repos/monad-bft` for RaptorCast differential Rust oracle checks (`test-oracle` and `test-interop`)
- `/mnt/disk0/repos/monad` (`category/async` + `category/mpt`) as MonadDB reference

## Commands

Run the full verification gate (TigerStyle AST lint across all packages, unit tests, live Rust differential oracle, 11 fuzzers, combined 7-node VOPR cluster simulator, live loopback UDP Zig-to-Rust interop, and 2-node Linux `io_uring` smoke test):

```bash
./zig/zig build verify
./zig/zig build verify -Drelease
```

Connect live to Monad Mainnet (`chain_id = 143`) over Linux `io_uring` or the one-shot CLI client:

```bash
./zig/zig build node -Drelease -- --mainnet --exit-after-discovery
./zig/zig build connect -Drelease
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

## Documentation

- [docs/TIGERSTYLE.md](docs/TIGERSTYLE.md) — repository-wide engineering standard.
- [raptorcast/docs/VERIFICATION.md](raptorcast/docs/VERIFICATION.md) — RaptorCast verification methodology.
- [raptorcast/docs/DIVERGENCES.md](raptorcast/docs/DIVERGENCES.md) — RaptorCast wire matches (`MATCH-001`–`MATCH-005`) and safety hardenings (`DIV-001`–`DIV-022`).
- [monaddb/docs/README.md](monaddb/docs/README.md) — MonadDB scope and reference layout.
