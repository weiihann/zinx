# Protocol quirks and expected divergences

This registry tracks two categories of behavior discovered in `/mnt/disk0/repos/monad-bft` (commit `d008766007e5e8e5560ccad9e1831ad2b8ce369c`):

1. `MATCH-*`: wire-visible quirks in Monad's Rust code that Zig must reproduce bit-for-bit for network interoperability.
2. `DIV-*`: local bugs, panics, or unbounded behaviors in Monad's Rust code where Zig intentionally enforces safer behavior under [TIGERSTYLE.md](TIGERSTYLE.md).

Every differential test failure caused by a `DIV-*` entry must cite its ID explicitly. Unregistered mismatches fail verification.

## Mandatory wire matches

### MATCH-001: R10 non-systematic layout and K=1,2,3 systematic indices
- Reference: `monad-raptor/src/r10/parameters.rs:116`, `monad-raptor/src/r10/systematic_index.rs:20`.
- Behavior: source symbols are placed directly into intermediate slots `0..K` without inverting matrix `A` at encode time. `X_MIN = 4` applies for `K < 4`, and `SYSTEMATIC_INDEX[1..=3]` uses Monad's non-RFC values `[1072, 2062, 57975]`.
- Requirement: Zig must reproduce exact parameters and encoded symbols for all `K` in `1..=8192`.

### MATCH-002: Merkle tree without leaf or internal domain separation
- Reference: `monad-merkle/src/lib.rs:19,163-167`.
- Behavior: leaves hash as `BLAKE3(leaf_bytes)[..20]` and internal nodes hash as `BLAKE3(left_20b || right_20b)[..20]` with no prefix tag; unused leaf slots are `[0u8; 20]`.
- Requirement: Zig must produce identical 20-byte roots and top-to-bottom sibling proofs.

### MATCH-003: Bit-exact V1 validator shuffle using rand_chacha 0.3.1 and rand 0.8.6
- Reference: `monad-raptorcast/src/packet/assigner.rs:260-261,332-333`, `Cargo.lock` (`rand_chacha 0.3.1`, `rand 0.8.6`).
- Behavior: V1 Primary and Secondary routing shuffles peers with `ChaCha20Rng::from_seed(seed)` and `rand 0.8.6` `SliceRandom::shuffle` (Fisher-Yates with Lemire `u32` range sampling).
- Requirement: Zig must match Rust's permutation and `StakePartition` / `EvenPartition` chunk assignments bit-for-bit.

### MATCH-004: WireAuth actual wire behavior over docs/0002_authenticated_udp.md
- Reference: `monad-wireauth/src/protocol/cookies.rs:79-95`, `protocol/handshake.rs:327-343`, `protocol/messages.rs`, `session/replay_filter.rs:18`.
- Behavior: code is authoritative where `docs/0002_authenticated_udp.md` drifted. Specifically: cookie hash inputs `(time_counter_u64_le, ip_16b_zero_padded)`, transport keys are `t2`/`t3`, replay window is 8,192 bits (128 `u64` words), and `Tai64N` is big-endian while other integers are little-endian.
- Requirement: Zig must match `monad-wireauth` wire packets byte-for-byte.

### MATCH-005: Dataplane TCP 16-byte SSNC header
- Reference: `monad-dataplane/src/tcp/mod.rs:58-79`.
- Behavior: little-endian `[magic: 0x434e5353, version: 1, length: u64]` with 3 MiB body limit.
- Requirement: Zig must frame and parse identical TCP headers.

## Intentional safe divergences

### DIV-001: LeanUDP rejects out-of-order End fragments that conflict with stored higher sequences
- Reference: `monad-leanudp/src/pool.rs:369-412`.
- Rust behavior: if `seq_num = 5` arrives before `seq_num = 2 (END_FLAG)`, Rust sets `total_frags = 3` without rejecting stored fragments `>= 3`, then concatenates `{0, 2, 5}` as complete while silently dropping fragment `1`.
- Zig behavior: reject or discard any `End` fragment whose implied `total_frags <= max_received_seq_num`, and require contiguous sequences `0..total_frags` before delivering a reassembled message.

### DIV-002: LeanUDP validates fragment bounds before pool admission and eviction
- Reference: `monad-leanudp/src/pool.rs:293-305,351-407`.
- Rust behavior: allocates or evicts an entry before checking `seq_num < MAX_FRAGMENTS` and `fragment_size <= max_message_size`.
- Zig behavior: reject invalid headers, unknown flags, out-of-range `seq_num`, and oversized fragments before mutating pools or evicting valid in-flight messages.

### DIV-003: LeanUDP aligns encoder and decoder maximum message size
- Reference: `monad-leanudp/src/encoder.rs:30,74,106-108` vs `lib.rs:171`.
- Rust behavior: `Encoder` permits up to `512 * 1434 = 734,208` bytes while `Decoder` defaults to `524,288` bytes (512 KiB).
- Zig behavior: share one explicit `message_bytes_max` configuration across encoder and decoder and reject oversized encodes upfront.

### DIV-004: WireAuth replay filter rejects u64::MAX replay
- Reference: `monad-wireauth/src/session/replay_filter.rs:41,67`.
- Rust behavior: `self.next = counter.saturating_add(1)` saturates at `u64::MAX`, allowing repeated packets with nonce `u64::MAX` to pass `counter >= self.next`.
- Zig behavior: reject `counter == std.math.maxInt(u64)` (matching Noise/WireGuard transport counter exhaustion) and never allow duplicate acceptance at the top of `u64`.

### DIV-005: WireAuth uses constant-time MAC comparisons
- Reference: `monad-wireauth/src/protocol/crypto.rs:94,121`, `protocol/common.rs:145-155`.
- Rust behavior: compares MAC1 and MAC2 with standard slice `==`.
- Zig behavior: compare all MAC tags using `std.crypto.timing_safe.eql`.

### DIV-006: WireAuth bounds internal packet queues and enforces handshake retry limits
- Reference: `monad-wireauth/src/api.rs:49,265-280`.
- Rust behavior: unbounded `packet_queue`, and timer-driven retries/rekeys bypass `max_pending_initiated_sessions` and `connect_rate_limit`.
- Zig behavior: every queue and pending session table has a fixed compile-time capacity and explicit bounded backpressure.

### DIV-007: WireAuth retains peer max TAI64N across session expiry and checks previous responder session
- Reference: `monad-wireauth/src/state.rs:657-679`.
- Rust behavior: forgets peer max TAI64N once sessions expire and skips `responder.previous`, enabling old `HandshakeInitiation` replay after expiry.
- Zig behavior: track peer max TAI64N in a bounded static LRU table independent of active transport session lifetime.

### DIV-008: RaptorCast returns an error instead of panicking on repeated or regressed UpdateCurrentRound
- Reference: `monad-raptorcast/src/round_info.rs:62`.
- Rust behavior: `RoundInfoCache::update_current_round` panics on `assert!(round > current)`.
- Zig behavior: return an explicit non-fatal error or no-op status on duplicate or regressed round updates while preserving monotonic state.

### DIV-009: RaptorCast synchronizes decoder cache expiry with udp_message_max_age_ms
- Reference: `monad-raptorcast/src/decoding.rs:407`.
- Rust behavior: `TieredCache` hardcodes a 10,000 ms delta regardless of configured `udp_message_max_age_ms`.
- Zig behavior: derive cache expiry directly from the single `udp_message_max_age_ms` configuration value.

### DIV-010: RaptorCast validates ConfirmGroup name_records atomically before accepting the group
- Reference: `monad-raptorcast/src/raptorcast_secondary/mod.rs:311-318`, `client.rs`.
- Rust behavior: accepts the group into primary routing even when `peers.len() != name_records.len()`, then skips peer discovery address updates.
- Zig behavior: validate `peers` and `name_records` consistency before committing group state.

### DIV-011: RaptorCast authorizes FullNodesGroup messages across current and next epoch validators
- Reference: `monad-raptorcast/src/lib.rs:1363-1377`.
- Rust behavior: checks only `epoch_validators.get(&self.current_epoch)`, dropping valid next-epoch validator invites across epoch boundaries.
- Zig behavior: accept `FullNodesGroup` messages signed by validators in `current_epoch` or `current_epoch + 1` when registered.

### DIV-012: RaptorCast accounts decoder cache quotas by actual static slot bytes and enforces ESI caps without panics
- Reference: `monad-raptorcast/src/decoding.rs`, `monad-raptor/src/r10/nonsystematic/decoder/receive_symbol.rs:29`, `lt.rs:25`.
- Rust behavior: accounts quota by `app_message_len` (understating ~2.5x to 3x decoder memory), and panics if `buffer_state.len() > u16::MAX` or `esi >= 65521`.
- Zig behavior: allocate decoders from fixed static pools sized by real buffer memory, and reject out-of-range `esi` or capacity overflow cleanly at the packet boundary.

### DIV-013: PeerDiscovery validates wire version byte and performs zero filesystem IO inside state transitions
- Reference: `monad-peer-discovery/src/message.rs:117`, `discovery.rs:816,1682`.
- Rust behavior: ignores decoded `_peer_discovery_version` and runs synchronous non-atomic `std::fs::write` inside `refresh()`.
- Zig behavior: require `peer_discovery_version == 1` on decode, and emit an explicit persistence action from the state machine instead of writing files inline.

### DIV-014: Dataplane avoids debug-logging underflow and OS panic-on-error paths
- Reference: `monad-dataplane/src/tcp/tx.rs:444-445`, `udp.rs:110-149`.
- Rust behavior: debug throughput calculation can underflow `unacked_bytes`, and socket configuration errors panic.
- Zig behavior: use saturating subtraction for telemetry metrics and propagate all socket configuration errors explicitly.

### DIV-015: RaptorCast rejects ZSTD-compressed router messages under zero-dependency policy
- Reference: `monad-raptorcast/src/message.rs:231-255`.
- Rust behavior: disables ZSTD decompression on receive by default (`allow_zstd = false`), but optionally decompresses `compression_version == 2` via C `zstd` when enabled.
- Zig behavior: preserves the default rejection (`error.ZstdDisabled`) and returns `error.ZstdUnsupported` if enabled, avoiding third-party C dependencies per TigerStyle. Peers interoperating with Zig must send uncompressed (`compression_version == 1`) router envelopes.

### DIV-016: RaptorCast TCP receiver uses static per-connection framing and verifies signatures before RLP decode
- Reference: `monad-raptorcast/src/lib.rs:424-436,1464-1535`, `monad-dataplane/src/tcp/rx.rs:133-164,292`, `monad-dataplane/src/lib.rs:157-164,864`.
- Rust behavior: pre-allocates up to 3 MiB (`BytesMut::with_capacity(message_length)`) immediately on reading the 16-byte SSNC header, runs full RLP `InboundRouterMessage::try_deserialize` before `signature.recover_pubkey` without signature rate limiting, and routes trusted and untrusted TCP traffic through one shared 1,024-item ingress queue.
- Zig behavior: buffers inbound TCP frames in fixed static per-connection framers (zero header-driven dynamic pre-allocation) and verifies message signatures before RLP payload decoding.

### DIV-017: RaptorCast isolates Secondary V1 signature verification and caches post-authorization
- Zig behavior: isolates active Secondary V1 group publishers and epoch validators from the shared public signature-verification bucket, keys the O(1) open-addressed static `SignatureCache` with a per-runtime secret Wyhash seed via `set_signature_cache_seed`, inserts recovered signatures only after authorization succeeds, and prevents V0 unicast insertions from evicting cached V1 entries. (Upstream reference details omitted pending responsible disclosure.)

### DIV-018: RaptorCast enforces WireAuth sender identity on authenticated V0 unicast chunks
- Reference: `monad-raptorcast/src/udp.rs:118-154,519-520`, `monad-raptorcast/src/decoding.rs:92-98,235,635-755`.
- Rust behavior: `handle_unicast` never compares `chunk.author` against the WireAuth-authenticated `message.sender`, allowing one session to spoof distinct authors to bypass per-author P2P `SoftQuotaCache` limits and evict legitimate PeerDiscovery assemblies.
- Zig behavior: enforces `env.sender == chunk.author` on authenticated V0 unicast packets before decoder admission, preventing single-session Sybil quota bypasses alongside `DIV-012` real static memory accounting.

### DIV-019: WireAuth permits cross-role rekey promotion and priority-peer eviction under session cap pressure
- Reference: `monad-wireauth/src/filter.rs:135-142,163-177`, `monad-wireauth/src/state.rs:316-328,750-762`, `monad-wireauth/src/config/mod.rs:111,115`.
- Rust behavior: when `transport_sessions >= total_transport_sessions` (40,000), drops incoming `HandshakeInitiation` and `HandshakeResponse` packets and rejects `insert_transport` before evicting older sessions, causing validator rekey deadlock and lockout after `max_session_duration` (6h5m).
- Zig behavior: requires valid cookie verification (`cookie_valid`) before running Noise secp256k1 ECDH (`accept_handshake_init`) whenever `transport_count >= max_transport_sessions` or `responding_count >= max(1, max_pending_accepted_sessions / 2)`, permits same-peer same-role and cross-role rekey promotion at `max_transport_sessions` by evicting that peer's oldest transport session, and maintains a fixed-capacity static priority peer allowlist (`priority_peers`) whose cookie-verified handshakes evict the oldest non-priority transport or `.responding` slot when those pools are full.

### DIV-020: WireAuth validates HandshakeResponse slots pre-filter, rate-limits unverified IPs, and bounds CookieReply egress
- Reference: `monad-wireauth/src/filter.rs:144-149,198-210,242-248`, `monad-wireauth/src/state.rs:655-663`, `monad-wireauth/src/api.rs:455-475,483-558,710-745`, `monad-raptorcast/src/auth/socket.rs:232-236`.
- Rust behavior: applies per-IP rate limiting only after cookie verification, scans pending sessions linearly for `get_max_timestamp`, runs load filtering on `HandshakeResponse` before checking `receiver_session_index`, and queues `CookieReply` packets without outbound headroom limits at high UDP priority.
- Zig behavior: looks up `receiver_index` in `.initiating` slots before load-filtering `HandshakeResponse` (returning `error.SessionNotFound` on unknown indices), enforces per-IP rate limiting on unverified initiations as well as cookie-verified handshakes, and bounds `CookieReply` emissions with both a per-window rate limit (`cookie_replies_sent`) and a half-capacity `outbound_queue` headroom cap (dropping excess challenges as `.dropped_under_load`).

### DIV-021: PeerDiscovery isolates validator/pinned rate limits, bounds lookup admission, and rejects non-routable IPv4 ranges
- Zig behavior: isolates pinned nodes and active/next-epoch validators into dedicated priority token buckets separate from the public rate limiters, enforces `routing_len + pending_len < max_num_peers` for non-pinned/non-validator peers on lookup response admission with socket-owner verification on removal, rejects all of RFC 1122 `0.0.0.0/8` with `error.UnspecifiedIp`, and rejects CGNAT (`100.64.0.0/10`), benchmarking (`198.18.0.0/15`), and reserved (`240.0.0.0/4`) IPv4 ranges with `error.SpecialIp`. (Upstream reference details omitted pending responsible disclosure.)

### DIV-022: LeanUDP fast-paths single-fragment Complete packets before pool eviction and caps per-identity slots
- Reference: `monad-leanudp/src/pool.rs:293-305`.
- Rust behavior: runs `evict_before_admission` on full reassembly pools even for single-fragment `Complete` (`seq_num == 0` with `END_FLAG`) packets, allowing 6-byte packets to evict active multi-fragment assemblies while occupying zero net slots.
- Zig behavior: fast-paths single-fragment `Complete` packets before touching reassembly pools and enforces per-identity slot caps on multi-fragment reassembly pools.
