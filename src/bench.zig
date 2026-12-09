const std = @import("std");
const builtin = @import("builtin");
const stdx = @import("stdx");
const raptor = @import("raptor");
const crypto = @import("crypto");
const wireauth = @import("wireauth");
const raptorcast = @import("raptorcast");
const merkle = @import("merkle");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;
const Prng = stdx.Prng;
const Clock = stdx.Clock;
const StaticAllocator = stdx.StaticAllocator;

const runs_default: u32 = 7;
const runs_max: u32 = 64;
const args_max: u32 = 32;

const static_backing_bytes: u32 = 32 * 1024 * 1024;
const xor_working_set_bytes: u32 = 128 * 1024;
const xor_passes_per_trial: u32 = 2049;

const r10_symbol_len: u32 = 1208;
const r10_proposal_max_bytes: u32 = 512 * 1024;
const r10_encoded_syms_cap: u32 = 1200;
const r10_scratch_bytes: u32 = 4 * 1024 * 1024;

const e2e_validator_count: u8 = 5;
const e2e_peer_count: u8 = e2e_validator_count - 1;
const e2e_proposal_bytes: u32 = 128 * 1024;
const e2e_packet_cap: u16 = 512;
const e2e_segment_len: u16 = raptorcast.packet.v1_default_segment_len;
const e2e_wire_packet_len: u16 =
    @as(u16, @intCast(wireauth.messages.data_packet_header_bytes)) + e2e_segment_len;
const e2e_iters_per_trial: u32 = 4;

comptime {
    comptime_assert(runs_default >= 7 and runs_default <= runs_max);
    comptime_assert(xor_working_set_bytes == 131_072);
    comptime_assert(xor_passes_per_trial % 2 == 1);
    comptime_assert(e2e_validator_count == 5);
    comptime_assert(e2e_wire_packet_len == 32 + 1440);
}

const BenchConfig = struct {
    runs: u32,
};

const TrialSummary = struct {
    min_ns: u64,
    median_ns: u64,
    max_ns: u64,
    mb_per_sec: f64,
    ops_per_sec: f64,
};

const R10Case = struct {
    name: []const u8,
    proposal_bytes: u32,
    overhead_symbols: u32,
    iters_per_trial: u32,
};

const R10IterResult = struct {
    encode_ns: u64,
    decode_ns: u64,
    k: u16,
    encoded_count: u32,
    lost_count: u32,
    recv_count: u16,
    peel_stalled: bool,
    errors: u64,
    checksum: u64,
};

const E2eIterResult = struct {
    total_ns: u64,
    build_ns: u64,
    encrypt_ns: u64,
    decrypt_ns: u64,
    handle_ns: u64,
    packet_count: u32,
    errors: u64,
    checksum: u64,
};

const StageBreakdown = struct {
    r10_encode_ns: [runs_max]u64,
    r10_decode_ns: [runs_max]u64,
    merkle_build_ns: [runs_max]u64,
    merkle_verify_ns: [runs_max]u64,
    secp_ns: [runs_max]u64,
    wireauth_ns: [runs_max]u64,
    errors: u64,
    checksum: u64,
};

const BenchState = struct {
    xor_dst_init: []u8,
    xor_dst_work: []u8,
    xor_src_work: []u8,

    r10_source: []u8,
    r10_decoded: []u8,
    r10_encoded_syms: []u8,
    r10_scratch: []u8,

    e2e_proposal: []u8,
    e2e_wire_bufs: []u8,
    e2e_keypairs: [e2e_validator_count]crypto.KeyPair,
    e2e_validators: [e2e_validator_count]raptorcast.ValidatorStake,
    e2e_clock: Clock,
    e2e_prng: Prng,
    e2e_build_scratch: raptorcast.BuildScratch,
    e2e_wa_proposer: wireauth.Manager,
    e2e_wa_peers: [e2e_peer_count]wireauth.Manager,
    e2e_udp_receiver: raptorcast.UdpState,
    e2e_round: u64,
    e2e_unix_ts_ms: u64,
    e2e_merkle_tree: merkle.MerkleTree,
    e2e_leaf_hashes: []merkle.Hash20,
    e2e_r10_scratch: []u8,
    e2e_decoded_tmp: []u8,

    fn init(target: *BenchState, gpa: std.mem.Allocator) !void {
        assert(@intFromPtr(target) != 0);
        try target.init_buffers(gpa);
        try target.init_e2e_actors(gpa);
        assert(target.xor_dst_work.len == xor_working_set_bytes);
        assert(target.e2e_proposal.len == e2e_proposal_bytes);
    }

    fn init_buffers(target: *BenchState, gpa: std.mem.Allocator) !void {
        assert(@intFromPtr(target) != 0);
        target.xor_dst_init = try gpa.alignedAlloc(u8, .@"64", xor_working_set_bytes);
        target.xor_dst_work = try gpa.alignedAlloc(u8, .@"64", xor_working_set_bytes);
        target.xor_src_work = try gpa.alignedAlloc(u8, .@"64", xor_working_set_bytes);

        target.r10_source = try gpa.alloc(u8, r10_proposal_max_bytes);
        target.r10_decoded = try gpa.alloc(u8, r10_proposal_max_bytes + r10_symbol_len * 2);
        const enc_bytes: usize = @as(usize, r10_encoded_syms_cap) * @as(usize, r10_symbol_len);
        target.r10_encoded_syms = try gpa.alloc(u8, enc_bytes);
        target.r10_scratch = try gpa.alignedAlloc(u8, .@"16", r10_scratch_bytes);

        target.e2e_proposal = try gpa.alloc(u8, e2e_proposal_bytes);
        const wire_bytes: usize = @as(usize, e2e_packet_cap) * @as(usize, e2e_wire_packet_len);
        target.e2e_wire_bufs = try gpa.alloc(u8, wire_bytes);
        target.e2e_leaf_hashes = try gpa.alloc(merkle.Hash20, 1024);
        target.e2e_r10_scratch = try gpa.alignedAlloc(u8, .@"16", 2 * 1024 * 1024);
        target.e2e_decoded_tmp = try gpa.alloc(u8, e2e_proposal_bytes + 4096);
        try target.e2e_merkle_tree.init(gpa, 11);

        var seed_prng = Prng.from_seed(0x42454e43485f5345);
        seed_prng.fill(target.xor_dst_init);
        seed_prng.fill(target.xor_src_work);
        seed_prng.fill(target.r10_source);
        seed_prng.fill(target.e2e_proposal);
        assert(target.r10_scratch.len == r10_scratch_bytes);
    }

    fn init_e2e_actors(target: *BenchState, gpa: std.mem.Allocator) !void {
        assert(@intFromPtr(target) != 0);
        target.e2e_clock = Clock.init(.{
            .unix_ts_ms = 2_000_000_000_000,
            .monotonic_ns = 1_000_000,
        });
        target.e2e_prng = Prng.from_seed(0x5749524541555448);

        var key_prng = Prng.from_seed(0x4b4559535f42454e);
        const stakes = [e2e_validator_count]u64{ 100, 150, 200, 250, 300 };
        var i: u8 = 0;
        while (i < e2e_validator_count) : (i += 1) {
            target.e2e_keypairs[i] = crypto.KeyPair.generate(&key_prng);
            target.e2e_validators[i] = .{
                .node = target.e2e_keypairs[i].public_key,
                .stake = stakes[i],
            };
        }

        try target.e2e_build_scratch.init(gpa, .{
            .packet_cap = e2e_packet_cap,
            .segment_len_max = e2e_segment_len,
            .raptor_arena_bytes = 512 * 1024,
            .merkle_depth_cap = 11,
            .group_nodes_cap = 8,
        });

        var wa_cfg = wireauth.Config.default_small();
        wa_cfg.psk = [_]u8{0x5a} ** 32;
        try target.e2e_wa_proposer.init(gpa, .{
            .config = wa_cfg,
            .local_static_key = target.e2e_keypairs[0],
            .clock = &target.e2e_clock,
            .prng = &target.e2e_prng,
        });
        var peer_idx: u8 = 0;
        while (peer_idx < e2e_peer_count) : (peer_idx += 1) {
            try target.e2e_wa_peers[peer_idx].init(gpa, .{
                .config = wa_cfg,
                .local_static_key = target.e2e_keypairs[peer_idx + 1],
                .clock = &target.e2e_clock,
                .prng = &target.e2e_prng,
            });
        }

        const udp_cfg = make_e2e_udp_config(target.e2e_keypairs[1].public_key);
        try target.e2e_udp_receiver.init(gpa, udp_cfg);
        target.e2e_round = 1000;
        target.e2e_unix_ts_ms = 2_000_000_000_000;
        assert(target.e2e_validators.len == e2e_validator_count);
    }
};

pub fn main(init: std.process.Init) !void {
    const cfg = try parse_cli_args(init.minimal.args);
    assert(cfg.runs >= 1);
    assert(cfg.runs <= runs_max);

    const backing = try init.gpa.alloc(u8, static_backing_bytes);
    defer init.gpa.free(backing);

    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(backing);
    const gpa = static_alloc.allocator();

    const state = try gpa.create(BenchState);
    try state.init(gpa);
    static_alloc.seal();
    assert(static_alloc.is_sealed());

    try establish_wireauth_sessions(state);

    std.debug.print(
        "=== zinx-raptorcast benchmark suite ===\n" ++
            "mode={s} runs={d} static_used_bytes={d} static_sealed={any}\n\n",
        .{
            @tagName(builtin.mode),
            cfg.runs,
            static_alloc.bytes_used(),
            static_alloc.is_sealed(),
        },
    );

    run_xor_micro_suite(init.io, state, cfg.runs);
    try run_r10_codec_suite(init.io, state, cfg.runs);
    try run_e2e_pipeline_suite(init.io, state, cfg.runs);
}

fn parse_cli_args(raw_args: std.process.Args) !BenchConfig {
    var iter = raw_args.iterate();
    _ = iter.next();

    var runs: u32 = runs_default;
    var count: u32 = 0;
    while (count < args_max) : (count += 1) {
        const arg = iter.next() orelse break;
        if (std.mem.eql(u8, arg, "--runs")) {
            const val_str = iter.next() orelse return error.MissingRunsValue;
            const parsed = try std.fmt.parseInt(u32, val_str, 10);
            if (parsed == 0 or parsed > runs_max) return error.InvalidRunsValue;
            runs = parsed;
        } else {
            return error.UnknownArgument;
        }
    }
    assert(runs >= 1);
    assert(runs <= runs_max);
    return .{ .runs = runs };
}

fn make_e2e_udp_config(self_pk: crypto.PublicKey) raptorcast.UdpStateConfig {
    assert(self_pk.compressed[0] == 0x02 or self_pk.compressed[0] == 0x03);
    const tier = raptorcast.decoding.TierPoolConfig{
        .slot_cap = 2,
        .min_slots_per_author = 1,
        .max_bytes_per_author = 2 * 1024 * 1024,
        .max_total_bytes = 4 * 1024 * 1024,
        .slot_arena_bytes = 1024 * 1024,
        .staging_symbols_cap = 32,
        .symbol_bytes_max = e2e_segment_len,
        .seen_esis_cap = 512,
    };
    assert(tier.slot_arena_bytes == 1024 * 1024);
    return .{
        .self_id = self_pk,
        .max_age_ms = 60_000,
        .sig_cache_cap = 32,
        .sig_rate_limit_per_sec = 0,
        .round_info = .{
            .primary_slots_cap = 16,
            .secondary_slots_cap = 4,
            .author_quota_cap = 16,
            .assignment_nodes_cap = 8,
            .assignment_chunks_cap = e2e_packet_cap,
        },
        .decoder_cache = .{
            .udp_message_max_age_ms = 60_000,
            .recently_decoded_cap = 16,
            .recently_decoded_seen_esis_cap = 512,
            .broadcast_tier = tier,
            .validator_tier = tier,
            .p2p_tier = tier,
        },
        .verify_scratch = .{
            .packet_cap = 1,
            .segment_len_max = e2e_segment_len,
            .raptor_arena_bytes = 512 * 1024,
            .merkle_depth_cap = 11,
            .group_nodes_cap = 8,
        },
        .decoded_buf_bytes = 256 * 1024,
    };
}

fn establish_wireauth_sessions(state: *BenchState) !void {
    assert(@intFromPtr(state) != 0);
    const proposer_addr = wireauth.SocketAddr.init_v4(.{ 127, 0, 0, 1 }, 9000);
    var peer_idx: u8 = 0;
    while (peer_idx < e2e_peer_count) : (peer_idx += 1) {
        const peer_port: u16 = 9001 + @as(u16, peer_idx);
        const peer_addr = wireauth.SocketAddr.init_v4(.{ 127, 0, 0, 1 }, peer_port);
        const peer_pk = &state.e2e_keypairs[peer_idx + 1].public_key;

        _ = try state.e2e_wa_proposer.connect(peer_pk, peer_addr, 0);
        var init_pkt = state.e2e_wa_proposer.next_outbound_packet() orelse {
            return error.MissingHandshakeInit;
        };
        const acc = try state.e2e_wa_peers[peer_idx].dispatch_packet(
            init_pkt.bytes[0..init_pkt.len],
            proposer_addr,
        );
        assert(acc == .handshake_accepted);

        var resp_pkt = state.e2e_wa_peers[peer_idx].next_outbound_packet() orelse {
            return error.MissingHandshakeResp;
        };
        const done = try state.e2e_wa_proposer.dispatch_packet(
            resp_pkt.bytes[0..resp_pkt.len],
            peer_addr,
        );
        assert(done == .handshake_completed);

        // Deliver the initial keepalive queued by handshake response so responder promotes.
        var ka_pkt = state.e2e_wa_proposer.next_outbound_packet() orelse {
            return error.MissingInitialKeepalive;
        };
        const ka = try state.e2e_wa_peers[peer_idx].dispatch_packet(
            ka_pkt.bytes[0..ka_pkt.len],
            proposer_addr,
        );
        assert(ka == .keepalive);
        assert(state.e2e_wa_peers[peer_idx].transport_sessions_count() == 1);
    }
    assert(state.e2e_wa_proposer.transport_sessions_count() == e2e_peer_count);
}

fn now_monotonic_ns(io: std.Io) i96 {
    const ts = std.Io.Clock.awake.now(io);
    assert(ts.nanoseconds >= 0);
    assert(ts.nanoseconds < std.math.maxInt(i96));
    return ts.nanoseconds;
}

fn elapsed_ns(start_ns: i96, end_ns: i96) u64 {
    assert(end_ns >= start_ns);
    const diff: i96 = end_ns - start_ns;
    assert(diff <= std.math.maxInt(u64));
    return @intCast(diff);
}

fn summarize_trials(
    samples: []const u64,
    bytes_per_trial: u64,
    ops_per_trial: u64,
) TrialSummary {
    assert(samples.len >= 1);
    assert(samples.len <= runs_max);

    var sorted: [runs_max]u64 = undefined;
    const n: u32 = @intCast(samples.len);
    var i: u32 = 0;
    while (i < n) : (i += 1) {
        sorted[i] = samples[i];
    }

    i = 1;
    while (i < n) : (i += 1) {
        const key = sorted[i];
        var j: u32 = i;
        while (j > 0 and sorted[j - 1] > key) : (j -= 1) {
            sorted[j] = sorted[j - 1];
        }
        sorted[j] = key;
    }

    const min_ns = sorted[0];
    const median_ns = sorted[n / 2];
    const max_ns = sorted[n - 1];
    assert(min_ns <= median_ns);
    assert(median_ns <= max_ns);

    const med_f: f64 = @floatFromInt(@max(median_ns, 1));
    const mb_per_sec: f64 = (@as(f64, @floatFromInt(bytes_per_trial)) * 1000.0) / med_f;
    const ops_per_sec: f64 = (@as(f64, @floatFromInt(ops_per_trial)) * 1_000_000_000.0) / med_f;
    return .{
        .min_ns = min_ns,
        .median_ns = median_ns,
        .max_ns = max_ns,
        .mb_per_sec = mb_per_sec,
        .ops_per_sec = ops_per_sec,
    };
}

fn fold_checksum(bytes: []const u8) u64 {
    assert(bytes.len > 0);
    var acc: u64 = 0xcbf29ce484222325;
    var off: usize = 0;
    while (bytes.len - off >= 8) : (off += 8) {
        const word: *align(1) const u64 = @ptrCast(bytes.ptr + off);
        acc = (acc ^ word.*) *% 0x100000001b3;
    }
    while (off < bytes.len) : (off += 1) {
        acc = (acc ^ bytes[off]) *% 0x100000001b3;
    }
    assert(off == bytes.len);
    return acc;
}

fn mix_checksum(acc: u64, value: u64) u64 {
    const rotated = std.math.rotl(u64, acc, 7);
    const mixed = (rotated ^ value) *% 0x9e3779b97f4a7c15;
    assert(rotated == std.math.rotl(u64, acc, 7));
    assert(mixed == ((rotated ^ value) *% 0x9e3779b97f4a7c15));
    return mixed;
}

fn run_xor_micro_suite(io: std.Io, state: *BenchState, runs: u32) void {
    assert(runs >= 1);
    assert(runs <= runs_max);

    std.debug.print(
        "--- [A] Micro: xor_slice_scalar vs xor_slice (SIMD, interleaved A/B) ---\n",
        .{},
    );
    const symbol_sizes = [_]u32{ 1208, 1279 };
    for (symbol_sizes) |sym_len| {
        run_xor_micro_case(io, state, sym_len, runs);
    }
    std.debug.print("\n", .{});
}

fn run_xor_micro_case(io: std.Io, state: *BenchState, sym_len: u32, runs: u32) void {
    assert(sym_len > 0);
    assert(runs >= 1 and runs <= runs_max);

    const slots: u32 = xor_working_set_bytes / sym_len;
    const active_bytes: u32 = slots * sym_len;
    const ops_per_trial: u64 = @as(u64, xor_passes_per_trial) * @as(u64, slots);
    const bytes_per_trial: u64 = ops_per_trial * @as(u64, sym_len);

    _ = run_xor_trial(io, state, sym_len, slots, false);
    _ = run_xor_trial(io, state, sym_len, slots, true);

    var scalar_ns: [runs_max]u64 = undefined;
    var simd_ns: [runs_max]u64 = undefined;
    var errors: u64 = 0;
    var live_checksum: u64 = 0;

    var trial: u32 = 0;
    while (trial < runs) : (trial += 1) {
        const res_a = run_xor_trial(io, state, sym_len, slots, false);
        const res_b = run_xor_trial(io, state, sym_len, slots, true);
        scalar_ns[trial] = res_a.ns;
        simd_ns[trial] = res_b.ns;
        if (res_a.checksum != res_b.checksum) errors += 1;
        live_checksum = mix_checksum(live_checksum, res_b.checksum);
    }
    std.mem.doNotOptimizeAway(&live_checksum);
    assert(errors == 0);

    const s_stat = summarize_trials(scalar_ns[0..runs], bytes_per_trial, ops_per_trial);
    const v_stat = summarize_trials(simd_ns[0..runs], bytes_per_trial, ops_per_trial);
    const speedup: f64 = @as(f64, @floatFromInt(s_stat.median_ns)) /
        @as(f64, @floatFromInt(@max(v_stat.median_ns, 1)));

    print_xor_row("scalar", sym_len, active_bytes, &s_stat, errors, live_checksum);
    print_xor_row("simd  ", sym_len, active_bytes, &v_stat, errors, live_checksum);
    std.debug.print(
        "  ratio sym={d}B: simd/scalar={d:.2}x (3x mem traffic est: {d:.1} MB/s)\n",
        .{ sym_len, speedup, v_stat.mb_per_sec * 3.0 },
    );
}

const XorTrialResult = struct {
    ns: u64,
    checksum: u64,
};

fn run_xor_trial(
    io: std.Io,
    state: *BenchState,
    sym_len: u32,
    slots: u32,
    use_simd: bool,
) XorTrialResult {
    assert(sym_len > 0);
    assert(slots > 0);

    const active_bytes: usize = @as(usize, slots) * @as(usize, sym_len);
    @memcpy(state.xor_dst_work[0..active_bytes], state.xor_dst_init[0..active_bytes]);

    const t0 = now_monotonic_ns(io);
    const sym_usize: usize = @intCast(sym_len);
    var pass: u32 = 0;
    while (pass < xor_passes_per_trial) : (pass += 1) {
        var slot: u32 = 0;
        while (slot < slots) : (slot += 1) {
            const dst_off: usize = @as(usize, slot) * sym_usize;
            const src_slot: u32 = (slot + pass) % slots;
            const src_off: usize = @as(usize, src_slot) * sym_usize;
            const dst_slice = state.xor_dst_work[dst_off .. dst_off + sym_usize];
            const src_slice = state.xor_src_work[src_off .. src_off + sym_usize];
            if (use_simd) {
                raptor.encoder.xor_slice(dst_slice, src_slice);
            } else {
                raptor.encoder.xor_slice_scalar(dst_slice, src_slice);
            }
        }
    }
    const t1 = now_monotonic_ns(io);

    const checksum = fold_checksum(state.xor_dst_work[0..active_bytes]);
    std.mem.doNotOptimizeAway(&checksum);
    return .{ .ns = elapsed_ns(t0, t1), .checksum = checksum };
}

fn print_xor_row(
    label: []const u8,
    sym_len: u32,
    ws_bytes: u32,
    stat: *const TrialSummary,
    errors: u64,
    checksum: u64,
) void {
    assert(sym_len > 0);
    assert(ws_bytes > 0);
    std.debug.print(
        "  xor_{s} sym={d}B ws={d}B: med={d:.3}ms [min={d:.3}, max={d:.3}] " ++
            "{d:.1} MB/s {d:.0} ops/s errors={d} cksum=0x{x:0>16}\n",
        .{
            label,
            sym_len,
            ws_bytes,
            @as(f64, @floatFromInt(stat.median_ns)) / 1e6,
            @as(f64, @floatFromInt(stat.min_ns)) / 1e6,
            @as(f64, @floatFromInt(stat.max_ns)) / 1e6,
            stat.mb_per_sec,
            stat.ops_per_sec,
            errors,
            checksum,
        },
    );
}

fn run_r10_codec_suite(io: std.Io, state: *BenchState, runs: u32) !void {
    assert(runs >= 1);
    assert(runs <= runs_max);

    std.debug.print(
        "--- [B] R10 Codec: Encode + Decode Roundtrip (20% packet loss, sym=1208B) ---\n",
        .{},
    );
    const cases = [_]R10Case{
        .{
            .name = "16KiB ",
            .proposal_bytes = 16 * 1024,
            .overhead_symbols = 4,
            .iters_per_trial = 128,
        },
        .{
            .name = "128KiB",
            .proposal_bytes = 128 * 1024,
            .overhead_symbols = 6,
            .iters_per_trial = 16,
        },
        .{
            .name = "512KiB",
            .proposal_bytes = 512 * 1024,
            .overhead_symbols = 8,
            .iters_per_trial = 4,
        },
    };
    for (cases) |c| {
        try run_r10_codec_case(io, state, c, runs);
    }
    std.debug.print("\n", .{});
}

fn run_r10_codec_case(
    io: std.Io,
    state: *BenchState,
    case: R10Case,
    runs: u32,
) !void {
    assert(case.proposal_bytes <= r10_proposal_max_bytes);
    assert(runs >= 1 and runs <= runs_max);

    const warm = try run_r10_single_roundtrip(
        io,
        state,
        case,
        .{ .verify_peel_stalls = true },
    );
    assert(warm.errors == 0);
    assert(warm.peel_stalled);

    var total_ns: [runs_max]u64 = undefined;
    var enc_ns: [runs_max]u64 = undefined;
    var dec_ns: [runs_max]u64 = undefined;
    var errors: u64 = 0;
    var live_checksum: u64 = 0;
    var meta: R10IterResult = warm;

    var trial: u32 = 0;
    while (trial < runs) : (trial += 1) {
        var trial_enc: u64 = 0;
        var trial_dec: u64 = 0;
        var iter: u32 = 0;
        while (iter < case.iters_per_trial) : (iter += 1) {
            const res = try run_r10_single_roundtrip(
                io,
                state,
                case,
                .{ .verify_peel_stalls = false },
            );
            trial_enc += res.encode_ns;
            trial_dec += res.decode_ns;
            errors += res.errors;
            live_checksum = mix_checksum(live_checksum, res.checksum);
            meta = res;
        }
        enc_ns[trial] = trial_enc;
        dec_ns[trial] = trial_dec;
        total_ns[trial] = trial_enc + trial_dec;
    }
    std.mem.doNotOptimizeAway(&live_checksum);
    assert(errors == 0);

    const bytes_per_trial: u64 = @as(u64, case.proposal_bytes) * @as(u64, case.iters_per_trial);
    const ops_per_trial: u64 = case.iters_per_trial;
    const tot = summarize_trials(total_ns[0..runs], bytes_per_trial, ops_per_trial);
    const enc = summarize_trials(enc_ns[0..runs], bytes_per_trial, ops_per_trial);
    const dec = summarize_trials(dec_ns[0..runs], bytes_per_trial, ops_per_trial);

    meta.peel_stalled = warm.peel_stalled;
    print_r10_row(case, &meta, &tot, &enc, &dec, errors, live_checksum);
}

const R10RoundtripOptions = struct {
    verify_peel_stalls: bool,
};

const LossIngestResult = struct {
    lost_count: u32,
    peel_stalled: bool,
};

fn decode_r10_with_loss(
    dec: *raptor.ManagedDecoder,
    encoded_syms: []const u8,
    encoded_count: u32,
    target_recv: u32,
    options: R10RoundtripOptions,
) !LossIngestResult {
    assert(encoded_count > 0);
    assert(target_recv >= dec.num_source_symbols());

    const sym_usize: usize = @intCast(r10_symbol_len);
    const k: u32 = dec.num_source_symbols();
    var lost_count: u32 = 0;
    var recv_count: u32 = 0;
    var esi: u32 = 0;
    while (esi < encoded_count and recv_count < target_recv) : (esi += 1) {
        if (esi % 5 == 0) {
            lost_count += 1;
            continue;
        }
        const sym = encoded_syms[@as(usize, esi) * sym_usize ..][0..sym_usize];
        try dec.received_encoded_symbol(sym, esi);
        recv_count += 1;
    }

    var peel_stalled = false;
    if (options.verify_peel_stalls) {
        peel_stalled = !dec.try_decode_with_threshold(k * 2 + 16);
    }
    _ = dec.try_decode_with_threshold(k);
    return .{ .lost_count = lost_count, .peel_stalled = peel_stalled };
}

fn run_r10_single_roundtrip(
    io: std.Io,
    state: *BenchState,
    case: R10Case,
    options: R10RoundtripOptions,
) !R10IterResult {
    assert(case.proposal_bytes > 0);
    assert(case.proposal_bytes <= r10_proposal_max_bytes);

    const src = state.r10_source[0..case.proposal_bytes];
    var local_alloc: StaticAllocator = undefined;
    local_alloc.init(state.r10_scratch);
    const gpa = local_alloc.allocator();

    const t0 = now_monotonic_ns(io);
    var enc: raptor.Encoder = undefined;
    try enc.init(gpa, .{ .source_data = src, .symbol_len = r10_symbol_len });
    const k: u16 = enc.num_source_symbols();
    const target_recv: u32 = @as(u32, k) + case.overhead_symbols;
    const encoded_count: u32 = @max((target_recv * 5) / 4 + 4, @as(u32, k) * 2);
    assert(encoded_count <= r10_encoded_syms_cap);

    const sym_usize: usize = @intCast(r10_symbol_len);
    var esi: u32 = 0;
    while (esi < encoded_count) : (esi += 1) {
        const dst = state.r10_encoded_syms[@as(usize, esi) * sym_usize ..][0..sym_usize];
        try enc.encode_symbol(dst, esi);
    }
    const t1 = now_monotonic_ns(io);

    var dec: raptor.ManagedDecoder = undefined;
    try dec.init(gpa, .{
        .num_source_symbols = k,
        .encoded_symbol_capacity = encoded_count,
        .symbol_len = r10_symbol_len,
    });
    local_alloc.seal();
    assert(local_alloc.is_sealed());

    const ingest = try decode_r10_with_loss(
        &dec,
        state.r10_encoded_syms,
        encoded_count,
        target_recv,
        options,
    );
    const written = dec.reconstruct_source_data(state.r10_decoded);
    const t2 = now_monotonic_ns(io);

    const matched = written != null and
        std.mem.eql(u8, src, state.r10_decoded[0..case.proposal_bytes]);
    const checksum = fold_checksum(state.r10_decoded[0..case.proposal_bytes]);
    std.mem.doNotOptimizeAway(&checksum);

    return .{
        .encode_ns = elapsed_ns(t0, t1),
        .decode_ns = elapsed_ns(t1, t2),
        .k = k,
        .encoded_count = encoded_count,
        .lost_count = ingest.lost_count,
        .recv_count = dec.num_encoded_symbols_received(),
        .peel_stalled = ingest.peel_stalled,
        .errors = if (matched) 0 else 1,
        .checksum = checksum,
    };
}

fn print_r10_row(
    case: R10Case,
    meta: *const R10IterResult,
    tot: *const TrialSummary,
    enc: *const TrialSummary,
    dec: *const TrialSummary,
    errors: u64,
    checksum: u64,
) void {
    assert(case.iters_per_trial > 0);
    assert(meta.k > 0);
    const div: f64 = @as(f64, @floatFromInt(case.iters_per_trial)) * 1e6;
    std.debug.print(
        "  r10 {s} (K={d} enc={d} lost={d} recv={d} inact_gauss={any}):\n" ++
            "    total={d:.3}ms/op [min={d:.3}, max={d:.3}] {d:.1} MB/s {d:.1} ops/s " ++
            "errors={d} cksum=0x{x:0>16}\n" ++
            "    encode={d:.3}ms/op ({d:.1} MB/s)  decode={d:.3}ms/op ({d:.1} MB/s)\n",
        .{
            case.name,
            meta.k,
            meta.encoded_count,
            meta.lost_count,
            meta.recv_count,
            meta.peel_stalled,
            @as(f64, @floatFromInt(tot.median_ns)) / div,
            @as(f64, @floatFromInt(tot.min_ns)) / div,
            @as(f64, @floatFromInt(tot.max_ns)) / div,
            tot.mb_per_sec,
            tot.ops_per_sec,
            errors,
            checksum,
            @as(f64, @floatFromInt(enc.median_ns)) / div,
            enc.mb_per_sec,
            @as(f64, @floatFromInt(dec.median_ns)) / div,
            dec.mb_per_sec,
        },
    );
}

fn run_e2e_pipeline_suite(io: std.Io, state: *BenchState, runs: u32) !void {
    assert(runs >= 1);
    assert(runs <= runs_max);

    std.debug.print(
        "--- [C] End-to-End RaptorCast V1 Primary + WireAuth (128KiB, 5 validators) ---\n",
        .{},
    );

    const warm = try run_e2e_single_proposal(io, state);
    assert(warm.errors == 0);

    var tot_ns: [runs_max]u64 = undefined;
    var bld_ns: [runs_max]u64 = undefined;
    var enc_ns: [runs_max]u64 = undefined;
    var dec_ns: [runs_max]u64 = undefined;
    var hdl_ns: [runs_max]u64 = undefined;
    var errors: u64 = 0;
    var live_checksum: u64 = 0;
    var packet_count: u32 = warm.packet_count;

    var trial: u32 = 0;
    while (trial < runs) : (trial += 1) {
        var acc_tot: u64 = 0;
        var acc_bld: u64 = 0;
        var acc_enc: u64 = 0;
        var acc_dec: u64 = 0;
        var acc_hdl: u64 = 0;
        var iter: u32 = 0;
        while (iter < e2e_iters_per_trial) : (iter += 1) {
            const res = try run_e2e_single_proposal(io, state);
            acc_tot += res.total_ns;
            acc_bld += res.build_ns;
            acc_enc += res.encrypt_ns;
            acc_dec += res.decrypt_ns;
            acc_hdl += res.handle_ns;
            errors += res.errors;
            live_checksum = mix_checksum(live_checksum, res.checksum);
            packet_count = res.packet_count;
        }
        tot_ns[trial] = acc_tot;
        bld_ns[trial] = acc_bld;
        enc_ns[trial] = acc_enc;
        dec_ns[trial] = acc_dec;
        hdl_ns[trial] = acc_hdl;
    }
    std.mem.doNotOptimizeAway(&live_checksum);
    assert(errors == 0);

    const bytes_per_trial: u64 = @as(u64, e2e_proposal_bytes) * @as(u64, e2e_iters_per_trial);
    const ops_per_trial: u64 = e2e_iters_per_trial;
    const tot = summarize_trials(tot_ns[0..runs], bytes_per_trial, ops_per_trial);
    const bld = summarize_trials(bld_ns[0..runs], bytes_per_trial, ops_per_trial);
    const enc = summarize_trials(enc_ns[0..runs], bytes_per_trial, ops_per_trial);
    const dec = summarize_trials(dec_ns[0..runs], bytes_per_trial, ops_per_trial);
    const hdl = summarize_trials(hdl_ns[0..runs], bytes_per_trial, ops_per_trial);

    print_e2e_summary(packet_count, &tot, &bld, &enc, &dec, &hdl, errors, live_checksum);

    var breakdown: StageBreakdown = undefined;
    try measure_stage_breakdown(io, state, runs, packet_count, &breakdown);
    print_stage_breakdown(runs, packet_count, tot.median_ns, &breakdown);
}

fn find_peer_index(state: *const BenchState, recipient: *const crypto.PublicKey) u8 {
    assert(recipient.compressed[0] == 0x02 or recipient.compressed[0] == 0x03);
    var idx: u8 = 0;
    while (idx < e2e_peer_count) : (idx += 1) {
        if (state.e2e_keypairs[idx + 1].public_key.eql(recipient)) return idx;
    }
    unreachable;
}

fn run_e2e_single_proposal(io: std.Io, state: *BenchState) !E2eIterResult {
    assert(state.e2e_proposal.len == e2e_proposal_bytes);
    state.e2e_round += raptorcast.round_info.cache_max_past_rounds + 1;
    state.e2e_unix_ts_ms += 1;
    const round = state.e2e_round;
    const ts_ms = state.e2e_unix_ts_ms;
    try state.e2e_udp_receiver.update_current_round(round);

    const builder = raptorcast.MessageBuilder{
        .keypair = &state.e2e_keypairs[0],
        .unix_ts_ms = ts_ms,
        .v0_segment_len = e2e_segment_len,
        .v0_merkle_depth = raptorcast.packet.v0_default_depth,
        .v0_redundancy = raptorcast.packet.v0_max_redundancy,
    };

    const t0 = now_monotonic_ns(io);
    const pkt_count = try builder.build_v1_primary(
        1,
        round,
        &state.e2e_validators,
        state.e2e_proposal,
        &state.e2e_build_scratch,
    );
    const t1 = now_monotonic_ns(io);

    const hdr_bytes: usize = wireauth.messages.data_packet_header_bytes;
    const wire_stride: usize = e2e_wire_packet_len;
    var i: u32 = 0;
    while (i < pkt_count) : (i += 1) {
        const built = &state.e2e_build_scratch.packets[i];
        const wire_buf = state.e2e_wire_bufs[@as(usize, i) * wire_stride ..][0..wire_stride];
        @memcpy(wire_buf[hdr_bytes..], built.data);
        try state.e2e_wa_proposer.encrypt_packet_by_public_key(&built.recipient, wire_buf);
    }
    const t2 = now_monotonic_ns(io);

    const proposer_addr = wireauth.SocketAddr.init_v4(.{ 127, 0, 0, 1 }, 9000);
    var errors: u64 = 0;
    i = 0;
    while (i < pkt_count) : (i += 1) {
        const built = &state.e2e_build_scratch.packets[i];
        const peer_idx = find_peer_index(state, &built.recipient);
        const wire_buf = state.e2e_wire_bufs[@as(usize, i) * wire_stride ..][0..wire_stride];
        const res = try state.e2e_wa_peers[peer_idx].dispatch_packet(wire_buf, proposer_addr);
        if (res != .data or res.data.plaintext.len != e2e_segment_len) {
            errors += 1;
        }
    }
    const t3 = now_monotonic_ns(io);

    const handle_out = handle_e2e_packets(state, pkt_count, ts_ms);
    const t4 = now_monotonic_ns(io);
    errors += handle_out.errors;
    assert(pkt_count > 0);

    return .{
        .total_ns = elapsed_ns(t0, t4),
        .build_ns = elapsed_ns(t0, t1),
        .encrypt_ns = elapsed_ns(t1, t2),
        .decrypt_ns = elapsed_ns(t2, t3),
        .handle_ns = elapsed_ns(t3, t4),
        .packet_count = pkt_count,
        .errors = errors,
        .checksum = handle_out.checksum,
    };
}

const HandleSummary = struct {
    errors: u64,
    checksum: u64,
};

fn handle_e2e_packets(state: *BenchState, pkt_count: u32, ts_ms: u64) HandleSummary {
    assert(pkt_count > 0);
    assert(pkt_count <= e2e_packet_cap);

    const epoch_vals = [_]raptorcast.EpochValidators{.{
        .epoch = 1,
        .validators = &state.e2e_validators,
    }};
    const env = raptorcast.HandleEnv{
        .now_unix_ts_ms = ts_ms,
        .sender = state.e2e_keypairs[0].public_key,
        .epoch_validators = &epoch_vals,
        .secondary_groups = &.{},
        .proposer_checker = raptorcast.ProposerChecker.allow_all(),
    };

    const hdr_bytes: usize = wireauth.messages.data_packet_header_bytes;
    const wire_stride: usize = e2e_wire_packet_len;
    var decoded_count: u32 = 0;
    var errors: u64 = 0;
    var checksum: u64 = 0;

    var i: u32 = 0;
    while (i < pkt_count) : (i += 1) {
        const wire_buf = state.e2e_wire_bufs[@as(usize, i) * wire_stride ..][0..wire_stride];
        const plaintext = wire_buf[hdr_bytes..];
        const outcome = state.e2e_udp_receiver.handle_packet(plaintext, &env);
        switch (outcome.status) {
            .pending, .recently_decoded => {},
            .decoded => {
                decoded_count += 1;
                const msg = outcome.decoded.?.app_message;
                if (!std.mem.eql(u8, state.e2e_proposal, msg)) {
                    errors += 1;
                }
                checksum = mix_checksum(checksum, fold_checksum(msg));
            },
            else => errors += 1,
        }
    }
    if (decoded_count != 1) errors += 1;
    std.mem.doNotOptimizeAway(&checksum);
    return .{ .errors = errors, .checksum = checksum };
}

fn print_e2e_summary(
    pkt_count: u32,
    tot: *const TrialSummary,
    bld: *const TrialSummary,
    enc: *const TrialSummary,
    dec: *const TrialSummary,
    hdl: *const TrialSummary,
    errors: u64,
    checksum: u64,
) void {
    assert(pkt_count > 0);
    assert(tot.median_ns > 0);
    const div: f64 = @as(f64, @floatFromInt(e2e_iters_per_trial)) * 1e6;
    const tot_f: f64 = @floatFromInt(tot.median_ns);

    std.debug.print(
        "  e2e_v1_primary (128KiB, 5 validators, {d} pkts/proposal):\n" ++
            "    total={d:.3}ms/op [min={d:.3}, max={d:.3}] {d:.1} MB/s {d:.1} ops/s " ++
            "errors={d} cksum=0x{x:0>16}\n" ++
            "    stages: build_v1_primary={d:.3}ms ({d:.1}%)  wa_encrypt={d:.3}ms ({d:.1}%)  " ++
            "wa_decrypt={d:.3}ms ({d:.1}%)  udp_handle={d:.3}ms ({d:.1}%)\n",
        .{
            pkt_count,
            @as(f64, @floatFromInt(tot.median_ns)) / div,
            @as(f64, @floatFromInt(tot.min_ns)) / div,
            @as(f64, @floatFromInt(tot.max_ns)) / div,
            tot.mb_per_sec,
            tot.ops_per_sec,
            errors,
            checksum,
            @as(f64, @floatFromInt(bld.median_ns)) / div,
            (@as(f64, @floatFromInt(bld.median_ns)) * 100.0) / tot_f,
            @as(f64, @floatFromInt(enc.median_ns)) / div,
            (@as(f64, @floatFromInt(enc.median_ns)) * 100.0) / tot_f,
            @as(f64, @floatFromInt(dec.median_ns)) / div,
            (@as(f64, @floatFromInt(dec.median_ns)) * 100.0) / tot_f,
            @as(f64, @floatFromInt(hdl.median_ns)) / div,
            (@as(f64, @floatFromInt(hdl.median_ns)) * 100.0) / tot_f,
        },
    );
}

fn measure_stage_breakdown(
    io: std.Io,
    state: *BenchState,
    runs: u32,
    pkt_count: u32,
    out: *StageBreakdown,
) !void {
    assert(runs >= 1 and runs <= runs_max);
    assert(pkt_count > 0);

    const depth = raptorcast.packet.canonical_tree_depth_primary(
        e2e_proposal_bytes,
        e2e_validator_count,
    ).?;
    const sym_len: u32 = raptorcast.packet.v1_symbol_len_for_depth(depth);

    out.errors = 0;
    out.checksum = 0;

    var trial: u32 = 0;
    while (trial < runs) : (trial += 1) {
        var r10_e: u64 = 0;
        var r10_d: u64 = 0;
        var mk_b: u64 = 0;
        var mk_v: u64 = 0;
        var sp: u64 = 0;
        var wa: u64 = 0;

        var iter: u32 = 0;
        while (iter < e2e_iters_per_trial) : (iter += 1) {
            r10_e += try time_stage_r10_encode(io, state, sym_len, pkt_count, &out.checksum);
            r10_d += try time_stage_r10_decode(
                io,
                state,
                sym_len,
                pkt_count,
                &out.errors,
                &out.checksum,
            );
            const mk = time_stage_merkle(
                io,
                state,
                depth,
                sym_len,
                pkt_count,
                &out.errors,
                &out.checksum,
            );
            mk_b += mk.build_ns;
            mk_v += mk.verify_ns;
            sp += try time_stage_secp256k1(io, state, &out.errors, &out.checksum);
            wa += try time_stage_wireauth(io, state, pkt_count, &out.errors, &out.checksum);
        }
        out.r10_encode_ns[trial] = r10_e;
        out.r10_decode_ns[trial] = r10_d;
        out.merkle_build_ns[trial] = mk_b;
        out.merkle_verify_ns[trial] = mk_v;
        out.secp_ns[trial] = sp;
        out.wireauth_ns[trial] = wa;
    }
    std.mem.doNotOptimizeAway(&out.checksum);
    assert(out.errors == 0);
}

fn time_stage_r10_encode(
    io: std.Io,
    state: *BenchState,
    sym_len: u32,
    pkt_count: u32,
    checksum: *u64,
) !u64 {
    assert(sym_len > 0);
    assert(pkt_count <= r10_encoded_syms_cap);

    var local_alloc: StaticAllocator = undefined;
    local_alloc.init(state.e2e_r10_scratch);

    const t0 = now_monotonic_ns(io);
    var enc: raptor.Encoder = undefined;
    try enc.init(local_alloc.allocator(), .{
        .source_data = state.e2e_proposal,
        .symbol_len = sym_len,
    });
    const sym_usize: usize = @intCast(sym_len);
    var cid: u32 = 0;
    while (cid < pkt_count) : (cid += 1) {
        const dst = state.r10_encoded_syms[@as(usize, cid) * sym_usize ..][0..sym_usize];
        try enc.encode_symbol(dst, cid);
    }
    const t1 = now_monotonic_ns(io);

    checksum.* = mix_checksum(
        checksum.*,
        fold_checksum(state.r10_encoded_syms[0..sym_usize]),
    );
    return elapsed_ns(t0, t1);
}

fn time_stage_r10_decode(
    io: std.Io,
    state: *BenchState,
    sym_len: u32,
    pkt_count: u32,
    errors: *u64,
    checksum: *u64,
) !u64 {
    assert(sym_len > 0);
    assert(pkt_count > 0);

    const k: u32 = raptorcast.packet.div_ceil_u32(e2e_proposal_bytes, sym_len);
    var local_alloc: StaticAllocator = undefined;
    local_alloc.init(state.e2e_r10_scratch);

    const t0 = now_monotonic_ns(io);
    var dec: raptor.ManagedDecoder = undefined;
    try dec.init(local_alloc.allocator(), .{
        .num_source_symbols = k,
        .encoded_symbol_capacity = pkt_count,
        .symbol_len = sym_len,
    });
    local_alloc.seal();

    const sym_usize: usize = @intCast(sym_len);
    var cid: u32 = 0;
    while (cid < pkt_count) : (cid += 1) {
        const sym = state.r10_encoded_syms[@as(usize, cid) * sym_usize ..][0..sym_usize];
        try dec.received_encoded_symbol(sym, cid);
        if (dec.try_decode()) break;
    }
    const written = dec.reconstruct_source_data(state.e2e_decoded_tmp);
    const t1 = now_monotonic_ns(io);

    const decoded_slice = state.e2e_decoded_tmp[0..e2e_proposal_bytes];
    if (written == null or !std.mem.eql(u8, state.e2e_proposal, decoded_slice)) {
        errors.* += 1;
    }
    checksum.* = mix_checksum(checksum.*, fold_checksum(decoded_slice));
    return elapsed_ns(t0, t1);
}

const MerkleStageNs = struct {
    build_ns: u64,
    verify_ns: u64,
};

fn time_stage_merkle(
    io: std.Io,
    state: *BenchState,
    depth: u8,
    sym_len: u32,
    pkt_count: u32,
    errors: *u64,
    checksum: *u64,
) MerkleStageNs {
    assert(depth >= merkle.depth_min and depth <= 11);
    assert(pkt_count <= state.e2e_leaf_hashes.len);

    const sym_usize: usize = @intCast(sym_len);
    var siblings: [merkle.siblings_max]merkle.Hash20 = undefined;

    const t0 = now_monotonic_ns(io);
    var cid: u32 = 0;
    while (cid < pkt_count) : (cid += 1) {
        const leaf = state.r10_encoded_syms[@as(usize, cid) * sym_usize ..][0..sym_usize];
        state.e2e_leaf_hashes[cid] = merkle.hash_leaf(leaf);
    }
    state.e2e_merkle_tree.build(state.e2e_leaf_hashes[0..pkt_count], depth);
    const root = state.e2e_merkle_tree.root();
    const t1 = now_monotonic_ns(io);

    cid = 0;
    while (cid < pkt_count) : (cid += 1) {
        const sib_count = state.e2e_merkle_tree.proof(@intCast(cid), &siblings);
        const leaf = state.r10_encoded_syms[@as(usize, cid) * sym_usize ..][0..sym_usize];
        const leaf_hash = merkle.hash_leaf(leaf);
        const computed = merkle.compute_root(&leaf_hash, @intCast(cid), siblings[0..sib_count]);
        if (computed == null or !std.mem.eql(u8, &computed.?, &root)) {
            errors.* += 1;
        }
    }
    const t2 = now_monotonic_ns(io);

    checksum.* = mix_checksum(checksum.*, fold_checksum(&root));
    return .{ .build_ns = elapsed_ns(t0, t1), .verify_ns = elapsed_ns(t1, t2) };
}

fn time_stage_secp256k1(
    io: std.Io,
    state: *BenchState,
    errors: *u64,
    checksum: *u64,
) !u64 {
    assert(state.e2e_proposal.len == e2e_proposal_bytes);
    const msg = state.e2e_proposal[0..52];

    const t0 = now_monotonic_ns(io);
    const sig = state.e2e_keypairs[0].sign(.raptorcast_chunk, msg);
    const recovered = try sig.recover(.raptorcast_chunk, msg);
    const t1 = now_monotonic_ns(io);

    if (!recovered.eql(&state.e2e_keypairs[0].public_key)) {
        errors.* += 1;
    }
    const comp = recovered.to_compressed();
    checksum.* = mix_checksum(checksum.*, fold_checksum(&comp));
    assert(comp.len == 33);
    return elapsed_ns(t0, t1);
}

fn time_stage_wireauth(
    io: std.Io,
    state: *BenchState,
    pkt_count: u32,
    errors: *u64,
    checksum: *u64,
) !u64 {
    assert(pkt_count > 0);
    assert(pkt_count <= e2e_packet_cap);

    const hdr_bytes: usize = wireauth.messages.data_packet_header_bytes;
    const wire_stride: usize = e2e_wire_packet_len;
    const proposer_addr = wireauth.SocketAddr.init_v4(.{ 127, 0, 0, 1 }, 9000);
    const peer_pk = &state.e2e_keypairs[1].public_key;

    const t0 = now_monotonic_ns(io);
    var i: u32 = 0;
    while (i < pkt_count) : (i += 1) {
        const wire_buf = state.e2e_wire_bufs[@as(usize, i) * wire_stride ..][0..wire_stride];
        try state.e2e_wa_proposer.encrypt_packet_by_public_key(peer_pk, wire_buf);
        const res = try state.e2e_wa_peers[0].dispatch_packet(wire_buf, proposer_addr);
        if (res != .data or res.data.plaintext.len != e2e_segment_len) {
            errors.* += 1;
        }
    }
    const t1 = now_monotonic_ns(io);

    checksum.* = mix_checksum(
        checksum.*,
        fold_checksum(state.e2e_wire_bufs[hdr_bytes..wire_stride]),
    );
    return elapsed_ns(t0, t1);
}

fn print_stage_breakdown(
    runs: u32,
    pkt_count: u32,
    e2e_median_ns: u64,
    breakdown: *const StageBreakdown,
) void {
    assert(runs >= 1 and runs <= runs_max);
    assert(e2e_median_ns > 0);

    const bytes: u64 = @as(u64, e2e_proposal_bytes) * @as(u64, e2e_iters_per_trial);
    const ops: u64 = e2e_iters_per_trial;
    const r10_e = summarize_trials(breakdown.r10_encode_ns[0..runs], bytes, ops);
    const r10_d = summarize_trials(breakdown.r10_decode_ns[0..runs], bytes, ops);
    const mk_b = summarize_trials(breakdown.merkle_build_ns[0..runs], bytes, ops);
    const mk_v = summarize_trials(breakdown.merkle_verify_ns[0..runs], bytes, ops);
    const sp = summarize_trials(breakdown.secp_ns[0..runs], bytes, ops);
    const wa = summarize_trials(breakdown.wireauth_ns[0..runs], bytes, ops);

    const div: f64 = @as(f64, @floatFromInt(e2e_iters_per_trial)) * 1e6;
    const tot_f: f64 = @floatFromInt(e2e_median_ns);
    const mk_total_e2e: f64 = @floatFromInt(mk_b.median_ns * 2 + mk_v.median_ns);

    std.debug.print(
        "  component breakdown (128KiB, {d} pkts, % of E2E wall time):\n" ++
            "    r10_encode (1x)       : {d:.3}ms/op ({d:.1}% of E2E; E2E 2x = {d:.1}%)\n" ++
            "    r10_decode (1x)       : {d:.3}ms/op ({d:.1}% of E2E)\n" ++
            "    merkle build (1x)     : {d:.3}ms/op ({d:.1}% of E2E; E2E 2x = {d:.1}%)\n" ++
            "    merkle verify ({d}x)  : {d:.3}ms/op ({d:.1}% of E2E; Merkle total = {d:.1}%)\n" ++
            "    secp256k1 sign+recover: {d:.3}ms/op ({d:.1}% of E2E)\n" ++
            "    wireauth AEGIS enc+dec: {d:.3}ms/op ({d:.1}% of E2E)\n" ++
            "    breakdown_errors={d} breakdown_cksum=0x{x:0>16}\n",
        .{
            pkt_count,
            @as(f64, @floatFromInt(r10_e.median_ns)) / div,
            (@as(f64, @floatFromInt(r10_e.median_ns)) * 100.0) / tot_f,
            (@as(f64, @floatFromInt(r10_e.median_ns)) * 200.0) / tot_f,
            @as(f64, @floatFromInt(r10_d.median_ns)) / div,
            (@as(f64, @floatFromInt(r10_d.median_ns)) * 100.0) / tot_f,
            @as(f64, @floatFromInt(mk_b.median_ns)) / div,
            (@as(f64, @floatFromInt(mk_b.median_ns)) * 100.0) / tot_f,
            (@as(f64, @floatFromInt(mk_b.median_ns)) * 200.0) / tot_f,
            pkt_count,
            @as(f64, @floatFromInt(mk_v.median_ns)) / div,
            (@as(f64, @floatFromInt(mk_v.median_ns)) * 100.0) / tot_f,
            (mk_total_e2e * 100.0) / tot_f,
            @as(f64, @floatFromInt(sp.median_ns)) / div,
            (@as(f64, @floatFromInt(sp.median_ns)) * 100.0) / tot_f,
            @as(f64, @floatFromInt(wa.median_ns)) / div,
            (@as(f64, @floatFromInt(wa.median_ns)) * 100.0) / tot_f,
            breakdown.errors,
            breakdown.checksum,
        },
    );
}
