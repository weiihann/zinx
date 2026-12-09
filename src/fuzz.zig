const std = @import("std");
const stdx = @import("stdx");
const testing = @import("testing");
const merkle = @import("merkle");
const leanudp = @import("leanudp");
const raptor = @import("raptor");
const crypto = @import("crypto");
const wireauth = @import("wireauth");
const dataplane = @import("dataplane");
const peer_discovery = @import("peer_discovery");
const raptorcast = @import("raptorcast");
const assert = stdx.assert;
const Clock = stdx.Clock;
const Prng = stdx.Prng;
const Ratio = stdx.Ratio;
const StaticAllocator = stdx.StaticAllocator;
const FuzzArgs = testing.FuzzArgs;
const PacketSimulator = testing.PacketSimulator;

pub fn main(init: std.process.Init) !void {
    const argv = try collect_args(init.arena.allocator(), init.minimal.args);
    const args = try FuzzArgs.parse(argv, .{
        .seed = 42,
        .events_max = 500,
        .ticks_max = 500,
        .target_name = "all",
    });

    assert(args.events_max > 0);
    assert(args.target_name.len > 0);

    try dispatch_target(args.target_name, args.seed, args.events_max);

    std.debug.print(
        "fuzz: OK (target={s}, seed={d}, events={d})\n",
        .{ args.target_name, args.seed, args.events_max },
    );
}

fn dispatch_target(name: []const u8, seed: u64, events_max: u64) !void {
    assert(name.len > 0);
    assert(events_max > 0);
    if (std.mem.eql(u8, name, "all")) {
        try run_smoke_fuzzer(seed, events_max);
        try run_merkle_fuzzer(seed, @min(events_max, 200));
        try run_leanudp_fuzzer(seed, @min(events_max, 200));
        try run_r10_fuzzer(seed, @min(events_max, 40));
        try run_wireauth_fuzzer(seed, @min(events_max, 100));
        try run_dataplane_fuzzer(seed, @min(events_max, 200));
        try run_peer_discovery_fuzzer(seed, @min(events_max, 100));
        try run_packet_fuzzer(seed, @min(events_max, 200));
        try run_assigner_fuzzer(seed, @min(events_max, 50));
        try run_decoder_cache_fuzzer(seed, @min(events_max, 40));
        try run_secondary_group_fuzzer(seed, @min(events_max, 200));
    } else if (std.mem.eql(u8, name, "smoke")) {
        try run_smoke_fuzzer(seed, events_max);
    } else if (std.mem.eql(u8, name, "merkle")) {
        try run_merkle_fuzzer(seed, events_max);
    } else if (std.mem.eql(u8, name, "leanudp")) {
        try run_leanudp_fuzzer(seed, events_max);
    } else if (std.mem.eql(u8, name, "r10")) {
        try run_r10_fuzzer(seed, events_max);
    } else if (std.mem.eql(u8, name, "wireauth")) {
        try run_wireauth_fuzzer(seed, events_max);
    } else if (std.mem.eql(u8, name, "dataplane")) {
        try run_dataplane_fuzzer(seed, events_max);
    } else if (std.mem.eql(u8, name, "peer_discovery")) {
        try run_peer_discovery_fuzzer(seed, events_max);
    } else if (std.mem.eql(u8, name, "packet")) {
        try run_packet_fuzzer(seed, events_max);
    } else if (std.mem.eql(u8, name, "assigner")) {
        try run_assigner_fuzzer(seed, events_max);
    } else if (std.mem.eql(u8, name, "decoder_cache")) {
        try run_decoder_cache_fuzzer(seed, events_max);
    } else if (std.mem.eql(u8, name, "secondary_group")) {
        try run_secondary_group_fuzzer(seed, events_max);
    } else {
        std.debug.print("fuzz: unknown target `{s}`\n", .{name});
        return error.UnknownFuzzTarget;
    }
}

fn collect_args(
    arena: std.mem.Allocator,
    raw_args: std.process.Args,
) ![]const []const u8 {
    var iter = raw_args.iterate();
    _ = iter.next();
    var list: std.ArrayList([]const u8) = .empty;
    var count: u32 = 0;
    const args_max: u32 = 64;
    while (count < args_max) : (count += 1) {
        const next = iter.next() orelse break;
        try list.append(arena, next);
    }
    assert(list.items.len <= args_max);
    assert(count <= args_max);
    return list.items;
}

fn run_smoke_fuzzer(seed: u64, events_max: u64) !void {
    assert(events_max > 0);
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    var sim: PacketSimulator = undefined;
    try sim.init(static_alloc.allocator(), .{
        .node_count = 8,
        .in_flight_max = 128,
        .seed = seed,
        .faults = .{
            .drop_chance = Ratio.init(1, 10),
            .duplicate_chance = Ratio.init(1, 20),
            .corrupt_chance = Ratio.init(1, 20),
            .one_way_delay_ticks_min = 1,
            .one_way_delay_ticks_max = 5,
        },
    });
    static_alloc.seal();
    assert(static_alloc.is_sealed());

    var prng = Prng.from_seed(seed ^ 0x55aa55aa);
    var clock = Clock.init(.{ .unix_ts_ms = 1_700_000_000_000, .monotonic_ns = 0 });
    var delivered: [16]PacketSimulator.DeliveredPacket = undefined;
    var payload: [64]u8 = undefined;

    var step: u64 = 0;
    while (step < events_max) : (step += 1) {
        const len = prng.range_inclusive(u16, 1, 64);
        prng.fill(payload[0..len]);
        _ = sim.submit(.{
            .source_node = prng.int_inclusive(u8, 7),
            .target_node = prng.int_inclusive(u8, 7),
            .payload = payload[0..len],
        });
        clock.advance_ms(1);
        _ = sim.advance_and_deliver(&delivered);
    }

    assert(sim.delivered_count + sim.dropped_count + sim.in_flight_count ==
        sim.submitted_count + sim.duplicated_count);
}

fn run_merkle_fuzzer(seed: u64, events_max: u64) !void {
    assert(events_max > 0);
    var backing: [64 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    var tree: merkle.MerkleTree = undefined;
    try tree.init(static_alloc.allocator(), 9);
    static_alloc.seal();

    var prng = Prng.from_seed(seed);
    var leaves: [256]merkle.Hash20 = undefined;
    var siblings: [merkle.siblings_max]merkle.Hash20 = undefined;
    var raw_leaf: [32]u8 = undefined;

    var step: u64 = 0;
    while (step < events_max) : (step += 1) {
        const depth = prng.range_inclusive(u8, 1, 9);
        const cap: u16 = @as(u16, 1) << @intCast(depth - 1);
        const count = prng.range_inclusive(u16, 1, cap);
        var i: u16 = 0;
        while (i < count) : (i += 1) {
            prng.fill(&raw_leaf);
            leaves[i] = merkle.hash_leaf(&raw_leaf);
        }
        tree.build(leaves[0..count], depth);
        const idx = prng.int_inclusive(u16, count - 1);
        const sib_len = tree.proof(idx, &siblings);
        const root_computed = merkle.compute_root(&leaves[idx], idx, siblings[0..sib_len]).?;
        assert(std.mem.eql(u8, &root_computed, &tree.root()));
    }
}

fn run_leanudp_fuzzer(seed: u64, events_max: u64) !void {
    assert(events_max > 0);
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    var dec: leanudp.Decoder = undefined;
    try dec.init(static_alloc.allocator(), .{
        .dedicated_slots = 4,
        .priority_slots = 8,
        .regular_slots = 8,
        .max_fragment_bytes = 64,
        .message_bytes_max = 4096,
        .message_timeout_ns = leanudp.default_message_timeout_ns,
        .seed = seed,
    });
    static_alloc.seal();

    var prng = Prng.from_seed(seed);
    var enc = leanudp.Encoder.init(.{
        .max_fragment_bytes = 64,
        .message_bytes_max = 4096,
    });
    var payload: [512]u8 = undefined;
    var wire: [1024]u8 = undefined;
    var frags: [32][]const u8 = undefined;
    var out: [4096]u8 = undefined;

    var step: u64 = 0;
    while (step < events_max) : (step += 1) {
        const len = prng.range_inclusive(u16, 0, 512);
        prng.fill(payload[0..len]);
        const count = try enc.encode_next(payload[0..len], &wire, &frags);
        var j: u16 = count;
        while (j > 0) {
            j -= 1;
            const res = try dec.decode(.{
                .identity = step,
                .tier = prng.enum_uniform(leanudp.Tier),
                .now_monotonic_ns = step * 1000,
                .packet = frags[j],
                .out_message = &out,
            });
            if (j == 0) {
                assert(res.complete == len);
                assert(std.mem.eql(u8, out[0..len], payload[0..len]));
            }
        }
        // Exercise DIV-001/DIV-002 adversarial packets without corrupting valid streams.
        if (step % 8 == 0) {
            var bad_hdr: [12]u8 = .{ 1, 0xaa, 0x00, 5, 0, 0x00, 1, 2, 3, 4, 5, 6 };
            _ = dec.decode(.{
                .identity = 9999,
                .tier = .regular,
                .now_monotonic_ns = step * 1000,
                .packet = &bad_hdr,
                .out_message = &out,
            }) catch {};
            bad_hdr[3] = 2;
            bad_hdr[5] = leanudp.end_flag;
            _ = dec.decode(.{
                .identity = 9999,
                .tier = .regular,
                .now_monotonic_ns = step * 1000,
                .packet = &bad_hdr,
                .out_message = &out,
            }) catch {};
        }
    }
}

fn run_r10_fuzzer(seed: u64, events_max: u64) !void {
    assert(events_max > 0);
    var prng = Prng.from_seed(seed);
    var backing: [512 * 1024]u8 align(16) = undefined;
    var src: [1024]u8 = undefined;
    var sym: [32]u8 = undefined;
    var recon: [1024]u8 = undefined;

    var step: u64 = 0;
    while (step < events_max) : (step += 1) {
        const src_len = prng.range_inclusive(u16, 1, 512);
        const sym_len = prng.range_inclusive(u16, 8, 32);
        prng.fill(src[0..src_len]);

        var static_alloc: StaticAllocator = undefined;
        static_alloc.init(&backing);
        var enc: raptor.Encoder = undefined;
        try enc.init(static_alloc.allocator(), .{
            .source_data = src[0..src_len],
            .symbol_len = sym_len,
        });
        const k: u32 = enc.num_source_symbols();
        const needed: u32 = k * 2 + 12;
        var dec: raptor.ManagedDecoder = undefined;
        try dec.init(static_alloc.allocator(), .{
            .num_source_symbols = k,
            .encoded_symbol_capacity = needed + 4,
            .symbol_len = sym_len,
        });
        static_alloc.seal();

        const base_esi = prng.range_inclusive(u32, 0, 10_000);
        var i: u32 = 0;
        while (i < needed) : (i += 1) {
            const esi = base_esi + i;
            try enc.encode_symbol(sym[0..sym_len], esi);
            try dec.received_encoded_symbol(sym[0..sym_len], esi);
            if (i == 0) {
                // Inject duplicate ESI to exercise rank-deficiency handling.
                try dec.received_encoded_symbol(sym[0..sym_len], esi);
            }
        }
        assert(dec.try_decode());
        dec.check();
        const out_len = dec.reconstruct_source_data(&recon).?;
        assert(out_len >= src_len);
        assert(std.mem.eql(u8, recon[0..src_len], src[0..src_len]));
    }
}

fn run_wireauth_fuzzer(seed: u64, events_max: u64) !void {
    assert(events_max > 0);
    var prng = Prng.from_seed(seed);
    var filter: wireauth.ReplayFilter = undefined;
    filter.init();
    var step: u64 = 0;
    while (step < events_max) : (step += 1) {
        const counter = prng.range_inclusive(u64, 0, 20_000);
        if (filter.check(counter)) |_| {
            filter.update(counter);
            assert(filter.check(counter) == error.NonceDuplicate);
        } else |_| {}
    }
    // DIV-004 invariant: u64::MAX is always rejected.
    assert(filter.check(std.math.maxInt(u64)) == error.NonceExhausted);
}

fn run_dataplane_fuzzer(seed: u64, events_max: u64) !void {
    assert(events_max > 0);
    var backing: [128 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    var queue: dataplane.PacingQueue = undefined;
    try queue.init(static_alloc.allocator(), .{
        .global_bytes_per_sec = 100_000,
        .peer_bytes_per_sec = 50_000,
        .queued_bytes_max = 16_384,
        .peers_max = 16,
        .items_max = 64,
    });
    static_alloc.seal();

    var prng = Prng.from_seed(seed);
    var now_ns: u64 = 1_000_000;
    var step: u64 = 0;
    while (step < events_max) : (step += 1) {
        now_ns += prng.range_inclusive(u64, 100_000, 2_000_000);
        const peer = dataplane.PeerAddr{
            .ip = .{ 10, 0, 0, prng.range_inclusive(u8, 1, 8) },
            .port = 8000,
        };
        const pkt = dataplane.Packet{
            .id = step,
            .payload_offset = 0,
            .payload_bytes = prng.range_inclusive(u32, 32, 1200),
            .stride_bytes = 600,
        };
        queue.enqueue(peer, prng.enum_uniform(dataplane.UdpPriority), &pkt) catch {};
        _ = queue.dequeue(now_ns, 65_507);
    }
    assert(queue.pending_count <= 64);
    assert(queue.wait_len + queue.ready_len <= 16);
}

fn run_peer_discovery_fuzzer(seed: u64, events_max: u64) !void {
    assert(events_max > 0);
    var prng = Prng.from_seed(seed);
    var raw: [128]u8 = undefined;
    var decoded: peer_discovery.PeerDiscoveryMessage = undefined;
    var step: u64 = 0;
    while (step < events_max) : (step += 1) {
        const len = prng.range_inclusive(u16, 0, 128);
        prng.fill(raw[0..len]);
        peer_discovery.PeerDiscoveryMessage.decode_into(raw[0..len], &decoded) catch {};
    }
    assert(step == events_max);
}

fn run_packet_fuzzer(seed: u64, events_max: u64) !void {
    assert(events_max > 0);
    var prng = Prng.from_seed(seed);
    const kp = crypto.KeyPair.generate(&prng);
    const peer = crypto.KeyPair.generate(&prng);
    var backing: [1024 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    var scratch: raptorcast.BuildScratch = undefined;
    try scratch.init(static_alloc.allocator(), .{
        .packet_cap = 16,
        .segment_len_max = 1440,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 8,
        .group_nodes_cap = 4,
    });
    static_alloc.seal();

    var msg: [2400]u8 = undefined;
    prng.fill(&msg);
    const builder = raptorcast.MessageBuilder{
        .keypair = &kp,
        .unix_ts_ms = 1_700_000_000_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = raptorcast.packet.v0_default_depth,
        .v0_redundancy = raptorcast.Redundancy.from_u8(2),
    };
    const vals = [_]raptorcast.ValidatorStake{
        .{ .node = kp.public_key, .stake = 100 },
        .{ .node = peer.public_key, .stake = 200 },
    };
    const n = try builder.build_v1_primary(1, 5, &vals, &msg, &scratch);
    assert(n > 0);

    var raw: [1500]u8 = undefined;
    var step: u64 = 0;
    while (step < events_max) : (step += 1) {
        const base = scratch.packets[step % n].data;
        const len = if (prng.boolean())
            base.len
        else
            prng.range_inclusive(u16, 0, @intCast(base.len));
        @memcpy(raw[0..len], base[0..len]);
        if (len > 0) {
            const flip_idx = prng.int_inclusive(u16, @intCast(len - 1));
            raw[flip_idx] ^= (@as(u8, 1) << prng.int(u3));
        }
        if (raptorcast.parse_packet(raw[0..len])) |parsed| {
            _ = raptorcast.packet.validate_packet(&parsed, 1_700_000_000_000, 10_000) catch {};
        } else |_| {}
    }
    assert(step == events_max);
}

fn run_assigner_fuzzer(seed: u64, events_max: u64) !void {
    assert(events_max > 0);
    var prng = Prng.from_seed(seed);
    var out: [64]u16 = undefined;
    var seen: [64]bool = undefined;
    var vals: [8]raptorcast.ValidatorStake = undefined;
    var vals_scratch: [8]raptorcast.ValidatorStake = undefined;
    var rem: [8]raptorcast.assigner.RemainingObligation = undefined;
    var nodes_buf: [8]crypto.PublicKey = undefined;
    var chunks_buf: [128]u16 = undefined;
    var assign = raptorcast.ChunkAssignment.init_buffers(&nodes_buf, &chunks_buf);

    var k: u8 = 0;
    while (k < 8) : (k += 1) {
        vals[k] = .{ .node = crypto.KeyPair.generate(&prng).public_key, .stake = 1 };
    }

    var step: u64 = 0;
    while (step < events_max) : (step += 1) {
        var shuffle_seed: [32]u8 = undefined;
        prng.fill(&shuffle_seed);
        const count = prng.range_inclusive(u16, 1, 64);
        raptorcast.shuffle_indices(&shuffle_seed, out[0..count]);
        @memset(seen[0..count], false);
        var i: u16 = 0;
        while (i < count) : (i += 1) {
            assert(out[i] < count and !seen[out[i]]);
            seen[out[i]] = true;
        }

        // Exercise skewed u256 StakePartition with rounding chunks.
        var v_i: u8 = 0;
        while (v_i < 8) : (v_i += 1) {
            vals[v_i].stake = prng.range_inclusive(u64, 1, 1_000_000_000);
        }
        var part = try raptorcast.StakePartition.init_excluding_author(
            &vals_scratch,
            &vals,
            &vals[0].node,
        );
        part.shuffle(&shuffle_seed);
        try part.assign(
            prng.range_inclusive(u32, 1, 20),
            raptorcast.Redundancy.deterministic_default,
            &rem,
            &assign,
        );
        assert(assign.chunk_count > 0);
    }
}

fn run_decoder_cache_fuzzer(seed: u64, events_max: u64) !void {
    assert(events_max > 0);
    var backing: [4 * 1024 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    const tier = raptorcast.decoding.TierPoolConfig{
        .slot_cap = 3,
        .min_slots_per_author = 1,
        .max_bytes_per_author = 512 * 1024,
        .max_total_bytes = 2 * 1024 * 1024,
        .slot_arena_bytes = 256 * 1024,
        .staging_symbols_cap = 16,
        .symbol_bytes_max = 1440,
        .seen_esis_cap = 128,
    };
    var cache: raptorcast.DecoderCache = undefined;
    try cache.init(static_alloc.allocator(), .{
        .udp_message_max_age_ms = 10_000,
        .recently_decoded_cap = 8,
        .recently_decoded_seen_esis_cap = 128,
        .broadcast_tier = tier,
        .validator_tier = tier,
        .p2p_tier = tier,
    });
    static_alloc.seal();
    assert(static_alloc.is_sealed());

    var prng = Prng.from_seed(seed);
    const author = crypto.KeyPair.generate(&prng).public_key;
    var out_buf: [8192]u8 = undefined;
    var sym: [1040]u8 = undefined;
    var step: u64 = 0;
    while (step < events_max) : (step += 1) {
        prng.fill(&sym);
        var root: merkle.Hash20 = undefined;
        prng.fill(&root);
        const chunk = raptorcast.ValidatedChunk{
            .symbol_payload = &sym,
            .raw_packet = &sym,
            .signature_raw = [_]u8{0} ** 65,
            .author = author,
            .group_id = .{ .primary = 1 },
            .unix_ts_ms = 1_000_000 + step,
            .app_message_hash = null,
            .merkle_root = root,
            .app_message_len = 2080,
            .encoding_scheme = .{ .deterministic25 = step + 1 },
            .broadcast_mode = .primary,
            .recipient_hash = null,
            .chunk_id = prng.int_inclusive(u16, 40),
            .num_source_symbols = 2,
            .encoded_symbol_capacity = 32,
            .signed_over = .{ .v1 = [_]u8{0} ** 117 },
        };
        const ctx = raptorcast.decoding.DecodingContext{
            .now_unix_ts_ms = 1_000_000 + step,
            .validator_set_size = 5,
            .author_is_validator = true,
        };
        _ = cache.try_decode(&chunk, ctx, &out_buf) catch {};
    }
    assert(step == events_max);
}

fn run_secondary_group_fuzzer(seed: u64, events_max: u64) !void {
    assert(events_max > 0);
    var prng = Prng.from_seed(seed);
    var raw: [256]u8 = undefined;
    var msg: raptorcast.FullNodesGroupMessage = undefined;
    var step: u64 = 0;
    while (step < events_max) : (step += 1) {
        const len = prng.range_inclusive(u16, 0, 256);
        prng.fill(raw[0..len]);
        raptorcast.FullNodesGroupMessage.decode_into(raw[0..len], &msg) catch {};
    }
    assert(step == events_max);
}
