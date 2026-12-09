const std = @import("std");
const stdx = @import("stdx");
const testing = @import("testing");
const crypto = @import("crypto");
const wireauth = @import("wireauth");
const leanudp = @import("leanudp");
const peer_discovery = @import("peer_discovery");
const raptorcast = @import("raptorcast");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;
const Clock = stdx.Clock;
const Prng = stdx.Prng;
const Ratio = stdx.Ratio;
const StaticAllocator = stdx.StaticAllocator;
const FuzzArgs = testing.FuzzArgs;
const PacketSimulator = testing.PacketSimulator;
const TraceHash = testing.TraceHash;

const validator_count: u8 = 5;
const full_node_count: u8 = 2;
const node_count: u8 = validator_count + full_node_count;
const rounds_total: u64 = 6;
const equivocation_round: u64 = 3;
const tainted_round: u64 = 4;
const recovery_round: u64 = 6;
const secondary_target_round: u64 = 3;
const payload_bytes: u32 = 9_800;
const sec_payload_bytes: u32 = 4_000;
const bad_payload_bytes: u32 = 2_500;
const seed_backing_bytes: u32 = 32 * 1024 * 1024;
const default_seeds = [_]u64{ 42, 7, 1337 };
const direct_msg_bytes: u32 = 2_400;
const direct_flow_count: u8 = 3;
const direct_frag_bytes_max: u16 = 512;
const merkle_siblings_max: u8 = raptorcast.packet.v1_depth_max - 1;
const wire_port_header_bytes: u16 = 1;
const wire_data_overhead: u16 = wire_port_header_bytes + wireauth.messages.data_packet_header_bytes;

const LinkPair = struct { a: u8, b: u8 };
const cluster_links = [_]LinkPair{
    .{ .a = 0, .b = 1 }, .{ .a = 0, .b = 2 }, .{ .a = 0, .b = 3 }, .{ .a = 0, .b = 4 },
    .{ .a = 1, .b = 2 }, .{ .a = 1, .b = 3 }, .{ .a = 1, .b = 4 }, .{ .a = 2, .b = 3 },
    .{ .a = 2, .b = 4 }, .{ .a = 3, .b = 4 }, .{ .a = 0, .b = 5 }, .{ .a = 0, .b = 6 },
    .{ .a = 5, .b = 6 },
};
const expected_wa_sessions: u32 = cluster_links.len * 2;

comptime {
    const primary_depth = raptorcast.packet.canonical_tree_depth_primary(
        payload_bytes,
        validator_count,
    ).?;
    const primary_sym_len = raptorcast.packet.v1_symbol_len_for_depth(primary_depth);
    const primary_source_symbols = raptorcast.packet.div_ceil_u32(payload_bytes, primary_sym_len);
    comptime_assert(primary_source_symbols >= 9);
    comptime_assert(raptorcast.packet.div_ceil_u32(primary_source_symbols, 8) >= 2);
    comptime_assert(node_count == 7);
    comptime_assert(merkle_siblings_max == 14);
    comptime_assert(wire_data_overhead == 33);
    comptime_assert(
        wire_data_overhead + raptorcast.packet.v1_default_segment_len <=
            PacketSimulator.packet_bytes_max,
    );
}

const WirePort = enum(u8) {
    authenticated_udp = 1,
    direct_udp = 2,

    fn from_u8(raw: u8) ?WirePort {
        const port: ?WirePort = switch (raw) {
            1 => .authenticated_udp,
            2 => .direct_udp,
            else => null,
        };
        if (port) |p| assert(@intFromEnum(p) == raw);
        if (port == null) assert(raw != 1 and raw != 2);
        return port;
    }
};

const SimPhase = enum(u8) {
    wireauth_discovery = 1,
    secondary = 2,
    direct_udp = 3,
    primary_v1 = 4,
};

const ActiveSecondaryGroup = struct {
    active: bool,
    publisher: crypto.PublicKey,
    round_start: u64,
    round_end: u64,
    members: [full_node_count]crypto.PublicKey,
    members_len: u8,

    fn as_secondary_group(self: *const ActiveSecondaryGroup) raptorcast.SecondaryGroup {
        assert(self.active);
        assert(self.members_len > 0);
        return .{
            .publisher = self.publisher,
            .round_start = self.round_start,
            .round_end = self.round_end,
            .members = self.members[0..self.members_len],
        };
    }
};

const ReplayProbe = struct {
    captured: bool,
    injected: bool,
    source_node: u8,
    target_node: u8,
    len: u16,
    wire_bytes: [PacketSimulator.packet_bytes_max]u8,
};

const DirectFlow = struct {
    source_node: u8,
    target_node: u8,
    tier: leanudp.Tier,
    delivered: bool,
    payload: [direct_msg_bytes]u8,
};

const SimOutcome = struct {
    trace_digest: [32]u8,
    wa_sessions: u32,
    wa_replays_rejected: u64,
    discovery_pongs: u64,
    discovery_lookups: u64,
    sec_deliveries: u32,
    leanudp_deliveries: u32,
    honest_deliveries: u64,
    rebroadcasts_sent: u64,
    equivocations_rejected: u64,
    tainted_decodes: u64,
    unauthorized_rejected: u64,
    recovery_deliveries: u32,
};

const ClusterState = struct {
    keypairs: [node_count]crypto.KeyPair,
    name_records: [node_count]peer_discovery.MonadNameRecord,
    validators: [validator_count]raptorcast.ValidatorStake,
    validator_pks: [validator_count]crypto.PublicKey,
    wa_managers: [node_count]wireauth.Manager,
    udp_states: [node_count]raptorcast.UdpState,
    discoveries: [node_count]peer_discovery.PeerDiscovery,
    lean_encoders: [node_count]leanudp.Encoder,
    lean_decoders: [node_count]leanudp.Decoder,
    publisher: raptorcast.Publisher,
    clients: [full_node_count]raptorcast.Client,
    active_sec_groups: [full_node_count]ActiveSecondaryGroup,
    scratch_a: raptorcast.BuildScratch,
    scratch_b: raptorcast.BuildScratch,
    net: PacketSimulator,
    clock: Clock,
    prng: Prng,
    node_prngs: [node_count]Prng,
    trace: TraceHash,
    phase: SimPhase,
    current_epoch: u64,
    current_round: u64,
    replay_probe: ReplayProbe,
    direct_flows: [direct_flow_count]DirectFlow,
    expected_sec_msg: [sec_payload_bytes]u8,
    sec_delivered_flags: [full_node_count]bool,
    expected_msg_a: [payload_bytes]u8,
    expected_msg_b: [bad_payload_bytes]u8,
    delivered_hash: [validator_count][32]u8,
    delivered_flags: [validator_count]bool,
    disc_msg_scratch: peer_discovery.PeerDiscoveryMessage,
    group_msg_scratch: raptorcast.FullNodesGroupMessage,
    rlp_buf_a: [4096]u8,
    rlp_buf_b: [4096]u8,
    lean_wire_buf: [4096]u8,
    lean_decode_buf: [8192]u8,
    wa_replays_rejected: u64,
    wa_drops: u64,
    discovery_pongs: u64,
    discovery_lookups: u64,
    sec_deliveries: u32,
    leanudp_deliveries: u32,
    honest_deliveries: u64,
    rebroadcasts_sent: u64,
    equivocations_rejected: u64,
    tainted_decodes: u64,
    unauthorized_rejected: u64,
    recovery_deliveries: u32,
};

const SeedJob = struct {
    backing: []u8,
    seed: u64,
    ticks_max: u64,
    outcome: SimOutcome,
    err: ?anyerror,
};

pub fn main(init: std.process.Init) !void {
    const argv = try collect_args(init.arena.allocator(), init.minimal.args);
    const args = try FuzzArgs.parse(argv, .{
        .seed = 0,
        .events_max = 1000,
        .ticks_max = 35,
        .target_name = "vopr",
    });

    assert(args.ticks_max > 0);
    if (args.seed != 0) {
        const backing = try init.gpa.alloc(u8, seed_backing_bytes);
        defer init.gpa.free(backing);
        const outcome = try verify_seed(backing, args.seed, args.ticks_max);
        print_outcome(args.seed, &outcome);
    } else {
        try run_default_seeds_parallel(init.gpa, args.ticks_max);
    }
}

fn run_default_seeds_parallel(gpa: std.mem.Allocator, ticks_max: u64) !void {
    assert(ticks_max > 0);
    const total_bytes: usize = @as(usize, default_seeds.len) * @as(usize, seed_backing_bytes);
    const backing = try gpa.alloc(u8, total_bytes);
    defer gpa.free(backing);

    var jobs: [default_seeds.len]SeedJob = undefined;
    var threads: [default_seeds.len]std.Thread = undefined;
    var spawned: u8 = 0;
    defer {
        while (spawned > 0) {
            spawned -= 1;
            threads[spawned].join();
        }
    }

    var i: u8 = 0;
    while (i < default_seeds.len) : (i += 1) {
        const off: usize = @as(usize, i) * @as(usize, seed_backing_bytes);
        jobs[i] = .{
            .backing = backing[off .. off + seed_backing_bytes],
            .seed = default_seeds[i],
            .ticks_max = ticks_max,
            .outcome = undefined,
            .err = null,
        };
        threads[i] = try std.Thread.spawn(.{}, seed_worker, .{&jobs[i]});
        spawned += 1;
    }
    assert(spawned == default_seeds.len);

    while (spawned > 0) {
        spawned -= 1;
        threads[spawned].join();
    }

    i = 0;
    while (i < default_seeds.len) : (i += 1) {
        if (jobs[i].err) |e| return e;
        print_outcome(jobs[i].seed, &jobs[i].outcome);
    }
}

fn seed_worker(job: *SeedJob) void {
    assert(job.backing.len == seed_backing_bytes);
    assert(job.ticks_max > 0);
    job.outcome = verify_seed(job.backing, job.seed, job.ticks_max) catch |e| {
        job.err = e;
        return;
    };
}

fn verify_seed(backing: []u8, seed: u64, ticks_max: u64) !SimOutcome {
    assert(ticks_max > 0);
    const first = try run_full_stack_sim(backing, seed, ticks_max);
    const second = try run_full_stack_sim(backing, seed, ticks_max);

    assert(std.mem.eql(u8, &first.trace_digest, &second.trace_digest));
    assert(first.wa_sessions == second.wa_sessions);
    assert(first.wa_replays_rejected == second.wa_replays_rejected);
    assert(first.discovery_pongs == second.discovery_pongs);
    assert(first.discovery_lookups == second.discovery_lookups);
    assert(first.sec_deliveries == second.sec_deliveries);
    assert(first.leanudp_deliveries == second.leanudp_deliveries);
    assert(first.honest_deliveries == second.honest_deliveries);
    assert(first.rebroadcasts_sent == second.rebroadcasts_sent);
    assert(first.equivocations_rejected == second.equivocations_rejected);
    assert(first.tainted_decodes == second.tainted_decodes);
    assert(first.unauthorized_rejected == second.unauthorized_rejected);
    assert(first.recovery_deliveries == second.recovery_deliveries);

    assert(first.wa_sessions == expected_wa_sessions);
    assert(first.wa_replays_rejected > 0);
    assert(first.discovery_pongs > 0);
    assert(first.discovery_lookups > 0);
    assert(first.sec_deliveries >= full_node_count);
    assert(first.leanudp_deliveries == direct_flow_count);
    assert(first.recovery_deliveries == validator_count - 1);
    return first;
}

fn print_outcome(seed: u64, out: *const SimOutcome) void {
    assert(out.wa_sessions == expected_wa_sessions);
    assert(out.recovery_deliveries == validator_count - 1);
    std.debug.print(
        "sim: OK (vopr seed={d}, wa_sess={d}, wa_rep={d}, pongs={d}, lookups={d}, " ++
            "sec={d}, lean={d}, deliv={d}, rb={d}, eq={d}, taint={d}, unauth={d}, " ++
            "rec={d}/{d})\n",
        .{
            seed,
            out.wa_sessions,
            out.wa_replays_rejected,
            out.discovery_pongs,
            out.discovery_lookups,
            out.sec_deliveries,
            out.leanudp_deliveries,
            out.honest_deliveries,
            out.rebroadcasts_sent,
            out.equivocations_rejected,
            out.tainted_decodes,
            out.unauthorized_rejected,
            out.recovery_deliveries,
            validator_count - 1,
        },
    );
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

fn run_full_stack_sim(backing: []u8, seed: u64, ticks_per_round: u64) !SimOutcome {
    assert(ticks_per_round > 0);
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(backing);
    const gpa = static_alloc.allocator();

    const cluster = try gpa.create(ClusterState);
    try init_cluster(cluster, gpa, seed);
    static_alloc.seal();
    assert(static_alloc.is_sealed());

    try run_phase_wireauth_and_discovery(cluster);
    try run_phase_secondary(cluster);
    try run_phase_direct_udp(cluster);
    try run_phase_primary_v1(cluster, ticks_per_round);

    return collect_sim_outcome(cluster);
}

fn collect_sim_outcome(cluster: *ClusterState) SimOutcome {
    var wa_total: u32 = 0;
    var eq_total: u64 = 0;
    var taint_total: u64 = 0;
    var i: u8 = 0;
    while (i < node_count) : (i += 1) {
        wa_total += cluster.wa_managers[i].transport_sessions_count();
        if (i < validator_count) {
            eq_total += cluster.udp_states[i].equivocations_rejected;
            taint_total += cluster.udp_states[i].tainted_decodes_count;
        }
    }
    cluster.equivocations_rejected = eq_total;
    cluster.tainted_decodes = taint_total;

    assert(cluster.wa_replays_rejected > 0);
    assert(cluster.discovery_pongs > 0);
    assert(cluster.discovery_lookups > 0);
    assert(cluster.sec_deliveries >= full_node_count);
    assert(cluster.leanudp_deliveries == direct_flow_count);
    assert(cluster.equivocations_rejected > 0);
    assert(cluster.tainted_decodes > 0);
    assert(cluster.unauthorized_rejected > 0);
    assert(cluster.recovery_deliveries == validator_count - 1);

    return .{
        .trace_digest = cluster.trace.final(),
        .wa_sessions = wa_total,
        .wa_replays_rejected = cluster.wa_replays_rejected,
        .discovery_pongs = cluster.discovery_pongs,
        .discovery_lookups = cluster.discovery_lookups,
        .sec_deliveries = cluster.sec_deliveries,
        .leanudp_deliveries = cluster.leanudp_deliveries,
        .honest_deliveries = cluster.honest_deliveries,
        .rebroadcasts_sent = cluster.rebroadcasts_sent,
        .equivocations_rejected = cluster.equivocations_rejected,
        .tainted_decodes = cluster.tainted_decodes,
        .unauthorized_rejected = cluster.unauthorized_rejected,
        .recovery_deliveries = cluster.recovery_deliveries,
    };
}

fn init_cluster(cluster: *ClusterState, gpa: std.mem.Allocator, seed: u64) !void {
    cluster.clock = Clock.init(.{ .unix_ts_ms = 2_000_000_000_000, .monotonic_ns = 0 });
    cluster.prng = Prng.from_seed(seed ^ 0x53494d55);
    cluster.trace = TraceHash.init();
    cluster.phase = .wireauth_discovery;
    cluster.current_epoch = 1;
    cluster.current_round = 1;
    cluster.replay_probe.captured = false;
    cluster.replay_probe.injected = false;
    cluster.replay_probe.len = 0;

    try init_node_identities(cluster, seed);
    try init_node_subsystems(cluster, gpa, seed);
    try init_secondary_machines(cluster, gpa, seed);
    try init_cluster_network_and_scratch(cluster, gpa, seed);

    @memset(&cluster.sec_delivered_flags, false);
    @memset(&cluster.delivered_flags, false);
    cluster.wa_replays_rejected = 0;
    cluster.wa_drops = 0;
    cluster.discovery_pongs = 0;
    cluster.discovery_lookups = 0;
    cluster.sec_deliveries = 0;
    cluster.leanudp_deliveries = 0;
    cluster.honest_deliveries = 0;
    cluster.rebroadcasts_sent = 0;
    cluster.equivocations_rejected = 0;
    cluster.tainted_decodes = 0;
    cluster.unauthorized_rejected = 0;
    cluster.recovery_deliveries = 0;
    assert(cluster.net.node_count == node_count);
    assert(cluster.validators.len == validator_count);
}

fn init_node_identities(cluster: *ClusterState, seed: u64) !void {
    var key_prng = Prng.from_seed(seed ^ 0x4b455953);
    const stakes = [validator_count]u64{ 100, 150, 200, 250, 300 };

    var i: u8 = 0;
    while (i < node_count) : (i += 1) {
        cluster.keypairs[i] = crypto.KeyPair.generate(&key_prng);
        cluster.node_prngs[i] = Prng.from_seed(seed ^ (@as(u64, i + 1) *% 0x9e37_79b9_7f4a_7c15));
        cluster.name_records[i] = try make_signed_name_record(&cluster.keypairs[i], i);
        if (i < validator_count) {
            cluster.validator_pks[i] = cluster.keypairs[i].public_key;
            cluster.validators[i] = .{
                .node = cluster.keypairs[i].public_key,
                .stake = stakes[i],
            };
        }
    }
    assert(i == node_count);
    assert(cluster.validators[0].stake == 100);
}

fn init_node_subsystems(cluster: *ClusterState, gpa: std.mem.Allocator, seed: u64) !void {
    var i: u8 = 0;
    while (i < node_count) : (i += 1) {
        try cluster.wa_managers[i].init(gpa, .{
            .config = make_wireauth_config(),
            .local_static_key = cluster.keypairs[i],
            .clock = &cluster.clock,
            .prng = &cluster.node_prngs[i],
        });
        try cluster.udp_states[i].init(gpa, make_udp_config(cluster.keypairs[i].public_key));

        const disc_opts = make_discovery_options(cluster, i, seed);
        try cluster.discoveries[i].init(gpa, &disc_opts);
        cluster.discoveries[i].update_validator_set(1, &cluster.validator_pks);
        cluster.discoveries[i].update_validator_set(2, &cluster.validator_pks);

        cluster.lean_encoders[i] = leanudp.Encoder.init(.{
            .max_fragment_bytes = direct_frag_bytes_max,
            .message_bytes_max = 8192,
        });
        try cluster.lean_decoders[i].init(gpa, .{
            .dedicated_slots = 2,
            .priority_slots = 2,
            .regular_slots = 2,
            .max_fragment_bytes = direct_frag_bytes_max,
            .message_bytes_max = 8192,
            .message_timeout_ns = 5 * wireauth.manager.ns_per_sec,
            .seed = seed ^ (@as(u64, i) + 0x1ea0),
        });
    }
    assert(i == node_count);
    assert(cluster.discoveries[0].self_role == .validator_publisher);
}

fn init_secondary_machines(cluster: *ClusterState, gpa: std.mem.Allocator, seed: u64) !void {
    const pub_opts = raptorcast.secondary.PublisherInitOptions{
        .validator_node_id = cluster.keypairs[0].public_key,
        .config = .{
            .max_group_size = full_node_count,
            .round_span = 10,
            .invite_lookahead = 4,
            .max_invite_wait = 1,
            .deadline_round_dist = 1,
            .init_empty_round_span = 2,
        },
        .prioritized_full_nodes = &.{},
        .schedule_capacity = 4,
        .candidates_capacity = 8,
        .name_records_capacity = 8,
        .clock = &cluster.clock,
        .prng_seed = seed ^ 0x50554200,
    };
    try cluster.publisher.init(gpa, &pub_opts);

    var fn_idx: u8 = 0;
    while (fn_idx < full_node_count) : (fn_idx += 1) {
        const node_idx: u8 = validator_count + fn_idx;
        const cli_opts = raptorcast.secondary.ClientInitOptions{
            .client_node_id = cluster.keypairs[node_idx].public_key,
            .config = .{
                .max_num_group = 4,
                .max_group_size = full_node_count,
                .invite_future_dist_min = 1,
                .invite_future_dist_max = 20,
                .invite_accept_heartbeat_ns = 60 * wireauth.manager.ns_per_sec,
            },
            .validators_capacity = 8,
            .actions_capacity = 16,
            .clock = &cluster.clock,
        };
        try cluster.clients[fn_idx].init(gpa, &cli_opts);
        cluster.active_sec_groups[fn_idx].active = false;
        cluster.active_sec_groups[fn_idx].members_len = 0;
    }
    assert(fn_idx == full_node_count);
    assert(cluster.publisher.curr_group_tag == .init);
}

fn init_cluster_network_and_scratch(
    cluster: *ClusterState,
    gpa: std.mem.Allocator,
    seed: u64,
) !void {
    const scratch_opts = raptorcast.packet.ScratchOptions{
        .packet_cap = 64,
        .segment_len_max = raptorcast.packet.v1_default_segment_len,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 8,
        .group_nodes_cap = 8,
    };
    try cluster.scratch_a.init(gpa, scratch_opts);
    try cluster.scratch_b.init(gpa, scratch_opts);
    try cluster.net.init(gpa, .{
        .node_count = node_count,
        .in_flight_max = 256,
        .seed = seed,
        .faults = .{
            .drop_chance = Ratio.init(1, 20),
            .duplicate_chance = Ratio.init(1, 16),
            .corrupt_chance = Ratio.init(1, 32),
            .one_way_delay_ticks_min = 1,
            .one_way_delay_ticks_max = 4,
        },
    });
    assert(cluster.scratch_a.packets.len == 64);
    assert(cluster.net.slots.len == 256);
}

fn node_ipv4(node_idx: u8) peer_discovery.Ipv4Addr {
    assert(node_idx < node_count);
    const ip = peer_discovery.Ipv4Addr{ 45, 22, 13, 10 + node_idx };
    assert(ip[3] >= 10);
    return ip;
}

fn node_socket_addr(node_idx: u8) wireauth.SocketAddr {
    assert(node_idx < node_count);
    const base_port: u16 = 9000 + (@as(u16, node_idx) * 10);
    const addr = wireauth.SocketAddr.init_v4(node_ipv4(node_idx), base_port + 1);
    assert(addr.port == base_port + 1);
    return addr;
}

fn make_signed_name_record(
    kp: *const crypto.KeyPair,
    node_idx: u8,
) !peer_discovery.MonadNameRecord {
    assert(node_idx < node_count);
    const base_port: u16 = 9000 + (@as(u16, node_idx) * 10);
    const rec = try peer_discovery.NameRecord.init(.{
        .ip = node_ipv4(node_idx),
        .tcp_port = base_port,
        .udp_port = base_port,
        .authenticated_udp_port = base_port + 1,
        .direct_udp_port = base_port + 2,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = 1,
        .revision = 0,
    });
    const signed = try peer_discovery.MonadNameRecord.sign(&rec, kp);
    assert(signed.signature.recid <= 3);
    return signed;
}

fn make_wireauth_config() wireauth.Config {
    var cfg = wireauth.Config.default_small();
    cfg.initiation_timeout_ns = 60 * wireauth.manager.ns_per_ms;
    cfg.session_timeout_ns = 120 * wireauth.manager.ns_per_sec;
    cfg.session_timeout_jitter_ns = 10 * wireauth.manager.ns_per_ms;
    cfg.keepalive_interval_ns = 1 * wireauth.manager.ns_per_sec;
    cfg.keepalive_jitter_ns = 50 * wireauth.manager.ns_per_ms;
    cfg.connect_rate_limit = 500;
    cfg.validate();
    assert(cfg.initiation_timeout_ns == 60 * wireauth.manager.ns_per_ms);
    assert(cfg.session_timeout_ns == 120 * wireauth.manager.ns_per_sec);
    return cfg;
}

fn make_discovery_options(
    cluster: *const ClusterState,
    node_idx: u8,
    seed: u64,
) peer_discovery.PeerDiscovery.InitOptions {
    assert(node_idx < node_count);
    const is_pub = (node_idx == 0);
    assert(!is_pub or node_idx < validator_count);
    return .{
        .self_id = cluster.keypairs[node_idx].public_key,
        .self_record = cluster.name_records[node_idx],
        .current_round = 1,
        .current_epoch = 1,
        .refresh_period_ms = 120_000,
        .request_timeout_ms = 5_000,
        .unresponsive_prune_threshold = 3,
        .last_participation_prune_threshold = 50,
        .min_num_peers = 1,
        .max_num_peers = 16,
        .max_group_size = full_node_count,
        .enable_publisher = is_pub,
        .enable_client = false,
        .ping_rate_limit_per_sec = 64,
        .peer_lookup_rate_limit_per_sec = 64,
        .peers_capacity = 16,
        .pending_capacity = 16,
        .lookups_capacity = 16,
        .validators_per_epoch_capacity = 16,
        .actions_capacity = 64,
        .clock = &cluster.clock,
        .prng_seed = seed ^ (@as(u64, node_idx) + 0xd15c_0000),
    };
}

fn make_udp_config(self_pk: crypto.PublicKey) raptorcast.UdpStateConfig {
    assert(self_pk.compressed[0] == 0x02 or self_pk.compressed[0] == 0x03);
    const tier = raptorcast.decoding.TierPoolConfig{
        .slot_cap = 3,
        .min_slots_per_author = 2,
        .max_bytes_per_author = 512 * 1024,
        .max_total_bytes = 2 * 1024 * 1024,
        .slot_arena_bytes = 256 * 1024,
        .staging_symbols_cap = 24,
        .symbol_bytes_max = 1440,
        .seen_esis_cap = 128,
    };
    assert(tier.slot_cap == 3);
    return .{
        .self_id = self_pk,
        .max_age_ms = 10_000,
        .sig_cache_cap = 128,
        .sig_rate_limit_per_sec = 5000,
        .round_info = .{
            .primary_slots_cap = 16,
            .secondary_slots_cap = 16,
            .author_quota_cap = 16,
            .assignment_nodes_cap = 8,
            .assignment_chunks_cap = 128,
        },
        .decoder_cache = .{
            .udp_message_max_age_ms = 10_000,
            .recently_decoded_cap = 32,
            .recently_decoded_seen_esis_cap = 128,
            .broadcast_tier = tier,
            .validator_tier = tier,
            .p2p_tier = tier,
        },
        .verify_scratch = .{
            .packet_cap = 1,
            .segment_len_max = raptorcast.packet.v1_default_segment_len,
            .raptor_arena_bytes = 256 * 1024,
            .merkle_depth_cap = 8,
            .group_nodes_cap = 8,
        },
        .decoded_buf_bytes = 32 * 1024,
    };
}

fn run_phase_wireauth_and_discovery(cluster: *ClusterState) !void {
    cluster.phase = .wireauth_discovery;
    cluster.current_epoch = 1;
    cluster.current_round = 1;
    assert(cluster.phase == .wireauth_discovery);

    try establish_wireauth_mesh(cluster);
    try run_peer_discovery_bootstrap(cluster);

    assert(cluster.replay_probe.captured);
    assert(!cluster.replay_probe.injected);
    cluster.net.faults.drop_chance = Ratio.zero();
    cluster.net.faults.corrupt_chance = Ratio.zero();
    cluster.replay_probe.injected = true;
    const probe = &cluster.replay_probe;
    const st = cluster.net.submit(.{
        .source_node = probe.source_node,
        .target_node = probe.target_node,
        .payload = probe.wire_bytes[0..probe.len],
    });
    assert(st == .queued);

    var ticks: u32 = 0;
    while (ticks < 20) : (ticks += 1) {
        step_cluster_tick(cluster);
    }
    assert(cluster.wa_replays_rejected > 0);
}

fn establish_wireauth_mesh(cluster: *ClusterState) !void {
    cluster.net.faults = .{
        .drop_chance = Ratio.init(1, 40),
        .duplicate_chance = Ratio.init(1, 32),
        .corrupt_chance = Ratio.zero(),
        .one_way_delay_ticks_min = 1,
        .one_way_delay_ticks_max = 4,
    };

    for (cluster_links) |link| {
        _ = try cluster.wa_managers[link.a].connect(
            &cluster.keypairs[link.b].public_key,
            node_socket_addr(link.b),
            wireauth.manager.retry_always,
        );
    }
    flush_all_wireauth_outbound(cluster);

    var tick: u32 = 0;
    const max_ticks: u32 = 500;
    while (tick < max_ticks and !all_wireauth_links_ready(cluster)) : (tick += 1) {
        step_cluster_tick(cluster);
    }
    assert(all_wireauth_links_ready(cluster));
    assert(tick < max_ticks);
}

fn all_wireauth_links_ready(cluster: *const ClusterState) bool {
    assert(cluster.wa_managers.len == node_count);
    for (cluster_links) |link| {
        const a_ok = cluster.wa_managers[link.a].has_transport_by_public_key(
            &cluster.keypairs[link.b].public_key,
        );
        const b_ok = cluster.wa_managers[link.b].has_transport_by_public_key(
            &cluster.keypairs[link.a].public_key,
        );
        if (!a_ok or !b_ok) return false;
    }
    assert(cluster_links.len == 13);
    return true;
}

fn run_peer_discovery_bootstrap(cluster: *ClusterState) !void {
    cluster.net.faults = .{
        .drop_chance = Ratio.zero(),
        .duplicate_chance = Ratio.init(1, 12),
        .corrupt_chance = Ratio.zero(),
        .one_way_delay_ticks_min = 1,
        .one_way_delay_ticks_max = 4,
    };

    var fn_idx: u8 = validator_count;
    while (fn_idx < node_count) : (fn_idx += 1) {
        try cluster.discoveries[fn_idx].bootstrap_peer(
            &cluster.keypairs[0].public_key,
            &cluster.name_records[0],
        );
    }
    flush_all_discovery_actions(cluster);

    var tick: u32 = 0;
    while (tick < 60) : (tick += 1) {
        step_cluster_tick(cluster);
        if (cluster.discoveries[0].get_name_record(&cluster.keypairs[5].public_key) != null and
            cluster.discoveries[0].get_name_record(&cluster.keypairs[6].public_key) != null and
            cluster.discoveries[5].get_name_record(&cluster.keypairs[0].public_key) != null and
            cluster.discoveries[6].get_name_record(&cluster.keypairs[0].public_key) != null)
        {
            break;
        }
    }

    cluster.discoveries[5].send_peer_lookup_request(
        &cluster.keypairs[0].public_key,
        &cluster.keypairs[6].public_key,
        false,
    );
    flush_all_discovery_actions(cluster);

    tick = 0;
    while (tick < 60) : (tick += 1) {
        step_cluster_tick(cluster);
        if (cluster.discovery_lookups >= 1 and
            cluster.discoveries[5].get_name_record(&cluster.keypairs[6].public_key) != null and
            cluster.discoveries[6].get_name_record(&cluster.keypairs[5].public_key) != null)
        {
            break;
        }
    }

    assert(cluster.discovery_pongs > 0);
    assert(cluster.discovery_lookups > 0);
    assert(cluster.discoveries[0].get_name_record(&cluster.keypairs[5].public_key) != null);
    assert(cluster.discoveries[0].get_name_record(&cluster.keypairs[6].public_key) != null);
    assert(cluster.discoveries[5].get_name_record(&cluster.keypairs[6].public_key) != null);
    assert(cluster.discoveries[6].get_name_record(&cluster.keypairs[5].public_key) != null);
}

fn run_phase_secondary(cluster: *ClusterState) !void {
    cluster.phase = .secondary;
    cluster.current_epoch = 1;
    cluster.current_round = 1;
    cluster.net.faults = .{
        .drop_chance = Ratio.zero(),
        .duplicate_chance = Ratio.init(1, 12),
        .corrupt_chance = Ratio.zero(),
        .one_way_delay_ticks_min = 1,
        .one_way_delay_ticks_max = 4,
    };

    const fn_pks = [full_node_count]crypto.PublicKey{
        cluster.keypairs[validator_count].public_key,
        cluster.keypairs[validator_count + 1].public_key,
    };
    for (&fn_pks) |*pk| {
        const verified_rec = cluster.discoveries[0].get_name_record(pk) orelse unreachable;
        assert(cluster.publisher.upsert_peer_name_record(pk, verified_rec));
    }
    cluster.publisher.upsert_peer_disc_full_nodes(&fn_pks);

    cluster.clients[0].enter_round(1, 1);
    cluster.clients[1].enter_round(1, 1);
    const invite_step = cluster.publisher.enter_round(1, 1) orelse unreachable;
    drive_publisher_step(cluster, &invite_step);
    drain_ticks(cluster, 25);

    cluster.current_round = 2;
    cluster.clients[0].enter_round(1, 2);
    cluster.clients[1].enter_round(1, 2);
    const confirm_step = cluster.publisher.enter_round(1, 2) orelse unreachable;
    drive_publisher_step(cluster, &confirm_step);
    drain_ticks(cluster, 25);

    assert(cluster.active_sec_groups[0].active);
    assert(cluster.active_sec_groups[1].active);

    try broadcast_v1_secondary(cluster);
    drain_ticks(cluster, 30);
    assert(cluster.sec_deliveries == full_node_count);
}

fn drive_publisher_step(
    cluster: *ClusterState,
    step: *const raptorcast.secondary.PublisherStepOutput,
) void {
    assert(cluster.phase == .secondary);
    switch (step.*) {
        .prepare_group => |pg| {
            assert(pg.recipients.len == full_node_count);
            cluster.group_msg_scratch = .{ .prepare_group = pg.message };
            send_group_message_to_peers(cluster, 0, pg.recipients);
        },
        .confirm_group => |cg| {
            assert(cg.recipients.len == full_node_count);
            copy_confirm_into_scratch(&cluster.group_msg_scratch, cg.message);
            send_group_message_to_peers(cluster, 0, cg.recipients);
        },
    }
}

fn copy_confirm_into_scratch(
    out: *raptorcast.FullNodesGroupMessage,
    src: *const raptorcast.group_message.ConfirmGroup,
) void {
    assert(src.peers_len == src.name_records_len);
    assert(src.peers_len > 0);
    out.* = .{ .confirm_group = undefined };
    raptorcast.group_message.ConfirmGroup.init_empty(&out.confirm_group, &src.prepare);
    for (src.peers_slice()) |*peer| {
        out.confirm_group.push_peer(peer) catch unreachable;
    }
    for (src.name_records_slice()) |*rec| {
        out.confirm_group.push_name_record(rec) catch unreachable;
    }
    assert(out.confirm_group.peers_len == src.peers_len);
}

fn send_group_message_to_peers(
    cluster: *ClusterState,
    src_idx: u8,
    recipients: []const crypto.PublicKey,
) void {
    assert(src_idx < node_count);
    assert(recipients.len > 0);
    const inner = cluster.group_msg_scratch.encode(&cluster.rlp_buf_a) catch unreachable;
    for (recipients) |*target_pk| {
        const dst_idx = find_node_index(cluster, target_pk) orelse unreachable;
        send_v0_router_message(cluster, src_idx, dst_idx, .full_nodes_group, inner);
    }
}

fn broadcast_v1_secondary(cluster: *ClusterState) !void {
    cluster.current_round = secondary_target_round;
    cluster.clients[0].enter_round(1, secondary_target_round);
    cluster.clients[1].enter_round(1, secondary_target_round);
    _ = cluster.publisher.enter_round(1, secondary_target_round);
    const members = cluster.publisher.current_raptorcast_group() orelse unreachable;
    assert(members.len == full_node_count);

    var fn_idx: u8 = 0;
    while (fn_idx < full_node_count) : (fn_idx += 1) {
        try cluster.udp_states[validator_count + fn_idx].update_current_round(
            secondary_target_round,
        );
    }

    cluster.prng.fill(&cluster.expected_sec_msg);
    const builder = make_builder(&cluster.keypairs[0], cluster.clock.unix_ts_ms);
    const count = try builder.build_v1_secondary(
        1,
        secondary_target_round,
        members,
        &cluster.expected_sec_msg,
        &cluster.scratch_a,
    );
    assert(count > 0);
    submit_built_packets(cluster, 0, cluster.scratch_a.packets[0..count]);
}

fn run_phase_direct_udp(cluster: *ClusterState) !void {
    cluster.phase = .direct_udp;
    cluster.net.faults = .{
        .drop_chance = Ratio.zero(),
        .duplicate_chance = Ratio.init(1, 10),
        .corrupt_chance = Ratio.zero(),
        .one_way_delay_ticks_min = 1,
        .one_way_delay_ticks_max = 6,
    };

    const specs = [direct_flow_count]struct { src: u8, dst: u8, tier: leanudp.Tier }{
        .{ .src = 0, .dst = 1, .tier = .dedicated },
        .{ .src = 0, .dst = 5, .tier = .priority },
        .{ .src = 5, .dst = 6, .tier = .regular },
    };

    var idx: u8 = 0;
    while (idx < direct_flow_count) : (idx += 1) {
        cluster.direct_flows[idx] = .{
            .source_node = specs[idx].src,
            .target_node = specs[idx].dst,
            .tier = specs[idx].tier,
            .delivered = false,
            .payload = undefined,
        };
        cluster.prng.fill(&cluster.direct_flows[idx].payload);
        try send_direct_udp_flow(cluster, idx);
    }
    assert(idx == direct_flow_count);

    drain_ticks(cluster, 40);
    assert(cluster.leanudp_deliveries == direct_flow_count);
}

fn send_direct_udp_flow(cluster: *ClusterState, flow_idx: u8) !void {
    assert(flow_idx < direct_flow_count);
    const flow = &cluster.direct_flows[flow_idx];
    var frags: [16][]const u8 = undefined;
    const count = try cluster.lean_encoders[flow.source_node].encode_next(
        &flow.payload,
        &cluster.lean_wire_buf,
        &frags,
    );
    assert(count >= 3);
    submit_direct_fragments_reversed(cluster, flow.source_node, flow.target_node, frags[0..count]);
}

fn submit_direct_fragments_reversed(
    cluster: *ClusterState,
    source_node: u8,
    target_node: u8,
    frags: []const []const u8,
) void {
    assert(source_node < node_count);
    assert(target_node < node_count);
    assert(frags.len >= 1);
    var i: u16 = @intCast(frags.len);
    while (i > 0) {
        i -= 1;
        encrypt_and_submit(cluster, source_node, target_node, .direct_udp, frags[i]);
    }
    assert(i == 0);
}

fn run_phase_primary_v1(cluster: *ClusterState, ticks_per_round: u64) !void {
    assert(ticks_per_round > 0);
    cluster.phase = .primary_v1;
    var round: u64 = 1;
    while (round <= rounds_total) : (round += 1) {
        try run_primary_round(cluster, round, ticks_per_round);
    }
    assert(round == rounds_total + 1);
}

fn run_primary_round(cluster: *ClusterState, round: u64, ticks_per_round: u64) !void {
    assert(round >= 1);
    assert(round <= rounds_total);

    const proposer_idx: u8 = @intCast(round % validator_count);
    const epoch: u64 = if (round <= 3) 1 else 2;
    cluster.current_epoch = epoch;
    cluster.current_round = round;
    @memset(&cluster.delivered_flags, false);
    cluster.prng.fill(&cluster.expected_msg_a);
    cluster.prng.fill(&cluster.expected_msg_b);

    configure_primary_round_faults(cluster, round);
    var i: u8 = 0;
    while (i < validator_count) : (i += 1) {
        cluster.udp_states[i].update_current_round(round) catch unreachable;
    }

    const builder = make_builder(&cluster.keypairs[proposer_idx], cluster.clock.unix_ts_ms);
    if (round == tainted_round) {
        try inject_tainted_round(cluster, &builder, proposer_idx, epoch, round);
    } else {
        const n_a = try builder.build_v1_primary(
            epoch,
            round,
            &cluster.validators,
            &cluster.expected_msg_a,
            &cluster.scratch_a,
        );
        submit_built_packets(cluster, proposer_idx, cluster.scratch_a.packets[0..n_a]);
    }

    try inject_round_adversarial(cluster, &builder, proposer_idx, epoch, round);
    drain_ticks(cluster, ticks_per_round);
    verify_primary_round_postconditions(cluster, proposer_idx, round);
}

fn inject_round_adversarial(
    cluster: *ClusterState,
    builder: *const raptorcast.MessageBuilder,
    proposer_idx: u8,
    epoch: u64,
    round: u64,
) !void {
    assert(proposer_idx < validator_count);
    assert(round >= 1);
    if (round == 2) {
        try inject_unauthorized_proposer_packets(cluster, proposer_idx, epoch, round);
    } else if (round == equivocation_round) {
        const n_b = try builder.build_v1_primary(
            epoch,
            round,
            &cluster.validators,
            &cluster.expected_msg_b,
            &cluster.scratch_b,
        );
        submit_built_packets(cluster, proposer_idx, cluster.scratch_b.packets[0..n_b]);
    }
}

fn inject_unauthorized_proposer_packets(
    cluster: *ClusterState,
    authorized_proposer_idx: u8,
    epoch: u64,
    round: u64,
) !void {
    assert(authorized_proposer_idx < validator_count);
    assert(round >= 1);
    const wrong_idx: u8 = (authorized_proposer_idx + 1) % validator_count;
    assert(wrong_idx != authorized_proposer_idx);
    const bad_builder = make_builder(&cluster.keypairs[wrong_idx], cluster.clock.unix_ts_ms);
    const n_bad = try bad_builder.build_v1_primary(
        epoch,
        round,
        &cluster.validators,
        &cluster.expected_msg_b,
        &cluster.scratch_b,
    );
    submit_built_packets(cluster, wrong_idx, cluster.scratch_b.packets[0..@min(n_bad, 2)]);
}

fn verify_primary_round_postconditions(
    cluster: *ClusterState,
    proposer_idx: u8,
    round: u64,
) void {
    assert(proposer_idx < validator_count);
    assert(round <= rounds_total);
    if (round == tainted_round) {
        var i: u8 = 0;
        while (i < validator_count) : (i += 1) {
            assert(!cluster.delivered_flags[i]);
        }
    } else if (round == recovery_round) {
        var count_ok: u32 = 0;
        var i: u8 = 0;
        while (i < validator_count) : (i += 1) {
            if (i != proposer_idx and cluster.delivered_flags[i]) count_ok += 1;
        }
        cluster.recovery_deliveries = count_ok;
    }
}

fn configure_primary_round_faults(cluster: *ClusterState, round: u64) void {
    assert(round >= 1);
    assert(cluster.net.node_count == node_count);
    var i: u8 = 0;
    while (i < node_count) : (i += 1) {
        cluster.net.set_crashed(i, false);
        var j: u8 = 0;
        while (j < node_count) : (j += 1) {
            cluster.net.set_link_partitioned(i, j, false);
        }
    }

    cluster.net.faults.one_way_delay_ticks_min = 1;
    cluster.net.faults.one_way_delay_ticks_max = 4;
    if (round == tainted_round) {
        cluster.net.faults.drop_chance = Ratio.zero();
        cluster.net.faults.corrupt_chance = Ratio.zero();
        cluster.net.faults.duplicate_chance = Ratio.zero();
    } else if (round == 5) {
        cluster.net.faults.drop_chance = Ratio.init(1, 20);
        cluster.net.faults.corrupt_chance = Ratio.init(1, 32);
        cluster.net.faults.duplicate_chance = Ratio.init(1, 16);
        cluster.net.set_crashed(4, true);
        cluster.net.set_link_partitioned(1, 2, true);
    } else if (round == recovery_round) {
        cluster.net.faults.drop_chance = Ratio.zero();
        cluster.net.faults.corrupt_chance = Ratio.zero();
        cluster.net.faults.duplicate_chance = Ratio.init(1, 8);
    } else {
        cluster.net.faults.drop_chance = Ratio.init(1, 20);
        cluster.net.faults.corrupt_chance = Ratio.init(1, 32);
        cluster.net.faults.duplicate_chance = Ratio.init(1, 16);
    }
}

fn inject_tainted_round(
    cluster: *ClusterState,
    builder: *const raptorcast.MessageBuilder,
    proposer_idx: u8,
    epoch: u64,
    round: u64,
) !void {
    const n = try builder.build_v1_primary(
        epoch,
        round,
        &cluster.validators,
        &cluster.expected_msg_a,
        &cluster.scratch_a,
    );
    assert(n >= 20);
    const depth = cluster.scratch_a.packets[0].data[67] & 0x0f;
    const proof_bytes: usize = @as(usize, depth - 1) * 20;
    const chunk_off: usize = raptorcast.packet.v1_header_bytes + proof_bytes;
    const seg_len: usize = raptorcast.packet.v1_default_segment_len;

    const last_off = (@as(usize, n) - 1) * seg_len;
    cluster.scratch_a.packet_bytes[last_off + chunk_off + 4] ^= 0xff;
    recompute_and_resign_v1(
        &cluster.scratch_a,
        &cluster.keypairs[proposer_idx],
        n,
        depth,
        chunk_off,
        seg_len,
    );
    assert(cluster.scratch_a.packets[0].data.len == seg_len);
    submit_built_packets(cluster, proposer_idx, cluster.scratch_a.packets[0..n]);
}

fn recompute_and_resign_v1(
    scratch: *raptorcast.BuildScratch,
    kp: *const crypto.KeyPair,
    n: u32,
    depth: u8,
    chunk_off: usize,
    seg_len: usize,
) void {
    assert(n > 0);
    assert(depth >= 3);
    var cid: u32 = 0;
    while (cid < n) : (cid += 1) {
        const pkt = scratch.packet_bytes[cid * seg_len .. (cid + 1) * seg_len];
        scratch.leaf_hashes[cid] = blake3_hash20(pkt[chunk_off..]);
    }
    scratch.merkle_tree.build(scratch.leaf_hashes[0..n], depth);
    const new_root = scratch.merkle_tree.root();
    var sibs: [merkle_siblings_max][20]u8 = undefined;

    const first_pkt = scratch.packet_bytes[0..seg_len];
    @memcpy(first_pkt[93..113], &new_root);
    const sig_bytes = kp.sign(.raptorcast_chunk, first_pkt[65..117]).to_bytes();

    cid = 0;
    while (cid < n) : (cid += 1) {
        const pkt = scratch.packet_bytes[cid * seg_len .. (cid + 1) * seg_len];
        @memcpy(pkt[93..113], &new_root);
        @memcpy(pkt[0..65], &sig_bytes);
        const s_len = scratch.merkle_tree.proof(@intCast(cid), &sibs);
        var s: u8 = 0;
        while (s < s_len) : (s += 1) {
            const off: usize = 117 + (@as(usize, s) * 20);
            @memcpy(pkt[off .. off + 20], &sibs[s]);
        }
    }
}

fn blake3_hash20(data: []const u8) [20]u8 {
    assert(data.len > 0);
    var full: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(data, &full, .{});
    const out: [20]u8 = full[0..20].*;
    assert(out.len == 20);
    return out;
}

fn make_builder(kp: *const crypto.KeyPair, unix_ts_ms: u64) raptorcast.MessageBuilder {
    assert(kp.public_key.compressed[0] == 0x02 or kp.public_key.compressed[0] == 0x03);
    assert(unix_ts_ms > 0);
    return .{
        .keypair = kp,
        .unix_ts_ms = unix_ts_ms,
        .v0_segment_len = 1440,
        .v0_merkle_depth = 1,
        .v0_redundancy = raptorcast.Redundancy.from_u8(1),
    };
}

fn drain_ticks(cluster: *ClusterState, tick_count: u64) void {
    assert(tick_count > 0);
    var t: u64 = 0;
    while (t < tick_count) : (t += 1) {
        step_cluster_tick(cluster);
    }
    assert(t == tick_count);
}

fn step_cluster_tick(cluster: *ClusterState) void {
    assert(cluster.net.node_count == node_count);
    cluster.clock.advance_ms(5);
    var i: u8 = 0;
    while (i < node_count) : (i += 1) {
        cluster.wa_managers[i].tick();
    }
    flush_all_wireauth_outbound(cluster);

    var delivered_buf: [64]PacketSimulator.DeliveredPacket = undefined;
    const count = cluster.net.advance_and_deliver(&delivered_buf);
    dispatch_delivered_packets(cluster, delivered_buf[0..count]);
    flush_all_wireauth_outbound(cluster);
    flush_all_discovery_actions(cluster);
    assert(count <= delivered_buf.len);
}

fn flush_all_wireauth_outbound(cluster: *ClusterState) void {
    assert(cluster.wa_managers.len == node_count);
    var i: u8 = 0;
    while (i < node_count) : (i += 1) {
        flush_node_wireauth_outbound(cluster, i);
    }
    assert(i == node_count);
}

fn flush_node_wireauth_outbound(cluster: *ClusterState, src_idx: u8) void {
    assert(src_idx < node_count);
    var sent: u32 = 0;
    const max_flush: u32 = 64;
    while (sent < max_flush) : (sent += 1) {
        const out = cluster.wa_managers[src_idx].next_outbound_packet() orelse break;
        const dst_idx = find_node_by_addr(out.remote_addr) orelse unreachable;
        submit_wire_packet(cluster, src_idx, dst_idx, .authenticated_udp, out.slice());
    }
    assert(sent <= max_flush);
}

fn submit_wire_packet(
    cluster: *ClusterState,
    src_idx: u8,
    dst_idx: u8,
    port: WirePort,
    wa_payload: []const u8,
) void {
    assert(src_idx < node_count);
    assert(dst_idx < node_count);
    const total_len: usize = wire_port_header_bytes + wa_payload.len;
    assert(total_len <= PacketSimulator.packet_bytes_max);

    var wire_buf: [PacketSimulator.packet_bytes_max]u8 = undefined;
    wire_buf[0] = @intFromEnum(port);
    @memcpy(wire_buf[1..total_len], wa_payload);
    const st = cluster.net.submit(.{
        .source_node = src_idx,
        .target_node = dst_idx,
        .payload = wire_buf[0..total_len],
    });
    cluster.trace.update_u64(@intFromEnum(st));
}

fn encrypt_and_submit(
    cluster: *ClusterState,
    src_idx: u8,
    dst_idx: u8,
    port: WirePort,
    plaintext: []const u8,
) void {
    assert(src_idx < node_count);
    assert(dst_idx < node_count);
    const wa_hdr_len = wireauth.messages.data_packet_header_bytes;
    const total_len: usize = wire_port_header_bytes + wa_hdr_len + plaintext.len;
    assert(total_len <= PacketSimulator.packet_bytes_max);

    var wire_buf: [PacketSimulator.packet_bytes_max]u8 = undefined;
    wire_buf[0] = @intFromEnum(port);
    @memcpy(wire_buf[1 + wa_hdr_len .. total_len], plaintext);
    cluster.wa_managers[src_idx].encrypt_packet_by_public_key(
        &cluster.keypairs[dst_idx].public_key,
        wire_buf[1..total_len],
    ) catch unreachable;

    if (!cluster.replay_probe.captured and cluster.phase == .wireauth_discovery) {
        cluster.replay_probe.captured = true;
        cluster.replay_probe.source_node = src_idx;
        cluster.replay_probe.target_node = dst_idx;
        cluster.replay_probe.len = @intCast(total_len);
        @memcpy(cluster.replay_probe.wire_bytes[0..total_len], wire_buf[0..total_len]);
    }

    const st = cluster.net.submit(.{
        .source_node = src_idx,
        .target_node = dst_idx,
        .payload = wire_buf[0..total_len],
    });
    cluster.trace.update_u64(@intFromEnum(st));
}

fn submit_built_packets(
    cluster: *ClusterState,
    src_idx: u8,
    packets: []const raptorcast.packet.BuiltPacket,
) void {
    assert(src_idx < node_count);
    assert(packets.len > 0);
    for (packets) |pkt| {
        const target_idx = find_node_index(cluster, &pkt.recipient) orelse unreachable;
        encrypt_and_submit(cluster, src_idx, target_idx, .authenticated_udp, pkt.data);
    }
}

fn dispatch_delivered_packets(
    cluster: *ClusterState,
    packets: []PacketSimulator.DeliveredPacket,
) void {
    assert(packets.len <= 64);
    for (packets) |*pkt| {
        dispatch_single_wire_packet(cluster, pkt);
    }
    assert(cluster.net.node_count == node_count);
}

fn dispatch_single_wire_packet(
    cluster: *ClusterState,
    pkt: *PacketSimulator.DeliveredPacket,
) void {
    const src = pkt.source_node;
    const dst = pkt.target_node;
    assert(src < node_count);
    assert(dst < node_count);
    if (pkt.payload_len <= wire_port_header_bytes) {
        cluster.wa_drops += 1;
        return;
    }

    const port = WirePort.from_u8(pkt.payload[0]) orelse {
        cluster.wa_drops += 1;
        return;
    };
    const wa_slice = pkt.payload[1..pkt.payload_len];
    const result = cluster.wa_managers[dst].dispatch_packet(
        wa_slice,
        node_socket_addr(src),
    ) catch |err| {
        if (err == error.NonceDuplicate) {
            cluster.wa_replays_rejected += 1;
        } else {
            cluster.wa_drops += 1;
        }
        cluster.trace.update_u64(@intFromError(err));
        return;
    };

    cluster.trace.update_u64(dst);
    cluster.trace.update_u64(@intFromEnum(result));
    switch (result) {
        .data => |data| {
            assert(data.remote_public_key.eql(&cluster.keypairs[src].public_key));
            switch (port) {
                .authenticated_udp => handle_raptorcast_packet(
                    cluster,
                    src,
                    dst,
                    &data.remote_public_key,
                    data.plaintext,
                ),
                .direct_udp => handle_direct_udp_packet(cluster, src, dst, data.plaintext),
            }
        },
        .handshake_accepted,
        .handshake_completed,
        .cookie_challenged,
        .dropped_under_load,
        .cookie_accepted,
        .keepalive,
        => flush_node_wireauth_outbound(cluster, dst),
    }
}

fn flush_all_discovery_actions(cluster: *ClusterState) void {
    assert(cluster.discoveries.len == node_count);
    var i: u8 = 0;
    while (i < node_count) : (i += 1) {
        flush_discovery_actions(cluster, i);
    }
    assert(i == node_count);
}

fn flush_discovery_actions(cluster: *ClusterState, src_idx: u8) void {
    assert(src_idx < node_count);
    const actions = cluster.discoveries[src_idx].pending_actions();
    if (actions.len == 0) return;

    for (actions) |*action| {
        switch (action.*) {
            .ping_pong_command => |*cmd| {
                const dst_idx = find_node_index(cluster, &cmd.target) orelse unreachable;
                const inner = cmd.message.encode(&cluster.rlp_buf_a) catch unreachable;
                send_v0_router_message(cluster, src_idx, dst_idx, .peer_discovery, inner);
            },
            .router_command => |*cmd| {
                const dst_idx = find_node_index(cluster, &cmd.target) orelse unreachable;
                const inner = cmd.message.encode(&cluster.rlp_buf_a) catch unreachable;
                send_v0_router_message(cluster, src_idx, dst_idx, .peer_discovery, inner);
            },
            .schedule_timer, .cancel_timer, .persist_peers => {
                cluster.trace.update_u64(@intFromEnum(action.*));
            },
        }
    }
    cluster.discoveries[src_idx].clear_actions();
    assert(cluster.discoveries[src_idx].pending_actions().len == 0);
}

fn send_v0_router_message(
    cluster: *ClusterState,
    src_idx: u8,
    dst_idx: u8,
    msg_type: raptorcast.message.MessageType,
    inner_rlp: []const u8,
) void {
    assert(src_idx < node_count);
    assert(dst_idx < node_count);
    const router_msg = raptorcast.message.encode_router_message(
        msg_type,
        inner_rlp,
        &cluster.rlp_buf_b,
    ) catch unreachable;
    const builder = make_builder(&cluster.keypairs[src_idx], cluster.clock.unix_ts_ms);
    const count = builder.build_v0_unicast(
        .{ .primary = cluster.current_epoch },
        &cluster.keypairs[dst_idx].public_key,
        router_msg,
        &cluster.scratch_a,
    ) catch unreachable;
    assert(count > 0);
    submit_built_packets(cluster, src_idx, cluster.scratch_a.packets[0..count]);
}

fn handle_raptorcast_packet(
    cluster: *ClusterState,
    src_idx: u8,
    dst_idx: u8,
    sender_pk: *const crypto.PublicKey,
    raw_pkt: []const u8,
) void {
    assert(src_idx < node_count);
    assert(dst_idx < node_count);
    const ev = [_]raptorcast.EpochValidators{
        .{ .epoch = 1, .validators = &cluster.validators },
        .{ .epoch = 2, .validators = &cluster.validators },
    };
    const checker = raptorcast.ProposerChecker{
        .context = cluster,
        .check_epoch_fn = schedule_check_epoch,
        .check_proposer_fn = schedule_check_proposer,
    };
    var sec_buf: [1]raptorcast.SecondaryGroup = undefined;
    const sec_slice: []const raptorcast.SecondaryGroup = if (dst_idx >= validator_count and
        cluster.active_sec_groups[dst_idx - validator_count].active)
    blk: {
        sec_buf[0] = cluster.active_sec_groups[dst_idx - validator_count].as_secondary_group();
        break :blk &sec_buf;
    } else &.{};

    const skew_ms: u64 = @as(u64, dst_idx) * 35;
    const env = raptorcast.HandleEnv{
        .now_unix_ts_ms = cluster.clock.unix_ts_ms + skew_ms,
        .sender = sender_pk.*,
        .epoch_validators = &ev,
        .secondary_groups = sec_slice,
        .proposer_checker = checker,
    };
    const out = cluster.udp_states[dst_idx].handle_packet(raw_pkt, &env);
    cluster.trace.update_u64(@intFromEnum(out.status));
    if (out.status == .dropped_unauthorized) cluster.unauthorized_rejected += 1;

    if (out.rebroadcast) |rb| {
        assert(out.status != .dropped_loopback);
        assert(out.status != .dropped_equivocation);
        assert(out.status != .dropped_tainted);
        assert(out.status != .dropped_unauthorized);
        for (rb.targets) |target_pk| {
            const target_idx = find_node_index(cluster, &target_pk) orelse unreachable;
            assert(target_idx != dst_idx);
            encrypt_and_submit(cluster, dst_idx, target_idx, .authenticated_udp, raw_pkt);
            cluster.rebroadcasts_sent += 1;
        }
    }
    if (out.decoded) |dec| {
        dispatch_decoded_raptorcast(cluster, src_idx, dst_idx, raw_pkt, &dec);
    }
}

fn dispatch_decoded_raptorcast(
    cluster: *ClusterState,
    src_idx: u8,
    dst_idx: u8,
    raw_pkt: []const u8,
    dec: *const raptorcast.decoding.DecodedMessage,
) void {
    const parsed = raptorcast.parse_packet(raw_pkt) catch unreachable;
    switch (parsed) {
        .v0 => handle_decoded_v0_router_message(
            cluster,
            src_idx,
            dst_idx,
            &dec.author,
            dec.app_message,
        ),
        .v1 => |v1| switch (v1.broadcast_mode) {
            .primary => {
                assert(cluster.phase == .primary_v1);
                check_primary_delivered(cluster, dst_idx, dec.app_message);
            },
            .secondary => {
                assert(cluster.phase == .secondary);
                check_secondary_delivered(cluster, dst_idx, dec.app_message);
            },
            .unspecified => unreachable,
        },
    }
}

fn handle_decoded_v0_router_message(
    cluster: *ClusterState,
    src_idx: u8,
    dst_idx: u8,
    author: *const crypto.PublicKey,
    app_message: []const u8,
) void {
    assert(src_idx < node_count);
    assert(dst_idx < node_count);
    const router = raptorcast.message.decode_router_message(
        app_message,
        .{ .allow_zstd = false },
    ) catch unreachable;
    cluster.trace.update_u64(@intFromEnum(router.message_type));

    switch (router.message_type) {
        .peer_discovery => handle_peer_discovery_msg(
            cluster,
            src_idx,
            dst_idx,
            author,
            router.payload_rlp,
        ),
        .full_nodes_group => handle_full_nodes_group_msg(
            cluster,
            dst_idx,
            author,
            router.payload_rlp,
        ),
        .app => unreachable,
    }
}

fn handle_peer_discovery_msg(
    cluster: *ClusterState,
    src_idx: u8,
    dst_idx: u8,
    author: *const crypto.PublicKey,
    payload_rlp: []const u8,
) void {
    assert(src_idx < node_count);
    assert(dst_idx < node_count);
    peer_discovery.PeerDiscoveryMessage.decode_into(
        payload_rlp,
        &cluster.disc_msg_scratch,
    ) catch unreachable;
    const peer_src = peer_discovery.PeerSource{
        .id = author.*,
        .addr = cluster.name_records[src_idx].name_record.authenticated_udp_socket(),
    };
    const pd = &cluster.discoveries[dst_idx];
    switch (cluster.disc_msg_scratch) {
        .ping => |*p| pd.handle_ping(&peer_src, p),
        .pong => |p| {
            pd.handle_pong(&peer_src, p);
            cluster.discovery_pongs += 1;
        },
        .peer_lookup_request => |*req| pd.handle_peer_lookup_request(&peer_src, req),
        .peer_lookup_response => |*resp| {
            pd.handle_peer_lookup_response(&peer_src, resp);
            cluster.discovery_lookups += 1;
        },
        .full_node_raptorcast_request => pd.handle_full_node_raptorcast_request(author),
        .full_node_raptorcast_response => pd.handle_full_node_raptorcast_response(author),
    }
    flush_discovery_actions(cluster, dst_idx);
}

fn handle_full_nodes_group_msg(
    cluster: *ClusterState,
    dst_idx: u8,
    author: *const crypto.PublicKey,
    payload_rlp: []const u8,
) void {
    assert(dst_idx < node_count);
    raptorcast.FullNodesGroupMessage.decode_into(
        payload_rlp,
        &cluster.group_msg_scratch,
    ) catch unreachable;
    const epoch_sets = [_]raptorcast.secondary.EpochValidators{
        .{ .epoch = 1, .validators = &cluster.validator_pks },
        .{ .epoch = 2, .validators = &cluster.validator_pks },
    };
    assert(raptorcast.secondary.authorize_group_message_sender(
        author,
        &cluster.group_msg_scratch,
        cluster.current_epoch,
        &epoch_sets,
    ));

    switch (cluster.group_msg_scratch) {
        .prepare_group => |*invite| {
            assert(dst_idx >= validator_count);
            const fn_idx: u8 = dst_idx - validator_count;
            const resp = cluster.clients[fn_idx].handle_prepare_group_message(invite);
            assert(resp.accept);
            cluster.group_msg_scratch = .{ .prepare_group_response = resp };
            const target = [_]crypto.PublicKey{invite.validator_id};
            send_group_message_to_peers(cluster, dst_idx, &target);
        },
        .prepare_group_response => {
            assert(dst_idx == 0);
            _ = cluster.publisher.on_candidate_response(&cluster.group_msg_scratch);
        },
        .confirm_group => |*confirm| {
            assert(dst_idx >= validator_count);
            const fn_idx: u8 = dst_idx - validator_count;
            assert(cluster.clients[fn_idx].handle_confirm_group_message(confirm));
            drain_client_actions(cluster, fn_idx);
        },
        .no_confirm, .participation_report => unreachable,
    }
}

fn drain_client_actions(cluster: *ClusterState, fn_idx: u8) void {
    assert(fn_idx < full_node_count);
    const client = &cluster.clients[fn_idx];
    for (client.pending_actions()) |action| {
        switch (action) {
            .assign_group => |ag| {
                const peers = client.action_peers(ag.peers_offset, ag.peers_len);
                assert(peers.len == full_node_count);
                cluster.active_sec_groups[fn_idx] = .{
                    .active = true,
                    .publisher = ag.validator_id,
                    .round_start = ag.round_span.start,
                    .round_end = ag.round_span.end,
                    .members = undefined,
                    .members_len = @intCast(peers.len),
                };
                @memcpy(cluster.active_sec_groups[fn_idx].members[0..peers.len], peers);
            },
            .revoke_group => cluster.active_sec_groups[fn_idx].active = false,
            .update_confirm_peers => {},
        }
    }
    client.clear_actions();
    assert(client.pending_actions().len == 0);
}

fn handle_direct_udp_packet(
    cluster: *ClusterState,
    src_idx: u8,
    dst_idx: u8,
    plaintext: []const u8,
) void {
    assert(src_idx < node_count);
    assert(dst_idx < node_count);
    const flow_idx = find_direct_flow(cluster, src_idx, dst_idx) orelse unreachable;
    const flow = &cluster.direct_flows[flow_idx];
    const res = cluster.lean_decoders[dst_idx].decode(.{
        .identity = src_idx,
        .tier = flow.tier,
        .now_monotonic_ns = cluster.clock.monotonic_ns,
        .packet = plaintext,
        .out_message = &cluster.lean_decode_buf,
    }) catch unreachable;

    switch (res) {
        .incomplete => {},
        .complete => |msg_len| {
            assert(msg_len == direct_msg_bytes);
            assert(std.mem.eql(u8, cluster.lean_decode_buf[0..msg_len], &flow.payload));
            assert(!flow.delivered);
            flow.delivered = true;
            cluster.leanudp_deliveries += 1;
            var digest: [32]u8 = undefined;
            std.crypto.hash.Blake3.hash(cluster.lean_decode_buf[0..msg_len], &digest, .{});
            cluster.trace.update_bytes(&digest);
        },
    }
}

fn find_direct_flow(cluster: *const ClusterState, src_idx: u8, dst_idx: u8) ?u8 {
    assert(src_idx < node_count);
    assert(dst_idx < node_count);
    var i: u8 = 0;
    while (i < direct_flow_count) : (i += 1) {
        if (cluster.direct_flows[i].source_node == src_idx and
            cluster.direct_flows[i].target_node == dst_idx)
        {
            return i;
        }
    }
    return null;
}

fn check_secondary_delivered(
    cluster: *ClusterState,
    node_idx: u8,
    app_message: []const u8,
) void {
    assert(node_idx >= validator_count);
    assert(node_idx < node_count);
    assert(std.mem.eql(u8, app_message, &cluster.expected_sec_msg));
    const fn_idx: u8 = node_idx - validator_count;
    if (!cluster.sec_delivered_flags[fn_idx]) {
        cluster.sec_delivered_flags[fn_idx] = true;
        cluster.sec_deliveries += 1;
    }
    var digest: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(app_message, &digest, .{});
    cluster.trace.update_bytes(&digest);
}

fn check_primary_delivered(
    cluster: *ClusterState,
    node_idx: u8,
    app_message: []const u8,
) void {
    assert(node_idx < validator_count);
    assert(cluster.current_round != tainted_round);
    const matches_a = std.mem.eql(u8, app_message, &cluster.expected_msg_a);
    const matches_b = (cluster.current_round == equivocation_round) and
        std.mem.eql(u8, app_message, &cluster.expected_msg_b);
    assert(matches_a or matches_b);

    var digest: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(app_message, &digest, .{});
    if (cluster.delivered_flags[node_idx]) {
        assert(std.mem.eql(u8, &cluster.delivered_hash[node_idx], &digest));
    } else {
        cluster.delivered_flags[node_idx] = true;
        cluster.delivered_hash[node_idx] = digest;
        cluster.honest_deliveries += 1;
    }
    cluster.trace.update_bytes(&digest);
}

fn schedule_check_epoch(ctx: *const anyopaque, epoch: u64, round: u64) bool {
    _ = ctx;
    assert(round >= 1);
    const expected_epoch: u64 = if (round <= 3) 1 else 2;
    assert(expected_epoch == 1 or expected_epoch == 2);
    return epoch == expected_epoch;
}

fn schedule_check_proposer(
    ctx: *const anyopaque,
    author: *const crypto.PublicKey,
    round: u64,
) bool {
    const cluster: *const ClusterState = @ptrCast(@alignCast(ctx));
    assert(round >= 1);
    const expected_idx: u8 = @intCast(round % validator_count);
    assert(expected_idx < validator_count);
    return cluster.keypairs[expected_idx].public_key.eql(author);
}

fn find_node_index(cluster: *const ClusterState, pk: *const crypto.PublicKey) ?u8 {
    assert(cluster.keypairs.len == node_count);
    var i: u8 = 0;
    while (i < node_count) : (i += 1) {
        if (cluster.keypairs[i].public_key.eql(pk)) {
            assert(i < node_count);
            return i;
        }
    }
    return null;
}

fn find_node_by_addr(addr: wireauth.SocketAddr) ?u8 {
    assert(addr.port >= 9001);
    var i: u8 = 0;
    while (i < node_count) : (i += 1) {
        if (node_socket_addr(i).eql(addr)) {
            assert(i < node_count);
            return i;
        }
    }
    return null;
}
