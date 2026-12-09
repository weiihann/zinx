const std = @import("std");
const stdx = @import("stdx");
const crypto = @import("crypto");

pub const ipv4_validation = @import("peer_discovery/ipv4_validation.zig");
pub const name_record = @import("peer_discovery/name_record.zig");
pub const message = @import("peer_discovery/message.zig");
pub const discovery = @import("peer_discovery/discovery.zig");

pub const Ipv4Addr = ipv4_validation.Ipv4Addr;
pub const SocketAddrV4 = ipv4_validation.SocketAddrV4;
pub const IpCheckError = ipv4_validation.IpCheckError;
pub const validate_ipv4 = ipv4_validation.validate_ipv4;
pub const validate_socket_ipv4_address = ipv4_validation.validate_socket_ipv4_address;

pub const PortTag = name_record.PortTag;
pub const Port = name_record.Port;
pub const NameRecord = name_record.NameRecord;
pub const MonadNameRecord = name_record.MonadNameRecord;
pub const NameRecordError = name_record.Error;
pub const UdpSocketList = name_record.UdpSocketList;
pub const ports_max = name_record.ports_max;

pub const NodeId = message.NodeId;
pub const MessageTag = message.MessageTag;
pub const MessageError = message.Error;
pub const Ping = message.Ping;
pub const Pong = message.Pong;
pub const PeerLookupRequest = message.PeerLookupRequest;
pub const PeerLookupResponse = message.PeerLookupResponse;
pub const PeerDiscoveryMessage = message.PeerDiscoveryMessage;
pub const peer_discovery_version = message.peer_discovery_version;
pub const peers_in_response_max = message.peers_in_response_max;
pub const message_rlp_bytes_max = message.message_rlp_bytes_max;

pub const PeerSource = discovery.PeerSource;
pub const PeerDiscoveryRole = discovery.PeerDiscoveryRole;
pub const SecondaryRaptorcastConnectionStatus = discovery.SecondaryRaptorcastConnectionStatus;
pub const RoutingEntry = discovery.RoutingEntry;
pub const ConnectionInfo = discovery.ConnectionInfo;
pub const ParticipationEntry = discovery.ParticipationEntry;
pub const SocketEntry = discovery.SocketEntry;
pub const LookupInfo = discovery.LookupInfo;
pub const TimerKind = discovery.TimerKind;
pub const TimerTimeoutEvent = discovery.TimerTimeoutEvent;
pub const Action = discovery.Action;
pub const Metrics = discovery.Metrics;
pub const TokenBucket = discovery.TokenBucket;
pub const PeerDiscovery = discovery.PeerDiscovery;

const assert = stdx.assert;

fn make_signed_record(
    kp: *const crypto.KeyPair,
    ip: Ipv4Addr,
    base_port: u16,
    seq: u64,
    revision: u64,
) !MonadNameRecord {
    assert(base_port > 0);
    assert(base_port <= std.math.maxInt(u16) - 2);
    const rec = try NameRecord.init(.{
        .ip = ip,
        .tcp_port = base_port,
        .udp_port = base_port,
        .authenticated_udp_port = base_port + 1,
        .direct_udp_port = null,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = seq,
        .revision = revision,
    });
    return MonadNameRecord.sign(&rec, kp);
}

fn init_test_discovery(
    pd: *PeerDiscovery,
    static_alloc: *stdx.StaticAllocator,
    backing: []u8,
    self_kp: *const crypto.KeyPair,
    clock: *const stdx.Clock,
    max_num_peers: u32,
) !void {
    assert(backing.len >= 512 * 1024);
    assert(max_num_peers >= 2);
    static_alloc.init(backing);
    const self_rec = try make_signed_record(self_kp, .{ 45, 22, 13, 1 }, 8000, 1, 0);
    const options = PeerDiscovery.InitOptions{
        .self_id = self_kp.public_key,
        .self_record = self_rec,
        .current_round = 10,
        .current_epoch = 1,
        .refresh_period_ms = 120_000,
        .request_timeout_ms = 5_000,
        .unresponsive_prune_threshold = 2,
        .last_participation_prune_threshold = 50,
        .min_num_peers = 1,
        .max_num_peers = max_num_peers,
        .max_group_size = 2,
        .enable_publisher = true,
        .enable_client = true,
        .ping_rate_limit_per_sec = 3,
        .peer_lookup_rate_limit_per_sec = 2,
        .peers_capacity = 32,
        .pending_capacity = 32,
        .lookups_capacity = 32,
        .validators_per_epoch_capacity = 32,
        .actions_capacity = 64,
        .clock = clock,
        .prng_seed = 0x5EED,
    };
    try pd.init(static_alloc.allocator(), &options);
    static_alloc.seal();
    assert(static_alloc.is_sealed());
}

test {
    _ = ipv4_validation;
    _ = name_record;
    _ = message;
    _ = discovery;
}

test "sealed static allocator runs ping pong liveness, anti-amplification, and rate limits" {
    var prng = stdx.Prng.from_seed(101);
    const self_kp = crypto.KeyPair.generate(&prng);
    const peer1_kp = crypto.KeyPair.generate(&prng);
    const peer2_kp = crypto.KeyPair.generate(&prng);

    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    var pd: PeerDiscovery = undefined;
    try init_test_discovery(&pd, &static_alloc, &backing, &self_kp, &clock, 8);
    try std.testing.expect(static_alloc.is_sealed());

    const peer1_rec = try make_signed_record(&peer1_kp, .{ 45, 22, 13, 10 }, 9000, 1, 0);

    // Anti-amplification: ping from wrong source IP must be dropped without pong.
    pd.handle_ping(
        &.{ .id = peer1_kp.public_key, .addr = SocketAddrV4.init(.{ 45, 22, 13, 99 }, 9001) },
        &.{ .id = 77, .local_name_record = peer1_rec },
    );
    try std.testing.expectEqual(@as(usize, 0), pd.pending_actions().len);
    try std.testing.expectEqual(@as(u64, 1), pd.metrics.drop_ping);

    // Valid ping adds peer1 to pending_queue, sends reverse ping + timeout + pong.
    const peer1_src = PeerSource{
        .id = peer1_kp.public_key,
        .addr = peer1_rec.name_record.authenticated_udp_socket(),
    };
    pd.handle_ping(&peer1_src, &.{ .id = 78, .local_name_record = peer1_rec });
    try std.testing.expectEqual(@as(u32, 1), pd.pending_len);
    try std.testing.expectEqual(@as(u32, 0), pd.routing_len);
    try std.testing.expectEqual(@as(usize, 3), pd.pending_actions().len);

    const reverse_ping_id = pd.pending_entries()[0].last_ping.id;
    pd.clear_actions();

    // Socket collision across pending_queue: peer2 claiming peer1's pending socket is rejected.
    const colliding_rec = try make_signed_record(&peer2_kp, .{ 45, 22, 13, 10 }, 9000, 1, 0);
    pd.handle_ping(
        &.{
            .id = peer2_kp.public_key,
            .addr = colliding_rec.name_record.authenticated_udp_socket(),
        },
        &.{ .id = 79, .local_name_record = colliding_rec },
    );
    try std.testing.expectEqual(@as(usize, 0), pd.pending_actions().len);
    try std.testing.expectEqual(@as(u64, 1), pd.metrics.socket_collisions);

    // Anti-amplification on pong: wrong source IP is dropped.
    pd.handle_pong(
        &.{ .id = peer1_kp.public_key, .addr = SocketAddrV4.init(.{ 45, 22, 13, 99 }, 9001) },
        .{ .ping_id = reverse_ping_id, .local_record_seq = 1 },
    );
    try std.testing.expectEqual(@as(u32, 0), pd.routing_len);
    try std.testing.expectEqual(@as(u64, 1), pd.metrics.drop_pong);

    // Matching pong promotes peer1 to routing_info and populates socket_to_id.
    pd.handle_pong(&peer1_src, .{ .ping_id = reverse_ping_id, .local_record_seq = 1 });
    try std.testing.expectEqual(@as(u32, 1), pd.routing_len);
    try std.testing.expectEqual(@as(u32, 0), pd.pending_len);
    try std.testing.expect(pd.get_name_record(&peer1_kp.public_key) != null);
    pd.clear_actions();

    // Token bucket rate limit (burst = 3/sec): 2 tokens used so far; 1 more ok, next limited.
    pd.handle_ping(&peer1_src, &.{ .id = 80, .local_name_record = peer1_rec });
    try std.testing.expectEqual(@as(usize, 1), pd.pending_actions().len);
    pd.clear_actions();

    pd.handle_ping(&peer1_src, &.{ .id = 81, .local_name_record = peer1_rec });
    try std.testing.expectEqual(@as(usize, 0), pd.pending_actions().len);
    try std.testing.expectEqual(@as(u64, 1), pd.metrics.rate_limited);

    // Advancing clock by 1 second refills tokens.
    clock.advance_ms(1_000);
    pd.handle_ping(&peer1_src, &.{ .id = 82, .local_name_record = peer1_rec });
    try std.testing.expectEqual(@as(usize, 1), pd.pending_actions().len);
}

test "lookup request response, raptorcast participation, pruning, and div-013 persist_peers" {
    var prng = stdx.Prng.from_seed(202);
    const self_kp = crypto.KeyPair.generate(&prng);
    const val_kp = crypto.KeyPair.generate(&prng);
    const next_val_kp = crypto.KeyPair.generate(&prng);
    const pinned_kp = crypto.KeyPair.generate(&prng);
    const fn1_kp = crypto.KeyPair.generate(&prng);
    const fn2_kp = crypto.KeyPair.generate(&prng);

    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    var pd: PeerDiscovery = undefined;
    try init_test_discovery(&pd, &static_alloc, &backing, &self_kp, &clock, 3);

    // Configure self as ValidatorPublisher in epoch 1 and protect next_val in epoch 2.
    pd.update_validator_set(1, &.{ self_kp.public_key, val_kp.public_key });
    pd.update_validator_set(2, &.{ self_kp.public_key, next_val_kp.public_key });
    pd.update_pinned_nodes(&.{pinned_kp.public_key}, &.{});
    try std.testing.expectEqual(PeerDiscoveryRole.validator_publisher, pd.self_role);

    // Promote val, next_val, pinned, fn1, fn2 via ping-pong.
    const peers = [_]struct { kp: *const crypto.KeyPair, last_octet: u8 }{
        .{ .kp = &val_kp, .last_octet = 20 },
        .{ .kp = &next_val_kp, .last_octet = 21 },
        .{ .kp = &pinned_kp, .last_octet = 22 },
        .{ .kp = &fn1_kp, .last_octet = 23 },
        .{ .kp = &fn2_kp, .last_octet = 24 },
    };
    for (peers) |item| {
        const rec = try make_signed_record(item.kp, .{ 45, 22, 13, item.last_octet }, 9000, 1, 0);
        pd.update_peers(&.{rec});
        const ping_id = pd.pending_entries()[pd.pending_len - 1].last_ping.id;
        pd.handle_pong(
            &.{ .id = item.kp.public_key, .addr = rec.name_record.authenticated_udp_socket() },
            .{ .ping_id = ping_id, .local_record_seq = 1 },
        );
        pd.clear_actions();
    }
    try std.testing.expectEqual(@as(u32, 5), pd.routing_len);

    // Open peer lookup returns current + next epoch validators up to max 16.
    pd.handle_peer_lookup_request(
        &.{ .id = fn1_kp.public_key, .addr = SocketAddrV4.init(.{ 45, 22, 13, 23 }, 9001) },
        &.{ .lookup_id = 42, .target = self_kp.public_key, .open_discovery = true },
    );
    try std.testing.expectEqual(@as(usize, 1), pd.pending_actions().len);
    const resp = pd.pending_actions()[0].router_command.message.peer_lookup_response;
    try std.testing.expectEqual(@as(u32, 42), resp.lookup_id);
    // self_record + val + next_val = 3 records.
    try std.testing.expectEqual(@as(u8, 3), resp.name_records_len);
    pd.clear_actions();

    // FullNodeRaptorcast participation obeys max_group_size = 2.
    pd.handle_full_node_raptorcast_request(&fn1_kp.public_key);
    pd.handle_full_node_raptorcast_request(&fn2_kp.public_key);
    try std.testing.expectEqual(@as(usize, 2), pd.pending_actions().len);
    pd.clear_actions();
    pd.handle_full_node_raptorcast_request(&pinned_kp.public_key);
    // Third non-prioritized full node dropped because max_group_size == 2.
    try std.testing.expectEqual(@as(usize, 0), pd.pending_actions().len);

    // Advance round past prune threshold (50) and refresh():
    // Non-pinned full nodes (fn1, fn2) are pruned; current/next validators & pinned survive!
    pd.update_current_round(100, 1);
    pd.refresh();

    try std.testing.expect(pd.get_name_record(&val_kp.public_key) != null);
    try std.testing.expect(pd.get_name_record(&next_val_kp.public_key) != null);
    try std.testing.expect(pd.get_name_record(&pinned_kp.public_key) != null);
    try std.testing.expect(pd.get_name_record(&fn1_kp.public_key) == null);
    try std.testing.expect(pd.get_name_record(&fn2_kp.public_key) == null);
    try std.testing.expectEqual(@as(u32, 3), pd.routing_len);

    // DIV-013: refresh emits explicit PersistPeers action instead of touching std.fs.
    var saw_persist = false;
    for (pd.pending_actions()) |action| {
        if (action == .persist_peers) {
            saw_persist = true;
            try std.testing.expectEqual(@as(u32, 3), action.persist_peers.routing_peers_count);
        }
    }
    try std.testing.expect(saw_persist);
}

test "outbound peer lookup retries on timeout and accepts matching response only" {
    var prng = stdx.Prng.from_seed(303);
    const self_kp = crypto.KeyPair.generate(&prng);
    const peer1_kp = crypto.KeyPair.generate(&prng);
    const target_kp = crypto.KeyPair.generate(&prng);

    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    var pd: PeerDiscovery = undefined;
    try init_test_discovery(&pd, &static_alloc, &backing, &self_kp, &clock, 8);

    pd.send_peer_lookup_request(&peer1_kp.public_key, &target_kp.public_key, false);
    try std.testing.expectEqual(@as(u32, 1), pd.lookups_len);
    const first_id = pd.outstanding_lookup_requests[0].lookup_id;
    pd.clear_actions();

    // Timeout retries with a fresh lookup_id.
    pd.handle_peer_lookup_timeout(&peer1_kp.public_key, &target_kp.public_key, first_id);
    try std.testing.expectEqual(@as(u32, 1), pd.lookups_len);
    const retry_id = pd.outstanding_lookup_requests[0].lookup_id;
    try std.testing.expect(retry_id != first_id);
    pd.clear_actions();

    // Response from wrong sender is dropped.
    const target_rec = try make_signed_record(&target_kp, .{ 45, 22, 13, 55 }, 9000, 1, 0);
    var lookup_resp: PeerLookupResponse = undefined;
    PeerLookupResponse.init_empty(&lookup_resp, retry_id, &target_kp.public_key);
    lookup_resp.name_records[0] = target_rec;
    lookup_resp.name_records_len = 1;

    pd.handle_peer_lookup_response(
        &.{ .id = target_kp.public_key, .addr = SocketAddrV4.init(.{ 45, 22, 13, 55 }, 9001) },
        &lookup_resp,
    );
    try std.testing.expectEqual(@as(u32, 1), pd.lookups_len);
    try std.testing.expectEqual(@as(u32, 0), pd.pending_len);

    // Matching sender inserts discovered target into pending_queue and clears lookup.
    pd.handle_peer_lookup_response(
        &.{ .id = peer1_kp.public_key, .addr = SocketAddrV4.init(.{ 45, 22, 13, 10 }, 9001) },
        &lookup_resp,
    );
    try std.testing.expectEqual(@as(u32, 0), pd.lookups_len);
    try std.testing.expectEqual(@as(u32, 1), pd.pending_len);
}

test "active socket collision, ping timeout pruning, full-node client handshake, and lookup limit" {
    var prng = stdx.Prng.from_seed(404);
    const self_kp = crypto.KeyPair.generate(&prng);
    const val_kp = crypto.KeyPair.generate(&prng);
    const impostor_kp = crypto.KeyPair.generate(&prng);
    const silent_kp = crypto.KeyPair.generate(&prng);

    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    var pd: PeerDiscovery = undefined;
    try init_test_discovery(&pd, &static_alloc, &backing, &self_kp, &clock, 8);

    // Self is FullNodeClient; val_kp is a current-epoch validator.
    pd.update_validator_set(1, &.{val_kp.public_key});
    try std.testing.expectEqual(PeerDiscoveryRole.full_node_client, pd.self_role);

    const val_rec = try make_signed_record(&val_kp, .{ 45, 22, 13, 30 }, 9100, 1, 0);
    try pd.bootstrap_peer(&val_kp.public_key, &val_rec);
    const val_ping_id = pd.pending_entries()[0].last_ping.id;
    pd.clear_actions();

    // Promoting val_kp triggers look_for_upstream_validators -> Ping + FullNodeRaptorcastRequest.
    pd.handle_pong(
        &.{ .id = val_kp.public_key, .addr = val_rec.name_record.authenticated_udp_socket() },
        .{ .ping_id = val_ping_id, .local_record_seq = 1 },
    );
    try std.testing.expectEqual(@as(u32, 1), pd.routing_len);
    try std.testing.expectEqual(@as(u64, 1), pd.metrics.send_raptorcast_request);

    // FullNodeRaptorcastResponse marks upstream validator as connected.
    pd.handle_full_node_raptorcast_response(&val_kp.public_key);
    try std.testing.expectEqual(
        SecondaryRaptorcastConnectionStatus.connected,
        pd.participation_info[0].status,
    );
    pd.clear_actions();

    // Active socket collision: impostor claiming val_kp's active socket is rejected.
    const impostor_rec = try make_signed_record(&impostor_kp, .{ 45, 22, 13, 30 }, 9100, 1, 0);
    pd.handle_ping(
        &.{
            .id = impostor_kp.public_key,
            .addr = impostor_rec.name_record.authenticated_udp_socket(),
        },
        &.{ .id = 1, .local_name_record = impostor_rec },
    );
    try std.testing.expectEqual(@as(usize, 0), pd.pending_actions().len);
    try std.testing.expectEqual(@as(u64, 1), pd.metrics.socket_collisions);

    // Ping timeout retries once, then prunes on threshold = 2.
    const silent_rec = try make_signed_record(&silent_kp, .{ 45, 22, 13, 31 }, 9200, 1, 0);
    pd.update_peers(&.{silent_rec});
    try std.testing.expectEqual(@as(u32, 1), pd.pending_len);
    const first_ping_id = pd.pending_entries()[0].last_ping.id;
    pd.clear_actions();

    pd.handle_ping_timeout(&silent_kp.public_key, first_ping_id);
    try std.testing.expectEqual(@as(u32, 1), pd.pending_len);
    const second_ping_id = pd.pending_entries()[0].last_ping.id;
    try std.testing.expect(second_ping_id != first_ping_id);
    pd.clear_actions();

    pd.handle_ping_timeout(&silent_kp.public_key, second_ping_id);
    try std.testing.expectEqual(@as(u32, 0), pd.pending_len);
    try std.testing.expectEqual(@as(u64, 2), pd.metrics.ping_timeout);
    pd.clear_actions();

    // Lookup rate limit (burst = 2/sec): 2 accepted, 3rd dropped, refilled after 1s.
    const lookup_src = PeerSource{
        .id = val_kp.public_key,
        .addr = val_rec.name_record.authenticated_udp_socket(),
    };
    const lookup_req = PeerLookupRequest{
        .lookup_id = 1,
        .target = self_kp.public_key,
        .open_discovery = false,
    };
    pd.handle_peer_lookup_request(&lookup_src, &lookup_req);
    pd.handle_peer_lookup_request(&lookup_src, &lookup_req);
    try std.testing.expectEqual(@as(usize, 2), pd.pending_actions().len);
    pd.clear_actions();

    pd.handle_peer_lookup_request(&lookup_src, &lookup_req);
    try std.testing.expectEqual(@as(usize, 0), pd.pending_actions().len);
    try std.testing.expectEqual(@as(u64, 1), pd.metrics.rate_limited);

    clock.advance_ms(1_000);
    pd.handle_peer_lookup_request(&lookup_src, &lookup_req);
    try std.testing.expectEqual(@as(usize, 1), pd.pending_actions().len);
}
