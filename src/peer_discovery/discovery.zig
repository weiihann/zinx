const std = @import("std");
const stdx = @import("stdx");
const crypto = @import("crypto");
const ipv4 = @import("ipv4_validation.zig");
const nr = @import("name_record.zig");
const msg = @import("message.zig");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const NodeId = msg.NodeId;
pub const Ipv4Addr = ipv4.Ipv4Addr;
pub const SocketAddrV4 = ipv4.SocketAddrV4;
pub const IpCheckError = ipv4.IpCheckError;
pub const NameRecord = nr.NameRecord;
pub const MonadNameRecord = nr.MonadNameRecord;
pub const Ping = msg.Ping;
pub const Pong = msg.Pong;
pub const PeerLookupRequest = msg.PeerLookupRequest;
pub const PeerLookupResponse = msg.PeerLookupResponse;
pub const PeerDiscoveryMessage = msg.PeerDiscoveryMessage;

pub const num_lookup_peers: u32 = 3;
pub const num_upstream_validators: u32 = 3;
pub const tracked_epochs_max: u32 = 4;
pub const lookup_id_attempts_max: u32 = 64;
pub const default_peer_lookup_rate_limit_per_sec: u32 = 10;

pub const PeerSource = struct {
    id: NodeId,
    addr: SocketAddrV4,
};

pub const PeerDiscoveryRole = enum(u8) {
    validator_none,
    validator_publisher,
    full_node_none,
    full_node_client,
};

pub const SecondaryRaptorcastConnectionStatus = enum(u8) {
    connected,
    pending,
    none,
};

pub const RoutingEntry = struct {
    peer_id: NodeId,
    name_record: MonadNameRecord,
};

pub const ConnectionInfo = struct {
    peer_id: NodeId,
    last_ping: Ping,
    unresponsive_pings: u32,
    name_record: MonadNameRecord,
};

pub const ParticipationEntry = struct {
    peer_id: NodeId,
    status: SecondaryRaptorcastConnectionStatus,
    num_retries: u32,
    last_active: u64,
};

pub const SocketEntry = struct {
    socket: SocketAddrV4,
    peer_id: NodeId,
};

pub const LookupInfo = struct {
    lookup_id: u32,
    num_retries: u32,
    receiver: NodeId,
    open_discovery: bool,
};

pub const TimerKind = union(enum(u8)) {
    send_ping: void,
    ping_timeout: void,
    retry_peer_lookup: u32,
    refresh: void,
    full_node_raptorcast_request: void,
};

pub const TimerTimeoutEvent = union(enum(u8)) {
    ping_timeout: struct {
        to: NodeId,
        ping_id: u32,
    },
    peer_lookup_timeout: struct {
        to: NodeId,
        target: NodeId,
        lookup_id: u32,
    },
    send_full_node_raptorcast_request: struct {
        to: NodeId,
    },
    refresh: void,
};

pub const Action = union(enum(u8)) {
    router_command: struct {
        target: NodeId,
        message: PeerDiscoveryMessage,
    },
    ping_pong_command: struct {
        target: NodeId,
        name_record: NameRecord,
        message: PeerDiscoveryMessage,
    },
    schedule_timer: struct {
        node_id: NodeId,
        timer_kind: TimerKind,
        duration_ms: u64,
        on_timeout: TimerTimeoutEvent,
    },
    cancel_timer: struct {
        node_id: NodeId,
        timer_kind: TimerKind,
    },
    /// DIV-013: Explicit persistence signal instead of inline filesystem IO.
    persist_peers: struct {
        routing_peers_count: u32,
        pending_peers_count: u32,
    },
};

pub const Metrics = struct {
    send_ping: u64 = 0,
    recv_ping: u64 = 0,
    drop_ping: u64 = 0,
    ping_timeout: u64 = 0,
    send_pong: u64 = 0,
    recv_pong: u64 = 0,
    drop_pong: u64 = 0,
    rate_limited: u64 = 0,
    send_lookup_request: u64 = 0,
    recv_lookup_request: u64 = 0,
    recv_open_lookup_request: u64 = 0,
    recv_targeted_lookup_request: u64 = 0,
    retry_lookup_request: u64 = 0,
    send_lookup_response: u64 = 0,
    recv_lookup_response: u64 = 0,
    drop_lookup_response: u64 = 0,
    lookup_timeout: u64 = 0,
    send_raptorcast_request: u64 = 0,
    recv_raptorcast_request: u64 = 0,
    send_raptorcast_response: u64 = 0,
    recv_raptorcast_response: u64 = 0,
    refresh: u64 = 0,
    num_peers: u64 = 0,
    num_pending_peers: u64 = 0,
    num_upstream_validators: u64 = 0,
    num_downstream_fullnodes: u64 = 0,
    socket_collisions: u64 = 0,
    actions_dropped: u64 = 0,
};

/// Exact integer token bucket driven by monotonic nanoseconds without floating point.
pub const TokenBucket = struct {
    rate_per_sec: u32,
    burst_max: u32,
    units: u64,
    last_refill_ns: u64,

    pub const ns_per_sec: u64 = 1_000_000_000;

    pub fn init(rate_per_sec: u32, now_ns: u64) TokenBucket {
        assert(rate_per_sec > 0);
        assert(rate_per_sec <= 1_000_000);
        const cap = @as(u64, rate_per_sec) * ns_per_sec;
        return TokenBucket{
            .rate_per_sec = rate_per_sec,
            .burst_max = rate_per_sec,
            .units = cap,
            .last_refill_ns = now_ns,
        };
    }

    pub fn try_acquire(self: *TokenBucket, now_ns: u64) bool {
        assert(self.rate_per_sec > 0);
        assert(now_ns >= self.last_refill_ns);

        const cap = @as(u64, self.burst_max) * ns_per_sec;
        const elapsed_ns = now_ns - self.last_refill_ns;
        const added = elapsed_ns *| @as(u64, self.rate_per_sec);
        const refilled = @min(cap, self.units +| added);
        self.units = refilled;
        self.last_refill_ns = now_ns;

        if (self.units >= ns_per_sec) {
            self.units -= ns_per_sec;
            assert(self.units <= cap);
            return true;
        }
        return false;
    }
};

const EpochValidatorSlot = struct {
    active: bool,
    epoch: u64,
    validators: []NodeId,
    len: u32,
};

const NodeIdSet = struct {
    items: []NodeId,
    len: u32,

    fn alloc(gpa: std.mem.Allocator, capacity: u32) std.mem.Allocator.Error!NodeIdSet {
        assert(capacity > 0);
        const items = try gpa.alloc(NodeId, capacity);
        assert(items.len == capacity);
        return NodeIdSet{
            .items = items,
            .len = 0,
        };
    }

    fn contains(self: *const NodeIdSet, target: *const NodeId) bool {
        assert(self.len <= self.items.len);
        var index: u32 = 0;
        while (index < self.len) : (index += 1) {
            if (self.items[index].eql(target)) return true;
        }
        assert(index == self.len);
        return false;
    }

    fn insert(self: *NodeIdSet, id: *const NodeId) void {
        assert(self.len <= self.items.len);
        if (self.contains(id)) return;
        if (self.len < self.items.len) {
            self.items[self.len] = id.*;
            self.len += 1;
        }
        assert(self.len <= self.items.len);
    }

    fn clear(self: *NodeIdSet) void {
        assert(self.len <= self.items.len);
        self.len = 0;
        assert(self.len == 0);
    }
};

const PeerSelection = struct {
    items: [num_lookup_peers]NodeId,
    len: u32,

    fn init_empty() PeerSelection {
        const sel = PeerSelection{
            .items = undefined,
            .len = 0,
        };
        assert(sel.len == 0);
        assert(sel.items.len == num_lookup_peers);
        return sel;
    }

    fn contains(self: *const PeerSelection, target: *const NodeId) bool {
        assert(self.len <= num_lookup_peers);
        var index: u32 = 0;
        while (index < self.len) : (index += 1) {
            if (self.items[index].eql(target)) return true;
        }
        assert(index == self.len);
        return false;
    }
};

pub const PeerDiscovery = struct {
    self_id: NodeId,
    self_record: MonadNameRecord,
    self_role: PeerDiscoveryRole,
    current_round: u64,
    current_epoch: u64,

    routing_info: []RoutingEntry,
    routing_len: u32,
    pending_queue: []ConnectionInfo,
    pending_len: u32,
    participation_info: []ParticipationEntry,
    participation_len: u32,
    socket_to_id: []SocketEntry,
    socket_to_id_len: u32,
    outstanding_lookup_requests: []LookupInfo,
    lookups_len: u32,

    epoch_validators: [tracked_epochs_max]EpochValidatorSlot,
    initial_bootstrap_peers: NodeIdSet,
    prioritized_full_nodes: NodeIdSet,
    pinned_full_nodes: NodeIdSet,

    actions: []Action,
    actions_len: u32,
    metrics: Metrics,

    refresh_period_ms: u64,
    request_timeout_ms: u64,
    unresponsive_prune_threshold: u32,
    last_participation_prune_threshold: u64,
    min_num_peers: u32,
    max_num_peers: u32,
    max_group_size: u32,
    enable_publisher: bool,
    enable_client: bool,

    clock: *const stdx.Clock,
    prng: stdx.Prng,
    ping_rate_limiter: TokenBucket,
    priority_ping_rate_limiter: TokenBucket,
    peer_lookup_rate_limiter: TokenBucket,
    priority_peer_lookup_rate_limiter: TokenBucket,

    pub const InitOptions = struct {
        self_id: NodeId,
        self_record: MonadNameRecord,
        current_round: u64,
        current_epoch: u64,
        refresh_period_ms: u64,
        request_timeout_ms: u64,
        unresponsive_prune_threshold: u32,
        last_participation_prune_threshold: u64,
        min_num_peers: u32,
        max_num_peers: u32,
        max_group_size: u32,
        enable_publisher: bool,
        enable_client: bool,
        ping_rate_limit_per_sec: u32,
        peer_lookup_rate_limit_per_sec: u32,
        peers_capacity: u32,
        pending_capacity: u32,
        lookups_capacity: u32,
        validators_per_epoch_capacity: u32,
        actions_capacity: u32,
        clock: *const stdx.Clock,
        prng_seed: u64,
    };

    /// Initializes `PeerDiscovery` in place, allocating all tables upfront from `gpa`.
    /// Callers may seal `StaticAllocator` immediately after `init` returns.
    pub fn init(
        target: *PeerDiscovery,
        gpa: std.mem.Allocator,
        options: *const InitOptions,
    ) std.mem.Allocator.Error!void {
        assert(options.max_num_peers > options.min_num_peers);
        assert(options.peers_capacity >= options.max_num_peers);
        assert(options.pending_capacity > 0);
        assert(options.lookups_capacity > 0);
        assert(options.validators_per_epoch_capacity > 0);
        assert(options.actions_capacity > 0);

        const now_ns = options.clock.monotonic_ns;
        const ping_rl = options.ping_rate_limit_per_sec;
        const lookup_rl = options.peer_lookup_rate_limit_per_sec;
        const socket_capacity = options.peers_capacity * @as(u32, nr.udp_sockets_max);
        const initial_role: PeerDiscoveryRole = if (options.enable_client)
            .full_node_client
        else
            .full_node_none;

        target.* = .{
            .self_id = options.self_id,
            .self_record = options.self_record,
            .self_role = initial_role,
            .current_round = options.current_round,
            .current_epoch = options.current_epoch,
            .routing_info = try gpa.alloc(RoutingEntry, options.peers_capacity),
            .routing_len = 0,
            .pending_queue = try gpa.alloc(ConnectionInfo, options.pending_capacity),
            .pending_len = 0,
            .participation_info = try gpa.alloc(ParticipationEntry, options.peers_capacity),
            .participation_len = 0,
            .socket_to_id = try gpa.alloc(SocketEntry, socket_capacity),
            .socket_to_id_len = 0,
            .outstanding_lookup_requests = try gpa.alloc(LookupInfo, options.lookups_capacity),
            .lookups_len = 0,
            .epoch_validators = try alloc_epoch_slots(gpa, options.validators_per_epoch_capacity),
            .initial_bootstrap_peers = try NodeIdSet.alloc(gpa, options.peers_capacity),
            .prioritized_full_nodes = try NodeIdSet.alloc(gpa, options.peers_capacity),
            .pinned_full_nodes = try NodeIdSet.alloc(gpa, options.peers_capacity),
            .actions = try gpa.alloc(Action, options.actions_capacity),
            .actions_len = 0,
            .metrics = .{},
            .refresh_period_ms = options.refresh_period_ms,
            .request_timeout_ms = options.request_timeout_ms,
            .unresponsive_prune_threshold = options.unresponsive_prune_threshold,
            .last_participation_prune_threshold = options.last_participation_prune_threshold,
            .min_num_peers = options.min_num_peers,
            .max_num_peers = options.max_num_peers,
            .max_group_size = options.max_group_size,
            .enable_publisher = options.enable_publisher,
            .enable_client = options.enable_client,
            .clock = options.clock,
            .prng = stdx.Prng.from_seed(options.prng_seed),
            .ping_rate_limiter = TokenBucket.init(ping_rl, now_ns),
            .priority_ping_rate_limiter = TokenBucket.init(ping_rl, now_ns),
            .peer_lookup_rate_limiter = TokenBucket.init(lookup_rl, now_ns),
            .priority_peer_lookup_rate_limiter = TokenBucket.init(lookup_rl, now_ns),
        };
        assert(target.routing_len == 0);
        assert(target.pending_len == 0);
    }

    fn alloc_epoch_slots(
        gpa: std.mem.Allocator,
        validators_capacity: u32,
    ) std.mem.Allocator.Error![tracked_epochs_max]EpochValidatorSlot {
        assert(validators_capacity > 0);
        var epoch_slots: [tracked_epochs_max]EpochValidatorSlot = undefined;
        var slot_idx: u32 = 0;
        while (slot_idx < tracked_epochs_max) : (slot_idx += 1) {
            epoch_slots[slot_idx] = .{
                .active = false,
                .epoch = 0,
                .validators = try gpa.alloc(NodeId, validators_capacity),
                .len = 0,
            };
        }
        assert(slot_idx == tracked_epochs_max);
        return epoch_slots;
    }

    pub fn pending_actions(self: *const PeerDiscovery) []const Action {
        assert(self.actions_len <= self.actions.len);
        const out = self.actions[0..self.actions_len];
        assert(out.len == self.actions_len);
        return out;
    }

    pub fn clear_actions(self: *PeerDiscovery) void {
        assert(self.actions_len <= self.actions.len);
        self.actions_len = 0;
        assert(self.actions_len == 0);
    }

    pub fn routing_entries(self: *const PeerDiscovery) []const RoutingEntry {
        assert(self.routing_len <= self.routing_info.len);
        const out = self.routing_info[0..self.routing_len];
        assert(out.len == self.routing_len);
        return out;
    }

    pub fn pending_entries(self: *const PeerDiscovery) []const ConnectionInfo {
        assert(self.pending_len <= self.pending_queue.len);
        const out = self.pending_queue[0..self.pending_len];
        assert(out.len == self.pending_len);
        return out;
    }

    pub fn get_name_record(self: *const PeerDiscovery, id: *const NodeId) ?*const MonadNameRecord {
        assert(self.routing_len <= self.routing_info.len);
        const idx = self.find_routing_index(id) orelse return null;
        assert(idx < self.routing_len);
        return &self.routing_info[idx].name_record;
    }

    pub fn get_udp_addr_by_id(self: *const PeerDiscovery, id: *const NodeId) ?SocketAddrV4 {
        assert(self.routing_len <= self.routing_info.len);
        const record = self.get_name_record(id) orelse return null;
        assert(record.name_record.ports_len >= 2);
        return record.name_record.udp_socket();
    }

    pub fn get_pending_udp_addr_by_id(self: *const PeerDiscovery, id: *const NodeId) ?SocketAddrV4 {
        assert(self.pending_len <= self.pending_queue.len);
        const idx = self.find_pending_index(id) orelse return null;
        assert(idx < self.pending_len);
        return self.pending_queue[idx].name_record.name_record.udp_socket();
    }

    pub fn get_tcp_addr_by_id(self: *const PeerDiscovery, id: *const NodeId) ?SocketAddrV4 {
        assert(self.routing_len <= self.routing_info.len);
        const record = self.get_name_record(id) orelse return null;
        assert(record.name_record.ports_len >= 2);
        return record.name_record.tcp_socket();
    }

    pub fn get_ip_by_id(self: *const PeerDiscovery, id: *const NodeId) ?Ipv4Addr {
        assert(self.routing_len <= self.routing_info.len);
        const record = self.get_name_record(id) orelse return null;
        assert(record.name_record.ports_len >= 2);
        return record.name_record.ip;
    }

    pub fn bootstrap_peer(
        self: *PeerDiscovery,
        peer_id: *const NodeId,
        record: *const MonadNameRecord,
    ) IpCheckError!void {
        assert(self.routing_len <= self.routing_info.len);
        assert(self.pending_len <= self.pending_queue.len);
        self.initial_bootstrap_peers.insert(peer_id);
        self.pinned_full_nodes.insert(peer_id);
        try self.insert_peer_to_pending(peer_id, record);
    }

    pub fn send_ping(
        self: *PeerDiscovery,
        to: *const NodeId,
        name_record: *const NameRecord,
        ping: *const Ping,
    ) void {
        assert(name_record.ports_len >= 2);
        assert(ping.local_name_record.signature.recid <= 3);
        self.schedule_ping_timeout(to, ping.id);
        self.push_action(.{
            .ping_pong_command = .{
                .target = to.*,
                .name_record = name_record.*,
                .message = .{ .ping = ping.* },
            },
        });
        self.metrics.send_ping += 1;
    }

    pub fn handle_ping(
        self: *PeerDiscovery,
        from: *const PeerSource,
        ping: *const Ping,
    ) void {
        assert(self.routing_len <= self.routing_info.len);
        assert(self.pending_len <= self.pending_queue.len);
        self.metrics.recv_ping += 1;

        // Anti-amplification: source IP must match claimed name record IP.
        const claimed_ip = ping.local_name_record.name_record.ip;
        if (!std.mem.eql(u8, &from.addr.ip, &claimed_ip)) {
            self.metrics.drop_ping += 1;
            return;
        }
        // DIV-021: isolate pinned nodes and active/next-epoch validators from global ping limiter.
        const ping_limiter = if (self.is_pinned_node(&from.id))
            &self.priority_ping_rate_limiter
        else
            &self.ping_rate_limiter;
        if (!ping_limiter.try_acquire(self.clock.monotonic_ns)) {
            self.metrics.rate_limited += 1;
            return;
        }
        if (!self.check_record_sockets_available(&from.id, &ping.local_name_record)) {
            return;
        }

        const recovered = ping.local_name_record.recover_pubkey() catch return;
        if (!recovered.eql(&from.id)) {
            return;
        }

        const accept_pong = self.handle_ping_record_update(&from.id, &ping.local_name_record);
        if (!accept_pong) return;

        self.push_action(.{
            .ping_pong_command = .{
                .target = from.id,
                .name_record = ping.local_name_record.name_record,
                .message = .{
                    .pong = .{
                        .ping_id = ping.id,
                        .local_record_seq = self.self_record.name_record.seq,
                    },
                },
            },
        });
        self.metrics.send_pong += 1;
    }

    fn handle_ping_record_update(
        self: *PeerDiscovery,
        from: *const NodeId,
        peer_record: *const MonadNameRecord,
    ) bool {
        assert(self.routing_len <= self.routing_info.len);
        assert(self.pending_len <= self.pending_queue.len);

        const existing_idx = self.find_routing_index(from);
        const total_peers = self.routing_len + self.pending_len;
        const list_full = total_peers >= self.max_num_peers and
            !self.is_pinned_node(from) and
            existing_idx == null;

        if (list_full) {
            self.metrics.drop_ping += 1;
            return true;
        }

        if (existing_idx) |idx| {
            const local = &self.routing_info[idx].name_record;
            const cmp = peer_record.order_version(local);
            if (cmp == .lt) return false;
            if (cmp == .eq) {
                return peer_record.eql(local);
            }
        }

        self.insert_peer_to_pending(from, peer_record) catch return false;
        return true;
    }

    pub fn handle_pong(self: *PeerDiscovery, from: *const PeerSource, pong: Pong) void {
        assert(self.routing_len <= self.routing_info.len);
        assert(self.pending_len <= self.pending_queue.len);
        self.metrics.recv_pong += 1;

        const pending_idx = self.find_pending_index(&from.id) orelse {
            self.metrics.drop_pong += 1;
            return;
        };
        const info = &self.pending_queue[pending_idx];
        const expected_ip = info.name_record.name_record.ip;
        // Anti-amplification: pong source IP must match pending name record IP.
        if (!std.mem.eql(u8, &from.addr.ip, &expected_ip)) {
            self.metrics.drop_pong += 1;
            return;
        }
        if (info.last_ping.id != pong.ping_id) {
            self.metrics.drop_pong += 1;
            return;
        }

        const promoted_record = info.name_record;
        self.promote_peer_to_routing_info(&from.id, &promoted_record);
    }

    pub fn handle_ping_timeout(self: *PeerDiscovery, to: *const NodeId, ping_id: u32) void {
        assert(self.pending_len <= self.pending_queue.len);
        const pending_idx = self.find_pending_index(to) orelse return;
        const info = &self.pending_queue[pending_idx];
        if (info.last_ping.id != ping_id) return;

        self.metrics.ping_timeout += 1;
        info.unresponsive_pings += 1;
        assert(info.unresponsive_pings > 0);

        if (info.unresponsive_pings >= self.unresponsive_prune_threshold) {
            self.remove_peer_from_pending(to);
            return;
        }

        const record = info.name_record.name_record;
        const next_ping = Ping{
            .id = self.prng.int(u32),
            .local_name_record = self.self_record,
        };
        info.last_ping = next_ping;
        self.send_ping(to, &record, &next_ping);
    }

    pub fn send_peer_lookup_request(
        self: *PeerDiscovery,
        to: *const NodeId,
        target: *const NodeId,
        open_discovery: bool,
    ) void {
        assert(self.lookups_len <= self.outstanding_lookup_requests.len);
        const lookup_id = self.allocate_lookup_id() orelse return;
        assert(self.lookups_len < self.outstanding_lookup_requests.len);

        self.outstanding_lookup_requests[self.lookups_len] = .{
            .lookup_id = lookup_id,
            .num_retries = 0,
            .receiver = to.*,
            .open_discovery = open_discovery,
        };
        self.lookups_len += 1;

        self.schedule_lookup_timeout(to, target, lookup_id);
        self.push_action(.{
            .router_command = .{
                .target = to.*,
                .message = .{
                    .peer_lookup_request = .{
                        .lookup_id = lookup_id,
                        .target = target.*,
                        .open_discovery = open_discovery,
                    },
                },
            },
        });
        self.metrics.send_lookup_request += 1;
    }

    pub fn handle_peer_lookup_request(
        self: *PeerDiscovery,
        from: *const PeerSource,
        request: *const PeerLookupRequest,
    ) void {
        assert(self.routing_len <= self.routing_info.len);
        self.metrics.recv_lookup_request += 1;

        // DIV-021: isolate pinned/validator peers from global peer_lookup_rate_limiter.
        const lookup_limiter = if (self.is_pinned_node(&from.id))
            &self.priority_peer_lookup_rate_limiter
        else
            &self.peer_lookup_rate_limiter;
        if (!lookup_limiter.try_acquire(self.clock.monotonic_ns)) {
            self.metrics.rate_limited += 1;
            return;
        }

        var response: PeerLookupResponse = undefined;
        PeerLookupResponse.init_empty(&response, request.lookup_id, &request.target);

        if (request.target.eql(&self.self_id)) {
            response.name_records[0] = self.self_record;
            response.name_records_len = 1;
        } else if (self.find_routing_index(&request.target)) |idx| {
            response.name_records[0] = self.routing_info[idx].name_record;
            response.name_records_len = 1;
        }

        if (request.open_discovery) {
            self.metrics.recv_open_lookup_request += 1;
            self.fill_open_discovery_validators(&response, &request.target);
        } else {
            self.metrics.recv_targeted_lookup_request += 1;
        }

        assert(response.name_records_len <= msg.peers_in_response_max);
        self.push_action(.{
            .router_command = .{
                .target = from.id,
                .message = .{ .peer_lookup_response = response },
            },
        });
        self.metrics.send_lookup_response += 1;
    }

    fn fill_open_discovery_validators(
        self: *PeerDiscovery,
        response: *PeerLookupResponse,
        target: *const NodeId,
    ) void {
        assert(response.name_records_len <= msg.peers_in_response_max);
        const start_len = response.name_records_len;
        const slots_available = msg.peers_in_response_max - start_len;
        if (slots_available == 0) return;

        var seen: u32 = 0;
        var added: u8 = 0;
        var index: u32 = 0;
        while (index < self.routing_len) : (index += 1) {
            const entry = &self.routing_info[index];
            if (!self.check_validator_membership(&entry.peer_id)) continue;
            if (start_len > 0 and entry.peer_id.eql(target)) continue;

            if (added < slots_available) {
                response.name_records[start_len + added] = entry.name_record;
                added += 1;
            } else {
                const pick = self.prng.int_inclusive(u32, seen);
                if (pick < slots_available) {
                    response.name_records[start_len + @as(u8, @intCast(pick))] = entry.name_record;
                }
            }
            seen += 1;
        }
        response.name_records_len = start_len + added;
        assert(response.name_records_len <= msg.peers_in_response_max);
    }

    pub fn handle_peer_lookup_response(
        self: *PeerDiscovery,
        from: *const PeerSource,
        response: *const PeerLookupResponse,
    ) void {
        assert(self.lookups_len <= self.outstanding_lookup_requests.len);
        self.metrics.recv_lookup_response += 1;

        const lookup_idx = self.find_lookup_index(response.lookup_id) orelse {
            self.metrics.drop_lookup_response += 1;
            return;
        };
        if (!self.outstanding_lookup_requests[lookup_idx].receiver.eql(&from.id)) {
            self.metrics.drop_lookup_response += 1;
            return;
        }
        if (response.name_records_len > msg.peers_in_response_max) {
            self.metrics.drop_lookup_response += 1;
            return;
        }

        var index: u8 = 0;
        while (index < response.name_records_len) : (index += 1) {
            const record = &response.name_records[index];
            const node_id = record.recover_pubkey() catch continue;
            // DIV-021: enforce max_num_peers cap for non-pinned/non-validator peers.
            const total_peers = self.routing_len + self.pending_len;
            if (total_peers >= self.max_num_peers and !self.is_pinned_node(&node_id)) {
                continue;
            }
            self.insert_peer_to_pending(&node_id, record) catch continue;
        }

        self.remove_lookup_at(lookup_idx);
        assert(self.find_lookup_index(response.lookup_id) == null);
    }

    pub fn handle_peer_lookup_timeout(
        self: *PeerDiscovery,
        to: *const NodeId,
        target: *const NodeId,
        lookup_id: u32,
    ) void {
        assert(self.lookups_len <= self.outstanding_lookup_requests.len);
        const lookup_idx = self.find_lookup_index(lookup_id) orelse return;
        const entry = self.outstanding_lookup_requests[lookup_idx];

        self.metrics.lookup_timeout += 1;
        self.remove_lookup_at(lookup_idx);
        if (entry.num_retries >= self.unresponsive_prune_threshold) {
            return;
        }

        const new_lookup_id = self.allocate_lookup_id() orelse return;
        assert(self.lookups_len < self.outstanding_lookup_requests.len);
        self.outstanding_lookup_requests[self.lookups_len] = .{
            .lookup_id = new_lookup_id,
            .num_retries = entry.num_retries + 1,
            .receiver = to.*,
            .open_discovery = entry.open_discovery,
        };
        self.lookups_len += 1;

        self.schedule_lookup_timeout(to, target, new_lookup_id);
        self.push_action(.{
            .router_command = .{
                .target = to.*,
                .message = .{
                    .peer_lookup_request = .{
                        .lookup_id = new_lookup_id,
                        .target = target.*,
                        .open_discovery = entry.open_discovery,
                    },
                },
            },
        });
        self.metrics.send_lookup_request += 1;
        self.metrics.retry_lookup_request += 1;
    }

    pub fn send_full_node_raptorcast_request(self: *PeerDiscovery, to: *const NodeId) void {
        assert(self.participation_len <= self.participation_info.len);
        if (self.self_role != .full_node_client) return;

        const idx = self.find_participation_index(to) orelse return;
        const info = &self.participation_info[idx];
        switch (info.status) {
            .none => {
                info.status = .pending;
                info.num_retries = 0;
            },
            .pending => {
                info.num_retries += 1;
                if (info.num_retries >= self.unresponsive_prune_threshold) {
                    info.status = .none;
                    info.num_retries = 0;
                    self.look_for_upstream_validators();
                    return;
                }
            },
            .connected => return,
        }

        self.metrics.send_raptorcast_request += 1;
        self.push_action(.{
            .router_command = .{
                .target = to.*,
                .message = .full_node_raptorcast_request,
            },
        });
        self.schedule_full_node_raptorcast_timeout(to);
        assert(info.status == .pending);
    }

    pub fn handle_full_node_raptorcast_request(self: *PeerDiscovery, from: *const NodeId) void {
        assert(self.participation_len <= self.participation_info.len);
        self.metrics.recv_raptorcast_request += 1;

        if (self.self_role != .validator_publisher) return;
        if (!self.prioritized_full_nodes.contains(from)) {
            const connected_public = self.count_connected_public_full_nodes();
            if (connected_public + self.prioritized_full_nodes.len >= self.max_group_size) {
                return;
            }
        }

        const idx = self.find_participation_index(from) orelse return;
        self.participation_info[idx].status = .connected;
        assert(self.participation_info[idx].status == .connected);

        self.metrics.send_raptorcast_response += 1;
        self.push_action(.{
            .router_command = .{
                .target = from.*,
                .message = .full_node_raptorcast_response,
            },
        });
    }

    pub fn handle_full_node_raptorcast_response(self: *PeerDiscovery, from: *const NodeId) void {
        assert(self.participation_len <= self.participation_info.len);
        if (self.self_role != .full_node_client) return;

        self.metrics.recv_raptorcast_response += 1;
        const idx = self.find_participation_index(from) orelse return;
        const info = &self.participation_info[idx];
        if (info.status == .pending) {
            info.status = .connected;
            info.num_retries = 0;
            assert(info.status == .connected);
        }
    }

    pub fn update_current_round(self: *PeerDiscovery, round: u64, epoch: u64) void {
        assert(self.routing_len <= self.routing_info.len);
        if (round > self.current_round) {
            self.current_round = round;
        }
        if (epoch > self.current_epoch) {
            self.current_epoch = epoch;
            const is_full_node = self.self_role == .full_node_none or
                self.self_role == .full_node_client;
            if (is_full_node and self.check_current_epoch_validator(&self.self_id)) {
                self.self_role = if (self.enable_publisher)
                    .validator_publisher
                else
                    .validator_none;
                self.clear_connection_info();
            }
        }

        // Retain current, next, and previous epoch validator sets; drop older epochs.
        var slot_idx: u32 = 0;
        while (slot_idx < tracked_epochs_max) : (slot_idx += 1) {
            const slot = &self.epoch_validators[slot_idx];
            if (slot.active and slot.epoch +| 1 < self.current_epoch) {
                slot.active = false;
                slot.len = 0;
            }
        }
        assert(self.current_round >= round);
        assert(self.current_epoch >= epoch);
    }

    pub fn update_validator_set(
        self: *PeerDiscovery,
        epoch: u64,
        validators: []const NodeId,
    ) void {
        assert(self.routing_len <= self.routing_info.len);
        const slot = self.get_or_alloc_epoch_slot(epoch);
        slot.active = true;
        slot.epoch = epoch;
        const copy_len: u32 = @intCast(@min(validators.len, slot.validators.len));
        var idx: u32 = 0;
        while (idx < copy_len) : (idx += 1) {
            slot.validators[idx] = validators[idx];
        }
        slot.len = copy_len;
        assert(slot.len == copy_len);

        if (epoch == self.current_epoch) {
            self.update_role_for_current_epoch();
        } else if (epoch == self.current_epoch +| 1) {
            self.handle_next_epoch_role_transition(slot);
        }
    }

    fn update_role_for_current_epoch(self: *PeerDiscovery) void {
        assert(self.routing_len <= self.routing_info.len);
        const is_val = self.check_current_epoch_validator(&self.self_id);
        if (is_val) {
            self.self_role = if (self.enable_publisher) .validator_publisher else .validator_none;
        } else {
            self.self_role = if (self.enable_client) .full_node_client else .full_node_none;
        }
        assert(is_val == (self.self_role == .validator_publisher or
            self.self_role == .validator_none));
    }

    fn handle_next_epoch_role_transition(
        self: *PeerDiscovery,
        next_slot: *const EpochValidatorSlot,
    ) void {
        assert(next_slot.active);
        const is_next_validator = self.check_next_epoch_validator(&self.self_id);
        const is_full_node = self.self_role == .full_node_client or
            self.self_role == .full_node_none;
        const is_validator = self.self_role == .validator_none or
            self.self_role == .validator_publisher;

        if (is_full_node and is_next_validator) {
            var idx: u32 = 0;
            while (idx < next_slot.len) : (idx += 1) {
                const validator = &next_slot.validators[idx];
                if (self.find_routing_index(validator) != null) {
                    self.push_action(.{
                        .router_command = .{
                            .target = validator.*,
                            .message = .{
                                .ping = .{
                                    .id = self.prng.int(u32),
                                    .local_name_record = self.self_record,
                                },
                            },
                        },
                    });
                }
            }
        } else if (is_validator and !is_next_validator) {
            if (self.enable_client) {
                self.self_role = .full_node_client;
                self.clear_connection_info();
                self.look_for_upstream_validators();
            } else {
                self.self_role = .full_node_none;
                self.clear_connection_info();
            }
        }
        assert(next_slot.len <= next_slot.validators.len);
    }

    pub fn update_pinned_nodes(
        self: *PeerDiscovery,
        dedicated_full_nodes: []const NodeId,
        prioritized_full_nodes: []const NodeId,
    ) void {
        assert(self.pinned_full_nodes.items.len > 0);
        self.pinned_full_nodes.clear();
        self.prioritized_full_nodes.clear();

        var idx: u32 = 0;
        while (idx < dedicated_full_nodes.len) : (idx += 1) {
            self.pinned_full_nodes.insert(&dedicated_full_nodes[idx]);
        }
        idx = 0;
        while (idx < prioritized_full_nodes.len) : (idx += 1) {
            self.pinned_full_nodes.insert(&prioritized_full_nodes[idx]);
            self.prioritized_full_nodes.insert(&prioritized_full_nodes[idx]);
        }
        assert(self.prioritized_full_nodes.len <= self.pinned_full_nodes.len);
    }

    pub fn update_peers(self: *PeerDiscovery, records: []const MonadNameRecord) void {
        assert(self.routing_len <= self.routing_info.len);
        assert(self.pending_len <= self.pending_queue.len);

        var idx: u32 = 0;
        while (idx < records.len) : (idx += 1) {
            const record = &records[idx];
            const node_id = record.recover_pubkey() catch continue;
            self.insert_peer_to_pending(&node_id, record) catch continue;
        }
    }

    pub fn update_peer_participation(
        self: *PeerDiscovery,
        round: u64,
        peers: []const NodeId,
    ) void {
        assert(self.participation_len <= self.participation_info.len);
        var idx: u32 = 0;
        while (idx < peers.len) : (idx += 1) {
            const peer = &peers[idx];
            if (peer.eql(&self.self_id)) continue;
            self.touch_participation(peer, round);
        }
        assert(self.participation_len <= self.participation_info.len);
    }

    pub fn refresh(self: *PeerDiscovery) void {
        assert(self.routing_len <= self.routing_info.len);
        assert(self.pending_len <= self.pending_queue.len);
        self.metrics.refresh += 1;

        self.prune_non_participating_peers();
        self.prune_excessive_full_nodes();
        self.dispatch_refresh_lookups();

        if (self.self_role == .full_node_client) {
            self.look_for_upstream_validators();
        } else if (self.self_role == .validator_publisher) {
            self.metrics.num_downstream_fullnodes = self.count_connected_all();
        }

        self.metrics.num_peers = self.routing_len;
        self.metrics.num_pending_peers = self.pending_len;

        // DIV-013: emit explicit persistence action instead of inline std.fs writes.
        self.push_action(.{
            .persist_peers = .{
                .routing_peers_count = self.routing_len,
                .pending_peers_count = self.pending_len,
            },
        });
        self.reset_refresh_timer();
    }

    fn prune_non_participating_peers(self: *PeerDiscovery) void {
        assert(self.participation_len <= self.participation_info.len);
        var index: u32 = 0;
        const limit = self.participation_len;
        var steps: u32 = 0;
        while (index < self.participation_len and steps < limit) : (steps += 1) {
            const entry = &self.participation_info[index];
            const max_round = @max(self.current_round, entry.last_active);
            const inactive_rounds = max_round - entry.last_active;
            if (inactive_rounds >= self.last_participation_prune_threshold) {
                const peer_id = entry.peer_id;
                if (self.is_pinned_node(&peer_id)) {
                    entry.status = .none;
                    index += 1;
                } else {
                    self.remove_participation_at(index);
                    self.remove_routing_peer(&peer_id);
                }
            } else {
                index += 1;
            }
        }
        assert(steps <= limit);
    }

    fn prune_excessive_full_nodes(self: *PeerDiscovery) void {
        assert(self.routing_len <= self.routing_info.len);
        if (self.routing_len <= self.max_num_peers) return;

        const num_to_prune = self.routing_len - self.max_num_peers;
        var pruned: u32 = 0;
        while (pruned < num_to_prune) : (pruned += 1) {
            const eligible = self.count_prunable_routing_peers();
            if (eligible == 0) break;

            const pick = self.prng.int_inclusive(u32, eligible - 1);
            const victim = self.nth_prunable_routing_peer(pick);
            assert(!self.is_pinned_node(&victim));
            self.remove_participation_peer(&victim);
            self.remove_routing_peer(&victim);
        }
        assert(pruned <= num_to_prune);
    }

    fn dispatch_refresh_lookups(self: *PeerDiscovery) void {
        assert(self.routing_len <= self.routing_info.len);
        const missing = self.select_missing_validators();
        const chosen = self.select_peers_to_lookup_from();
        const pair_count = @min(missing.len, chosen.len);

        if (self.routing_len < self.min_num_peers) {
            var idx: u32 = 0;
            while (idx < pair_count) : (idx += 1) {
                self.send_peer_lookup_request(&chosen.items[idx], &missing.items[idx], true);
            }
        } else if (missing.len > 0) {
            var idx: u32 = 0;
            while (idx < pair_count) : (idx += 1) {
                self.send_peer_lookup_request(&chosen.items[idx], &missing.items[idx], false);
            }
        }

        const is_full_node = self.self_role == .full_node_none or
            self.self_role == .full_node_client;
        if (is_full_node and chosen.len > 0) {
            if (self.select_random_current_validator()) |validator| {
                self.send_peer_lookup_request(&chosen.items[chosen.len - 1], &validator, true);
            }
        }
        assert(pair_count <= num_lookup_peers);
    }

    fn look_for_upstream_validators(self: *PeerDiscovery) void {
        assert(self.participation_len <= self.participation_info.len);
        var idx: u32 = 0;
        while (idx < self.participation_len) : (idx += 1) {
            const info = &self.participation_info[idx];
            if (info.status == .connected) {
                const max_round = @max(self.current_round, info.last_active);
                if (max_round - info.last_active >= self.last_participation_prune_threshold) {
                    info.status = .none;
                }
            }
        }

        const active_count = self.count_non_none_participation();
        self.metrics.num_upstream_validators = active_count;
        if (active_count >= num_upstream_validators) return;

        const slots_to_fill = num_upstream_validators - active_count;
        const selected = self.select_available_upstream_validators(slots_to_fill);
        var sel_idx: u32 = 0;
        while (sel_idx < selected.len) : (sel_idx += 1) {
            const validator = &selected.items[sel_idx];
            self.push_action(.{
                .router_command = .{
                    .target = validator.*,
                    .message = .{
                        .ping = .{
                            .id = self.prng.int(u32),
                            .local_name_record = self.self_record,
                        },
                    },
                },
            });
            self.send_full_node_raptorcast_request(validator);
        }
        assert(selected.len <= slots_to_fill);
    }

    fn insert_peer_to_pending(
        self: *PeerDiscovery,
        peer_id: *const NodeId,
        name_record: *const MonadNameRecord,
    ) IpCheckError!void {
        assert(self.routing_len <= self.routing_info.len);
        assert(self.pending_len <= self.pending_queue.len);
        if (peer_id.eql(&self.self_id)) return;

        try ipv4.validate_socket_ipv4_address(
            name_record.name_record.authenticated_udp_socket(),
            self.self_record.name_record.authenticated_udp_socket(),
        );
        if (!self.check_record_sockets_available(peer_id, name_record)) {
            return;
        }
        if (self.find_routing_index(peer_id)) |idx| {
            if (name_record.order_version(&self.routing_info[idx].name_record) != .gt) {
                return;
            }
        }
        const existing_pending = self.find_pending_index(peer_id);
        if (existing_pending) |idx| {
            if (name_record.order_version(&self.pending_queue[idx].name_record) != .gt) {
                return;
            }
        } else if (self.pending_len >= self.pending_queue.len) {
            return;
        }

        const ping_msg = Ping{
            .id = self.prng.int(u32),
            .local_name_record = self.self_record,
        };
        const conn = ConnectionInfo{
            .peer_id = peer_id.*,
            .last_ping = ping_msg,
            .unresponsive_pings = 0,
            .name_record = name_record.*,
        };
        if (existing_pending) |idx| {
            self.pending_queue[idx] = conn;
        } else {
            self.pending_queue[self.pending_len] = conn;
            self.pending_len += 1;
        }
        self.metrics.num_pending_peers = self.pending_len;
        self.send_ping(peer_id, &name_record.name_record, &ping_msg);
    }

    fn remove_peer_from_pending(self: *PeerDiscovery, peer_id: *const NodeId) void {
        assert(self.pending_len <= self.pending_queue.len);
        if (self.find_pending_index(peer_id)) |idx| {
            self.pending_len -= 1;
            if (idx < self.pending_len) {
                self.pending_queue[idx] = self.pending_queue[self.pending_len];
            }
        }
        self.push_action(.{
            .cancel_timer = .{
                .node_id = peer_id.*,
                .timer_kind = .ping_timeout,
            },
        });
        self.metrics.num_pending_peers = self.pending_len;
        assert(self.find_pending_index(peer_id) == null);
    }

    fn promote_peer_to_routing_info(
        self: *PeerDiscovery,
        peer_id: *const NodeId,
        name_record: *const MonadNameRecord,
    ) void {
        assert(self.routing_len <= self.routing_info.len);
        var had_old = false;
        var old_record: MonadNameRecord = undefined;

        if (self.find_routing_index(peer_id)) |idx| {
            had_old = true;
            old_record = self.routing_info[idx].name_record;
            self.routing_info[idx].name_record = name_record.*;
        } else {
            if (self.routing_len >= self.routing_info.len) {
                self.remove_peer_from_pending(peer_id);
                return;
            }
            self.routing_info[self.routing_len] = .{
                .peer_id = peer_id.*,
                .name_record = name_record.*,
            };
            self.routing_len += 1;
        }

        self.touch_participation(peer_id, self.current_round);
        self.remove_peer_from_pending(peer_id);
        self.metrics.num_peers = self.routing_len;

        if (had_old) {
            self.remove_record_sockets(peer_id, &old_record);
        }
        self.insert_record_sockets(peer_id, name_record);

        if (self.self_role == .full_node_client) {
            self.look_for_upstream_validators();
        }
        assert(self.find_routing_index(peer_id) != null);
    }

    fn check_record_sockets_available(
        self: *PeerDiscovery,
        peer_id: *const NodeId,
        record: *const MonadNameRecord,
    ) bool {
        assert(self.socket_to_id_len <= self.socket_to_id.len);
        const sockets = record.all_udp_sockets();
        var idx: u8 = 0;
        while (idx < sockets.len) : (idx += 1) {
            if (!self.check_socket_availability(peer_id, sockets.items[idx])) {
                return false;
            }
        }
        assert(idx == sockets.len);
        return true;
    }

    /// Checks socket ownership across BOTH active (`socket_to_id`) and `pending_queue` peers.
    fn check_socket_availability(
        self: *PeerDiscovery,
        from: *const NodeId,
        socket: SocketAddrV4,
    ) bool {
        assert(self.socket_to_id_len <= self.socket_to_id.len);
        assert(self.pending_len <= self.pending_queue.len);

        var idx: u32 = 0;
        while (idx < self.socket_to_id_len) : (idx += 1) {
            const entry = &self.socket_to_id[idx];
            if (entry.socket.eql(socket) and !entry.peer_id.eql(from)) {
                self.metrics.socket_collisions += 1;
                return false;
            }
        }

        idx = 0;
        while (idx < self.pending_len) : (idx += 1) {
            const pending = &self.pending_queue[idx];
            if (pending.peer_id.eql(from)) continue;
            const pending_sockets = pending.name_record.all_udp_sockets();
            var sock_idx: u8 = 0;
            while (sock_idx < pending_sockets.len) : (sock_idx += 1) {
                if (pending_sockets.items[sock_idx].eql(socket)) {
                    self.metrics.socket_collisions += 1;
                    return false;
                }
            }
        }
        return true;
    }

    fn insert_record_sockets(
        self: *PeerDiscovery,
        peer_id: *const NodeId,
        record: *const MonadNameRecord,
    ) void {
        assert(self.socket_to_id_len <= self.socket_to_id.len);
        const sockets = record.all_udp_sockets();
        var idx: u8 = 0;
        while (idx < sockets.len) : (idx += 1) {
            const sock = sockets.items[idx];
            if (self.find_socket_index(sock)) |existing| {
                self.socket_to_id[existing].peer_id = peer_id.*;
            } else {
                assert(self.socket_to_id_len < self.socket_to_id.len);
                self.socket_to_id[self.socket_to_id_len] = .{
                    .socket = sock,
                    .peer_id = peer_id.*,
                };
                self.socket_to_id_len += 1;
            }
        }
        assert(self.socket_to_id_len <= self.socket_to_id.len);
    }

    fn remove_record_sockets(
        self: *PeerDiscovery,
        peer_id: *const NodeId,
        record: *const MonadNameRecord,
    ) void {
        assert(self.socket_to_id_len <= self.socket_to_id.len);
        const sockets = record.all_udp_sockets();
        var idx: u8 = 0;
        while (idx < sockets.len) : (idx += 1) {
            if (self.find_socket_index(sockets.items[idx])) |found| {
                // DIV-021: verify socket owner before deletion to prevent clobbering another peer.
                if (!self.socket_to_id[found].peer_id.eql(peer_id)) continue;
                self.socket_to_id_len -= 1;
                if (found < self.socket_to_id_len) {
                    self.socket_to_id[found] = self.socket_to_id[self.socket_to_id_len];
                }
            }
        }
        assert(self.socket_to_id_len <= self.socket_to_id.len);
    }

    fn remove_routing_peer(self: *PeerDiscovery, peer_id: *const NodeId) void {
        assert(self.routing_len <= self.routing_info.len);
        const idx = self.find_routing_index(peer_id) orelse return;
        const old_record = self.routing_info[idx].name_record;
        self.routing_len -= 1;
        if (idx < self.routing_len) {
            self.routing_info[idx] = self.routing_info[self.routing_len];
        }
        self.remove_record_sockets(peer_id, &old_record);
        assert(self.find_routing_index(peer_id) == null);
    }

    fn remove_participation_at(self: *PeerDiscovery, index: u32) void {
        assert(index < self.participation_len);
        self.participation_len -= 1;
        if (index < self.participation_len) {
            self.participation_info[index] = self.participation_info[self.participation_len];
        }
        assert(self.participation_len <= self.participation_info.len);
    }

    fn remove_participation_peer(self: *PeerDiscovery, peer_id: *const NodeId) void {
        assert(self.participation_len <= self.participation_info.len);
        if (self.find_participation_index(peer_id)) |idx| {
            self.remove_participation_at(idx);
        }
        assert(self.find_participation_index(peer_id) == null);
    }

    fn touch_participation(self: *PeerDiscovery, peer_id: *const NodeId, round: u64) void {
        assert(self.participation_len <= self.participation_info.len);
        if (self.find_participation_index(peer_id)) |idx| {
            if (self.participation_info[idx].last_active < round) {
                self.participation_info[idx].last_active = round;
            }
            return;
        }
        if (self.participation_len < self.participation_info.len) {
            self.participation_info[self.participation_len] = .{
                .peer_id = peer_id.*,
                .status = .none,
                .num_retries = 0,
                .last_active = round,
            };
            self.participation_len += 1;
        }
        assert(self.participation_len <= self.participation_info.len);
    }

    fn clear_connection_info(self: *PeerDiscovery) void {
        assert(self.participation_len <= self.participation_info.len);
        var idx: u32 = 0;
        while (idx < self.participation_len) : (idx += 1) {
            self.participation_info[idx].status = .none;
        }
        assert(idx == self.participation_len);
    }

    fn check_epoch_validator(self: *const PeerDiscovery, epoch: u64, peer_id: *const NodeId) bool {
        assert(self.routing_len <= self.routing_info.len);
        var slot_idx: u32 = 0;
        while (slot_idx < tracked_epochs_max) : (slot_idx += 1) {
            const slot = &self.epoch_validators[slot_idx];
            if (!slot.active or slot.epoch != epoch) continue;
            var idx: u32 = 0;
            while (idx < slot.len) : (idx += 1) {
                if (slot.validators[idx].eql(peer_id)) return true;
            }
            return false;
        }
        assert(slot_idx == tracked_epochs_max);
        return false;
    }

    pub fn check_current_epoch_validator(self: *const PeerDiscovery, peer_id: *const NodeId) bool {
        assert(self.routing_len <= self.routing_info.len);
        const result = self.check_epoch_validator(self.current_epoch, peer_id);
        assert(!result or self.check_epoch_validator(self.current_epoch, peer_id));
        return result;
    }

    pub fn check_next_epoch_validator(self: *const PeerDiscovery, peer_id: *const NodeId) bool {
        assert(self.routing_len <= self.routing_info.len);
        const next_epoch = self.current_epoch +| 1;
        const result = self.check_epoch_validator(next_epoch, peer_id);
        assert(!result or self.check_epoch_validator(next_epoch, peer_id));
        return result;
    }

    pub fn check_validator_membership(self: *const PeerDiscovery, peer_id: *const NodeId) bool {
        assert(self.routing_len <= self.routing_info.len);
        const current = self.check_current_epoch_validator(peer_id);
        const next = self.check_next_epoch_validator(peer_id);
        assert((current or next) == (current or next));
        return current or next;
    }

    pub fn is_pinned_node(self: *const PeerDiscovery, peer_id: *const NodeId) bool {
        assert(self.pinned_full_nodes.len <= self.pinned_full_nodes.items.len);
        const is_val = self.check_validator_membership(peer_id);
        const is_pin = self.pinned_full_nodes.contains(peer_id);
        assert((is_val or is_pin) == (is_val or is_pin));
        return is_val or is_pin;
    }

    fn get_or_alloc_epoch_slot(self: *PeerDiscovery, epoch: u64) *EpochValidatorSlot {
        var free_slot: ?u32 = null;
        var oldest_slot: u32 = 0;
        var slot_idx: u32 = 0;
        while (slot_idx < tracked_epochs_max) : (slot_idx += 1) {
            const slot = &self.epoch_validators[slot_idx];
            if (slot.active and slot.epoch == epoch) {
                return slot;
            }
            if (!slot.active and free_slot == null) {
                free_slot = slot_idx;
            }
            if (slot.active and slot.epoch < self.epoch_validators[oldest_slot].epoch) {
                oldest_slot = slot_idx;
            }
        }
        const chosen = free_slot orelse oldest_slot;
        assert(chosen < tracked_epochs_max);
        assert(self.epoch_validators[chosen].validators.len > 0);
        return &self.epoch_validators[chosen];
    }

    fn select_missing_validators(self: *PeerDiscovery) PeerSelection {
        var selection = PeerSelection.init_empty();
        var seen: u32 = 0;
        const epochs = [2]u64{ self.current_epoch, self.current_epoch +| 1 };

        var ep_idx: u32 = 0;
        while (ep_idx < 2) : (ep_idx += 1) {
            var slot_idx: u32 = 0;
            while (slot_idx < tracked_epochs_max) : (slot_idx += 1) {
                const slot = &self.epoch_validators[slot_idx];
                if (!slot.active or slot.epoch != epochs[ep_idx]) continue;
                self.sample_missing_from_slot(slot, ep_idx == 1, &selection, &seen);
            }
        }
        assert(selection.len <= num_lookup_peers);
        assert(seen >= selection.len);
        return selection;
    }

    fn sample_missing_from_slot(
        self: *PeerDiscovery,
        slot: *const EpochValidatorSlot,
        skip_current: bool,
        selection: *PeerSelection,
        seen: *u32,
    ) void {
        assert(slot.len <= slot.validators.len);
        var idx: u32 = 0;
        while (idx < slot.len) : (idx += 1) {
            const val = &slot.validators[idx];
            if (val.eql(&self.self_id)) continue;
            if (self.find_routing_index(val) != null) continue;
            if (skip_current and self.check_current_epoch_validator(val)) continue;
            if (selection.len < num_lookup_peers) {
                selection.items[selection.len] = val.*;
                selection.len += 1;
            } else {
                const pick = self.prng.int_inclusive(u32, seen.*);
                if (pick < num_lookup_peers) selection.items[pick] = val.*;
            }
            seen.* += 1;
        }
        assert(selection.len <= num_lookup_peers);
    }

    fn select_peers_to_lookup_from(self: *PeerDiscovery) PeerSelection {
        var selection = PeerSelection.init_empty();
        switch (self.self_role) {
            .validator_none, .validator_publisher => {
                self.sample_routing_peers(&selection, num_lookup_peers);
            },
            .full_node_client => {
                self.sample_connected_peers(&selection, num_lookup_peers);
                if (selection.len < num_lookup_peers) {
                    self.sample_routing_peers(&selection, num_lookup_peers);
                }
            },
            .full_node_none => {
                self.sample_node_set(&self.initial_bootstrap_peers, &selection, num_lookup_peers);
            },
        }
        assert(selection.len <= num_lookup_peers);
        assert(self.routing_len <= self.routing_info.len);
        return selection;
    }

    fn sample_routing_peers(
        self: *PeerDiscovery,
        selection: *PeerSelection,
        target_len: u32,
    ) void {
        assert(target_len <= num_lookup_peers);
        const start_len = selection.len;
        var seen: u32 = 0;
        var idx: u32 = 0;
        while (idx < self.routing_len) : (idx += 1) {
            const peer = &self.routing_info[idx].peer_id;
            if (selection.contains(peer)) continue;
            if (selection.len < target_len) {
                selection.items[selection.len] = peer.*;
                selection.len += 1;
            } else if (target_len > start_len) {
                const span = target_len - start_len;
                const pick = self.prng.int_inclusive(u32, seen);
                if (pick < span) selection.items[start_len + pick] = peer.*;
            }
            seen += 1;
        }
        assert(selection.len <= target_len);
    }

    fn sample_connected_peers(
        self: *PeerDiscovery,
        selection: *PeerSelection,
        target_len: u32,
    ) void {
        assert(target_len <= num_lookup_peers);
        var seen: u32 = 0;
        var idx: u32 = 0;
        while (idx < self.participation_len) : (idx += 1) {
            const entry = &self.participation_info[idx];
            if (entry.status != .connected) continue;
            if (selection.len < target_len) {
                selection.items[selection.len] = entry.peer_id;
                selection.len += 1;
            } else {
                const pick = self.prng.int_inclusive(u32, seen);
                if (pick < target_len) selection.items[pick] = entry.peer_id;
            }
            seen += 1;
        }
        assert(selection.len <= target_len);
    }

    fn sample_node_set(
        self: *PeerDiscovery,
        set: *const NodeIdSet,
        selection: *PeerSelection,
        target_len: u32,
    ) void {
        assert(target_len <= num_lookup_peers);
        var seen: u32 = 0;
        var idx: u32 = 0;
        while (idx < set.len) : (idx += 1) {
            if (selection.len < target_len) {
                selection.items[selection.len] = set.items[idx];
                selection.len += 1;
            } else {
                const pick = self.prng.int_inclusive(u32, seen);
                if (pick < target_len) selection.items[pick] = set.items[idx];
            }
            seen += 1;
        }
        assert(selection.len <= target_len);
    }

    fn select_available_upstream_validators(
        self: *PeerDiscovery,
        slots_to_fill: u32,
    ) PeerSelection {
        assert(slots_to_fill <= num_upstream_validators);
        var selection = PeerSelection.init_empty();
        var seen: u32 = 0;
        var idx: u32 = 0;
        while (idx < self.routing_len) : (idx += 1) {
            const peer = &self.routing_info[idx].peer_id;
            if (peer.eql(&self.self_id)) continue;
            if (!self.check_current_epoch_validator(peer)) continue;
            if (self.is_participation_active(peer)) continue;

            if (selection.len < slots_to_fill) {
                selection.items[selection.len] = peer.*;
                selection.len += 1;
            } else {
                const pick = self.prng.int_inclusive(u32, seen);
                if (pick < slots_to_fill) selection.items[pick] = peer.*;
            }
            seen += 1;
        }
        assert(selection.len <= slots_to_fill);
        return selection;
    }

    fn select_random_current_validator(self: *PeerDiscovery) ?NodeId {
        assert(self.routing_len <= self.routing_info.len);
        var slot_idx: u32 = 0;
        while (slot_idx < tracked_epochs_max) : (slot_idx += 1) {
            const slot = &self.epoch_validators[slot_idx];
            if (!slot.active or slot.epoch != self.current_epoch) continue;
            if (slot.len == 0) return null;
            const pick = self.prng.int_inclusive(u32, slot.len - 1);
            assert(pick < slot.len);
            return slot.validators[pick];
        }
        return null;
    }

    fn is_participation_active(self: *const PeerDiscovery, peer_id: *const NodeId) bool {
        assert(self.participation_len <= self.participation_info.len);
        const idx = self.find_participation_index(peer_id) orelse return false;
        assert(idx < self.participation_len);
        return self.participation_info[idx].status != .none;
    }

    fn count_non_none_participation(self: *const PeerDiscovery) u32 {
        assert(self.participation_len <= self.participation_info.len);
        var count: u32 = 0;
        var idx: u32 = 0;
        while (idx < self.participation_len) : (idx += 1) {
            if (self.participation_info[idx].status != .none) count += 1;
        }
        assert(count <= self.participation_len);
        return count;
    }

    fn count_connected_all(self: *const PeerDiscovery) u32 {
        assert(self.participation_len <= self.participation_info.len);
        var count: u32 = 0;
        var idx: u32 = 0;
        while (idx < self.participation_len) : (idx += 1) {
            if (self.participation_info[idx].status == .connected) count += 1;
        }
        assert(count <= self.participation_len);
        return count;
    }

    fn count_connected_public_full_nodes(self: *const PeerDiscovery) u32 {
        assert(self.participation_len <= self.participation_info.len);
        var count: u32 = 0;
        var idx: u32 = 0;
        while (idx < self.participation_len) : (idx += 1) {
            const entry = &self.participation_info[idx];
            if (entry.status == .connected and
                !self.prioritized_full_nodes.contains(&entry.peer_id))
            {
                count += 1;
            }
        }
        assert(count <= self.participation_len);
        return count;
    }

    fn count_prunable_routing_peers(self: *const PeerDiscovery) u32 {
        assert(self.routing_len <= self.routing_info.len);
        var count: u32 = 0;
        var idx: u32 = 0;
        while (idx < self.routing_len) : (idx += 1) {
            if (!self.is_pinned_node(&self.routing_info[idx].peer_id)) count += 1;
        }
        assert(count <= self.routing_len);
        return count;
    }

    fn nth_prunable_routing_peer(self: *const PeerDiscovery, target_nth: u32) NodeId {
        assert(self.routing_len <= self.routing_info.len);
        var seen: u32 = 0;
        var idx: u32 = 0;
        while (idx < self.routing_len) : (idx += 1) {
            const peer = &self.routing_info[idx].peer_id;
            if (self.is_pinned_node(peer)) continue;
            if (seen == target_nth) {
                assert(!self.is_pinned_node(peer));
                return peer.*;
            }
            seen += 1;
        }
        unreachable;
    }

    /// Bounded allocation of a unique lookup ID (zero unbounded loops).
    fn allocate_lookup_id(self: *PeerDiscovery) ?u32 {
        assert(self.lookups_len <= self.outstanding_lookup_requests.len);
        if (self.lookups_len >= self.outstanding_lookup_requests.len) {
            return null;
        }
        var attempt: u32 = 0;
        while (attempt < lookup_id_attempts_max) : (attempt += 1) {
            const candidate = self.prng.int(u32);
            if (self.find_lookup_index(candidate) == null) {
                assert(self.find_lookup_index(candidate) == null);
                return candidate;
            }
        }
        return null;
    }

    fn remove_lookup_at(self: *PeerDiscovery, index: u32) void {
        assert(index < self.lookups_len);
        self.lookups_len -= 1;
        if (index < self.lookups_len) {
            self.outstanding_lookup_requests[index] =
                self.outstanding_lookup_requests[self.lookups_len];
        }
        assert(self.lookups_len <= self.outstanding_lookup_requests.len);
    }

    fn find_routing_index(self: *const PeerDiscovery, id: *const NodeId) ?u32 {
        assert(self.routing_len <= self.routing_info.len);
        var idx: u32 = 0;
        while (idx < self.routing_len) : (idx += 1) {
            if (self.routing_info[idx].peer_id.eql(id)) return idx;
        }
        assert(idx == self.routing_len);
        return null;
    }

    fn find_pending_index(self: *const PeerDiscovery, id: *const NodeId) ?u32 {
        assert(self.pending_len <= self.pending_queue.len);
        var idx: u32 = 0;
        while (idx < self.pending_len) : (idx += 1) {
            if (self.pending_queue[idx].peer_id.eql(id)) return idx;
        }
        assert(idx == self.pending_len);
        return null;
    }

    fn find_participation_index(self: *const PeerDiscovery, id: *const NodeId) ?u32 {
        assert(self.participation_len <= self.participation_info.len);
        var idx: u32 = 0;
        while (idx < self.participation_len) : (idx += 1) {
            if (self.participation_info[idx].peer_id.eql(id)) return idx;
        }
        assert(idx == self.participation_len);
        return null;
    }

    fn find_socket_index(self: *const PeerDiscovery, socket: SocketAddrV4) ?u32 {
        assert(self.socket_to_id_len <= self.socket_to_id.len);
        var idx: u32 = 0;
        while (idx < self.socket_to_id_len) : (idx += 1) {
            if (self.socket_to_id[idx].socket.eql(socket)) return idx;
        }
        assert(idx == self.socket_to_id_len);
        return null;
    }

    fn find_lookup_index(self: *const PeerDiscovery, lookup_id: u32) ?u32 {
        assert(self.lookups_len <= self.outstanding_lookup_requests.len);
        var idx: u32 = 0;
        while (idx < self.lookups_len) : (idx += 1) {
            if (self.outstanding_lookup_requests[idx].lookup_id == lookup_id) return idx;
        }
        assert(idx == self.lookups_len);
        return null;
    }

    fn push_action(self: *PeerDiscovery, action: Action) void {
        assert(self.actions_len <= self.actions.len);
        if (self.actions_len >= self.actions.len) {
            self.metrics.actions_dropped += 1;
            return;
        }
        self.actions[self.actions_len] = action;
        self.actions_len += 1;
        assert(self.actions_len <= self.actions.len);
    }

    fn schedule_ping_timeout(self: *PeerDiscovery, peer: *const NodeId, ping_id: u32) void {
        assert(self.actions_len <= self.actions.len);
        assert(self.request_timeout_ms > 0);
        self.push_action(.{
            .schedule_timer = .{
                .node_id = peer.*,
                .timer_kind = .ping_timeout,
                .duration_ms = self.request_timeout_ms,
                .on_timeout = .{
                    .ping_timeout = .{
                        .to = peer.*,
                        .ping_id = ping_id,
                    },
                },
            },
        });
    }

    fn schedule_lookup_timeout(
        self: *PeerDiscovery,
        to: *const NodeId,
        target: *const NodeId,
        lookup_id: u32,
    ) void {
        assert(self.actions_len <= self.actions.len);
        assert(self.request_timeout_ms > 0);
        self.push_action(.{
            .schedule_timer = .{
                .node_id = to.*,
                .timer_kind = .{ .retry_peer_lookup = lookup_id },
                .duration_ms = self.request_timeout_ms,
                .on_timeout = .{
                    .peer_lookup_timeout = .{
                        .to = to.*,
                        .target = target.*,
                        .lookup_id = lookup_id,
                    },
                },
            },
        });
    }

    fn schedule_full_node_raptorcast_timeout(self: *PeerDiscovery, to: *const NodeId) void {
        assert(self.actions_len <= self.actions.len);
        assert(self.request_timeout_ms > 0);
        self.push_action(.{
            .cancel_timer = .{
                .node_id = to.*,
                .timer_kind = .full_node_raptorcast_request,
            },
        });
        self.push_action(.{
            .schedule_timer = .{
                .node_id = to.*,
                .timer_kind = .full_node_raptorcast_request,
                .duration_ms = self.request_timeout_ms,
                .on_timeout = .{
                    .send_full_node_raptorcast_request = .{ .to = to.* },
                },
            },
        });
    }

    fn reset_refresh_timer(self: *PeerDiscovery) void {
        assert(self.actions_len <= self.actions.len);
        assert(self.refresh_period_ms > 0);
        self.push_action(.{
            .cancel_timer = .{
                .node_id = self.self_id,
                .timer_kind = .refresh,
            },
        });
        self.push_action(.{
            .schedule_timer = .{
                .node_id = self.self_id,
                .timer_kind = .refresh,
                .duration_ms = self.refresh_period_ms,
                .on_timeout = .refresh,
            },
        });
    }
};

comptime {
    comptime_assert(num_lookup_peers == 3);
    comptime_assert(num_upstream_validators == 3);
    comptime_assert(tracked_epochs_max >= 3);
    comptime_assert(lookup_id_attempts_max >= 16);
}

fn test_signed_record(
    kp: *const crypto.KeyPair,
    last_octet: u8,
    base_port: u16,
) !MonadNameRecord {
    assert(base_port > 0);
    assert(last_octet > 0);
    const rec = try NameRecord.init(.{
        .ip = .{ 45, 22, 13, last_octet },
        .tcp_port = base_port,
        .udp_port = base_port,
        .authenticated_udp_port = base_port + 1,
        .direct_udp_port = null,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = 1,
        .revision = 0,
    });
    return MonadNameRecord.sign(&rec, kp);
}

fn test_init_pd(
    pd: *PeerDiscovery,
    static_alloc: *stdx.StaticAllocator,
    backing: []u8,
    self_kp: *const crypto.KeyPair,
    clock: *const stdx.Clock,
    max_num_peers: u32,
) !void {
    assert(backing.len >= 256 * 1024);
    assert(max_num_peers >= 2);
    static_alloc.init(backing);
    const self_rec = try test_signed_record(self_kp, 1, 8000);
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
        .ping_rate_limit_per_sec = 2,
        .peer_lookup_rate_limit_per_sec = 2,
        .peers_capacity = 16,
        .pending_capacity = 16,
        .lookups_capacity = 16,
        .validators_per_epoch_capacity = 16,
        .actions_capacity = 64,
        .clock = clock,
        .prng_seed = 0xD15C,
    };
    try pd.init(static_alloc.allocator(), &options);
    static_alloc.seal();
    assert(static_alloc.is_sealed());
}

test "DIV-021 non-validator flood saturates global limiters without starving active validator" {
    var prng = stdx.Prng.from_seed(515);
    const self_kp = crypto.KeyPair.generate(&prng);
    const attacker_kp = crypto.KeyPair.generate(&prng);
    const bystander_kp = crypto.KeyPair.generate(&prng);
    const val_kp = crypto.KeyPair.generate(&prng);

    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var backing: [256 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    var pd: PeerDiscovery = undefined;
    try test_init_pd(&pd, &static_alloc, &backing, &self_kp, &clock, 8);
    pd.update_validator_set(1, &.{ self_kp.public_key, val_kp.public_key });

    const attacker_rec = try test_signed_record(&attacker_kp, 10, 9000);
    const bystander_rec = try test_signed_record(&bystander_kp, 11, 9010);
    const val_rec = try test_signed_record(&val_kp, 12, 9020);
    const attacker_src = PeerSource{
        .id = attacker_kp.public_key,
        .addr = attacker_rec.name_record.authenticated_udp_socket(),
    };
    const bystander_src = PeerSource{
        .id = bystander_kp.public_key,
        .addr = bystander_rec.name_record.authenticated_udp_socket(),
    };
    const val_src = PeerSource{
        .id = val_kp.public_key,
        .addr = val_rec.name_record.authenticated_udp_socket(),
    };

    pd.handle_ping(&attacker_src, &.{ .id = 1, .local_name_record = attacker_rec });
    pd.handle_ping(&attacker_src, &.{ .id = 2, .local_name_record = attacker_rec });
    pd.clear_actions();
    pd.handle_ping(&bystander_src, &.{ .id = 3, .local_name_record = bystander_rec });
    try std.testing.expectEqual(@as(usize, 0), pd.pending_actions().len);
    try std.testing.expectEqual(@as(u64, 1), pd.metrics.rate_limited);

    pd.handle_ping(&val_src, &.{ .id = 4, .local_name_record = val_rec });
    try std.testing.expect(pd.pending_actions().len > 0);
    try std.testing.expect(pd.get_pending_udp_addr_by_id(&val_kp.public_key) != null);
    pd.clear_actions();

    const req = PeerLookupRequest{
        .lookup_id = 77,
        .target = self_kp.public_key,
        .open_discovery = false,
    };
    pd.handle_peer_lookup_request(&attacker_src, &req);
    pd.handle_peer_lookup_request(&attacker_src, &req);
    pd.clear_actions();
    pd.handle_peer_lookup_request(&bystander_src, &req);
    try std.testing.expectEqual(@as(usize, 0), pd.pending_actions().len);
    try std.testing.expectEqual(@as(u64, 2), pd.metrics.rate_limited);

    pd.handle_peer_lookup_request(&val_src, &req);
    try std.testing.expectEqual(@as(usize, 1), pd.pending_actions().len);
    try std.testing.expectEqual(@as(u64, 3), pd.metrics.send_lookup_response);
}

test "DIV-021 handle_peer_lookup_response enforces max_num_peers for non-pinned peers" {
    var prng = stdx.Prng.from_seed(616);
    const self_kp = crypto.KeyPair.generate(&prng);
    const peer1_kp = crypto.KeyPair.generate(&prng);
    const peer2_kp = crypto.KeyPair.generate(&prng);
    const extra_fn_kp = crypto.KeyPair.generate(&prng);
    const val_kp = crypto.KeyPair.generate(&prng);

    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var backing: [256 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    var pd: PeerDiscovery = undefined;
    try test_init_pd(&pd, &static_alloc, &backing, &self_kp, &clock, 2);
    pd.update_validator_set(1, &.{ self_kp.public_key, val_kp.public_key });

    const rec1 = try test_signed_record(&peer1_kp, 20, 9100);
    const rec2 = try test_signed_record(&peer2_kp, 21, 9110);
    pd.update_peers(&.{ rec1, rec2 });
    try std.testing.expectEqual(@as(u32, 2), pd.routing_len + pd.pending_len);

    pd.send_peer_lookup_request(&peer1_kp.public_key, &val_kp.public_key, true);
    const lookup_id = pd.outstanding_lookup_requests[0].lookup_id;
    const extra_fn_rec = try test_signed_record(&extra_fn_kp, 22, 9120);
    const val_rec = try test_signed_record(&val_kp, 23, 9130);

    var resp: PeerLookupResponse = undefined;
    PeerLookupResponse.init_empty(&resp, lookup_id, &val_kp.public_key);
    resp.name_records[0] = extra_fn_rec;
    resp.name_records[1] = val_rec;
    resp.name_records_len = 2;

    pd.handle_peer_lookup_response(
        &.{ .id = peer1_kp.public_key, .addr = rec1.name_record.authenticated_udp_socket() },
        &resp,
    );

    try std.testing.expect(pd.get_pending_udp_addr_by_id(&extra_fn_kp.public_key) == null);
    try std.testing.expect(pd.get_pending_udp_addr_by_id(&val_kp.public_key) != null);
}
