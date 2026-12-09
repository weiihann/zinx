const std = @import("std");
const stdx = @import("stdx");
const crypto = @import("crypto");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

const messages = @import("messages.zig");
const protocol = @import("protocol.zig");
const replay_filter = @import("replay_filter.zig");
const tables = @import("tables.zig");
const tai64 = @import("tai64.zig");

const PublicKey = crypto.PublicKey;
const KeyPair = crypto.KeyPair;
const Tai64N = tai64.Tai64N;
const IpAddr = messages.IpAddr;
const SocketAddr = messages.SocketAddr;
const HandshakeInitiation = messages.HandshakeInitiation;
const HandshakeResponse = messages.HandshakeResponse;
const CookieReply = messages.CookieReply;
const DataPacketHeader = messages.DataPacketHeader;
const ReplayFilter = replay_filter.ReplayFilter;
const OutboundPacket = tables.OutboundPacket;
const OutboundQueue = tables.OutboundQueue;
const PeerTimestampTable = tables.PeerTimestampTable;
const PeerCookieTable = tables.PeerCookieTable;
const IpHistoryTable = tables.IpHistoryTable;

pub const retry_always: u64 = std.math.maxInt(u64);
pub const ns_per_ms: u64 = 1_000_000;
pub const ns_per_sec: u64 = 1_000_000_000;
pub const priority_peers_max: u16 = 256;

comptime {
    comptime_assert(ns_per_ms == stdx.Clock.ns_per_ms);
    comptime_assert(ns_per_sec == 1_000 * ns_per_ms);
    comptime_assert(priority_peers_max > 0);
}

pub const Config = struct {
    initiation_timeout_ns: u64,
    session_timeout_ns: u64,
    session_timeout_jitter_ns: u64,
    keepalive_interval_ns: u64,
    keepalive_jitter_ns: u64,
    rekey_interval_ns: u64,
    rekey_jitter_ns: u64,
    max_session_duration_ns: u64,
    gc_idle_timeout_ns: u64,
    handshake_cookie_unverified_rate_limit: u64,
    handshake_cookie_verified_rate_limit: u64,
    handshake_rate_reset_interval_ns: u64,
    connect_rate_limit: u64,
    connect_rate_reset_interval_ns: u64,
    cookie_refresh_duration_ns: u64,
    ip_rate_limit_window_ns: u64,
    max_transport_sessions: u32,
    max_pending_accepted_sessions: u32,
    max_pending_initiated_sessions: u32,
    max_established_peers_per_ip: u32,
    outbound_queue_capacity: u32,
    cookie_cache_capacity: u32,
    peer_timestamps_capacity: u32,
    ip_history_capacity: u32,
    max_expired_timers_per_tick: u32,
    psk: [protocol.psk_bytes]u8,

    pub fn validate(self: *const Config) void {
        assert(self.initiation_timeout_ns > 0);
        assert(self.session_timeout_ns > 0);
        assert(self.cookie_refresh_duration_ns >= ns_per_sec);
        assert(self.handshake_rate_reset_interval_ns > 0);
        assert(self.connect_rate_reset_interval_ns > 0);
        assert(self.max_transport_sessions > 0);
        assert(self.max_pending_accepted_sessions > 0);
        assert(self.max_pending_initiated_sessions > 0);
        assert(self.max_established_peers_per_ip > 0);
        assert(self.outbound_queue_capacity > 0);
        assert(self.cookie_cache_capacity > 0);
        assert(self.peer_timestamps_capacity > 0);
        assert(self.ip_history_capacity > 0);
        assert(self.max_expired_timers_per_tick > 0);
    }

    pub fn default_small() Config {
        const cfg = Config{
            .initiation_timeout_ns = 2 * ns_per_sec,
            .session_timeout_ns = 10 * ns_per_sec,
            .session_timeout_jitter_ns = 1 * ns_per_sec,
            .keepalive_interval_ns = 3 * ns_per_sec,
            .keepalive_jitter_ns = 300 * ns_per_ms,
            .rekey_interval_ns = 6 * 60 * 60 * ns_per_sec,
            .rekey_jitter_ns = 60 * ns_per_sec,
            .max_session_duration_ns = (6 * 60 * 60 + 5 * 60) * ns_per_sec,
            .gc_idle_timeout_ns = 120 * ns_per_sec,
            .handshake_cookie_unverified_rate_limit = 500,
            .handshake_cookie_verified_rate_limit = 1000,
            .handshake_rate_reset_interval_ns = 1 * ns_per_sec,
            .connect_rate_limit = 300,
            .connect_rate_reset_interval_ns = 1 * ns_per_sec,
            .cookie_refresh_duration_ns = 120 * ns_per_sec,
            .ip_rate_limit_window_ns = 10 * ns_per_sec,
            .max_transport_sessions = 64,
            .max_pending_accepted_sessions = 32,
            .max_pending_initiated_sessions = 32,
            .max_established_peers_per_ip = 8,
            .outbound_queue_capacity = 64,
            .cookie_cache_capacity = 64,
            .peer_timestamps_capacity = 64,
            .ip_history_capacity = 64,
            .max_expired_timers_per_tick = 128,
            .psk = [_]u8{0} ** protocol.psk_bytes,
        };
        cfg.validate();
        return cfg;
    }
};

pub const Error = error{
    ConnectRateLimited,
    TooManyInitiatedSessions,
    TooManyAcceptedSessions,
    TooManyTransportSessions,
    TooManyEstablishedPeersForIp,
    SessionIndexExhausted,
    SessionNotFound,
    SessionIndexNotFound,
    HandshakeResponseAddressMismatch,
    NonceExhausted,
    NonceOutsideWindow,
    NonceDuplicate,
    OutboundQueueFull,
    TimestampReplay,
    MacVerificationFailed,
    InvalidPublicKey,
    StaticKeyDecryptionFailed,
    TimestampDecryptionFailed,
    InvalidTimestamp,
    EmptyMessageDecryptionFailed,
    CookieDecryptionFailed,
    InvalidCookieMac,
    BufferTooSmall,
    InvalidMessageLength,
    InvalidMessageType,
};

pub const DispatchResult = union(enum(u8)) {
    handshake_accepted: struct {
        local_index: u32,
        remote_public_key: PublicKey,
    },
    handshake_completed: struct {
        local_index: u32,
        remote_public_key: PublicKey,
    },
    cookie_challenged,
    dropped_under_load,
    cookie_accepted: bool,
    keepalive: PublicKey,
    data: struct {
        plaintext: []u8,
        remote_public_key: PublicKey,
    },
};

pub const InitOptions = struct {
    config: Config,
    local_static_key: KeyPair,
    clock: *stdx.Clock,
    prng: *stdx.Prng,
};

const FilterAction = enum(u8) {
    pass,
    send_cookie,
    drop,
};

const HandshakeKind = enum(u8) {
    initiation,
    response,
};

const SessionPhase = enum(u8) {
    empty,
    initiating,
    responding,
    transport,
};

const TransportState = struct {
    remote_index: u32,
    send_key: [protocol.key_bytes]u8,
    send_nonce: u64,
    recv_key: [protocol.key_bytes]u8,
    replay_filter: ReplayFilter,

    fn init(
        target: *TransportState,
        remote_index: u32,
        keys: *const protocol.TransportKeys,
    ) void {
        assert(@intFromPtr(target) != 0);
        target.remote_index = remote_index;
        target.send_key = keys.send_key;
        target.send_nonce = 0;
        target.recv_key = keys.recv_key;
        target.replay_filter.init();
        assert(target.send_nonce == 0);
    }

    fn zeroize(self: *TransportState) void {
        assert(self.send_key.len == protocol.key_bytes);
        std.crypto.secureZero(u8, &self.send_key);
        std.crypto.secureZero(u8, &self.recv_key);
        assert(self.send_key[0] == 0);
    }
};

const SessionSlot = struct {
    phase: SessionPhase,
    local_index: u32,
    remote_public_key: PublicKey,
    remote_addr: SocketAddr,
    created_ns: u64,
    is_initiator: bool,
    retry_attempts: u64,
    last_handshake_mac1: [messages.mac_tag_bytes]u8,
    cookie_received: bool,
    keepalive_deadline_ns: ?u64,
    rekey_deadline_ns: ?u64,
    session_timeout_deadline_ns: ?u64,
    max_session_duration_deadline_ns: ?u64,
    gc_deadline_ns: ?u64,
    handshake_state: protocol.HandshakeState,
    transport: TransportState,

    fn clear(self: *SessionSlot) void {
        assert(@intFromPtr(self) != 0);
        if (self.phase == .initiating) {
            self.handshake_state.zeroize();
        } else if (self.phase == .responding or self.phase == .transport) {
            self.transport.zeroize();
        }
        self.phase = .empty;
        self.keepalive_deadline_ns = null;
        self.rekey_deadline_ns = null;
        self.session_timeout_deadline_ns = null;
        self.max_session_duration_deadline_ns = null;
        self.gc_deadline_ns = null;
        self.cookie_received = false;
        assert(self.phase == .empty);
    }
};

/// Static-memory WireAuth session manager.
/// Allocates all tables upfront in `init()` and never allocates after `StaticAllocator.seal()`.
pub const Manager = struct {
    config: Config,
    local_static_key: KeyPair,
    clock: *stdx.Clock,
    prng: *stdx.Prng,
    start_monotonic_ns: u64,

    sessions: []SessionSlot,
    sessions_capacity: u32,
    initiating_count: u32,
    responding_count: u32,
    transport_count: u32,
    next_session_index: u32,

    outbound_queue: OutboundQueue,
    peer_timestamps: PeerTimestampTable,
    peer_cookies: PeerCookieTable,
    ip_history: IpHistoryTable,
    unverified_ip_history: IpHistoryTable,
    priority_peers: [priority_peers_max]PublicKey,
    priority_peers_len: u16,

    cookie_secret: [protocol.hash_bytes]u8,
    nonce_secret: [protocol.hash_bytes]u8,
    cookie_nonce: u128,

    cookie_unverified_counter: u64,
    cookie_verified_counter: u64,
    handshake_rate_last_reset_ns: u64,
    cookie_replies_sent: u64,
    cookie_rate_window_start_ns: u64,
    connect_rate_counter: u64,
    connect_rate_last_reset_ns: u64,

    pub fn init(
        target: *Manager,
        allocator: std.mem.Allocator,
        options: InitOptions,
    ) std.mem.Allocator.Error!void {
        options.config.validate();
        const cap_u64: u64 = @as(u64, options.config.max_pending_initiated_sessions) +
            @as(u64, options.config.max_pending_accepted_sessions) +
            @as(u64, options.config.max_transport_sessions);
        assert(cap_u64 <= std.math.maxInt(u32));
        const sessions_capacity: u32 = @intCast(cap_u64);

        const sessions = try allocator.alloc(SessionSlot, sessions_capacity);
        for (sessions) |*slot| {
            slot.phase = .empty;
            slot.cookie_received = false;
            slot.keepalive_deadline_ns = null;
            slot.rekey_deadline_ns = null;
            slot.session_timeout_deadline_ns = null;
            slot.max_session_duration_deadline_ns = null;
            slot.gc_deadline_ns = null;
        }

        target.config = options.config;
        target.local_static_key = options.local_static_key;
        target.clock = options.clock;
        target.prng = options.prng;
        target.start_monotonic_ns = options.clock.monotonic_ns;
        target.sessions = sessions;
        target.sessions_capacity = sessions_capacity;
        target.initiating_count = 0;
        target.responding_count = 0;
        target.transport_count = 0;
        target.next_session_index = 0;

        try target.outbound_queue.init(allocator, options.config.outbound_queue_capacity);
        try target.peer_timestamps.init(allocator, options.config.peer_timestamps_capacity);
        try target.peer_cookies.init(allocator, options.config.cookie_cache_capacity);
        try target.ip_history.init(allocator, options.config.ip_history_capacity);
        try target.unverified_ip_history.init(allocator, options.config.ip_history_capacity);
        target.priority_peers_len = 0;

        options.prng.fill(&target.cookie_secret);
        options.prng.fill(&target.nonce_secret);
        target.cookie_nonce = 0;
        target.cookie_unverified_counter = 0;
        target.cookie_verified_counter = 0;
        target.handshake_rate_last_reset_ns = 0;
        target.cookie_replies_sent = 0;
        target.cookie_rate_window_start_ns = 0;
        target.connect_rate_counter = 0;
        target.connect_rate_last_reset_ns = 0;
        assert(target.sessions.len == target.sessions_capacity);
    }

    pub fn transport_sessions_count(self: *const Manager) u32 {
        assert(self.transport_count <= self.config.max_transport_sessions);
        assert(self.transport_count <= self.sessions_capacity);
        return self.transport_count;
    }

    pub fn pending_initiated_sessions_count(self: *const Manager) u32 {
        assert(self.initiating_count <= self.config.max_pending_initiated_sessions);
        assert(self.initiating_count <= self.sessions_capacity);
        return self.initiating_count;
    }

    pub fn pending_accepted_sessions_count(self: *const Manager) u32 {
        assert(self.responding_count <= self.config.max_pending_accepted_sessions);
        assert(self.responding_count <= self.sessions_capacity);
        return self.responding_count;
    }

    pub fn outbound_queue_len(self: *const Manager) u32 {
        assert(self.outbound_queue.len() <= self.config.outbound_queue_capacity);
        assert(self.outbound_queue.capacity == self.config.outbound_queue_capacity);
        return self.outbound_queue.len();
    }

    pub fn next_outbound_packet(self: *Manager) ?OutboundPacket {
        assert(self.outbound_queue.capacity == self.config.outbound_queue_capacity);
        const packet = self.outbound_queue.pop();
        assert(self.outbound_queue.len() <= self.config.outbound_queue_capacity);
        return packet;
    }

    pub fn get_peer_max_timestamp(self: *const Manager, peer_key: *const PublicKey) ?Tai64N {
        assert(self.peer_timestamps.capacity == self.config.peer_timestamps_capacity);
        const result = self.peer_timestamps.get_max(peer_key);
        if (result) |ts| assert(ts.nanoseconds < tai64.nanos_per_second);
        return result;
    }

    pub fn has_transport_by_public_key(self: *const Manager, peer_key: *const PublicKey) bool {
        assert(self.transport_count <= self.sessions_capacity);
        const found = self.find_latest_transport_by_public_key(peer_key) != null;
        if (found) assert(self.transport_count > 0);
        return found;
    }

    pub fn has_transport_by_socket(self: *const Manager, addr: SocketAddr) bool {
        assert(self.transport_count <= self.sessions_capacity);
        const found = self.find_latest_transport_by_socket(addr) != null;
        if (found) assert(self.transport_count > 0);
        return found;
    }

    /// Configures the static priority peer allowlist (e.g. active/next-epoch validators)
    /// for `DIV-019` session admission at `max_transport_sessions`.
    pub fn set_priority_peers(self: *Manager, peers: []const PublicKey) void {
        assert(self.priority_peers_len <= priority_peers_max);
        const copy_len: u16 = @intCast(@min(peers.len, priority_peers_max));
        var idx: u16 = 0;
        while (idx < copy_len) : (idx += 1) {
            self.priority_peers[idx] = peers[idx];
        }
        self.priority_peers_len = copy_len;
        assert(self.priority_peers_len == copy_len);
    }

    pub fn is_priority_peer(self: *const Manager, peer: *const PublicKey) bool {
        assert(self.priority_peers_len <= priority_peers_max);
        var idx: u16 = 0;
        while (idx < self.priority_peers_len) : (idx += 1) {
            if (self.priority_peers[idx].eql(peer)) return true;
        }
        assert(idx == self.priority_peers_len);
        return false;
    }

    /// Initiates a WireAuth handshake to `remote_public_key` at `remote_addr`.
    pub fn connect(
        self: *Manager,
        remote_public_key: *const PublicKey,
        remote_addr: SocketAddr,
        retry_attempts: u64,
    ) Error!u32 {
        const now_ns = self.now_monotonic_ns();
        assert(self.initiating_count <= self.config.max_pending_initiated_sessions);
        return self.start_initiation(now_ns, remote_public_key, remote_addr, retry_attempts);
    }

    /// Parses and dispatches an inbound WireAuth UDP datagram in place.
    pub fn dispatch_packet(
        self: *Manager,
        packet_bytes: []u8,
        remote_addr: SocketAddr,
    ) Error!DispatchResult {
        assert(self.sessions.len == self.sessions_capacity);
        const parsed = try messages.parse_packet(packet_bytes);
        assert(packet_bytes.len > 0);
        return switch (parsed) {
            .handshake_initiation => |msg| self.handle_handshake_init(
                &msg,
                packet_bytes,
                remote_addr,
            ),
            .handshake_response => |msg| self.handle_handshake_response(
                &msg,
                packet_bytes,
                remote_addr,
            ),
            .cookie_reply => |msg| .{ .cookie_accepted = try self.handle_cookie_reply(&msg) },
            .keepalive => |hdr| {
                const peer = try self.decrypt_data_internal(&hdr, &.{});
                return .{ .keepalive = peer };
            },
            .data => |pkt| {
                const peer = try self.decrypt_data_internal(&pkt.header, pkt.payload);
                return .{ .data = .{ .plaintext = pkt.payload, .remote_public_key = peer } };
            },
        };
    }

    pub fn encrypt_by_public_key(
        self: *Manager,
        remote_public_key: *const PublicKey,
        plaintext: []u8,
    ) Error!DataPacketHeader {
        const slot_idx = self.find_latest_transport_by_public_key(remote_public_key) orelse {
            return error.SessionNotFound;
        };
        assert(self.sessions[slot_idx].phase == .transport);
        const header = try self.encrypt_slot(&self.sessions[slot_idx], plaintext);
        assert(header.message_type == messages.type_data);
        return header;
    }

    pub fn encrypt_by_socket(
        self: *Manager,
        remote_addr: SocketAddr,
        plaintext: []u8,
    ) Error!DataPacketHeader {
        const slot_idx = self.find_latest_transport_by_socket(remote_addr) orelse {
            return error.SessionNotFound;
        };
        assert(self.sessions[slot_idx].phase == .transport);
        const header = try self.encrypt_slot(&self.sessions[slot_idx], plaintext);
        assert(header.message_type == messages.type_data);
        return header;
    }

    /// Writes the 32-byte `DataPacketHeader` into `packet_buf[0..32]` and encrypts
    /// `packet_buf[32..]` in place using the latest established session for `remote_public_key`.
    pub fn encrypt_packet_by_public_key(
        self: *Manager,
        remote_public_key: *const PublicKey,
        packet_buf: []u8,
    ) Error!void {
        if (packet_buf.len < messages.data_packet_header_bytes) {
            return error.BufferTooSmall;
        }
        const header = try self.encrypt_by_public_key(
            remote_public_key,
            packet_buf[messages.data_packet_header_bytes..],
        );
        header.encode(packet_buf[0..messages.data_packet_header_bytes]);
        assert(packet_buf[0] == messages.type_data);
        assert(packet_buf.len >= messages.data_packet_header_bytes);
    }

    /// Advances filter windows and processes expired session timers up to the configured cap.
    pub fn tick(self: *Manager) void {
        const now_ns = self.now_monotonic_ns();
        self.tick_filter(now_ns);

        var processed: u32 = 0;
        var index: u32 = 0;
        while (index < self.sessions_capacity and
            processed < self.config.max_expired_timers_per_tick) : (index += 1)
        {
            const slot = &self.sessions[index];
            if (slot.phase == .empty) continue;
            if (self.tick_slot(slot, now_ns)) {
                processed += 1;
            }
        }
        assert(processed <= self.config.max_expired_timers_per_tick);
        assert(self.transport_count <= self.config.max_transport_sessions);
    }

    fn now_monotonic_ns(self: *const Manager) u64 {
        const elapsed = self.clock.elapsed_ns_since(self.start_monotonic_ns);
        assert(self.clock.monotonic_ns >= self.start_monotonic_ns);
        assert(elapsed <= self.clock.monotonic_ns);
        return elapsed;
    }

    fn tick_filter(self: *Manager, now_ns: u64) void {
        assert(self.config.handshake_rate_reset_interval_ns > 0);
        if (now_ns -| self.handshake_rate_last_reset_ns >=
            self.config.handshake_rate_reset_interval_ns)
        {
            self.cookie_unverified_counter = 0;
            self.cookie_verified_counter = 0;
            self.handshake_rate_last_reset_ns = now_ns;
        }
        assert(self.handshake_rate_last_reset_ns <= now_ns);
    }

    fn tick_slot(self: *Manager, slot: *SessionSlot, now_ns: u64) bool {
        assert(slot.phase != .empty);
        if (slot.phase == .initiating or slot.phase == .responding) {
            return self.tick_pending_slot(slot, now_ns);
        }
        assert(slot.phase == .transport);
        return self.tick_transport_slot(slot, now_ns);
    }

    fn tick_pending_slot(self: *Manager, slot: *SessionSlot, now_ns: u64) bool {
        assert(slot.phase == .initiating or slot.phase == .responding);
        const deadline = slot.session_timeout_deadline_ns orelse return false;
        if (deadline > now_ns) return false;

        const is_initiator = slot.is_initiator;
        const remote_key = slot.remote_public_key;
        const remote_addr = slot.remote_addr;
        const retry = next_retry_attempts(slot.retry_attempts);

        self.terminate_slot(slot);
        assert(slot.phase == .empty);
        if (is_initiator) {
            if (retry) |remaining| {
                // DIV-006: timer-driven retries enforce initiation/rate/queue bounds.
                _ = self.start_initiation(now_ns, &remote_key, remote_addr, remaining) catch {};
            }
        }
        return true;
    }

    fn tick_transport_slot(self: *Manager, slot: *SessionSlot, now_ns: u64) bool {
        assert(slot.phase == .transport);
        if (deadline_reached(slot.max_session_duration_deadline_ns, now_ns) or
            deadline_reached(slot.gc_deadline_ns, now_ns))
        {
            self.terminate_slot(slot);
            assert(slot.phase == .empty);
            return true;
        }
        if (deadline_reached(slot.session_timeout_deadline_ns, now_ns)) {
            const is_initiator = slot.is_initiator;
            const remote_key = slot.remote_public_key;
            const remote_addr = slot.remote_addr;
            const retry = next_retry_attempts(slot.retry_attempts);
            self.terminate_slot(slot);
            if (is_initiator) {
                if (retry) |remaining| {
                    _ = self.start_initiation(now_ns, &remote_key, remote_addr, remaining) catch {};
                }
            }
            return true;
        }

        var fired = false;
        if (deadline_reached(slot.keepalive_deadline_ns, now_ns)) {
            fired = true;
            slot.keepalive_deadline_ns = null;
            var empty: [0]u8 = .{};
            if (self.encrypt_slot(slot, &empty)) |header| {
                var wire: [messages.data_packet_header_bytes]u8 = undefined;
                header.encode(&wire);
                _ = self.outbound_queue.push(slot.remote_addr, &wire) catch {};
            } else |_| {}
        }
        if (deadline_reached(slot.rekey_deadline_ns, now_ns)) {
            fired = true;
            slot.rekey_deadline_ns = null;
            const remote_key = slot.remote_public_key;
            const remote_addr = slot.remote_addr;
            const retries = slot.retry_attempts;
            // DIV-006: timer-driven rekeys enforce initiation/rate/queue bounds.
            _ = self.start_initiation(now_ns, &remote_key, remote_addr, retries) catch {};
        }
        return fired;
    }

    fn start_initiation(
        self: *Manager,
        now_ns: u64,
        remote_public_key: *const PublicKey,
        remote_addr: SocketAddr,
        retry_attempts: u64,
    ) Error!u32 {
        try self.check_connect_rate_limit(now_ns);
        if (self.initiating_count >= self.config.max_pending_initiated_sessions) {
            return error.TooManyInitiatedSessions;
        }
        if (self.outbound_queue.is_full()) {
            return error.OutboundQueueFull;
        }
        const slot_idx = self.find_empty_slot() orelse return error.SessionIndexExhausted;
        const local_index = self.allocate_session_index() orelse return error.SessionIndexExhausted;

        const stored_cookie = self.peer_cookies.lookup(remote_public_key);
        const cookie_ptr: ?*const [messages.cookie_bytes]u8 = if (stored_cookie) |*c| c else null;
        const ts = Tai64N.from_clock(self.clock);
        const init_res = protocol.send_handshake_init(
            self.prng,
            ts,
            local_index,
            &self.local_static_key,
            remote_public_key,
            cookie_ptr,
        );

        var wire: [messages.handshake_initiation_bytes]u8 = undefined;
        init_res.message.encode(&wire);
        try self.outbound_queue.push(remote_addr, &wire);

        var slot = &self.sessions[slot_idx];
        slot.phase = .initiating;
        slot.local_index = local_index;
        slot.remote_public_key = remote_public_key.*;
        slot.remote_addr = remote_addr;
        slot.created_ns = now_ns;
        slot.is_initiator = true;
        slot.retry_attempts = retry_attempts;
        slot.last_handshake_mac1 = init_res.message.mac1;
        slot.cookie_received = false;
        slot.handshake_state = init_res.state;
        slot.keepalive_deadline_ns = null;
        slot.rekey_deadline_ns = null;
        slot.max_session_duration_deadline_ns = null;
        slot.gc_deadline_ns = null;
        slot.session_timeout_deadline_ns = now_ns + self.add_jitter(
            self.config.initiation_timeout_ns,
            self.config.session_timeout_jitter_ns,
        );

        self.initiating_count += 1;
        assert(self.initiating_count <= self.config.max_pending_initiated_sessions);
        return local_index;
    }

    fn handle_handshake_init(
        self: *Manager,
        msg: *const HandshakeInitiation,
        raw_bytes: []const u8,
        remote_addr: SocketAddr,
    ) Error!DispatchResult {
        assert(raw_bytes.len == messages.handshake_initiation_bytes);
        try protocol.verify_mac1(
            &self.local_static_key.public_key,
            raw_bytes[0..messages.handshake_initiation_mac1_offset],
            &msg.mac1,
        );

        const now_ns = self.now_monotonic_ns();
        const allow_at_cap = self.has_transport_by_socket(remote_addr) or
            (self.priority_peers_len > 0 and self.find_oldest_non_priority_transport() != null);
        const filter_action = self.apply_load_filter(
            .initiation,
            remote_addr,
            msg.sender_index,
            raw_bytes[0..messages.handshake_initiation_mac2_offset],
            &msg.mac1,
            &msg.mac2,
            now_ns,
            allow_at_cap,
        );
        if (filter_action == .send_cookie) return .cookie_challenged;
        if (filter_action == .drop) return .dropped_under_load;

        var accepted = try protocol.accept_handshake_init(&self.local_static_key, msg);
        errdefer accepted.state.zeroize();

        if (self.transport_count >= self.config.max_transport_sessions and
            !self.can_admit_at_transport_cap(&accepted.remote_static))
        {
            return error.TooManyTransportSessions;
        }
        if (self.responding_count >= self.config.max_pending_accepted_sessions and
            !self.can_admit_at_responding_cap(&accepted.remote_static))
        {
            return error.TooManyAcceptedSessions;
        }

        // DIV-007: check and update bounded peer max-TAI64N table independent of session expiry.
        try self.peer_timestamps.check_and_record(&accepted.remote_static, &accepted.timestamp);

        const local_index = try self.finish_handshake_init(
            &accepted,
            msg.sender_index,
            remote_addr,
            now_ns,
        );
        assert(self.responding_count <= self.config.max_pending_accepted_sessions);
        return .{ .handshake_accepted = .{
            .local_index = local_index,
            .remote_public_key = accepted.remote_static,
        } };
    }

    fn finish_handshake_init(
        self: *Manager,
        accepted: *protocol.AcceptedInit,
        remote_sender_index: u32,
        remote_addr: SocketAddr,
        now_ns: u64,
    ) Error!u32 {
        assert(self.responding_count <= self.config.max_pending_accepted_sessions);
        if (self.outbound_queue.is_full()) {
            return error.OutboundQueueFull;
        }
        if (self.responding_count >= self.config.max_pending_accepted_sessions) {
            if (!self.can_admit_at_responding_cap(&accepted.remote_static)) {
                return error.TooManyAcceptedSessions;
            }
            const victim_idx = self.find_oldest_non_priority_responding() orelse {
                return error.TooManyAcceptedSessions;
            };
            self.terminate_slot(&self.sessions[victim_idx]);
        }
        const slot_idx = self.find_empty_slot() orelse return error.SessionIndexExhausted;
        const local_index = self.allocate_session_index() orelse return error.SessionIndexExhausted;

        const stored_cookie = self.peer_cookies.lookup(&accepted.remote_static);
        const cookie_ptr: ?*const [messages.cookie_bytes]u8 = if (stored_cookie) |*c| c else null;
        var resp_res = protocol.send_handshake_response(
            self.prng,
            local_index,
            &accepted.state,
            &self.config.psk,
            cookie_ptr,
        );
        accepted.state.zeroize();
        defer resp_res.transport_keys.zeroize();

        var wire: [messages.handshake_response_bytes]u8 = undefined;
        resp_res.message.encode(&wire);
        try self.outbound_queue.push(remote_addr, &wire);

        self.install_responder_slot(
            slot_idx,
            local_index,
            remote_sender_index,
            &accepted.remote_static,
            remote_addr,
            now_ns,
            &resp_res.message.mac1,
            &resp_res.transport_keys,
        );
        assert(self.responding_count <= self.config.max_pending_accepted_sessions);
        return local_index;
    }

    fn install_responder_slot(
        self: *Manager,
        slot_idx: u32,
        local_index: u32,
        remote_index: u32,
        remote_static: *const PublicKey,
        remote_addr: SocketAddr,
        now_ns: u64,
        response_mac1: *const [messages.mac_tag_bytes]u8,
        transport_keys: *const protocol.TransportKeys,
    ) void {
        assert(slot_idx < self.sessions_capacity);
        var slot = &self.sessions[slot_idx];
        assert(slot.phase == .empty);

        slot.phase = .responding;
        slot.local_index = local_index;
        slot.remote_public_key = remote_static.*;
        slot.remote_addr = remote_addr;
        slot.created_ns = now_ns;
        slot.is_initiator = false;
        slot.retry_attempts = 0;
        slot.last_handshake_mac1 = response_mac1.*;
        slot.cookie_received = false;
        slot.keepalive_deadline_ns = null;
        slot.rekey_deadline_ns = null;
        slot.max_session_duration_deadline_ns = null;
        slot.gc_deadline_ns = null;
        slot.session_timeout_deadline_ns = now_ns + self.add_jitter(
            self.config.session_timeout_ns,
            self.config.session_timeout_jitter_ns,
        );
        slot.transport.init(remote_index, transport_keys);
        self.responding_count += 1;
    }

    fn handle_handshake_response(
        self: *Manager,
        msg: *const HandshakeResponse,
        raw_bytes: []const u8,
        remote_addr: SocketAddr,
    ) Error!DispatchResult {
        assert(raw_bytes.len == messages.handshake_response_bytes);
        try protocol.verify_mac1(
            &self.local_static_key.public_key,
            raw_bytes[0..messages.handshake_response_mac1_offset],
            &msg.mac1,
        );

        // DIV-020: verify initiating slot before load filtering to block spoofed responses.
        const slot_idx = self.find_slot_by_index(msg.receiver_index, .initiating) orelse {
            return error.SessionNotFound;
        };
        var slot = &self.sessions[slot_idx];
        if (!slot.remote_addr.eql(remote_addr)) {
            return error.HandshakeResponseAddressMismatch;
        }

        const now_ns = self.now_monotonic_ns();
        const allow_at_cap = self.can_admit_at_transport_cap(&slot.remote_public_key);
        const filter_action = self.apply_load_filter(
            .response,
            remote_addr,
            msg.sender_index,
            raw_bytes[0..messages.handshake_response_mac2_offset],
            &msg.mac1,
            &msg.mac2,
            now_ns,
            allow_at_cap,
        );
        if (filter_action == .send_cookie) return .cookie_challenged;
        if (filter_action == .drop) return .dropped_under_load;

        var keys = try protocol.accept_handshake_response(
            &self.local_static_key,
            &slot.handshake_state.ephemeral_private.?,
            &slot.handshake_state.hash,
            &slot.handshake_state.chaining_key,
            msg,
            &self.config.psk,
        );
        defer keys.zeroize();

        try self.check_transport_admission(&slot.remote_public_key, remote_addr);
        if (self.outbound_queue.is_full()) {
            return error.OutboundQueueFull;
        }

        slot.handshake_state.zeroize();
        slot.transport.init(msg.sender_index, &keys);
        self.promote_slot_to_transport(slot_idx, now_ns);
        try self.enqueue_initial_keepalive(&self.sessions[slot_idx], remote_addr);

        assert(self.sessions[slot_idx].phase == .transport);
        return .{ .handshake_completed = .{
            .local_index = msg.receiver_index,
            .remote_public_key = self.sessions[slot_idx].remote_public_key,
        } };
    }

    fn enqueue_initial_keepalive(
        self: *Manager,
        slot: *SessionSlot,
        remote_addr: SocketAddr,
    ) Error!void {
        assert(slot.phase == .transport);
        // Send initial keepalive so the responder confirms private key ownership and promotes.
        var empty: [0]u8 = .{};
        const keepalive_hdr = try self.encrypt_slot(slot, &empty);
        var wire: [messages.data_packet_header_bytes]u8 = undefined;
        keepalive_hdr.encode(&wire);
        try self.outbound_queue.push(remote_addr, &wire);
        assert(self.outbound_queue.len() > 0);
    }

    fn handle_cookie_reply(self: *Manager, reply: *const CookieReply) Error!bool {
        assert(reply.message_type == messages.type_cookie_reply);
        const slot_idx = self.find_slot_by_index(reply.receiver_index, .initiating) orelse
            self.find_slot_by_index(reply.receiver_index, .responding) orelse
            return false;

        var slot = &self.sessions[slot_idx];
        if (slot.cookie_received) {
            return false;
        }
        const cookie = try protocol.accept_cookie_reply(
            &slot.remote_public_key,
            reply,
            &slot.last_handshake_mac1,
        );
        slot.cookie_received = true;
        self.peer_cookies.store(&slot.remote_public_key, &cookie);
        assert(slot.cookie_received);
        return true;
    }

    fn decrypt_data_internal(
        self: *Manager,
        header: *const DataPacketHeader,
        payload: []u8,
    ) Error!PublicKey {
        assert(header.message_type == messages.type_data);
        const now_ns = self.now_monotonic_ns();
        if (self.find_slot_by_index(header.receiver_index, .transport)) |slot_idx| {
            const slot = &self.sessions[slot_idx];
            try self.decrypt_slot_payload(slot, header, payload, now_ns);
            assert(slot.phase == .transport);
            return slot.remote_public_key;
        }
        if (self.find_slot_by_index(header.receiver_index, .responding)) |slot_idx| {
            const slot = &self.sessions[slot_idx];
            try self.decrypt_slot_payload(slot, header, payload, now_ns);
            const peer_key = slot.remote_public_key;
            if (self.check_transport_admission(&peer_key, slot.remote_addr)) {
                self.promote_slot_to_transport(slot_idx, now_ns);
                assert(self.sessions[slot_idx].phase == .transport);
                return peer_key;
            } else |err| {
                self.terminate_slot(slot);
                return err;
            }
        }
        return error.SessionIndexNotFound;
    }

    fn decrypt_slot_payload(
        self: *Manager,
        slot: *SessionSlot,
        header: *const DataPacketHeader,
        payload: []u8,
        now_ns: u64,
    ) Error!void {
        assert(slot.phase == .transport or slot.phase == .responding);
        try slot.transport.replay_filter.check(header.nonce);

        const nonce_bytes = protocol.nonce_from_u64(header.nonce);
        try protocol.decrypt_in_place(
            &slot.transport.recv_key,
            &nonce_bytes,
            payload,
            &header.tag,
            &.{},
        );
        slot.transport.replay_filter.update(header.nonce);

        if (payload.len > 0) {
            slot.gc_deadline_ns = now_ns + self.config.gc_idle_timeout_ns;
        }
        slot.session_timeout_deadline_ns = now_ns + self.config.session_timeout_ns;
        assert(slot.session_timeout_deadline_ns.? >= now_ns);
    }

    fn encrypt_slot(
        self: *Manager,
        slot: *SessionSlot,
        plaintext: []u8,
    ) Error!DataPacketHeader {
        assert(slot.phase == .transport);
        if (slot.transport.send_nonce == std.math.maxInt(u64)) {
            return error.NonceExhausted;
        }
        const nonce = slot.transport.send_nonce;
        const nonce_bytes = protocol.nonce_from_u64(nonce);
        const tag = protocol.encrypt_in_place(
            &slot.transport.send_key,
            &nonce_bytes,
            plaintext,
            &.{},
        );
        slot.transport.send_nonce += 1;

        const now_ns = self.now_monotonic_ns();
        if (plaintext.len > 0) {
            slot.gc_deadline_ns = now_ns + self.config.gc_idle_timeout_ns;
        }
        slot.keepalive_deadline_ns = now_ns + self.add_jitter(
            self.config.keepalive_interval_ns,
            self.config.keepalive_jitter_ns,
        );
        assert(slot.transport.send_nonce == nonce + 1);
        return DataPacketHeader{
            .receiver_index = slot.transport.remote_index,
            .nonce = nonce,
            .tag = tag,
        };
    }

    fn promote_slot_to_transport(self: *Manager, slot_idx: u32, now_ns: u64) void {
        assert(slot_idx < self.sessions_capacity);
        const slot = &self.sessions[slot_idx];
        assert(slot.phase == .initiating or slot.phase == .responding);

        const was_initiating = slot.phase == .initiating;
        const peer_key = slot.remote_public_key;
        const peer_addr = slot.remote_addr;
        const is_initiator = slot.is_initiator;

        // Evict oldest transport slot if this role already has 2 (current + previous).
        self.evict_excess_role_transport(&peer_key, peer_addr, is_initiator);

        if (was_initiating) {
            assert(self.initiating_count > 0);
            self.initiating_count -= 1;
            slot.session_timeout_deadline_ns = now_ns + self.add_jitter(
                self.config.session_timeout_ns,
                self.config.session_timeout_jitter_ns,
            );
            slot.rekey_deadline_ns = now_ns + self.add_jitter(
                self.config.rekey_interval_ns,
                self.config.rekey_jitter_ns,
            );
            slot.keepalive_deadline_ns = null;
        } else {
            assert(self.responding_count > 0);
            self.responding_count -= 1;
            slot.session_timeout_deadline_ns = now_ns + self.config.session_timeout_ns;
            slot.keepalive_deadline_ns = now_ns + self.add_jitter(
                self.config.keepalive_interval_ns,
                self.config.keepalive_jitter_ns,
            );
            slot.rekey_deadline_ns = null;
        }

        slot.max_session_duration_deadline_ns = now_ns + self.config.max_session_duration_ns;
        slot.gc_deadline_ns = now_ns + self.config.gc_idle_timeout_ns;
        slot.phase = .transport;
        self.transport_count += 1;
        assert(self.transport_count <= self.config.max_transport_sessions);
    }

    fn evict_excess_role_transport(
        self: *Manager,
        peer_key: *const PublicKey,
        peer_addr: SocketAddr,
        is_initiator: bool,
    ) void {
        assert(self.sessions.len == self.sessions_capacity);
        var by_key_count: u32 = 0;
        var oldest_key_idx: ?u32 = null;
        var by_addr_count: u32 = 0;
        var oldest_addr_idx: ?u32 = null;

        var idx: u32 = 0;
        while (idx < self.sessions_capacity) : (idx += 1) {
            const s = &self.sessions[idx];
            if (s.phase != .transport or s.is_initiator != is_initiator) continue;
            if (s.remote_public_key.eql(peer_key)) {
                by_key_count += 1;
                if (oldest_key_idx == null or
                    s.created_ns < self.sessions[oldest_key_idx.?].created_ns)
                {
                    oldest_key_idx = idx;
                }
            }
            if (s.remote_addr.eql(peer_addr)) {
                by_addr_count += 1;
                if (oldest_addr_idx == null or
                    s.created_ns < self.sessions[oldest_addr_idx.?].created_ns)
                {
                    oldest_addr_idx = idx;
                }
            }
        }
        if (by_key_count >= 2) {
            self.terminate_slot(&self.sessions[oldest_key_idx.?]);
        }
        if (by_addr_count >= 2 and oldest_addr_idx != oldest_key_idx) {
            if (self.sessions[oldest_addr_idx.?].phase == .transport) {
                self.terminate_slot(&self.sessions[oldest_addr_idx.?]);
            }
        }
        if (self.transport_count >= self.config.max_transport_sessions) {
            // DIV-019: allow same-peer cross-role rekey or priority-peer eviction at cap.
            if (self.find_oldest_transport_for_peer(peer_key)) |peer_victim| {
                self.terminate_slot(&self.sessions[peer_victim]);
            } else {
                assert(self.is_priority_peer(peer_key));
                const victim = self.find_oldest_non_priority_transport().?;
                self.terminate_slot(&self.sessions[victim]);
            }
        }
        assert(self.transport_count < self.config.max_transport_sessions);
    }

    fn find_oldest_transport_for_peer(
        self: *const Manager,
        peer_key: *const PublicKey,
    ) ?u32 {
        assert(self.sessions.len == self.sessions_capacity);
        var oldest_idx: ?u32 = null;
        var idx: u32 = 0;
        while (idx < self.sessions_capacity) : (idx += 1) {
            const s = &self.sessions[idx];
            if (s.phase != .transport or !s.remote_public_key.eql(peer_key)) continue;
            if (oldest_idx == null or s.created_ns < self.sessions[oldest_idx.?].created_ns) {
                oldest_idx = idx;
            }
        }
        assert(idx == self.sessions_capacity);
        return oldest_idx;
    }

    fn find_oldest_non_priority_transport(self: *const Manager) ?u32 {
        assert(self.sessions.len == self.sessions_capacity);
        var oldest_idx: ?u32 = null;
        var idx: u32 = 0;
        while (idx < self.sessions_capacity) : (idx += 1) {
            const s = &self.sessions[idx];
            if (s.phase != .transport or self.is_priority_peer(&s.remote_public_key)) continue;
            if (oldest_idx == null or s.created_ns < self.sessions[oldest_idx.?].created_ns) {
                oldest_idx = idx;
            }
        }
        assert(idx == self.sessions_capacity);
        return oldest_idx;
    }

    fn find_oldest_non_priority_responding(self: *const Manager) ?u32 {
        assert(self.sessions.len == self.sessions_capacity);
        var oldest_idx: ?u32 = null;
        var idx: u32 = 0;
        while (idx < self.sessions_capacity) : (idx += 1) {
            const s = &self.sessions[idx];
            if (s.phase != .responding or self.is_priority_peer(&s.remote_public_key)) continue;
            if (oldest_idx == null or s.created_ns < self.sessions[oldest_idx.?].created_ns) {
                oldest_idx = idx;
            }
        }
        assert(idx == self.sessions_capacity);
        return oldest_idx;
    }

    fn can_admit_at_transport_cap(self: *const Manager, peer_key: *const PublicKey) bool {
        assert(self.transport_count <= self.config.max_transport_sessions);
        assert(self.priority_peers_len <= priority_peers_max);
        if (self.has_transport_by_public_key(peer_key)) {
            return true;
        }
        if (self.is_priority_peer(peer_key)) {
            return self.find_oldest_non_priority_transport() != null;
        }
        return false;
    }

    fn can_admit_at_responding_cap(self: *const Manager, peer_key: *const PublicKey) bool {
        assert(self.responding_count <= self.config.max_pending_accepted_sessions);
        assert(self.priority_peers_len <= priority_peers_max);
        if (!self.is_priority_peer(peer_key) and !self.has_transport_by_public_key(peer_key)) {
            return false;
        }
        return self.find_oldest_non_priority_responding() != null;
    }

    fn check_transport_admission(
        self: *const Manager,
        peer_key: *const PublicKey,
        remote_addr: SocketAddr,
    ) Error!void {
        assert(self.transport_count <= self.config.max_transport_sessions);
        if (self.transport_count >= self.config.max_transport_sessions and
            !self.can_admit_at_transport_cap(peer_key))
        {
            return error.TooManyTransportSessions;
        }
        const ip = remote_addr.ip;
        var distinct_peers: u32 = 0;
        var idx: u32 = 0;
        while (idx < self.sessions_capacity) : (idx += 1) {
            const s = &self.sessions[idx];
            if (s.phase != .transport or !s.remote_addr.ip.eql(ip)) continue;
            if (s.remote_public_key.eql(peer_key)) {
                return;
            }
            if (!self.has_earlier_transport_key_on_ip(idx, ip, &s.remote_public_key)) {
                distinct_peers += 1;
            }
        }
        assert(distinct_peers <= self.transport_count);
        if (distinct_peers >= self.config.max_established_peers_per_ip) {
            return error.TooManyEstablishedPeersForIp;
        }
    }

    fn has_earlier_transport_key_on_ip(
        self: *const Manager,
        limit_idx: u32,
        ip: IpAddr,
        key: *const PublicKey,
    ) bool {
        assert(limit_idx <= self.sessions_capacity);
        var j: u32 = 0;
        while (j < limit_idx) : (j += 1) {
            const other = &self.sessions[j];
            if (other.phase == .transport and
                other.remote_addr.ip.eql(ip) and
                other.remote_public_key.eql(key))
            {
                return true;
            }
        }
        assert(j == limit_idx);
        return false;
    }

    fn terminate_slot(self: *Manager, slot: *SessionSlot) void {
        assert(slot.phase != .empty);
        switch (slot.phase) {
            .initiating => {
                assert(self.initiating_count > 0);
                self.initiating_count -= 1;
            },
            .responding => {
                assert(self.responding_count > 0);
                self.responding_count -= 1;
            },
            .transport => {
                assert(self.transport_count > 0);
                self.transport_count -= 1;
            },
            .empty => unreachable,
        }
        slot.clear();
        assert(slot.phase == .empty);
    }

    fn apply_load_filter(
        self: *Manager,
        kind: HandshakeKind,
        remote_addr: SocketAddr,
        sender_index: u32,
        mac2_input: []const u8,
        mac1: *const [messages.mac_tag_bytes]u8,
        mac2: *const [messages.mac_tag_bytes]u8,
        now_ns: u64,
        allow_at_cap: bool,
    ) FilterAction {
        assert(mac2_input.len > 0);
        assert(self.config.cookie_refresh_duration_ns >= ns_per_sec);
        const at_transport_cap = self.transport_count >= self.config.max_transport_sessions;
        if (at_transport_cap and !allow_at_cap) {
            return .drop;
        }
        if (kind == .initiation and
            self.responding_count >= self.config.max_pending_accepted_sessions and
            self.find_oldest_non_priority_responding() == null)
        {
            return .drop;
        }

        const ip = remote_addr.ip;
        const window_ns = self.config.ip_rate_limit_window_ns;
        const time_counter = @divFloor(now_ns, self.config.cookie_refresh_duration_ns);
        const cookie_valid = if (protocol.verify_cookie(
            &self.cookie_secret,
            time_counter,
            ip,
            &self.local_static_key.public_key,
            mac2_input,
            mac2,
        )) true else |_| false;

        if (cookie_valid) {
            if (self.cookie_verified_counter >= self.config.handshake_cookie_verified_rate_limit) {
                return .drop;
            }
            if (self.ip_history.is_rate_limited(ip, now_ns, window_ns)) {
                return .drop;
            }
            self.ip_history.record(ip, now_ns);
            self.cookie_verified_counter += 1;
            return .pass;
        }

        return self.apply_unverified_load_filter(
            kind,
            remote_addr,
            sender_index,
            time_counter,
            mac1,
            now_ns,
            at_transport_cap,
        );
    }

    fn apply_unverified_load_filter(
        self: *Manager,
        kind: HandshakeKind,
        remote_addr: SocketAddr,
        sender_index: u32,
        time_counter: u64,
        mac1: *const [messages.mac_tag_bytes]u8,
        now_ns: u64,
        at_transport_cap: bool,
    ) FilterAction {
        assert(mac1.len == messages.mac_tag_bytes);
        const ip = remote_addr.ip;
        const window_ns = self.config.ip_rate_limit_window_ns;
        const responding_threshold = @max(
            @as(u32, 1),
            @divFloor(self.config.max_pending_accepted_sessions, 2),
        );
        // DIV-019 / DIV-020: require cookies under cap pressure or rate limits.
        const under_cap_pressure = kind == .initiation and
            (at_transport_cap or self.responding_count >= responding_threshold);
        const unverified_ip_limited = kind == .initiation and
            self.unverified_ip_history.is_rate_limited(ip, now_ns, window_ns);
        const global_unverified_limited =
            self.cookie_unverified_counter >= self.config.handshake_cookie_unverified_rate_limit;
        if (under_cap_pressure or global_unverified_limited or unverified_ip_limited) {
            if (self.enqueue_cookie_reply(remote_addr, sender_index, time_counter, mac1, now_ns)) {
                return .send_cookie;
            }
            return .drop;
        }

        if (kind == .initiation) {
            self.unverified_ip_history.record(ip, now_ns);
        }
        self.cookie_unverified_counter += 1;
        assert(self.cookie_unverified_counter <=
            self.config.handshake_cookie_unverified_rate_limit);
        return .pass;
    }

    fn enqueue_cookie_reply(
        self: *Manager,
        remote_addr: SocketAddr,
        sender_index: u32,
        time_counter: u64,
        mac1: *const [messages.mac_tag_bytes]u8,
        now_ns: u64,
    ) bool {
        assert(mac1.len == messages.mac_tag_bytes);
        assert(self.config.handshake_rate_reset_interval_ns > 0);
        // DIV-020: bound CookieReply emissions per window even when outbound_queue is flushed.
        if (now_ns -| self.cookie_rate_window_start_ns >=
            self.config.handshake_rate_reset_interval_ns)
        {
            self.cookie_replies_sent = 0;
            self.cookie_rate_window_start_ns = now_ns;
        }
        const cookie_rate_limit = if (self.config.handshake_cookie_unverified_rate_limit > 0)
            self.config.handshake_cookie_unverified_rate_limit
        else
            self.config.handshake_cookie_verified_rate_limit;
        if (self.cookie_replies_sent >= cookie_rate_limit) {
            return false;
        }
        // DIV-020: reserve half of outbound_queue exclusively for handshakes and keepalives.
        const cookie_queue_limit = @divFloor(self.outbound_queue.capacity, 2);
        if (self.outbound_queue.len() >= cookie_queue_limit) {
            return false;
        }
        const cookie = protocol.generate_cookie(
            &self.cookie_secret,
            time_counter,
            remote_addr.ip,
        );
        const nonce_counter = self.cookie_nonce;
        self.cookie_nonce +%= 1;
        const reply = protocol.send_cookie_reply(
            &self.nonce_secret,
            nonce_counter,
            &self.local_static_key.public_key,
            sender_index,
            mac1,
            &cookie,
        );
        var wire: [messages.cookie_reply_bytes]u8 = undefined;
        reply.encode(&wire);
        assert(wire[0] == messages.type_cookie_reply);
        self.outbound_queue.push(remote_addr, &wire) catch return false;
        self.cookie_replies_sent += 1;
        assert(self.cookie_replies_sent <= cookie_rate_limit);
        return true;
    }

    fn check_connect_rate_limit(self: *Manager, now_ns: u64) Error!void {
        assert(self.config.connect_rate_reset_interval_ns > 0);
        if (now_ns -| self.connect_rate_last_reset_ns >=
            self.config.connect_rate_reset_interval_ns)
        {
            self.connect_rate_counter = 0;
            self.connect_rate_last_reset_ns = now_ns;
        }
        if (self.connect_rate_counter >= self.config.connect_rate_limit) {
            return error.ConnectRateLimited;
        }
        self.connect_rate_counter += 1;
        assert(self.connect_rate_counter <= self.config.connect_rate_limit);
    }

    fn add_jitter(self: *Manager, base_ns: u64, jitter_ns: u64) u64 {
        assert(base_ns > 0);
        if (jitter_ns == 0) {
            return base_ns;
        }
        const jitter_ms = @divFloor(jitter_ns, ns_per_ms);
        const offset_ms = self.prng.int_inclusive(u64, jitter_ms);
        const result = base_ns + (offset_ms * ns_per_ms);
        assert(result >= base_ns);
        return result;
    }

    fn find_empty_slot(self: *const Manager) ?u32 {
        assert(self.sessions.len == self.sessions_capacity);
        var idx: u32 = 0;
        while (idx < self.sessions_capacity) : (idx += 1) {
            if (self.sessions[idx].phase == .empty) {
                return idx;
            }
        }
        assert(idx == self.sessions_capacity);
        return null;
    }

    fn find_slot_by_index(self: *const Manager, local_index: u32, phase: SessionPhase) ?u32 {
        assert(phase != .empty);
        var idx: u32 = 0;
        while (idx < self.sessions_capacity) : (idx += 1) {
            const s = &self.sessions[idx];
            if (s.phase == phase and s.local_index == local_index) {
                return idx;
            }
        }
        assert(idx == self.sessions_capacity);
        return null;
    }

    fn allocate_session_index(self: *Manager) ?u32 {
        assert(self.sessions.len == self.sessions_capacity);
        const attempts_max: u32 = self.sessions_capacity + 1;
        var attempt: u32 = 0;
        while (attempt < attempts_max) : (attempt += 1) {
            const candidate = self.next_session_index;
            self.next_session_index +%= 1;
            if (!self.is_session_index_active(candidate)) {
                return candidate;
            }
        }
        assert(attempt == attempts_max);
        return null;
    }

    fn is_session_index_active(self: *const Manager, local_index: u32) bool {
        assert(self.sessions.len == self.sessions_capacity);
        var idx: u32 = 0;
        while (idx < self.sessions_capacity) : (idx += 1) {
            const s = &self.sessions[idx];
            if (s.phase != .empty and s.local_index == local_index) {
                return true;
            }
        }
        assert(idx == self.sessions_capacity);
        return false;
    }

    fn find_latest_transport_by_public_key(
        self: *const Manager,
        peer_key: *const PublicKey,
    ) ?u32 {
        assert(self.sessions.len == self.sessions_capacity);
        var best: ?u32 = null;
        var idx: u32 = 0;
        while (idx < self.sessions_capacity) : (idx += 1) {
            const s = &self.sessions[idx];
            if (s.phase != .transport or !s.remote_public_key.eql(peer_key)) continue;
            if (is_newer_transport(self.sessions, idx, best)) {
                best = idx;
            }
        }
        assert(idx == self.sessions_capacity);
        return best;
    }

    fn find_latest_transport_by_socket(self: *const Manager, addr: SocketAddr) ?u32 {
        assert(self.sessions.len == self.sessions_capacity);
        var best: ?u32 = null;
        var idx: u32 = 0;
        while (idx < self.sessions_capacity) : (idx += 1) {
            const s = &self.sessions[idx];
            if (s.phase != .transport or !s.remote_addr.eql(addr)) continue;
            if (is_newer_transport(self.sessions, idx, best)) {
                best = idx;
            }
        }
        assert(idx == self.sessions_capacity);
        return best;
    }
};

fn is_newer_transport(sessions: []const SessionSlot, candidate_idx: u32, best_opt: ?u32) bool {
    assert(candidate_idx < sessions.len);
    const best_idx = best_opt orelse return true;
    assert(best_idx < sessions.len);
    const cand = &sessions[candidate_idx];
    const best = &sessions[best_idx];
    if (cand.created_ns != best.created_ns) {
        return cand.created_ns > best.created_ns;
    }
    if (cand.is_initiator != best.is_initiator) {
        return cand.is_initiator;
    }
    return cand.local_index > best.local_index;
}

fn deadline_reached(deadline_opt: ?u64, now_ns: u64) bool {
    const deadline = deadline_opt orelse return false;
    const reached = deadline <= now_ns;
    assert(reached == (deadline <= now_ns));
    return reached;
}

fn next_retry_attempts(current: u64) ?u64 {
    if (current == retry_always) {
        assert(current == std.math.maxInt(u64));
        return retry_always;
    }
    if (current == 0) {
        assert(current == 0);
        return null;
    }
    const next = current - 1;
    assert(next < current);
    return next;
}

const TestPeer = struct {
    backing: [256 * 1024]u8 align(16),
    static_alloc: stdx.StaticAllocator,
    prng: stdx.Prng,
    keypair: KeyPair,
    addr: SocketAddr,
    manager: Manager,

    fn init(
        target: *TestPeer,
        seed: u64,
        clock: *stdx.Clock,
        addr: SocketAddr,
        config: Config,
    ) !void {
        assert(@intFromPtr(target) != 0);
        target.static_alloc.init(&target.backing);
        target.prng = stdx.Prng.from_seed(seed);
        target.keypair = KeyPair.generate(&target.prng);
        target.addr = addr;
        try target.manager.init(target.static_alloc.allocator(), .{
            .config = config,
            .local_static_key = target.keypair,
            .clock = clock,
            .prng = &target.prng,
        });
        target.static_alloc.seal();
        assert(target.static_alloc.is_sealed());
    }
};

fn pump_outbound(from: *TestPeer, to: *TestPeer) !u32 {
    var delivered: u32 = 0;
    const limit: u32 = 32;
    while (delivered < limit) {
        var pkt = from.manager.next_outbound_packet() orelse break;
        const buf = pkt.bytes[0..pkt.len];
        _ = try to.manager.dispatch_packet(buf, from.addr);
        delivered += 1;
    }
    assert(delivered <= limit);
    return delivered;
}

test "two-peer handshake encrypted data keepalive and replay rejection under sealed static alloc" {
    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var cfg = Config.default_small();
    cfg.session_timeout_jitter_ns = 0;
    cfg.keepalive_jitter_ns = 0;

    var alice: TestPeer = undefined;
    try alice.init(101, &clock, SocketAddr.init_v4(.{ 10, 0, 0, 1 }, 8001), cfg);
    var bob: TestPeer = undefined;
    try bob.init(202, &clock, SocketAddr.init_v4(.{ 10, 0, 0, 2 }, 8002), cfg);

    // Alice initiates -> Bob accepts -> Alice completes & sends initial keepalive -> Bob promotes.
    _ = try alice.manager.connect(&bob.keypair.public_key, bob.addr, 3);
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &alice));
    try std.testing.expect(alice.manager.has_transport_by_public_key(&bob.keypair.public_key));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));
    try std.testing.expect(bob.manager.has_transport_by_public_key(&alice.keypair.public_key));

    // Bidirectional encrypted data packet roundtrip.
    var wire: [messages.data_packet_header_bytes + 18]u8 = undefined;
    @memcpy(wire[messages.data_packet_header_bytes..], "hello monad world!");
    try alice.manager.encrypt_packet_by_public_key(&bob.keypair.public_key, &wire);

    var replay_copy = wire;
    const recv = try bob.manager.dispatch_packet(&wire, alice.addr);
    try std.testing.expect(recv == .data);
    try std.testing.expectEqualStrings("hello monad world!", recv.data.plaintext);
    try std.testing.expect(recv.data.remote_public_key.eql(&alice.keypair.public_key));

    // Replaying the exact same data packet must be rejected by ReplayFilter.
    try std.testing.expectError(
        error.NonceDuplicate,
        bob.manager.dispatch_packet(&replay_copy, alice.addr),
    );

    // Advance past keepalive_interval so Bob emits a keepalive packet and Alice accepts it.
    clock.advance_ms(3_500);
    bob.manager.tick();
    try std.testing.expectEqual(@as(u32, 1), bob.manager.outbound_queue_len());
    var keepalive_pkt = bob.manager.next_outbound_packet().?;
    const ka_res = try alice.manager.dispatch_packet(
        keepalive_pkt.bytes[0..keepalive_pkt.len],
        bob.addr,
    );
    try std.testing.expect(ka_res == .keepalive);
    try std.testing.expect(ka_res.keepalive.eql(&bob.keypair.public_key));
}

test "cookie challenge under load completes authenticated retry handshake" {
    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var alice_cfg = Config.default_small();
    alice_cfg.session_timeout_jitter_ns = 0;

    var bob_cfg = Config.default_small();
    bob_cfg.session_timeout_jitter_ns = 0;
    // Force immediate cookie challenge on unverified initiations.
    bob_cfg.handshake_cookie_unverified_rate_limit = 0;
    bob_cfg.handshake_cookie_verified_rate_limit = 10;

    var alice: TestPeer = undefined;
    try alice.init(301, &clock, SocketAddr.init_v4(.{ 192, 168, 1, 10 }, 9001), alice_cfg);
    var bob: TestPeer = undefined;
    try bob.init(402, &clock, SocketAddr.init_v4(.{ 192, 168, 1, 20 }, 9002), bob_cfg);

    _ = try alice.manager.connect(&bob.keypair.public_key, bob.addr, 2);
    var init_pkt = alice.manager.next_outbound_packet().?;
    const bob_res = try bob.manager.dispatch_packet(init_pkt.bytes[0..init_pkt.len], alice.addr);
    try std.testing.expect(bob_res == .cookie_challenged);

    // Bob sent a CookieReply; Alice processes it and caches Bob's cookie.
    var cookie_pkt = bob.manager.next_outbound_packet().?;
    const alice_cookie_res = try alice.manager.dispatch_packet(
        cookie_pkt.bytes[0..cookie_pkt.len],
        bob.addr,
    );
    try std.testing.expect(alice_cookie_res == .cookie_accepted);
    try std.testing.expect(alice_cookie_res.cookie_accepted);

    // Advance clock past initiation_timeout so Alice automatically retries WITH MAC2 cookie!
    clock.advance_ms(2_100);
    alice.manager.tick();
    try std.testing.expectEqual(@as(u32, 1), alice.manager.outbound_queue_len());

    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &alice));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));
    try std.testing.expect(alice.manager.has_transport_by_public_key(&bob.keypair.public_key));
    try std.testing.expect(bob.manager.has_transport_by_public_key(&alice.keypair.public_key));
}

test "rekey rotation and DIV-007 peer max tai64n retained across session expiry" {
    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var cfg = Config.default_small();
    cfg.session_timeout_ns = 10 * ns_per_sec;
    cfg.session_timeout_jitter_ns = 0;
    cfg.rekey_interval_ns = 4 * ns_per_sec;
    cfg.rekey_jitter_ns = 0;
    cfg.ip_rate_limit_window_ns = 1 * ns_per_sec;
    cfg.max_session_duration_ns = 8 * ns_per_sec;
    cfg.gc_idle_timeout_ns = 30 * ns_per_sec;

    var alice: TestPeer = undefined;
    try alice.init(501, &clock, SocketAddr.init_v4(.{ 10, 1, 0, 1 }, 7001), cfg);
    var bob: TestPeer = undefined;
    try bob.init(602, &clock, SocketAddr.init_v4(.{ 10, 1, 0, 2 }, 7002), cfg);

    // Establish initial session and save the raw initiation packet for replay test later.
    _ = try alice.manager.connect(&bob.keypair.public_key, bob.addr, 0);
    var first_init = alice.manager.next_outbound_packet().?;
    var saved_old_init = first_init;

    const accepted = try bob.manager.dispatch_packet(
        first_init.bytes[0..first_init.len],
        alice.addr,
    );
    try std.testing.expect(accepted == .handshake_accepted);
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &alice));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));
    try std.testing.expectEqual(@as(u32, 1), alice.manager.transport_sessions_count());

    // Advance past keepalive (3s) and rekey_interval (4s): Alice emits keepalive + rekey init.
    clock.advance_ms(4_500);
    alice.manager.tick();
    try std.testing.expectEqual(@as(u32, 2), try pump_outbound(&alice, &bob));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &alice));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));
    try std.testing.expectEqual(@as(u32, 2), alice.manager.transport_sessions_count());
    try std.testing.expectEqual(@as(u32, 2), bob.manager.transport_sessions_count());

    // Advance past max_session_duration of BOTH sessions so all sessions expire completely.
    clock.advance_ms(15_000);
    alice.manager.tick();
    bob.manager.tick();
    try std.testing.expectEqual(@as(u32, 0), alice.manager.transport_sessions_count());
    try std.testing.expectEqual(@as(u32, 0), bob.manager.transport_sessions_count());

    // DIV-007: Bob MUST still reject replay of Alice's old HandshakeInitiation even after expiry!
    try std.testing.expect(bob.manager.get_peer_max_timestamp(&alice.keypair.public_key) != null);
    try std.testing.expectError(
        error.TimestampReplay,
        bob.manager.dispatch_packet(saved_old_init.bytes[0..saved_old_init.len], alice.addr),
    );
}

test "DIV-006 bounded outbound queue and pending initiation limits enforced" {
    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var cfg = Config.default_small();
    cfg.max_pending_initiated_sessions = 2;
    cfg.outbound_queue_capacity = 2;
    cfg.connect_rate_limit = 10;

    var alice: TestPeer = undefined;
    try alice.init(701, &clock, SocketAddr.init_v4(.{ 10, 2, 0, 1 }, 6001), cfg);
    var peer_prng = stdx.Prng.from_seed(702);
    const p1 = KeyPair.generate(&peer_prng).public_key;
    const p2 = KeyPair.generate(&peer_prng).public_key;
    const p3 = KeyPair.generate(&peer_prng).public_key;

    _ = try alice.manager.connect(&p1, SocketAddr.init_v4(.{ 10, 2, 0, 2 }, 6002), 0);
    _ = try alice.manager.connect(&p2, SocketAddr.init_v4(.{ 10, 2, 0, 3 }, 6003), 0);
    try std.testing.expectError(
        error.TooManyInitiatedSessions,
        alice.manager.connect(&p3, SocketAddr.init_v4(.{ 10, 2, 0, 4 }, 6004), 0),
    );
    try std.testing.expectEqual(@as(u32, 2), alice.manager.outbound_queue_len());
}

test "rekey succeeds without deadlock when transport_count equals max_transport_sessions" {
    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var cfg = Config.default_small();
    cfg.max_transport_sessions = 1;
    cfg.session_timeout_jitter_ns = 0;
    cfg.rekey_interval_ns = 4 * ns_per_sec;
    cfg.rekey_jitter_ns = 0;
    cfg.ip_rate_limit_window_ns = 1 * ns_per_sec;
    cfg.keepalive_interval_ns = 3 * ns_per_sec;
    cfg.keepalive_jitter_ns = 0;

    var alice: TestPeer = undefined;
    var bob: TestPeer = undefined;
    try alice.init(801, &clock, SocketAddr.init_v4(.{ 10, 3, 0, 1 }, 7001), cfg);
    try bob.init(802, &clock, SocketAddr.init_v4(.{ 10, 3, 0, 2 }, 7002), cfg);

    _ = try alice.manager.connect(&bob.keypair.public_key, bob.addr, 2);
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &alice));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));
    try std.testing.expectEqual(@as(u32, 1), alice.manager.transport_sessions_count());
    try std.testing.expectEqual(@as(u32, 1), bob.manager.transport_sessions_count());

    clock.advance_ms(4_500);
    alice.manager.tick();
    try std.testing.expectEqual(@as(u32, 2), try pump_outbound(&alice, &bob));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &alice));

    clock.advance_ms(2_100);
    alice.manager.tick();
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &alice));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));
    try std.testing.expectEqual(@as(u32, 1), alice.manager.transport_sessions_count());
    try std.testing.expectEqual(@as(u32, 1), bob.manager.transport_sessions_count());

    var wire: [32 + 12]u8 = undefined;
    @memcpy(wire[32..], "rekeyed-data");
    try alice.manager.encrypt_packet_by_public_key(&bob.keypair.public_key, &wire);
    const res = try bob.manager.dispatch_packet(&wire, alice.addr);
    try std.testing.expectEqualStrings("rekeyed-data", res.data.plaintext);
}

test "DIV-019 cross-role rekey succeeds at max_transport_sessions = 1" {
    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var cfg = Config.default_small();
    cfg.max_transport_sessions = 1;
    cfg.ip_rate_limit_window_ns = 1 * ns_per_sec;
    cfg.session_timeout_jitter_ns = 0;

    var alice: TestPeer = undefined;
    var bob: TestPeer = undefined;
    try alice.init(901, &clock, SocketAddr.init_v4(.{ 10, 4, 0, 1 }, 7101), cfg);
    try bob.init(902, &clock, SocketAddr.init_v4(.{ 10, 4, 0, 2 }, 7102), cfg);

    _ = try alice.manager.connect(&bob.keypair.public_key, bob.addr, 2);
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &alice));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));
    try std.testing.expectEqual(@as(u32, 1), alice.manager.transport_sessions_count());
    try std.testing.expectEqual(@as(u32, 1), bob.manager.transport_sessions_count());

    clock.advance_ms(2_000);
    _ = try bob.manager.connect(&alice.keypair.public_key, alice.addr, 2);
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &alice));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));

    clock.advance_ms(2_100);
    bob.manager.tick();
    try std.testing.expectEqual(@as(u32, 2), try pump_outbound(&bob, &alice));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&alice, &bob));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &alice));
    try std.testing.expectEqual(@as(u32, 1), alice.manager.transport_sessions_count());
    try std.testing.expectEqual(@as(u32, 1), bob.manager.transport_sessions_count());

    var wire: [32 + 10]u8 = undefined;
    @memcpy(wire[32..], "cross-role");
    try bob.manager.encrypt_packet_by_public_key(&alice.keypair.public_key, &wire);
    const recv = try alice.manager.dispatch_packet(&wire, bob.addr);
    try std.testing.expectEqualStrings("cross-role", recv.data.plaintext);
}

test "DIV-019 priority peer admission evicts non-priority session at max_transport_sessions = 1" {
    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var cfg = Config.default_small();
    cfg.max_transport_sessions = 1;
    cfg.session_timeout_jitter_ns = 0;

    var bob: TestPeer = undefined;
    var eve: TestPeer = undefined;
    var mallory: TestPeer = undefined;
    var validator: TestPeer = undefined;
    try bob.init(911, &clock, SocketAddr.init_v4(.{ 10, 5, 0, 1 }, 7201), cfg);
    try eve.init(912, &clock, SocketAddr.init_v4(.{ 10, 5, 0, 2 }, 7202), cfg);
    try mallory.init(913, &clock, SocketAddr.init_v4(.{ 10, 5, 0, 3 }, 7203), cfg);
    try validator.init(914, &clock, SocketAddr.init_v4(.{ 10, 5, 0, 4 }, 7204), cfg);

    bob.manager.set_priority_peers(&.{validator.keypair.public_key});
    try std.testing.expect(bob.manager.is_priority_peer(&validator.keypair.public_key));
    try std.testing.expect(!bob.manager.is_priority_peer(&eve.keypair.public_key));

    _ = try eve.manager.connect(&bob.keypair.public_key, bob.addr, 0);
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&eve, &bob));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &eve));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&eve, &bob));
    try std.testing.expect(bob.manager.has_transport_by_public_key(&eve.keypair.public_key));

    _ = try mallory.manager.connect(&bob.keypair.public_key, bob.addr, 2);
    var mallory_init = mallory.manager.next_outbound_packet().?;
    const mallory_unverified = try bob.manager.dispatch_packet(
        mallory_init.bytes[0..mallory_init.len],
        mallory.addr,
    );
    try std.testing.expect(mallory_unverified == .cookie_challenged);
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &mallory));

    clock.advance_ms(2_100);
    mallory.manager.tick();
    var mallory_verified = mallory.manager.next_outbound_packet().?;
    try std.testing.expectError(
        error.TooManyTransportSessions,
        bob.manager.dispatch_packet(mallory_verified.bytes[0..mallory_verified.len], mallory.addr),
    );
    try std.testing.expect(bob.manager.has_transport_by_public_key(&eve.keypair.public_key));

    _ = try validator.manager.connect(&bob.keypair.public_key, bob.addr, 2);
    var val_unverified = validator.manager.next_outbound_packet().?;
    const val_challenge = try bob.manager.dispatch_packet(
        val_unverified.bytes[0..val_unverified.len],
        validator.addr,
    );
    try std.testing.expect(val_challenge == .cookie_challenged);
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &validator));

    clock.advance_ms(2_100);
    validator.manager.tick();
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&validator, &bob));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &validator));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&validator, &bob));
    try std.testing.expectEqual(@as(u32, 1), bob.manager.transport_sessions_count());
    try std.testing.expect(bob.manager.has_transport_by_public_key(&validator.keypair.public_key));
    try std.testing.expect(!bob.manager.has_transport_by_public_key(&eve.keypair.public_key));
}

test "DIV-020 spoofed HandshakeResponse with unknown receiver_index skips load filter" {
    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var cfg_under_load = Config.default_small();
    cfg_under_load.handshake_cookie_unverified_rate_limit = 0;

    var cfg_normal = Config.default_small();
    cfg_normal.handshake_cookie_unverified_rate_limit = 10;

    var bob_load: TestPeer = undefined;
    var bob_norm: TestPeer = undefined;
    try bob_load.init(921, &clock, SocketAddr.init_v4(.{ 10, 6, 0, 1 }, 7301), cfg_under_load);
    try bob_norm.init(922, &clock, SocketAddr.init_v4(.{ 10, 6, 0, 2 }, 7302), cfg_normal);

    const attacker_addr = SocketAddr.init_v4(.{ 10, 6, 0, 99 }, 9999);
    const targets = [_]*TestPeer{ &bob_load, &bob_norm };
    for (targets) |victim| {
        var resp = HandshakeResponse{
            .sender_index = 42,
            .receiver_index = 0xdeadbeef,
        };
        var wire: [messages.handshake_response_bytes]u8 = undefined;
        resp.encode(&wire);
        resp.mac1 = protocol.compute_mac1(
            &victim.keypair.public_key,
            wire[0..messages.handshake_response_mac1_offset],
        );
        resp.encode(&wire);

        try std.testing.expectError(
            error.SessionNotFound,
            victim.manager.dispatch_packet(&wire, attacker_addr),
        );
        try std.testing.expectEqual(@as(u32, 0), victim.manager.outbound_queue_len());
        try std.testing.expectEqual(@as(u64, 0), victim.manager.cookie_unverified_counter);
    }
}

test "DIV-020 single-IP unverified flood caps CookieReply at half outbound queue" {
    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var cfg = Config.default_small();
    cfg.outbound_queue_capacity = 8;
    cfg.handshake_cookie_unverified_rate_limit = 500;
    cfg.ip_rate_limit_window_ns = 10 * ns_per_sec;

    var bob: TestPeer = undefined;
    var attacker: TestPeer = undefined;
    var legit: TestPeer = undefined;
    try bob.init(931, &clock, SocketAddr.init_v4(.{ 10, 7, 0, 1 }, 7401), cfg);
    try attacker.init(932, &clock, SocketAddr.init_v4(.{ 10, 7, 0, 2 }, 7402), cfg);
    try legit.init(933, &clock, SocketAddr.init_v4(.{ 10, 7, 0, 3 }, 7403), cfg);

    var cookie_count: u32 = 0;
    var dropped_count: u32 = 0;
    var i: u32 = 0;
    while (i < 12) : (i += 1) {
        const ts = Tai64N.from_unix_secs(1_700_000_000 + i, 0);
        const init_res = protocol.send_handshake_init(
            &attacker.prng,
            ts,
            i + 1,
            &attacker.keypair,
            &bob.keypair.public_key,
            null,
        );
        var wire: [messages.handshake_initiation_bytes]u8 = undefined;
        init_res.message.encode(&wire);
        const res = try bob.manager.dispatch_packet(&wire, attacker.addr);
        switch (res) {
            .handshake_accepted => try std.testing.expectEqual(@as(u32, 0), i),
            .cookie_challenged => cookie_count += 1,
            .dropped_under_load => dropped_count += 1,
            else => unreachable,
        }
    }

    try std.testing.expectEqual(@as(u64, 1), bob.manager.cookie_unverified_counter);
    try std.testing.expectEqual(@as(u32, 3), cookie_count);
    try std.testing.expectEqual(@as(u32, 8), dropped_count);
    try std.testing.expectEqual(@as(u32, 4), bob.manager.outbound_queue_len());

    _ = try bob.manager.connect(&legit.keypair.public_key, legit.addr, 0);
    try std.testing.expectEqual(@as(u32, 5), bob.manager.outbound_queue_len());

    _ = try legit.manager.connect(&bob.keypair.public_key, bob.addr, 0);
    var legit_init = legit.manager.next_outbound_packet().?;
    const legit_res = try bob.manager.dispatch_packet(
        legit_init.bytes[0..legit_init.len],
        legit.addr,
    );
    try std.testing.expect(legit_res == .handshake_accepted);
    try std.testing.expectEqual(@as(u32, 6), bob.manager.outbound_queue_len());
}

test "DIV-020 CookieReply per-window rate limit holds even when outbound queue is drained" {
    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var cfg = Config.default_small();
    cfg.outbound_queue_capacity = 64;
    cfg.handshake_cookie_unverified_rate_limit = 4;
    cfg.handshake_rate_reset_interval_ns = 1 * ns_per_sec;
    cfg.ip_rate_limit_window_ns = 10 * ns_per_sec;

    var bob: TestPeer = undefined;
    var attacker: TestPeer = undefined;
    try bob.init(941, &clock, SocketAddr.init_v4(.{ 10, 8, 0, 1 }, 7501), cfg);
    try attacker.init(942, &clock, SocketAddr.init_v4(.{ 10, 8, 0, 2 }, 7502), cfg);

    var cookie_count: u32 = 0;
    var dropped_count: u32 = 0;
    var i: u32 = 0;
    while (i < 12) : (i += 1) {
        const ts = Tai64N.from_unix_secs(1_700_000_000 + i, 0);
        const init_res = protocol.send_handshake_init(
            &attacker.prng,
            ts,
            i + 1,
            &attacker.keypair,
            &bob.keypair.public_key,
            null,
        );
        var wire: [messages.handshake_initiation_bytes]u8 = undefined;
        init_res.message.encode(&wire);
        const res = try bob.manager.dispatch_packet(&wire, attacker.addr);
        switch (res) {
            .handshake_accepted => try std.testing.expectEqual(@as(u32, 0), i),
            .cookie_challenged => cookie_count += 1,
            .dropped_under_load => dropped_count += 1,
            else => unreachable,
        }
        while (bob.manager.next_outbound_packet() != null) {}
        try std.testing.expectEqual(@as(u32, 0), bob.manager.outbound_queue_len());
    }

    try std.testing.expectEqual(@as(u32, 4), cookie_count);
    try std.testing.expectEqual(@as(u32, 7), dropped_count);

    clock.advance_ms(1_000);
    const ts_next = Tai64N.from_unix_secs(1_700_000_100, 0);
    const next_init = protocol.send_handshake_init(
        &attacker.prng,
        ts_next,
        99,
        &attacker.keypair,
        &bob.keypair.public_key,
        null,
    );
    var next_wire: [messages.handshake_initiation_bytes]u8 = undefined;
    next_init.message.encode(&next_wire);
    const after_reset = try bob.manager.dispatch_packet(&next_wire, attacker.addr);
    try std.testing.expect(after_reset == .cookie_challenged);
}

test "DIV-019 priority validator evicts attacker responding slot when responding cap is full" {
    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var cfg = Config.default_small();
    cfg.max_pending_accepted_sessions = 2;
    cfg.max_transport_sessions = 4;
    cfg.session_timeout_jitter_ns = 0;
    cfg.ip_rate_limit_window_ns = 1 * ns_per_sec;

    var bob: TestPeer = undefined;
    var att1: TestPeer = undefined;
    var att2: TestPeer = undefined;
    var att3: TestPeer = undefined;
    var validator: TestPeer = undefined;
    try bob.init(951, &clock, SocketAddr.init_v4(.{ 10, 9, 0, 1 }, 7601), cfg);
    try att1.init(952, &clock, SocketAddr.init_v4(.{ 10, 9, 0, 2 }, 7602), cfg);
    try att2.init(953, &clock, SocketAddr.init_v4(.{ 10, 9, 0, 3 }, 7603), cfg);
    try att3.init(954, &clock, SocketAddr.init_v4(.{ 10, 9, 0, 4 }, 7604), cfg);
    try validator.init(955, &clock, SocketAddr.init_v4(.{ 10, 9, 0, 5 }, 7605), cfg);

    bob.manager.set_priority_peers(&.{validator.keypair.public_key});

    _ = try att1.manager.connect(&bob.keypair.public_key, bob.addr, 0);
    var att1_pkt = att1.manager.next_outbound_packet().?;
    const r1 = try bob.manager.dispatch_packet(att1_pkt.bytes[0..att1_pkt.len], att1.addr);
    try std.testing.expect(r1 == .handshake_accepted);
    _ = bob.manager.next_outbound_packet();
    try std.testing.expectEqual(@as(u32, 1), bob.manager.pending_accepted_sessions_count());

    clock.advance_ms(100);
    _ = try att2.manager.connect(&bob.keypair.public_key, bob.addr, 2);
    var att2_unverified = att2.manager.next_outbound_packet().?;
    const r2_unv = try bob.manager.dispatch_packet(
        att2_unverified.bytes[0..att2_unverified.len],
        att2.addr,
    );
    try std.testing.expect(r2_unv == .cookie_challenged);
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &att2));

    clock.advance_ms(2_100);
    att2.manager.tick();
    var att2_verified = att2.manager.next_outbound_packet().?;
    const r2_ver = try bob.manager.dispatch_packet(
        att2_verified.bytes[0..att2_verified.len],
        att2.addr,
    );
    try std.testing.expect(r2_ver == .handshake_accepted);
    _ = bob.manager.next_outbound_packet();
    try std.testing.expectEqual(@as(u32, 2), bob.manager.pending_accepted_sessions_count());

    _ = try att3.manager.connect(&bob.keypair.public_key, bob.addr, 2);
    var att3_unv = att3.manager.next_outbound_packet().?;
    try std.testing.expect(
        (try bob.manager.dispatch_packet(att3_unv.bytes[0..att3_unv.len], att3.addr)) ==
            .cookie_challenged,
    );
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &att3));
    clock.advance_ms(2_100);
    att3.manager.tick();
    var att3_ver = att3.manager.next_outbound_packet().?;
    try std.testing.expectError(
        error.TooManyAcceptedSessions,
        bob.manager.dispatch_packet(att3_ver.bytes[0..att3_ver.len], att3.addr),
    );

    _ = try validator.manager.connect(&bob.keypair.public_key, bob.addr, 2);
    var val_unv = validator.manager.next_outbound_packet().?;
    try std.testing.expect(
        (try bob.manager.dispatch_packet(val_unv.bytes[0..val_unv.len], validator.addr)) ==
            .cookie_challenged,
    );
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &validator));
    clock.advance_ms(2_100);
    validator.manager.tick();
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&validator, &bob));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&bob, &validator));
    try std.testing.expectEqual(@as(u32, 1), try pump_outbound(&validator, &bob));
    try std.testing.expect(bob.manager.has_transport_by_public_key(&validator.keypair.public_key));
}
