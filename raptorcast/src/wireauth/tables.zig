const std = @import("std");
const stdx = @import("stdx");
const crypto = @import("crypto");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

const messages = @import("messages.zig");
const tai64 = @import("tai64.zig");

const PublicKey = crypto.PublicKey;
const Tai64N = tai64.Tai64N;
const IpAddr = messages.IpAddr;
const SocketAddr = messages.SocketAddr;

pub const outbound_packet_bytes_max: u32 = 160;

comptime {
    comptime_assert(outbound_packet_bytes_max >= messages.handshake_initiation_bytes);
    comptime_assert(outbound_packet_bytes_max >= messages.handshake_response_bytes);
    comptime_assert(outbound_packet_bytes_max >= messages.cookie_reply_bytes);
    comptime_assert(outbound_packet_bytes_max >= messages.data_packet_header_bytes);
}

pub const TableError = error{
    OutboundQueueFull,
    TimestampReplay,
};

pub const OutboundPacket = struct {
    remote_addr: SocketAddr,
    len: u16,
    bytes: [outbound_packet_bytes_max]u8,

    pub fn slice(self: *const OutboundPacket) []const u8 {
        assert(self.len <= outbound_packet_bytes_max);
        assert(self.len > 0);
        return self.bytes[0..self.len];
    }
};

/// Fixed-capacity static ring buffer for outbound WireAuth control packets (`DIV-006`).
pub const OutboundQueue = struct {
    entries: []OutboundPacket,
    capacity: u32,
    head: u32,
    count: u32,
    dropped_count: u64,

    pub fn init(
        target: *OutboundQueue,
        allocator: std.mem.Allocator,
        capacity: u32,
    ) std.mem.Allocator.Error!void {
        assert(capacity > 0);
        const entries = try allocator.alloc(OutboundPacket, capacity);
        target.* = .{
            .entries = entries,
            .capacity = capacity,
            .head = 0,
            .count = 0,
            .dropped_count = 0,
        };
        assert(target.entries.len == capacity);
        assert(target.count == 0);
    }

    pub fn len(self: *const OutboundQueue) u32 {
        assert(self.count <= self.capacity);
        assert(self.head < self.capacity);
        return self.count;
    }

    pub fn is_full(self: *const OutboundQueue) bool {
        assert(self.count <= self.capacity);
        assert(self.capacity > 0);
        return self.count == self.capacity;
    }

    pub fn push(
        self: *OutboundQueue,
        remote_addr: SocketAddr,
        payload: []const u8,
    ) TableError!void {
        assert(payload.len > 0);
        assert(payload.len <= outbound_packet_bytes_max);
        if (self.count >= self.capacity) {
            self.dropped_count += 1;
            return error.OutboundQueueFull;
        }
        const tail: u32 = @intCast((@as(u64, self.head) + self.count) % self.capacity);
        var slot = &self.entries[tail];
        slot.remote_addr = remote_addr;
        slot.len = @intCast(payload.len);
        @memcpy(slot.bytes[0..payload.len], payload);
        self.count += 1;
        assert(self.count <= self.capacity);
    }

    pub fn pop(self: *OutboundQueue) ?OutboundPacket {
        assert(self.count <= self.capacity);
        assert(self.head < self.capacity);
        if (self.count == 0) {
            return null;
        }
        const item = self.entries[self.head];
        self.head = if (self.head + 1 == self.capacity) 0 else self.head + 1;
        self.count -= 1;
        assert(item.len > 0);
        return item;
    }
};

pub const PeerTimestampEntry = struct {
    occupied: bool,
    public_key: PublicKey,
    max_timestamp: Tai64N,
    last_used_seq: u64,
};

/// Bounded static LRU table retaining per-peer max TAI64N independently of session lifetime
/// (`DIV-007`). Prevents replay of old `HandshakeInitiation` messages after session expiry.
pub const PeerTimestampTable = struct {
    entries: []PeerTimestampEntry,
    capacity: u32,
    seq: u64,

    pub fn init(
        target: *PeerTimestampTable,
        allocator: std.mem.Allocator,
        capacity: u32,
    ) std.mem.Allocator.Error!void {
        assert(capacity > 0);
        const entries = try allocator.alloc(PeerTimestampEntry, capacity);
        for (entries) |*entry| {
            entry.occupied = false;
            entry.last_used_seq = 0;
        }
        target.* = .{
            .entries = entries,
            .capacity = capacity,
            .seq = 0,
        };
        assert(target.entries.len == capacity);
    }

    pub fn get_max(self: *const PeerTimestampTable, peer_key: *const PublicKey) ?Tai64N {
        assert(self.entries.len == self.capacity);
        var index: u32 = 0;
        while (index < self.capacity) : (index += 1) {
            const entry = &self.entries[index];
            if (entry.occupied and entry.public_key.eql(peer_key)) {
                assert(entry.max_timestamp.nanoseconds < tai64.nanos_per_second);
                return entry.max_timestamp;
            }
        }
        assert(index == self.capacity);
        return null;
    }

    /// Rejects `timestamp <= stored` with `error.TimestampReplay`; otherwise records the newer
    /// timestamp using bounded LRU replacement.
    pub fn check_and_record(
        self: *PeerTimestampTable,
        peer_key: *const PublicKey,
        timestamp: *const Tai64N,
    ) TableError!void {
        assert(self.entries.len == self.capacity);
        assert(timestamp.nanoseconds < tai64.nanos_per_second);

        var free_slot: ?u32 = null;
        var lru_slot: u32 = 0;
        var lru_seq: u64 = std.math.maxInt(u64);

        var index: u32 = 0;
        while (index < self.capacity) : (index += 1) {
            const entry = &self.entries[index];
            if (entry.occupied) {
                if (entry.public_key.eql(peer_key)) {
                    if (!timestamp.is_greater_than(&entry.max_timestamp)) {
                        return error.TimestampReplay;
                    }
                    self.seq += 1;
                    entry.max_timestamp = timestamp.*;
                    entry.last_used_seq = self.seq;
                    return;
                }
                if (entry.last_used_seq < lru_seq) {
                    lru_seq = entry.last_used_seq;
                    lru_slot = index;
                }
            } else if (free_slot == null) {
                free_slot = index;
            }
        }

        const slot_idx = free_slot orelse lru_slot;
        self.seq += 1;
        self.entries[slot_idx] = .{
            .occupied = true,
            .public_key = peer_key.*,
            .max_timestamp = timestamp.*,
            .last_used_seq = self.seq,
        };
        assert(self.entries[slot_idx].occupied);
    }
};

pub const PeerCookieEntry = struct {
    occupied: bool,
    public_key: PublicKey,
    cookie: [messages.cookie_bytes]u8,
    last_used_seq: u64,
};

/// Bounded static LRU cache mapping peer public keys to received WireAuth cookies.
pub const PeerCookieTable = struct {
    entries: []PeerCookieEntry,
    capacity: u32,
    seq: u64,

    pub fn init(
        target: *PeerCookieTable,
        allocator: std.mem.Allocator,
        capacity: u32,
    ) std.mem.Allocator.Error!void {
        assert(capacity > 0);
        const entries = try allocator.alloc(PeerCookieEntry, capacity);
        for (entries) |*entry| {
            entry.occupied = false;
            entry.last_used_seq = 0;
        }
        target.* = .{
            .entries = entries,
            .capacity = capacity,
            .seq = 0,
        };
        assert(target.entries.len == capacity);
    }

    pub fn lookup(
        self: *PeerCookieTable,
        peer_key: *const PublicKey,
    ) ?[messages.cookie_bytes]u8 {
        assert(self.entries.len == self.capacity);
        var index: u32 = 0;
        while (index < self.capacity) : (index += 1) {
            const entry = &self.entries[index];
            if (entry.occupied and entry.public_key.eql(peer_key)) {
                self.seq += 1;
                entry.last_used_seq = self.seq;
                assert(entry.cookie.len == messages.cookie_bytes);
                return entry.cookie;
            }
        }
        assert(index == self.capacity);
        return null;
    }

    pub fn store(
        self: *PeerCookieTable,
        peer_key: *const PublicKey,
        cookie: *const [messages.cookie_bytes]u8,
    ) void {
        assert(self.entries.len == self.capacity);
        var free_slot: ?u32 = null;
        var lru_slot: u32 = 0;
        var lru_seq: u64 = std.math.maxInt(u64);

        var index: u32 = 0;
        while (index < self.capacity) : (index += 1) {
            const entry = &self.entries[index];
            if (entry.occupied) {
                if (entry.public_key.eql(peer_key)) {
                    self.seq += 1;
                    entry.cookie = cookie.*;
                    entry.last_used_seq = self.seq;
                    return;
                }
                if (entry.last_used_seq < lru_seq) {
                    lru_seq = entry.last_used_seq;
                    lru_slot = index;
                }
            } else if (free_slot == null) {
                free_slot = index;
            }
        }

        const slot_idx = free_slot orelse lru_slot;
        self.seq += 1;
        self.entries[slot_idx] = .{
            .occupied = true,
            .public_key = peer_key.*,
            .cookie = cookie.*,
            .last_used_seq = self.seq,
        };
        assert(self.entries[slot_idx].occupied);
    }
};

pub const IpHistoryEntry = struct {
    occupied: bool,
    ip: IpAddr,
    last_request_ns: u64,
    last_used_seq: u64,
};

/// Bounded static LRU table tracking recent cookie-verified handshake timestamps per IP.
pub const IpHistoryTable = struct {
    entries: []IpHistoryEntry,
    capacity: u32,
    seq: u64,

    pub fn init(
        target: *IpHistoryTable,
        allocator: std.mem.Allocator,
        capacity: u32,
    ) std.mem.Allocator.Error!void {
        assert(capacity > 0);
        const entries = try allocator.alloc(IpHistoryEntry, capacity);
        for (entries) |*entry| {
            entry.occupied = false;
            entry.last_request_ns = 0;
            entry.last_used_seq = 0;
        }
        target.* = .{
            .entries = entries,
            .capacity = capacity,
            .seq = 0,
        };
        assert(target.entries.len == capacity);
    }

    pub fn is_rate_limited(
        self: *const IpHistoryTable,
        ip: IpAddr,
        now_ns: u64,
        window_ns: u64,
    ) bool {
        assert(self.entries.len == self.capacity);
        const window_start = now_ns -| window_ns;
        var index: u32 = 0;
        while (index < self.capacity) : (index += 1) {
            const entry = &self.entries[index];
            if (entry.occupied and entry.ip.eql(ip)) {
                assert(entry.last_used_seq > 0);
                return entry.last_request_ns >= window_start;
            }
        }
        assert(index == self.capacity);
        return false;
    }

    pub fn record(self: *IpHistoryTable, ip: IpAddr, now_ns: u64) void {
        assert(self.entries.len == self.capacity);
        var free_slot: ?u32 = null;
        var lru_slot: u32 = 0;
        var lru_seq: u64 = std.math.maxInt(u64);

        var index: u32 = 0;
        while (index < self.capacity) : (index += 1) {
            const entry = &self.entries[index];
            if (entry.occupied) {
                if (entry.ip.eql(ip)) {
                    self.seq += 1;
                    entry.last_request_ns = now_ns;
                    entry.last_used_seq = self.seq;
                    return;
                }
                if (entry.last_used_seq < lru_seq) {
                    lru_seq = entry.last_used_seq;
                    lru_slot = index;
                }
            } else if (free_slot == null) {
                free_slot = index;
            }
        }

        const slot_idx = free_slot orelse lru_slot;
        self.seq += 1;
        self.entries[slot_idx] = .{
            .occupied = true,
            .ip = ip,
            .last_request_ns = now_ns,
            .last_used_seq = self.seq,
        };
        assert(self.entries[slot_idx].occupied);
    }
};

test "static tables enforce bounded queue and peer timestamp LRU anti-replay" {
    var backing: [8192]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);

    var queue: OutboundQueue = undefined;
    try queue.init(static_alloc.allocator(), 2);

    var ts_table: PeerTimestampTable = undefined;
    try ts_table.init(static_alloc.allocator(), 2);

    static_alloc.seal();

    const addr = SocketAddr.init_v4(.{ 127, 0, 0, 1 }, 9000);
    try queue.push(addr, "pkt1");
    try queue.push(addr, "pkt2");
    try std.testing.expectError(error.OutboundQueueFull, queue.push(addr, "pkt3"));
    try std.testing.expectEqual(@as(u64, 1), queue.dropped_count);

    const first = queue.pop().?;
    try std.testing.expectEqualStrings("pkt1", first.slice());
    try queue.push(addr, "pkt3");
    try std.testing.expectEqual(@as(u32, 2), queue.len());

    var prng = stdx.Prng.from_seed(11);
    const k1 = crypto.KeyPair.generate(&prng).public_key;
    const k2 = crypto.KeyPair.generate(&prng).public_key;
    const k3 = crypto.KeyPair.generate(&prng).public_key;

    const t1 = Tai64N.from_unix_secs(100, 0);
    const t2 = Tai64N.from_unix_secs(101, 0);
    try ts_table.check_and_record(&k1, &t1);
    try std.testing.expectError(error.TimestampReplay, ts_table.check_and_record(&k1, &t1));
    try ts_table.check_and_record(&k1, &t2);
    try ts_table.check_and_record(&k2, &t1);
    // k3 evicts LRU entry k1 (since k2 was touched most recently).
    try ts_table.check_and_record(&k3, &t1);
    try std.testing.expect(ts_table.get_max(&k2) != null);
    try std.testing.expect(ts_table.get_max(&k3) != null);
}
