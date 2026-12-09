const std = @import("std");
const stdx = @import("stdx");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;
const StaticAllocator = stdx.StaticAllocator;

/// Default ban duration matching `monad-dataplane/src/lib.rs:165` (5 minutes).
pub const default_ban_duration_ns: u64 = 5 * 60 * 1_000_000_000;

comptime {
    comptime_assert(default_ban_duration_ns == 300_000_000_000);
}

pub const Ipv4Addr = [4]u8;

pub const Status = enum(u8) {
    unknown,
    trusted,
    banned,
};

pub const Error = error{
    CapacityFull,
};

pub const Options = struct {
    entries_max: u32,
    ban_duration_ns: u64,
};

pub fn ipv4_to_u32(ip: Ipv4Addr) u32 {
    const value = std.mem.readInt(u32, &ip, .big);
    assert(ipv4_from_u32_raw(value)[0] == ip[0]);
    assert(ipv4_from_u32_raw(value)[3] == ip[3]);
    return value;
}

pub fn ipv4_from_u32(value: u32) Ipv4Addr {
    const ip = ipv4_from_u32_raw(value);
    assert(std.mem.readInt(u32, &ip, .big) == value);
    assert(ip.len == 4);
    return ip;
}

fn ipv4_from_u32_raw(value: u32) Ipv4Addr {
    var out: Ipv4Addr = undefined;
    std.mem.writeInt(u32, &out, value, .big);
    assert(out.len == 4);
    assert(std.mem.readInt(u32, &out, .big) == value);
    return out;
}

const Entry = struct {
    occupied: bool,
    ip_u32: u32,
    is_trusted: bool,
    is_banned: bool,
    banned_at_ns: u64,
};

/// Static-memory IPv4 address trust and ban registry with deterministic ban expiry.
/// Active bans strictly supersede trusted status until `now_ns -| banned_at_ns >= ban_duration_ns`.
pub const Addrlist = struct {
    slots: []Entry,
    slots_mask: u32,
    entries_max: u32,
    entries_count: u32,
    ban_duration_ns: u64,

    pub fn init(
        target: *Addrlist,
        gpa: std.mem.Allocator,
        options: Options,
    ) error{OutOfMemory}!void {
        assert(options.entries_max > 0);
        assert(options.entries_max <= (std.math.maxInt(u32) / 4));
        assert(options.ban_duration_ns > 0);

        const table_len = std.math.ceilPowerOfTwoAssert(u32, options.entries_max * 2);
        assert(std.math.isPowerOfTwo(table_len));
        assert(table_len >= options.entries_max * 2);

        const slots = try gpa.alloc(Entry, table_len);
        @memset(slots, .{
            .occupied = false,
            .ip_u32 = 0,
            .is_trusted = false,
            .is_banned = false,
            .banned_at_ns = 0,
        });

        target.* = .{
            .slots = slots,
            .slots_mask = table_len - 1,
            .entries_max = options.entries_max,
            .entries_count = 0,
            .ban_duration_ns = options.ban_duration_ns,
        };

        assert(target.entries_count == 0);
        assert(target.slots.len == table_len);
    }

    pub fn count(self: *const Addrlist) u32 {
        assert(self.entries_count <= self.entries_max);
        assert(self.slots.len == @as(usize, self.slots_mask) + 1);
        return self.entries_count;
    }

    pub fn status(self: *const Addrlist, ip: Ipv4Addr, now_ns: u64) Status {
        assert(self.entries_count <= self.entries_max);
        assert(self.ban_duration_ns > 0);

        const slot_opt = self.find_slot(ipv4_to_u32(ip));
        const slot = slot_opt orelse return .unknown;
        const entry = &self.slots[slot];
        assert(entry.occupied);

        if (self.is_ban_active(entry, now_ns)) return .banned;
        if (entry.is_trusted) return .trusted;
        return .unknown;
    }

    pub fn banned_at(self: *const Addrlist, ip: Ipv4Addr, now_ns: u64) ?u64 {
        assert(self.entries_count <= self.entries_max);
        assert(self.ban_duration_ns > 0);

        const slot = self.find_slot(ipv4_to_u32(ip)) orelse return null;
        const entry = &self.slots[slot];
        if (self.is_ban_active(entry, now_ns)) {
            return entry.banned_at_ns;
        }
        return null;
    }

    pub fn add_trusted(self: *Addrlist, ip: Ipv4Addr) Error!void {
        assert(self.entries_count <= self.entries_max);
        const key = ipv4_to_u32(ip);

        if (self.find_slot(key)) |slot| {
            self.slots[slot].is_trusted = true;
            assert(self.slots[slot].occupied);
            return;
        }

        if (self.entries_count >= self.entries_max) {
            return error.CapacityFull;
        }
        const slot = self.insert_slot(key);
        self.slots[slot] = .{
            .occupied = true,
            .ip_u32 = key,
            .is_trusted = true,
            .is_banned = false,
            .banned_at_ns = 0,
        };
        self.entries_count += 1;
        assert(self.entries_count <= self.entries_max);
    }

    pub fn remove_trusted(self: *Addrlist, ip: Ipv4Addr) void {
        assert(self.entries_count <= self.entries_max);
        const key = ipv4_to_u32(ip);
        const slot = self.find_slot(key) orelse return;

        self.slots[slot].is_trusted = false;
        if (!self.slots[slot].is_banned) {
            self.delete_slot(slot);
        }
        assert(self.entries_count <= self.entries_max);
    }

    pub fn update_trusted(
        self: *Addrlist,
        removed: []const Ipv4Addr,
        added: []const Ipv4Addr,
    ) Error!void {
        assert(self.entries_count <= self.entries_max);
        for (removed) |ip| {
            self.remove_trusted(ip);
        }
        for (added) |ip| {
            try self.add_trusted(ip);
        }
        assert(self.entries_count <= self.entries_max);
    }

    pub fn ban(self: *Addrlist, ip: Ipv4Addr, now_ns: u64) Error!void {
        assert(self.entries_count <= self.entries_max);
        const key = ipv4_to_u32(ip);

        if (self.find_slot(key)) |slot| {
            self.slots[slot].is_banned = true;
            self.slots[slot].banned_at_ns = now_ns;
            assert(self.slots[slot].occupied);
            return;
        }

        if (self.entries_count >= self.entries_max) {
            _ = self.expire_bans(now_ns);
            if (self.entries_count >= self.entries_max) {
                return error.CapacityFull;
            }
        }

        const slot = self.insert_slot(key);
        self.slots[slot] = .{
            .occupied = true,
            .ip_u32 = key,
            .is_trusted = false,
            .is_banned = true,
            .banned_at_ns = now_ns,
        };
        self.entries_count += 1;
        assert(self.entries_count <= self.entries_max);
    }

    pub fn unban(self: *Addrlist, ip: Ipv4Addr) void {
        assert(self.entries_count <= self.entries_max);
        const key = ipv4_to_u32(ip);
        const slot = self.find_slot(key) orelse return;

        self.slots[slot].is_banned = false;
        self.slots[slot].banned_at_ns = 0;
        if (!self.slots[slot].is_trusted) {
            self.delete_slot(slot);
        }
        assert(self.entries_count <= self.entries_max);
    }

    /// Expires all bans whose elapsed time at `now_ns` meets or exceeds `ban_duration_ns`.
    /// Removes untrusted expired entries and returns the count of expired bans.
    pub fn expire_bans(self: *Addrlist, now_ns: u64) u32 {
        assert(self.ban_duration_ns > 0);
        const table_len: u32 = self.slots_mask + 1;
        var expired_count: u32 = 0;
        var idx: u32 = 0;
        var steps: u32 = 0;

        // Bound iterations to at most `2 * table_len` since backward-shift may move an entry
        // into the current `idx`, requiring re-examination without incrementing `idx`.
        const steps_max: u32 = table_len * 2;
        while (idx < table_len and steps < steps_max) : (steps += 1) {
            const entry = &self.slots[idx];
            if (entry.occupied and entry.is_banned and !self.is_ban_active(entry, now_ns)) {
                entry.is_banned = false;
                entry.banned_at_ns = 0;
                expired_count += 1;
                if (!entry.is_trusted) {
                    self.delete_slot(idx);
                    continue;
                }
            }
            idx += 1;
        }
        assert(idx == table_len);
        return expired_count;
    }

    fn is_ban_active(self: *const Addrlist, entry: *const Entry, now_ns: u64) bool {
        assert(self.ban_duration_ns > 0);
        assert(@intFromPtr(entry) != 0);
        if (!entry.is_banned) return false;
        return (now_ns -| entry.banned_at_ns) < self.ban_duration_ns;
    }

    fn find_slot(self: *const Addrlist, key: u32) ?u32 {
        assert(self.slots.len == @as(usize, self.slots_mask) + 1);
        const mask = self.slots_mask;
        var slot: u32 = hash_ipv4(key) & mask;
        var probes: u32 = 0;
        while (probes <= mask) : (probes += 1) {
            const entry = &self.slots[slot];
            if (!entry.occupied) return null;
            if (entry.ip_u32 == key) return slot;
            slot = (slot + 1) & mask;
        }
        assert(probes <= mask + 1);
        return null;
    }

    fn insert_slot(self: *const Addrlist, key: u32) u32 {
        assert(self.entries_count < self.entries_max);
        const mask = self.slots_mask;
        var slot: u32 = hash_ipv4(key) & mask;
        var probes: u32 = 0;
        while (probes <= mask) : (probes += 1) {
            if (!self.slots[slot].occupied) return slot;
            assert(self.slots[slot].ip_u32 != key);
            slot = (slot + 1) & mask;
        }
        unreachable;
    }

    fn delete_slot(self: *Addrlist, start_slot: u32) void {
        assert(self.entries_count > 0);
        assert(self.slots[start_slot].occupied);

        const mask = self.slots_mask;
        var hole: u32 = start_slot;
        var cur: u32 = (hole + 1) & mask;
        var shifts: u32 = 0;

        while (shifts <= mask) : (shifts += 1) {
            if (!self.slots[cur].occupied) break;
            const ideal: u32 = hash_ipv4(self.slots[cur].ip_u32) & mask;
            const dist_cur: u32 = (cur -% ideal) & mask;
            const dist_hole: u32 = (cur -% hole) & mask;
            if (dist_cur >= dist_hole) {
                self.slots[hole] = self.slots[cur];
                hole = cur;
            }
            cur = (cur + 1) & mask;
        }

        self.slots[hole] = .{
            .occupied = false,
            .ip_u32 = 0,
            .is_trusted = false,
            .is_banned = false,
            .banned_at_ns = 0,
        };
        self.entries_count -= 1;
    }
};

fn hash_ipv4(key: u32) u32 {
    var x: u32 = key;
    x ^= x >> 16;
    x *%= 0x7feb352d;
    x ^= x >> 15;
    x *%= 0x846ca68b;
    x ^= x >> 16;
    if (key == 0) assert(x == 0);
    if (key != 0) assert(x != 0);
    return x;
}

test "addrlist enforces ban precedence over trusted and deterministic expiry" {
    var backing: [16 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    var list: Addrlist = undefined;
    try list.init(static_alloc.allocator(), .{
        .entries_max = 16,
        .ban_duration_ns = default_ban_duration_ns,
    });
    static_alloc.seal();

    const ip_a: Ipv4Addr = .{ 203, 0, 113, 1 };
    const ip_b: Ipv4Addr = .{ 198, 51, 100, 2 };

    try std.testing.expectEqual(Status.unknown, list.status(ip_a, 0));
    try list.add_trusted(ip_a);
    try std.testing.expectEqual(Status.trusted, list.status(ip_a, 0));

    // Ban supersedes trusted status.
    try list.ban(ip_a, 1_000);
    try std.testing.expectEqual(Status.banned, list.status(ip_a, 1_000));
    try std.testing.expectEqual(@as(?u64, 1_000), list.banned_at(ip_a, 1_000));
    try std.testing.expectEqual(
        Status.banned,
        list.status(ip_a, 1_000 + default_ban_duration_ns - 1),
    );

    // At exact expiry boundary, trusted status returns cleanly.
    const expiry_ns = 1_000 + default_ban_duration_ns;
    try std.testing.expectEqual(Status.trusted, list.status(ip_a, expiry_ns));
    try std.testing.expectEqual(@as(?u64, null), list.banned_at(ip_a, expiry_ns));

    // Renewing a ban extends expiry from the new timestamp.
    try list.ban(ip_b, 100);
    try list.ban(ip_b, 100 + default_ban_duration_ns / 2);
    try std.testing.expectEqual(
        Status.banned,
        list.status(ip_b, 100 + default_ban_duration_ns),
    );
    try std.testing.expectEqual(
        Status.unknown,
        list.status(ip_b, 100 + default_ban_duration_ns / 2 + default_ban_duration_ns),
    );

    // Sweeping expired bans cleans up untrusted entries while keeping trusted entries.
    const sweep_ns = 100 + default_ban_duration_ns * 2;
    const expired = list.expire_bans(sweep_ns);
    try std.testing.expectEqual(@as(u32, 2), expired);
    try std.testing.expectEqual(@as(u32, 1), list.count());
    try std.testing.expectEqual(Status.trusted, list.status(ip_a, sweep_ns));
    try std.testing.expectEqual(Status.unknown, list.status(ip_b, sweep_ns));
}

test "addrlist reclaims expired bans on capacity pressure and supports update_trusted" {
    var backing: [8 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    var list: Addrlist = undefined;
    try list.init(static_alloc.allocator(), .{
        .entries_max = 2,
        .ban_duration_ns = 100,
    });
    static_alloc.seal();

    const ip1: Ipv4Addr = .{ 10, 0, 0, 1 };
    const ip2: Ipv4Addr = .{ 10, 0, 0, 2 };
    const ip3: Ipv4Addr = .{ 10, 0, 0, 3 };

    try list.ban(ip1, 10);
    try list.ban(ip2, 20);
    try std.testing.expectError(error.CapacityFull, list.ban(ip3, 50));

    // At t = 115, ip1's ban has expired so banning ip3 succeeds by reclaiming ip1.
    try list.ban(ip3, 115);
    try std.testing.expectEqual(Status.unknown, list.status(ip1, 115));
    try std.testing.expectEqual(Status.banned, list.status(ip2, 115));
    try std.testing.expectEqual(Status.banned, list.status(ip3, 115));

    list.unban(ip2);
    list.unban(ip3);
    try std.testing.expectEqual(@as(u32, 0), list.count());

    try list.update_trusted(&.{}, &.{ ip1, ip2 });
    try std.testing.expectEqual(Status.trusted, list.status(ip1, 200));
    try std.testing.expectEqual(Status.trusted, list.status(ip2, 200));

    try list.update_trusted(&.{ip1}, &.{ip3});
    try std.testing.expectEqual(Status.unknown, list.status(ip1, 200));
    try std.testing.expectEqual(Status.trusted, list.status(ip3, 200));
}
