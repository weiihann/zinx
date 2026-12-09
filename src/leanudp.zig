const std = @import("std");
const stdx = @import("stdx");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;
const Prng = stdx.Prng;

/// LeanUDP 6-byte fragmentation protocol and 3-tier static-pool reassembly decoder.
/// Wire-compatible with `monad-leanudp`, with safe fixes DIV-001, DIV-002, and DIV-003.
pub const protocol_version: u8 = 1;
pub const header_bytes: u16 = 6;
pub const end_flag: u8 = 0x01;
pub const fragments_max: u16 = 512;
pub const default_fragment_bytes_max: u16 = 1440;
pub const default_message_bytes_max: u32 = 512 * 1024;
pub const default_message_timeout_ns: u64 = 100 * 1_000_000;

comptime {
    comptime_assert(header_bytes == 6);
    comptime_assert(fragments_max == 512);
    comptime_assert(default_fragment_bytes_max > header_bytes);
}

pub const HeaderError = error{
    PacketTooShort,
    UnsupportedVersion,
    UnknownFlags,
};

pub const EncodeError = error{
    PayloadTooLarge,
    OutputBufferTooSmall,
    SliceBufferTooSmall,
};

pub const DecodeError = error{
    PacketTooShort,
    UnsupportedVersion,
    UnknownFlags,
    SeqNumOutOfRange,
    FragmentTooLarge,
    MessageTooLarge,
    ConflictingEndFragment,
    OutputBufferTooSmall,
};

pub const PacketHeader = struct {
    version: u8,
    msg_id: u16,
    seq_num: u16,
    flags: u8,

    pub fn is_end(self: PacketHeader) bool {
        assert((self.flags & ~end_flag) == 0);
        assert(self.version == protocol_version);
        return (self.flags & end_flag) != 0;
    }

    pub fn encode(self: PacketHeader, out: *[header_bytes]u8) void {
        assert(self.version == protocol_version);
        assert((self.flags & ~end_flag) == 0);
        out[0] = self.version;
        std.mem.writeInt(u16, out[1..3], self.msg_id, .little);
        std.mem.writeInt(u16, out[3..5], self.seq_num, .little);
        out[5] = self.flags;
    }

    pub fn decode(raw: []const u8) HeaderError!PacketHeader {
        if (raw.len < header_bytes) return error.PacketTooShort;
        const version = raw[0];
        if (version != protocol_version) return error.UnsupportedVersion;
        const flags = raw[5];
        if ((flags & ~end_flag) != 0) return error.UnknownFlags;

        const hdr = PacketHeader{
            .version = version,
            .msg_id = std.mem.readInt(u16, raw[1..3], .little),
            .seq_num = std.mem.readInt(u16, raw[3..5], .little),
            .flags = flags,
        };
        assert(hdr.version == protocol_version);
        assert((hdr.flags & ~end_flag) == 0);
        return hdr;
    }
};

pub const Encoder = struct {
    max_fragment_bytes: u16,
    message_bytes_max: u32,
    next_msg_id: u16,

    pub const InitOptions = struct {
        max_fragment_bytes: u16,
        message_bytes_max: u32,
    };

    pub fn init(options: InitOptions) Encoder {
        assert(options.max_fragment_bytes > header_bytes);
        assert(options.message_bytes_max > 0);
        return .{
            .max_fragment_bytes = options.max_fragment_bytes,
            .message_bytes_max = options.message_bytes_max,
            .next_msg_id = 0,
        };
    }

    pub fn max_payload_per_fragment(self: *const Encoder) u16 {
        assert(self.max_fragment_bytes > header_bytes);
        const cap = self.max_fragment_bytes - header_bytes;
        assert(cap > 0);
        return cap;
    }

    /// Encodes `payload` into wire fragments inside caller-owned `out_buf` (DIV-003).
    pub fn encode_next(
        self: *Encoder,
        payload: []const u8,
        out_buf: []u8,
        out_fragments: [][]const u8,
    ) EncodeError!u16 {
        const payload_len: u32 = @intCast(payload.len);
        if (payload_len > self.message_bytes_max) return error.PayloadTooLarge;

        const per_frag: u32 = self.max_payload_per_fragment();
        const effective_len: u32 = @max(payload_len, 1);
        const frag_count_u32 = (effective_len + per_frag - 1) / per_frag;
        if (frag_count_u32 > fragments_max) return error.PayloadTooLarge;

        const frag_count: u16 = @intCast(frag_count_u32);
        if (frag_count > out_fragments.len) return error.SliceBufferTooSmall;
        const total_wire_bytes: u32 = payload_len + (@as(u32, frag_count) * header_bytes);
        if (total_wire_bytes > out_buf.len) return error.OutputBufferTooSmall;

        const msg_id = self.next_msg_id;
        self.next_msg_id +%= 1;

        var write_off: u32 = 0;
        var src_off: u32 = 0;
        var seq: u16 = 0;
        while (seq < frag_count) : (seq += 1) {
            const is_last = (seq + 1 == frag_count);
            const remaining = payload_len - src_off;
            const body_len: u32 = @min(remaining, per_frag);
            const hdr = PacketHeader{
                .version = protocol_version,
                .msg_id = msg_id,
                .seq_num = seq,
                .flags = if (is_last) end_flag else 0,
            };
            hdr.encode(out_buf[write_off..][0..header_bytes]);
            if (body_len > 0) {
                @memcpy(
                    out_buf[write_off + header_bytes .. write_off + header_bytes + body_len],
                    payload[src_off .. src_off + body_len],
                );
            }
            const frag_len = header_bytes + body_len;
            out_fragments[seq] = out_buf[write_off .. write_off + frag_len];
            write_off += frag_len;
            src_off += body_len;
        }

        assert(src_off == payload_len);
        assert(write_off == total_wire_bytes);
        return frag_count;
    }
};

pub const Tier = enum(u8) {
    dedicated = 0,
    priority = 1,
    regular = 2,
};

pub const DecodeResult = union(enum) {
    incomplete,
    complete: u32,
};

const ReassemblySlot = struct {
    occupied: bool,
    identity: u64,
    msg_id: u16,
    created_monotonic_ns: u64,
    alloc_seq: u64,
    total_frags: u16,
    received_frags: u16,
    max_seq_received: u16,
    total_bytes: u32,
    seen_bits: [64]u8,
    frag_offsets: [fragments_max]u32,
    frag_lens: [fragments_max]u16,
    data_offset: u32,

    fn reset(
        self: *ReassemblySlot,
        identity: u64,
        msg_id: u16,
        now_ns: u64,
        alloc_seq: u64,
    ) void {
        assert(fragments_max == 512);
        self.occupied = true;
        self.identity = identity;
        self.msg_id = msg_id;
        self.created_monotonic_ns = now_ns;
        self.alloc_seq = alloc_seq;
        self.total_frags = 0;
        self.received_frags = 0;
        self.max_seq_received = 0;
        self.total_bytes = 0;
        @memset(&self.seen_bits, 0);
        @memset(&self.frag_offsets, 0);
        @memset(&self.frag_lens, 0);
        assert(self.occupied);
    }

    fn has_seq(self: *const ReassemblySlot, seq: u16) bool {
        assert(seq < fragments_max);
        const byte_idx: u16 = seq / 8;
        const bit_idx: u3 = @intCast(seq % 8);
        assert(byte_idx < 64);
        return (self.seen_bits[byte_idx] & (@as(u8, 1) << bit_idx)) != 0;
    }

    fn mark_seq(self: *ReassemblySlot, seq: u16) void {
        assert(seq < fragments_max);
        const byte_idx: u16 = seq / 8;
        const bit_idx: u3 = @intCast(seq % 8);
        assert(byte_idx < 64);
        self.seen_bits[byte_idx] |= (@as(u8, 1) << bit_idx);
    }
};

const TierPool = struct {
    slots: []ReassemblySlot,
    storage: []u8,
    slot_bytes: u32,
    max_slots_per_identity: u16,
    next_alloc_seq: u64,

    fn init(
        target: *TierPool,
        allocator: std.mem.Allocator,
        slot_count: u16,
        slot_bytes: u32,
    ) !void {
        assert(slot_count > 0);
        assert(slot_bytes > 0);

        const slots = try allocator.alloc(ReassemblySlot, slot_count);
        const total_storage: u64 = @as(u64, slot_count) * @as(u64, slot_bytes);
        const storage = try allocator.alloc(u8, @intCast(total_storage));

        var idx: u16 = 0;
        while (idx < slot_count) : (idx += 1) {
            slots[idx].occupied = false;
            slots[idx].alloc_seq = 0;
            slots[idx].data_offset = @as(u32, idx) * slot_bytes;
        }

        const per_identity_cap: u16 = @max(@as(u16, 1), slot_count / 2);
        target.* = .{
            .slots = slots,
            .storage = storage,
            .slot_bytes = slot_bytes,
            .max_slots_per_identity = per_identity_cap,
            .next_alloc_seq = 0,
        };
        assert(target.slots.len == slot_count);
        assert(target.max_slots_per_identity >= 1);
    }

    fn find_active(self: *TierPool, identity: u64, msg_id: u16, now_ns: u64, timeout_ns: u64) ?u16 {
        assert(timeout_ns > 0);
        var idx: u16 = 0;
        const count: u16 = @intCast(self.slots.len);
        while (idx < count) : (idx += 1) {
            const slot = &self.slots[idx];
            if (!slot.occupied) continue;
            if (now_ns -| slot.created_monotonic_ns >= timeout_ns) {
                slot.occupied = false;
                continue;
            }
            if (slot.identity == identity and slot.msg_id == msg_id) {
                assert(idx < count);
                return idx;
            }
        }
        return null;
    }

    fn acquire_slot(
        self: *TierPool,
        identity: u64,
        msg_id: u16,
        now_ns: u64,
        timeout_ns: u64,
        prng: *Prng,
    ) u16 {
        assert(self.slots.len > 0);
        assert(self.max_slots_per_identity >= 1);
        const count: u16 = @intCast(self.slots.len);

        var first_free_idx: ?u16 = null;
        var own_oldest_idx: ?u16 = null;
        var own_count: u16 = 0;
        var idx: u16 = 0;
        while (idx < count) : (idx += 1) {
            const slot = &self.slots[idx];
            if (slot.occupied and now_ns -| slot.created_monotonic_ns >= timeout_ns) {
                slot.occupied = false;
            }
            if (!slot.occupied) {
                if (first_free_idx == null) first_free_idx = idx;
                continue;
            }
            if (slot.identity == identity) {
                own_count += 1;
                if (own_oldest_idx) |prev| {
                    if (is_older_slot(slot, &self.slots[prev])) {
                        own_oldest_idx = idx;
                    }
                } else {
                    own_oldest_idx = idx;
                }
            }
        }

        const victim: u16 = if (own_count >= self.max_slots_per_identity) blk: {
            assert(own_oldest_idx != null);
            break :blk own_oldest_idx.?;
        } else if (first_free_idx) |free_idx|
            free_idx
        else if (own_oldest_idx) |own_idx|
            own_idx
        else
            prng.int_inclusive(u16, count - 1);

        assert(victim < count);
        self.next_alloc_seq += 1;
        self.slots[victim].reset(identity, msg_id, now_ns, self.next_alloc_seq);
        return victim;
    }

    fn is_older_slot(candidate: *const ReassemblySlot, current: *const ReassemblySlot) bool {
        assert(candidate.occupied);
        assert(current.occupied);
        if (candidate.created_monotonic_ns != current.created_monotonic_ns) {
            return candidate.created_monotonic_ns < current.created_monotonic_ns;
        }
        return candidate.alloc_seq < current.alloc_seq;
    }
};

/// Static-memory 3-tier LeanUDP decoder enforcing DIV-001, DIV-002, DIV-003, and DIV-022
/// (fast-path single-fragment completion before pool eviction and per-identity slot isolation).
pub const Decoder = struct {
    pools: [3]TierPool,
    max_fragment_bytes: u16,
    message_bytes_max: u32,
    message_timeout_ns: u64,
    prng: Prng,

    pub const InitOptions = struct {
        dedicated_slots: u16,
        priority_slots: u16,
        regular_slots: u16,
        max_fragment_bytes: u16,
        message_bytes_max: u32,
        message_timeout_ns: u64,
        seed: u64,
    };

    pub fn init(
        target: *Decoder,
        allocator: std.mem.Allocator,
        options: InitOptions,
    ) !void {
        assert(options.max_fragment_bytes > header_bytes);
        assert(options.message_bytes_max > 0);
        assert(options.message_timeout_ns > 0);

        try target.pools[@intFromEnum(Tier.dedicated)].init(
            allocator,
            options.dedicated_slots,
            options.message_bytes_max,
        );
        try target.pools[@intFromEnum(Tier.priority)].init(
            allocator,
            options.priority_slots,
            options.message_bytes_max,
        );
        try target.pools[@intFromEnum(Tier.regular)].init(
            allocator,
            options.regular_slots,
            options.message_bytes_max,
        );
        target.max_fragment_bytes = options.max_fragment_bytes;
        target.message_bytes_max = options.message_bytes_max;
        target.message_timeout_ns = options.message_timeout_ns;
        target.prng = Prng.from_seed(options.seed);
    }

    pub const FeedOptions = struct {
        identity: u64,
        tier: Tier,
        now_monotonic_ns: u64,
        packet: []const u8,
        out_message: []u8,
    };

    pub fn decode(self: *Decoder, options: FeedOptions) DecodeError!DecodeResult {
        // DIV-002: validate all bounds BEFORE touching or evicting any pool slot.
        const hdr = PacketHeader.decode(options.packet) catch |err| return switch (err) {
            error.PacketTooShort => error.PacketTooShort,
            error.UnsupportedVersion => error.UnsupportedVersion,
            error.UnknownFlags => error.UnknownFlags,
        };
        if (hdr.seq_num >= fragments_max) return error.SeqNumOutOfRange;
        if (options.packet.len > self.max_fragment_bytes) return error.FragmentTooLarge;

        const body = options.packet[header_bytes..];
        const body_len: u32 = @intCast(body.len);
        if (body_len > self.message_bytes_max) return error.MessageTooLarge;

        // Single-fragment complete fast path avoids touching any reassembly pool.
        if (hdr.seq_num == 0 and hdr.is_end()) {
            if (body_len > options.out_message.len) return error.OutputBufferTooSmall;
            @memcpy(options.out_message[0..body_len], body);
            return .{ .complete = body_len };
        }

        const pool = self.locate_or_select_pool(
            options.identity,
            hdr.msg_id,
            options.tier,
            options.now_monotonic_ns,
        );
        const slot_idx = pool.find_active(
            options.identity,
            hdr.msg_id,
            options.now_monotonic_ns,
            self.message_timeout_ns,
        ) orelse pool.acquire_slot(
            options.identity,
            hdr.msg_id,
            options.now_monotonic_ns,
            self.message_timeout_ns,
            &self.prng,
        );

        return self.insert_fragment(pool, slot_idx, hdr, body, options.out_message);
    }

    fn locate_or_select_pool(
        self: *Decoder,
        identity: u64,
        msg_id: u16,
        preferred: Tier,
        now_ns: u64,
    ) *TierPool {
        assert(self.message_timeout_ns > 0);
        for (&self.pools) |*pool| {
            if (pool.find_active(identity, msg_id, now_ns, self.message_timeout_ns) != null) {
                return pool;
            }
        }
        const tier_idx = @intFromEnum(preferred);
        assert(tier_idx < 3);
        return &self.pools[tier_idx];
    }

    fn insert_fragment(
        self: *Decoder,
        pool: *TierPool,
        slot_idx: u16,
        hdr: PacketHeader,
        body: []const u8,
        out_message: []u8,
    ) DecodeError!DecodeResult {
        const slot = &pool.slots[slot_idx];
        assert(slot.occupied);

        if (slot.has_seq(hdr.seq_num)) return .incomplete;

        // DIV-001: reject any fragment inconsistent with End total_frags.
        if (hdr.is_end()) {
            const implied_total: u16 = hdr.seq_num + 1;
            if (slot.total_frags != 0 and slot.total_frags != implied_total) {
                return error.ConflictingEndFragment;
            }
            if (slot.received_frags > 0 and slot.max_seq_received >= implied_total) {
                return error.ConflictingEndFragment;
            }
            slot.total_frags = implied_total;
        } else if (slot.total_frags != 0 and hdr.seq_num >= slot.total_frags) {
            return error.ConflictingEndFragment;
        }

        const body_len: u32 = @intCast(body.len);
        if (body_len > self.message_bytes_max - slot.total_bytes) {
            slot.occupied = false;
            return error.MessageTooLarge;
        }

        const dst_off = slot.data_offset + slot.total_bytes;
        @memcpy(pool.storage[dst_off .. dst_off + body_len], body);
        slot.frag_offsets[hdr.seq_num] = slot.total_bytes;
        slot.frag_lens[hdr.seq_num] = @intCast(body_len);
        slot.mark_seq(hdr.seq_num);
        slot.total_bytes += body_len;
        slot.received_frags += 1;
        if (hdr.seq_num > slot.max_seq_received) slot.max_seq_received = hdr.seq_num;

        if (slot.total_frags != 0 and slot.received_frags == slot.total_frags) {
            return extract_complete(pool, slot, out_message);
        }
        return .incomplete;
    }

    fn extract_complete(
        pool: *const TierPool,
        slot: *ReassemblySlot,
        out_message: []u8,
    ) DecodeError!DecodeResult {
        assert(slot.total_frags > 0);
        assert(slot.received_frags == slot.total_frags);

        if (slot.total_bytes > out_message.len) return error.OutputBufferTooSmall;

        var out_off: u32 = 0;
        var seq: u16 = 0;
        while (seq < slot.total_frags) : (seq += 1) {
            assert(slot.has_seq(seq));
            const src_off = slot.data_offset + slot.frag_offsets[seq];
            const len: u32 = slot.frag_lens[seq];
            @memcpy(out_message[out_off .. out_off + len], pool.storage[src_off .. src_off + len]);
            out_off += len;
        }

        assert(out_off == slot.total_bytes);
        slot.occupied = false;
        return .{ .complete = out_off };
    }
};

test "leanudp roundtrips out-of-order fragments and enforces DIV-001, DIV-002, DIV-003" {
    var backing: [256 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);

    var dec: Decoder = undefined;
    try dec.init(static_alloc.allocator(), .{
        .dedicated_slots = 2,
        .priority_slots = 4,
        .regular_slots = 4,
        .max_fragment_bytes = 22,
        .message_bytes_max = 1024,
        .message_timeout_ns = default_message_timeout_ns,
        .seed = 99,
    });
    static_alloc.seal();

    var enc = Encoder.init(.{
        .max_fragment_bytes = 22,
        .message_bytes_max = 1024,
    });

    const msg = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
    var wire_buf: [256]u8 = undefined;
    var frags: [16][]const u8 = undefined;
    const count = try enc.encode_next(msg, &wire_buf, &frags);
    try std.testing.expectEqual(@as(u16, 3), count);

    var out: [1024]u8 = undefined;
    // Deliver out-of-order: 2 (END), 0, 1.
    try std.testing.expectEqual(DecodeResult.incomplete, try dec.decode(.{
        .identity = 1,
        .tier = .regular,
        .now_monotonic_ns = 10,
        .packet = frags[2],
        .out_message = &out,
    }));
    try std.testing.expectEqual(DecodeResult.incomplete, try dec.decode(.{
        .identity = 1,
        .tier = .regular,
        .now_monotonic_ns = 11,
        .packet = frags[0],
        .out_message = &out,
    }));
    const done = try dec.decode(.{
        .identity = 1,
        .tier = .regular,
        .now_monotonic_ns = 12,
        .packet = frags[1],
        .out_message = &out,
    });
    try std.testing.expectEqual(@as(u32, msg.len), done.complete);
    try std.testing.expectEqualStrings(msg, out[0..done.complete]);

    // DIV-001 regression: seq=5 arrives before seq=2 (END_FLAG);
    // must reject instead of corrupting.
    var bad5: [10]u8 = undefined;
    (PacketHeader{ .version = 1, .msg_id = 77, .seq_num = 5, .flags = 0 }).encode(bad5[0..6]);
    @memcpy(bad5[6..10], "5555");
    var bad2: [10]u8 = undefined;
    const end_hdr = PacketHeader{ .version = 1, .msg_id = 77, .seq_num = 2, .flags = end_flag };
    end_hdr.encode(bad2[0..6]);
    @memcpy(bad2[6..10], "2222");

    try std.testing.expectEqual(DecodeResult.incomplete, try dec.decode(.{
        .identity = 2,
        .tier = .regular,
        .now_monotonic_ns = 20,
        .packet = &bad5,
        .out_message = &out,
    }));
    try std.testing.expectError(error.ConflictingEndFragment, dec.decode(.{
        .identity = 2,
        .tier = .regular,
        .now_monotonic_ns = 21,
        .packet = &bad2,
        .out_message = &out,
    }));

    // DIV-003: encoder rejects payloads > shared message_bytes_max.
    var huge: [1025]u8 = [_]u8{0} ** 1025;
    try std.testing.expectError(
        error.PayloadTooLarge,
        enc.encode_next(&huge, &wire_buf, &frags),
    );
}

test "DIV-022: peer A flooding regular tier cannot evict peer B in-flight message" {
    var backing: [256 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);

    var dec: Decoder = undefined;
    try dec.init(static_alloc.allocator(), .{
        .dedicated_slots = 2,
        .priority_slots = 2,
        .regular_slots = 4,
        .max_fragment_bytes = 22,
        .message_bytes_max = 1024,
        .message_timeout_ns = default_message_timeout_ns,
        .seed = 12345,
    });
    static_alloc.seal();

    var enc_b = Encoder.init(.{ .max_fragment_bytes = 22, .message_bytes_max = 1024 });
    var enc_c = Encoder.init(.{ .max_fragment_bytes = 22, .message_bytes_max = 1024 });
    const msg_b = "peer-B-protected-multi-fragment-payload!";
    const msg_c = "peer-C-protected-multi-fragment-payload!";
    var wire_b: [256]u8 = undefined;
    var wire_c: [256]u8 = undefined;
    var frags_b: [16][]const u8 = undefined;
    var frags_c: [16][]const u8 = undefined;
    const cnt_b = try enc_b.encode_next(msg_b, &wire_b, &frags_b);
    const cnt_c = try enc_c.encode_next(msg_c, &wire_c, &frags_c);
    try std.testing.expectEqual(@as(u16, 3), cnt_b);
    try std.testing.expectEqual(@as(u16, 3), cnt_c);

    var out: [1024]u8 = undefined;
    try std.testing.expectEqual(DecodeResult.incomplete, try dec.decode(.{
        .identity = 200,
        .tier = .regular,
        .now_monotonic_ns = 1000,
        .packet = frags_b[0],
        .out_message = &out,
    }));
    try std.testing.expectEqual(DecodeResult.incomplete, try dec.decode(.{
        .identity = 300,
        .tier = .regular,
        .now_monotonic_ns = 1001,
        .packet = frags_c[0],
        .out_message = &out,
    }));

    var flood_id: u16 = 0;
    while (flood_id < 40) : (flood_id += 1) {
        var flood_pkt: [14]u8 = undefined;
        const hdr = PacketHeader{
            .version = protocol_version,
            .msg_id = flood_id,
            .seq_num = 0,
            .flags = 0,
        };
        hdr.encode(flood_pkt[0..header_bytes]);
        @memcpy(flood_pkt[header_bytes..], "flood123");
        try std.testing.expectEqual(DecodeResult.incomplete, try dec.decode(.{
            .identity = 100,
            .tier = .regular,
            .now_monotonic_ns = 1010 + flood_id,
            .packet = &flood_pkt,
            .out_message = &out,
        }));
    }

    try std.testing.expectEqual(DecodeResult.incomplete, try dec.decode(.{
        .identity = 200,
        .tier = .regular,
        .now_monotonic_ns = 2000,
        .packet = frags_b[1],
        .out_message = &out,
    }));
    const done_b = try dec.decode(.{
        .identity = 200,
        .tier = .regular,
        .now_monotonic_ns = 2001,
        .packet = frags_b[2],
        .out_message = &out,
    });
    try std.testing.expectEqual(@as(u32, msg_b.len), done_b.complete);
    try std.testing.expectEqualStrings(msg_b, out[0..done_b.complete]);

    try std.testing.expectEqual(DecodeResult.incomplete, try dec.decode(.{
        .identity = 300,
        .tier = .regular,
        .now_monotonic_ns = 2002,
        .packet = frags_c[1],
        .out_message = &out,
    }));
    const done_c = try dec.decode(.{
        .identity = 300,
        .tier = .regular,
        .now_monotonic_ns = 2003,
        .packet = frags_c[2],
        .out_message = &out,
    });
    try std.testing.expectEqual(@as(u32, msg_c.len), done_c.complete);
    try std.testing.expectEqualStrings(msg_c, out[0..done_c.complete]);
}
