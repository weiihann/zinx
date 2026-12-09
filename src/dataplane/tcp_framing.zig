const std = @import("std");
const stdx = @import("stdx");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;
const StaticAllocator = stdx.StaticAllocator;

/// Wire constants for Monad's dataplane TCP framing (MATCH-005).
/// Reference: `monad-dataplane/src/tcp/mod.rs:58-79`.
pub const header_bytes: u32 = 16;
pub const header_magic: u32 = 0x434e5353; // Little-endian ASCII "SSNC".
pub const header_version: u32 = 1;
pub const tcp_message_bytes_max: u32 = 3 * 1024 * 1024;

comptime {
    comptime_assert(header_bytes == 16);
    comptime_assert(header_magic == 0x434e5353);
    comptime_assert(header_version == 1);
    comptime_assert(tcp_message_bytes_max == 3 * 1024 * 1024);
    comptime_assert(@sizeOf(TcpMsgHdr) == header_bytes);
}

pub const DecodeError = error{
    HeaderTooShort,
    InvalidMagic,
    InvalidVersion,
    MessageTooLarge,
};

pub const EncodeError = error{
    MessageTooLarge,
    OutputBufferTooSmall,
};

/// 16-byte little-endian TCP message header (`SSNC` magic, version 1, u64 length).
pub const TcpMsgHdr = extern struct {
    magic: u32,
    version: u32,
    length: u64,

    pub fn init(length_bytes: u64) EncodeError!TcpMsgHdr {
        if (length_bytes > @as(u64, tcp_message_bytes_max)) {
            return error.MessageTooLarge;
        }
        const hdr = TcpMsgHdr{
            .magic = header_magic,
            .version = header_version,
            .length = length_bytes,
        };
        assert(hdr.magic == header_magic);
        assert(hdr.length <= @as(u64, tcp_message_bytes_max));
        return hdr;
    }

    pub fn encode(self: *const TcpMsgHdr, out: *[header_bytes]u8) void {
        assert(self.magic == header_magic);
        assert(self.version == header_version);
        assert(self.length <= @as(u64, tcp_message_bytes_max));

        std.mem.writeInt(u32, out[0..4], self.magic, .little);
        std.mem.writeInt(u32, out[4..8], self.version, .little);
        std.mem.writeInt(u64, out[8..16], self.length, .little);

        assert(std.mem.readInt(u32, out[0..4], .little) == header_magic);
    }

    pub fn decode(raw: []const u8) DecodeError!TcpMsgHdr {
        if (raw.len < header_bytes) return error.HeaderTooShort;

        const magic = std.mem.readInt(u32, raw[0..4], .little);
        if (magic != header_magic) return error.InvalidMagic;

        const version = std.mem.readInt(u32, raw[4..8], .little);
        if (version != header_version) return error.InvalidVersion;

        // Compare full 64-bit length before any narrowing cast to avoid 32-bit truncation.
        const length = std.mem.readInt(u64, raw[8..16], .little);
        if (length > @as(u64, tcp_message_bytes_max)) return error.MessageTooLarge;

        const hdr = TcpMsgHdr{
            .magic = magic,
            .version = version,
            .length = length,
        };
        assert(hdr.magic == header_magic);
        assert(hdr.version == header_version);
        assert(hdr.length <= @as(u64, tcp_message_bytes_max));
        return hdr;
    }
};

/// Encodes a complete framed TCP message (16-byte header + payload) into caller memory.
pub fn encode_frame(payload: []const u8, out: []u8) EncodeError![]const u8 {
    if (payload.len > tcp_message_bytes_max) return error.MessageTooLarge;
    const payload_len: u32 = @intCast(payload.len);
    const total_bytes: u32 = header_bytes + payload_len;
    if (out.len < total_bytes) return error.OutputBufferTooSmall;

    const hdr = try TcpMsgHdr.init(@as(u64, payload_len));
    hdr.encode(out[0..header_bytes]);
    if (payload_len > 0) {
        @memcpy(out[header_bytes..total_bytes], payload);
    }

    assert(total_bytes >= header_bytes);
    assert(total_bytes <= header_bytes + tcp_message_bytes_max);
    return out[0..total_bytes];
}

/// Saturating acknowledged-byte delta for TCP TX debug telemetry (DIV-014).
/// Avoids the unsigned underflow present in `monad-dataplane/src/tcp/tx.rs:444-445`.
pub fn acked_bytes_delta(
    start_unacked_bytes: u64,
    frame_bytes: u64,
    end_unacked_bytes: u64,
) u64 {
    const queued_total = start_unacked_bytes +| frame_bytes;
    const acked = queued_total -| end_unacked_bytes;
    assert(queued_total >= start_unacked_bytes);
    assert(acked <= queued_total);
    return acked;
}

/// Incremental TCP stream framer backed by a fixed static body buffer.
/// Handles arbitrary partial reads and back-to-back frames with zero allocations after init.
pub const StreamFramer = struct {
    header_buf: [header_bytes]u8,
    header_len: u32,
    body_buf: []u8,
    body_cap: u32,
    body_expected: u32,
    body_len: u32,
    state: State,
    frames_decoded: u64,
    bytes_decoded: u64,

    pub const State = enum(u8) {
        reading_header,
        reading_body,
        frame_ready,
        failed,
    };

    pub const FeedResult = struct {
        consumed_bytes: u32,
        frame: ?[]const u8,
    };

    pub fn init(
        target: *StreamFramer,
        gpa: std.mem.Allocator,
        message_bytes_max: u32,
    ) error{OutOfMemory}!void {
        assert(message_bytes_max > 0);
        assert(message_bytes_max <= tcp_message_bytes_max);

        const body_buf = try gpa.alloc(u8, message_bytes_max);
        init_with_buffer(target, body_buf);

        assert(target.body_cap == message_bytes_max);
        assert(target.state == .reading_header);
    }

    pub fn init_with_buffer(target: *StreamFramer, body_buf: []u8) void {
        assert(body_buf.len > 0);
        assert(body_buf.len <= tcp_message_bytes_max);

        target.* = .{
            .header_buf = [_]u8{0} ** header_bytes,
            .header_len = 0,
            .body_buf = body_buf,
            .body_cap = @intCast(body_buf.len),
            .body_expected = 0,
            .body_len = 0,
            .state = .reading_header,
            .frames_decoded = 0,
            .bytes_decoded = 0,
        };

        assert(target.header_len == 0);
        assert(target.body_len == 0);
    }

    pub fn reset(self: *StreamFramer) void {
        assert(self.body_cap > 0);
        assert(self.body_cap == self.body_buf.len);

        self.header_len = 0;
        self.body_expected = 0;
        self.body_len = 0;
        self.state = .reading_header;

        assert(self.state == .reading_header);
    }

    /// Feeds incoming stream bytes and yields at most one complete frame per call.
    /// Any returned frame slice remains valid until the next `feed` or `reset` call.
    pub fn feed(self: *StreamFramer, input: []const u8) DecodeError!FeedResult {
        assert(self.state != .failed);
        assert(self.body_cap == self.body_buf.len);
        assert(input.len <= std.math.maxInt(u32));

        if (self.state == .frame_ready) {
            self.header_len = 0;
            self.body_expected = 0;
            self.body_len = 0;
            self.state = .reading_header;
        }

        var offset: u32 = 0;
        const input_len: u32 = @intCast(input.len);

        if (self.state == .reading_header) {
            offset += try self.consume_header(input[offset..input_len]);
            if (self.state == .frame_ready) {
                return .{
                    .consumed_bytes = offset,
                    .frame = self.body_buf[0..0],
                };
            }
        }

        if (self.state == .reading_body and offset < input_len) {
            offset += self.consume_body(input[offset..input_len]);
            if (self.state == .frame_ready) {
                return .{
                    .consumed_bytes = offset,
                    .frame = self.body_buf[0..self.body_expected],
                };
            }
        }

        assert(offset <= input_len);
        return .{ .consumed_bytes = offset, .frame = null };
    }

    fn consume_header(self: *StreamFramer, chunk: []const u8) DecodeError!u32 {
        assert(self.state == .reading_header);
        assert(self.header_len < header_bytes);

        const needed: u32 = header_bytes - self.header_len;
        const chunk_len: u32 = @intCast(chunk.len);
        const take: u32 = @min(needed, chunk_len);
        if (take > 0) {
            @memcpy(self.header_buf[self.header_len .. self.header_len + take], chunk[0..take]);
            self.header_len += take;
        }

        if (self.header_len < header_bytes) {
            return take;
        }

        const hdr = TcpMsgHdr.decode(&self.header_buf) catch |err| {
            self.state = .failed;
            return err;
        };
        if (hdr.length > @as(u64, self.body_cap)) {
            self.state = .failed;
            return error.MessageTooLarge;
        }

        self.body_expected = @intCast(hdr.length);
        self.body_len = 0;
        if (self.body_expected == 0) {
            self.state = .frame_ready;
            self.frames_decoded +|= 1;
        } else {
            self.state = .reading_body;
        }

        assert(take <= chunk_len);
        return take;
    }

    fn consume_body(self: *StreamFramer, chunk: []const u8) u32 {
        assert(self.state == .reading_body);
        assert(self.body_len < self.body_expected);
        assert(self.body_expected <= self.body_cap);

        const needed: u32 = self.body_expected - self.body_len;
        const chunk_len: u32 = @intCast(chunk.len);
        const take: u32 = @min(needed, chunk_len);
        if (take > 0) {
            @memcpy(self.body_buf[self.body_len .. self.body_len + take], chunk[0..take]);
            self.body_len += take;
        }

        if (self.body_len == self.body_expected) {
            self.state = .frame_ready;
            self.frames_decoded +|= 1;
            self.bytes_decoded +|= @as(u64, self.body_expected);
        }

        assert(self.body_len <= self.body_expected);
        return take;
    }
};

test "tcp header encodes exact little-endian SSNC wire bytes" {
    const hdr = try TcpMsgHdr.init(0x010203);
    var wire: [header_bytes]u8 = undefined;
    hdr.encode(&wire);

    try std.testing.expectEqualSlices(u8, "SSNC", wire[0..4]);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 0, 0, 0 }, wire[4..8]);
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{ 0x03, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00 },
        wire[8..16],
    );

    const decoded = try TcpMsgHdr.decode(&wire);
    try std.testing.expectEqual(header_magic, decoded.magic);
    try std.testing.expectEqual(header_version, decoded.version);
    try std.testing.expectEqual(@as(u64, 0x010203), decoded.length);
}

test "tcp header rejects invalid magic, version, short input, and 64-bit oversized lengths" {
    var wire: [header_bytes]u8 = undefined;
    const ok_hdr = try TcpMsgHdr.init(16);
    ok_hdr.encode(&wire);

    try std.testing.expectError(error.HeaderTooShort, TcpMsgHdr.decode(wire[0..15]));

    var bad_magic = wire;
    bad_magic[0] ^= 0xff;
    try std.testing.expectError(error.InvalidMagic, TcpMsgHdr.decode(&bad_magic));

    var bad_ver = wire;
    std.mem.writeInt(u32, bad_ver[4..8], 2, .little);
    try std.testing.expectError(error.InvalidVersion, TcpMsgHdr.decode(&bad_ver));

    var over_limit = wire;
    std.mem.writeInt(u64, over_limit[8..16], @as(u64, tcp_message_bytes_max) + 1, .little);
    try std.testing.expectError(error.MessageTooLarge, TcpMsgHdr.decode(&over_limit));

    // Guard against 32-bit truncation hazards where low 32 bits appear small.
    var truncated_hazard = wire;
    std.mem.writeInt(u64, truncated_hazard[8..16], (@as(u64, 1) << 32) | 16, .little);
    try std.testing.expectError(error.MessageTooLarge, TcpMsgHdr.decode(&truncated_hazard));
}

test "stream framer decodes partial 1-byte reads, zero-length, and back-to-back frames sealed" {
    var backing: [4096]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    var framer: StreamFramer = undefined;
    try framer.init(static_alloc.allocator(), 1024);
    static_alloc.seal();
    try std.testing.expect(static_alloc.is_sealed());

    var stream_buf: [256]u8 = undefined;
    const f1 = try encode_frame("alpha", stream_buf[0..64]);
    const f2 = try encode_frame("", stream_buf[f1.len .. f1.len + 64]);
    const f3 = try encode_frame("beta-payload-1234", stream_buf[f1.len + f2.len ..]);
    const combined = stream_buf[0 .. f1.len + f2.len + f3.len];

    // Feed 1 byte at a time across all three frames.
    const expected = [_][]const u8{ "alpha", "", "beta-payload-1234" };
    var frame_idx: u32 = 0;
    for (combined) |byte| {
        const res = try framer.feed(&[_]u8{byte});
        try std.testing.expectEqual(@as(u32, 1), res.consumed_bytes);
        if (res.frame) |payload| {
            try std.testing.expectEqualStrings(expected[frame_idx], payload);
            frame_idx += 1;
        }
    }
    try std.testing.expectEqual(@as(u32, 3), frame_idx);

    // Feed all three back-to-back frames in a single slice.
    var offset: u32 = 0;
    frame_idx = 0;
    while (offset < combined.len) {
        const res = try framer.feed(combined[offset..]);
        try std.testing.expect(res.consumed_bytes > 0);
        offset += res.consumed_bytes;
        if (res.frame) |payload| {
            try std.testing.expectEqualStrings(expected[frame_idx], payload);
            frame_idx += 1;
        }
    }
    try std.testing.expectEqual(@as(u32, 3), frame_idx);
    try std.testing.expectEqual(@as(u64, 6), framer.frames_decoded);

    // Verify reset recovers from a failed header cleanly without reallocation.
    var bad_wire: [header_bytes]u8 = [_]u8{0} ** header_bytes;
    try std.testing.expectError(error.InvalidMagic, framer.feed(&bad_wire));
    try std.testing.expectEqual(StreamFramer.State.failed, framer.state);
    framer.reset();
    const res = try framer.feed(f1);
    try std.testing.expectEqualStrings("alpha", res.frame.?);
}

test "acked_bytes_delta saturates instead of underflowing (DIV-014)" {
    try std.testing.expectEqual(@as(u64, 100), acked_bytes_delta(20, 120, 40));
    try std.testing.expectEqual(@as(u64, 0), acked_bytes_delta(10, 50, 999));
    try std.testing.expectEqual(
        std.math.maxInt(u64),
        acked_bytes_delta(std.math.maxInt(u64), 100, 0),
    );
}
