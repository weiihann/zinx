const std = @import("std");
const stdx = @import("stdx");
const assert = stdx.assert;

/// Canonical static-buffer RLP encoder and zero-copy decoder matching `alloy-rlp`.
pub const RlpError = error{
    BufferTooSmall,
    UnexpectedEof,
    NonCanonicalEncoding,
    UnexpectedList,
    ExpectedList,
    IntegerOverflow,
    TrailingBytes,
};

pub fn u64_encoded_len(value: u64) u32 {
    if (value == 0) return 1;
    if (value < 0x80) return 1;
    const byte_count = significant_bytes_u64(value);
    assert(byte_count >= 1);
    assert(byte_count <= 8);
    return 1 + byte_count;
}

pub fn bytes_encoded_len(data: []const u8) u32 {
    const len: u32 = @intCast(data.len);
    if (len == 1 and data[0] < 0x80) return 1;
    if (len <= 55) return 1 + len;
    const len_bytes = significant_bytes_u64(len);
    assert(len_bytes >= 1);
    assert(len_bytes <= 4);
    return 1 + len_bytes + len;
}

pub fn list_encoded_len(payload_len: u32) u32 {
    if (payload_len <= 55) return 1 + payload_len;
    const len_bytes = significant_bytes_u64(payload_len);
    assert(len_bytes >= 1);
    assert(len_bytes <= 4);
    return 1 + len_bytes + payload_len;
}

fn significant_bytes_u64(value: u64) u8 {
    assert(value > 0);
    const leading_zeros: u8 = @clz(value);
    const bits: u8 = 64 - leading_zeros;
    const bytes: u8 = @intCast((@as(u16, bits) + 7) / 8);
    assert(bytes >= 1);
    assert(bytes <= 8);
    return bytes;
}

pub const Encoder = struct {
    buffer: []u8,
    offset: u32,

    pub fn init(buffer: []u8) Encoder {
        assert(buffer.len <= std.math.maxInt(u32));
        const enc = Encoder{
            .buffer = buffer,
            .offset = 0,
        };
        assert(enc.offset == 0);
        return enc;
    }

    pub fn written(self: *const Encoder) []const u8 {
        assert(self.offset <= self.buffer.len);
        const slice = self.buffer[0..self.offset];
        assert(slice.len == self.offset);
        return slice;
    }

    pub fn encode_bytes(self: *Encoder, data: []const u8) RlpError!void {
        const len: u32 = @intCast(data.len);
        if (len == 1 and data[0] < 0x80) {
            try self.write_byte(data[0]);
            return;
        }
        try self.write_length_prefix(len, 0x80);
        try self.write_slice(data);
        assert(self.offset <= self.buffer.len);
    }

    pub fn encode_u64(self: *Encoder, value: u64) RlpError!void {
        if (value == 0) {
            try self.write_byte(0x80);
            return;
        }
        if (value < 0x80) {
            try self.write_byte(@intCast(value));
            return;
        }
        const byte_count = significant_bytes_u64(value);
        try self.write_byte(0x80 + byte_count);
        try self.write_be_trimmed(value, byte_count);
        assert(self.offset <= self.buffer.len);
    }

    pub fn encode_bool(self: *Encoder, value: bool) RlpError!void {
        const encoded: u8 = if (value) 0x01 else 0x80;
        try self.write_byte(encoded);
        assert(self.offset > 0);
        assert(self.buffer[self.offset - 1] == encoded);
    }

    pub fn encode_list_header(self: *Encoder, payload_len: u32) RlpError!void {
        try self.write_length_prefix(payload_len, 0xc0);
        assert(self.offset <= self.buffer.len);
        assert(self.offset > 0);
    }

    fn write_length_prefix(self: *Encoder, len: u32, base: u8) RlpError!void {
        assert(base == 0x80 or base == 0xc0);
        if (len <= 55) {
            try self.write_byte(base + @as(u8, @intCast(len)));
            return;
        }
        const len_bytes = significant_bytes_u64(len);
        try self.write_byte(base + 55 + len_bytes);
        try self.write_be_trimmed(len, len_bytes);
        assert(self.offset <= self.buffer.len);
    }

    fn write_be_trimmed(self: *Encoder, value: u64, byte_count: u8) RlpError!void {
        assert(byte_count >= 1);
        assert(byte_count <= 8);
        var full: [8]u8 = undefined;
        std.mem.writeInt(u64, &full, value, .big);
        const start: usize = 8 - @as(usize, byte_count);
        try self.write_slice(full[start..8]);
    }

    fn write_byte(self: *Encoder, byte: u8) RlpError!void {
        const cap: u32 = @intCast(self.buffer.len);
        if (self.offset >= cap) return error.BufferTooSmall;
        self.buffer[self.offset] = byte;
        self.offset += 1;
        assert(self.offset <= cap);
    }

    fn write_slice(self: *Encoder, data: []const u8) RlpError!void {
        const cap: u32 = @intCast(self.buffer.len);
        const len: u32 = @intCast(data.len);
        if (len > cap - self.offset) return error.BufferTooSmall;
        @memcpy(self.buffer[self.offset .. self.offset + len], data);
        self.offset += len;
        assert(self.offset <= cap);
    }
};

pub const Decoder = struct {
    data: []const u8,
    offset: u32,

    pub fn init(data: []const u8) Decoder {
        assert(data.len <= std.math.maxInt(u32));
        const dec = Decoder{
            .data = data,
            .offset = 0,
        };
        assert(dec.offset == 0);
        return dec;
    }

    pub fn is_eof(self: *const Decoder) bool {
        assert(self.offset <= self.data.len);
        const done = self.offset == self.data.len;
        assert(done == (self.offset == @as(u32, @intCast(self.data.len))));
        return done;
    }

    pub fn expect_eof(self: *const Decoder) RlpError!void {
        assert(self.offset <= self.data.len);
        if (!self.is_eof()) return error.TrailingBytes;
        assert(self.offset == self.data.len);
    }

    pub fn decode_bytes(self: *Decoder) RlpError![]const u8 {
        const prefix = try self.read_byte();
        if (prefix < 0x80) {
            return self.data[self.offset - 1 .. self.offset];
        }
        if (prefix >= 0xc0) return error.UnexpectedList;

        const len = try self.read_payload_len(prefix, 0x80);
        const slice = try self.read_slice(len);
        if (len == 1 and slice[0] < 0x80) return error.NonCanonicalEncoding;
        assert(self.offset <= self.data.len);
        return slice;
    }

    pub fn decode_list(self: *Decoder) RlpError!Decoder {
        const prefix = try self.read_byte();
        if (prefix < 0xc0) return error.ExpectedList;

        const len = try self.read_payload_len(prefix, 0xc0);
        const payload = try self.read_slice(len);
        assert(self.offset <= self.data.len);
        return Decoder.init(payload);
    }

    pub fn decode_u64(self: *Decoder) RlpError!u64 {
        const slice = try self.decode_bytes();
        if (slice.len == 0) return 0;
        if (slice.len > 8) return error.IntegerOverflow;
        if (slice[0] == 0) return error.NonCanonicalEncoding;

        var result: u64 = 0;
        for (slice) |byte| {
            result = (result << 8) | @as(u64, byte);
        }
        assert(result > 0);
        assert(slice.len <= 8);
        return result;
    }

    pub fn decode_u16(self: *Decoder) RlpError!u16 {
        const value = try self.decode_u64();
        if (value > std.math.maxInt(u16)) return error.IntegerOverflow;
        const result: u16 = @intCast(value);
        assert(@as(u64, result) == value);
        return result;
    }

    pub fn decode_u8(self: *Decoder) RlpError!u8 {
        const value = try self.decode_u64();
        if (value > std.math.maxInt(u8)) return error.IntegerOverflow;
        const result: u8 = @intCast(value);
        assert(@as(u64, result) == value);
        return result;
    }

    pub fn decode_bool(self: *Decoder) RlpError!bool {
        const value = try self.decode_u64();
        if (value == 0) return false;
        if (value == 1) return true;
        return error.NonCanonicalEncoding;
    }

    fn read_payload_len(self: *Decoder, prefix: u8, base: u8) RlpError!u32 {
        assert(prefix >= base);
        if (prefix <= base + 55) {
            return @as(u32, prefix - base);
        }
        const len_bytes: u8 = prefix - (base + 55);
        if (len_bytes == 0 or len_bytes > 4) return error.IntegerOverflow;
        const raw = try self.read_slice(len_bytes);
        if (raw[0] == 0) return error.NonCanonicalEncoding;

        var len: u32 = 0;
        for (raw) |byte| {
            len = (len << 8) | @as(u32, byte);
        }
        if (len <= 55) return error.NonCanonicalEncoding;
        assert(len > 55);
        return len;
    }

    fn read_byte(self: *Decoder) RlpError!u8 {
        const limit: u32 = @intCast(self.data.len);
        if (self.offset >= limit) return error.UnexpectedEof;
        const byte = self.data[self.offset];
        self.offset += 1;
        assert(self.offset <= limit);
        return byte;
    }

    fn read_slice(self: *Decoder, len: u32) RlpError![]const u8 {
        const limit: u32 = @intCast(self.data.len);
        if (len > limit - self.offset) return error.UnexpectedEof;
        const slice = self.data[self.offset .. self.offset + len];
        self.offset += len;
        assert(self.offset <= limit);
        return slice;
    }
};

test "rlp roundtrips integers, booleans, long bytes, and nested lists canonically" {
    var buf: [256]u8 = undefined;
    var enc = Encoder.init(&buf);

    const payload_str = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const inner_len = u64_encoded_len(0) +
        u64_encoded_len(1) +
        u64_encoded_len(0x01020304) +
        1 +
        bytes_encoded_len(payload_str);

    try enc.encode_list_header(inner_len);
    try enc.encode_u64(0);
    try enc.encode_u64(1);
    try enc.encode_u64(0x01020304);
    try enc.encode_bool(true);
    try enc.encode_bytes(payload_str);

    var dec = Decoder.init(enc.written());
    var list = try dec.decode_list();
    try dec.expect_eof();

    try std.testing.expectEqual(@as(u64, 0), try list.decode_u64());
    try std.testing.expectEqual(@as(u64, 1), try list.decode_u64());
    try std.testing.expectEqual(@as(u64, 0x01020304), try list.decode_u64());
    try std.testing.expectEqual(true, try list.decode_bool());
    try std.testing.expectEqualStrings(payload_str, try list.decode_bytes());
    try list.expect_eof();

    // Negative space: reject non-canonical single-byte string and leading-zero integer.
    var bad1 = Decoder.init(&.{ 0x81, 0x05 });
    try std.testing.expectError(error.NonCanonicalEncoding, bad1.decode_bytes());
    var bad2 = Decoder.init(&.{ 0x82, 0x00, 0x01 });
    try std.testing.expectError(error.NonCanonicalEncoding, bad2.decode_u64());
}
