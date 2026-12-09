const std = @import("std");
const stdx = @import("stdx");
const crypto = @import("crypto");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const type_handshake_initiation: u8 = 1;
pub const type_handshake_response: u8 = 2;
pub const type_cookie_reply: u8 = 3;
pub const type_data: u8 = 4;

pub const public_key_bytes: u32 = crypto.compressed_public_key_bytes;
pub const cipher_tag_bytes: u32 = 16;
pub const mac_tag_bytes: u32 = 16;
pub const timestamp_bytes: u32 = 12;
pub const cookie_bytes: u32 = 16;
pub const nonce_bytes: u32 = 16;

pub const handshake_initiation_bytes: u32 = 150;
pub const handshake_initiation_mac1_offset: u32 = 118;
pub const handshake_initiation_mac2_offset: u32 = 134;

pub const handshake_response_bytes: u32 = 93;
pub const handshake_response_mac1_offset: u32 = 61;
pub const handshake_response_mac2_offset: u32 = 77;

pub const cookie_reply_bytes: u32 = 56;
pub const data_packet_header_bytes: u32 = 32;

comptime {
    comptime_assert(public_key_bytes == 33);
    comptime_assert(handshake_initiation_mac1_offset ==
        4 + 4 + public_key_bytes + public_key_bytes + cipher_tag_bytes +
            timestamp_bytes + cipher_tag_bytes);
    comptime_assert(handshake_initiation_mac2_offset ==
        handshake_initiation_mac1_offset + mac_tag_bytes);
    comptime_assert(handshake_initiation_bytes ==
        handshake_initiation_mac2_offset + mac_tag_bytes);

    comptime_assert(handshake_response_mac1_offset ==
        4 + 4 + 4 + public_key_bytes + cipher_tag_bytes);
    comptime_assert(handshake_response_mac2_offset ==
        handshake_response_mac1_offset + mac_tag_bytes);
    comptime_assert(handshake_response_bytes ==
        handshake_response_mac2_offset + mac_tag_bytes);

    comptime_assert(cookie_reply_bytes == 4 + 4 + nonce_bytes + cookie_bytes + cipher_tag_bytes);
    comptime_assert(data_packet_header_bytes == 4 + 4 + 8 + cipher_tag_bytes);
}

pub const MessageError = error{
    BufferTooSmall,
    InvalidMessageLength,
    InvalidMessageType,
};

pub const IpAddr = union(enum(u8)) {
    v4: [4]u8,
    v6: [16]u8,

    pub fn from_v4(octets: [4]u8) IpAddr {
        const result = IpAddr{ .v4 = octets };
        assert(result == .v4);
        assert(result.v4.len == 4);
        return result;
    }

    pub fn from_v6(octets: [16]u8) IpAddr {
        const result = IpAddr{ .v6 = octets };
        assert(result == .v6);
        assert(result.v6.len == 16);
        return result;
    }

    /// Zero-padded 16-byte representation matching `monad-wireauth/src/protocol/cookies.rs:80-88`.
    pub fn to_16_bytes(self: IpAddr) [16]u8 {
        var out = [_]u8{0} ** 16;
        switch (self) {
            .v4 => |octets| {
                @memcpy(out[0..4], &octets);
                assert(std.mem.eql(u8, out[4..16], &([_]u8{0} ** 12)));
            },
            .v6 => |octets| {
                @memcpy(out[0..16], &octets);
                assert(std.mem.eql(u8, out[0..16], &octets));
            },
        }
        assert(out.len == 16);
        return out;
    }

    pub fn eql(a: IpAddr, b: IpAddr) bool {
        const a_tag = std.meta.activeTag(a);
        const b_tag = std.meta.activeTag(b);
        assert(a_tag == .v4 or a_tag == .v6);
        assert(b_tag == .v4 or b_tag == .v6);
        if (a_tag != b_tag) return false;
        return switch (a) {
            .v4 => |v| std.mem.eql(u8, &v, &b.v4),
            .v6 => |v| std.mem.eql(u8, &v, &b.v6),
        };
    }
};

pub const SocketAddr = struct {
    ip: IpAddr,
    port: u16,

    pub fn init_v4(octets: [4]u8, port: u16) SocketAddr {
        const addr = SocketAddr{
            .ip = IpAddr.from_v4(octets),
            .port = port,
        };
        assert(addr.ip == .v4);
        assert(addr.port == port);
        return addr;
    }

    pub fn init_v6(octets: [16]u8, port: u16) SocketAddr {
        const addr = SocketAddr{
            .ip = IpAddr.from_v6(octets),
            .port = port,
        };
        assert(addr.ip == .v6);
        assert(addr.port == port);
        return addr;
    }

    pub fn eql(a: SocketAddr, b: SocketAddr) bool {
        assert(a.ip == .v4 or a.ip == .v6);
        assert(b.ip == .v4 or b.ip == .v6);
        return a.port == b.port and a.ip.eql(b.ip);
    }
};

/// 150-byte WireAuth HandshakeInitiation (type 1).
pub const HandshakeInitiation = struct {
    message_type: u8 = type_handshake_initiation,
    reserved: [3]u8 = [_]u8{ 0, 0, 0 },
    sender_index: u32 = 0,
    ephemeral_public: [public_key_bytes]u8 = [_]u8{0} ** public_key_bytes,
    encrypted_static: [public_key_bytes]u8 = [_]u8{0} ** public_key_bytes,
    encrypted_static_tag: [cipher_tag_bytes]u8 = [_]u8{0} ** cipher_tag_bytes,
    encrypted_timestamp: [timestamp_bytes]u8 = [_]u8{0} ** timestamp_bytes,
    encrypted_timestamp_tag: [cipher_tag_bytes]u8 = [_]u8{0} ** cipher_tag_bytes,
    mac1: [mac_tag_bytes]u8 = [_]u8{0} ** mac_tag_bytes,
    mac2: [mac_tag_bytes]u8 = [_]u8{0} ** mac_tag_bytes,

    pub fn encode(self: *const HandshakeInitiation, out: *[handshake_initiation_bytes]u8) void {
        assert(self.message_type == type_handshake_initiation);
        out[0] = self.message_type;
        @memcpy(out[1..4], &self.reserved);
        std.mem.writeInt(u32, out[4..8], self.sender_index, .little);
        @memcpy(out[8..41], &self.ephemeral_public);
        @memcpy(out[41..74], &self.encrypted_static);
        @memcpy(out[74..90], &self.encrypted_static_tag);
        @memcpy(out[90..102], &self.encrypted_timestamp);
        @memcpy(out[102..118], &self.encrypted_timestamp_tag);
        @memcpy(out[118..134], &self.mac1);
        @memcpy(out[134..150], &self.mac2);
        assert(out[0] == type_handshake_initiation);
    }

    pub fn decode(bytes: []const u8) MessageError!HandshakeInitiation {
        if (bytes.len != handshake_initiation_bytes) {
            return error.InvalidMessageLength;
        }
        if (bytes[0] != type_handshake_initiation) {
            return error.InvalidMessageType;
        }
        const msg = HandshakeInitiation{
            .message_type = bytes[0],
            .reserved = bytes[1..4].*,
            .sender_index = std.mem.readInt(u32, bytes[4..8], .little),
            .ephemeral_public = bytes[8..41].*,
            .encrypted_static = bytes[41..74].*,
            .encrypted_static_tag = bytes[74..90].*,
            .encrypted_timestamp = bytes[90..102].*,
            .encrypted_timestamp_tag = bytes[102..118].*,
            .mac1 = bytes[118..134].*,
            .mac2 = bytes[134..150].*,
        };
        assert(msg.message_type == type_handshake_initiation);
        assert(bytes.len == handshake_initiation_bytes);
        return msg;
    }
};

/// 93-byte WireAuth HandshakeResponse (type 2).
pub const HandshakeResponse = struct {
    message_type: u8 = type_handshake_response,
    reserved: [3]u8 = [_]u8{ 0, 0, 0 },
    sender_index: u32 = 0,
    receiver_index: u32 = 0,
    ephemeral_public: [public_key_bytes]u8 = [_]u8{0} ** public_key_bytes,
    encrypted_nothing_tag: [cipher_tag_bytes]u8 = [_]u8{0} ** cipher_tag_bytes,
    mac1: [mac_tag_bytes]u8 = [_]u8{0} ** mac_tag_bytes,
    mac2: [mac_tag_bytes]u8 = [_]u8{0} ** mac_tag_bytes,

    pub fn encode(self: *const HandshakeResponse, out: *[handshake_response_bytes]u8) void {
        assert(self.message_type == type_handshake_response);
        out[0] = self.message_type;
        @memcpy(out[1..4], &self.reserved);
        std.mem.writeInt(u32, out[4..8], self.sender_index, .little);
        std.mem.writeInt(u32, out[8..12], self.receiver_index, .little);
        @memcpy(out[12..45], &self.ephemeral_public);
        @memcpy(out[45..61], &self.encrypted_nothing_tag);
        @memcpy(out[61..77], &self.mac1);
        @memcpy(out[77..93], &self.mac2);
        assert(out[0] == type_handshake_response);
    }

    pub fn decode(bytes: []const u8) MessageError!HandshakeResponse {
        if (bytes.len != handshake_response_bytes) {
            return error.InvalidMessageLength;
        }
        if (bytes[0] != type_handshake_response) {
            return error.InvalidMessageType;
        }
        const msg = HandshakeResponse{
            .message_type = bytes[0],
            .reserved = bytes[1..4].*,
            .sender_index = std.mem.readInt(u32, bytes[4..8], .little),
            .receiver_index = std.mem.readInt(u32, bytes[8..12], .little),
            .ephemeral_public = bytes[12..45].*,
            .encrypted_nothing_tag = bytes[45..61].*,
            .mac1 = bytes[61..77].*,
            .mac2 = bytes[77..93].*,
        };
        assert(msg.message_type == type_handshake_response);
        assert(bytes.len == handshake_response_bytes);
        return msg;
    }
};

/// 56-byte WireAuth CookieReply (type 3).
pub const CookieReply = struct {
    message_type: u8 = type_cookie_reply,
    reserved: [3]u8 = [_]u8{ 0, 0, 0 },
    receiver_index: u32 = 0,
    nonce: [nonce_bytes]u8 = [_]u8{0} ** nonce_bytes,
    encrypted_cookie: [cookie_bytes]u8 = [_]u8{0} ** cookie_bytes,
    encrypted_cookie_tag: [cipher_tag_bytes]u8 = [_]u8{0} ** cipher_tag_bytes,

    pub fn encode(self: *const CookieReply, out: *[cookie_reply_bytes]u8) void {
        assert(self.message_type == type_cookie_reply);
        out[0] = self.message_type;
        @memcpy(out[1..4], &self.reserved);
        std.mem.writeInt(u32, out[4..8], self.receiver_index, .little);
        @memcpy(out[8..24], &self.nonce);
        @memcpy(out[24..40], &self.encrypted_cookie);
        @memcpy(out[40..56], &self.encrypted_cookie_tag);
        assert(out[0] == type_cookie_reply);
    }

    pub fn decode(bytes: []const u8) MessageError!CookieReply {
        if (bytes.len != cookie_reply_bytes) {
            return error.InvalidMessageLength;
        }
        if (bytes[0] != type_cookie_reply) {
            return error.InvalidMessageType;
        }
        const msg = CookieReply{
            .message_type = bytes[0],
            .reserved = bytes[1..4].*,
            .receiver_index = std.mem.readInt(u32, bytes[4..8], .little),
            .nonce = bytes[8..24].*,
            .encrypted_cookie = bytes[24..40].*,
            .encrypted_cookie_tag = bytes[40..56].*,
        };
        assert(msg.message_type == type_cookie_reply);
        assert(bytes.len == cookie_reply_bytes);
        return msg;
    }
};

/// 32-byte WireAuth DataPacketHeader (type 4; empty payload indicates Keepalive).
pub const DataPacketHeader = struct {
    message_type: u8 = type_data,
    reserved: [3]u8 = [_]u8{ 0, 0, 0 },
    receiver_index: u32 = 0,
    nonce: u64 = 0,
    tag: [cipher_tag_bytes]u8 = [_]u8{0} ** cipher_tag_bytes,

    pub fn encode(self: *const DataPacketHeader, out: *[data_packet_header_bytes]u8) void {
        assert(self.message_type == type_data);
        out[0] = self.message_type;
        @memcpy(out[1..4], &self.reserved);
        std.mem.writeInt(u32, out[4..8], self.receiver_index, .little);
        std.mem.writeInt(u64, out[8..16], self.nonce, .little);
        @memcpy(out[16..32], &self.tag);
        assert(out[0] == type_data);
    }

    pub fn decode(bytes: []const u8) MessageError!DataPacketHeader {
        if (bytes.len < data_packet_header_bytes) {
            return error.BufferTooSmall;
        }
        if (bytes[0] != type_data) {
            return error.InvalidMessageType;
        }
        const hdr = DataPacketHeader{
            .message_type = bytes[0],
            .reserved = bytes[1..4].*,
            .receiver_index = std.mem.readInt(u32, bytes[4..8], .little),
            .nonce = std.mem.readInt(u64, bytes[8..16], .little),
            .tag = bytes[16..32].*,
        };
        assert(hdr.message_type == type_data);
        assert(bytes.len >= data_packet_header_bytes);
        return hdr;
    }
};

pub const ParsedPacket = union(enum(u8)) {
    handshake_initiation: HandshakeInitiation,
    handshake_response: HandshakeResponse,
    cookie_reply: CookieReply,
    keepalive: DataPacketHeader,
    data: struct {
        header: DataPacketHeader,
        payload: []u8,
    },
};

/// Parses a raw WireAuth UDP datagram at the system boundary.
pub fn parse_packet(bytes: []u8) MessageError!ParsedPacket {
    if (bytes.len == 0) {
        return error.BufferTooSmall;
    }
    const packet_type = bytes[0];
    assert(bytes.len >= 1);
    return switch (packet_type) {
        type_handshake_initiation => .{
            .handshake_initiation = try HandshakeInitiation.decode(bytes),
        },
        type_handshake_response => .{
            .handshake_response = try HandshakeResponse.decode(bytes),
        },
        type_cookie_reply => .{
            .cookie_reply = try CookieReply.decode(bytes),
        },
        type_data => {
            const header = try DataPacketHeader.decode(bytes);
            const payload = bytes[data_packet_header_bytes..];
            assert(bytes.len == data_packet_header_bytes + payload.len);
            if (payload.len == 0) {
                return .{ .keepalive = header };
            } else {
                return .{ .data = .{ .header = header, .payload = payload } };
            }
        },
        else => error.InvalidMessageType,
    };
}

test "wireauth message wire sizes and roundtrip codecs" {
    var init_buf: [handshake_initiation_bytes]u8 = undefined;
    const init_msg = HandshakeInitiation{
        .sender_index = 100,
        .ephemeral_public = [_]u8{0x02} ** public_key_bytes,
        .mac1 = [_]u8{0xAA} ** mac_tag_bytes,
        .mac2 = [_]u8{0xBB} ** mac_tag_bytes,
    };
    init_msg.encode(&init_buf);
    const init_dec = try HandshakeInitiation.decode(&init_buf);
    try std.testing.expectEqual(@as(u32, 100), init_dec.sender_index);
    try std.testing.expectEqualSlices(u8, &init_msg.mac1, &init_dec.mac1);

    var resp_buf: [handshake_response_bytes]u8 = undefined;
    const resp_msg = HandshakeResponse{
        .sender_index = 200,
        .receiver_index = 100,
        .ephemeral_public = [_]u8{0x03} ** public_key_bytes,
    };
    resp_msg.encode(&resp_buf);
    const resp_dec = try HandshakeResponse.decode(&resp_buf);
    try std.testing.expectEqual(@as(u32, 200), resp_dec.sender_index);
    try std.testing.expectEqual(@as(u32, 100), resp_dec.receiver_index);

    var cookie_buf: [cookie_reply_bytes]u8 = undefined;
    const cookie_msg = CookieReply{
        .receiver_index = 77,
        .nonce = [_]u8{0x11} ** nonce_bytes,
        .encrypted_cookie = [_]u8{0x22} ** cookie_bytes,
        .encrypted_cookie_tag = [_]u8{0x33} ** cipher_tag_bytes,
    };
    cookie_msg.encode(&cookie_buf);
    const cookie_dec = try CookieReply.decode(&cookie_buf);
    try std.testing.expectEqual(@as(u32, 77), cookie_dec.receiver_index);

    var data_buf: [data_packet_header_bytes]u8 = undefined;
    const data_hdr = DataPacketHeader{
        .receiver_index = 5,
        .nonce = 42,
        .tag = [_]u8{0x99} ** cipher_tag_bytes,
    };
    data_hdr.encode(&data_buf);
    const parsed = try parse_packet(&data_buf);
    try std.testing.expect(parsed == .keepalive);
    try std.testing.expectEqual(@as(u64, 42), parsed.keepalive.nonce);
}
