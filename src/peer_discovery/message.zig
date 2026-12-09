const std = @import("std");
const stdx = @import("stdx");
const rlp = @import("rlp");
const crypto = @import("crypto");
const nr = @import("name_record.zig");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const NodeId = crypto.PublicKey;
pub const NameRecord = nr.NameRecord;
pub const MonadNameRecord = nr.MonadNameRecord;

pub const peer_discovery_version: u16 = 1;
pub const peers_in_response_max: u8 = 16;
pub const message_rlp_bytes_max: u32 = 4096;

pub const MessageTag = enum(u8) {
    ping = 1,
    pong = 2,
    peer_lookup_request = 3,
    peer_lookup_response = 4,
    full_node_raptorcast_request = 5,
    full_node_raptorcast_response = 6,

    pub fn from_u8(raw: u8) ?MessageTag {
        const result: ?MessageTag = switch (raw) {
            1 => .ping,
            2 => .pong,
            3 => .peer_lookup_request,
            4 => .peer_lookup_response,
            5 => .full_node_raptorcast_request,
            6 => .full_node_raptorcast_response,
            else => null,
        };
        if (result) |tag| assert(@intFromEnum(tag) == raw);
        if (result == null) assert(raw == 0 or raw > 6);
        return result;
    }
};

pub const Error = nr.Error || error{
    UnsupportedVersion,
    UnknownMessageTag,
    TooManyPeersInResponse,
    InvalidNodeId,
};

pub const Ping = struct {
    id: u32,
    local_name_record: MonadNameRecord,

    pub fn eql(self: *const Ping, other: *const Ping) bool {
        assert(self.local_name_record.signature.recid <= 3);
        assert(other.local_name_record.signature.recid <= 3);
        return self.id == other.id and
            self.local_name_record.eql(&other.local_name_record);
    }

    pub fn payload_len(self: *const Ping) u32 {
        assert(self.local_name_record.signature.recid <= 3);
        const total = rlp.u64_encoded_len(self.id) + self.local_name_record.encoded_len();
        assert(total < message_rlp_bytes_max);
        return total;
    }

    pub fn encoded_len(self: *const Ping) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total < message_rlp_bytes_max);
        return total;
    }

    pub fn encode(self: *const Ping, enc: *rlp.Encoder) rlp.RlpError!void {
        const start = enc.offset;
        const inner = self.payload_len();
        assert(inner > 0);
        try enc.encode_list_header(inner);
        try enc.encode_u64(self.id);
        try self.local_name_record.encode(enc);
        assert(enc.offset - start == self.encoded_len());
    }

    pub fn decode(dec: *rlp.Decoder) Error!Ping {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const id_u64 = try list.decode_u64();
        if (id_u64 > std.math.maxInt(u32)) {
            return error.IntegerOverflow;
        }
        const local_name_record = try MonadNameRecord.decode(&list);
        try list.expect_eof();

        const id: u32 = @intCast(id_u64);
        assert(@as(u64, id) == id_u64);
        return Ping{
            .id = id,
            .local_name_record = local_name_record,
        };
    }
};

pub const Pong = struct {
    ping_id: u32,
    local_record_seq: u64,

    pub fn eql(self: Pong, other: Pong) bool {
        const same = self.ping_id == other.ping_id and
            self.local_record_seq == other.local_record_seq;
        assert(same == (self.ping_id == other.ping_id and
            self.local_record_seq == other.local_record_seq));
        assert(@sizeOf(Pong) <= 16);
        return same;
    }

    pub fn payload_len(self: Pong) u32 {
        const total = rlp.u64_encoded_len(self.ping_id) +
            rlp.u64_encoded_len(self.local_record_seq);
        assert(total >= 2);
        assert(total <= 14);
        return total;
    }

    pub fn encoded_len(self: Pong) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total <= 15);
        return total;
    }

    pub fn encode(self: Pong, enc: *rlp.Encoder) rlp.RlpError!void {
        const start = enc.offset;
        const inner = self.payload_len();
        assert(inner >= 2);
        try enc.encode_list_header(inner);
        try enc.encode_u64(self.ping_id);
        try enc.encode_u64(self.local_record_seq);
        assert(enc.offset - start == self.encoded_len());
    }

    pub fn decode(dec: *rlp.Decoder) Error!Pong {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const ping_id_u64 = try list.decode_u64();
        if (ping_id_u64 > std.math.maxInt(u32)) {
            return error.IntegerOverflow;
        }
        const local_record_seq = try list.decode_u64();
        try list.expect_eof();

        const ping_id: u32 = @intCast(ping_id_u64);
        assert(@as(u64, ping_id) == ping_id_u64);
        return Pong{
            .ping_id = ping_id,
            .local_record_seq = local_record_seq,
        };
    }
};

pub const PeerLookupRequest = struct {
    lookup_id: u32,
    target: NodeId,
    open_discovery: bool,

    pub fn eql(self: *const PeerLookupRequest, other: *const PeerLookupRequest) bool {
        assert(self.target.compressed[0] == 0x02 or self.target.compressed[0] == 0x03);
        assert(other.target.compressed[0] == 0x02 or other.target.compressed[0] == 0x03);
        return self.lookup_id == other.lookup_id and
            self.target.eql(&other.target) and
            self.open_discovery == other.open_discovery;
    }

    pub fn payload_len(self: *const PeerLookupRequest) u32 {
        const compressed = self.target.to_compressed();
        const total = rlp.u64_encoded_len(self.lookup_id) +
            rlp.bytes_encoded_len(&compressed) +
            1;
        assert(total >= 36);
        assert(total <= 40);
        return total;
    }

    pub fn encoded_len(self: *const PeerLookupRequest) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total <= 41);
        return total;
    }

    pub fn encode(self: *const PeerLookupRequest, enc: *rlp.Encoder) rlp.RlpError!void {
        const start = enc.offset;
        const inner = self.payload_len();
        assert(inner >= 36);
        try enc.encode_list_header(inner);
        try enc.encode_u64(self.lookup_id);
        try encode_node_id(&self.target, enc);
        try enc.encode_bool(self.open_discovery);
        assert(enc.offset - start == self.encoded_len());
    }

    pub fn decode(dec: *rlp.Decoder) Error!PeerLookupRequest {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const lookup_id_u64 = try list.decode_u64();
        if (lookup_id_u64 > std.math.maxInt(u32)) {
            return error.IntegerOverflow;
        }
        const target = try decode_node_id(&list);
        const open_discovery = try list.decode_bool();
        try list.expect_eof();

        const lookup_id: u32 = @intCast(lookup_id_u64);
        assert(@as(u64, lookup_id) == lookup_id_u64);
        return PeerLookupRequest{
            .lookup_id = lookup_id,
            .target = target,
            .open_discovery = open_discovery,
        };
    }
};

pub const PeerLookupResponse = struct {
    lookup_id: u32,
    target: NodeId,
    name_records: [peers_in_response_max]MonadNameRecord,
    name_records_len: u8,

    pub fn init_empty(target_out: *PeerLookupResponse, lookup_id: u32, target: *const NodeId) void {
        assert(target.compressed[0] == 0x02 or target.compressed[0] == 0x03);
        target_out.* = .{
            .lookup_id = lookup_id,
            .target = target.*,
            .name_records = undefined,
            .name_records_len = 0,
        };
        assert(target_out.name_records_len == 0);
    }

    pub fn records_slice(self: *const PeerLookupResponse) []const MonadNameRecord {
        assert(self.name_records_len <= peers_in_response_max);
        const out = self.name_records[0..self.name_records_len];
        assert(out.len == self.name_records_len);
        return out;
    }

    pub fn eql(self: *const PeerLookupResponse, other: *const PeerLookupResponse) bool {
        assert(self.name_records_len <= peers_in_response_max);
        assert(other.name_records_len <= peers_in_response_max);
        if (self.lookup_id != other.lookup_id) return false;
        if (!self.target.eql(&other.target)) return false;
        if (self.name_records_len != other.name_records_len) return false;

        var index: u8 = 0;
        while (index < self.name_records_len) : (index += 1) {
            if (!self.name_records[index].eql(&other.name_records[index])) return false;
        }
        return true;
    }

    pub fn records_payload_len(self: *const PeerLookupResponse) u32 {
        assert(self.name_records_len <= peers_in_response_max);
        var total: u32 = 0;
        var index: u8 = 0;
        while (index < self.name_records_len) : (index += 1) {
            total += self.name_records[index].encoded_len();
        }
        assert(total < message_rlp_bytes_max);
        return total;
    }

    pub fn payload_len(self: *const PeerLookupResponse) u32 {
        const compressed = self.target.to_compressed();
        const records_encoded = rlp.list_encoded_len(self.records_payload_len());
        const total = rlp.u64_encoded_len(self.lookup_id) +
            rlp.bytes_encoded_len(&compressed) +
            records_encoded;
        assert(total >= 36);
        assert(total < message_rlp_bytes_max);
        return total;
    }

    pub fn encoded_len(self: *const PeerLookupResponse) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total < message_rlp_bytes_max);
        return total;
    }

    pub fn encode(self: *const PeerLookupResponse, enc: *rlp.Encoder) rlp.RlpError!void {
        assert(self.name_records_len <= peers_in_response_max);
        const start = enc.offset;
        try enc.encode_list_header(self.payload_len());
        try enc.encode_u64(self.lookup_id);
        try encode_node_id(&self.target, enc);

        try enc.encode_list_header(self.records_payload_len());
        var index: u8 = 0;
        while (index < self.name_records_len) : (index += 1) {
            try self.name_records[index].encode(enc);
        }
        assert(enc.offset - start == self.encoded_len());
    }

    pub fn decode_into(dec: *rlp.Decoder, out: *PeerLookupResponse) Error!void {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const lookup_id_u64 = try list.decode_u64();
        if (lookup_id_u64 > std.math.maxInt(u32)) {
            return error.IntegerOverflow;
        }
        const target = try decode_node_id(&list);
        init_empty(out, @intCast(lookup_id_u64), &target);

        var records_list = try list.decode_list();
        while (!records_list.is_eof()) {
            if (out.name_records_len >= peers_in_response_max) {
                return error.TooManyPeersInResponse;
            }
            out.name_records[out.name_records_len] = try MonadNameRecord.decode(&records_list);
            out.name_records_len += 1;
        }
        try list.expect_eof();
        assert(out.name_records_len <= peers_in_response_max);
    }
};

pub const PeerDiscoveryMessage = union(MessageTag) {
    ping: Ping,
    pong: Pong,
    peer_lookup_request: PeerLookupRequest,
    peer_lookup_response: PeerLookupResponse,
    full_node_raptorcast_request: void,
    full_node_raptorcast_response: void,

    pub fn payload_len(self: *const PeerDiscoveryMessage) u32 {
        const tag_byte: u8 = @intFromEnum(self.*);
        const base = rlp.u64_encoded_len(peer_discovery_version) + rlp.u64_encoded_len(tag_byte);
        const extra: u32 = switch (self.*) {
            .ping => |*m| m.encoded_len(),
            .pong => |m| m.encoded_len(),
            .peer_lookup_request => |*m| m.encoded_len(),
            .peer_lookup_response => |*m| m.encoded_len(),
            .full_node_raptorcast_request => 0,
            .full_node_raptorcast_response => 0,
        };
        const total = base + extra;
        assert(total >= 2);
        assert(total < message_rlp_bytes_max);
        return total;
    }

    pub fn encoded_len(self: *const PeerDiscoveryMessage) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total <= message_rlp_bytes_max);
        return total;
    }

    pub fn encode(self: *const PeerDiscoveryMessage, buffer: []u8) rlp.RlpError![]const u8 {
        var enc = rlp.Encoder.init(buffer);
        const inner = self.payload_len();
        const tag_byte: u8 = @intFromEnum(self.*);
        assert(tag_byte >= 1 and tag_byte <= 6);

        try enc.encode_list_header(inner);
        try enc.encode_u64(peer_discovery_version);
        try enc.encode_u64(tag_byte);
        switch (self.*) {
            .ping => |*m| try m.encode(&enc),
            .pong => |m| try m.encode(&enc),
            .peer_lookup_request => |*m| try m.encode(&enc),
            .peer_lookup_response => |*m| try m.encode(&enc),
            .full_node_raptorcast_request => {},
            .full_node_raptorcast_response => {},
        }

        const out = enc.written();
        assert(out.len == self.encoded_len());
        return out;
    }

    /// Decodes a wire `PeerDiscoveryMessage` in place, enforcing `DIV-013`
    /// (`version == 1`) and rejecting trailing bytes inside or after the outer list.
    pub fn decode_into(data: []const u8, out: *PeerDiscoveryMessage) Error!void {
        assert(data.len <= std.math.maxInt(u32));
        var dec = rlp.Decoder.init(data);
        var list = try dec.decode_list();
        try dec.expect_eof();

        const version = try list.decode_u16();
        // DIV-013: strictly require peer discovery wire version == 1.
        if (version != peer_discovery_version) {
            return error.UnsupportedVersion;
        }

        const tag_raw = try list.decode_u8();
        const tag = MessageTag.from_u8(tag_raw) orelse return error.UnknownMessageTag;
        switch (tag) {
            .ping => out.* = .{ .ping = try Ping.decode(&list) },
            .pong => out.* = .{ .pong = try Pong.decode(&list) },
            .peer_lookup_request => {
                out.* = .{ .peer_lookup_request = try PeerLookupRequest.decode(&list) };
            },
            .peer_lookup_response => {
                out.* = .{ .peer_lookup_response = undefined };
                try PeerLookupResponse.decode_into(&list, &out.peer_lookup_response);
            },
            .full_node_raptorcast_request => out.* = .full_node_raptorcast_request,
            .full_node_raptorcast_response => out.* = .full_node_raptorcast_response,
        }
        try list.expect_eof();
        assert(@intFromEnum(out.*) == tag_raw);
    }
};

fn encode_node_id(node_id: *const NodeId, enc: *rlp.Encoder) rlp.RlpError!void {
    const compressed = node_id.to_compressed();
    assert(compressed.len == crypto.compressed_public_key_bytes);
    const start = enc.offset;
    try enc.encode_bytes(&compressed);
    assert(enc.offset - start == rlp.bytes_encoded_len(&compressed));
}

fn decode_node_id(dec: *rlp.Decoder) Error!NodeId {
    assert(dec.offset <= dec.data.len);
    const bytes = try dec.decode_bytes();
    if (bytes.len != crypto.compressed_public_key_bytes) {
        return error.InvalidNodeId;
    }
    const pubkey = crypto.PublicKey.from_slice(bytes) catch return error.InvalidNodeId;
    assert(pubkey.compressed[0] == 0x02 or pubkey.compressed[0] == 0x03);
    return pubkey;
}

comptime {
    comptime_assert(peer_discovery_version == 1);
    comptime_assert(peers_in_response_max == 16);
    comptime_assert(message_rlp_bytes_max >= 4096);
}

fn expect_snapshot_roundtrip(hex_str: []const u8, out: *PeerDiscoveryMessage) !void {
    assert(hex_str.len % 2 == 0);
    var raw: [2048]u8 = undefined;
    const decoded_bytes = try std.fmt.hexToBytes(&raw, hex_str);
    try PeerDiscoveryMessage.decode_into(decoded_bytes, out);

    var reenc_buf: [message_rlp_bytes_max]u8 = undefined;
    const reencoded = try out.encode(&reenc_buf);
    try std.testing.expectEqualSlices(u8, decoded_bytes, reencoded);
    assert(reencoded.len == decoded_bytes.len);
}

test "all 6 monad insta snapshots decode, verify signatures, and re-encode bit-for-bit" {
    var msg: PeerDiscoveryMessage = undefined;

    // 1. Ping snapshot (monad_peer_discovery__message__test__peer_discovery_message_ping_encoding).
    try expect_snapshot_roundtrip(
        "f8640101f860820101f85bd7847f000001cfc480821f40c401821f40c402821f408002b841" ++
            "c7e018185b1cb4120caadb94067fd5996b9f45109a844441ba2dfdd794802dd9" ++
            "6624b43a9e0a6eb54e99c45db38306c6d8f076fa2a8baf26f1069ddd9133d42501",
        &msg,
    );
    try std.testing.expectEqual(MessageTag.ping, std.meta.activeTag(msg));
    try std.testing.expectEqual(@as(u32, 257), msg.ping.id);
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, msg.ping.local_name_record.name_record.ip);
    try std.testing.expectEqual(@as(u64, 2), msg.ping.local_name_record.name_record.seq);
    _ = try msg.ping.local_name_record.recover_pubkey();

    // 2. Pong snapshot.
    try expect_snapshot_roundtrip("c70102c47b8201c8", &msg);
    try std.testing.expectEqual(MessageTag.pong, std.meta.activeTag(msg));
    try std.testing.expectEqual(@as(u32, 123), msg.pong.ping_id);
    try std.testing.expectEqual(@as(u64, 456), msg.pong.local_record_seq);

    // 3. PeerLookupRequest snapshot.
    try expect_snapshot_roundtrip(
        "e90103e6820315a1026ab176c613cb3b1e0bacc5347fbf7b1967d6207ca5201cb8d72c1b655e2ffe6501",
        &msg,
    );
    try std.testing.expectEqual(MessageTag.peer_lookup_request, std.meta.activeTag(msg));
    try std.testing.expectEqual(@as(u32, 789), msg.peer_lookup_request.lookup_id);
    try std.testing.expectEqual(true, msg.peer_lookup_request.open_discovery);

    // 4. PeerLookupResponse snapshot (3 signed MonadNameRecords).
    try expect_snapshot_roundtrip(
        "f901440104f9013f8203e7a102701ab9b0690598ba69bb2d7fe50be646388ad995f535c52c2bc94aa95cf4" ++
            "d0c7f90117f85bd784c0a80101cfc480821f40c401821f40c402821f408001b84105029b6bc83df8b0" ++
            "5a1bce51d1d425c1b49755ac957759317db4270fc652b59e7dab481f1505233db3da191f2867775f92" ++
            "d905b355115b4491c15747443d4a1201f85bd784c0a80102cfc480821f41c401821f41c402821f4180" ++
            "02b841306c1b9d8f36f44b80dd6e86d202b371068c19c8a3bdc12af9908ff6a8b6f39810e1185b0524" ++
            "d12df369aaaff9893ad8a383ec67649348a5162204aa221095ea01f85bd784c0a80103cfc480821f42" ++
            "c401821f42c402821f428003b84147d6a8d6d668c390a66150348b0131a10a36cec11181dbd55bf5d8" ++
            "b53cf977fe1635ac00f1382c2005f11f126d20f5fff2cd07b1c847a90165bfd6b4a099065401",
        &msg,
    );
    try std.testing.expectEqual(MessageTag.peer_lookup_response, std.meta.activeTag(msg));
    try std.testing.expectEqual(@as(u32, 999), msg.peer_lookup_response.lookup_id);
    try std.testing.expectEqual(@as(u8, 3), msg.peer_lookup_response.name_records_len);
    for (msg.peer_lookup_response.records_slice()) |*rec| {
        _ = try rec.recover_pubkey();
    }

    // 5. FullNodeRaptorcastRequest snapshot.
    try expect_snapshot_roundtrip("c20105", &msg);
    try std.testing.expectEqual(MessageTag.full_node_raptorcast_request, std.meta.activeTag(msg));

    // 6. FullNodeRaptorcastResponse snapshot.
    try expect_snapshot_roundtrip("c20106", &msg);
    try std.testing.expectEqual(MessageTag.full_node_raptorcast_response, std.meta.activeTag(msg));
}

test "div-013 rejects non-v1 wire versions, trailing bytes, unknown tags, and >16 lookup records" {
    var msg: PeerDiscoveryMessage = undefined;

    // DIV-013: version 0 (0x80) and version 2 (0x02) must be rejected.
    try std.testing.expectError(
        error.UnsupportedVersion,
        PeerDiscoveryMessage.decode_into(&.{ 0xc2, 0x80, 0x05 }, &msg),
    );
    try std.testing.expectError(
        error.UnsupportedVersion,
        PeerDiscoveryMessage.decode_into(&.{ 0xc2, 0x02, 0x05 }, &msg),
    );

    // Unknown message tags (0 and 7).
    try std.testing.expectError(
        error.UnknownMessageTag,
        PeerDiscoveryMessage.decode_into(&.{ 0xc2, 0x01, 0x80 }, &msg),
    );
    try std.testing.expectError(
        error.UnknownMessageTag,
        PeerDiscoveryMessage.decode_into(&.{ 0xc2, 0x01, 0x07 }, &msg),
    );

    // Trailing bytes after outer list and extra items inside outer list.
    try std.testing.expectError(
        error.TrailingBytes,
        PeerDiscoveryMessage.decode_into(&.{ 0xc2, 0x01, 0x05, 0x00 }, &msg),
    );
    try std.testing.expectError(
        error.TrailingBytes,
        PeerDiscoveryMessage.decode_into(&.{ 0xc3, 0x01, 0x05, 0x01 }, &msg),
    );

    // Reject PeerLookupResponse containing 17 signed name records (> max 16).
    var prng = stdx.Prng.from_seed(999);
    const kp = crypto.KeyPair.generate(&prng);
    const nr_base = try NameRecord.init(.{
        .ip = .{ 1, 2, 3, 4 },
        .tcp_port = 8000,
        .udp_port = 8000,
        .authenticated_udp_port = 8001,
        .direct_udp_port = null,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = 1,
        .revision = 0,
    });
    const signed = try MonadNameRecord.sign(&nr_base, &kp);
    const compressed = kp.public_key.to_compressed();

    const records_payload: u32 = signed.encoded_len() * 17;
    const resp_payload: u32 = rlp.u64_encoded_len(1) +
        rlp.bytes_encoded_len(&compressed) +
        rlp.list_encoded_len(records_payload);
    const outer_payload: u32 = rlp.u64_encoded_len(1) +
        rlp.u64_encoded_len(4) +
        rlp.list_encoded_len(resp_payload);

    var oversize_buf: [4096]u8 = undefined;
    var enc = rlp.Encoder.init(&oversize_buf);
    try enc.encode_list_header(outer_payload);
    try enc.encode_u64(1);
    try enc.encode_u64(4);
    try enc.encode_list_header(resp_payload);
    try enc.encode_u64(1);
    try enc.encode_bytes(&compressed);
    try enc.encode_list_header(records_payload);
    var count: u8 = 0;
    while (count < 17) : (count += 1) {
        try signed.encode(&enc);
    }

    try std.testing.expectError(
        error.TooManyPeersInResponse,
        PeerDiscoveryMessage.decode_into(enc.written(), &msg),
    );
}
