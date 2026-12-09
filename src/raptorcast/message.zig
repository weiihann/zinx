const std = @import("std");
const stdx = @import("stdx");
const rlp = @import("rlp");
const crypto = @import("crypto");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

/// Router wire serialization version (`monad-raptorcast::message::SERIALIZE_VERSION`).
pub const serialize_version: u32 = 1;
/// Hard 3 MiB cap on outer RLP router messages (`monad-raptorcast::message::MAX_MESSAGE_SIZE`).
pub const message_bytes_max: u32 = 3 * 1024 * 1024;
/// Leading 65-byte recoverable signature on TCP P2P frames.
pub const tcp_signature_bytes: u32 = crypto.signature_bytes;
/// Encoded length of `[serialize_version=1, compression=1|2]` RLP list (`0xc2 0x01 0x01|0x02`).
const version_rlp_bytes: u32 = 3;

comptime {
    comptime_assert(message_bytes_max == 3_145_728);
    comptime_assert(tcp_signature_bytes == 65);
    comptime_assert(version_rlp_bytes == 3);
}

pub const CompressionVersion = enum(u8) {
    uncompressed = 1,
    zstd = 2,
};

pub const MessageType = enum(u8) {
    app = 1,
    peer_discovery = 2,
    full_nodes_group = 3,
};

pub const NetworkMessageVersion = struct {
    serialize_version: u32,
    compression_version: CompressionVersion,
};

pub const DecodeOptions = struct {
    allow_zstd: bool,
};

pub const DecodedRouterMessage = struct {
    version: NetworkMessageVersion,
    message_type: MessageType,
    /// Raw single RLP item for the inner message (`App`, `PeerDiscovery`, or `FullNodesGroup`).
    payload_rlp: []const u8,
};

pub const DecodedTcpFrame = struct {
    sender: crypto.PublicKey,
    router: DecodedRouterMessage,
};

pub const Error = error{
    MessageTooLarge,
    BufferTooSmall,
    ExtraDataAfterHeader,
    ExtraDataInPayload,
    InvalidRlp,
    UnsupportedSerializeVersion,
    InvalidCompressionVersion,
    UnknownMessageType,
    ZstdDisabled,
    ZstdUnsupported,
    FrameTooShort,
    InvalidSignature,
    RecoveryFailed,
};

/// Encodes `[NetworkMessageVersion(1, uncompressed), msg_type, payload_rlp]` into `out_buf`.
/// `payload_rlp` must already be a single canonical RLP item.
pub fn encode_router_message(
    msg_type: MessageType,
    payload_rlp: []const u8,
    out_buf: []u8,
) Error![]const u8 {
    assert(payload_rlp.len > 0);
    if (payload_rlp.len > message_bytes_max) return error.MessageTooLarge;

    const payload_len: u32 = @intCast(payload_rlp.len);
    const list_body_len: u32 = version_rlp_bytes + 1 + payload_len;
    const total_len: u32 = rlp.list_encoded_len(list_body_len);
    if (total_len > message_bytes_max) return error.MessageTooLarge;
    if (total_len > out_buf.len) return error.BufferTooSmall;

    var enc = rlp.Encoder.init(out_buf[0..total_len]);
    enc.encode_list_header(list_body_len) catch return error.BufferTooSmall;
    encode_network_version(&enc, .{
        .serialize_version = serialize_version,
        .compression_version = .uncompressed,
    }) catch return error.BufferTooSmall;
    enc.encode_u64(@intFromEnum(msg_type)) catch return error.BufferTooSmall;

    const write_start: usize = enc.offset;
    @memcpy(out_buf[write_start .. write_start + payload_rlp.len], payload_rlp);
    const final_len: usize = write_start + payload_rlp.len;
    assert(final_len == total_len);
    return out_buf[0..final_len];
}

/// Convenience helper that RLP-encodes raw bytes as the inner payload of a router message.
pub fn encode_router_bytes_payload(
    msg_type: MessageType,
    raw_bytes: []const u8,
    out_buf: []u8,
) Error![]const u8 {
    if (raw_bytes.len > message_bytes_max) return error.MessageTooLarge;
    const item_len: u32 = rlp.bytes_encoded_len(raw_bytes);
    const list_body_len: u32 = version_rlp_bytes + 1 + item_len;
    const total_len: u32 = rlp.list_encoded_len(list_body_len);
    if (total_len > message_bytes_max) return error.MessageTooLarge;
    if (total_len > out_buf.len) return error.BufferTooSmall;

    var enc = rlp.Encoder.init(out_buf[0..total_len]);
    enc.encode_list_header(list_body_len) catch return error.BufferTooSmall;
    encode_network_version(&enc, .{
        .serialize_version = serialize_version,
        .compression_version = .uncompressed,
    }) catch return error.BufferTooSmall;
    enc.encode_u64(@intFromEnum(msg_type)) catch return error.BufferTooSmall;
    enc.encode_bytes(raw_bytes) catch return error.BufferTooSmall;

    const written = enc.written();
    assert(written.len == total_len);
    assert(written.len <= message_bytes_max);
    return written;
}

/// Decodes and validates an outer RLP router envelope (`monad-raptorcast::message.rs`).
pub fn decode_router_message(
    data: []const u8,
    options: DecodeOptions,
) Error!DecodedRouterMessage {
    assert(message_bytes_max == 3 * 1024 * 1024);
    if (data.len > message_bytes_max) return error.MessageTooLarge;
    if (data.len == 0) return error.InvalidRlp;

    var outer = rlp.Decoder.init(data);
    var body = outer.decode_list() catch return error.InvalidRlp;
    outer.expect_eof() catch return error.ExtraDataAfterHeader;

    const version = try decode_network_version(&body);
    const raw_type = body.decode_u8() catch return error.InvalidRlp;
    const msg_type = parse_message_type(raw_type) orelse return error.UnknownMessageType;

    if (msg_type == .app and version.compression_version == .zstd) {
        if (!options.allow_zstd) return error.ZstdDisabled;
        return error.ZstdUnsupported;
    }

    const payload_rlp = try take_single_rlp_item(&body);
    body.expect_eof() catch return error.ExtraDataInPayload;
    assert(payload_rlp.len > 0);
    return .{
        .version = version,
        .message_type = msg_type,
        .payload_rlp = payload_rlp,
    };
}

/// Encodes a TCP P2P frame: `signature(65B, RaptorcastAppMessage) || router_msg`.
pub fn encode_tcp_frame(
    keypair: *const crypto.KeyPair,
    router_msg: []const u8,
    out_buf: []u8,
) Error![]const u8 {
    assert(router_msg.len > 0);
    if (router_msg.len > message_bytes_max) return error.MessageTooLarge;

    const total_len: usize = @as(usize, tcp_signature_bytes) + router_msg.len;
    if (total_len > out_buf.len) return error.BufferTooSmall;

    const sig = keypair.sign(.raptorcast_app_message, router_msg);
    const sig_bytes = sig.to_bytes();
    @memcpy(out_buf[0..tcp_signature_bytes], &sig_bytes);
    @memcpy(out_buf[tcp_signature_bytes..total_len], router_msg);
    assert(total_len == @as(usize, tcp_signature_bytes) + router_msg.len);
    return out_buf[0..total_len];
}

/// Verifies a TCP P2P frame (`signature(65B, RaptorcastAppMessage) || router_msg`)
/// and decodes its outer RLP router envelope.
/// DIV-016: recover the secp256k1 sender before invoking RLP decoding.
pub fn decode_tcp_frame(
    frame: []const u8,
    options: DecodeOptions,
) Error!DecodedTcpFrame {
    assert(tcp_signature_bytes == 65);
    if (frame.len < tcp_signature_bytes) return error.FrameTooShort;

    const router_bytes = frame[tcp_signature_bytes..];
    if (router_bytes.len > message_bytes_max) return error.MessageTooLarge;

    const sig = crypto.Signature.from_bytes(frame[0..tcp_signature_bytes]) catch {
        return error.InvalidSignature;
    };
    const sender = sig.recover(.raptorcast_app_message, router_bytes) catch {
        return error.RecoveryFailed;
    };
    assert(sender.compressed[0] == 0x02 or sender.compressed[0] == 0x03);
    const router = try decode_router_message(router_bytes, options);
    return .{ .sender = sender, .router = router };
}

fn encode_network_version(
    enc: *rlp.Encoder,
    version: NetworkMessageVersion,
) rlp.RlpError!void {
    const comp_val: u64 = @intFromEnum(version.compression_version);
    const body_len = rlp.u64_encoded_len(version.serialize_version) +
        rlp.u64_encoded_len(comp_val);
    assert(body_len >= 2);
    try enc.encode_list_header(body_len);
    try enc.encode_u64(version.serialize_version);
    try enc.encode_u64(comp_val);
    assert(enc.offset > 0);
}

fn decode_network_version(dec: *rlp.Decoder) Error!NetworkMessageVersion {
    var list = dec.decode_list() catch return error.InvalidRlp;
    const raw_ser = list.decode_u64() catch return error.InvalidRlp;
    if (raw_ser != serialize_version) return error.UnsupportedSerializeVersion;

    const raw_comp = list.decode_u8() catch return error.InvalidRlp;
    list.expect_eof() catch return error.InvalidRlp;

    const compression: CompressionVersion = switch (raw_comp) {
        1 => .uncompressed,
        2 => .zstd,
        else => return error.InvalidCompressionVersion,
    };
    assert(raw_ser == serialize_version);
    assert(raw_comp == 1 or raw_comp == 2);
    return .{
        .serialize_version = @intCast(raw_ser),
        .compression_version = compression,
    };
}

fn parse_message_type(raw: u8) ?MessageType {
    const result: ?MessageType = switch (raw) {
        1 => .app,
        2 => .peer_discovery,
        3 => .full_nodes_group,
        else => null,
    };
    assert(result == null or (raw >= 1 and raw <= 3));
    assert(result != null or (raw == 0 or raw > 3));
    return result;
}

fn take_single_rlp_item(dec: *rlp.Decoder) Error![]const u8 {
    assert(dec.offset <= dec.data.len);
    if (dec.is_eof()) return error.InvalidRlp;
    const start: u32 = dec.offset;
    const prefix = dec.data[start];
    if (prefix < 0xc0) {
        _ = dec.decode_bytes() catch return error.InvalidRlp;
    } else {
        _ = dec.decode_list() catch return error.InvalidRlp;
    }
    const end: u32 = dec.offset;
    assert(end > start);
    return dec.data[start..end];
}

test "router message encodes canonical RLP envelope and rejects zstd and trailing bytes" {
    var inner_buf: [16]u8 = undefined;
    var inner_enc = rlp.Encoder.init(&inner_buf);
    try inner_enc.encode_list_header(1);
    try inner_enc.encode_u64(42);
    const inner_rlp = inner_enc.written();

    var wire_buf: [64]u8 = undefined;
    const encoded = try encode_router_message(.app, inner_rlp, &wire_buf);
    // Expected: outer list(6): [list(2)[1, 1], 1, list(1)[42]] = c6 c2 01 01 01 c1 2a
    const expected = [_]u8{ 0xc6, 0xc2, 0x01, 0x01, 0x01, 0xc1, 0x2a };
    try std.testing.expectEqualSlices(u8, &expected, encoded);

    const decoded = try decode_router_message(encoded, .{ .allow_zstd = false });
    try std.testing.expectEqual(@as(u32, 1), decoded.version.serialize_version);
    try std.testing.expectEqual(
        CompressionVersion.uncompressed,
        decoded.version.compression_version,
    );
    try std.testing.expectEqual(MessageType.app, decoded.message_type);
    try std.testing.expectEqualSlices(u8, inner_rlp, decoded.payload_rlp);

    // ZSTD compression=2 rejected by default.
    const zstd_wire = [_]u8{ 0xc8, 0xc2, 0x01, 0x02, 0x01, 0x0a, 0x82, 0xaa, 0xbb };
    try std.testing.expectError(
        error.ZstdDisabled,
        decode_router_message(&zstd_wire, .{ .allow_zstd = false }),
    );

    // Trailing data after outer list rejected.
    var trailing_after: [8]u8 = undefined;
    @memcpy(trailing_after[0..7], &expected);
    trailing_after[7] = 0x99;
    try std.testing.expectError(
        error.ExtraDataAfterHeader,
        decode_router_message(&trailing_after, .{ .allow_zstd = false }),
    );

    // Extra data inside outer list rejected.
    const extra_inside = [_]u8{ 0xc7, 0xc2, 0x01, 0x01, 0x01, 0xc1, 0x2a, 0x05 };
    try std.testing.expectError(
        error.ExtraDataInPayload,
        decode_router_message(&extra_inside, .{ .allow_zstd = false }),
    );

    // Unknown message type rejected.
    const unknown_type = [_]u8{ 0xc6, 0xc2, 0x01, 0x01, 0x63, 0xc1, 0x2a };
    try std.testing.expectError(
        error.UnknownMessageType,
        decode_router_message(&unknown_type, .{ .allow_zstd = false }),
    );
}

test "tcp p2p frame signs and verifies with RaptorcastAppMessage domain" {
    const secret = [_]u8{7} ** 32;
    const kp = try crypto.KeyPair.from_secret_bytes(&secret);

    var router_buf: [128]u8 = undefined;
    const router = try encode_router_bytes_payload(.app, "hello monad tcp", &router_buf);

    var frame_buf: [256]u8 = undefined;
    const frame = try encode_tcp_frame(&kp, router, &frame_buf);
    try std.testing.expectEqual(tcp_signature_bytes + router.len, frame.len);

    const decoded = try decode_tcp_frame(frame, .{ .allow_zstd = false });
    try std.testing.expect(decoded.sender.eql(&kp.public_key));
    try std.testing.expectEqual(MessageType.app, decoded.router.message_type);

    var inner = rlp.Decoder.init(decoded.router.payload_rlp);
    try std.testing.expectEqualStrings("hello monad tcp", try inner.decode_bytes());

    // Tampered byte recovers wrong key or fails RLP.
    var bad_frame: [256]u8 = undefined;
    @memcpy(bad_frame[0..frame.len], frame);
    bad_frame[frame.len - 1] ^= 0x01;
    const bad_dec = try decode_tcp_frame(bad_frame[0..frame.len], .{ .allow_zstd = false });
    try std.testing.expect(!bad_dec.sender.eql(&kp.public_key));

    // Too-short frame rejected.
    try std.testing.expectError(
        error.FrameTooShort,
        decode_tcp_frame(frame[0..64], .{ .allow_zstd = false }),
    );
}

fn unrecoverable_low_s_signature_bytes() [tcp_signature_bytes]u8 {
    var bytes: [tcp_signature_bytes]u8 = [_]u8{0} ** tcp_signature_bytes;
    bytes[0] = 0x10;
    bytes[63] = 0x01;
    bytes[64] = 0x02;
    assert(bytes[0] == 0x10);
    assert(bytes[64] == 0x02);
    return bytes;
}

test "DIV-016: decode_tcp_frame verifies signature recovery before RLP decoding" {
    const malformed_rlp = [_]u8{ 0xf8, 0xff, 0x01, 0x02 };

    var invalid_sig_frame: [tcp_signature_bytes + malformed_rlp.len]u8 = [_]u8{0} **
        (tcp_signature_bytes + malformed_rlp.len);
    @memcpy(invalid_sig_frame[tcp_signature_bytes..], &malformed_rlp);
    try std.testing.expectError(
        error.InvalidSignature,
        decode_tcp_frame(&invalid_sig_frame, .{ .allow_zstd = false }),
    );

    var unrecov_frame: [tcp_signature_bytes + malformed_rlp.len]u8 = undefined;
    const unrecov_sig = unrecoverable_low_s_signature_bytes();
    @memcpy(unrecov_frame[0..tcp_signature_bytes], &unrecov_sig);
    @memcpy(unrecov_frame[tcp_signature_bytes..], &malformed_rlp);
    try std.testing.expectError(
        error.RecoveryFailed,
        decode_tcp_frame(&unrecov_frame, .{ .allow_zstd = false }),
    );

    const secret = [_]u8{9} ** 32;
    const kp = try crypto.KeyPair.from_secret_bytes(&secret);
    var signed_bad_rlp: [128]u8 = undefined;
    const framed = try encode_tcp_frame(&kp, &malformed_rlp, &signed_bad_rlp);
    try std.testing.expectError(
        error.InvalidRlp,
        decode_tcp_frame(framed, .{ .allow_zstd = false }),
    );
}
