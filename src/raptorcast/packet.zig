const std = @import("std");
const stdx = @import("stdx");
const merkle = @import("merkle");
const raptor = @import("raptor");
const crypto = @import("crypto");
const assigner = @import("assigner.zig");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const version_v0: u16 = 0;
pub const version_v1: u16 = 1;
pub const signature_bytes: u16 = crypto.signature_bytes;
pub const common_header_bytes: u16 = signature_bytes + 2;
pub const merkle_hash_bytes: u16 = 20;

pub const v0_header_bytes: u16 = 108;
pub const v0_chunk_header_bytes: u16 = 24;
pub const v0_depth_min: u8 = 1;
pub const v0_depth_max: u8 = 9;
pub const v0_default_depth: u8 = 6;
pub const v0_min_chunk_len: u16 = 960;
pub const v0_min_segment_len: u16 = 1252;
pub const v0_max_segment_len: u16 = 1472;
pub const v0_max_redundancy: assigner.Redundancy = assigner.Redundancy.regular_max;

pub const v1_header_bytes: u16 = 117;
pub const v1_chunk_header_bytes: u16 = 4;
pub const v1_encoding_scheme_deterministic25: u8 = 1;
pub const v1_depth_min: u8 = 3;
pub const v1_depth_max: u8 = 15;
pub const v1_default_segment_len: u16 = 1440;
pub const v1_min_symbol_len: u16 = 1039;
pub const v1_max_symbol_len: u16 = 1279;
pub const v1_default_redundancy: assigner.Redundancy = assigner.Redundancy.deterministic_default;

pub const max_message_bytes: u32 = 3 * 1024 * 1024;
pub const max_num_packets: u16 = 65535;

comptime {
    comptime_assert(common_header_bytes == 67);
    comptime_assert(v0_header_bytes == 65 + 2 + 1 + 8 + 8 + 20 + 4);
    comptime_assert(v0_chunk_header_bytes == 20 + 1 + 1 + 2);
    comptime_assert(v0_min_segment_len == v0_header_bytes + 8 * 20 + v0_chunk_header_bytes + 960);
    comptime_assert(v1_header_bytes == 65 + 2 + 1 + 1 + 8 + 8 + 8 + 20 + 4);
    comptime_assert(v1_chunk_header_bytes == 2 + 2);
    comptime_assert(v1_min_symbol_len == v1_default_segment_len - v1_header_bytes - 14 * 20 - 4);
    comptime_assert(v1_max_symbol_len == v1_default_segment_len - v1_header_bytes - 2 * 20 - 4);
}

pub const BroadcastMode = enum(u8) {
    unspecified = 0,
    secondary = 1,
    primary = 2,
};

pub const GroupId = union(enum) {
    primary: u64,
    secondary: u64,

    pub fn raw_value(self: GroupId) u64 {
        const val: u64 = switch (self) {
            .primary => |epoch| epoch,
            .secondary => |round| round,
        };
        assert(self == .primary or self == .secondary);
        assert(val == switch (self) {
            .primary => |e| e,
            .secondary => |r| r,
        });
        return val;
    }
};

pub const EncodingScheme = union(enum) {
    unspecified,
    deterministic25: u64,
};

/// Signed-over header key used both for ECDSA verification and signature cache lookup.
pub const SignedOverData = union(enum) {
    v0: [v0_header_bytes + merkle_hash_bytes]u8,
    v1: [v1_header_bytes]u8,

    pub fn signature_slice(self: *const SignedOverData) []const u8 {
        const slice: []const u8 = switch (self.*) {
            .v0 => |*buf| buf[0..signature_bytes],
            .v1 => |*buf| buf[0..signature_bytes],
        };
        assert(slice.len == signature_bytes);
        assert(slice.len == 65);
        return slice;
    }

    pub fn signed_message_slice(self: *const SignedOverData) []const u8 {
        const slice: []const u8 = switch (self.*) {
            .v0 => |*buf| buf[signature_bytes..],
            .v1 => |*buf| buf[signature_bytes..],
        };
        assert(slice.len == (v0_header_bytes + merkle_hash_bytes - signature_bytes) or
            slice.len == (v1_header_bytes - signature_bytes));
        assert(slice.len > 0);
        return slice;
    }

    pub fn eql(self: *const SignedOverData, other: *const SignedOverData) bool {
        assert(self.signature_slice().len == 65);
        assert(other.signature_slice().len == 65);
        return switch (self.*) {
            .v0 => |*a| switch (other.*) {
                .v0 => |*b| std.mem.eql(u8, a, b),
                .v1 => false,
            },
            .v1 => |*a| switch (other.*) {
                .v1 => |*b| std.mem.eql(u8, a, b),
                .v0 => false,
            },
        };
    }
};

pub const ParseError = error{
    TooShort,
    TooLong,
    UnknownVersion,
    InvalidTreeDepth,
    InvalidBroadcastBits,
    InvalidReservedBits,
    InvalidChunkHeader,
    InvalidEncodingScheme,
};

pub const ValidateError = error{
    InvalidBroadcastMode,
    InvalidAppMessageLen,
    InvalidTimestamp,
    InvalidChunkLen,
    InvalidChunkId,
    InvalidMerkleProof,
    InvalidSignature,
    RecoveryFailed,
};

pub const BuildError = error{
    AppMessageEmpty,
    AppMessageTooLarge,
    InvalidMerkleTreeDepth,
    InvalidSegmentLength,
    RedundancyTooHigh,
    TooManyChunks,
    EncoderCreationFailed,
    ScratchTooSmall,
    ZeroStake,
    TooManyNodes,
    ArithmeticOverflow,
};

pub const ParsedPacketV0 = struct {
    raw_packet: []const u8,
    signature_raw: *const [signature_bytes]u8,
    flags_depth: u8,
    broadcast_mode: BroadcastMode,
    tree_depth: u8,
    group_id_raw: u64,
    unix_ts_ms: u64,
    app_message_hash: merkle.Hash20,
    app_message_len: u32,
    merkle_proof_raw: []const u8,
    recipient_hash: crypto.NodeIdHash,
    merkle_leaf_idx: u8,
    reserved: u8,
    chunk_id: u16,
    chunk_header_and_payload: []const u8,
    symbol_payload: []const u8,
};

pub const ParsedPacketV1 = struct {
    raw_packet: []const u8,
    signature_raw: *const [signature_bytes]u8,
    mode_depth: u8,
    broadcast_mode: BroadcastMode,
    tree_depth: u8,
    encoding_scheme_variant: u8,
    round: u64,
    epoch: u64,
    unix_ts_ms: u64,
    global_merkle_root: merkle.Hash20,
    app_message_len: u32,
    merkle_proof_raw: []const u8,
    chunk_id: u16,
    chunk_header_and_payload: []const u8,
    symbol_payload: []const u8,
};

pub const ParsedPacket = union(enum) {
    v0: ParsedPacketV0,
    v1: ParsedPacketV1,
};

pub const ValidatedMeta = struct {
    symbol_payload: []const u8,
    raw_packet: []const u8,
    group_id: GroupId,
    unix_ts_ms: u64,
    app_message_hash: ?merkle.Hash20,
    merkle_root: merkle.Hash20,
    app_message_len: u32,
    encoding_scheme: EncodingScheme,
    broadcast_mode: BroadcastMode,
    recipient_hash: ?crypto.NodeIdHash,
    chunk_id: u16,
    num_source_symbols: u16,
    encoded_symbol_capacity: u32,
    signed_over: SignedOverData,
};

pub const ValidatedChunk = struct {
    symbol_payload: []const u8,
    raw_packet: []const u8,
    signature_raw: [signature_bytes]u8,
    author: crypto.PublicKey,
    group_id: GroupId,
    unix_ts_ms: u64,
    app_message_hash: ?merkle.Hash20,
    merkle_root: merkle.Hash20,
    app_message_len: u32,
    encoding_scheme: EncodingScheme,
    broadcast_mode: BroadcastMode,
    recipient_hash: ?crypto.NodeIdHash,
    chunk_id: u16,
    num_source_symbols: u16,
    encoded_symbol_capacity: u32,
    signed_over: SignedOverData,

    pub fn from_meta(meta: *const ValidatedMeta, author: *const crypto.PublicKey) ValidatedChunk {
        assert(meta.symbol_payload.len > 0);
        assert(meta.num_source_symbols >= raptor.source_symbols_min);
        var sig_raw: [signature_bytes]u8 = undefined;
        @memcpy(&sig_raw, meta.signed_over.signature_slice());
        return .{
            .symbol_payload = meta.symbol_payload,
            .raw_packet = meta.raw_packet,
            .signature_raw = sig_raw,
            .author = author.*,
            .group_id = meta.group_id,
            .unix_ts_ms = meta.unix_ts_ms,
            .app_message_hash = meta.app_message_hash,
            .merkle_root = meta.merkle_root,
            .app_message_len = meta.app_message_len,
            .encoding_scheme = meta.encoding_scheme,
            .broadcast_mode = meta.broadcast_mode,
            .recipient_hash = meta.recipient_hash,
            .chunk_id = meta.chunk_id,
            .num_source_symbols = meta.num_source_symbols,
            .encoded_symbol_capacity = meta.encoded_symbol_capacity,
            .signed_over = meta.signed_over,
        };
    }

    pub fn global_merkle_root(self: *const ValidatedChunk) ?merkle.Hash20 {
        assert(self.app_message_len > 0);
        assert(self.app_message_len <= max_message_bytes);
        return switch (self.encoding_scheme) {
            .deterministic25 => self.merkle_root,
            .unspecified => null,
        };
    }

    pub fn verify_v0_app_message_hash(self: *const ValidatedChunk, decoded: []const u8) ?bool {
        assert(decoded.len <= max_message_bytes);
        const expected = self.app_message_hash orelse return null;
        const actual = merkle.hash_leaf(decoded);
        assert(actual.len == 20);
        return std.mem.eql(u8, &expected, &actual);
    }
};

/// Zero-copy wire parser for V0 Regular and V1 Deterministic25 packets.
pub fn parse_packet(data: []const u8) ParseError!ParsedPacket {
    assert(common_header_bytes == 67);
    if (data.len < common_header_bytes) return error.TooShort;

    const version = std.mem.readInt(u16, data[signature_bytes..][0..2], .little);
    const parsed: ParsedPacket = switch (version) {
        version_v0 => .{ .v0 = try parse_packet_v0(data) },
        version_v1 => .{ .v1 = try parse_packet_v1(data) },
        else => return error.UnknownVersion,
    };
    assert(version == version_v0 or version == version_v1);
    return parsed;
}

fn parse_packet_v0(data: []const u8) ParseError!ParsedPacketV0 {
    assert(data.len >= common_header_bytes);
    if (data.len < v0_header_bytes) return error.TooShort;

    const flags_depth = data[67];
    const mode = try parse_v0_broadcast_mode(flags_depth);
    const depth: u8 = flags_depth & 0x0f;
    if (depth < v0_depth_min or depth > v0_depth_max) return error.InvalidTreeDepth;

    const proof_len: u16 = @as(u16, depth - 1) * merkle_hash_bytes;
    const chunk_hdr_start: u16 = v0_header_bytes + proof_len;
    const payload_start: u16 = chunk_hdr_start + v0_chunk_header_bytes;
    if (data.len <= payload_start) return error.TooShort;

    const chunk_hdr = data[chunk_hdr_start..payload_start];
    assert(chunk_hdr.len == v0_chunk_header_bytes);
    return .{
        .raw_packet = data,
        .signature_raw = data[0..signature_bytes],
        .flags_depth = flags_depth,
        .broadcast_mode = mode,
        .tree_depth = depth,
        .group_id_raw = std.mem.readInt(u64, data[68..76], .little),
        .unix_ts_ms = std.mem.readInt(u64, data[76..84], .little),
        .app_message_hash = data[84..104].*,
        .app_message_len = std.mem.readInt(u32, data[104..108], .little),
        .merkle_proof_raw = data[v0_header_bytes..chunk_hdr_start],
        .recipient_hash = chunk_hdr[0..20].*,
        .merkle_leaf_idx = chunk_hdr[20],
        .reserved = chunk_hdr[21],
        .chunk_id = std.mem.readInt(u16, chunk_hdr[22..24], .little),
        .chunk_header_and_payload = data[chunk_hdr_start..],
        .symbol_payload = data[payload_start..],
    };
}

fn parse_v0_broadcast_mode(flags_depth: u8) ParseError!BroadcastMode {
    const bits: u8 = flags_depth >> 6;
    assert(bits <= 3);
    const mode: BroadcastMode = switch (bits) {
        0b00 => .unspecified,
        0b01 => .secondary,
        0b10 => .primary,
        0b11 => return error.InvalidBroadcastBits,
        else => unreachable,
    };
    assert(bits != 0b11);
    return mode;
}

fn parse_packet_v1(data: []const u8) ParseError!ParsedPacketV1 {
    assert(data.len >= common_header_bytes);
    if (data.len < v1_default_segment_len) return error.TooShort;
    if (data.len > v1_default_segment_len) return error.TooLong;

    const mode_depth = data[67];
    if ((mode_depth & 0b0011_0000) != 0) return error.InvalidReservedBits;
    const mode: BroadcastMode = switch (mode_depth >> 6) {
        0b10 => .primary,
        0b01 => .secondary,
        else => return error.InvalidBroadcastBits,
    };

    const depth: u8 = mode_depth & 0x0f;
    if (depth < v1_depth_min or depth > v1_depth_max) return error.InvalidTreeDepth;

    const scheme = data[68];
    if (scheme != v1_encoding_scheme_deterministic25) return error.InvalidEncodingScheme;

    const proof_len: u16 = @as(u16, depth - 1) * merkle_hash_bytes;
    const chunk_hdr_start: u16 = v1_header_bytes + proof_len;
    const payload_start: u16 = chunk_hdr_start + v1_chunk_header_bytes;
    assert(payload_start < data.len);

    const reserved = std.mem.readInt(u16, data[chunk_hdr_start..][0..2], .little);
    if (reserved != 0) return error.InvalidChunkHeader;

    return .{
        .raw_packet = data,
        .signature_raw = data[0..signature_bytes],
        .mode_depth = mode_depth,
        .broadcast_mode = mode,
        .tree_depth = depth,
        .encoding_scheme_variant = scheme,
        .round = std.mem.readInt(u64, data[69..77], .little),
        .epoch = std.mem.readInt(u64, data[77..85], .little),
        .unix_ts_ms = std.mem.readInt(u64, data[85..93], .little),
        .global_merkle_root = data[93..113].*,
        .app_message_len = std.mem.readInt(u32, data[113..117], .little),
        .merkle_proof_raw = data[v1_header_bytes..chunk_hdr_start],
        .chunk_id = std.mem.readInt(u16, data[chunk_hdr_start + 2 ..][0..2], .little),
        .chunk_header_and_payload = data[chunk_hdr_start..],
        .symbol_payload = data[payload_start..],
    };
}

/// Validates metadata, bounds, timestamp skew, and Merkle root without signature recovery.
pub fn validate_packet_meta(
    parsed: *const ParsedPacket,
    now_unix_ts_ms: u64,
    max_age_ms: u64,
) ValidateError!ValidatedMeta {
    return validate_packet_meta_cached(parsed, now_unix_ts_ms, max_age_ms, null);
}

pub fn validate_packet_meta_cached(
    parsed: *const ParsedPacket,
    now_unix_ts_ms: u64,
    max_age_ms: u64,
    merkle_cache: ?*merkle.VerifiedMerkleCache,
) ValidateError!ValidatedMeta {
    const meta = switch (parsed.*) {
        .v0 => |*v0| try validate_meta_v0(v0, now_unix_ts_ms, max_age_ms),
        .v1 => |*v1| try validate_meta_v1(v1, now_unix_ts_ms, max_age_ms, merkle_cache),
    };
    assert(meta.app_message_len > 0);
    assert(meta.app_message_len <= max_message_bytes);
    return meta;
}

/// Full packet validation including Merkle root proof and secp256k1 signature recovery.
pub fn validate_packet(
    parsed: *const ParsedPacket,
    now_unix_ts_ms: u64,
    max_age_ms: u64,
) ValidateError!ValidatedChunk {
    const meta = try validate_packet_meta(parsed, now_unix_ts_ms, max_age_ms);
    const sig = crypto.Signature.from_bytes(meta.signed_over.signature_slice()) catch {
        return error.InvalidSignature;
    };
    const author = sig.recover(.raptorcast_chunk, meta.signed_over.signed_message_slice()) catch {
        return error.RecoveryFailed;
    };
    assert(author.compressed[0] == 0x02 or author.compressed[0] == 0x03);
    assert(meta.chunk_id < raptor.max_triples);
    return ValidatedChunk.from_meta(&meta, &author);
}

fn validate_meta_v0(
    v0: *const ParsedPacketV0,
    now_unix_ts_ms: u64,
    max_age_ms: u64,
) ValidateError!ValidatedMeta {
    if (v0.broadcast_mode != .unspecified) return error.InvalidBroadcastMode;
    if (v0.app_message_len == 0 or v0.app_message_len > max_message_bytes) {
        return error.InvalidAppMessageLen;
    }
    try check_timestamp_skew(v0.unix_ts_ms, now_unix_ts_ms, max_age_ms);

    const chunk_len: u32 = @intCast(v0.symbol_payload.len);
    if (chunk_len < v0_min_chunk_len and chunk_len != v0.app_message_len) {
        return error.InvalidChunkLen;
    }

    const num_source_u32: u32 = div_ceil_u32(v0.app_message_len, chunk_len);
    if (num_source_u32 < raptor.source_symbols_min or num_source_u32 > raptor.source_symbols_max) {
        return error.InvalidAppMessageLen;
    }

    const raw_cap = v0_max_redundancy.scale(num_source_u32) orelse return error.InvalidChunkLen;
    const chunk_id_cap = @min(raw_cap, raptor.max_triples);
    if (v0.chunk_id >= chunk_id_cap) return error.InvalidChunkId;

    const root = try compute_merkle_root_from_raw(
        v0.chunk_header_and_payload,
        v0.merkle_leaf_idx,
        v0.merkle_proof_raw,
    );
    var signed_buf: [v0_header_bytes + merkle_hash_bytes]u8 = undefined;
    @memcpy(signed_buf[0..v0_header_bytes], v0.raw_packet[0..v0_header_bytes]);
    @memcpy(signed_buf[v0_header_bytes..], &root);
    assert(num_source_u32 <= raptor.source_symbols_max);
    assert(v0.chunk_id < raptor.max_triples);
    return .{
        .symbol_payload = v0.symbol_payload,
        .raw_packet = v0.raw_packet,
        .group_id = .{ .primary = v0.group_id_raw },
        .unix_ts_ms = v0.unix_ts_ms,
        .app_message_hash = v0.app_message_hash,
        .merkle_root = root,
        .app_message_len = v0.app_message_len,
        .encoding_scheme = .unspecified,
        .broadcast_mode = .unspecified,
        .recipient_hash = v0.recipient_hash,
        .chunk_id = v0.chunk_id,
        .num_source_symbols = @intCast(num_source_u32),
        .encoded_symbol_capacity = chunk_id_cap,
        .signed_over = .{ .v0 = signed_buf },
    };
}

fn validate_meta_v1(
    v1: *const ParsedPacketV1,
    now_unix_ts_ms: u64,
    max_age_ms: u64,
    merkle_cache: ?*merkle.VerifiedMerkleCache,
) ValidateError!ValidatedMeta {
    if (v1.app_message_len == 0 or v1.app_message_len > max_message_bytes) {
        return error.InvalidAppMessageLen;
    }
    try check_timestamp_skew(v1.unix_ts_ms, now_unix_ts_ms, max_age_ms);

    const symbol_len: u32 = @intCast(v1.symbol_payload.len);
    if (symbol_len < v1_min_symbol_len or symbol_len > v1_max_symbol_len) {
        return error.InvalidChunkLen;
    }

    const num_source_u32: u32 = div_ceil_u32(v1.app_message_len, symbol_len);
    if (num_source_u32 < raptor.source_symbols_min or num_source_u32 > raptor.source_symbols_max) {
        return error.InvalidAppMessageLen;
    }

    const raw_cap = switch (v1.broadcast_mode) {
        .primary => assigner.stake_partition_num_chunks_hint(
            num_source_u32,
            v1_default_redundancy,
            assigner.validator_set_size_max,
        ),
        .secondary => assigner.even_partition_num_chunks(num_source_u32, v1_default_redundancy),
        .unspecified => return error.InvalidBroadcastMode,
    } orelse return error.InvalidChunkId;

    const chunk_id_cap = @min(raw_cap, raptor.max_triples);
    if (v1.chunk_id >= chunk_id_cap) return error.InvalidChunkId;

    try verify_merkle_root_from_raw(
        v1.chunk_header_and_payload,
        v1.chunk_id,
        v1.merkle_proof_raw,
        &v1.global_merkle_root,
        merkle_cache,
    );
    const computed_root = v1.global_merkle_root;

    const group_id: GroupId = switch (v1.broadcast_mode) {
        .primary => .{ .primary = v1.epoch },
        .secondary => .{ .secondary = v1.round },
        .unspecified => unreachable,
    };
    var signed_buf: [v1_header_bytes]u8 = undefined;
    @memcpy(&signed_buf, v1.raw_packet[0..v1_header_bytes]);
    assert(v1.chunk_id < raptor.max_triples);
    assert(num_source_u32 <= raptor.source_symbols_max);
    return .{
        .symbol_payload = v1.symbol_payload,
        .raw_packet = v1.raw_packet,
        .group_id = group_id,
        .unix_ts_ms = v1.unix_ts_ms,
        .app_message_hash = null,
        .merkle_root = computed_root,
        .app_message_len = v1.app_message_len,
        .encoding_scheme = .{ .deterministic25 = v1.round },
        .broadcast_mode = v1.broadcast_mode,
        .recipient_hash = null,
        .chunk_id = v1.chunk_id,
        .num_source_symbols = @intCast(num_source_u32),
        .encoded_symbol_capacity = chunk_id_cap,
        .signed_over = .{ .v1 = signed_buf },
    };
}

fn check_timestamp_skew(
    packet_ts_ms: u64,
    now_unix_ts_ms: u64,
    max_age_ms: u64,
) ValidateError!void {
    const delta: u64 = if (now_unix_ts_ms >= packet_ts_ms)
        now_unix_ts_ms - packet_ts_ms
    else
        packet_ts_ms - now_unix_ts_ms;
    assert(delta <= @max(now_unix_ts_ms, packet_ts_ms));
    if (delta > max_age_ms) return error.InvalidTimestamp;
    assert(delta <= max_age_ms);
}

fn verify_merkle_root_from_raw(
    chunk_header_and_payload: []const u8,
    leaf_idx: u16,
    proof_raw: []const u8,
    expected_root: *const merkle.Hash20,
    merkle_cache: ?*merkle.VerifiedMerkleCache,
) ValidateError!void {
    assert(proof_raw.len % merkle_hash_bytes == 0);
    const sibling_count: u8 = @intCast(proof_raw.len / merkle_hash_bytes);
    if (sibling_count > merkle.siblings_max) return error.InvalidMerkleProof;

    var siblings: [merkle.siblings_max]merkle.Hash20 = undefined;
    var i: u8 = 0;
    while (i < sibling_count) : (i += 1) {
        const off: usize = @as(usize, i) * merkle_hash_bytes;
        siblings[i] = proof_raw[off..][0..merkle_hash_bytes].*;
    }
    const leaf_hash = merkle.hash_leaf(chunk_header_and_payload);
    if (merkle_cache) |cache| {
        if (!cache.verify_proof(&leaf_hash, leaf_idx, siblings[0..sibling_count], expected_root)) {
            return error.InvalidMerkleProof;
        }
        assert(expected_root.len == merkle_hash_bytes);
        return;
    }
    const root = merkle.compute_root(&leaf_hash, leaf_idx, siblings[0..sibling_count]) orelse {
        return error.InvalidMerkleProof;
    };
    if (!std.mem.eql(u8, &root, expected_root)) return error.InvalidMerkleProof;
    assert(root.len == merkle_hash_bytes);
}

fn compute_merkle_root_from_raw(
    chunk_header_and_payload: []const u8,
    leaf_idx: u16,
    proof_raw: []const u8,
) ValidateError!merkle.Hash20 {
    assert(proof_raw.len % merkle_hash_bytes == 0);
    const sibling_count: u8 = @intCast(proof_raw.len / merkle_hash_bytes);
    if (sibling_count > merkle.siblings_max) return error.InvalidMerkleProof;

    var siblings: [merkle.siblings_max]merkle.Hash20 = undefined;
    var i: u8 = 0;
    while (i < sibling_count) : (i += 1) {
        const off: usize = @as(usize, i) * merkle_hash_bytes;
        siblings[i] = proof_raw[off..][0..merkle_hash_bytes].*;
    }
    const leaf_hash = merkle.hash_leaf(chunk_header_and_payload);
    const root = merkle.compute_root(&leaf_hash, leaf_idx, siblings[0..sibling_count]) orelse {
        return error.InvalidMerkleProof;
    };
    assert(root.len == merkle_hash_bytes);
    return root;
}

pub fn v1_symbol_len_for_depth(depth: u8) u16 {
    assert(depth >= v1_depth_min);
    assert(depth <= v1_depth_max);
    const proof_len: u16 = @as(u16, depth - 1) * merkle_hash_bytes;
    return v1_default_segment_len - v1_header_bytes - proof_len - v1_chunk_header_bytes;
}

pub fn canonical_tree_depth_primary(app_message_len: u32, validator_set_size: u16) ?u8 {
    assert(v1_depth_min == 3);
    assert(v1_depth_max == 15);
    if (app_message_len == 0 or app_message_len > max_message_bytes) return null;
    if (validator_set_size == 0) return null;

    var depth: u8 = v1_depth_min;
    while (depth <= v1_depth_max) : (depth += 1) {
        const leaves: u32 = @as(u32, 1) << @intCast(depth - 1);
        const sym_len: u32 = v1_symbol_len_for_depth(depth);
        const base = div_ceil_u32(app_message_len, sym_len);
        const total = assigner.stake_partition_num_chunks_hint(
            base,
            v1_default_redundancy,
            validator_set_size,
        ) orelse continue;
        if (total <= leaves) return depth;
    }
    return null;
}

pub fn canonical_tree_depth_secondary(app_message_len: u32) ?u8 {
    assert(v1_depth_min == 3);
    assert(v1_depth_max == 15);
    if (app_message_len == 0 or app_message_len > max_message_bytes) return null;

    var depth: u8 = v1_depth_min;
    while (depth <= v1_depth_max) : (depth += 1) {
        const leaves: u32 = @as(u32, 1) << @intCast(depth - 1);
        const sym_len: u32 = v1_symbol_len_for_depth(depth);
        const base = div_ceil_u32(app_message_len, sym_len);
        const total = assigner.even_partition_num_chunks(base, v1_default_redundancy) orelse {
            continue;
        };
        if (total <= leaves) return depth;
    }
    return null;
}

pub fn canonical_symbol_len_primary(app_message_len: u32, validator_set_size: u16) ?u16 {
    const depth = canonical_tree_depth_primary(app_message_len, validator_set_size) orelse {
        return null;
    };
    const sym_len = v1_symbol_len_for_depth(depth);
    assert(sym_len >= v1_min_symbol_len);
    assert(sym_len <= v1_max_symbol_len);
    return sym_len;
}

pub fn canonical_symbol_len_secondary(app_message_len: u32) ?u16 {
    const depth = canonical_tree_depth_secondary(app_message_len) orelse return null;
    const sym_len = v1_symbol_len_for_depth(depth);
    assert(sym_len >= v1_min_symbol_len);
    assert(sym_len <= v1_max_symbol_len);
    return sym_len;
}

pub const BuiltPacket = struct {
    recipient: crypto.PublicKey,
    data: []const u8,
    chunk_id: u16,
};

pub const ScratchOptions = struct {
    packet_cap: u16,
    segment_len_max: u16,
    raptor_arena_bytes: u32,
    merkle_depth_cap: u8,
    group_nodes_cap: u16,
};

/// Caller-owned startup-allocated workspace for zero-allocation packet building
/// and deterministic global Merkle root re-verification.
pub const BuildScratch = struct {
    packet_bytes: []u8,
    packets: []BuiltPacket,
    raptor_arena: []u8,
    merkle_tree: merkle.MerkleTree,
    leaf_hashes: []merkle.Hash20,
    assign_nodes: []crypto.PublicKey,
    assign_targets: []u16,
    stake_buf: []assigner.ValidatorStake,
    remaining_buf: []assigner.RemainingObligation,

    pub fn init(
        target: *BuildScratch,
        gpa: std.mem.Allocator,
        options: ScratchOptions,
    ) !void {
        assert(options.merkle_depth_cap >= merkle.depth_min);
        assert(options.merkle_depth_cap <= merkle.depth_max);
        assert(options.raptor_arena_bytes > 0);

        const leaves_cap: usize = @as(usize, 1) << @intCast(options.merkle_depth_cap - 1);
        const pkt_bytes_len: usize = @as(usize, options.packet_cap) *
            @as(usize, options.segment_len_max);
        const node_cap: usize = @max(@as(usize, options.group_nodes_cap), 1);
        const target_cap: usize = @max(@as(usize, options.packet_cap), leaves_cap);

        const packet_bytes = try gpa.alloc(u8, pkt_bytes_len);
        const packets = try gpa.alloc(BuiltPacket, options.packet_cap);
        const raptor_arena = try gpa.alloc(u8, options.raptor_arena_bytes);
        var tree: merkle.MerkleTree = undefined;
        try tree.init(gpa, options.merkle_depth_cap);
        const leaf_hashes = try gpa.alloc(merkle.Hash20, leaves_cap);
        const assign_nodes = try gpa.alloc(crypto.PublicKey, node_cap);
        const assign_targets = try gpa.alloc(u16, target_cap);
        const stake_buf = try gpa.alloc(assigner.ValidatorStake, node_cap);
        const remaining_buf = try gpa.alloc(assigner.RemainingObligation, node_cap);

        target.* = .{
            .packet_bytes = packet_bytes,
            .packets = packets,
            .raptor_arena = raptor_arena,
            .merkle_tree = tree,
            .leaf_hashes = leaf_hashes,
            .assign_nodes = assign_nodes,
            .assign_targets = assign_targets,
            .stake_buf = stake_buf,
            .remaining_buf = remaining_buf,
        };
    }
};

/// Zero-allocation V0/V1 RaptorCast packet builder operating on caller-owned `BuildScratch`.
pub const MessageBuilder = struct {
    keypair: *const crypto.KeyPair,
    unix_ts_ms: u64,
    v0_segment_len: u16,
    v0_merkle_depth: u8,
    v0_redundancy: assigner.Redundancy,

    pub fn build_v0_unicast(
        self: *const MessageBuilder,
        group_id: GroupId,
        recipient: *const crypto.PublicKey,
        app_message: []const u8,
        scratch: *BuildScratch,
    ) BuildError!u32 {
        assert(self.v0_merkle_depth >= v0_depth_min);
        assert(self.v0_merkle_depth <= v0_depth_max);
        const single = [_]crypto.PublicKey{recipient.*};
        return self.build_v0_broadcast(group_id, &single, app_message, scratch);
    }

    pub fn build_v0_broadcast(
        self: *const MessageBuilder,
        group_id: GroupId,
        recipients: []const crypto.PublicKey,
        app_message: []const u8,
        scratch: *BuildScratch,
    ) BuildError!u32 {
        try validate_v0_builder_params(self, app_message);

        const proof_len: u16 = @as(u16, self.v0_merkle_depth - 1) * merkle_hash_bytes;
        const symbol_start: u16 = v0_header_bytes + proof_len + v0_chunk_header_bytes;
        const symbol_len: u16 = self.v0_segment_len - symbol_start;
        const base_symbols = div_ceil_u32(@intCast(app_message.len), symbol_len);
        const num_symbols = self.v0_redundancy.scale(base_symbols) orelse {
            return error.TooManyChunks;
        };
        if (num_symbols > raptor.max_triples) return error.TooManyChunks;

        var local_alloc: stdx.StaticAllocator = undefined;
        local_alloc.init(scratch.raptor_arena);
        var enc: raptor.Encoder = undefined;
        enc.init(local_alloc.allocator(), .{
            .source_data = app_message,
            .symbol_len = symbol_len,
        }) catch return error.EncoderCreationFailed;

        const app_hash = merkle.hash_leaf(app_message);
        const shared_hdr = encode_v0_shared_header(
            self.v0_merkle_depth,
            group_id,
            self.unix_ts_ms,
            &app_hash,
            @intCast(app_message.len),
        );

        var written: u32 = 0;
        for (recipients) |recipient| {
            if (recipient.eql(&self.keypair.public_key)) continue;
            written = try self.emit_v0_recipient_packets(
                &enc,
                &recipient,
                num_symbols,
                &shared_hdr,
                written,
                scratch,
            );
        }
        assert(written <= scratch.packets.len);
        assert(written <= max_num_packets);
        return written;
    }

    pub fn build_v1_primary(
        self: *const MessageBuilder,
        epoch: u64,
        round: u64,
        validators: []const assigner.ValidatorStake,
        app_message: []const u8,
        scratch: *BuildScratch,
    ) BuildError!u32 {
        if (app_message.len == 0) return error.AppMessageEmpty;
        if (app_message.len > max_message_bytes) return error.AppMessageTooLarge;
        if (validators.len > assigner.validator_set_size_max) return error.TooManyNodes;

        const depth = canonical_tree_depth_primary(
            @intCast(app_message.len),
            @intCast(validators.len),
        ) orelse return error.InvalidMerkleTreeDepth;

        var part = assigner.StakePartition.init_excluding_author(
            scratch.stake_buf,
            validators,
            &self.keypair.public_key,
        ) catch |err| return map_assigner_error(err);
        if (part.count == 0) return 0;

        const comp = self.keypair.public_key.to_compressed();
        const seed = assigner.derive_seed(round, self.unix_ts_ms, &comp);
        part.shuffle(&seed);

        const sym_len = v1_symbol_len_for_depth(depth);
        const base = div_ceil_u32(@intCast(app_message.len), sym_len);
        var assignment = assigner.ChunkAssignment.init_buffers(
            scratch.assign_nodes,
            scratch.assign_targets,
        );
        part.assign(base, v1_default_redundancy, scratch.remaining_buf, &assignment) catch |err| {
            return map_assigner_error(err);
        };
        assert(depth >= v1_depth_min);
        assert(assignment.num_chunks() <= (@as(u32, 1) << @intCast(depth - 1)));
        return self.assemble_v1_packets(
            .primary,
            epoch,
            round,
            depth,
            app_message,
            &assignment,
            scratch,
        );
    }

    pub fn build_v1_secondary(
        self: *const MessageBuilder,
        epoch: u64,
        round: u64,
        full_nodes: []const crypto.PublicKey,
        app_message: []const u8,
        scratch: *BuildScratch,
    ) BuildError!u32 {
        if (app_message.len == 0) return error.AppMessageEmpty;
        if (app_message.len > max_message_bytes) return error.AppMessageTooLarge;

        const depth = canonical_tree_depth_secondary(@intCast(app_message.len)) orelse {
            return error.InvalidMerkleTreeDepth;
        };
        var part = assigner.EvenPartition.init(scratch.assign_nodes, full_nodes) catch |err| {
            return map_assigner_error(err);
        };
        if (part.count == 0) return 0;

        const comp = self.keypair.public_key.to_compressed();
        const seed = assigner.derive_seed(round, self.unix_ts_ms, &comp);
        part.shuffle(&seed);

        const sym_len = v1_symbol_len_for_depth(depth);
        const base = div_ceil_u32(@intCast(app_message.len), sym_len);
        var nodes_copy: [assigner.group_nodes_max]crypto.PublicKey = undefined;
        @memcpy(nodes_copy[0..part.count], part.nodes[0..part.count]);
        var assignment = assigner.ChunkAssignment.init_buffers(
            scratch.assign_nodes,
            scratch.assign_targets,
        );
        const copy_part = assigner.EvenPartition{
            .nodes = nodes_copy[0..part.count],
            .count = part.count,
        };
        copy_part.assign(base, v1_default_redundancy, &assignment) catch |err| {
            return map_assigner_error(err);
        };
        assert(depth >= v1_depth_min);
        assert(assignment.num_chunks() <= (@as(u32, 1) << @intCast(depth - 1)));
        return self.assemble_v1_packets(
            .secondary,
            epoch,
            round,
            depth,
            app_message,
            &assignment,
            scratch,
        );
    }

    fn emit_v0_recipient_packets(
        self: *const MessageBuilder,
        enc: *const raptor.Encoder,
        recipient: *const crypto.PublicKey,
        num_symbols: u32,
        shared_hdr: *const [v0_header_bytes - signature_bytes]u8,
        start_idx: u32,
        scratch: *BuildScratch,
    ) BuildError!u32 {
        assert(num_symbols <= raptor.max_triples);
        const seg_len: usize = self.v0_segment_len;
        const batch_cap: u32 = @as(u32, 1) << @intCast(self.v0_merkle_depth - 1);
        const recip_hash = recipient.node_id_hash();

        if (start_idx + num_symbols > scratch.packets.len) return error.ScratchTooSmall;
        if ((start_idx + num_symbols) * seg_len > scratch.packet_bytes.len) {
            return error.ScratchTooSmall;
        }
        if (batch_cap > scratch.leaf_hashes.len) return error.ScratchTooSmall;
        if (self.v0_merkle_depth > scratch.merkle_tree.depth_cap) return error.ScratchTooSmall;

        var written: u32 = start_idx;
        var sym_offset: u32 = 0;
        while (sym_offset < num_symbols) {
            const batch_len: u32 = @min(batch_cap, num_symbols - sym_offset);
            self.write_v0_merkle_batch(
                enc,
                recipient,
                &recip_hash,
                shared_hdr,
                sym_offset,
                batch_len,
                written,
                scratch,
            );
            sym_offset += batch_len;
            written += batch_len;
        }
        assert(written == start_idx + num_symbols);
        return written;
    }

    fn write_v0_merkle_batch(
        self: *const MessageBuilder,
        enc: *const raptor.Encoder,
        recipient: *const crypto.PublicKey,
        recip_hash: *const crypto.NodeIdHash,
        shared_hdr: *const [v0_header_bytes - signature_bytes]u8,
        sym_offset: u32,
        batch_len: u32,
        pkt_base_idx: u32,
        scratch: *BuildScratch,
    ) void {
        assert(batch_len > 0);
        const seg_len: usize = self.v0_segment_len;
        const proof_len: usize = @as(usize, self.v0_merkle_depth - 1) * merkle_hash_bytes;
        const chunk_hdr_start: usize = v0_header_bytes + proof_len;
        const sym_start: usize = chunk_hdr_start + v0_chunk_header_bytes;

        var leaf_i: u32 = 0;
        while (leaf_i < batch_len) : (leaf_i += 1) {
            const pkt_idx: usize = pkt_base_idx + leaf_i;
            const pkt = scratch.packet_bytes[pkt_idx * seg_len .. (pkt_idx + 1) * seg_len];
            const chunk_id: u16 = @intCast(sym_offset + leaf_i);

            @memcpy(pkt[chunk_hdr_start..][0..20], recip_hash);
            pkt[chunk_hdr_start + 20] = @intCast(leaf_i);
            pkt[chunk_hdr_start + 21] = 0;
            std.mem.writeInt(u16, pkt[chunk_hdr_start + 22 ..][0..2], chunk_id, .little);

            enc.encode_symbol(pkt[sym_start..seg_len], chunk_id) catch unreachable;
            scratch.leaf_hashes[leaf_i] = merkle.hash_leaf(pkt[chunk_hdr_start..seg_len]);
        }

        scratch.merkle_tree.build(scratch.leaf_hashes[0..batch_len], self.v0_merkle_depth);
        const root = scratch.merkle_tree.root();
        var to_sign: [v0_header_bytes - signature_bytes + merkle_hash_bytes]u8 = undefined;
        @memcpy(to_sign[0 .. v0_header_bytes - signature_bytes], shared_hdr);
        @memcpy(to_sign[v0_header_bytes - signature_bytes ..], &root);
        const sig_bytes = self.keypair.sign(.raptorcast_chunk, &to_sign).to_bytes();

        var siblings: [merkle.siblings_max]merkle.Hash20 = undefined;
        leaf_i = 0;
        while (leaf_i < batch_len) : (leaf_i += 1) {
            const pkt_idx: usize = pkt_base_idx + leaf_i;
            const pkt = scratch.packet_bytes[pkt_idx * seg_len .. (pkt_idx + 1) * seg_len];
            @memcpy(pkt[0..signature_bytes], &sig_bytes);
            @memcpy(pkt[signature_bytes..v0_header_bytes], shared_hdr);

            const sib_count = scratch.merkle_tree.proof(@intCast(leaf_i), &siblings);
            write_proof_bytes(pkt[v0_header_bytes..chunk_hdr_start], siblings[0..sib_count]);

            scratch.packets[pkt_idx] = .{
                .recipient = recipient.*,
                .data = pkt,
                .chunk_id = @intCast(sym_offset + leaf_i),
            };
        }
        assert(leaf_i == batch_len);
    }

    fn assemble_v1_packets(
        self: *const MessageBuilder,
        mode: BroadcastMode,
        epoch: u64,
        round: u64,
        depth: u8,
        app_message: []const u8,
        assignment: *const assigner.ChunkAssignment,
        scratch: *BuildScratch,
    ) BuildError!u32 {
        assert(mode == .primary or mode == .secondary);
        const total_chunks: u32 = assignment.num_chunks();
        if (total_chunks > scratch.packets.len) return error.ScratchTooSmall;
        if (total_chunks * v1_default_segment_len > scratch.packet_bytes.len) {
            return error.ScratchTooSmall;
        }
        if (total_chunks > scratch.leaf_hashes.len) return error.ScratchTooSmall;
        if (depth > scratch.merkle_tree.depth_cap) return error.ScratchTooSmall;

        const sym_len = v1_symbol_len_for_depth(depth);
        var local_alloc: stdx.StaticAllocator = undefined;
        local_alloc.init(scratch.raptor_arena);
        var enc: raptor.Encoder = undefined;
        enc.init(local_alloc.allocator(), .{
            .source_data = app_message,
            .symbol_len = sym_len,
        }) catch return error.EncoderCreationFailed;

        const seg_len: usize = v1_default_segment_len;
        const proof_len: usize = @as(usize, depth - 1) * merkle_hash_bytes;
        const chunk_hdr_start: usize = v1_header_bytes + proof_len;
        const sym_start: usize = chunk_hdr_start + v1_chunk_header_bytes;

        var cid: u32 = 0;
        while (cid < total_chunks) : (cid += 1) {
            const pkt = scratch.packet_bytes[cid * seg_len ..][0..seg_len];
            std.mem.writeInt(u16, pkt[chunk_hdr_start..][0..2], 0, .little);
            std.mem.writeInt(u16, pkt[chunk_hdr_start + 2 ..][0..2], @intCast(cid), .little);
            enc.encode_symbol(pkt[sym_start..seg_len], cid) catch unreachable;
        }
        merkle.hash_leaves_strided(
            scratch.packet_bytes.ptr + chunk_hdr_start,
            seg_len,
            seg_len - chunk_hdr_start,
            total_chunks,
            scratch.leaf_hashes[0..total_chunks],
        );

        scratch.merkle_tree.build(scratch.leaf_hashes[0..total_chunks], depth);
        const root = scratch.merkle_tree.root();
        const header = encode_v1_signed_header(
            self.keypair,
            mode,
            depth,
            round,
            epoch,
            self.unix_ts_ms,
            &root,
            @intCast(app_message.len),
        );
        write_v1_headers_and_proofs(
            &header,
            @intCast(chunk_hdr_start),
            total_chunks,
            assignment,
            scratch,
        );
        assert(cid == total_chunks);
        return total_chunks;
    }
};

fn write_v1_headers_and_proofs(
    header: *const [v1_header_bytes]u8,
    chunk_hdr_start: u16,
    total_chunks: u32,
    assignment: *const assigner.ChunkAssignment,
    scratch: *BuildScratch,
) void {
    assert(total_chunks <= scratch.packets.len);
    assert(chunk_hdr_start < v1_default_segment_len);
    const seg_len: usize = v1_default_segment_len;
    const hdr_end: usize = chunk_hdr_start;
    var siblings: [merkle.siblings_max]merkle.Hash20 = undefined;
    var cid: u32 = 0;
    while (cid < total_chunks) : (cid += 1) {
        const pkt = scratch.packet_bytes[cid * seg_len ..][0..seg_len];
        @memcpy(pkt[0..v1_header_bytes], header);
        const sib_count = scratch.merkle_tree.proof(@intCast(cid), &siblings);
        write_proof_bytes(pkt[v1_header_bytes..hdr_end], siblings[0..sib_count]);

        const routing = assignment.resolve_chunk_id(@intCast(cid)).?;
        scratch.packets[cid] = .{
            .recipient = routing.recipient,
            .data = pkt,
            .chunk_id = @intCast(cid),
        };
    }
    assert(cid == total_chunks);
}

/// Recomputes the V1 Primary deterministic global Merkle root using `scratch` (zero heap allocs).
pub fn calc_global_merkle_root_primary(
    app_message: []const u8,
    validators: []const assigner.ValidatorStake,
    author: *const crypto.PublicKey,
    scratch: *BuildScratch,
) BuildError!merkle.Hash20 {
    if (app_message.len == 0) return error.AppMessageEmpty;
    if (app_message.len > max_message_bytes) return error.AppMessageTooLarge;
    if (validators.len > assigner.validator_set_size_max) return error.TooManyNodes;

    const depth = canonical_tree_depth_primary(
        @intCast(app_message.len),
        @intCast(validators.len),
    ) orelse return error.InvalidMerkleTreeDepth;

    const part = assigner.StakePartition.init_excluding_author(
        scratch.stake_buf,
        validators,
        author,
    ) catch |err| return map_assigner_error(err);

    const sym_len = v1_symbol_len_for_depth(depth);
    const base = div_ceil_u32(@intCast(app_message.len), sym_len);
    const total_chunks = part.total_chunks(base, v1_default_redundancy) catch |err| {
        return map_assigner_error(err);
    };
    assert(depth >= v1_depth_min);
    assert(total_chunks <= (@as(u32, 1) << @intCast(depth - 1)));
    return compute_v1_root_for_chunks(app_message, depth, total_chunks, scratch);
}

/// Recomputes the V1 Secondary deterministic global Merkle root using `scratch` (zero heap allocs).
pub fn calc_global_merkle_root_secondary(
    app_message: []const u8,
    group_size: u16,
    scratch: *BuildScratch,
) BuildError!merkle.Hash20 {
    if (app_message.len == 0) return error.AppMessageEmpty;
    if (app_message.len > max_message_bytes) return error.AppMessageTooLarge;

    const depth = canonical_tree_depth_secondary(@intCast(app_message.len)) orelse {
        return error.InvalidMerkleTreeDepth;
    };
    const total_chunks: u32 = if (group_size == 0)
        0
    else blk: {
        const sym_len = v1_symbol_len_for_depth(depth);
        const base = div_ceil_u32(@intCast(app_message.len), sym_len);
        break :blk assigner.even_partition_num_chunks(base, v1_default_redundancy) orelse {
            return error.TooManyChunks;
        };
    };
    assert(depth >= v1_depth_min);
    assert(total_chunks <= (@as(u32, 1) << @intCast(depth - 1)));
    return compute_v1_root_for_chunks(app_message, depth, total_chunks, scratch);
}

fn compute_v1_root_for_chunks(
    app_message: []const u8,
    depth: u8,
    total_chunks: u32,
    scratch: *BuildScratch,
) BuildError!merkle.Hash20 {
    assert(depth >= v1_depth_min and depth <= v1_depth_max);
    if (total_chunks > scratch.leaf_hashes.len) return error.ScratchTooSmall;
    if (depth > scratch.merkle_tree.depth_cap) return error.ScratchTooSmall;

    const sym_len = v1_symbol_len_for_depth(depth);
    var local_alloc: stdx.StaticAllocator = undefined;
    local_alloc.init(scratch.raptor_arena);
    var enc: raptor.Encoder = undefined;
    enc.init(local_alloc.allocator(), .{
        .source_data = app_message,
        .symbol_len = sym_len,
    }) catch return error.EncoderCreationFailed;

    const batch_stride: usize = v1_chunk_header_bytes + v1_max_symbol_len;
    var chunk_batch: [merkle.blake3.simd_lanes][batch_stride]u8 = undefined;
    const chunk_len: usize = @as(usize, v1_chunk_header_bytes) + @as(usize, sym_len);

    var cid: u32 = 0;
    while (cid < total_chunks) {
        const batch_count: u32 = @min(merkle.blake3.simd_lanes, total_chunks - cid);
        var lane: u32 = 0;
        while (lane < batch_count) : (lane += 1) {
            const buf = &chunk_batch[lane];
            std.mem.writeInt(u16, buf[0..2], 0, .little);
            std.mem.writeInt(u16, buf[2..4], @intCast(cid + lane), .little);
            enc.encode_symbol(buf[4..chunk_len], cid + lane) catch unreachable;
        }
        merkle.hash_leaves_strided(
            @ptrCast(&chunk_batch[0][0]),
            batch_stride,
            chunk_len,
            batch_count,
            scratch.leaf_hashes[cid .. cid + batch_count],
        );
        cid += batch_count;
    }
    scratch.merkle_tree.build(scratch.leaf_hashes[0..total_chunks], depth);
    assert(cid == total_chunks);
    return scratch.merkle_tree.root();
}

fn validate_v0_builder_params(
    builder: *const MessageBuilder,
    app_message: []const u8,
) BuildError!void {
    if (app_message.len == 0) return error.AppMessageEmpty;
    if (app_message.len > max_message_bytes) return error.AppMessageTooLarge;
    if (builder.v0_merkle_depth < v0_depth_min or builder.v0_merkle_depth > v0_depth_max) {
        return error.InvalidMerkleTreeDepth;
    }
    if (builder.v0_redundancy.bits > v0_max_redundancy.bits) return error.RedundancyTooHigh;

    const proof_len: u16 = @as(u16, builder.v0_merkle_depth - 1) * merkle_hash_bytes;
    const min_seg: u16 = v0_header_bytes + proof_len + v0_chunk_header_bytes + v0_min_chunk_len;
    if (builder.v0_segment_len < min_seg or builder.v0_segment_len > v0_max_segment_len) {
        return error.InvalidSegmentLength;
    }
    assert(builder.v0_segment_len >= min_seg);
    assert(builder.v0_segment_len <= v0_max_segment_len);
}

fn encode_v0_shared_header(
    merkle_depth: u8,
    group_id: GroupId,
    unix_ts_ms: u64,
    app_message_hash: *const merkle.Hash20,
    app_message_len: u32,
) [v0_header_bytes - signature_bytes]u8 {
    assert(merkle_depth >= v0_depth_min and merkle_depth <= v0_depth_max);
    assert(app_message_len > 0);
    var hdr: [v0_header_bytes - signature_bytes]u8 = undefined;
    std.mem.writeInt(u16, hdr[0..2], version_v0, .little);
    hdr[2] = merkle_depth & 0x0f;
    std.mem.writeInt(u64, hdr[3..11], group_id.raw_value(), .little);
    std.mem.writeInt(u64, hdr[11..19], unix_ts_ms, .little);
    @memcpy(hdr[19..39], app_message_hash);
    std.mem.writeInt(u32, hdr[39..43], app_message_len, .little);
    return hdr;
}

fn encode_v1_signed_header(
    keypair: *const crypto.KeyPair,
    mode: BroadcastMode,
    depth: u8,
    round: u64,
    epoch: u64,
    unix_ts_ms: u64,
    global_merkle_root: *const merkle.Hash20,
    app_message_len: u32,
) [v1_header_bytes]u8 {
    assert(mode == .primary or mode == .secondary);
    assert(depth >= v1_depth_min and depth <= v1_depth_max);

    var hdr: [v1_header_bytes]u8 = undefined;
    const mode_bits: u8 = if (mode == .primary) 0b10 << 6 else 0b01 << 6;
    std.mem.writeInt(u16, hdr[65..67], version_v1, .little);
    hdr[67] = mode_bits | (depth & 0x0f);
    hdr[68] = v1_encoding_scheme_deterministic25;
    std.mem.writeInt(u64, hdr[69..77], round, .little);
    std.mem.writeInt(u64, hdr[77..85], epoch, .little);
    std.mem.writeInt(u64, hdr[85..93], unix_ts_ms, .little);
    @memcpy(hdr[93..113], global_merkle_root);
    std.mem.writeInt(u32, hdr[113..117], app_message_len, .little);

    const sig_bytes = keypair.sign(.raptorcast_chunk, hdr[signature_bytes..]).to_bytes();
    @memcpy(hdr[0..signature_bytes], &sig_bytes);
    return hdr;
}

fn write_proof_bytes(dst: []u8, siblings: []const merkle.Hash20) void {
    assert(dst.len == siblings.len * merkle_hash_bytes);
    var i: usize = 0;
    while (i < siblings.len) : (i += 1) {
        const off = i * merkle_hash_bytes;
        @memcpy(dst[off .. off + merkle_hash_bytes], &siblings[i]);
    }
    assert(i == siblings.len);
}

fn map_assigner_error(err: assigner.Error) BuildError {
    const mapped: BuildError = switch (err) {
        error.TooManyNodes => error.TooManyNodes,
        error.TooManyChunks => error.TooManyChunks,
        error.ZeroStake => error.ZeroStake,
        error.BufferTooSmall => error.ScratchTooSmall,
        error.ArithmeticOverflow => error.ArithmeticOverflow,
    };
    assert(mapped == error.TooManyNodes or mapped == error.TooManyChunks or
        mapped == error.ZeroStake or mapped == error.ScratchTooSmall or
        mapped == error.ArithmeticOverflow);
    assert(err != error.TooManyNodes or mapped == error.TooManyNodes);
    return mapped;
}

pub fn div_ceil_u32(num: u32, den: u32) u32 {
    assert(den > 0);
    const res: u32 = @intCast((@as(u64, num) + @as(u64, den) - 1) / @as(u64, den));
    assert(@as(u64, res) * @as(u64, den) >= @as(u64, num));
    return res;
}

fn test_kp(seed: u8) crypto.KeyPair {
    assert(seed != 0);
    var secret = [_]u8{0} ** 32;
    secret[31] = seed;
    const kp = crypto.KeyPair.from_secret_bytes(&secret) catch unreachable;
    assert(kp.public_key.compressed[0] == 0x02 or kp.public_key.compressed[0] == 0x03);
    return kp;
}

test "v0 regular packet build, parse, validate, and negative space under sealed StaticAllocator" {
    const backing = try std.testing.allocator.alloc(u8, 2 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    var scratch: BuildScratch = undefined;
    try scratch.init(sa.allocator(), .{
        .packet_cap = 64,
        .segment_len_max = v0_max_segment_len,
        .raptor_arena_bytes = 512 * 1024,
        .merkle_depth_cap = 9,
        .group_nodes_cap = 16,
    });
    sa.seal();

    const sender = test_kp(10);
    const recip = test_kp(11);
    const builder = MessageBuilder{
        .keypair = &sender,
        .unix_ts_ms = 1_700_000_000_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(2),
    };

    var app_msg: [3500]u8 = undefined;
    for (&app_msg, 0..) |*b, idx| b.* = @truncate(idx * 13 + 5);

    const count = try builder.build_v0_unicast(
        .{ .primary = 7 },
        &recip.public_key,
        &app_msg,
        &scratch,
    );
    try std.testing.expect(count >= 6);

    for (scratch.packets[0..count]) |pkt| {
        try std.testing.expect(pkt.recipient.eql(&recip.public_key));
        const parsed = try parse_packet(pkt.data);
        const validated = try validate_packet(&parsed, 1_700_000_000_500, 10_000);
        try std.testing.expect(validated.author.eql(&sender.public_key));
        try std.testing.expectEqual(@as(u32, app_msg.len), validated.app_message_len);
        try std.testing.expectEqual(pkt.chunk_id, validated.chunk_id);
        try std.testing.expectEqual(true, validated.verify_v0_app_message_hash(&app_msg).?);
    }

    // Negative space: expired timestamp, tampered payload, bad version.
    const parsed0 = try parse_packet(scratch.packets[0].data);
    try std.testing.expectError(
        error.InvalidTimestamp,
        validate_packet(&parsed0, 1_700_000_020_000, 10_000),
    );
    var bad_pkt: [1440]u8 = undefined;
    @memcpy(&bad_pkt, scratch.packets[0].data);
    bad_pkt[65] = 9;
    try std.testing.expectError(error.UnknownVersion, parse_packet(&bad_pkt));
}

test "v1 primary and secondary deterministic build, parse, validate, and global root match" {
    const backing = try std.testing.allocator.alloc(u8, 2 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    var scratch: BuildScratch = undefined;
    try scratch.init(sa.allocator(), .{
        .packet_cap = 128,
        .segment_len_max = v1_default_segment_len,
        .raptor_arena_bytes = 512 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 16,
    });
    sa.seal();

    const author = test_kp(20);
    const v1 = test_kp(21);
    const v2 = test_kp(22);
    const v3 = test_kp(23);
    const validators = [_]assigner.ValidatorStake{
        .{ .node = author.public_key, .stake = 100 },
        .{ .node = v1.public_key, .stake = 200 },
        .{ .node = v2.public_key, .stake = 300 },
        .{ .node = v3.public_key, .stake = 400 },
    };
    const builder = MessageBuilder{
        .keypair = &author,
        .unix_ts_ms = 1_700_000_004_096,
        .v0_segment_len = 1440,
        .v0_merkle_depth = v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(2),
    };

    var app_msg: [4000]u8 = undefined;
    for (&app_msg, 0..) |*b, idx| b.* = @truncate(idx * 7 + 1);

    const p_count = try builder.build_v1_primary(3, 99, &validators, &app_msg, &scratch);
    try std.testing.expect(p_count >= 10);

    var saved_root: merkle.Hash20 = undefined;
    for (scratch.packets[0..p_count]) |pkt| {
        try std.testing.expectEqual(@as(usize, v1_default_segment_len), pkt.data.len);
        const parsed = try parse_packet(pkt.data);
        const validated = try validate_packet(&parsed, 1_700_000_004_500, 10_000);
        try std.testing.expect(validated.author.eql(&author.public_key));
        try std.testing.expectEqual(BroadcastMode.primary, validated.broadcast_mode);
        try std.testing.expectEqual(GroupId{ .primary = 3 }, validated.group_id);
        try std.testing.expectEqual(
            EncodingScheme{ .deterministic25 = 99 },
            validated.encoding_scheme,
        );
        saved_root = validated.merkle_root;
    }

    const recomputed = try calc_global_merkle_root_primary(
        &app_msg,
        &validators,
        &author.public_key,
        &scratch,
    );
    try std.testing.expectEqualSlices(u8, &saved_root, &recomputed);

    // Secondary V1 test + reserved bits rejection.
    const full_nodes = [_]crypto.PublicKey{ v1.public_key, v2.public_key, v3.public_key };
    const s_count = try builder.build_v1_secondary(3, 100, &full_nodes, &app_msg, &scratch);
    try std.testing.expect(s_count >= 10);
    const parsed_s = try parse_packet(scratch.packets[0].data);
    const val_s = try validate_packet(&parsed_s, 1_700_000_004_500, 10_000);
    try std.testing.expectEqual(BroadcastMode.secondary, val_s.broadcast_mode);
    try std.testing.expectEqual(GroupId{ .secondary = 100 }, val_s.group_id);
    const sec_root = try calc_global_merkle_root_secondary(&app_msg, 3, &scratch);
    try std.testing.expectEqualSlices(u8, &val_s.merkle_root, &sec_root);

    // Tampered reserved bits in V1 header & chunk header rejected.
    var bad_v1: [v1_default_segment_len]u8 = undefined;
    @memcpy(&bad_v1, scratch.packets[0].data);
    bad_v1[67] |= 0b0001_0000;
    try std.testing.expectError(error.InvalidReservedBits, parse_packet(&bad_v1));

    @memcpy(&bad_v1, scratch.packets[0].data);
    const proof_bytes: usize = @as(usize, (bad_v1[67] & 0x0f) - 1) * 20;
    bad_v1[v1_header_bytes + proof_bytes] = 1;
    try std.testing.expectError(error.InvalidChunkHeader, parse_packet(&bad_v1));
}
