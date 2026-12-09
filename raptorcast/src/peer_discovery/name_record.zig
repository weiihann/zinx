const std = @import("std");
const stdx = @import("stdx");
const rlp = @import("rlp");
const crypto = @import("crypto");
const ipv4 = @import("ipv4_validation.zig");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const Ipv4Addr = ipv4.Ipv4Addr;
pub const SocketAddrV4 = ipv4.SocketAddrV4;

pub const ports_max: u8 = 8;
pub const udp_sockets_max: u8 = 3;
pub const name_record_rlp_bytes_max: u32 = 128;
pub const monad_name_record_rlp_bytes_max: u32 = 256;

pub const PortTag = enum(u8) {
    tcp = 0,
    udp = 1,
    authenticated_udp = 2,
    direct_udp = 3,
    encrypted_tcp = 4,

    pub fn from_u8(raw: u8) ?PortTag {
        const result: ?PortTag = switch (raw) {
            0 => .tcp,
            1 => .udp,
            2 => .authenticated_udp,
            3 => .direct_udp,
            4 => .encrypted_tcp,
            else => null,
        };
        if (result) |tag| assert(@intFromEnum(tag) == raw);
        if (result == null) assert(raw > 4);
        return result;
    }
};

pub const Error = rlp.RlpError || crypto.Error || error{
    InvalidIpLength,
    TooManyPorts,
    DuplicatePortTag,
    ZeroPort,
    MissingTcpPort,
    MissingAuthenticatedUdpPort,
    ZeroV3Revision,
};

pub const Port = struct {
    tag: u8,
    port: u16,

    pub fn init(tag: PortTag, port: u16) Error!Port {
        assert(@intFromEnum(tag) <= 4);
        const result = try init_raw(@intFromEnum(tag), port);
        assert(result.port != 0);
        return result;
    }

    pub fn init_raw(tag: u8, port: u16) Error!Port {
        if (port == 0) {
            return error.ZeroPort;
        }
        const result = Port{
            .tag = tag,
            .port = port,
        };
        assert(result.tag == tag);
        assert(result.port > 0);
        return result;
    }

    pub fn tag_enum(self: Port) ?PortTag {
        assert(self.port > 0);
        const parsed = PortTag.from_u8(self.tag);
        assert(parsed == null or @intFromEnum(parsed.?) == self.tag);
        return parsed;
    }

    pub fn eql(self: Port, other: Port) bool {
        assert(self.port > 0);
        assert(other.port > 0);
        return self.tag == other.tag and self.port == other.port;
    }

    pub fn encoded_len(self: Port) u32 {
        assert(self.port > 0);
        const payload_len = rlp.u64_encoded_len(self.tag) + rlp.u64_encoded_len(self.port);
        const total = rlp.list_encoded_len(payload_len);
        assert(total >= 3);
        assert(total <= 6);
        return total;
    }

    pub fn encode(self: Port, enc: *rlp.Encoder) rlp.RlpError!void {
        assert(self.port > 0);
        const start = enc.offset;
        const payload_len = rlp.u64_encoded_len(self.tag) + rlp.u64_encoded_len(self.port);
        try enc.encode_list_header(payload_len);
        try enc.encode_u64(self.tag);
        try enc.encode_u64(self.port);
        assert(enc.offset - start == self.encoded_len());
    }

    pub fn decode(dec: *rlp.Decoder) Error!Port {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const tag = try list.decode_u8();
        const port_num = try list.decode_u16();
        try list.expect_eof();
        const result = try init_raw(tag, port_num);
        assert(result.port > 0);
        return result;
    }
};

pub const UdpSocketList = struct {
    items: [udp_sockets_max]SocketAddrV4,
    len: u8,

    pub fn slice(self: *const UdpSocketList) []const SocketAddrV4 {
        assert(self.len <= udp_sockets_max);
        const out = self.items[0..self.len];
        assert(out.len == self.len);
        return out;
    }
};

pub const NameRecord = struct {
    ip: Ipv4Addr,
    ports: [ports_max]Port,
    ports_len: u8,
    capabilities: u64,
    seq: u64,
    revision: u64,

    pub const InitOptions = struct {
        ip: Ipv4Addr,
        tcp_port: u16,
        udp_port: ?u16,
        authenticated_udp_port: u16,
        direct_udp_port: ?u16,
        encrypted_tcp_port: ?u16,
        capabilities: u64,
        seq: u64,
        revision: u64,
    };

    pub fn init(options: InitOptions) Error!NameRecord {
        var ports: [ports_max]Port = undefined;
        var count: u8 = 0;

        ports[count] = try Port.init(.tcp, options.tcp_port);
        count += 1;
        if (options.udp_port) |port_num| {
            ports[count] = try Port.init(.udp, port_num);
            count += 1;
        }
        ports[count] = try Port.init(.authenticated_udp, options.authenticated_udp_port);
        count += 1;
        if (options.direct_udp_port) |port_num| {
            ports[count] = try Port.init(.direct_udp, port_num);
            count += 1;
        }
        if (options.encrypted_tcp_port) |port_num| {
            ports[count] = try Port.init(.encrypted_tcp, port_num);
            count += 1;
        }

        assert(count >= 2);
        assert(count <= 5);
        return from_ports(
            options.ip,
            ports[0..count],
            options.capabilities,
            options.seq,
            options.revision,
        );
    }

    pub fn from_ports(
        ip: Ipv4Addr,
        ports_in: []const Port,
        capabilities: u64,
        seq: u64,
        revision: u64,
    ) Error!NameRecord {
        if (ports_in.len > ports_max) {
            return error.TooManyPorts;
        }

        var record = NameRecord{
            .ip = ip,
            .ports = undefined,
            .ports_len = @intCast(ports_in.len),
            .capabilities = capabilities,
            .seq = seq,
            .revision = revision,
        };
        var index: u8 = 0;
        while (index < record.ports_len) : (index += 1) {
            record.ports[index] = ports_in[index];
        }

        try record.validate();
        assert(record.ports_len >= 2);
        assert(record.ports_len <= ports_max);
        return record;
    }

    pub fn validate(self: *const NameRecord) Error!void {
        if (self.ports_len > ports_max) {
            return error.TooManyPorts;
        }

        var seen_tags = [_]bool{false} ** 256;
        var has_tcp = false;
        var has_auth_udp = false;

        var index: u8 = 0;
        while (index < self.ports_len) : (index += 1) {
            const entry = self.ports[index];
            if (entry.port == 0) {
                return error.ZeroPort;
            }
            if (seen_tags[entry.tag]) {
                return error.DuplicatePortTag;
            }
            seen_tags[entry.tag] = true;

            if (entry.tag == @intFromEnum(PortTag.tcp)) {
                has_tcp = true;
            } else if (entry.tag == @intFromEnum(PortTag.authenticated_udp)) {
                has_auth_udp = true;
            }
        }

        if (!has_tcp) {
            return error.MissingTcpPort;
        }
        if (!has_auth_udp) {
            return error.MissingAuthenticatedUdpPort;
        }

        assert(seen_tags[@intFromEnum(PortTag.tcp)]);
        assert(seen_tags[@intFromEnum(PortTag.authenticated_udp)]);
    }

    pub fn ports_slice(self: *const NameRecord) []const Port {
        assert(self.ports_len <= ports_max);
        const slice = self.ports[0..self.ports_len];
        assert(slice.len == self.ports_len);
        return slice;
    }

    pub fn port_by_tag(self: *const NameRecord, tag: PortTag) ?u16 {
        assert(self.ports_len <= ports_max);
        const target = @intFromEnum(tag);
        var index: u8 = 0;
        while (index < self.ports_len) : (index += 1) {
            if (self.ports[index].tag == target) {
                const port_num = self.ports[index].port;
                assert(port_num > 0);
                return port_num;
            }
        }
        assert(index == self.ports_len);
        return null;
    }

    pub fn tcp_port(self: *const NameRecord) u16 {
        const port_num = self.port_by_tag(.tcp) orelse unreachable;
        assert(port_num > 0);
        assert(self.ports_len >= 2);
        return port_num;
    }

    pub fn tcp_socket(self: *const NameRecord) SocketAddrV4 {
        const port_num = self.tcp_port();
        assert(port_num > 0);
        const addr = SocketAddrV4.init(self.ip, port_num);
        assert(addr.port == port_num);
        return addr;
    }

    pub fn udp_port(self: *const NameRecord) ?u16 {
        assert(self.ports_len <= ports_max);
        const port_num = self.port_by_tag(.udp);
        if (port_num) |p| assert(p > 0);
        return port_num;
    }

    pub fn udp_socket(self: *const NameRecord) ?SocketAddrV4 {
        assert(self.ports_len <= ports_max);
        const port_num = self.udp_port() orelse return null;
        assert(port_num > 0);
        return SocketAddrV4.init(self.ip, port_num);
    }

    pub fn authenticated_udp_port(self: *const NameRecord) u16 {
        const port_num = self.port_by_tag(.authenticated_udp) orelse unreachable;
        assert(port_num > 0);
        assert(self.ports_len >= 2);
        return port_num;
    }

    pub fn authenticated_udp_socket(self: *const NameRecord) SocketAddrV4 {
        const port_num = self.authenticated_udp_port();
        assert(port_num > 0);
        const addr = SocketAddrV4.init(self.ip, port_num);
        assert(addr.port == port_num);
        return addr;
    }

    pub fn direct_udp_port(self: *const NameRecord) ?u16 {
        assert(self.ports_len <= ports_max);
        const port_num = self.port_by_tag(.direct_udp);
        if (port_num) |p| assert(p > 0);
        return port_num;
    }

    pub fn direct_udp_socket(self: *const NameRecord) ?SocketAddrV4 {
        assert(self.ports_len <= ports_max);
        const port_num = self.direct_udp_port() orelse return null;
        assert(port_num > 0);
        return SocketAddrV4.init(self.ip, port_num);
    }

    pub fn encrypted_tcp_port(self: *const NameRecord) ?u16 {
        assert(self.ports_len <= ports_max);
        const port_num = self.port_by_tag(.encrypted_tcp);
        if (port_num) |p| assert(p > 0);
        return port_num;
    }

    pub fn encrypted_tcp_socket(self: *const NameRecord) ?SocketAddrV4 {
        assert(self.ports_len <= ports_max);
        const port_num = self.encrypted_tcp_port() orelse return null;
        assert(port_num > 0);
        return SocketAddrV4.init(self.ip, port_num);
    }

    /// Returns all UDP sockets in Monad order: `[udp?, authenticated_udp, direct_udp?]`.
    pub fn all_udp_sockets(self: *const NameRecord) UdpSocketList {
        var list = UdpSocketList{
            .items = undefined,
            .len = 0,
        };
        if (self.udp_socket()) |sock| {
            list.items[list.len] = sock;
            list.len += 1;
        }
        list.items[list.len] = self.authenticated_udp_socket();
        list.len += 1;
        if (self.direct_udp_socket()) |sock| {
            list.items[list.len] = sock;
            list.len += 1;
        }
        assert(list.len >= 1);
        assert(list.len <= udp_sockets_max);
        return list;
    }

    pub fn eql(self: *const NameRecord, other: *const NameRecord) bool {
        assert(self.ports_len <= ports_max);
        assert(other.ports_len <= ports_max);
        if (!std.mem.eql(u8, &self.ip, &other.ip)) return false;
        if (self.ports_len != other.ports_len) return false;
        if (self.capabilities != other.capabilities) return false;
        if (self.seq != other.seq) return false;
        if (self.revision != other.revision) return false;

        var index: u8 = 0;
        while (index < self.ports_len) : (index += 1) {
            if (!self.ports[index].eql(other.ports[index])) return false;
        }
        return true;
    }

    /// Compares records by operator `seq` first, then node `revision`.
    pub fn order_version(self: *const NameRecord, other: *const NameRecord) std.math.Order {
        assert(self.ports_len <= ports_max);
        assert(other.ports_len <= ports_max);
        const seq_order = std.math.order(self.seq, other.seq);
        if (seq_order != .eq) return seq_order;
        return std.math.order(self.revision, other.revision);
    }

    pub fn ports_payload_len(self: *const NameRecord) u32 {
        assert(self.ports_len <= ports_max);
        var total: u32 = 0;
        var index: u8 = 0;
        while (index < self.ports_len) : (index += 1) {
            total += self.ports[index].encoded_len();
        }
        assert(total <= @as(u32, ports_max) * 6);
        return total;
    }

    pub fn payload_len(self: *const NameRecord) u32 {
        assert(self.ports_len >= 2);
        const ports_len_encoded = rlp.list_encoded_len(self.ports_payload_len());
        var total = rlp.bytes_encoded_len(&self.ip) +
            ports_len_encoded +
            rlp.u64_encoded_len(self.capabilities) +
            rlp.u64_encoded_len(self.seq);
        if (self.revision > 0) {
            total += rlp.u64_encoded_len(self.revision);
        }
        assert(total < name_record_rlp_bytes_max);
        return total;
    }

    pub fn encoded_len(self: *const NameRecord) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total <= name_record_rlp_bytes_max);
        return total;
    }

    pub fn encode(self: *const NameRecord, enc: *rlp.Encoder) rlp.RlpError!void {
        assert(self.ports_len >= 2);
        const start = enc.offset;
        const inner_len = self.payload_len();
        try enc.encode_list_header(inner_len);
        try enc.encode_bytes(&self.ip);

        const ports_inner = self.ports_payload_len();
        try enc.encode_list_header(ports_inner);
        var index: u8 = 0;
        while (index < self.ports_len) : (index += 1) {
            try self.ports[index].encode(enc);
        }

        try enc.encode_u64(self.capabilities);
        try enc.encode_u64(self.seq);
        // V2 keeps 4 elements when revision == 0; V3 appends revision > 0.
        if (self.revision > 0) {
            try enc.encode_u64(self.revision);
        }
        assert(enc.offset - start == self.encoded_len());
    }

    pub fn encode_to_buf(self: *const NameRecord, buffer: []u8) rlp.RlpError![]const u8 {
        assert(self.ports_len >= 2);
        var enc = rlp.Encoder.init(buffer);
        try self.encode(&enc);
        const out = enc.written();
        assert(out.len == self.encoded_len());
        return out;
    }

    pub fn decode(dec: *rlp.Decoder) Error!NameRecord {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();

        const ip_bytes = try list.decode_bytes();
        if (ip_bytes.len != 4) {
            return error.InvalidIpLength;
        }
        const ip: Ipv4Addr = ip_bytes[0..4].*;

        var ports_list = try list.decode_list();
        var ports: [ports_max]Port = undefined;
        var ports_len: u8 = 0;
        while (!ports_list.is_eof()) {
            if (ports_len >= ports_max) {
                return error.TooManyPorts;
            }
            ports[ports_len] = try Port.decode(&ports_list);
            ports_len += 1;
        }

        const capabilities = try list.decode_u64();
        const seq = try list.decode_u64();
        var revision: u64 = 0;
        if (!list.is_eof()) {
            revision = try list.decode_u64();
            if (revision == 0) {
                return error.ZeroV3Revision;
            }
        }
        try list.expect_eof();

        const record = try from_ports(ip, ports[0..ports_len], capabilities, seq, revision);
        assert(record.ports_len == ports_len);
        return record;
    }
};

pub const MonadNameRecord = struct {
    name_record: NameRecord,
    signature: crypto.Signature,

    pub fn sign(
        name_record: *const NameRecord,
        key_pair: *const crypto.KeyPair,
    ) Error!MonadNameRecord {
        try name_record.validate();
        var encoded_buf: [name_record_rlp_bytes_max]u8 = undefined;
        const encoded = try name_record.encode_to_buf(&encoded_buf);
        const signature = key_pair.sign(.name_record, encoded);
        const result = MonadNameRecord{
            .name_record = name_record.*,
            .signature = signature,
        };
        assert(result.signature.recid <= 3);
        assert(result.name_record.ports_len >= 2);
        return result;
    }

    pub fn recover_pubkey(self: *const MonadNameRecord) Error!crypto.PublicKey {
        assert(self.signature.recid <= 3);
        var encoded_buf: [name_record_rlp_bytes_max]u8 = undefined;
        const encoded = try self.name_record.encode_to_buf(&encoded_buf);
        const pubkey = try self.signature.recover(.name_record, encoded);
        assert(pubkey.compressed[0] == 0x02 or pubkey.compressed[0] == 0x03);
        return pubkey;
    }

    pub fn verify(self: *const MonadNameRecord, pubkey: *const crypto.PublicKey) Error!void {
        assert(self.signature.recid <= 3);
        assert(pubkey.compressed[0] == 0x02 or pubkey.compressed[0] == 0x03);
        var encoded_buf: [name_record_rlp_bytes_max]u8 = undefined;
        const encoded = try self.name_record.encode_to_buf(&encoded_buf);
        try pubkey.verify(.name_record, encoded, &self.signature);
    }

    pub fn eql(self: *const MonadNameRecord, other: *const MonadNameRecord) bool {
        assert(self.signature.recid <= 3);
        assert(other.signature.recid <= 3);
        if (!self.name_record.eql(&other.name_record)) return false;
        const sig_a = self.signature.to_bytes();
        const sig_b = other.signature.to_bytes();
        return std.mem.eql(u8, &sig_a, &sig_b);
    }

    pub fn order_version(
        self: *const MonadNameRecord,
        other: *const MonadNameRecord,
    ) std.math.Order {
        assert(self.name_record.ports_len >= 2);
        assert(other.name_record.ports_len >= 2);
        return self.name_record.order_version(&other.name_record);
    }

    pub fn all_udp_sockets(self: *const MonadNameRecord) UdpSocketList {
        assert(self.name_record.ports_len >= 2);
        const list = self.name_record.all_udp_sockets();
        assert(list.len >= 1);
        return list;
    }

    pub fn payload_len(self: *const MonadNameRecord) u32 {
        assert(self.signature.recid <= 3);
        const sig_bytes = self.signature.to_bytes();
        const total = self.name_record.encoded_len() + rlp.bytes_encoded_len(&sig_bytes);
        assert(total < monad_name_record_rlp_bytes_max);
        return total;
    }

    pub fn encoded_len(self: *const MonadNameRecord) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total <= monad_name_record_rlp_bytes_max);
        return total;
    }

    pub fn encode(self: *const MonadNameRecord, enc: *rlp.Encoder) rlp.RlpError!void {
        assert(self.signature.recid <= 3);
        const start = enc.offset;
        const inner_len = self.payload_len();
        try enc.encode_list_header(inner_len);
        try self.name_record.encode(enc);
        const sig_bytes = self.signature.to_bytes();
        try enc.encode_bytes(&sig_bytes);
        assert(enc.offset - start == self.encoded_len());
    }

    pub fn decode(dec: *rlp.Decoder) Error!MonadNameRecord {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const name_record = try NameRecord.decode(&list);
        const sig_bytes = try list.decode_bytes();
        const signature = try crypto.Signature.from_bytes(sig_bytes);
        try list.expect_eof();

        assert(signature.recid <= 3);
        return MonadNameRecord{
            .name_record = name_record,
            .signature = signature,
        };
    }
};

comptime {
    comptime_assert(ports_max == 8);
    comptime_assert(udp_sockets_max == 3);
    comptime_assert(name_record_rlp_bytes_max >= 96);
    comptime_assert(monad_name_record_rlp_bytes_max >= 192);
}

test "name record matches monad snapshot vector and roundtrips v2 and v3" {
    // Snapshot from monad-peer-discovery/src/snapshots/
    // monad_peer_discovery__tests__name_record_encoded.snap
    const expected_hex = "d784c0a83264cfc480822328c401822329c40282232a0f2a";
    var expected_bytes: [expected_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected_bytes, expected_hex);

    const v2_record = try NameRecord.init(.{
        .ip = .{ 192, 168, 50, 100 },
        .tcp_port = 9000,
        .udp_port = 9001,
        .authenticated_udp_port = 9002,
        .direct_udp_port = null,
        .encrypted_tcp_port = null,
        .capabilities = 15,
        .seq = 42,
        .revision = 0,
    });

    var buf: [name_record_rlp_bytes_max]u8 = undefined;
    const encoded_v2 = try v2_record.encode_to_buf(&buf);
    try std.testing.expectEqualSlices(u8, &expected_bytes, encoded_v2);

    var dec = rlp.Decoder.init(encoded_v2);
    const decoded_v2 = try NameRecord.decode(&dec);
    try dec.expect_eof();
    try std.testing.expect(v2_record.eql(&decoded_v2));

    // V3 record appends revision > 0 and orders above V2 with same seq.
    const v3_record = try NameRecord.init(.{
        .ip = .{ 192, 168, 50, 100 },
        .tcp_port = 9000,
        .udp_port = 9001,
        .authenticated_udp_port = 9002,
        .direct_udp_port = 9003,
        .encrypted_tcp_port = 9004,
        .capabilities = 15,
        .seq = 42,
        .revision = 1,
    });
    try std.testing.expectEqual(std.math.Order.lt, v2_record.order_version(&v3_record));
    try std.testing.expectEqual(std.math.Order.gt, v3_record.order_version(&v2_record));

    const encoded_v3 = try v3_record.encode_to_buf(&buf);
    var dec_v3 = rlp.Decoder.init(encoded_v3);
    const decoded_v3 = try NameRecord.decode(&dec_v3);
    try dec_v3.expect_eof();
    try std.testing.expect(v3_record.eql(&decoded_v3));
    try std.testing.expectEqual(@as(?u16, 9003), decoded_v3.direct_udp_port());
    try std.testing.expectEqual(@as(?u16, 9004), decoded_v3.encrypted_tcp_port());
}

test "name record preserves unknown port tags and rejects invalid inputs without panicking" {
    // Unknown port tag 5 must roundtrip intact and preserve signature verification.
    const custom_ports = [_]Port{
        try Port.init(.tcp, 9000),
        try Port.init(.udp, 9001),
        try Port.init(.authenticated_udp, 9002),
        try Port.init_raw(5, 9005),
    };
    const record = try NameRecord.from_ports(.{ 10, 0, 0, 1 }, &custom_ports, 7, 100, 0);

    var prng = stdx.Prng.from_seed(77);
    const kp = crypto.KeyPair.generate(&prng);
    const signed = try MonadNameRecord.sign(&record, &kp);

    var buf: [monad_name_record_rlp_bytes_max]u8 = undefined;
    var enc = rlp.Encoder.init(&buf);
    try signed.encode(&enc);

    var dec = rlp.Decoder.init(enc.written());
    const decoded = try MonadNameRecord.decode(&dec);
    try dec.expect_eof();
    try std.testing.expect(signed.eql(&decoded));
    const recovered = try decoded.recover_pubkey();
    try std.testing.expect(kp.public_key.eql(&recovered));

    // Reject port 0 without panicking.
    try std.testing.expectError(error.ZeroPort, Port.init(.tcp, 0));
    try std.testing.expectError(error.ZeroPort, NameRecord.init(.{
        .ip = .{ 1, 1, 1, 1 },
        .tcp_port = 0,
        .udp_port = 9001,
        .authenticated_udp_port = 9002,
        .direct_udp_port = null,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = 1,
        .revision = 0,
    }));

    // Reject duplicate tags and missing required ports.
    const dup_ports = [_]Port{
        try Port.init(.tcp, 8000),
        try Port.init(.authenticated_udp, 8001),
        try Port.init(.tcp, 8002),
    };
    try std.testing.expectError(
        error.DuplicatePortTag,
        NameRecord.from_ports(.{ 1, 1, 1, 1 }, &dup_ports, 0, 1, 0),
    );
    const missing_auth = [_]Port{
        try Port.init(.tcp, 8000),
    };
    try std.testing.expectError(
        error.MissingAuthenticatedUdpPort,
        NameRecord.from_ports(.{ 1, 1, 1, 1 }, &missing_auth, 0, 1, 0),
    );

    // Reject V3 wire record with revision == 0.
    var bad_v3_buf: [128]u8 = undefined;
    var bad_enc = rlp.Encoder.init(&bad_v3_buf);
    const ports_payload = (try Port.init(.tcp, 8000)).encoded_len() +
        (try Port.init(.authenticated_udp, 8001)).encoded_len();
    const inner_len = rlp.bytes_encoded_len(&[_]u8{ 1, 1, 1, 1 }) +
        rlp.list_encoded_len(ports_payload) +
        rlp.u64_encoded_len(0) +
        rlp.u64_encoded_len(1) +
        rlp.u64_encoded_len(0);
    try bad_enc.encode_list_header(inner_len);
    try bad_enc.encode_bytes(&[_]u8{ 1, 1, 1, 1 });
    try bad_enc.encode_list_header(ports_payload);
    try (try Port.init(.tcp, 8000)).encode(&bad_enc);
    try (try Port.init(.authenticated_udp, 8001)).encode(&bad_enc);
    try bad_enc.encode_u64(0);
    try bad_enc.encode_u64(1);
    try bad_enc.encode_u64(0);

    var bad_dec = rlp.Decoder.init(bad_enc.written());
    try std.testing.expectError(error.ZeroV3Revision, NameRecord.decode(&bad_dec));
}
