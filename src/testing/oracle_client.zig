const std = @import("std");
const stdx = @import("stdx");
const assert = stdx.assert;

/// Length-prefixed binary pipe client for the standalone Rust reference oracle (`tools/oracle`).
/// Framing: `[payload_len: u32 LE][opcode_or_status: u16 LE][payload bytes]`.
pub const OracleClient = struct {
    pub const header_bytes: u32 = 6;
    pub const frame_payload_max: u32 = 8 * 1024 * 1024;

    pub const Opcode = enum(u16) {
        ping = 0x0001,
        raptor_params = 0x0101,
        raptor_encode = 0x0102,
        raptor_decode = 0x0103,
        merkle_build = 0x0201,
        chacha_shuffle = 0x0301,
        verify_v0_packets = 0x0401,
        verify_v1_packets = 0x0402,
        secp_verify = 0x0501,
        secp_sign = 0x0502,
        wireauth_resp_init = 0x0503,
        wireauth_resp_data = 0x0504,
        leanudp_encode = 0x0601,
        leanudp_decode = 0x0602,
    };

    pub const Status = enum(u16) {
        ok = 0,
        unknown_opcode = 1,
        bad_input = 2,
        oracle_error = 3,
    };

    pub const Response = struct {
        status: Status,
        payload_len: u32,
    };

    pub const ClientError = error{
        UnexpectedEof,
        ResponseTooLarge,
        InvalidStatus,
        PipeMissing,
    };

    io: std.Io,
    child: std.process.Child,
    requests_count: u64,

    pub fn spawn(
        target: *OracleClient,
        io: std.Io,
        binary_path: []const u8,
    ) !void {
        assert(binary_path.len > 0);
        const child = try std.process.spawn(io, .{
            .argv = &.{binary_path},
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = .inherit,
        });

        target.* = .{
            .io = io,
            .child = child,
            .requests_count = 0,
        };
        assert(target.child.stdin != null);
        assert(target.child.stdout != null);
    }

    pub fn close(self: *OracleClient) !void {
        assert(self.requests_count <= std.math.maxInt(u64));
        if (self.child.stdin) |stdin_file| {
            stdin_file.close(self.io);
            self.child.stdin = null;
        }
        const term = try self.child.wait(self.io);
        if (self.child.stdout) |stdout_file| {
            stdout_file.close(self.io);
            self.child.stdout = null;
        }
        assert(self.child.stdin == null);
        switch (term) {
            .exited => |code| {
                if (code != 0) return error.OracleNonZeroExit;
            },
            else => return error.OracleAbnormalExit,
        }
    }

    pub fn call(
        self: *OracleClient,
        opcode: Opcode,
        request_payload: []const u8,
        response_buffer: []u8,
    ) !Response {
        assert(request_payload.len <= frame_payload_max);
        assert(response_buffer.len <= frame_payload_max);

        const stdin_file = self.child.stdin orelse return error.PipeMissing;
        const stdout_file = self.child.stdout orelse return error.PipeMissing;

        var req_hdr: [header_bytes]u8 = undefined;
        encode_header(&req_hdr, @intCast(request_payload.len), @intFromEnum(opcode));
        try stdin_file.writeStreamingAll(self.io, &req_hdr);
        if (request_payload.len > 0) {
            try stdin_file.writeStreamingAll(self.io, request_payload);
        }

        var resp_hdr: [header_bytes]u8 = undefined;
        try read_exact(stdout_file, self.io, &resp_hdr);
        const decoded = decode_header(&resp_hdr);
        if (decoded.payload_len > response_buffer.len) return error.ResponseTooLarge;

        if (decoded.payload_len > 0) {
            try read_exact(stdout_file, self.io, response_buffer[0..decoded.payload_len]);
        }

        const status = std.enums.fromInt(Status, decoded.tag) orelse return error.InvalidStatus;
        self.requests_count += 1;
        return .{
            .status = status,
            .payload_len = decoded.payload_len,
        };
    }

    pub fn encode_header(out: *[header_bytes]u8, payload_len: u32, tag: u16) void {
        assert(payload_len <= frame_payload_max);
        std.mem.writeInt(u32, out[0..4], payload_len, .little);
        std.mem.writeInt(u16, out[4..6], tag, .little);
        assert(std.mem.readInt(u16, out[4..6], .little) == tag);
    }

    pub const DecodedHeader = struct {
        payload_len: u32,
        tag: u16,
    };

    pub fn decode_header(raw: *const [header_bytes]u8) DecodedHeader {
        const payload_len = std.mem.readInt(u32, raw[0..4], .little);
        const tag = std.mem.readInt(u16, raw[4..6], .little);
        assert(raw.len == header_bytes);
        assert(payload_len <= std.math.maxInt(u32));
        return .{
            .payload_len = payload_len,
            .tag = tag,
        };
    }

    fn read_exact(file: std.Io.File, io: std.Io, target: []u8) !void {
        assert(target.len > 0);
        var offset: u32 = 0;
        const target_len: u32 = @intCast(target.len);
        const reads_max: u32 = target_len + 16;
        var iterations: u32 = 0;
        while (offset < target_len and iterations < reads_max) : (iterations += 1) {
            const n = try file.readStreaming(io, &.{target[offset..target_len]});
            if (n == 0) return error.UnexpectedEof;
            offset += @intCast(n);
        }
        assert(offset == target_len);
    }
};

test "oracle frame header roundtrip encodes little-endian length and tag" {
    var hdr: [OracleClient.header_bytes]u8 = undefined;
    OracleClient.encode_header(&hdr, 12345, @intFromEnum(OracleClient.Opcode.raptor_params));
    const decoded = OracleClient.decode_header(&hdr);
    try std.testing.expectEqual(@as(u32, 12345), decoded.payload_len);
    try std.testing.expectEqual(@intFromEnum(OracleClient.Opcode.raptor_params), decoded.tag);
}
