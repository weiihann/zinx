const std = @import("std");
const stdx = @import("stdx");
const crypto = @import("crypto");
const wireauth = @import("wireauth");
const leanudp = @import("leanudp");
const raptor = @import("raptor");
const dataplane = @import("dataplane");
const assert = stdx.assert;

/// Layer 4: Live kernel UDP loopback interoperability proof.
/// Zig (`dataplane.UdpSocket` + `wireauth` + `leanudp` + `raptor`) communicates over real
/// `127.0.0.1` UDP sockets with Rust (`monad-wireauth` + `monad-leanudp` + `monad-raptor`).
pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var prng = stdx.Prng.from_seed(0x494e5445524f50);
    const zig_kp = crypto.KeyPair.generate(&prng);
    const rust_kp = crypto.KeyPair.generate(&prng);
    const psk = [_]u8{0xa5} ** 32;

    var secret_hex: [64]u8 = undefined;
    var psk_hex: [64]u8 = undefined;
    encode_hex_32(&rust_kp.secret_key.bytes, &secret_hex);
    encode_hex_32(&psk, &psk_hex);

    var child = try std.process.spawn(io, .{
        .argv = &.{
            "raptorcast/tools/oracle/target/release/zinx-oracle",
            "--udp-interop",
            &secret_hex,
            &psk_hex,
        },
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .inherit,
    });
    const rust_port = try read_bound_port(child.stdout.?, io);
    assert(rust_port > 0);

    try run_udp_exchange(io, &zig_kp, &rust_kp.public_key, &psk, rust_port, &prng);

    const term = try child.wait(io);
    if (child.stdout) |out_file| out_file.close(io);
    switch (term) {
        .exited => |code| {
            if (code != 0) return error.RustInteropNonZeroExit;
        },
        else => return error.RustInteropAbnormalExit,
    }

    std.debug.print(
        "interop: OK (live 127.0.0.1:{d} UDP WireAuth+LeanUDP+R10 Zig <-> Rust verified)\n",
        .{rust_port},
    );
}

fn run_udp_exchange(
    io: std.Io,
    zig_kp: *const crypto.KeyPair,
    rust_pub: *const crypto.PublicKey,
    psk: *const [32]u8,
    rust_port: u16,
    prng: *stdx.Prng,
) !void {
    assert(rust_port > 0);
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);

    var clock = stdx.Clock.init(.{ .unix_ts_ms = 1_700_000_000_000, .monotonic_ns = 1_000_000 });
    var mgr_prng = stdx.Prng.from_seed(0x99887766);
    var cfg = wireauth.Config.default_small();
    cfg.psk = psk.*;

    var mgr: wireauth.Manager = undefined;
    try mgr.init(static_alloc.allocator(), .{
        .config = cfg,
        .local_static_key = zig_kp.*,
        .clock = &clock,
        .prng = &mgr_prng,
    });

    var source: [256]u8 = undefined;
    prng.fill(&source);
    var enc: raptor.Encoder = undefined;
    try enc.init(static_alloc.allocator(), .{ .source_data = &source, .symbol_len = 32 });
    static_alloc.seal();
    assert(static_alloc.is_sealed());

    var sock = try dataplane.UdpSocket.bind(io, dataplane.Ipv4Endpoint.loopback(0), .{
        .recv_buffer_bytes = null,
        .send_buffer_bytes = null,
        .omit_pmtu_discovery = false,
    });
    defer sock.close(io);

    const rust_ep = dataplane.Ipv4Endpoint.loopback(rust_port);
    const rust_wa = wireauth.SocketAddr{ .ip = .{ .v4 = .{ 127, 0, 0, 1 } }, .port = rust_port };

    _ = try mgr.connect(rust_pub, rust_wa, 0);
    const init_pkt = mgr.next_outbound_packet() orelse return error.MissingInit;
    try sock.send_to(io, rust_ep, init_pkt.bytes[0..init_pkt.len]);

    var rx_buf: [2048]u8 = undefined;
    const resp = try sock.recv_from(io, &rx_buf);
    const d1 = try mgr.dispatch_packet(rx_buf[0..resp.data.len], rust_wa);
    assert(d1 == .handshake_completed);

    try send_r10_over_leanudp_wireauth(io, &sock, rust_ep, &mgr, rust_pub, &enc, &source);

    const ack = try sock.recv_from(io, &rx_buf);
    const d2 = try mgr.dispatch_packet(rx_buf[0..ack.data.len], rust_wa);
    var expected_digest: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(&source, &expected_digest, .{});
    switch (d2) {
        .data => |plain| {
            if (!std.mem.eql(u8, plain.plaintext, &expected_digest)) {
                return error.InteropDigestMismatch;
            }
        },
        else => return error.InteropExpectedData,
    }
}

fn send_r10_over_leanudp_wireauth(
    io: std.Io,
    sock: *const dataplane.UdpSocket,
    rust_ep: dataplane.Ipv4Endpoint,
    mgr: *wireauth.Manager,
    rust_pub: *const crypto.PublicKey,
    enc: *const raptor.Encoder,
    source: []const u8,
) !void {
    const k: u16 = @intCast(enc.num_source_symbols());
    const sym_len: u16 = 32;
    const sym_count: u16 = 16;
    assert(k == 8);
    assert(source.len == 256);

    var r10_blob: [10 + sym_count * (2 + sym_len)]u8 = undefined;
    std.mem.writeInt(u16, r10_blob[0..2], k, .little);
    std.mem.writeInt(u16, r10_blob[2..4], sym_len, .little);
    std.mem.writeInt(u32, r10_blob[4..8], @intCast(source.len), .little);
    std.mem.writeInt(u16, r10_blob[8..10], sym_count, .little);

    var i: u16 = 0;
    while (i < sym_count) : (i += 1) {
        const off: usize = 10 + (@as(usize, i) * (2 + sym_len));
        const esi: u16 = i * 5 + 3;
        std.mem.writeInt(u16, r10_blob[off..][0..2], esi, .little);
        try enc.encode_symbol(r10_blob[off + 2 .. off + 2 + sym_len], esi);
    }

    // Fragment into multiple 200-byte LeanUDP datagrams so multi-fragment reassembly runs too.
    var lean_enc = leanudp.Encoder.init(.{
        .max_fragment_bytes = 200,
        .message_bytes_max = 4096,
    });
    var wire_buf: [2048]u8 = undefined;
    var frags: [16][]const u8 = undefined;
    const frag_count = try lean_enc.encode_next(&r10_blob, &wire_buf, &frags);
    assert(frag_count >= 3);

    var tx_pkt: [256]u8 = undefined;
    var f: u16 = 0;
    while (f < frag_count) : (f += 1) {
        const total = 32 + frags[f].len;
        @memcpy(tx_pkt[32..total], frags[f]);
        try mgr.encrypt_packet_by_public_key(rust_pub, tx_pkt[0..total]);
        try sock.send_to(io, rust_ep, tx_pkt[0..total]);
    }
}

fn read_bound_port(stdout_file: std.Io.File, io: std.Io) !u16 {
    var line_buf: [32]u8 = undefined;
    var offset: u8 = 0;
    while (offset < line_buf.len) {
        const n = try stdout_file.readStreaming(io, &.{line_buf[offset .. offset + 1]});
        if (n == 0) return error.UnexpectedEof;
        if (line_buf[offset] == '\n') break;
        offset += 1;
    }
    assert(offset > 0);
    const trimmed = std.mem.trimEnd(u8, line_buf[0..offset], "\r\n");
    const port = try std.fmt.parseInt(u16, trimmed, 10);
    assert(port > 0);
    return port;
}

fn encode_hex_32(input: *const [32]u8, out: *[64]u8) void {
    const alphabet = "0123456789abcdef";
    var i: u8 = 0;
    while (i < 32) : (i += 1) {
        out[@as(usize, i) * 2] = alphabet[input[i] >> 4];
        out[@as(usize, i) * 2 + 1] = alphabet[input[i] & 0x0f];
    }
    assert(i == 32);
    assert(out.len == 64);
}
