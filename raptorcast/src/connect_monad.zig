const std = @import("std");
const stdx = @import("stdx");
const crypto = @import("crypto");
const wireauth = @import("wireauth");
const dataplane = @import("dataplane");
const peer_discovery = @import("peer_discovery");
const raptorcast = @import("raptorcast");
const assert = stdx.assert;

const Bootnode = struct {
    name: []const u8,
    ip: [4]u8,
    tcp_port: u16,
    auth_port: u16,
    pubkey_hex: *const [66]u8,
    sig_hex: *const [130]u8,
};

const StunServer = struct {
    name: []const u8,
    ep: dataplane.Ipv4Endpoint,
};

const stun_servers = [_]StunServer{
    .{ .name = "stun.cloudflare.com", .ep = .{ .ip = .{ 162, 159, 207, 0 }, .port = 3478 } },
    .{ .name = "stun.l.google.com", .ep = .{ .ip = .{ 74, 125, 250, 129 }, .port = 19302 } },
};

const stun_magic_cookie: u32 = 0x2112_A442;
const stun_binding_request_type: u16 = 0x0001;
const stun_binding_success_type: u16 = 0x0101;
const stun_attr_xor_mapped_address: u16 = 0x0020;
const public_ip_reference: [4]u8 = .{ 1, 1, 1, 1 };

// Official Monad Mainnet bootstrap peers from:
// https://bucket.monadinfra.com/config/mainnet/latest/full-node-node.toml
const mainnet_bootnodes = [_]Bootnode{
    .{
        .name = "mf-mainnet-bootstrap-fn-lsn-fra-006",
        .ip = .{ 64, 31, 29, 190 },
        .tcp_port = 8000,
        .auth_port = 8001,
        .pubkey_hex = "037d1cbb43ffc35b540f5175cf366f5f5b5ee1c578ce493e5f689856da148f1cba",
        .sig_hex = "1d1cdf398a82fd294e1baa4d179b6b0d0f0489207ab1601b26a806b9468859b9" ++
            "2f1397cb7b577ba39c27a7c7ffd2ccc8630d5b5c2aa4095d0fb0090d9fda78ee00",
    },
    .{
        .name = "mf-mainnet-bootstrap-fn-lsn-jfk-013",
        .ip = .{ 64, 31, 53, 173 },
        .tcp_port = 8000,
        .auth_port = 8001,
        .pubkey_hex = "02b74a25df4a04bf3fda28a8460946e1cc097adfe0f3851a67546ca328a052020e",
        .sig_hex = "00e2cbbfd5b9f28ffc8417ed10f02ba2910b07157daae37b19740c66fe7e8753" ++
            "5f00418c97534a69caad9b100e2b562a8f119c11debd3eb787433b82378b6d4100",
    },
    .{
        .name = "mf-mainnet-bootstrap-fn-lsn-sgp-005",
        .ip = .{ 208, 115, 197, 25 },
        .tcp_port = 8000,
        .auth_port = 8001,
        .pubkey_hex = "039bed2d57eb4140967b3a114594f046252fd781dba383d8ebcafac1988b7908f0",
        .sig_hex = "4d22a214e9fdab1e8ba0b684597c3db1e0fd5e369e148f83fea88af24b7dfca7" ++
            "5c82293758aba386e69fa3d538a54c2147e7619d931806bf1a073742bb0a3a9300",
    },
    .{
        .name = "mf-mainnet-bootstrap-fn-tsw-ams-001",
        .ip = .{ 64, 130, 52, 235 },
        .tcp_port = 8000,
        .auth_port = 8001,
        .pubkey_hex = "02a7dd4717c55010da5b49fde4515dd1932e138c3b34360d34a9e112e5269eefca",
        .sig_hex = "d4edc830f19f1e087989f65e02b306424847b5cd34b85b51834df5556d601839" ++
            "6941fdf86b6a8fb5ba80f9b15d880a3ac93bbcee09e698727284d58ccebb1c1500",
    },
};

const ConnectSession = struct {
    self_kp: crypto.KeyPair,
    mgr: wireauth.Manager,
    udp_state: raptorcast.UdpState,
    scratch: raptorcast.BuildScratch,
    clock: stdx.Clock,
    last_monotonic_ns: u64,
    prng: stdx.Prng,
    sock: dataplane.UdpSocket,
    public_ep: dataplane.Ipv4Endpoint,
};

const DiscoveryProgress = struct {
    pong_seen: bool,
    bootnode_ping_seen: bool,
    lookup_seen: bool,
    peers_discovered: u32,
};

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const now_ms = current_unix_ts_ms(io);
    assert(now_ms > 1_700_000_000_000);

    const backing = try init.gpa.alloc(u8, 16 * 1024 * 1024);
    defer init.gpa.free(backing);
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(backing);

    const sess = try static_alloc.allocator().create(ConnectSession);
    try init_session(sess, static_alloc.allocator(), io, now_ms);
    defer sess.sock.close(io);
    static_alloc.seal();
    assert(static_alloc.is_sealed());

    sess.public_ep = try discover_public_endpoint(sess, io, init.minimal.args);
    std.debug.print(
        "connect: local=0.0.0.0:{d} public={d}.{d}.{d}.{d}:{d}\n",
        .{
            sess.sock.local_endpoint.port,
            sess.public_ep.ip[0],
            sess.public_ep.ip[1],
            sess.public_ep.ip[2],
            sess.public_ep.ip[3],
            sess.public_ep.port,
        },
    );

    var connected_count: u32 = 0;
    for (mainnet_bootnodes) |bn| {
        if (try_connect_bootnode(sess, io, bn)) {
            connected_count += 1;
            break;
        } else |err| {
            std.debug.print("connect: {s} failed: {s}\n", .{ bn.name, @errorName(err) });
        }
    }

    if (connected_count == 0) return error.NoBootnodeConnected;
    std.debug.print(
        "connect: OK (live Monad Mainnet WireAuth + RaptorCast + PeerDiscovery)\n",
        .{},
    );
}

fn init_session(
    sess: *ConnectSession,
    gpa: std.mem.Allocator,
    io: std.Io,
    now_ms: u64,
) !void {
    assert(now_ms > 0);
    sess.self_kp = try generate_os_keypair();
    sess.clock = stdx.Clock.init(.{ .unix_ts_ms = now_ms, .monotonic_ns = 1_000_000 });
    sess.last_monotonic_ns = current_monotonic_ns(io);
    var seed_bytes: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed_bytes);
    try fill_os_random(&seed_bytes);
    sess.prng = stdx.Prng.from_seed_bytes(&seed_bytes);

    try sess.mgr.init(gpa, .{
        .config = wireauth.Config.default_small(),
        .local_static_key = sess.self_kp,
        .clock = &sess.clock,
        .prng = &sess.prng,
    });
    try sess.udp_state.init(gpa, make_udp_config(sess.self_kp.public_key));
    sess.udp_state.set_signature_cache_seed(sess.prng.next_u64());
    try sess.scratch.init(gpa, .{
        .packet_cap = 32,
        .segment_len_max = 1440,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 8,
        .group_nodes_cap = 8,
    });
    sess.sock = try dataplane.UdpSocket.bind(io, .{ .ip = .{ 0, 0, 0, 0 }, .port = 0 }, .{
        .recv_buffer_bytes = null,
        .send_buffer_bytes = null,
        .omit_pmtu_discovery = false,
    });
    sess.public_ep = .{ .ip = .{ 0, 0, 0, 0 }, .port = sess.sock.local_endpoint.port };
    assert(sess.sock.local_endpoint.port > 0);
}

fn discover_public_endpoint(
    sess: *ConnectSession,
    io: std.Io,
    raw_args: std.process.Args,
) !dataplane.Ipv4Endpoint {
    assert(sess.sock.local_endpoint.port > 0);
    for (stun_servers) |srv| {
        if (query_stun_mapped_endpoint(sess, io, srv.ep)) |ep| {
            assert(ep.port > 0);
            return ep;
        }
    }
    const fallback_ip = parse_public_ip_arg(raw_args) orelse return error.StunDiscoveryFailed;
    assert(fallback_ip[0] > 0);
    return .{ .ip = fallback_ip, .port = sess.sock.local_endpoint.port };
}

fn query_stun_mapped_endpoint(
    sess: *ConnectSession,
    io: std.Io,
    server: dataplane.Ipv4Endpoint,
) ?dataplane.Ipv4Endpoint {
    assert(server.port > 0);
    var req: [20]u8 = undefined;
    std.mem.writeInt(u16, req[0..2], stun_binding_request_type, .big);
    std.mem.writeInt(u16, req[2..4], 0, .big);
    std.mem.writeInt(u32, req[4..8], stun_magic_cookie, .big);
    fill_os_random(req[8..20]) catch return null;

    sess.sock.send_to(io, server, &req) catch return null;
    var rx_buf: [512]u8 = undefined;
    const res = sess.sock.recv_from_timeout(io, &rx_buf, 2_000_000_000) catch return null;
    if (!endpoint_eql(res.from, server)) return null;
    const ep = parse_stun_xor_mapped(res.data, req[8..20]);
    assert(ep == null or ep.?.port > 0);
    return ep;
}

fn parse_stun_xor_mapped(resp: []const u8, tx_id: *const [12]u8) ?dataplane.Ipv4Endpoint {
    assert(tx_id.len == 12);
    if (resp.len < 20) return null;
    if (std.mem.readInt(u16, resp[0..2], .big) != stun_binding_success_type) return null;
    const msg_len: u32 = std.mem.readInt(u16, resp[2..4], .big);
    if (20 + msg_len > resp.len) return null;
    if (std.mem.readInt(u32, resp[4..8], .big) != stun_magic_cookie) return null;
    if (!std.mem.eql(u8, resp[8..20], tx_id)) return null;

    var off: u32 = 20;
    const end: u32 = 20 + msg_len;
    assert(end <= resp.len);
    while (off + 4 <= end) {
        const attr_type = std.mem.readInt(u16, resp[off..][0..2], .big);
        const attr_len = std.mem.readInt(u16, resp[off + 2 ..][0..2], .big);
        const val_start = off + 4;
        if (val_start + attr_len > end) break;
        const is_xor_mapped = attr_type == stun_attr_xor_mapped_address and
            attr_len >= 8 and
            resp[val_start + 1] == 0x01;
        if (is_xor_mapped) {
            const xport = std.mem.readInt(u16, resp[val_start + 2 ..][0..2], .big);
            const xip = std.mem.readInt(u32, resp[val_start + 4 ..][0..4], .big);
            const port: u16 = xport ^ @as(u16, @intCast(stun_magic_cookie >> 16));
            if (port == 0) return null;
            var ip: [4]u8 = undefined;
            std.mem.writeInt(u32, &ip, xip ^ stun_magic_cookie, .big);
            if (ip[0] == 0) return null;
            peer_discovery.ipv4_validation.validate_ipv4(ip, public_ip_reference) catch return null;
            return .{ .ip = ip, .port = port };
        }
        const padded: u32 = (@as(u32, attr_len) + 3) & ~@as(u32, 3);
        off = val_start + padded;
    }
    return null;
}

fn try_connect_bootnode(
    sess: *ConnectSession,
    io: std.Io,
    bn: Bootnode,
) !void {
    const peer_pub = try decode_pubkey_hex(bn.pubkey_hex);
    verify_bootnode_name_record(bn, &peer_pub);

    const peer_ep = dataplane.Ipv4Endpoint{ .ip = bn.ip, .port = bn.auth_port };
    const peer_wa = wireauth.SocketAddr{ .ip = .{ .v4 = bn.ip }, .port = bn.auth_port };

    std.debug.print(
        "connect: dialing {s} ({d}.{d}.{d}.{d}:{d})...\n",
        .{ bn.name, bn.ip[0], bn.ip[1], bn.ip[2], bn.ip[3], bn.auth_port },
    );
    try complete_wireauth_handshake(sess, io, &peer_pub, peer_ep, peer_wa);
    std.debug.print("connect: WireAuth Noise IKpsk2 handshake COMPLETE with {s}\n", .{bn.name});

    try send_initial_ping(sess, io, &peer_pub, peer_ep);
    try receive_discovery_replies(sess, io, &peer_pub, peer_ep);
}

fn complete_wireauth_handshake(
    sess: *ConnectSession,
    io: std.Io,
    peer_pub: *const crypto.PublicKey,
    peer_ep: dataplane.Ipv4Endpoint,
    peer_wa: wireauth.SocketAddr,
) !void {
    sync_clock(sess, io);
    _ = try sess.mgr.connect(peer_pub, peer_wa, 1);
    try flush_wireauth_outbound(sess, io, peer_ep);

    var rx_buf: [2048]u8 = undefined;
    var attempts: u8 = 0;
    while (attempts < 8) : (attempts += 1) {
        const res = try sess.sock.recv_from_timeout(io, &rx_buf, 3_000_000_000);
        sync_clock(sess, io);
        const from_wa = wireauth.SocketAddr{ .ip = .{ .v4 = res.from.ip }, .port = res.from.port };
        const disp = sess.mgr.dispatch_packet(rx_buf[0..res.data.len], from_wa) catch continue;
        if (disp == .handshake_completed) {
            try flush_wireauth_outbound(sess, io, peer_ep);
            assert(sess.mgr.has_transport_by_public_key(peer_pub));
            return;
        } else if (disp == .cookie_accepted) {
            std.debug.print("connect: accepted WireAuth CookieReply, retrying...\n", .{});
            _ = try sess.mgr.connect(peer_pub, peer_wa, 0);
            try flush_wireauth_outbound(sess, io, peer_ep);
        }
    }
    return error.HandshakeTimeout;
}

fn send_initial_ping(
    sess: *ConnectSession,
    io: std.Io,
    peer_pub: *const crypto.PublicKey,
    peer_ep: dataplane.Ipv4Endpoint,
) !void {
    assert(sess.mgr.has_transport_by_public_key(peer_pub));
    assert(sess.public_ep.port > 0);
    const rec = try peer_discovery.NameRecord.init(.{
        .ip = sess.public_ep.ip,
        .tcp_port = 8000,
        .udp_port = sess.public_ep.port,
        .authenticated_udp_port = sess.public_ep.port,
        .direct_udp_port = null,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = 1,
        .revision = 0,
    });
    const signed_rec = try peer_discovery.MonadNameRecord.sign(&rec, &sess.self_kp);

    const ping_msg = peer_discovery.PeerDiscoveryMessage{
        .ping = .{ .id = 1337, .local_name_record = signed_rec },
    };
    try send_peer_disc_v0(sess, io, peer_pub, peer_ep, &ping_msg);
    std.debug.print("connect: sent Ping (id=1337, record={d}.{d}.{d}.{d}:{d})\n", .{
        sess.public_ep.ip[0],
        sess.public_ep.ip[1],
        sess.public_ep.ip[2],
        sess.public_ep.ip[3],
        sess.public_ep.port,
    });
}

fn send_peer_disc_v0(
    sess: *ConnectSession,
    io: std.Io,
    peer_pub: *const crypto.PublicKey,
    peer_ep: dataplane.Ipv4Endpoint,
    msg: *const peer_discovery.PeerDiscoveryMessage,
) !void {
    var disc_rlp_buf: [2048]u8 = undefined;
    const disc_rlp = try msg.encode(&disc_rlp_buf);
    var router_buf: [2100]u8 = undefined;
    const router_msg = try raptorcast.message.encode_router_message(
        .peer_discovery,
        disc_rlp,
        &router_buf,
    );

    sync_clock(sess, io);
    const builder = raptorcast.MessageBuilder{
        .keypair = &sess.self_kp,
        .unix_ts_ms = sess.clock.unix_ts_ms,
        .v0_segment_len = 1360,
        .v0_merkle_depth = raptorcast.packet.v0_default_depth,
        .v0_redundancy = raptorcast.Redundancy.from_u8(2),
    };
    const pkt_count = try builder.build_v0_unicast(
        .{ .primary = 1 },
        peer_pub,
        router_msg,
        &sess.scratch,
    );
    assert(pkt_count > 0);

    var tx_buf: [1600]u8 = undefined;
    for (sess.scratch.packets[0..pkt_count]) |pkt| {
        const total = 32 + pkt.data.len;
        @memcpy(tx_buf[32..total], pkt.data);
        try sess.mgr.encrypt_packet_by_public_key(peer_pub, tx_buf[0..total]);
        try sess.sock.send_to(io, peer_ep, tx_buf[0..total]);
    }
}

fn receive_discovery_replies(
    sess: *ConnectSession,
    io: std.Io,
    peer_pub: *const crypto.PublicKey,
    peer_ep: dataplane.Ipv4Endpoint,
) !void {
    var rx_buf: [2048]u8 = undefined;
    var prog = DiscoveryProgress{
        .pong_seen = false,
        .bootnode_ping_seen = false,
        .lookup_seen = false,
        .peers_discovered = 0,
    };
    var packets_seen: u32 = 0;

    while (packets_seen < 60 and !(prog.pong_seen and prog.lookup_seen)) : (packets_seen += 1) {
        const res = sess.sock.recv_from_timeout(io, &rx_buf, 3_000_000_000) catch |err| {
            if (err == error.Timeout) break;
            return err;
        };
        sync_clock(sess, io);
        const from_wa = wireauth.SocketAddr{ .ip = .{ .v4 = res.from.ip }, .port = res.from.port };
        const disp = sess.mgr.dispatch_packet(rx_buf[0..res.data.len], from_wa) catch |err| {
            std.debug.print(
                "connect: rx {d}B from {d}.{d}.{d}.{d}:{d} wa err={s}\n",
                .{
                    res.data.len,
                    res.from.ip[0],
                    res.from.ip[1],
                    res.from.ip[2],
                    res.from.ip[3],
                    res.from.port,
                    @errorName(err),
                },
            );
            continue;
        };
        switch (disp) {
            .keepalive => {},
            .data => |d| {
                handle_decrypted_raptorcast(sess, io, peer_pub, peer_ep, d.plaintext, &prog);
            },
            else => std.debug.print("connect: rx WireAuth {s}\n", .{@tagName(disp)}),
        }
    }
    assert(packets_seen <= 60);
    if (!prog.pong_seen or !prog.lookup_seen or prog.peers_discovered == 0) {
        return error.NoDiscoveryReplyReceived;
    }
}

fn handle_decrypted_raptorcast(
    sess: *ConnectSession,
    io: std.Io,
    peer_pub: *const crypto.PublicKey,
    peer_ep: dataplane.Ipv4Endpoint,
    raw_pkt: []const u8,
    prog: *DiscoveryProgress,
) void {
    const env = raptorcast.HandleEnv{
        .now_unix_ts_ms = sess.clock.unix_ts_ms,
        .sender = peer_pub.*,
        .epoch_validators = &.{},
        .secondary_groups = &.{},
        .proposer_checker = raptorcast.ProposerChecker.allow_all(),
    };
    const out = sess.udp_state.handle_packet(raw_pkt, &env);
    const dec = out.decoded orelse return;

    const router = raptorcast.message.decode_router_message(
        dec.app_message,
        .{ .allow_zstd = false },
    ) catch |err| {
        std.debug.print("connect: router decode err={s}\n", .{@errorName(err)});
        return;
    };
    if (router.message_type != .peer_discovery) return;

    var pd_msg: peer_discovery.PeerDiscoveryMessage = undefined;
    peer_discovery.PeerDiscoveryMessage.decode_into(router.payload_rlp, &pd_msg) catch |err| {
        std.debug.print("connect: peer_disc decode err={s}\n", .{@errorName(err)});
        return;
    };
    handle_peer_disc_message(sess, io, peer_pub, peer_ep, &pd_msg, prog);
    assert(router.message_type == .peer_discovery);
}

fn handle_peer_disc_message(
    sess: *ConnectSession,
    io: std.Io,
    peer_pub: *const crypto.PublicKey,
    peer_ep: dataplane.Ipv4Endpoint,
    msg: *const peer_discovery.PeerDiscoveryMessage,
    prog: *DiscoveryProgress,
) void {
    assert(@intFromPtr(msg) != 0);
    switch (msg.*) {
        .pong => |p| {
            prog.pong_seen = true;
            std.debug.print(
                "connect: rx Pong (ping_id={d}, local_record_seq={d})\n",
                .{ p.ping_id, p.local_record_seq },
            );
        },
        .ping => |p| {
            prog.bootnode_ping_seen = true;
            const ip = p.local_name_record.name_record.ip;
            std.debug.print(
                "connect: rx Ping from bootnode (id={d}, ip={d}.{d}.{d}.{d}, seq={d})\n",
                .{ p.id, ip[0], ip[1], ip[2], ip[3], p.local_name_record.name_record.seq },
            );
            const pong_reply = peer_discovery.PeerDiscoveryMessage{
                .pong = .{ .ping_id = p.id, .local_record_seq = 1 },
            };
            send_peer_disc_v0(sess, io, peer_pub, peer_ep, &pong_reply) catch {};
            std.debug.print("connect: sent Pong reply (ping_id={d})\n", .{p.id});

            const lookup_msg = peer_discovery.PeerDiscoveryMessage{
                .peer_lookup_request = .{
                    .lookup_id = 43,
                    .target = peer_pub.*,
                    .open_discovery = true,
                },
            };
            send_peer_disc_v0(sess, io, peer_pub, peer_ep, &lookup_msg) catch {};
            std.debug.print(
                "connect: sent post-Pong PeerLookupRequest (lookup_id=43, open_discovery=true)\n",
                .{},
            );
        },
        .peer_lookup_response => |r| {
            prog.lookup_seen = true;
            prog.peers_discovered += r.name_records_len;
            print_lookup_response(&r);
        },
        else => std.debug.print("connect: rx other PeerDiscoveryMessage\n", .{}),
    }
    assert(@intFromPtr(prog) != 0);
}

fn print_lookup_response(r: *const peer_discovery.PeerLookupResponse) void {
    assert(r.name_records_len <= peer_discovery.peers_in_response_max);
    std.debug.print(
        "connect: rx PeerLookupResponse (lookup_id={d}, records={d}):\n",
        .{ r.lookup_id, r.name_records_len },
    );
    var i: u8 = 0;
    while (i < r.name_records_len) : (i += 1) {
        const nr = &r.name_records[i];
        const rec = &nr.name_record;
        const recovered = nr.recover_pubkey() catch null;
        const valid_str: []const u8 = if (recovered != null) "sig-ok" else "sig-bad";
        std.debug.print(
            "  peer[{d}]: {d}.{d}.{d}.{d} tcp={d} auth_udp={d} seq={d} ({s})\n",
            .{
                i,
                rec.ip[0],
                rec.ip[1],
                rec.ip[2],
                rec.ip[3],
                rec.tcp_port(),
                rec.authenticated_udp_port(),
                rec.seq,
                valid_str,
            },
        );
    }
    assert(i == r.name_records_len);
}

fn verify_bootnode_name_record(bn: Bootnode, peer_pub: *const crypto.PublicKey) void {
    const rec = peer_discovery.NameRecord.init(.{
        .ip = bn.ip,
        .tcp_port = bn.tcp_port,
        .udp_port = bn.tcp_port,
        .authenticated_udp_port = bn.auth_port,
        .direct_udp_port = null,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = 1,
        .revision = 0,
    }) catch unreachable;
    var sig_bytes: [65]u8 = undefined;
    decode_hex_into(bn.sig_hex, &sig_bytes) catch unreachable;
    const sig = crypto.Signature.from_bytes(&sig_bytes) catch unreachable;
    const mnr = peer_discovery.MonadNameRecord{ .name_record = rec, .signature = sig };
    const ok = if (mnr.verify(peer_pub)) true else |_| false;
    assert(peer_pub.compressed[0] == 0x02 or peer_pub.compressed[0] == 0x03);
    assert(bn.auth_port > 0);
    std.debug.print("connect: bootnode {s} NameRecord sig check: {any}\n", .{ bn.name, ok });
}

fn flush_wireauth_outbound(
    sess: *ConnectSession,
    io: std.Io,
    peer_ep: dataplane.Ipv4Endpoint,
) !void {
    var count: u32 = 0;
    while (count < 16) : (count += 1) {
        const pkt = sess.mgr.next_outbound_packet() orelse break;
        try sess.sock.send_to(io, peer_ep, pkt.bytes[0..pkt.len]);
    }
    assert(count <= 16);
    assert(peer_ep.port > 0);
}

fn sync_clock(sess: *ConnectSession, io: std.Io) void {
    const now_mono = current_monotonic_ns(io);
    if (now_mono > sess.last_monotonic_ns) {
        sess.clock.advance_ns(now_mono - sess.last_monotonic_ns);
        sess.last_monotonic_ns = now_mono;
    }
    const now_ms = current_unix_ts_ms(io);
    sess.clock.set_unix_ts_ms(now_ms);
    assert(sess.clock.unix_ts_ms == now_ms);
    assert(sess.clock.monotonic_ns > 0);
}

fn current_monotonic_ns(io: std.Io) u64 {
    const ts = std.Io.Clock.awake.now(io);
    const ns = ts.nanoseconds;
    assert(ns >= 0);
    const u_ns: u64 = @intCast(ns);
    assert(@as(i96, u_ns) == ns);
    return u_ns;
}

fn current_unix_ts_ms(io: std.Io) u64 {
    const ts = std.Io.Clock.real.now(io);
    const ms = ts.toMilliseconds();
    assert(ms > 0);
    const u_ms: u64 = @intCast(ms);
    assert(u_ms > 1_000_000_000_000);
    return u_ms;
}

fn fill_os_random(buf: []u8) error{EntropyUnavailable}!void {
    assert(buf.len > 0);
    var filled: usize = 0;
    var attempts: u32 = 0;
    const attempts_max: u32 = 1024;
    while (filled < buf.len and attempts < attempts_max) : (attempts += 1) {
        const rc = std.os.linux.getrandom(buf.ptr + filled, buf.len - filled, 0);
        const err = std.os.linux.errno(rc);
        if (err == .INTR) continue;
        if (err != .SUCCESS) return error.EntropyUnavailable;
        if (rc == 0) return error.EntropyUnavailable;
        filled += rc;
    }
    if (filled != buf.len) return error.EntropyUnavailable;
    assert(filled == buf.len);
}

fn generate_os_keypair() error{EntropyUnavailable}!crypto.KeyPair {
    var secret_bytes: [crypto.secret_key_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &secret_bytes);
    var attempts: u32 = 0;
    const attempts_max: u32 = 64;
    while (attempts < attempts_max) : (attempts += 1) {
        try fill_os_random(&secret_bytes);
        if (crypto.KeyPair.from_secret_bytes(&secret_bytes)) |kp| {
            assert(kp.public_key.compressed[0] == 0x02 or kp.public_key.compressed[0] == 0x03);
            assert(attempts < attempts_max);
            return kp;
        } else |_| {}
    }
    return error.EntropyUnavailable;
}

fn endpoint_eql(a: dataplane.Ipv4Endpoint, b: dataplane.Ipv4Endpoint) bool {
    assert(a.ip.len == 4);
    assert(b.ip.len == 4);
    return a.port == b.port and std.mem.eql(u8, &a.ip, &b.ip);
}

fn parse_public_ip_arg(raw_args: std.process.Args) ?[4]u8 {
    var iter = raw_args.iterate();
    _ = iter.next();
    const arg = iter.next() orelse return null;
    var parts: [4]u8 = undefined;
    var idx: u8 = 0;
    var split = std.mem.splitScalar(u8, arg, '.');
    while (split.next()) |seg| {
        if (idx >= 4) return null;
        parts[idx] = std.fmt.parseInt(u8, seg, 10) catch return null;
        idx += 1;
    }
    assert(idx <= 4);
    if (idx != 4) return null;
    if (parts[0] == 0) return null;
    peer_discovery.ipv4_validation.validate_ipv4(parts, public_ip_reference) catch return null;
    assert(parts[0] > 0);
    return parts;
}

fn decode_pubkey_hex(hex: *const [66]u8) !crypto.PublicKey {
    var raw: [33]u8 = undefined;
    try decode_hex_into(hex, &raw);
    const pk = try crypto.PublicKey.from_compressed(&raw);
    assert(pk.compressed[0] == 0x02 or pk.compressed[0] == 0x03);
    assert(raw.len == 33);
    return pk;
}

fn decode_hex_into(hex: []const u8, out: []u8) !void {
    assert(hex.len == out.len * 2);
    var i: u32 = 0;
    const n: u32 = @intCast(out.len);
    while (i < n) : (i += 1) {
        const hi = try hex_nibble(hex[i * 2]);
        const lo = try hex_nibble(hex[i * 2 + 1]);
        out[i] = (hi << 4) | lo;
    }
    assert(i == n);
}

fn hex_nibble(c: u8) !u8 {
    const valid = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F');
    if (!valid) return error.InvalidHex;
    const val: u8 = if (c >= '0' and c <= '9')
        c - '0'
    else if (c >= 'a' and c <= 'f')
        (c - 'a') + 10
    else
        (c - 'A') + 10;
    assert(val < 16);
    assert(valid);
    return val;
}

fn make_udp_config(self_pk: crypto.PublicKey) raptorcast.UdpStateConfig {
    assert(self_pk.compressed[0] == 0x02 or self_pk.compressed[0] == 0x03);
    const tier = raptorcast.decoding.TierPoolConfig{
        .slot_cap = 8,
        .min_slots_per_author = 2,
        .max_bytes_per_author = 512 * 1024,
        .max_total_bytes = 4 * 1024 * 1024,
        .slot_arena_bytes = 256 * 1024,
        .staging_symbols_cap = 16,
        .symbol_bytes_max = 1440,
        .seen_esis_cap = 128,
    };
    assert(tier.slot_cap == 8);
    return .{
        .self_id = self_pk,
        .max_age_ms = 10_000,
        .sig_cache_cap = 64,
        .sig_rate_limit_per_sec = 5000,
        .round_info = .{
            .primary_slots_cap = 16,
            .secondary_slots_cap = 16,
            .author_quota_cap = 16,
            .assignment_nodes_cap = 8,
            .assignment_chunks_cap = 128,
        },
        .decoder_cache = .{
            .udp_message_max_age_ms = 10_000,
            .recently_decoded_cap = 16,
            .recently_decoded_seen_esis_cap = 128,
            .broadcast_tier = tier,
            .validator_tier = tier,
            .p2p_tier = tier,
        },
        .verify_scratch = .{
            .packet_cap = 1,
            .segment_len_max = 1440,
            .raptor_arena_bytes = 256 * 1024,
            .merkle_depth_cap = 10,
            .group_nodes_cap = 8,
        },
        .decoded_buf_bytes = 32 * 1024,
    };
}
