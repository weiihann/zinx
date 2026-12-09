const std = @import("std");
const stdx = @import("stdx");
const crypto = @import("crypto");
const wireauth = @import("wireauth");
const dataplane = @import("dataplane");
const peer_discovery = @import("peer_discovery");
const raptorcast = @import("raptorcast");
const router_mod = @import("router");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

const smoke_backing_bytes: u32 = 24 * 1024 * 1024;
const mainnet_backing_bytes: u32 = 16 * 1024 * 1024;
const payload_bytes_max: u32 = 16 * 1024;
const tcp_frame_bytes_max: u32 = 32 * 1024;
const tcp_peers_cap: u16 = 16;
const pending_tcp_cap: u16 = 8;
const tcp_idle_timeout_ns: u64 = 30 * 1_000_000_000;
const tcp_max_conns_per_ip: u16 = 4;
const event_batch_cap: u32 = 64;
const stun_magic_cookie: u32 = 0x2112_A442;
const stun_binding_request_type: u16 = 0x0001;
const stun_binding_success_type: u16 = 0x0101;
const stun_attr_xor_mapped_address: u16 = 0x0020;
const public_ip_reference: [4]u8 = .{ 1, 1, 1, 1 };
const smoke_direct_payload_bytes: u32 = 2400;

comptime {
    comptime_assert(smoke_backing_bytes >= 16 * 1024 * 1024);
    comptime_assert(tcp_frame_bytes_max > payload_bytes_max);
    comptime_assert(tcp_idle_timeout_ns > 0);
    comptime_assert(tcp_max_conns_per_ip > 0);
    comptime_assert(smoke_direct_payload_bytes > 1360);
    comptime_assert(stun_magic_cookie == 0x2112_A442);
    comptime_assert(stun_binding_request_type == 0x0001);
    comptime_assert(stun_binding_success_type == 0x0101);
}

const Bootnode = struct {
    name: []const u8,
    ip: [4]u8,
    tcp_port: u16,
    auth_port: u16,
    pubkey_hex: *const [66]u8,
};

const StunServer = struct {
    name: []const u8,
    ep: dataplane.Ipv4Endpoint,
};

const stun_servers = [_]StunServer{
    .{ .name = "stun.cloudflare.com", .ep = .{ .ip = .{ 162, 159, 207, 0 }, .port = 3478 } },
    .{ .name = "stun.l.google.com", .ep = .{ .ip = .{ 74, 125, 250, 129 }, .port = 19302 } },
};

// Official Monad Mainnet bootstrap peers from:
// https://bucket.monadinfra.com/config/mainnet/latest/full-node-node.toml
const mainnet_bootnodes = [_]Bootnode{
    .{
        .name = "mf-mainnet-bootstrap-fn-lsn-fra-006",
        .ip = .{ 64, 31, 29, 190 },
        .tcp_port = 8000,
        .auth_port = 8001,
        .pubkey_hex = "037d1cbb43ffc35b540f5175cf366f5f5b5ee1c578ce493e5f689856da148f1cba",
    },
    .{
        .name = "mf-mainnet-bootstrap-fn-lsn-jfk-013",
        .ip = .{ 64, 31, 53, 173 },
        .tcp_port = 8000,
        .auth_port = 8001,
        .pubkey_hex = "02b74a25df4a04bf3fda28a8460946e1cc097adfe0f3851a67546ca328a052020e",
    },
    .{
        .name = "mf-mainnet-bootstrap-fn-lsn-sgp-005",
        .ip = .{ 208, 115, 197, 25 },
        .tcp_port = 8000,
        .auth_port = 8001,
        .pubkey_hex = "039bed2d57eb4140967b3a114594f046252fd781dba383d8ebcafac1988b7908f0",
    },
    .{
        .name = "mf-mainnet-bootstrap-fn-tsw-ams-001",
        .ip = .{ 64, 130, 52, 235 },
        .tcp_port = 8000,
        .auth_port = 8001,
        .pubkey_hex = "02a7dd4717c55010da5b49fde4515dd1932e138c3b34360d34a9e112e5269eefca",
    },
};

const RunMode = enum(u8) {
    smoke,
    mainnet,
};

const CliOptions = struct {
    mode: RunMode,
    exit_after_discovery: bool,
    duration_sec: u32,
    public_ip: ?[4]u8,
};

const TcpPeerState = enum(u8) {
    free,
    connecting,
    connected,
};

const TcpPeerConn = struct {
    state: TcpPeerState,
    peer: dataplane.Ipv4Endpoint,
    conn_idx: u16,
    generation: u32,
};

const PendingTcpFrame = struct {
    active: bool,
    to: dataplane.Ipv4Endpoint,
    len: u32,
    buf_offset: u32,
    enqueue_seq: u64,
};

const AppCapture = struct {
    auth_seen: bool,
    auth_sender: crypto.PublicKey,
    auth_len: u32,
    auth_buf: [payload_bytes_max]u8,
    direct_seen: bool,
    direct_sender: crypto.PublicKey,
    direct_len: u32,
    direct_buf: [payload_bytes_max]u8,
    tcp_seen: bool,
    tcp_sender: crypto.PublicKey,
    tcp_len: u32,
    tcp_buf: [payload_bytes_max]u8,
};

const NodeShell = struct {
    clock: stdx.Clock,
    last_monotonic_ns: u64,
    prng: stdx.Prng,
    runtime: dataplane.IoUringRuntime,
    router: router_mod.Router,
    tcp_peers: [tcp_peers_cap]TcpPeerConn,
    pending_tcp: [pending_tcp_cap]PendingTcpFrame,
    pending_tcp_seq: u64,
    pending_tcp_buf: []u8,
    pop_buf: []u8,
    rx_copy: [router_mod.udp_packet_bytes_max]u8,
    events: [event_batch_cap]dataplane.CompletionEvent,
    capture: AppCapture,
    backpressure_drops: u64,

    fn init_runtime(
        target: *NodeShell,
        gpa: std.mem.Allocator,
        io: std.Io,
        bind_ip: [4]u8,
        tick_interval_ns: u64,
    ) !void {
        assert(tick_interval_ns > 0);
        const now_ms = current_unix_ts_ms(io);
        const now_mono = current_monotonic_ns(io);
        var seed_bytes: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed_bytes);
        try fill_os_random(&seed_bytes);

        target.clock = stdx.Clock.init(.{ .unix_ts_ms = now_ms, .monotonic_ns = 1_000_000 });
        target.last_monotonic_ns = now_mono;
        target.prng = stdx.Prng.from_seed_bytes(&seed_bytes);
        try target.runtime.init(gpa, .{
            .ring_entries = 128,
            .udp_recv_slots = 32,
            .udp_send_slots = 64,
            .udp_packet_bytes_max = router_mod.udp_packet_bytes_max,
            .tcp_conns_max = 8,
            .tcp_frame_bytes_max = tcp_frame_bytes_max,
            .tcp_idle_timeout_ns = tcp_idle_timeout_ns,
            .tcp_max_conns_per_ip = tcp_max_conns_per_ip,
            .tick_interval_ns = tick_interval_ns,
            .bind_auth_udp = .{ .ip = bind_ip, .port = 0 },
            .bind_direct_udp = .{ .ip = bind_ip, .port = 0 },
            .bind_tcp = .{ .ip = bind_ip, .port = 0 },
        });
        target.pending_tcp_buf = try gpa.alloc(u8, pending_tcp_cap * tcp_frame_bytes_max);
        target.pop_buf = try gpa.alloc(u8, tcp_frame_bytes_max);
        reset_shell_state(target);
        assert(target.runtime.auth_udp_endpoint.port > 0);
    }

    fn init_router(
        self: *NodeShell,
        gpa: std.mem.Allocator,
        self_record: peer_discovery.NameRecord,
        allow_private_ips: bool,
    ) !void {
        assert(self.runtime.auth_udp_endpoint.port > 0);
        const self_kp = try generate_os_keypair();
        try self.router.init(gpa, &self.clock, &self.prng, .{
            .self_kp = self_kp,
            .self_record = self_record,
            .wireauth_config = wireauth.Config.default_small(),
            .allow_private_ips = allow_private_ips,
            .v0_segment_len = 1360,
            .max_age_ms = 10_000,
            .action_queue_cap = 128,
            .payload_bytes_max = payload_bytes_max,
        });
        assert(self.router.v0_segment_len == 1360);
    }

    fn deinit(self: *NodeShell) void {
        assert(@intFromPtr(self) != 0);
        self.runtime.deinit();
        assert(self.runtime.auth_udp_fd == -1);
    }

    fn sync_clock(self: *NodeShell, io: std.Io) void {
        const now_mono = current_monotonic_ns(io);
        if (now_mono > self.last_monotonic_ns) {
            self.clock.advance_ns(now_mono - self.last_monotonic_ns);
            self.last_monotonic_ns = now_mono;
        }
        const now_ms = current_unix_ts_ms(io);
        self.clock.set_unix_ts_ms(now_ms);
        assert(self.clock.monotonic_ns > 0);
        assert(self.clock.unix_ts_ms == now_ms);
    }

    fn drain_router_actions(self: *NodeShell) !u32 {
        assert(self.pop_buf.len >= tcp_frame_bytes_max);
        var drained: u32 = 0;
        while (drained < 256) : (drained += 1) {
            const act = self.router.pop_action(self.pop_buf) orelse break;
            self.dispatch_router_action(act) catch |err| {
                if (is_backpressure_error(err)) {
                    self.backpressure_drops += 1;
                } else {
                    return err;
                }
            };
        }
        assert(drained <= 256);
        return drained;
    }

    fn dispatch_router_action(self: *NodeShell, act: router_mod.PoppedAction) !void {
        assert(self.pop_buf.len >= tcp_frame_bytes_max);
        switch (act) {
            .auth_udp_send => |s| {
                try self.runtime.submit_udp_send(.auth_udp, s.to, s.data);
            },
            .direct_udp_send => |s| {
                try self.runtime.submit_udp_send(.direct_udp, s.to, s.data);
            },
            .tcp_send => |s| try self.dispatch_tcp_send(s.to, s.data),
            .app_message => |m| self.record_app_message(m.transport, &m.sender, m.payload),
        }
        assert(self.router.actions_len <= self.router.actions_cap);
    }

    fn poll_once(self: *NodeShell, wait_nr: u32) !u32 {
        assert(self.events.len == event_batch_cap);
        const count = try self.runtime.poll(
            wait_nr,
            &self.router.addrlist,
            self.clock.monotonic_ns,
            &self.events,
        );
        var idx: u32 = 0;
        errdefer self.rearm_remaining_udp_events(idx, count);
        while (idx < count) : (idx += 1) {
            self.handle_event(self.events[idx]) catch |err| {
                if (is_backpressure_error(err)) {
                    self.backpressure_drops += 1;
                } else {
                    return err;
                }
            };
        }
        assert(idx == count);
        return count;
    }

    fn rearm_remaining_udp_events(self: *NodeShell, start_idx: u32, count: u32) void {
        assert(count <= self.events.len);
        var idx: u32 = start_idx;
        while (idx < count) : (idx += 1) {
            if (self.events[idx] == .udp_recv) {
                self.runtime.rearm_udp_recv(self.events[idx].udp_recv.slot_idx) catch {};
            }
        }
        assert(idx == count or start_idx >= count);
    }

    fn handle_event(self: *NodeShell, event: dataplane.CompletionEvent) !void {
        assert(self.rx_copy.len == router_mod.udp_packet_bytes_max);
        switch (event) {
            .udp_recv => |ev| {
                const len = ev.data.len;
                assert(len <= self.rx_copy.len);
                @memcpy(self.rx_copy[0..len], ev.data);
                try self.runtime.rearm_udp_recv(ev.slot_idx);
                switch (ev.channel) {
                    .auth_udp => try self.router.on_auth_udp_recv(ev.from, self.rx_copy[0..len]),
                    .direct_udp => {
                        try self.router.on_direct_udp_recv(ev.from, self.rx_copy[0..len]);
                    },
                }
            },
            .udp_send_done => {},
            .tcp_accepted => |ev| {
                self.record_tcp_peer(ev.peer, ev.conn_idx, ev.generation, .connected);
            },
            .tcp_connected => |ev| {
                self.record_tcp_peer(ev.peer, ev.conn_idx, ev.generation, .connected);
                try self.flush_pending_tcp(ev.peer, ev.conn_idx, ev.generation);
            },
            .tcp_frame => |ev| {
                self.router.on_tcp_frame(ev.peer, ev.payload) catch |err| {
                    if (is_backpressure_error(err)) {
                        self.backpressure_drops += 1;
                    }
                    self.runtime.close_tcp_conn_gen(ev.conn_idx, ev.generation);
                    self.clear_tcp_peer_by_conn(ev.conn_idx, ev.generation);
                };
            },
            .tcp_closed => |ev| self.clear_tcp_peer_by_conn(ev.conn_idx, ev.generation),
            .timer_tick => {
                try self.router.tick();
                try self.flush_all_pending_tcp();
            },
        }
        assert(self.router.actions_len <= self.router.actions_cap);
    }

    fn dispatch_tcp_send(
        self: *NodeShell,
        to: dataplane.Ipv4Endpoint,
        frame: []const u8,
    ) !void {
        assert(to.port > 0);
        assert(frame.len <= tcp_frame_bytes_max);
        if (self.find_tcp_peer(to)) |slot| {
            if (self.tcp_peers[slot].state == .connected and !self.has_pending_tcp_for(to)) {
                const conn_idx = self.tcp_peers[slot].conn_idx;
                const generation = self.tcp_peers[slot].generation;
                self.runtime.send_tcp_frame_gen(conn_idx, generation, frame) catch |err| {
                    if (err == error.TxBufferFull) {
                        _ = try self.queue_pending_tcp(to, frame);
                        return;
                    }
                    if (err == error.ConnectionNotConnected) {
                        self.clear_tcp_peer_by_conn(conn_idx, generation);
                        try self.reconnect_and_queue_tcp(to, frame);
                        return;
                    }
                    return err;
                };
                return;
            }
            _ = try self.queue_pending_tcp(to, frame);
            return;
        }
        try self.reconnect_and_queue_tcp(to, frame);
    }

    fn reconnect_and_queue_tcp(
        self: *NodeShell,
        to: dataplane.Ipv4Endpoint,
        frame: []const u8,
    ) !void {
        assert(to.port > 0);
        assert(frame.len <= tcp_frame_bytes_max);
        const pending_slot = try self.queue_pending_tcp(to, frame);
        const conn_idx = self.runtime.connect_tcp(to) catch |err| {
            self.pending_tcp[pending_slot].active = false;
            return err;
        };
        const generation = self.runtime.tcp_conn_generation(conn_idx);
        self.record_tcp_peer(to, conn_idx, generation, .connecting);
    }

    fn has_pending_tcp_for(self: *const NodeShell, peer: dataplane.Ipv4Endpoint) bool {
        assert(peer.port > 0);
        var idx: u16 = 0;
        while (idx < pending_tcp_cap) : (idx += 1) {
            const slot = &self.pending_tcp[idx];
            if (slot.active and endpoint_eql(slot.to, peer)) return true;
        }
        assert(idx == pending_tcp_cap);
        return false;
    }

    fn queue_pending_tcp(
        self: *NodeShell,
        to: dataplane.Ipv4Endpoint,
        frame: []const u8,
    ) !u16 {
        assert(frame.len <= tcp_frame_bytes_max);
        var idx: u16 = 0;
        while (idx < pending_tcp_cap) : (idx += 1) {
            if (!self.pending_tcp[idx].active) {
                const off: u32 = @as(u32, idx) * tcp_frame_bytes_max;
                @memcpy(self.pending_tcp_buf[off .. off + frame.len], frame);
                self.pending_tcp_seq += 1;
                self.pending_tcp[idx] = .{
                    .active = true,
                    .to = to,
                    .len = @intCast(frame.len),
                    .buf_offset = off,
                    .enqueue_seq = self.pending_tcp_seq,
                };
                assert(self.pending_tcp[idx].active);
                return idx;
            }
        }
        return error.PendingTcpQueueFull;
    }

    fn flush_pending_tcp(
        self: *NodeShell,
        peer: dataplane.Ipv4Endpoint,
        conn_idx: u16,
        generation: u32,
    ) !void {
        assert(peer.port > 0);
        var flushed: u16 = 0;
        while (flushed < pending_tcp_cap) : (flushed += 1) {
            const next_idx = self.find_oldest_pending_tcp(peer) orelse break;
            const slot = &self.pending_tcp[next_idx];
            const data = self.pending_tcp_buf[slot.buf_offset .. slot.buf_offset + slot.len];
            self.runtime.send_tcp_frame_gen(conn_idx, generation, data) catch |err| {
                if (err == error.TxBufferFull) {
                    self.backpressure_drops += 1;
                    break;
                }
                if (err == error.ConnectionNotConnected) {
                    self.clear_tcp_peer_by_conn(conn_idx, generation);
                    return;
                }
                return err;
            };
            slot.active = false;
        }
        assert(flushed <= pending_tcp_cap);
    }

    fn flush_all_pending_tcp(self: *NodeShell) !void {
        assert(self.tcp_peers.len == tcp_peers_cap);
        var idx: u16 = 0;
        while (idx < tcp_peers_cap) : (idx += 1) {
            const entry = &self.tcp_peers[idx];
            if (entry.state == .connected and self.has_pending_tcp_for(entry.peer)) {
                try self.flush_pending_tcp(entry.peer, entry.conn_idx, entry.generation);
            }
        }
        assert(idx == tcp_peers_cap);
    }

    fn find_oldest_pending_tcp(self: *const NodeShell, peer: dataplane.Ipv4Endpoint) ?u16 {
        assert(peer.port > 0);
        var best_idx: ?u16 = null;
        var best_seq: u64 = std.math.maxInt(u64);
        var idx: u16 = 0;
        while (idx < pending_tcp_cap) : (idx += 1) {
            const slot = &self.pending_tcp[idx];
            if (!slot.active or !endpoint_eql(slot.to, peer)) continue;
            if (best_idx == null or slot.enqueue_seq < best_seq) {
                best_idx = idx;
                best_seq = slot.enqueue_seq;
            }
        }
        assert(idx == pending_tcp_cap);
        return best_idx;
    }

    fn purge_pending_tcp_for(self: *NodeShell, peer: dataplane.Ipv4Endpoint) void {
        assert(self.pending_tcp.len == pending_tcp_cap);
        var idx: u16 = 0;
        while (idx < pending_tcp_cap) : (idx += 1) {
            if (self.pending_tcp[idx].active and endpoint_eql(self.pending_tcp[idx].to, peer)) {
                self.pending_tcp[idx].active = false;
            }
        }
        assert(idx == pending_tcp_cap);
    }

    fn find_tcp_peer(self: *const NodeShell, peer: dataplane.Ipv4Endpoint) ?u16 {
        assert(peer.port > 0);
        var idx: u16 = 0;
        while (idx < tcp_peers_cap) : (idx += 1) {
            const entry = &self.tcp_peers[idx];
            if (entry.state != .free and endpoint_eql(entry.peer, peer)) return idx;
        }
        assert(idx == tcp_peers_cap);
        return null;
    }

    fn record_tcp_peer(
        self: *NodeShell,
        peer: dataplane.Ipv4Endpoint,
        conn_idx: u16,
        generation: u32,
        state: TcpPeerState,
    ) void {
        assert(peer.port > 0);
        assert(state != .free);
        if (self.find_tcp_peer(peer)) |idx| {
            self.tcp_peers[idx] = .{
                .state = state,
                .peer = peer,
                .conn_idx = conn_idx,
                .generation = generation,
            };
            return;
        }
        var idx: u16 = 0;
        while (idx < tcp_peers_cap) : (idx += 1) {
            if (self.tcp_peers[idx].state == .free) {
                self.tcp_peers[idx] = .{
                    .state = state,
                    .peer = peer,
                    .conn_idx = conn_idx,
                    .generation = generation,
                };
                return;
            }
        }
    }

    fn clear_tcp_peer_by_conn(self: *NodeShell, conn_idx: u16, generation: u32) void {
        assert(self.tcp_peers.len == tcp_peers_cap);
        var idx: u16 = 0;
        while (idx < tcp_peers_cap) : (idx += 1) {
            const entry = &self.tcp_peers[idx];
            if (entry.state != .free and
                entry.conn_idx == conn_idx and
                entry.generation == generation)
            {
                const peer = entry.peer;
                entry.state = .free;
                self.purge_pending_tcp_for(peer);
            }
        }
        assert(idx == tcp_peers_cap);
    }

    fn record_app_message(
        self: *NodeShell,
        transport: router_mod.TransportKind,
        sender: *const crypto.PublicKey,
        payload: []const u8,
    ) void {
        assert(sender.compressed[0] == 0x02 or sender.compressed[0] == 0x03);
        switch (transport) {
            .auth_udp => capture_payload(
                &self.capture.auth_buf,
                &self.capture.auth_len,
                &self.capture.auth_sender,
                &self.capture.auth_seen,
                sender,
                payload,
            ),
            .direct_udp => capture_payload(
                &self.capture.direct_buf,
                &self.capture.direct_len,
                &self.capture.direct_sender,
                &self.capture.direct_seen,
                sender,
                payload,
            ),
            .tcp => capture_payload(
                &self.capture.tcp_buf,
                &self.capture.tcp_len,
                &self.capture.tcp_sender,
                &self.capture.tcp_seen,
                sender,
                payload,
            ),
        }
        assert(self.capture.auth_seen or self.capture.direct_seen or self.capture.tcp_seen);
    }
};

fn capture_payload(
    buf: []u8,
    len_out: *u32,
    sender_out: *crypto.PublicKey,
    seen_out: *bool,
    sender: *const crypto.PublicKey,
    payload: []const u8,
) void {
    assert(buf.len == payload_bytes_max);
    const copy_len: usize = @min(payload.len, buf.len);
    if (copy_len > 0) {
        @memcpy(buf[0..copy_len], payload[0..copy_len]);
    }
    len_out.* = @intCast(copy_len);
    sender_out.* = sender.*;
    seen_out.* = true;
    assert(len_out.* <= buf.len);
    assert(seen_out.*);
}

fn is_backpressure_error(err: anyerror) bool {
    const recoverable = err == error.ActionQueueFull or
        err == error.PayloadQueueFull or
        err == error.SendQueueFull or
        err == error.ConnectionTableFull or
        err == error.TxBufferFull or
        err == error.PendingTcpQueueFull;
    assert(recoverable or err != error.ActionQueueFull);
    assert(recoverable or err != error.TxBufferFull);
    return recoverable;
}

pub fn main(init: std.process.Init) !void {
    const opts = try parse_cli_options(init.minimal.args);
    assert(opts.duration_sec > 0);
    assert(opts.mode == .smoke or opts.mode == .mainnet);

    switch (opts.mode) {
        .smoke => try run_smoke(init.gpa, init.io),
        .mainnet => try run_mainnet(init.gpa, init.io, opts),
    }
}

fn parse_cli_options(raw_args: std.process.Args) !CliOptions {
    var opts = CliOptions{
        .mode = .smoke,
        .exit_after_discovery = false,
        .duration_sec = 15,
        .public_ip = null,
    };
    var iter = raw_args.iterate();
    _ = iter.next();

    var arg_count: u32 = 0;
    while (iter.next()) |arg| {
        arg_count += 1;
        if (arg_count > 32) return error.TooManyArgs;
        if (std.mem.eql(u8, arg, "--smoke")) {
            opts.mode = .smoke;
        } else if (std.mem.eql(u8, arg, "--mainnet")) {
            opts.mode = .mainnet;
        } else if (std.mem.eql(u8, arg, "--exit-after-discovery")) {
            opts.exit_after_discovery = true;
        } else if (std.mem.eql(u8, arg, "--duration-sec")) {
            const val = iter.next() orelse return error.MissingDurationValue;
            opts.duration_sec = try std.fmt.parseInt(u32, val, 10);
            if (opts.duration_sec == 0) return error.InvalidDuration;
        } else if (std.mem.startsWith(u8, arg, "--public-ip=")) {
            opts.public_ip = parse_ipv4_text(arg["--public-ip=".len..]) orelse
                return error.InvalidPublicIp;
        } else if (std.mem.eql(u8, arg, "--public-ip")) {
            const val = iter.next() orelse return error.MissingPublicIpValue;
            opts.public_ip = parse_ipv4_text(val) orelse return error.InvalidPublicIp;
        } else {
            return error.UnknownFlag;
        }
    }
    assert(opts.duration_sec > 0);
    assert(arg_count <= 32);
    return opts;
}

fn parse_ipv4_text(text: []const u8) ?[4]u8 {
    assert(public_ip_reference[0] == 1);
    if (text.len == 0) return null;
    var parts: [4]u8 = undefined;
    var idx: u8 = 0;
    var split = std.mem.splitScalar(u8, text, '.');
    while (split.next()) |seg| {
        if (idx >= 4) return null;
        parts[idx] = std.fmt.parseInt(u8, seg, 10) catch return null;
        idx += 1;
    }
    if (idx != 4) return null;
    if (parts[0] == 0) return null;
    peer_discovery.ipv4_validation.validate_ipv4(parts, public_ip_reference) catch return null;
    assert(idx == 4);
    return parts;
}

fn run_smoke(gpa: std.mem.Allocator, io: std.Io) !void {
    const backing = try gpa.alloc(u8, smoke_backing_bytes);
    defer gpa.free(backing);
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(backing);
    const sa = static_alloc.allocator();

    const node_a = try sa.create(NodeShell);
    const node_b = try sa.create(NodeShell);
    try init_smoke_node(node_a, sa, io);
    defer node_a.deinit();
    try init_smoke_node(node_b, sa, io);
    defer node_b.deinit();

    static_alloc.seal();
    assert(static_alloc.is_sealed());

    try execute_smoke_scenario(node_a, node_b, io);
    std.debug.print(
        "node: smoke OK (auth_udp={d}B, direct_udp={d}B, tcp={d}B, pongs={d})\n",
        .{
            node_b.capture.auth_len,
            node_b.capture.direct_len,
            node_b.capture.tcp_len,
            node_a.router.pongs_received,
        },
    );
}

fn init_smoke_node(
    node: *NodeShell,
    gpa: std.mem.Allocator,
    io: std.Io,
) !void {
    assert(@intFromPtr(node) != 0);
    try node.init_runtime(gpa, io, .{ 127, 0, 0, 1 }, 10_000_000);
    errdefer node.deinit();

    const auth_port = node.runtime.auth_udp_endpoint.port;
    const direct_port = node.runtime.direct_udp_endpoint.?.port;
    const tcp_port = node.runtime.tcp_endpoint.?.port;
    const rec = try peer_discovery.NameRecord.init(.{
        .ip = .{ 127, 0, 0, 1 },
        .tcp_port = tcp_port,
        .udp_port = auth_port,
        .authenticated_udp_port = auth_port,
        .direct_udp_port = direct_port,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = 1,
        .revision = 0,
    });
    try node.init_router(gpa, rec, true);
    assert(node.runtime.tcp_endpoint.?.port == tcp_port);
}

fn execute_smoke_scenario(node_a: *NodeShell, node_b: *NodeShell, io: std.Io) !void {
    const pub_a = node_a.router.self_kp.public_key;
    const pub_b = node_b.router.self_kp.public_key;
    const vals = [_]raptorcast.ValidatorStake{
        .{ .node = pub_a, .stake = 100 },
        .{ .node = pub_b, .stake = 100 },
    };
    try node_a.router.set_validators(1, &vals);
    try node_b.router.set_validators(1, &vals);

    const b_auth = node_b.runtime.auth_udp_endpoint;
    const b_direct = node_b.runtime.direct_udp_endpoint.?;
    const b_tcp = node_b.runtime.tcp_endpoint.?;

    try node_a.router.dial_auth_peer(&pub_b, b_auth);
    try node_a.router.dial_direct_peer(&pub_b, b_direct);
    try pump_smoke_until_handshakes(node_a, node_b, io, &pub_a, &pub_b);

    try node_a.router.send_ping(&pub_b, b_auth, 1337);
    try pump_smoke_until_pong(node_a, node_b, io);

    const v0_payload = "zinx-node-smoke-v0-raptorcast-app-message";
    var direct_payload: [smoke_direct_payload_bytes]u8 = undefined;
    fill_smoke_pattern(&direct_payload);
    const tcp_payload = "zinx-node-smoke-signed-tcp-ssnc-app-message";

    try node_a.router.send_v0_app(&pub_b, b_auth, v0_payload);
    try node_a.router.send_direct_app(&pub_b, b_direct, &direct_payload);
    try node_a.router.send_tcp_app(b_tcp, tcp_payload);

    try pump_smoke_until_apps(node_a, node_b, io);
    verify_smoke_captures(&node_b.capture, &pub_a, v0_payload, &direct_payload, tcp_payload);
    assert(node_a.router.pongs_received >= 1);
    assert(node_b.router.pings_received >= 1);
}

fn pump_smoke_until_handshakes(
    node_a: *NodeShell,
    node_b: *NodeShell,
    io: std.Io,
    pub_a: *const crypto.PublicKey,
    pub_b: *const crypto.PublicKey,
) !void {
    assert(pub_a.compressed[0] == 0x02 or pub_a.compressed[0] == 0x03);
    var steps: u32 = 0;
    while (steps < 2000) : (steps += 1) {
        try step_smoke_pair(node_a, node_b, io);
        const ready = node_a.router.has_auth_session(pub_b) and
            node_b.router.has_auth_session(pub_a) and
            node_a.router.has_direct_session(pub_b) and
            node_b.router.has_direct_session(pub_a);
        if (ready) return;
    }
    assert(steps == 2000);
    return error.SmokeHandshakeTimeout;
}

fn pump_smoke_until_pong(node_a: *NodeShell, node_b: *NodeShell, io: std.Io) !void {
    assert(node_a.router.actions_cap > 0);
    var steps: u32 = 0;
    while (steps < 2000) : (steps += 1) {
        try step_smoke_pair(node_a, node_b, io);
        if (node_a.router.pongs_received >= 1 and node_b.router.pings_received >= 1) return;
    }
    assert(steps == 2000);
    return error.SmokePongTimeout;
}

fn pump_smoke_until_apps(node_a: *NodeShell, node_b: *NodeShell, io: std.Io) !void {
    assert(node_b.router.actions_cap > 0);
    var steps: u32 = 0;
    while (steps < 2000) : (steps += 1) {
        try step_smoke_pair(node_a, node_b, io);
        if (node_b.capture.auth_seen and node_b.capture.direct_seen and node_b.capture.tcp_seen) {
            return;
        }
    }
    assert(steps == 2000);
    return error.SmokeAppDeliveryTimeout;
}

fn step_smoke_pair(node_a: *NodeShell, node_b: *NodeShell, io: std.Io) !void {
    node_a.sync_clock(io);
    node_b.sync_clock(io);
    const da = try node_a.drain_router_actions();
    const db = try node_b.drain_router_actions();
    const ea = try node_a.poll_once(0);
    const eb = try node_b.poll_once(0);
    _ = try node_a.drain_router_actions();
    _ = try node_b.drain_router_actions();
    if (da + db + ea + eb == 0) {
        sleep_ms(1);
    }
    assert(node_a.clock.monotonic_ns > 0);
    assert(node_b.clock.monotonic_ns > 0);
}

fn verify_smoke_captures(
    cap: *const AppCapture,
    expected_sender: *const crypto.PublicKey,
    v0_expected: []const u8,
    direct_expected: []const u8,
    tcp_expected: []const u8,
) void {
    assert(cap.auth_seen);
    assert(cap.direct_seen);
    assert(cap.tcp_seen);
    assert(cap.auth_sender.eql(expected_sender));
    assert(cap.direct_sender.eql(expected_sender));
    assert(cap.tcp_sender.eql(expected_sender));
    assert(std.mem.eql(u8, v0_expected, cap.auth_buf[0..cap.auth_len]));
    assert(std.mem.eql(u8, direct_expected, cap.direct_buf[0..cap.direct_len]));
    assert(std.mem.eql(u8, tcp_expected, cap.tcp_buf[0..cap.tcp_len]));
}

fn run_mainnet(gpa: std.mem.Allocator, io: std.Io, opts: CliOptions) !void {
    assert(opts.duration_sec > 0);
    const backing = try gpa.alloc(u8, mainnet_backing_bytes);
    defer gpa.free(backing);
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(backing);
    const sa = static_alloc.allocator();

    const node = try sa.create(NodeShell);
    try node.init_runtime(sa, io, .{ 0, 0, 0, 0 }, 50_000_000);
    defer node.deinit();

    const public_ep = try discover_stun_endpoint(node, io, opts.public_ip);
    std.debug.print(
        "node: local=0.0.0.0:{d} public={d}.{d}.{d}.{d}:{d}\n",
        .{
            node.runtime.auth_udp_endpoint.port,
            public_ep.ip[0],
            public_ep.ip[1],
            public_ep.ip[2],
            public_ep.ip[3],
            public_ep.port,
        },
    );

    const self_rec = try peer_discovery.NameRecord.init(.{
        .ip = public_ep.ip,
        .tcp_port = node.runtime.tcp_endpoint.?.port,
        .udp_port = public_ep.port,
        .authenticated_udp_port = public_ep.port,
        .direct_udp_port = node.runtime.direct_udp_endpoint.?.port,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = 1,
        .revision = 0,
    });
    try node.init_router(sa, self_rec, false);
    static_alloc.seal();
    assert(static_alloc.is_sealed());

    try connect_mainnet_bootnodes(node, io, opts);
}

fn connect_mainnet_bootnodes(node: *NodeShell, io: std.Io, opts: CliOptions) !void {
    assert(opts.duration_sec > 0);
    const start_ns = current_monotonic_ns(io);
    const deadline_ns = start_ns +| (@as(u64, opts.duration_sec) * 1_000_000_000);

    for (mainnet_bootnodes) |bn| {
        const bn_pub = try decode_pubkey_hex(bn.pubkey_hex);
        const bn_ep = dataplane.Ipv4Endpoint{ .ip = bn.ip, .port = bn.auth_port };
        std.debug.print(
            "node: dialing {s} ({d}.{d}.{d}.{d}:{d})...\n",
            .{ bn.name, bn.ip[0], bn.ip[1], bn.ip[2], bn.ip[3], bn.auth_port },
        );
        if (try run_bootnode_session(node, io, &bn_pub, bn_ep, bn.name, deadline_ns, opts)) {
            const count = node.router.discovered_peers_slice().len;
            assert(count > 0);
            std.debug.print("node: mainnet OK ({d} verified live peer records)\n", .{count});
            return;
        }
        if (current_monotonic_ns(io) >= deadline_ns) break;
    }

    if (opts.exit_after_discovery) return error.NoMainnetPeersDiscovered;
    const discovered = node.router.discovered_peers_slice().len;
    std.debug.print("node: mainnet session finished ({d} verified peers)\n", .{discovered});
}

fn run_bootnode_session(
    node: *NodeShell,
    io: std.Io,
    bn_pub: *const crypto.PublicKey,
    bn_ep: dataplane.Ipv4Endpoint,
    bn_name: []const u8,
    deadline_ns: u64,
    opts: CliOptions,
) !bool {
    assert(bn_ep.port > 0);
    node.sync_clock(io);
    try node.router.dial_auth_peer(bn_pub, bn_ep);
    _ = try node.drain_router_actions();

    const dial_start_ns = current_monotonic_ns(io);
    const start_pings = node.router.pings_received;
    var ping_sent = false;
    var lookup_sent = false;
    var printed_peers = false;
    var iterations: u32 = 0;

    while (iterations < 4000) : (iterations += 1) {
        node.sync_clock(io);
        _ = try node.poll_once(1);
        _ = try node.drain_router_actions();

        if (!ping_sent and node.router.has_auth_session(bn_pub)) {
            std.debug.print("node: WireAuth IKpsk2 COMPLETE with {s}\n", .{bn_name});
            try node.router.send_ping(bn_pub, bn_ep, 1337);
            _ = try node.drain_router_actions();
            ping_sent = true;
        }
        if (ping_sent and !lookup_sent and node.router.pings_received > start_pings) {
            try node.router.send_peer_lookup(bn_pub, bn_ep, 43, bn_pub, true);
            _ = try node.drain_router_actions();
            lookup_sent = true;
        }
        if (!printed_peers and node.router.discovered_peers_slice().len > 0) {
            print_and_verify_discovered_peers(node.router.discovered_peers_slice());
            printed_peers = true;
            if (opts.exit_after_discovery) return true;
        }
        const now_ns = current_monotonic_ns(io);
        if (!ping_sent and now_ns -| dial_start_ns >= 4_000_000_000) return false;
        if (now_ns >= deadline_ns) return printed_peers;
    }
    assert(iterations <= 4000);
    return printed_peers;
}

fn print_and_verify_discovered_peers(peers: []const router_mod.DiscoveredPeer) void {
    assert(peers.len > 0);
    std.debug.print("node: discovered {d} live Monad Mainnet peers:\n", .{peers.len});
    var idx: u32 = 0;
    while (idx < peers.len) : (idx += 1) {
        const peer = &peers[idx];
        peer.record.verify(&peer.pub_key) catch unreachable;
        const rec = &peer.record.name_record;
        std.debug.print(
            "  peer[{d}]: {d}.{d}.{d}.{d} tcp={d} auth_udp={d} seq={d} (sig-ok)\n",
            .{
                idx,
                rec.ip[0],
                rec.ip[1],
                rec.ip[2],
                rec.ip[3],
                rec.tcp_port(),
                rec.authenticated_udp_port(),
                rec.seq,
            },
        );
    }
    assert(idx == peers.len);
}

fn discover_stun_endpoint(
    node: *NodeShell,
    io: std.Io,
    public_ip_override: ?[4]u8,
) !dataplane.Ipv4Endpoint {
    assert(node.runtime.auth_udp_endpoint.port > 0);
    for (stun_servers) |srv| {
        if (query_stun_via_uring(node, io, srv.ep)) |ep| {
            assert(ep.port > 0);
            return ep;
        }
    }
    if (public_ip_override) |ip| {
        assert(ip[0] > 0);
        return .{ .ip = ip, .port = node.runtime.auth_udp_endpoint.port };
    }
    return error.StunDiscoveryFailed;
}

fn query_stun_via_uring(
    node: *NodeShell,
    io: std.Io,
    server: dataplane.Ipv4Endpoint,
) ?dataplane.Ipv4Endpoint {
    assert(server.port > 0);
    var req: [20]u8 = undefined;
    std.mem.writeInt(u16, req[0..2], stun_binding_request_type, .big);
    std.mem.writeInt(u16, req[2..4], 0, .big);
    std.mem.writeInt(u32, req[4..8], stun_magic_cookie, .big);
    fill_os_random(req[8..20]) catch return null;

    node.runtime.submit_udp_send(.auth_udp, server, &req) catch return null;
    const start_ns = current_monotonic_ns(io);
    var polls: u32 = 0;
    while (polls < 60) : (polls += 1) {
        const count = node.runtime.poll(1, null, node.clock.monotonic_ns, &node.events) catch {
            return null;
        };
        var found: ?dataplane.Ipv4Endpoint = null;
        var idx: u32 = 0;
        while (idx < count) : (idx += 1) {
            switch (node.events[idx]) {
                .udp_recv => |ev| {
                    const is_expected = found == null and
                        ev.channel == .auth_udp and
                        endpoint_eql(ev.from, server);
                    if (is_expected) {
                        found = parse_stun_xor_mapped(ev.data, req[8..20]);
                    }
                    node.runtime.rearm_udp_recv(ev.slot_idx) catch {};
                },
                .tcp_accepted => |ev| node.runtime.close_tcp_conn_gen(ev.conn_idx, ev.generation),
                else => {},
            }
        }
        if (found) |ep| return ep;
        if (current_monotonic_ns(io) -| start_ns >= 2_000_000_000) break;
    }
    assert(polls <= 60);
    return null;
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

fn reset_shell_state(target: *NodeShell) void {
    assert(@intFromPtr(target) != 0);
    var idx: u16 = 0;
    while (idx < tcp_peers_cap) : (idx += 1) {
        target.tcp_peers[idx] = .{
            .state = .free,
            .peer = dataplane.Ipv4Endpoint.loopback(0),
            .conn_idx = 0,
            .generation = 0,
        };
    }
    idx = 0;
    while (idx < pending_tcp_cap) : (idx += 1) {
        target.pending_tcp[idx].active = false;
        target.pending_tcp[idx].enqueue_seq = 0;
    }
    target.pending_tcp_seq = 0;
    target.backpressure_drops = 0;
    target.capture.auth_seen = false;
    target.capture.auth_len = 0;
    target.capture.direct_seen = false;
    target.capture.direct_len = 0;
    target.capture.tcp_seen = false;
    target.capture.tcp_len = 0;
    assert(idx == pending_tcp_cap);
}

fn fill_smoke_pattern(buf: []u8) void {
    assert(buf.len == smoke_direct_payload_bytes);
    var idx: u32 = 0;
    const len: u32 = @intCast(buf.len);
    while (idx < len) : (idx += 1) {
        buf[idx] = @truncate((idx * 31) ^ 0xA5);
    }
    assert(idx == len);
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

fn sleep_ms(ms: u32) void {
    assert(ms > 0);
    assert(ms <= 1000);
    const ts = std.os.linux.timespec{
        .sec = 0,
        .nsec = @as(isize, @intCast(ms)) * 1_000_000,
    };
    _ = std.os.linux.nanosleep(&ts, null);
}

fn endpoint_eql(a: dataplane.Ipv4Endpoint, b: dataplane.Ipv4Endpoint) bool {
    assert(a.ip.len == 4);
    assert(b.ip.len == 4);
    return a.port == b.port and std.mem.eql(u8, &a.ip, &b.ip);
}

fn decode_pubkey_hex(hex: *const [66]u8) !crypto.PublicKey {
    var raw: [33]u8 = undefined;
    var idx: u32 = 0;
    while (idx < 33) : (idx += 1) {
        const hi = try hex_nibble(hex[idx * 2]);
        const lo = try hex_nibble(hex[idx * 2 + 1]);
        raw[idx] = (hi << 4) | lo;
    }
    const pk = try crypto.PublicKey.from_compressed(&raw);
    assert(pk.compressed[0] == 0x02 or pk.compressed[0] == 0x03);
    assert(idx == 33);
    return pk;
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
