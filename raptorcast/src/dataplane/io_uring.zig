const std = @import("std");
const builtin = @import("builtin");
const stdx = @import("stdx");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;
const StaticAllocator = stdx.StaticAllocator;

const linux = std.os.linux;
const posix = std.posix;
const tcp_framing = @import("tcp_framing.zig");
const addrlist_mod = @import("addrlist.zig");
const socket_mod = @import("socket.zig");

const StreamFramer = tcp_framing.StreamFramer;
const Addrlist = addrlist_mod.Addrlist;
const Ipv4Endpoint = socket_mod.Ipv4Endpoint;

const cqe_batch_max: u32 = 128;
const tcp_listen_backlog: u32 = 128;
const tcp_rx_chunk_bytes_max: u32 = 16 * 1024;
const submit_eintr_retries_max: u32 = 16;
const invalid_fd: i32 = -1;

comptime {
    comptime_assert(builtin.os.tag == .linux);
    comptime_assert(@sizeOf(UserData) == 8);
    comptime_assert(@bitSizeOf(UserData) == 64);
    comptime_assert(@sizeOf(linux.sockaddr.in) == 16);
    comptime_assert(@intFromEnum(UdpChannel.auth_udp) == 0);
    comptime_assert(@intFromEnum(UdpChannel.direct_udp) == 1);
    comptime_assert(cqe_batch_max > 0);
    comptime_assert(submit_eintr_retries_max > 0);
    comptime_assert(tcp_rx_chunk_bytes_max >= tcp_framing.header_bytes);
}

pub const UdpChannel = enum(u8) {
    auth_udp = 0,
    direct_udp = 1,
};

pub const IoUringConfig = struct {
    ring_entries: u16,
    udp_recv_slots: u16,
    udp_send_slots: u16,
    udp_packet_bytes_max: u16,
    tcp_conns_max: u16,
    tcp_frame_bytes_max: u32,
    tcp_idle_timeout_ns: u64,
    tcp_max_conns_per_ip: u16,
    tick_interval_ns: u64,
    bind_auth_udp: Ipv4Endpoint,
    bind_direct_udp: ?Ipv4Endpoint,
    bind_tcp: ?Ipv4Endpoint,
};

pub const CompletionEvent = union(enum) {
    udp_recv: struct {
        channel: UdpChannel,
        from: Ipv4Endpoint,
        data: []const u8,
        slot_idx: u16,
    },
    udp_send_done: struct {
        channel: UdpChannel,
        result: i32,
    },
    tcp_accepted: struct {
        conn_idx: u16,
        generation: u32,
        peer: Ipv4Endpoint,
    },
    tcp_connected: struct {
        conn_idx: u16,
        generation: u32,
        peer: Ipv4Endpoint,
    },
    tcp_frame: struct {
        conn_idx: u16,
        generation: u32,
        peer: Ipv4Endpoint,
        payload: []const u8,
    },
    tcp_closed: struct {
        conn_idx: u16,
        generation: u32,
        peer: Ipv4Endpoint,
    },
    timer_tick: void,
};

pub const Error = error{
    InvalidConfig,
    OutOfMemory,
    SocketCreateFailed,
    SocketOptionFailed,
    BindFailed,
    ListenFailed,
    GetsocknameFailed,
    RingSetupFailed,
    RingSubmitFailed,
    ChannelNotConfigured,
    PayloadTooLarge,
    SendQueueFull,
    SlotAlreadyArmed,
    ConnectionTableFull,
    ConnectionNotConnected,
    TxBufferFull,
    InvalidEndpoint,
};

const OpTag = enum(u8) {
    udp_recv = 1,
    udp_send = 2,
    tcp_accept = 3,
    tcp_connect = 4,
    tcp_recv = 5,
    tcp_send = 6,
    timer_tick = 7,
    tcp_cancel = 8,
};

const UserData = packed struct(u64) {
    tag: OpTag,
    channel: u8,
    slot_idx: u16,
    generation: u32,

    fn encode(self: UserData) u64 {
        const raw: u64 = @bitCast(self);
        assert(@as(UserData, @bitCast(raw)).tag == self.tag);
        assert(@as(UserData, @bitCast(raw)).slot_idx == self.slot_idx);
        return raw;
    }

    fn decode(raw: u64) UserData {
        const ud: UserData = @bitCast(raw);
        assert(@as(u64, @bitCast(ud)) == raw);
        assert(@intFromEnum(ud.tag) >= 1);
        assert(@intFromEnum(ud.tag) <= @intFromEnum(OpTag.tcp_cancel));
        return ud;
    }
};

const RxSlotState = enum(u8) {
    idle,
    in_flight,
    delivered,
};

const UdpRxSlot = struct {
    channel: UdpChannel,
    state: RxSlotState,
    addr: linux.sockaddr.in,
    iov: posix.iovec,
    msg: linux.msghdr,
    buf: []u8,
};

const UdpTxSlot = struct {
    channel: UdpChannel,
    in_use: bool,
    addr: linux.sockaddr.in,
    iov: posix.iovec_const,
    msg: linux.msghdr_const,
    buf: []u8,
};

const TcpConnState = enum(u8) {
    free,
    connecting,
    connected,
    closing,
};

const TcpConn = struct {
    fd: i32,
    peer: Ipv4Endpoint,
    state: TcpConnState,
    generation: u32,
    in_flight_ops: u8,
    last_activity_ns: u64,
    has_activity_ts: bool,
    frame_borrowed_poll_seq: u64,
    freed_poll_seq: u64,
    connect_addr: linux.sockaddr.in,
    framer: StreamFramer,
    rx_chunk: []u8,
    rx_len: u32,
    rx_offset: u32,
    rx_in_flight: bool,
    tx_buf: []u8,
    tx_len: u32,
    tx_sent: u32,
    tx_in_flight: bool,

    fn has_borrowed_frame_in_poll(self: *const TcpConn, poll_seq: u64) bool {
        assert(poll_seq > 0);
        assert(self.state == .connected);
        return self.frame_borrowed_poll_seq == poll_seq;
    }
};

const OsResources = struct {
    ring: linux.IoUring,
    auth_udp_fd: i32,
    direct_udp_fd: ?i32,
    tcp_listen_fd: ?i32,
    auth_udp_endpoint: Ipv4Endpoint,
    direct_udp_endpoint: ?Ipv4Endpoint,
    tcp_endpoint: ?Ipv4Endpoint,
};

/// Static-memory Linux `io_uring` UDP and framed-TCP dataplane runtime.
/// Must be initialized in-place via `init` for kernel pointer stability across SQEs.
pub const IoUringRuntime = struct {
    ring: linux.IoUring,
    auth_udp_fd: i32,
    direct_udp_fd: ?i32,
    tcp_listen_fd: ?i32,
    auth_udp_endpoint: Ipv4Endpoint,
    direct_udp_endpoint: ?Ipv4Endpoint,
    tcp_endpoint: ?Ipv4Endpoint,
    udp_rx_slots: []UdpRxSlot,
    udp_tx_slots: []UdpTxSlot,
    udp_tx_cursor: u16,
    udp_packet_bytes_max: u16,
    tcp_conns: []TcpConn,
    tcp_frame_bytes_max: u32,
    tcp_idle_timeout_ns: u64,
    tcp_max_conns_per_ip: u16,
    accept_addr: linux.sockaddr.in,
    accept_addr_len: posix.socklen_t,
    accept_rearm_pending: bool,
    accept_emfile_backoff: bool,
    tick_ts: linux.kernel_timespec,
    tick_enabled: bool,
    timer_rearm_pending: bool,
    last_poll_ns: u64,
    has_poll_ns: bool,
    poll_seq: u64,

    pub fn init(
        target: *IoUringRuntime,
        gpa: std.mem.Allocator,
        config: IoUringConfig,
    ) Error!void {
        assert(@intFromPtr(target) != 0);
        try validate_config(&config);

        const udp_rx_slots = try alloc_udp_rx_slots(gpa, &config);
        const udp_tx_slots = try alloc_udp_tx_slots(gpa, &config);
        const tcp_conns = try alloc_tcp_conns(gpa, &config);
        const res = try open_os_resources(&config);

        target.* = .{
            .ring = res.ring,
            .auth_udp_fd = res.auth_udp_fd,
            .direct_udp_fd = res.direct_udp_fd,
            .tcp_listen_fd = res.tcp_listen_fd,
            .auth_udp_endpoint = res.auth_udp_endpoint,
            .direct_udp_endpoint = res.direct_udp_endpoint,
            .tcp_endpoint = res.tcp_endpoint,
            .udp_rx_slots = udp_rx_slots,
            .udp_tx_slots = udp_tx_slots,
            .udp_tx_cursor = 0,
            .udp_packet_bytes_max = config.udp_packet_bytes_max,
            .tcp_conns = tcp_conns,
            .tcp_frame_bytes_max = config.tcp_frame_bytes_max,
            .tcp_idle_timeout_ns = config.tcp_idle_timeout_ns,
            .tcp_max_conns_per_ip = config.tcp_max_conns_per_ip,
            .accept_addr = std.mem.zeroes(linux.sockaddr.in),
            .accept_addr_len = @sizeOf(linux.sockaddr.in),
            .accept_rearm_pending = false,
            .accept_emfile_backoff = false,
            .tick_ts = ns_to_timespec(config.tick_interval_ns),
            .tick_enabled = config.tick_interval_ns > 0,
            .timer_rearm_pending = false,
            .last_poll_ns = 0,
            .has_poll_ns = false,
            .poll_seq = 0,
        };

        target.arm_initial_sqes() catch |err| {
            target.deinit();
            return err;
        };

        assert(target.auth_udp_fd >= 0);
        assert(target.ring.fd >= 0);
    }

    pub fn deinit(self: *IoUringRuntime) void {
        assert(@intFromPtr(self) != 0);

        for (self.tcp_conns) |*conn| {
            if (conn.state != .free) {
                assert(conn.fd >= 0);
                _ = linux.close(conn.fd);
                conn.fd = invalid_fd;
            } else {
                assert(conn.fd == invalid_fd);
            }
            conn.state = .free;
            conn.in_flight_ops = 0;
            conn.rx_in_flight = false;
            conn.tx_in_flight = false;
        }
        if (self.tcp_listen_fd) |fd| {
            _ = linux.close(fd);
            self.tcp_listen_fd = null;
        }
        if (self.direct_udp_fd) |fd| {
            _ = linux.close(fd);
            self.direct_udp_fd = null;
        }
        if (self.auth_udp_fd >= 0) {
            _ = linux.close(self.auth_udp_fd);
            self.auth_udp_fd = invalid_fd;
        }
        if (self.ring.fd >= 0) {
            self.ring.deinit();
        }

        assert(self.auth_udp_fd == invalid_fd);
        assert(self.ring.fd == invalid_fd);
    }

    pub fn submit_udp_send(
        self: *IoUringRuntime,
        channel: UdpChannel,
        to: Ipv4Endpoint,
        payload: []const u8,
    ) Error!void {
        assert(self.ring.fd >= 0);
        if (to.port == 0) return error.InvalidEndpoint;
        if (payload.len > self.udp_packet_bytes_max) return error.PayloadTooLarge;

        const fd = self.channel_fd(channel) orelse return error.ChannelNotConfigured;
        const slot_idx = self.find_free_udp_tx_slot() orelse return error.SendQueueFull;
        const slot = &self.udp_tx_slots[slot_idx];
        assert(!slot.in_use);

        if (payload.len > 0) {
            @memcpy(slot.buf[0..payload.len], payload);
        }
        slot.channel = channel;
        slot.addr = endpoint_to_sockaddr(to);
        slot.iov = .{
            .base = slot.buf.ptr,
            .len = payload.len,
        };
        slot.msg = .{
            .name = @ptrCast(&slot.addr),
            .namelen = @sizeOf(linux.sockaddr.in),
            .iov = @ptrCast(&slot.iov),
            .iovlen = 1,
            .control = null,
            .controllen = 0,
            .flags = 0,
        };

        try self.ensure_sqe_space();
        const ud = (UserData{
            .tag = .udp_send,
            .channel = @intFromEnum(channel),
            .slot_idx = slot_idx,
            .generation = 0,
        }).encode();
        _ = self.ring.sendmsg(ud, fd, &slot.msg, 0) catch return error.RingSubmitFailed;
        slot.in_use = true;
        assert(slot.in_use);
    }

    pub fn rearm_udp_recv(self: *IoUringRuntime, slot_idx: u16) Error!void {
        assert(self.ring.fd >= 0);
        assert(slot_idx < self.udp_rx_slots.len);

        const slot = &self.udp_rx_slots[slot_idx];
        if (slot.state == .in_flight) return error.SlotAlreadyArmed;

        try self.arm_udp_rx_slot(slot_idx);
        assert(slot.state == .in_flight);
    }

    pub fn connect_tcp(self: *IoUringRuntime, peer: Ipv4Endpoint) Error!u16 {
        assert(self.ring.fd >= 0);
        if (peer.port == 0) return error.InvalidEndpoint;

        const conn_idx = self.find_free_tcp_conn(true) orelse return error.ConnectionTableFull;
        try self.ensure_sqe_space();
        const fd = try create_tcp_socket();
        errdefer _ = linux.close(fd);

        const conn = &self.tcp_conns[conn_idx];
        assert(conn.state == .free);
        init_active_tcp_conn(
            conn,
            fd,
            peer,
            .connecting,
            self.last_poll_ns,
            self.has_poll_ns,
        );
        conn.connect_addr = endpoint_to_sockaddr(peer);

        const ud = (UserData{
            .tag = .tcp_connect,
            .channel = 0,
            .slot_idx = conn_idx,
            .generation = conn.generation,
        }).encode();
        _ = self.ring.connect(
            ud,
            fd,
            @ptrCast(&conn.connect_addr),
            @sizeOf(linux.sockaddr.in),
        ) catch {
            conn.fd = invalid_fd;
            conn.state = .free;
            conn.in_flight_ops = 0;
            return error.RingSubmitFailed;
        };
        conn.in_flight_ops = 1;

        assert(conn.state == .connecting);
        assert(conn.in_flight_ops == 1);
        return conn_idx;
    }

    pub fn send_tcp_frame(
        self: *IoUringRuntime,
        conn_idx: u16,
        payload: []const u8,
    ) Error!void {
        assert(self.ring.fd >= 0);
        assert(conn_idx < self.tcp_conns.len);

        const conn = &self.tcp_conns[conn_idx];
        if (conn.state != .connected) return error.ConnectionNotConnected;
        if (payload.len > self.tcp_frame_bytes_max) return error.PayloadTooLarge;

        const frame_bytes: u32 = tcp_framing.header_bytes + @as(u32, @intCast(payload.len));
        const tx_cap: u32 = @intCast(conn.tx_buf.len);
        if (conn.tx_len > tx_cap or frame_bytes > tx_cap - conn.tx_len) {
            return error.TxBufferFull;
        }

        const encoded = tcp_framing.encode_frame(
            payload,
            conn.tx_buf[conn.tx_len..],
        ) catch return error.TxBufferFull;
        assert(encoded.len == frame_bytes);
        conn.tx_len += frame_bytes;
        errdefer conn.tx_len -= frame_bytes;

        if (self.has_poll_ns) {
            conn.last_activity_ns = self.last_poll_ns;
            conn.has_activity_ts = true;
        }
        if (!conn.tx_in_flight) {
            try self.arm_tcp_send(conn_idx);
        }
        assert(conn.tx_in_flight);
    }

    pub fn tcp_conn_generation(self: *const IoUringRuntime, conn_idx: u16) u32 {
        assert(@intFromPtr(self) != 0);
        assert(conn_idx < self.tcp_conns.len);
        return self.tcp_conns[conn_idx].generation;
    }

    pub fn send_tcp_frame_gen(
        self: *IoUringRuntime,
        conn_idx: u16,
        generation: u32,
        payload: []const u8,
    ) Error!void {
        assert(self.ring.fd >= 0);
        assert(conn_idx < self.tcp_conns.len);
        if (self.tcp_conns[conn_idx].generation != generation) {
            return error.ConnectionNotConnected;
        }
        return self.send_tcp_frame(conn_idx, payload);
    }

    pub fn close_tcp_conn_gen(
        self: *IoUringRuntime,
        conn_idx: u16,
        generation: u32,
    ) void {
        assert(@intFromPtr(self) != 0);
        assert(conn_idx < self.tcp_conns.len);
        if (self.tcp_conns[conn_idx].generation != generation) return;
        self.close_tcp_conn(conn_idx);
    }

    pub fn close_tcp_conn(self: *IoUringRuntime, conn_idx: u16) void {
        assert(@intFromPtr(self) != 0);
        assert(conn_idx < self.tcp_conns.len);

        const conn = &self.tcp_conns[conn_idx];
        if (conn.state == .free or conn.state == .closing) return;

        self.flush_sq_if_pending() catch {};
        if (conn.fd >= 0) {
            _ = linux.shutdown(conn.fd, linux.SHUT.RDWR);
        }

        if (conn.in_flight_ops == 0) {
            self.finalize_free_tcp_conn(conn_idx);
            assert(conn.state == .free);
            return;
        }

        const prev_state = conn.state;
        conn.state = .closing;
        conn.rx_len = 0;
        conn.rx_offset = 0;
        conn.tx_len = 0;
        conn.tx_sent = 0;
        conn.framer.reset();

        self.cancel_in_flight_tcp_ops(conn_idx, prev_state);
        self.flush_sq_if_pending() catch {};

        assert(conn.state == .closing);
        assert(conn.in_flight_ops > 0);
    }

    pub fn poll(
        self: *IoUringRuntime,
        wait_nr: u32,
        addrlist: ?*const Addrlist,
        now_ns: u64,
        out_events: []CompletionEvent,
    ) Error!u32 {
        assert(self.ring.fd >= 0);
        self.poll_seq +%= 1;
        if (self.poll_seq == 0) self.poll_seq = 1;
        self.last_poll_ns = now_ns;
        self.has_poll_ns = true;

        self.rearm_pending_sqes();

        var emitted: u32 = 0;
        if (out_events.len == 0) {
            try self.flush_sq_if_pending();
            return 0;
        }

        self.sweep_tcp_conns(addrlist, now_ns, out_events, &emitted);
        if (emitted < out_events.len) {
            self.drain_buffered_tcp(now_ns, out_events, &emitted);
        }
        if (emitted >= out_events.len) {
            try self.flush_sq_if_pending();
            assert(emitted == out_events.len);
            return emitted;
        }

        const remaining_cap: u32 = @intCast(out_events.len - emitted);
        const batch_cap: u32 = @min(remaining_cap, cqe_batch_max);
        if (emitted == 0 and self.ring.cq_ready() == 0 and wait_nr > 0) {
            try self.submit_and_wait_checked(@min(wait_nr, batch_cap));
        } else {
            try self.flush_sq_if_pending();
        }

        var cqes: [cqe_batch_max]linux.io_uring_cqe = undefined;
        const cqe_count = self.ring.copy_cqes(cqes[0..batch_cap], 0) catch |err| {
            if (err == error.SignalInterrupt) return emitted;
            return error.RingSubmitFailed;
        };

        var idx: u32 = 0;
        while (idx < cqe_count) : (idx += 1) {
            self.handle_cqe(cqes[idx], addrlist, now_ns, out_events, &emitted);
            assert(emitted <= out_events.len);
        }

        try self.flush_sq_if_pending();
        assert(emitted <= out_events.len);
        return emitted;
    }

    fn arm_initial_sqes(self: *IoUringRuntime) Error!void {
        assert(self.ring.fd >= 0);
        assert(self.udp_rx_slots.len > 0);

        var idx: u16 = 0;
        while (idx < self.udp_rx_slots.len) : (idx += 1) {
            try self.arm_udp_rx_slot(idx);
        }
        if (self.tcp_listen_fd != null) {
            try self.arm_tcp_accept();
        }
        if (self.tick_enabled) {
            try self.arm_timer_tick();
        }
        try self.flush_sq_if_pending();
    }

    fn arm_udp_rx_slot(self: *IoUringRuntime, slot_idx: u16) Error!void {
        assert(slot_idx < self.udp_rx_slots.len);
        const slot = &self.udp_rx_slots[slot_idx];
        assert(slot.state != .in_flight);

        const fd = self.channel_fd(slot.channel) orelse return error.ChannelNotConfigured;
        slot.addr = std.mem.zeroes(linux.sockaddr.in);
        slot.iov = .{
            .base = slot.buf.ptr,
            .len = slot.buf.len,
        };
        slot.msg = .{
            .name = @ptrCast(&slot.addr),
            .namelen = @sizeOf(linux.sockaddr.in),
            .iov = @ptrCast(&slot.iov),
            .iovlen = 1,
            .control = null,
            .controllen = 0,
            .flags = 0,
        };

        try self.ensure_sqe_space();
        const ud = (UserData{
            .tag = .udp_recv,
            .channel = @intFromEnum(slot.channel),
            .slot_idx = slot_idx,
            .generation = 0,
        }).encode();
        _ = self.ring.recvmsg(ud, fd, &slot.msg, 0) catch return error.RingSubmitFailed;
        slot.state = .in_flight;
    }

    fn arm_tcp_accept(self: *IoUringRuntime) Error!void {
        const listen_fd = self.tcp_listen_fd orelse return;
        assert(listen_fd >= 0);
        assert(self.ring.fd >= 0);

        self.accept_addr = std.mem.zeroes(linux.sockaddr.in);
        self.accept_addr_len = @sizeOf(linux.sockaddr.in);

        try self.ensure_sqe_space();
        const ud = (UserData{
            .tag = .tcp_accept,
            .channel = 0,
            .slot_idx = 0,
            .generation = 0,
        }).encode();
        const flags: u32 = linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
        _ = self.ring.accept(
            ud,
            listen_fd,
            @ptrCast(&self.accept_addr),
            &self.accept_addr_len,
            flags,
        ) catch return error.RingSubmitFailed;
    }

    fn arm_tcp_recv(self: *IoUringRuntime, conn_idx: u16) Error!void {
        assert(conn_idx < self.tcp_conns.len);
        const conn = &self.tcp_conns[conn_idx];
        assert(conn.state == .connected);
        assert(!conn.rx_in_flight);

        try self.ensure_sqe_space();
        const ud = (UserData{
            .tag = .tcp_recv,
            .channel = 0,
            .slot_idx = conn_idx,
            .generation = conn.generation,
        }).encode();
        _ = self.ring.recv(
            ud,
            conn.fd,
            .{ .buffer = conn.rx_chunk },
            0,
        ) catch return error.RingSubmitFailed;
        conn.rx_in_flight = true;
        conn.in_flight_ops += 1;
        assert(conn.in_flight_ops <= 2);
    }

    fn arm_tcp_send(self: *IoUringRuntime, conn_idx: u16) Error!void {
        assert(conn_idx < self.tcp_conns.len);
        const conn = &self.tcp_conns[conn_idx];
        assert(conn.state == .connected);
        assert(conn.tx_sent < conn.tx_len);
        assert(!conn.tx_in_flight);

        try self.ensure_sqe_space();
        const ud = (UserData{
            .tag = .tcp_send,
            .channel = 0,
            .slot_idx = conn_idx,
            .generation = conn.generation,
        }).encode();
        const pending = conn.tx_buf[conn.tx_sent..conn.tx_len];
        _ = self.ring.send(
            ud,
            conn.fd,
            pending,
            linux.MSG.NOSIGNAL,
        ) catch return error.RingSubmitFailed;
        conn.tx_in_flight = true;
        conn.in_flight_ops += 1;
        assert(conn.in_flight_ops <= 2);
    }

    fn arm_timer_tick(self: *IoUringRuntime) Error!void {
        assert(self.tick_enabled);
        assert(self.ring.fd >= 0);

        try self.ensure_sqe_space();
        const ud = (UserData{
            .tag = .timer_tick,
            .channel = 0,
            .slot_idx = 0,
            .generation = 0,
        }).encode();
        _ = self.ring.timeout(ud, &self.tick_ts, 0, 0) catch return error.RingSubmitFailed;
    }

    fn cancel_in_flight_tcp_ops(
        self: *IoUringRuntime,
        conn_idx: u16,
        prev_state: TcpConnState,
    ) void {
        assert(conn_idx < self.tcp_conns.len);
        const conn = &self.tcp_conns[conn_idx];
        assert(conn.state == .closing);

        if (prev_state == .connecting) {
            self.submit_tcp_cancel(.tcp_connect, conn_idx, conn.generation);
        }
        if (conn.rx_in_flight) {
            self.submit_tcp_cancel(.tcp_recv, conn_idx, conn.generation);
        }
        if (conn.tx_in_flight) {
            self.submit_tcp_cancel(.tcp_send, conn_idx, conn.generation);
        }
    }

    fn submit_tcp_cancel(
        self: *IoUringRuntime,
        target_tag: OpTag,
        conn_idx: u16,
        generation: u32,
    ) void {
        assert(self.ring.fd >= 0);
        assert(conn_idx < self.tcp_conns.len);

        self.ensure_sqe_space() catch return;
        const cancel_ud = (UserData{
            .tag = .tcp_cancel,
            .channel = 0,
            .slot_idx = conn_idx,
            .generation = generation,
        }).encode();
        const target_ud = (UserData{
            .tag = target_tag,
            .channel = 0,
            .slot_idx = conn_idx,
            .generation = generation,
        }).encode();
        _ = self.ring.cancel(cancel_ud, target_ud, 0) catch return;
    }

    fn maybe_finish_closing_tcp_conn(self: *IoUringRuntime, conn_idx: u16) void {
        assert(conn_idx < self.tcp_conns.len);
        const conn = &self.tcp_conns[conn_idx];
        assert(conn.state == .closing);
        if (conn.in_flight_ops == 0) {
            self.finalize_free_tcp_conn(conn_idx);
        }
    }

    fn finalize_free_tcp_conn(self: *IoUringRuntime, conn_idx: u16) void {
        assert(conn_idx < self.tcp_conns.len);
        const conn = &self.tcp_conns[conn_idx];
        assert(conn.in_flight_ops == 0);
        assert(!conn.rx_in_flight);
        assert(!conn.tx_in_flight);

        if (conn.fd >= 0) {
            _ = linux.close(conn.fd);
            conn.fd = invalid_fd;
        }
        conn.state = .free;
        conn.generation +%= 1;
        conn.last_activity_ns = 0;
        conn.has_activity_ts = false;
        conn.frame_borrowed_poll_seq = 0;
        conn.freed_poll_seq = self.poll_seq;
        conn.rx_len = 0;
        conn.rx_offset = 0;
        conn.tx_len = 0;
        conn.tx_sent = 0;
        conn.framer.reset();

        if (self.accept_rearm_pending) {
            self.accept_emfile_backoff = false;
            self.try_rearm_tcp_accept();
        }
        assert(conn.state == .free);
        assert(conn.fd == invalid_fd);
    }

    fn try_rearm_tcp_accept(self: *IoUringRuntime) void {
        assert(self.ring.fd >= 0);
        if (self.tcp_listen_fd == null) {
            self.accept_rearm_pending = false;
            self.accept_emfile_backoff = false;
            return;
        }
        self.arm_tcp_accept() catch {
            self.accept_rearm_pending = true;
            return;
        };
        self.accept_rearm_pending = false;
        assert(!self.accept_rearm_pending);
    }

    fn rearm_pending_sqes(self: *IoUringRuntime) void {
        assert(self.ring.fd >= 0);
        assert(self.udp_rx_slots.len > 0);

        if (self.accept_rearm_pending and !self.accept_emfile_backoff) {
            self.try_rearm_tcp_accept();
        }
        if (self.timer_rearm_pending and self.tick_enabled) {
            if (self.arm_timer_tick()) |_| {
                self.timer_rearm_pending = false;
            } else |_| {}
        }
        var idx: u16 = 0;
        while (idx < self.udp_rx_slots.len) : (idx += 1) {
            if (self.udp_rx_slots[idx].state == .idle) {
                self.arm_udp_rx_slot(idx) catch break;
            }
        }
    }

    fn sweep_tcp_conns(
        self: *IoUringRuntime,
        addrlist: ?*const Addrlist,
        now_ns: u64,
        out_events: []CompletionEvent,
        emitted: *u32,
    ) void {
        assert(emitted.* <= out_events.len);
        const count: u16 = @intCast(self.tcp_conns.len);
        var idx: u16 = 0;
        while (idx < count and emitted.* < out_events.len) : (idx += 1) {
            const conn = &self.tcp_conns[idx];
            if (conn.state != .connecting and conn.state != .connected) continue;

            if (!conn.has_activity_ts) {
                conn.last_activity_ns = now_ns;
                conn.has_activity_ts = true;
            }
            const is_banned = if (addrlist) |list|
                list.status(conn.peer.ip, now_ns) == .banned
            else
                false;
            const is_idle = self.tcp_idle_timeout_ns > 0 and
                now_ns >= conn.last_activity_ns and
                (now_ns - conn.last_activity_ns) >= self.tcp_idle_timeout_ns;

            if (is_banned or is_idle) {
                const peer = conn.peer;
                const gen = conn.generation;
                self.close_tcp_conn(idx);
                out_events[emitted.*] = .{
                    .tcp_closed = .{
                        .conn_idx = idx,
                        .generation = gen,
                        .peer = peer,
                    },
                };
                emitted.* += 1;
            }
        }
        assert(emitted.* <= out_events.len);
    }

    fn count_active_tcp_conns_for_ip(self: *const IoUringRuntime, ip: [4]u8) u16 {
        assert(self.tcp_conns.len <= std.math.maxInt(u16));
        var active: u16 = 0;
        for (self.tcp_conns) |*conn| {
            if (conn.state == .connecting or conn.state == .connected) {
                if (std.mem.eql(u8, &conn.peer.ip, &ip)) {
                    active += 1;
                }
            }
        }
        assert(active <= self.tcp_conns.len);
        return active;
    }

    fn submit_ring_eintr_retry(self: *IoUringRuntime) Error!void {
        assert(self.ring.fd >= 0);
        assert(submit_eintr_retries_max > 0);
        var attempt: u32 = 0;
        while (attempt < submit_eintr_retries_max) : (attempt += 1) {
            _ = self.ring.submit() catch |err| {
                if (err == error.SignalInterrupt) continue;
                return error.RingSubmitFailed;
            };
            return;
        }
        return error.RingSubmitFailed;
    }

    fn ensure_sqe_space(self: *IoUringRuntime) Error!void {
        assert(self.ring.fd >= 0);
        const sq_cap: u32 = @intCast(self.ring.sq.sqes.len);
        assert(sq_cap > 0);
        if (self.ring.sq_ready() >= sq_cap) {
            try self.submit_ring_eintr_retry();
        }
    }

    fn flush_sq_if_pending(self: *IoUringRuntime) Error!void {
        assert(self.ring.fd >= 0);
        assert(self.ring.sq.sqes.len > 0);
        if (self.ring.sq_ready() > 0) {
            try self.submit_ring_eintr_retry();
        }
    }

    fn submit_and_wait_checked(self: *IoUringRuntime, wait_nr: u32) Error!void {
        assert(self.ring.fd >= 0);
        assert(wait_nr > 0);
        _ = self.ring.submit_and_wait(wait_nr) catch |err| {
            if (err == error.SignalInterrupt) return;
            return error.RingSubmitFailed;
        };
    }

    fn drain_buffered_tcp(
        self: *IoUringRuntime,
        now_ns: u64,
        out_events: []CompletionEvent,
        emitted: *u32,
    ) void {
        assert(emitted.* <= out_events.len);
        var idx: u16 = 0;
        while (idx < self.tcp_conns.len and emitted.* < out_events.len) : (idx += 1) {
            const conn = &self.tcp_conns[idx];
            if (conn.state == .connected and conn.rx_offset < conn.rx_len) {
                self.advance_tcp_framer(idx, now_ns, out_events, emitted);
            }
        }
        assert(emitted.* <= out_events.len);
    }

    fn handle_cqe(
        self: *IoUringRuntime,
        cqe: linux.io_uring_cqe,
        addrlist: ?*const Addrlist,
        now_ns: u64,
        out_events: []CompletionEvent,
        emitted: *u32,
    ) void {
        assert(emitted.* < out_events.len);
        const ud = UserData.decode(cqe.user_data);

        switch (ud.tag) {
            .udp_recv => self.handle_udp_recv_cqe(
                ud,
                cqe,
                addrlist,
                now_ns,
                out_events,
                emitted,
            ),
            .udp_send => self.handle_udp_send_cqe(ud, cqe, out_events, emitted),
            .tcp_accept => self.handle_tcp_accept_cqe(
                cqe,
                addrlist,
                now_ns,
                out_events,
                emitted,
            ),
            .tcp_connect => self.handle_tcp_connect_cqe(ud, cqe, now_ns, out_events, emitted),
            .tcp_recv => self.handle_tcp_recv_cqe(ud, cqe, now_ns, out_events, emitted),
            .tcp_send => self.handle_tcp_send_cqe(ud, cqe, now_ns, out_events, emitted),
            .timer_tick => self.handle_timer_tick_cqe(cqe, out_events, emitted),
            .tcp_cancel => {},
        }
        assert(emitted.* <= out_events.len);
    }

    fn handle_udp_recv_cqe(
        self: *IoUringRuntime,
        ud: UserData,
        cqe: linux.io_uring_cqe,
        addrlist: ?*const Addrlist,
        now_ns: u64,
        out_events: []CompletionEvent,
        emitted: *u32,
    ) void {
        assert(ud.slot_idx < self.udp_rx_slots.len);
        const slot = &self.udp_rx_slots[ud.slot_idx];
        slot.state = .idle;

        if (cqe.res < 0) {
            const err = cqe.err();
            if (err != .CANCELED and err != .BADF) {
                self.arm_udp_rx_slot(ud.slot_idx) catch {};
            }
            return;
        }

        const from = sockaddr_to_endpoint(&slot.addr, slot.msg.namelen) orelse {
            self.arm_udp_rx_slot(ud.slot_idx) catch {};
            return;
        };

        if (addrlist) |list| {
            if (list.status(from.ip, now_ns) == .banned) {
                self.arm_udp_rx_slot(ud.slot_idx) catch {};
                return;
            }
        }

        const recv_len: u32 = @intCast(cqe.res);
        assert(recv_len <= slot.buf.len);
        slot.state = .delivered;
        out_events[emitted.*] = .{
            .udp_recv = .{
                .channel = slot.channel,
                .from = from,
                .data = slot.buf[0..recv_len],
                .slot_idx = ud.slot_idx,
            },
        };
        emitted.* += 1;
    }

    fn handle_udp_send_cqe(
        self: *IoUringRuntime,
        ud: UserData,
        cqe: linux.io_uring_cqe,
        out_events: []CompletionEvent,
        emitted: *u32,
    ) void {
        assert(ud.slot_idx < self.udp_tx_slots.len);
        assert(emitted.* < out_events.len);

        const slot = &self.udp_tx_slots[ud.slot_idx];
        const channel = slot.channel;
        slot.in_use = false;

        out_events[emitted.*] = .{
            .udp_send_done = .{
                .channel = channel,
                .result = cqe.res,
            },
        };
        emitted.* += 1;
    }

    fn handle_tcp_accept_cqe(
        self: *IoUringRuntime,
        cqe: linux.io_uring_cqe,
        addrlist: ?*const Addrlist,
        now_ns: u64,
        out_events: []CompletionEvent,
        emitted: *u32,
    ) void {
        assert(emitted.* < out_events.len);
        const saved_addr = self.accept_addr;
        const saved_len = self.accept_addr_len;

        if (cqe.res < 0) {
            const err = cqe.err();
            if (err == .MFILE or err == .NFILE or err == .NOBUFS or err == .NOMEM) {
                self.accept_rearm_pending = true;
                self.accept_emfile_backoff = true;
            } else if (err != .CANCELED and err != .BADF) {
                self.try_rearm_tcp_accept();
            }
            return;
        }
        self.try_rearm_tcp_accept();

        const client_fd: i32 = cqe.res;
        assert(client_fd >= 0);
        self.accept_inbound_tcp_fd(
            client_fd,
            &saved_addr,
            saved_len,
            addrlist,
            now_ns,
            out_events,
            emitted,
        ) catch {};
    }

    fn accept_inbound_tcp_fd(
        self: *IoUringRuntime,
        client_fd: i32,
        saved_addr: *const linux.sockaddr.in,
        saved_len: posix.socklen_t,
        addrlist: ?*const Addrlist,
        now_ns: u64,
        out_events: []CompletionEvent,
        emitted: *u32,
    ) Error!void {
        assert(client_fd >= 0);
        assert(emitted.* < out_events.len);
        errdefer _ = linux.close(client_fd);

        const peer = sockaddr_to_endpoint(saved_addr, saved_len) orelse {
            return error.InvalidEndpoint;
        };
        if (addrlist) |list| {
            if (list.status(peer.ip, now_ns) == .banned) {
                return error.ConnectionNotConnected;
            }
        }
        if (self.count_active_tcp_conns_for_ip(peer.ip) >= self.tcp_max_conns_per_ip) {
            return error.ConnectionTableFull;
        }
        const conn_idx = self.find_free_tcp_conn(false) orelse {
            return error.ConnectionTableFull;
        };
        set_sockopt_int(client_fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, 1) catch {};

        const conn = &self.tcp_conns[conn_idx];
        init_active_tcp_conn(conn, client_fd, peer, .connected, now_ns, true);
        errdefer {
            conn.fd = invalid_fd;
            conn.state = .free;
            conn.in_flight_ops = 0;
            conn.rx_in_flight = false;
            conn.tx_in_flight = false;
        }

        try self.arm_tcp_recv(conn_idx);
        out_events[emitted.*] = .{
            .tcp_accepted = .{
                .conn_idx = conn_idx,
                .generation = conn.generation,
                .peer = peer,
            },
        };
        emitted.* += 1;
    }

    fn handle_tcp_connect_cqe(
        self: *IoUringRuntime,
        ud: UserData,
        cqe: linux.io_uring_cqe,
        now_ns: u64,
        out_events: []CompletionEvent,
        emitted: *u32,
    ) void {
        assert(ud.slot_idx < self.tcp_conns.len);
        assert(emitted.* < out_events.len);

        const conn = &self.tcp_conns[ud.slot_idx];
        if (conn.generation != ud.generation or conn.state == .free) return;
        if (conn.state != .connecting and conn.state != .closing) return;

        assert(conn.in_flight_ops > 0);
        conn.in_flight_ops -= 1;
        if (conn.state == .closing) {
            self.maybe_finish_closing_tcp_conn(ud.slot_idx);
            return;
        }

        const peer = conn.peer;
        const gen = conn.generation;
        if (cqe.res < 0) {
            self.close_tcp_conn(ud.slot_idx);
            out_events[emitted.*] = .{
                .tcp_closed = .{
                    .conn_idx = ud.slot_idx,
                    .generation = gen,
                    .peer = peer,
                },
            };
            emitted.* += 1;
            return;
        }

        conn.state = .connected;
        conn.last_activity_ns = now_ns;
        conn.has_activity_ts = true;
        self.arm_tcp_recv(ud.slot_idx) catch {
            self.close_tcp_conn(ud.slot_idx);
            out_events[emitted.*] = .{
                .tcp_closed = .{
                    .conn_idx = ud.slot_idx,
                    .generation = gen,
                    .peer = peer,
                },
            };
            emitted.* += 1;
            return;
        };
        out_events[emitted.*] = .{
            .tcp_connected = .{
                .conn_idx = ud.slot_idx,
                .generation = gen,
                .peer = peer,
            },
        };
        emitted.* += 1;
    }

    fn handle_tcp_recv_cqe(
        self: *IoUringRuntime,
        ud: UserData,
        cqe: linux.io_uring_cqe,
        now_ns: u64,
        out_events: []CompletionEvent,
        emitted: *u32,
    ) void {
        assert(ud.slot_idx < self.tcp_conns.len);
        assert(emitted.* < out_events.len);

        const conn = &self.tcp_conns[ud.slot_idx];
        if (conn.generation != ud.generation or conn.state == .free) return;
        if (conn.state != .connected and conn.state != .closing) return;

        assert(conn.rx_in_flight);
        assert(conn.in_flight_ops > 0);
        conn.rx_in_flight = false;
        conn.in_flight_ops -= 1;
        if (conn.state == .closing) {
            self.maybe_finish_closing_tcp_conn(ud.slot_idx);
            return;
        }

        if (cqe.res <= 0) {
            const peer = conn.peer;
            const gen = conn.generation;
            self.close_tcp_conn(ud.slot_idx);
            out_events[emitted.*] = .{
                .tcp_closed = .{
                    .conn_idx = ud.slot_idx,
                    .generation = gen,
                    .peer = peer,
                },
            };
            emitted.* += 1;
            return;
        }

        const n: u32 = @intCast(cqe.res);
        assert(n <= conn.rx_chunk.len);
        conn.rx_len = n;
        conn.rx_offset = 0;

        if (!conn.has_borrowed_frame_in_poll(self.poll_seq)) {
            self.advance_tcp_framer(ud.slot_idx, now_ns, out_events, emitted);
        }
    }

    fn handle_tcp_send_cqe(
        self: *IoUringRuntime,
        ud: UserData,
        cqe: linux.io_uring_cqe,
        now_ns: u64,
        out_events: []CompletionEvent,
        emitted: *u32,
    ) void {
        assert(ud.slot_idx < self.tcp_conns.len);
        assert(emitted.* < out_events.len);

        const conn = &self.tcp_conns[ud.slot_idx];
        if (conn.generation != ud.generation or conn.state == .free) return;
        if (conn.state != .connected and conn.state != .closing) return;

        assert(conn.tx_in_flight);
        assert(conn.in_flight_ops > 0);
        conn.tx_in_flight = false;
        conn.in_flight_ops -= 1;
        if (conn.state == .closing) {
            self.maybe_finish_closing_tcp_conn(ud.slot_idx);
            return;
        }

        if (cqe.res <= 0) {
            const peer = conn.peer;
            const gen = conn.generation;
            self.close_tcp_conn(ud.slot_idx);
            out_events[emitted.*] = .{
                .tcp_closed = .{
                    .conn_idx = ud.slot_idx,
                    .generation = gen,
                    .peer = peer,
                },
            };
            emitted.* += 1;
            return;
        }

        conn.last_activity_ns = now_ns;
        conn.has_activity_ts = true;
        const sent: u32 = @intCast(cqe.res);
        assert(sent <= conn.tx_len - conn.tx_sent);
        conn.tx_sent += sent;

        if (conn.tx_sent == conn.tx_len) {
            conn.tx_sent = 0;
            conn.tx_len = 0;
        } else {
            self.arm_tcp_send(ud.slot_idx) catch {
                const peer = conn.peer;
                const gen = conn.generation;
                self.close_tcp_conn(ud.slot_idx);
                out_events[emitted.*] = .{
                    .tcp_closed = .{
                        .conn_idx = ud.slot_idx,
                        .generation = gen,
                        .peer = peer,
                    },
                };
                emitted.* += 1;
            };
        }
    }

    fn handle_timer_tick_cqe(
        self: *IoUringRuntime,
        cqe: linux.io_uring_cqe,
        out_events: []CompletionEvent,
        emitted: *u32,
    ) void {
        assert(emitted.* < out_events.len);
        assert(self.ring.fd >= 0);

        const err = cqe.err();
        if (err == .CANCELED) return;

        if (self.tick_enabled) {
            self.arm_timer_tick() catch {
                self.timer_rearm_pending = true;
            };
        }
        if (self.accept_rearm_pending) {
            self.accept_emfile_backoff = false;
            self.try_rearm_tcp_accept();
        }
        if (err == .TIME or cqe.res == 0) {
            out_events[emitted.*] = .timer_tick;
            emitted.* += 1;
        }
    }

    fn advance_tcp_framer(
        self: *IoUringRuntime,
        conn_idx: u16,
        now_ns: u64,
        out_events: []CompletionEvent,
        emitted: *u32,
    ) void {
        assert(conn_idx < self.tcp_conns.len);
        assert(emitted.* < out_events.len);

        const conn = &self.tcp_conns[conn_idx];
        assert(conn.state == .connected);
        assert(conn.rx_offset < conn.rx_len);

        const feed_res = conn.framer.feed(conn.rx_chunk[conn.rx_offset..conn.rx_len]) catch {
            const peer = conn.peer;
            const gen = conn.generation;
            self.close_tcp_conn(conn_idx);
            out_events[emitted.*] = .{
                .tcp_closed = .{
                    .conn_idx = conn_idx,
                    .generation = gen,
                    .peer = peer,
                },
            };
            emitted.* += 1;
            return;
        };

        conn.rx_offset += feed_res.consumed_bytes;
        assert(conn.rx_offset <= conn.rx_len);

        if (conn.rx_offset == conn.rx_len) {
            conn.rx_offset = 0;
            conn.rx_len = 0;
            if (!conn.rx_in_flight) {
                self.arm_tcp_recv(conn_idx) catch {
                    const peer = conn.peer;
                    const gen = conn.generation;
                    self.close_tcp_conn(conn_idx);
                    out_events[emitted.*] = .{
                        .tcp_closed = .{
                            .conn_idx = conn_idx,
                            .generation = gen,
                            .peer = peer,
                        },
                    };
                    emitted.* += 1;
                    return;
                };
            }
        }

        if (feed_res.frame) |payload| {
            conn.last_activity_ns = now_ns;
            conn.has_activity_ts = true;
            conn.frame_borrowed_poll_seq = self.poll_seq;
            out_events[emitted.*] = .{
                .tcp_frame = .{
                    .conn_idx = conn_idx,
                    .generation = conn.generation,
                    .peer = conn.peer,
                    .payload = payload,
                },
            };
            emitted.* += 1;
        }
    }

    fn find_free_udp_tx_slot(self: *IoUringRuntime) ?u16 {
        const count: u16 = @intCast(self.udp_tx_slots.len);
        assert(count > 0);
        assert(self.udp_tx_cursor < count);

        var probed: u16 = 0;
        while (probed < count) : (probed += 1) {
            const idx: u16 = @intCast((@as(u32, self.udp_tx_cursor) + probed) % count);
            if (!self.udp_tx_slots[idx].in_use) {
                self.udp_tx_cursor = @intCast((@as(u32, idx) + 1) % count);
                return idx;
            }
        }
        return null;
    }

    fn find_free_tcp_conn(self: *const IoUringRuntime, allow_same_poll: bool) ?u16 {
        assert(self.tcp_conns.len <= std.math.maxInt(u16));
        const count: u16 = @intCast(self.tcp_conns.len);
        var idx: u16 = 0;
        while (idx < count) : (idx += 1) {
            const conn = &self.tcp_conns[idx];
            if (conn.state != .free) continue;
            if (!allow_same_poll and conn.freed_poll_seq == self.poll_seq) continue;
            assert(conn.fd == invalid_fd);
            assert(conn.in_flight_ops == 0);
            return idx;
        }
        return null;
    }

    fn channel_fd(self: *const IoUringRuntime, channel: UdpChannel) ?i32 {
        assert(self.auth_udp_fd >= 0);
        assert(@intFromEnum(channel) <= 1);
        return switch (channel) {
            .auth_udp => self.auth_udp_fd,
            .direct_udp => self.direct_udp_fd,
        };
    }
};

fn init_active_tcp_conn(
    conn: *TcpConn,
    fd: i32,
    peer: Ipv4Endpoint,
    state: TcpConnState,
    now_ns: u64,
    has_activity_ts: bool,
) void {
    assert(conn.state == .free);
    assert(fd >= 0);
    assert(state == .connecting or state == .connected);

    conn.fd = fd;
    conn.peer = peer;
    conn.state = state;
    conn.generation +%= 1;
    conn.in_flight_ops = 0;
    conn.last_activity_ns = if (has_activity_ts) now_ns else 0;
    conn.has_activity_ts = has_activity_ts;
    conn.frame_borrowed_poll_seq = 0;
    conn.framer.reset();
    conn.rx_len = 0;
    conn.rx_offset = 0;
    conn.rx_in_flight = false;
    conn.tx_len = 0;
    conn.tx_sent = 0;
    conn.tx_in_flight = false;
}

fn validate_config(config: *const IoUringConfig) Error!void {
    assert(@intFromPtr(config) != 0);
    if (config.ring_entries == 0 or !std.math.isPowerOfTwo(config.ring_entries)) {
        return error.InvalidConfig;
    }
    if (config.udp_recv_slots == 0 or config.udp_send_slots == 0) {
        return error.InvalidConfig;
    }
    if (config.udp_packet_bytes_max == 0) {
        return error.InvalidConfig;
    }
    const channels: u32 = if (config.bind_direct_udp != null) 2 else 1;
    if (@as(u32, config.udp_recv_slots) * channels > std.math.maxInt(u16)) {
        return error.InvalidConfig;
    }
    if (config.bind_tcp != null and config.tcp_conns_max == 0) {
        return error.InvalidConfig;
    }
    if (config.bind_tcp != null and config.tcp_max_conns_per_ip == 0) {
        return error.InvalidConfig;
    }
    if (config.tcp_conns_max > 0) {
        if (config.tcp_frame_bytes_max == 0 or
            config.tcp_frame_bytes_max > tcp_framing.tcp_message_bytes_max)
        {
            return error.InvalidConfig;
        }
    }
    assert(std.math.isPowerOfTwo(config.ring_entries));
}

fn alloc_udp_rx_slots(
    gpa: std.mem.Allocator,
    config: *const IoUringConfig,
) Error![]UdpRxSlot {
    assert(config.udp_recv_slots > 0);
    assert(config.udp_packet_bytes_max > 0);

    const has_direct = config.bind_direct_udp != null;
    const per_chan: u32 = config.udp_recv_slots;
    const total_slots: u32 = if (has_direct) per_chan * 2 else per_chan;
    const pkt_bytes: u32 = config.udp_packet_bytes_max;

    const slots = gpa.alloc(UdpRxSlot, total_slots) catch return error.OutOfMemory;
    const backing = gpa.alloc(u8, @as(usize, total_slots) * pkt_bytes) catch {
        return error.OutOfMemory;
    };

    var idx: u32 = 0;
    while (idx < total_slots) : (idx += 1) {
        const start: usize = @as(usize, idx) * pkt_bytes;
        const chan: UdpChannel = if (idx < per_chan) .auth_udp else .direct_udp;
        slots[idx] = .{
            .channel = chan,
            .state = .idle,
            .addr = std.mem.zeroes(linux.sockaddr.in),
            .iov = undefined,
            .msg = undefined,
            .buf = backing[start .. start + pkt_bytes],
        };
    }
    return slots;
}

fn alloc_udp_tx_slots(
    gpa: std.mem.Allocator,
    config: *const IoUringConfig,
) Error![]UdpTxSlot {
    assert(config.udp_send_slots > 0);
    assert(config.udp_packet_bytes_max > 0);

    const count: u32 = config.udp_send_slots;
    const pkt_bytes: u32 = config.udp_packet_bytes_max;
    const slots = gpa.alloc(UdpTxSlot, count) catch return error.OutOfMemory;
    const backing = gpa.alloc(u8, @as(usize, count) * pkt_bytes) catch {
        return error.OutOfMemory;
    };

    var idx: u32 = 0;
    while (idx < count) : (idx += 1) {
        const start: usize = @as(usize, idx) * pkt_bytes;
        slots[idx] = .{
            .channel = .auth_udp,
            .in_use = false,
            .addr = std.mem.zeroes(linux.sockaddr.in),
            .iov = undefined,
            .msg = undefined,
            .buf = backing[start .. start + pkt_bytes],
        };
    }
    return slots;
}

fn alloc_tcp_conns(
    gpa: std.mem.Allocator,
    config: *const IoUringConfig,
) Error![]TcpConn {
    assert(@intFromPtr(config) != 0);
    if (config.tcp_conns_max == 0) {
        assert(config.bind_tcp == null);
        return &.{};
    }

    const count: u32 = config.tcp_conns_max;
    const tx_cap: u32 = tcp_framing.header_bytes + config.tcp_frame_bytes_max;
    const rx_chunk_bytes: u32 = @min(tcp_rx_chunk_bytes_max, tx_cap);
    assert(rx_chunk_bytes >= tcp_framing.header_bytes);

    const conns = gpa.alloc(TcpConn, count) catch return error.OutOfMemory;
    const rx_backing = gpa.alloc(u8, @as(usize, count) * rx_chunk_bytes) catch {
        return error.OutOfMemory;
    };
    const tx_backing = gpa.alloc(u8, @as(usize, count) * tx_cap) catch {
        return error.OutOfMemory;
    };

    var idx: u32 = 0;
    while (idx < count) : (idx += 1) {
        const rx_start: usize = @as(usize, idx) * rx_chunk_bytes;
        const tx_start: usize = @as(usize, idx) * tx_cap;
        conns[idx] = .{
            .fd = invalid_fd,
            .peer = Ipv4Endpoint.loopback(0),
            .state = .free,
            .generation = 1,
            .in_flight_ops = 0,
            .last_activity_ns = 0,
            .has_activity_ts = false,
            .frame_borrowed_poll_seq = 0,
            .freed_poll_seq = 0,
            .connect_addr = std.mem.zeroes(linux.sockaddr.in),
            .framer = undefined,
            .rx_chunk = rx_backing[rx_start .. rx_start + rx_chunk_bytes],
            .rx_len = 0,
            .rx_offset = 0,
            .rx_in_flight = false,
            .tx_buf = tx_backing[tx_start .. tx_start + tx_cap],
            .tx_len = 0,
            .tx_sent = 0,
            .tx_in_flight = false,
        };
        conns[idx].framer.init(gpa, config.tcp_frame_bytes_max) catch {
            return error.OutOfMemory;
        };
    }
    return conns;
}

fn open_os_resources(config: *const IoUringConfig) Error!OsResources {
    assert(config.ring_entries > 0);
    assert(std.math.isPowerOfTwo(config.ring_entries));

    const auth = try bind_udp_socket(config.bind_auth_udp);
    errdefer _ = linux.close(auth.fd);

    var direct_fd: ?i32 = null;
    var direct_ep: ?Ipv4Endpoint = null;
    if (config.bind_direct_udp) |ep| {
        const direct = try bind_udp_socket(ep);
        direct_fd = direct.fd;
        direct_ep = direct.endpoint;
    }
    errdefer if (direct_fd) |fd| {
        _ = linux.close(fd);
    };

    var tcp_fd: ?i32 = null;
    var tcp_ep: ?Ipv4Endpoint = null;
    if (config.bind_tcp) |ep| {
        const tcp = try bind_tcp_listener(ep);
        tcp_fd = tcp.fd;
        tcp_ep = tcp.endpoint;
    }
    errdefer if (tcp_fd) |fd| {
        _ = linux.close(fd);
    };

    const ring = linux.IoUring.init(config.ring_entries, 0) catch return error.RingSetupFailed;
    return .{
        .ring = ring,
        .auth_udp_fd = auth.fd,
        .direct_udp_fd = direct_fd,
        .tcp_listen_fd = tcp_fd,
        .auth_udp_endpoint = auth.endpoint,
        .direct_udp_endpoint = direct_ep,
        .tcp_endpoint = tcp_ep,
    };
}

const BoundSocket = struct {
    fd: i32,
    endpoint: Ipv4Endpoint,
};

fn bind_udp_socket(endpoint: Ipv4Endpoint) Error!BoundSocket {
    const flags: u32 = linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
    const rc = linux.socket(linux.AF.INET, flags, linux.IPPROTO.UDP);
    if (linux.errno(rc) != .SUCCESS) return error.SocketCreateFailed;

    const fd: i32 = @intCast(rc);
    errdefer _ = linux.close(fd);
    assert(fd >= 0);

    const sa = endpoint_to_sockaddr(endpoint);
    const bind_rc = linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in));
    if (linux.errno(bind_rc) != .SUCCESS) return error.BindFailed;

    const local = try query_local_endpoint(fd);
    assert(local.port != 0);
    return .{ .fd = fd, .endpoint = local };
}

fn bind_tcp_listener(endpoint: Ipv4Endpoint) Error!BoundSocket {
    const fd = try create_tcp_socket();
    errdefer _ = linux.close(fd);
    assert(fd >= 0);

    try set_sockopt_int(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, 1);

    const sa = endpoint_to_sockaddr(endpoint);
    const bind_rc = linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in));
    if (linux.errno(bind_rc) != .SUCCESS) return error.BindFailed;

    const listen_rc = linux.listen(fd, tcp_listen_backlog);
    if (linux.errno(listen_rc) != .SUCCESS) return error.ListenFailed;

    const local = try query_local_endpoint(fd);
    assert(local.port != 0);
    return .{ .fd = fd, .endpoint = local };
}

fn create_tcp_socket() Error!i32 {
    const flags: u32 = linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
    const rc = linux.socket(linux.AF.INET, flags, linux.IPPROTO.TCP);
    if (linux.errno(rc) != .SUCCESS) return error.SocketCreateFailed;

    const fd: i32 = @intCast(rc);
    errdefer _ = linux.close(fd);
    assert(fd >= 0);

    try set_sockopt_int(fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, 1);
    assert(fd >= 0);
    return fd;
}

fn set_sockopt_int(fd: i32, level: i32, optname: u32, value: c_int) Error!void {
    assert(fd >= 0);
    assert(level >= 0);

    const val = value;
    const rc = linux.setsockopt(
        fd,
        level,
        optname,
        @ptrCast(&val),
        @sizeOf(c_int),
    );
    if (linux.errno(rc) != .SUCCESS) return error.SocketOptionFailed;
}

fn query_local_endpoint(fd: i32) Error!Ipv4Endpoint {
    assert(fd >= 0);
    var sa = std.mem.zeroes(linux.sockaddr.in);
    var sa_len: posix.socklen_t = @sizeOf(linux.sockaddr.in);

    const rc = linux.getsockname(fd, @ptrCast(&sa), &sa_len);
    if (linux.errno(rc) != .SUCCESS) return error.GetsocknameFailed;

    const ep = sockaddr_to_endpoint(&sa, sa_len) orelse return error.GetsocknameFailed;
    assert(ep.port > 0);
    return ep;
}

fn endpoint_to_sockaddr(endpoint: Ipv4Endpoint) linux.sockaddr.in {
    const sa = linux.sockaddr.in{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, endpoint.port),
        .addr = @bitCast(endpoint.ip),
        .zero = [_]u8{0} ** 8,
    };
    assert(sa.family == linux.AF.INET);
    assert(std.mem.bigToNative(u16, sa.port) == endpoint.port);
    return sa;
}

fn sockaddr_to_endpoint(sa: *const linux.sockaddr.in, sa_len: posix.socklen_t) ?Ipv4Endpoint {
    assert(@intFromPtr(sa) != 0);
    if (sa_len < @sizeOf(linux.sockaddr.in) or sa.family != linux.AF.INET) {
        return null;
    }
    const ep = Ipv4Endpoint{
        .ip = @bitCast(sa.addr),
        .port = std.mem.bigToNative(u16, sa.port),
    };
    assert(@as(u32, @bitCast(ep.ip)) == sa.addr);
    return ep;
}

fn ns_to_timespec(ns: u64) linux.kernel_timespec {
    const sec: i64 = @intCast(ns / std.time.ns_per_s);
    const nsec: i64 = @intCast(ns % std.time.ns_per_s);
    assert(sec >= 0);
    assert(nsec >= 0 and nsec < std.time.ns_per_s);
    return .{ .sec = sec, .nsec = nsec };
}

test "io_uring bidirectional udp burst on auth and direct channels under sealed allocator" {
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    var node_a: IoUringRuntime = undefined;
    try node_a.init(gpa, .{
        .ring_entries = 128,
        .udp_recv_slots = 32,
        .udp_send_slots = 64,
        .udp_packet_bytes_max = 1500,
        .tcp_conns_max = 0,
        .tcp_frame_bytes_max = 0,
        .tcp_idle_timeout_ns = 0,
        .tcp_max_conns_per_ip = 0,
        .tick_interval_ns = 0,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = Ipv4Endpoint.loopback(0),
        .bind_tcp = null,
    });
    defer node_a.deinit();

    var node_b: IoUringRuntime = undefined;
    try node_b.init(gpa, .{
        .ring_entries = 128,
        .udp_recv_slots = 32,
        .udp_send_slots = 64,
        .udp_packet_bytes_max = 1500,
        .tcp_conns_max = 0,
        .tcp_frame_bytes_max = 0,
        .tcp_idle_timeout_ns = 0,
        .tcp_max_conns_per_ip = 0,
        .tick_interval_ns = 0,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = Ipv4Endpoint.loopback(0),
        .bind_tcp = null,
    });
    defer node_b.deinit();

    static_alloc.seal();
    try std.testing.expect(static_alloc.is_sealed());

    const burst_count: u32 = 20;
    var i: u32 = 0;
    while (i < burst_count) : (i += 1) {
        var auth_msg: [32]u8 = undefined;
        const auth_slice = std.fmt.bufPrint(&auth_msg, "auth-{d}", .{i}) catch unreachable;
        try node_a.submit_udp_send(.auth_udp, node_b.auth_udp_endpoint, auth_slice);

        var direct_msg: [32]u8 = undefined;
        const direct_slice = std.fmt.bufPrint(&direct_msg, "direct-{d}", .{i}) catch unreachable;
        try node_a.submit_udp_send(.direct_udp, node_b.direct_udp_endpoint.?, direct_slice);
    }

    var events_a: [64]CompletionEvent = undefined;
    var sends_done_a: u32 = 0;
    var rounds: u32 = 0;
    while (sends_done_a < burst_count * 2 and rounds < 32) : (rounds += 1) {
        const n = try node_a.poll(1, null, 0, &events_a);
        for (events_a[0..n]) |ev| {
            switch (ev) {
                .udp_send_done => |done| {
                    try std.testing.expect(done.result > 0);
                    sends_done_a += 1;
                },
                else => return error.UnexpectedEvent,
            }
        }
    }
    try std.testing.expectEqual(burst_count * 2, sends_done_a);

    var events_b: [64]CompletionEvent = undefined;
    var auth_rx_b: u32 = 0;
    var direct_rx_b: u32 = 0;
    rounds = 0;
    while ((auth_rx_b < burst_count or direct_rx_b < burst_count) and rounds < 64) : (rounds += 1) {
        const n = try node_b.poll(1, null, 0, &events_b);
        for (events_b[0..n]) |ev| {
            switch (ev) {
                .udp_recv => |pkt| {
                    if (pkt.channel == .auth_udp) {
                        try std.testing.expectEqual(node_a.auth_udp_endpoint.port, pkt.from.port);
                        try std.testing.expect(std.mem.startsWith(u8, pkt.data, "auth-"));
                        auth_rx_b += 1;
                    } else {
                        try std.testing.expectEqual(
                            node_a.direct_udp_endpoint.?.port,
                            pkt.from.port,
                        );
                        try std.testing.expect(std.mem.startsWith(u8, pkt.data, "direct-"));
                        direct_rx_b += 1;
                    }
                    try node_b.submit_udp_send(pkt.channel, pkt.from, pkt.data);
                    try node_b.rearm_udp_recv(pkt.slot_idx);
                },
                .udp_send_done => |done| {
                    try std.testing.expect(done.result > 0);
                },
                else => return error.UnexpectedEvent,
            }
        }
    }
    try std.testing.expectEqual(burst_count, auth_rx_b);
    try std.testing.expectEqual(burst_count, direct_rx_b);
    _ = try node_b.poll(0, null, 0, &events_b);

    var auth_rx_a: u32 = 0;
    var direct_rx_a: u32 = 0;
    rounds = 0;
    while ((auth_rx_a < burst_count or direct_rx_a < burst_count) and rounds < 64) : (rounds += 1) {
        const n = try node_a.poll(1, null, 0, &events_a);
        for (events_a[0..n]) |ev| {
            switch (ev) {
                .udp_recv => |pkt| {
                    if (pkt.channel == .auth_udp) {
                        auth_rx_a += 1;
                    } else {
                        direct_rx_a += 1;
                    }
                    try node_a.rearm_udp_recv(pkt.slot_idx);
                },
                else => return error.UnexpectedEvent,
            }
        }
    }
    try std.testing.expectEqual(burst_count, auth_rx_a);
    try std.testing.expectEqual(burst_count, direct_rx_a);
}

test "io_uring tcp accept, connect, multi-frame SSNC exchange, and clean close sealed" {
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    var server: IoUringRuntime = undefined;
    try server.init(gpa, .{
        .ring_entries = 64,
        .udp_recv_slots = 4,
        .udp_send_slots = 4,
        .udp_packet_bytes_max = 512,
        .tcp_conns_max = 8,
        .tcp_frame_bytes_max = 4096,
        .tcp_idle_timeout_ns = 0,
        .tcp_max_conns_per_ip = 8,
        .tick_interval_ns = 0,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = null,
        .bind_tcp = Ipv4Endpoint.loopback(0),
    });
    defer server.deinit();

    var client: IoUringRuntime = undefined;
    try client.init(gpa, .{
        .ring_entries = 64,
        .udp_recv_slots = 4,
        .udp_send_slots = 4,
        .udp_packet_bytes_max = 512,
        .tcp_conns_max = 8,
        .tcp_frame_bytes_max = 4096,
        .tcp_idle_timeout_ns = 0,
        .tcp_max_conns_per_ip = 8,
        .tick_interval_ns = 0,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = null,
        .bind_tcp = null,
    });
    defer client.deinit();

    static_alloc.seal();
    try std.testing.expect(static_alloc.is_sealed());

    const client_conn = try client.connect_tcp(server.tcp_endpoint.?);
    var client_connected = false;
    var server_conn: ?u16 = null;
    var events: [16]CompletionEvent = undefined;

    var rounds: u32 = 0;
    while ((!client_connected or server_conn == null) and rounds < 32) : (rounds += 1) {
        const cn = try client.poll(0, null, 0, &events);
        for (events[0..cn]) |ev| {
            if (ev == .tcp_connected) {
                try std.testing.expectEqual(client_conn, ev.tcp_connected.conn_idx);
                client_connected = true;
            }
        }
        const sn = try server.poll(if (server_conn == null) 1 else 0, null, 0, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_accepted) {
                server_conn = ev.tcp_accepted.conn_idx;
            }
        }
    }
    try std.testing.expect(client_connected);
    try std.testing.expect(server_conn != null);

    const frames = [_][]const u8{
        "raptorcast-frame-0",
        "",
        "raptorcast-frame-2-payload-check",
        "raptorcast-frame-3-final",
    };
    for (frames) |msg| {
        try client.send_tcp_frame(client_conn, msg);
    }

    var received_count: u32 = 0;
    rounds = 0;
    while (received_count < frames.len and rounds < 64) : (rounds += 1) {
        _ = try client.poll(0, null, 0, &events);
        const sn = try server.poll(1, null, 0, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_frame) {
                try std.testing.expectEqual(server_conn.?, ev.tcp_frame.conn_idx);
                try std.testing.expectEqualStrings(frames[received_count], ev.tcp_frame.payload);
                received_count += 1;
            }
        }
    }
    try std.testing.expectEqual(@as(u32, frames.len), received_count);

    const reply = "server-ack-ssnc-ok";
    try server.send_tcp_frame(server_conn.?, reply);

    var got_reply = false;
    rounds = 0;
    while (!got_reply and rounds < 32) : (rounds += 1) {
        _ = try server.poll(0, null, 0, &events);
        const cn = try client.poll(1, null, 0, &events);
        for (events[0..cn]) |ev| {
            if (ev == .tcp_frame) {
                try std.testing.expectEqual(client_conn, ev.tcp_frame.conn_idx);
                try std.testing.expectEqualStrings(reply, ev.tcp_frame.payload);
                got_reply = true;
            }
        }
    }
    try std.testing.expect(got_reply);

    client.close_tcp_conn(client_conn);
    var server_closed = false;
    rounds = 0;
    while (!server_closed and rounds < 32) : (rounds += 1) {
        const sn = try server.poll(1, null, 0, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_closed) {
                try std.testing.expectEqual(server_conn.?, ev.tcp_closed.conn_idx);
                server_closed = true;
            }
        }
    }
    try std.testing.expect(server_closed);
}

test "io_uring addrlist rejects banned peers on inbound udp and tcp under sealed allocator" {
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    var addrs: Addrlist = undefined;
    try addrs.init(gpa, .{
        .entries_max = 16,
        .ban_duration_ns = addrlist_mod.default_ban_duration_ns,
    });

    var server: IoUringRuntime = undefined;
    try server.init(gpa, .{
        .ring_entries = 64,
        .udp_recv_slots = 8,
        .udp_send_slots = 8,
        .udp_packet_bytes_max = 512,
        .tcp_conns_max = 4,
        .tcp_frame_bytes_max = 1024,
        .tcp_idle_timeout_ns = 0,
        .tcp_max_conns_per_ip = 4,
        .tick_interval_ns = 5 * std.time.ns_per_ms,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = null,
        .bind_tcp = Ipv4Endpoint.loopback(0),
    });
    defer server.deinit();

    var client: IoUringRuntime = undefined;
    try client.init(gpa, .{
        .ring_entries = 64,
        .udp_recv_slots = 8,
        .udp_send_slots = 8,
        .udp_packet_bytes_max = 512,
        .tcp_conns_max = 4,
        .tcp_frame_bytes_max = 1024,
        .tcp_idle_timeout_ns = 0,
        .tcp_max_conns_per_ip = 4,
        .tick_interval_ns = 0,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = null,
        .bind_tcp = null,
    });
    defer client.deinit();

    static_alloc.seal();
    try std.testing.expect(static_alloc.is_sealed());

    const now_ns: u64 = 1_000;
    try addrs.ban(.{ 127, 0, 0, 1 }, now_ns);

    try client.submit_udp_send(.auth_udp, server.auth_udp_endpoint, "banned-udp");
    const banned_conn = try client.connect_tcp(server.tcp_endpoint.?);

    var events: [16]CompletionEvent = undefined;
    var saw_tick = false;
    var rounds: u32 = 0;
    while (!saw_tick and rounds < 32) : (rounds += 1) {
        _ = try client.poll(0, null, now_ns, &events);
        const sn = try server.poll(1, &addrs, now_ns, &events);
        for (events[0..sn]) |ev| {
            switch (ev) {
                .udp_recv, .tcp_accepted => return error.BannedPeerWasAccepted,
                .timer_tick => saw_tick = true,
                else => {},
            }
        }
    }
    try std.testing.expect(saw_tick);
    client.close_tcp_conn(banned_conn);

    const after_expiry = now_ns + addrlist_mod.default_ban_duration_ns;
    try client.submit_udp_send(.auth_udp, server.auth_udp_endpoint, "allowed-udp");
    const ok_conn = try client.connect_tcp(server.tcp_endpoint.?);
    defer client.close_tcp_conn(ok_conn);

    var got_udp = false;
    var got_tcp = false;
    rounds = 0;
    while ((!got_udp or !got_tcp) and rounds < 64) : (rounds += 1) {
        _ = try client.poll(0, null, after_expiry, &events);
        const sn = try server.poll(1, &addrs, after_expiry, &events);
        for (events[0..sn]) |ev| {
            switch (ev) {
                .udp_recv => |pkt| {
                    try std.testing.expectEqualStrings("allowed-udp", pkt.data);
                    try server.rearm_udp_recv(pkt.slot_idx);
                    got_udp = true;
                },
                .tcp_accepted => got_tcp = true,
                else => {},
            }
        }
    }
    try std.testing.expect(got_udp);
    try std.testing.expect(got_tcp);
}

test "io_uring timer tick fires repeatedly and auto-rearms under sealed allocator" {
    var backing: [128 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    var runtime: IoUringRuntime = undefined;
    try runtime.init(gpa, .{
        .ring_entries = 32,
        .udp_recv_slots = 4,
        .udp_send_slots = 4,
        .udp_packet_bytes_max = 256,
        .tcp_conns_max = 0,
        .tcp_frame_bytes_max = 0,
        .tcp_idle_timeout_ns = 0,
        .tcp_max_conns_per_ip = 0,
        .tick_interval_ns = 2 * std.time.ns_per_ms,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = null,
        .bind_tcp = null,
    });
    defer runtime.deinit();

    static_alloc.seal();
    try std.testing.expect(static_alloc.is_sealed());

    var events: [8]CompletionEvent = undefined;
    var ticks: u32 = 0;
    var rounds: u32 = 0;
    while (ticks < 3 and rounds < 32) : (rounds += 1) {
        const n = try runtime.poll(1, null, 0, &events);
        for (events[0..n]) |ev| {
            if (ev == .timer_tick) ticks += 1;
        }
    }
    try std.testing.expect(ticks >= 3);
}

test "io_uring validates config and runtime boundary errors explicitly" {
    var backing: [128 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    var runtime: IoUringRuntime = undefined;
    const non_power_of_two_entries: u16 = 12;
    try std.testing.expectError(
        error.InvalidConfig,
        runtime.init(gpa, .{
            .ring_entries = non_power_of_two_entries,
            .udp_recv_slots = 4,
            .udp_send_slots = 4,
            .udp_packet_bytes_max = 256,
            .tcp_conns_max = 0,
            .tcp_frame_bytes_max = 0,
            .tcp_idle_timeout_ns = 0,
            .tcp_max_conns_per_ip = 0,
            .tick_interval_ns = 0,
            .bind_auth_udp = Ipv4Endpoint.loopback(0),
            .bind_direct_udp = null,
            .bind_tcp = null,
        }),
    );
    try std.testing.expectError(
        error.InvalidConfig,
        runtime.init(gpa, .{
            .ring_entries = 32,
            .udp_recv_slots = 4,
            .udp_send_slots = 4,
            .udp_packet_bytes_max = 256,
            .tcp_conns_max = 2,
            .tcp_frame_bytes_max = 256,
            .tcp_idle_timeout_ns = 0,
            .tcp_max_conns_per_ip = 0,
            .tick_interval_ns = 0,
            .bind_auth_udp = Ipv4Endpoint.loopback(0),
            .bind_direct_udp = null,
            .bind_tcp = Ipv4Endpoint.loopback(0),
        }),
    );

    try runtime.init(gpa, .{
        .ring_entries = 32,
        .udp_recv_slots = 4,
        .udp_send_slots = 2,
        .udp_packet_bytes_max = 16,
        .tcp_conns_max = 1,
        .tcp_frame_bytes_max = 32,
        .tcp_idle_timeout_ns = 0,
        .tcp_max_conns_per_ip = 1,
        .tick_interval_ns = 0,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = null,
        .bind_tcp = null,
    });
    defer runtime.deinit();

    static_alloc.seal();

    try std.testing.expectError(
        error.ChannelNotConfigured,
        runtime.submit_udp_send(.direct_udp, Ipv4Endpoint.loopback(9999), "hi"),
    );
    try std.testing.expectError(
        error.PayloadTooLarge,
        runtime.submit_udp_send(.auth_udp, Ipv4Endpoint.loopback(9999), "0123456789abcdefX"),
    );
    try std.testing.expectError(
        error.InvalidEndpoint,
        runtime.submit_udp_send(.auth_udp, Ipv4Endpoint.loopback(0), "hi"),
    );
    try std.testing.expectError(
        error.SlotAlreadyArmed,
        runtime.rearm_udp_recv(0),
    );
    try std.testing.expectError(
        error.ConnectionNotConnected,
        runtime.send_tcp_frame(0, "hello"),
    );
}

test "io_uring tcp close drains rx_in_flight via closing to free and reuses slot cleanly" {
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    var server: IoUringRuntime = undefined;
    try server.init(gpa, .{
        .ring_entries = 64,
        .udp_recv_slots = 4,
        .udp_send_slots = 4,
        .udp_packet_bytes_max = 256,
        .tcp_conns_max = 1,
        .tcp_frame_bytes_max = 1024,
        .tcp_idle_timeout_ns = 0,
        .tcp_max_conns_per_ip = 1,
        .tick_interval_ns = 0,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = null,
        .bind_tcp = Ipv4Endpoint.loopback(0),
    });
    defer server.deinit();

    var client: IoUringRuntime = undefined;
    try client.init(gpa, .{
        .ring_entries = 64,
        .udp_recv_slots = 4,
        .udp_send_slots = 4,
        .udp_packet_bytes_max = 256,
        .tcp_conns_max = 1,
        .tcp_frame_bytes_max = 1024,
        .tcp_idle_timeout_ns = 0,
        .tcp_max_conns_per_ip = 1,
        .tick_interval_ns = 0,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = null,
        .bind_tcp = null,
    });
    defer client.deinit();

    static_alloc.seal();

    const first_conn = try client.connect_tcp(server.tcp_endpoint.?);
    try std.testing.expectEqual(@as(u16, 0), first_conn);

    var events: [16]CompletionEvent = undefined;
    var client_connected = false;
    var server_accepted = false;
    var rounds: u32 = 0;
    while ((!client_connected or !server_accepted) and rounds < 32) : (rounds += 1) {
        const cn = try client.poll(0, null, 1_000, &events);
        for (events[0..cn]) |ev| {
            if (ev == .tcp_connected) client_connected = true;
        }
        const sn = try server.poll(if (!server_accepted) 1 else 0, null, 1_000, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_accepted) server_accepted = true;
        }
    }
    try std.testing.expect(client_connected);
    try std.testing.expect(server_accepted);
    try std.testing.expectEqual(TcpConnState.connected, client.tcp_conns[0].state);
    try std.testing.expect(client.tcp_conns[0].rx_in_flight);
    try std.testing.expectEqual(@as(u8, 1), client.tcp_conns[0].in_flight_ops);
    const old_generation = client.tcp_conns[0].generation;

    client.close_tcp_conn(0);
    try std.testing.expectEqual(TcpConnState.closing, client.tcp_conns[0].state);
    try std.testing.expect(client.tcp_conns[0].fd >= 0);
    try std.testing.expectEqual(@as(u8, 1), client.tcp_conns[0].in_flight_ops);
    try std.testing.expectError(
        error.ConnectionTableFull,
        client.connect_tcp(server.tcp_endpoint.?),
    );

    rounds = 0;
    while ((client.tcp_conns[0].state != .free or server.tcp_conns[0].state != .free) and
        rounds < 32) : (rounds += 1)
    {
        _ = try client.poll(if (client.tcp_conns[0].state != .free) 1 else 0, null, 2_000, &events);
        _ = try server.poll(if (server.tcp_conns[0].state != .free) 1 else 0, null, 2_000, &events);
    }
    try std.testing.expectEqual(TcpConnState.free, client.tcp_conns[0].state);
    try std.testing.expectEqual(invalid_fd, client.tcp_conns[0].fd);
    try std.testing.expectEqual(@as(u8, 0), client.tcp_conns[0].in_flight_ops);
    try std.testing.expect(client.tcp_conns[0].generation != old_generation);
    try std.testing.expectEqual(TcpConnState.free, server.tcp_conns[0].state);

    const reused_conn = try client.connect_tcp(server.tcp_endpoint.?);
    try std.testing.expectEqual(@as(u16, 0), reused_conn);
    client_connected = false;
    server_accepted = false;
    rounds = 0;
    while ((!client_connected or !server_accepted) and rounds < 32) : (rounds += 1) {
        const cn = try client.poll(0, null, 3_000, &events);
        for (events[0..cn]) |ev| {
            if (ev == .tcp_connected) client_connected = true;
        }
        const sn = try server.poll(if (!server_accepted) 1 else 0, null, 3_000, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_accepted) server_accepted = true;
        }
    }
    try std.testing.expect(client_connected);
    try std.testing.expect(server_accepted);

    const payload = "reused-slot-payload-integrity-ok";
    try client.send_tcp_frame(0, payload);
    var got_payload = false;
    rounds = 0;
    while (!got_payload and rounds < 32) : (rounds += 1) {
        _ = try client.poll(0, null, 4_000, &events);
        const sn = try server.poll(1, null, 4_000, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_frame) {
                try std.testing.expectEqualStrings(payload, ev.tcp_frame.payload);
                got_payload = true;
            }
        }
    }
    try std.testing.expect(got_payload);
}

test "io_uring tcp per-ip cap rejects excess inbound connections and recovers on close" {
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    var server: IoUringRuntime = undefined;
    try server.init(gpa, .{
        .ring_entries = 64,
        .udp_recv_slots = 4,
        .udp_send_slots = 4,
        .udp_packet_bytes_max = 256,
        .tcp_conns_max = 4,
        .tcp_frame_bytes_max = 1024,
        .tcp_idle_timeout_ns = 0,
        .tcp_max_conns_per_ip = 2,
        .tick_interval_ns = 0,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = null,
        .bind_tcp = Ipv4Endpoint.loopback(0),
    });
    defer server.deinit();

    var client: IoUringRuntime = undefined;
    try client.init(gpa, .{
        .ring_entries = 64,
        .udp_recv_slots = 4,
        .udp_send_slots = 4,
        .udp_packet_bytes_max = 256,
        .tcp_conns_max = 4,
        .tcp_frame_bytes_max = 1024,
        .tcp_idle_timeout_ns = 0,
        .tcp_max_conns_per_ip = 4,
        .tick_interval_ns = 0,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = null,
        .bind_tcp = null,
    });
    defer client.deinit();

    static_alloc.seal();

    const c0 = try client.connect_tcp(server.tcp_endpoint.?);
    const c1 = try client.connect_tcp(server.tcp_endpoint.?);

    var events: [16]CompletionEvent = undefined;
    var connected_count: u32 = 0;
    var accepted_count: u32 = 0;
    var rounds: u32 = 0;
    while ((connected_count < 2 or accepted_count < 2) and rounds < 32) : (rounds += 1) {
        const cn = try client.poll(0, null, 1_000, &events);
        for (events[0..cn]) |ev| {
            if (ev == .tcp_connected) connected_count += 1;
        }
        const sn = try server.poll(if (accepted_count < 2) 1 else 0, null, 1_000, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_accepted) accepted_count += 1;
        }
    }
    try std.testing.expectEqual(@as(u32, 2), connected_count);
    try std.testing.expectEqual(@as(u32, 2), accepted_count);

    const excess_conn = try client.connect_tcp(server.tcp_endpoint.?);
    var excess_closed = false;
    rounds = 0;
    while (!excess_closed and rounds < 64) : (rounds += 1) {
        const sn = try server.poll(0, null, 2_000, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_accepted) return error.PerIpCapExceeded;
        }
        const cn = try client.poll(1, null, 2_000, &events);
        for (events[0..cn]) |ev| {
            if (ev == .tcp_closed and ev.tcp_closed.conn_idx == excess_conn) {
                excess_closed = true;
            }
        }
    }
    try std.testing.expect(excess_closed);

    client.close_tcp_conn(c0);
    rounds = 0;
    while ((client.tcp_conns[c0].state != .free or
        server.count_active_tcp_conns_for_ip(.{ 127, 0, 0, 1 }) != 1) and
        rounds < 32) : (rounds += 1)
    {
        _ = try client.poll(0, null, 3_000, &events);
        _ = try server.poll(1, null, 3_000, &events);
    }
    try std.testing.expectEqual(
        @as(u16, 1),
        server.count_active_tcp_conns_for_ip(.{ 127, 0, 0, 1 }),
    );

    const replacement = try client.connect_tcp(server.tcp_endpoint.?);
    var replacement_accepted = false;
    rounds = 0;
    while (!replacement_accepted and rounds < 32) : (rounds += 1) {
        _ = try client.poll(0, null, 4_000, &events);
        const sn = try server.poll(1, null, 4_000, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_accepted) replacement_accepted = true;
        }
    }
    try std.testing.expect(replacement_accepted);
    client.close_tcp_conn(c1);
    client.close_tcp_conn(replacement);
}

test "io_uring tcp idle timeout and active peer ban close connections cleanly" {
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    var addrs: Addrlist = undefined;
    try addrs.init(gpa, .{
        .entries_max = 16,
        .ban_duration_ns = addrlist_mod.default_ban_duration_ns,
    });

    const idle_timeout_ns: u64 = 10 * std.time.ns_per_ms;
    var server: IoUringRuntime = undefined;
    try server.init(gpa, .{
        .ring_entries = 64,
        .udp_recv_slots = 4,
        .udp_send_slots = 4,
        .udp_packet_bytes_max = 256,
        .tcp_conns_max = 2,
        .tcp_frame_bytes_max = 1024,
        .tcp_idle_timeout_ns = idle_timeout_ns,
        .tcp_max_conns_per_ip = 2,
        .tick_interval_ns = 2 * std.time.ns_per_ms,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = null,
        .bind_tcp = Ipv4Endpoint.loopback(0),
    });
    defer server.deinit();

    var client: IoUringRuntime = undefined;
    try client.init(gpa, .{
        .ring_entries = 64,
        .udp_recv_slots = 4,
        .udp_send_slots = 4,
        .udp_packet_bytes_max = 256,
        .tcp_conns_max = 2,
        .tcp_frame_bytes_max = 1024,
        .tcp_idle_timeout_ns = 0,
        .tcp_max_conns_per_ip = 2,
        .tick_interval_ns = 0,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = null,
        .bind_tcp = null,
    });
    defer client.deinit();

    static_alloc.seal();

    var events: [16]CompletionEvent = undefined;
    const t0: u64 = 1_000_000;
    const client_conn = try client.connect_tcp(server.tcp_endpoint.?);
    var server_conn: ?u16 = null;
    var client_connected = false;
    var rounds: u32 = 0;
    while ((!client_connected or server_conn == null) and rounds < 32) : (rounds += 1) {
        const cn = try client.poll(0, null, t0, &events);
        for (events[0..cn]) |ev| {
            if (ev == .tcp_connected) client_connected = true;
        }
        const sn = try server.poll(if (server_conn == null) 1 else 0, &addrs, t0, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_accepted) server_conn = ev.tcp_accepted.conn_idx;
        }
    }
    try std.testing.expect(client_connected);
    try std.testing.expect(server_conn != null);

    const t_active: u64 = t0 + 6 * std.time.ns_per_ms;
    try client.send_tcp_frame(client_conn, "keep-alive-frame");
    var got_frame = false;
    rounds = 0;
    while (!got_frame and rounds < 32) : (rounds += 1) {
        _ = try client.poll(0, null, t_active, &events);
        const sn = try server.poll(1, &addrs, t_active, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_closed) return error.ClosedPrematurely;
            if (ev == .tcp_frame) got_frame = true;
        }
    }
    try std.testing.expect(got_frame);

    const t_still_fresh: u64 = t_active + idle_timeout_ns - 1;
    const sn_fresh = try server.poll(0, &addrs, t_still_fresh, &events);
    for (events[0..sn_fresh]) |ev| {
        if (ev == .tcp_closed) return error.ClosedPrematurely;
    }

    const t_expired: u64 = t_active + idle_timeout_ns;
    const sn_exp = try server.poll(0, &addrs, t_expired, &events);
    var closed_idle = false;
    for (events[0..sn_exp]) |ev| {
        if (ev == .tcp_closed and ev.tcp_closed.conn_idx == server_conn.?) {
            closed_idle = true;
        }
    }
    try std.testing.expect(closed_idle);

    var client_saw_close = false;
    rounds = 0;
    while (!client_saw_close and rounds < 32) : (rounds += 1) {
        _ = try server.poll(0, &addrs, t_expired, &events);
        const cn = try client.poll(1, null, t_expired, &events);
        for (events[0..cn]) |ev| {
            if (ev == .tcp_closed and ev.tcp_closed.conn_idx == client_conn) {
                client_saw_close = true;
            }
        }
    }
    try std.testing.expect(client_saw_close);

    const t_ban_base: u64 = t_expired + 1_000;
    const c2 = try client.connect_tcp(server.tcp_endpoint.?);
    var s2: ?u16 = null;
    rounds = 0;
    while (s2 == null and rounds < 32) : (rounds += 1) {
        _ = try client.poll(0, null, t_ban_base, &events);
        const sn = try server.poll(1, &addrs, t_ban_base, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_accepted) s2 = ev.tcp_accepted.conn_idx;
        }
    }
    try std.testing.expect(s2 != null);

    try addrs.ban(.{ 127, 0, 0, 1 }, t_ban_base);
    const sn_ban = try server.poll(0, &addrs, t_ban_base, &events);
    var closed_banned = false;
    for (events[0..sn_ban]) |ev| {
        if (ev == .tcp_closed and ev.tcp_closed.conn_idx == s2.?) {
            closed_banned = true;
        }
    }
    try std.testing.expect(closed_banned);
    client.close_tcp_conn(c2);
}

test "io_uring trickle Slowloris disconnects on idle timeout and generation guards ABA close" {
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    const idle_timeout_ns: u64 = 10 * std.time.ns_per_ms;
    var server: IoUringRuntime = undefined;
    try server.init(gpa, .{
        .ring_entries = 64,
        .udp_recv_slots = 4,
        .udp_send_slots = 4,
        .udp_packet_bytes_max = 256,
        .tcp_conns_max = 1,
        .tcp_frame_bytes_max = 1024,
        .tcp_idle_timeout_ns = idle_timeout_ns,
        .tcp_max_conns_per_ip = 1,
        .tick_interval_ns = 0,
        .bind_auth_udp = Ipv4Endpoint.loopback(0),
        .bind_direct_udp = null,
        .bind_tcp = Ipv4Endpoint.loopback(0),
    });
    defer server.deinit();
    static_alloc.seal();

    const raw_fd_rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(raw_fd_rc));
    const raw_fd: i32 = @intCast(raw_fd_rc);
    defer _ = linux.close(raw_fd);

    const sa = endpoint_to_sockaddr(server.tcp_endpoint.?);
    try std.testing.expectEqual(
        linux.E.SUCCESS,
        linux.errno(linux.connect(raw_fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))),
    );

    var events: [16]CompletionEvent = undefined;
    const t0: u64 = 1_000_000;
    var accepted_idx: ?u16 = null;
    var accepted_gen: u32 = 0;
    var rounds: u32 = 0;
    while (accepted_idx == null and rounds < 32) : (rounds += 1) {
        const sn = try server.poll(1, null, t0, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_accepted) {
                accepted_idx = ev.tcp_accepted.conn_idx;
                accepted_gen = ev.tcp_accepted.generation;
            }
        }
    }
    try std.testing.expect(accepted_idx != null);
    const conn_idx = accepted_idx.?;

    // Stale generation close and send must be ignored / rejected while live connection stays open.
    const stale_gen = accepted_gen -% 1;
    server.close_tcp_conn_gen(conn_idx, stale_gen);
    try std.testing.expectEqual(TcpConnState.connected, server.tcp_conns[conn_idx].state);
    try std.testing.expectError(
        error.ConnectionNotConnected,
        server.send_tcp_frame_gen(conn_idx, stale_gen, "stale"),
    );

    // Trickle 1 byte of a valid 16-byte SSNC header per tick without completing a frame.
    var hdr_buf: [tcp_framing.header_bytes + 8]u8 = undefined;
    const encoded = try tcp_framing.encode_frame("12345678", &hdr_buf);
    try std.testing.expectEqual(@as(usize, tcp_framing.header_bytes + 8), encoded.len);

    const tick_offsets = [_]u64{
        3 * std.time.ns_per_ms,
        6 * std.time.ns_per_ms,
        9 * std.time.ns_per_ms,
    };
    for (tick_offsets, 0..) |dt, byte_i| {
        const send_rc = linux.sendto(raw_fd, encoded[byte_i .. byte_i + 1].ptr, 1, 0, null, 0);
        try std.testing.expectEqual(@as(usize, 1), send_rc);
        const sn = try server.poll(1, null, t0 + dt, &events);
        for (events[0..sn]) |ev| {
            if (ev == .tcp_closed or ev == .tcp_frame) return error.UnexpectedEvent;
        }
    }
    try std.testing.expectEqual(TcpConnState.connected, server.tcp_conns[conn_idx].state);
    try std.testing.expectEqual(@as(u64, t0), server.tcp_conns[conn_idx].last_activity_ns);

    // At t0 + idle_timeout_ns, trickle peer MUST be disconnected despite byte at t0 + 9ms.
    const sn_exp = try server.poll(0, null, t0 + idle_timeout_ns, &events);
    var saw_closed = false;
    for (events[0..sn_exp]) |ev| {
        if (ev == .tcp_closed) {
            try std.testing.expectEqual(conn_idx, ev.tcp_closed.conn_idx);
            try std.testing.expectEqual(accepted_gen, ev.tcp_closed.generation);
            saw_closed = true;
        }
    }
    try std.testing.expect(saw_closed);

    // Drain closing to free and confirm same-poll reuse is blocked while freed_poll_seq matches.
    rounds = 0;
    while (server.tcp_conns[conn_idx].state != .free and rounds < 32) : (rounds += 1) {
        _ = try server.poll(1, null, t0 + idle_timeout_ns + 1_000, &events);
    }
    try std.testing.expectEqual(TcpConnState.free, server.tcp_conns[conn_idx].state);
    try std.testing.expectEqual(server.poll_seq, server.tcp_conns[conn_idx].freed_poll_seq);
    try std.testing.expectEqual(@as(?u16, null), server.find_free_tcp_conn(false));
    _ = try server.poll(0, null, t0 + idle_timeout_ns + 2_000, &events);
    try std.testing.expectEqual(@as(?u16, conn_idx), server.find_free_tcp_conn(false));
}
