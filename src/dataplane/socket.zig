const std = @import("std");
const builtin = @import("builtin");
const stdx = @import("stdx");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

comptime {
    comptime_assert(@sizeOf(c_int) >= 4);
    comptime_assert(@sizeOf(Ipv4Endpoint) <= 8);
}

pub const Ipv4Endpoint = struct {
    ip: [4]u8,
    port: u16,

    pub fn loopback(port: u16) Ipv4Endpoint {
        const ep = Ipv4Endpoint{
            .ip = .{ 127, 0, 0, 1 },
            .port = port,
        };
        assert(ep.ip[0] == 127);
        assert(ep.ip[3] == 1);
        return ep;
    }

    pub fn to_ip_address(self: Ipv4Endpoint) std.Io.net.IpAddress {
        const addr = std.Io.net.IpAddress{
            .ip4 = .{
                .bytes = self.ip,
                .port = self.port,
            },
        };
        assert(addr.getPort() == self.port);
        assert(addr == .ip4);
        return addr;
    }

    pub fn from_ip_address(addr: std.Io.net.IpAddress) error{NonIpv4Address}!Ipv4Endpoint {
        switch (addr) {
            .ip4 => |ip4| {
                const ep = Ipv4Endpoint{
                    .ip = ip4.bytes,
                    .port = ip4.port,
                };
                assert(ep.port == ip4.port);
                assert(std.mem.eql(u8, &ep.ip, &ip4.bytes));
                return ep;
            },
            .ip6 => return error.NonIpv4Address,
        }
    }
};

/// Explicit UDP socket configuration options (DIV-014).
/// All option failures return errors explicitly instead of panicking.
pub const UdpSocketConfig = struct {
    recv_buffer_bytes: ?u32,
    send_buffer_bytes: ?u32,
    omit_pmtu_discovery: bool,
};

pub const SocketOptError = error{
    BadFileDescriptor,
    NotASocket,
    InvalidOption,
    OptionUnsupported,
    PermissionDenied,
    SystemResources,
    RecvBufferTooSmall,
    SendBufferTooSmall,
    Unexpected,
};

pub const BindError = std.Io.net.IpAddress.BindError || SocketOptError || error{
    NonIpv4Address,
};

pub const SendError = std.Io.net.Socket.SendError;
pub const RecvError = std.Io.net.Socket.ReceiveError || error{NonIpv4Address};
pub const RecvTimeoutError = std.Io.net.Socket.ReceiveTimeoutError || error{NonIpv4Address};

pub const RecvResult = struct {
    from: Ipv4Endpoint,
    data: []const u8,
    truncated: bool,
};

/// Thin error-propagating UDP IPv4 socket wrapper (DIV-014).
pub const UdpSocket = struct {
    inner: std.Io.net.Socket,
    local_endpoint: Ipv4Endpoint,

    pub fn bind(
        io: std.Io,
        endpoint: Ipv4Endpoint,
        config: UdpSocketConfig,
    ) BindError!UdpSocket {
        const bind_addr = endpoint.to_ip_address();
        const inner = try bind_addr.bind(io, .{
            .ip6_only = false,
            .allow_broadcast = false,
            .mode = .dgram,
            .protocol = .udp,
        });
        errdefer inner.close(io);

        try configure_socket(inner.handle, config);
        const local_endpoint = try Ipv4Endpoint.from_ip_address(inner.address);

        assert(local_endpoint.port != 0 or endpoint.port == 0);
        assert(inner.address == .ip4);
        return .{
            .inner = inner,
            .local_endpoint = local_endpoint,
        };
    }

    pub fn close(self: *const UdpSocket, io: std.Io) void {
        assert(@intFromPtr(self) != 0);
        assert(self.inner.address == .ip4);
        self.inner.close(io);
    }

    pub fn send_to(
        self: *const UdpSocket,
        io: std.Io,
        dest: Ipv4Endpoint,
        payload: []const u8,
    ) SendError!void {
        assert(@intFromPtr(self) != 0);
        assert(dest.port > 0);
        const dest_addr = dest.to_ip_address();
        try self.inner.send(io, &dest_addr, payload);
    }

    pub fn recv_from(
        self: *const UdpSocket,
        io: std.Io,
        buffer: []u8,
    ) RecvError!RecvResult {
        assert(@intFromPtr(self) != 0);
        assert(buffer.len > 0);
        const incoming = try self.inner.receive(io, buffer);
        const from = try Ipv4Endpoint.from_ip_address(incoming.from);
        assert(incoming.data.len <= buffer.len);
        return .{
            .from = from,
            .data = incoming.data,
            .truncated = incoming.flags.trunc,
        };
    }

    pub fn recv_from_timeout(
        self: *const UdpSocket,
        io: std.Io,
        buffer: []u8,
        timeout_ns: u64,
    ) RecvTimeoutError!RecvResult {
        assert(@intFromPtr(self) != 0);
        assert(buffer.len > 0);
        const timeout = std.Io.Timeout{
            .duration = .{
                .raw = .{ .nanoseconds = @intCast(timeout_ns) },
                .clock = .awake,
            },
        };
        const incoming = try self.inner.receiveTimeout(io, buffer, timeout);
        const from = try Ipv4Endpoint.from_ip_address(incoming.from);
        assert(incoming.data.len <= buffer.len);
        return .{
            .from = from,
            .data = incoming.data,
            .truncated = incoming.flags.trunc,
        };
    }
};

/// Applies UDP socket buffer sizing and PMTU options, propagating every OS error explicitly.
pub fn configure_socket(
    handle: std.Io.net.Socket.Handle,
    config: UdpSocketConfig,
) SocketOptError!void {
    if (config.recv_buffer_bytes) |requested_bytes| {
        try set_recv_buffer_size(handle, requested_bytes);
    }
    if (config.send_buffer_bytes) |requested_bytes| {
        try set_send_buffer_size(handle, requested_bytes);
    }
    if (config.omit_pmtu_discovery) {
        try set_omit_pmtu_discovery(handle);
    }
    assert(config.recv_buffer_bytes == null or config.recv_buffer_bytes.? > 0);
    assert(config.send_buffer_bytes == null or config.send_buffer_bytes.? > 0);
}

pub fn set_recv_buffer_size(
    handle: std.Io.net.Socket.Handle,
    requested_bytes: u32,
) SocketOptError!void {
    if (requested_bytes == 0 or requested_bytes > @as(u32, std.math.maxInt(c_int))) {
        return error.InvalidOption;
    }
    const req_val: c_int = @intCast(requested_bytes);
    try setsockopt_c_int(handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, req_val);
    const actual_val = try getsockopt_c_int(handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF);
    if (actual_val < 0 or @as(u32, @intCast(actual_val)) < requested_bytes) {
        return error.RecvBufferTooSmall;
    }
    assert(actual_val >= req_val);
    assert(requested_bytes > 0);
}

pub fn set_send_buffer_size(
    handle: std.Io.net.Socket.Handle,
    requested_bytes: u32,
) SocketOptError!void {
    if (requested_bytes == 0 or requested_bytes > @as(u32, std.math.maxInt(c_int))) {
        return error.InvalidOption;
    }
    const req_val: c_int = @intCast(requested_bytes);
    try setsockopt_c_int(handle, std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, req_val);
    const actual_val = try getsockopt_c_int(handle, std.posix.SOL.SOCKET, std.posix.SO.SNDBUF);
    if (actual_val < 0 or @as(u32, @intCast(actual_val)) < requested_bytes) {
        return error.SendBufferTooSmall;
    }
    assert(actual_val >= req_val);
    assert(requested_bytes > 0);
}

pub fn set_omit_pmtu_discovery(handle: std.Io.net.Socket.Handle) SocketOptError!void {
    if (comptime builtin.os.tag == .linux) {
        const omit: c_int = std.posix.IP.PMTUDISC_OMIT;
        try setsockopt_c_int(
            handle,
            std.posix.IPPROTO.IP,
            std.posix.IP.MTU_DISCOVER,
            omit,
        );
        assert(omit == std.posix.IP.PMTUDISC_OMIT);
        assert(std.posix.IP.MTU_DISCOVER != 0);
    } else {
        assert(builtin.os.tag != .linux);
        assert(@sizeOf(@TypeOf(handle)) > 0);
        return error.OptionUnsupported;
    }
}

fn setsockopt_c_int(
    fd: std.posix.fd_t,
    level: i32,
    optname: u32,
    value: c_int,
) SocketOptError!void {
    const val = value;
    const rc = std.posix.system.setsockopt(
        fd,
        level,
        optname,
        @ptrCast(&val),
        @sizeOf(c_int),
    );
    const err = std.posix.errno(rc);
    assert(@sizeOf(c_int) == @sizeOf(@TypeOf(val)));
    assert(level >= 0);
    return map_sockopt_errno(err);
}

fn getsockopt_c_int(
    fd: std.posix.fd_t,
    level: i32,
    optname: u32,
) SocketOptError!c_int {
    var val: c_int = 0;
    var opt_len: std.posix.socklen_t = @sizeOf(c_int);
    const rc = std.posix.system.getsockopt(
        fd,
        level,
        optname,
        @ptrCast(&val),
        &opt_len,
    );
    try map_sockopt_errno(std.posix.errno(rc));
    if (opt_len != @sizeOf(c_int)) return error.Unexpected;
    assert(opt_len == @sizeOf(c_int));
    assert(level >= 0);
    return val;
}

fn map_sockopt_errno(err: std.posix.E) SocketOptError!void {
    assert(@intFromEnum(std.posix.E.SUCCESS) == 0);
    assert(@intFromEnum(err) >= 0);
    return switch (err) {
        .SUCCESS => {},
        .BADF => error.BadFileDescriptor,
        .NOTSOCK => error.NotASocket,
        .INVAL => error.InvalidOption,
        .NOPROTOOPT => error.OptionUnsupported,
        .OPNOTSUPP => error.OptionUnsupported,
        .PERM => error.PermissionDenied,
        .NOMEM, .NOBUFS => error.SystemResources,
        else => error.Unexpected,
    };
}

test "udp socket localhost loopback roundtrip and timeout" {
    const io = std.testing.io;
    const cfg = UdpSocketConfig{
        .recv_buffer_bytes = 64 * 1024,
        .send_buffer_bytes = 64 * 1024,
        .omit_pmtu_discovery = (builtin.os.tag == .linux),
    };

    const receiver = try UdpSocket.bind(io, Ipv4Endpoint.loopback(0), cfg);
    defer receiver.close(io);
    try std.testing.expect(receiver.local_endpoint.port != 0);

    const sender = try UdpSocket.bind(io, Ipv4Endpoint.loopback(0), cfg);
    defer sender.close(io);
    try std.testing.expect(sender.local_endpoint.port != 0);

    const message = "zinx-raptorcast-udp-loopback-ok";
    try sender.send_to(io, receiver.local_endpoint, message);

    var recv_buf: [256]u8 = undefined;
    const received = try receiver.recv_from_timeout(
        io,
        &recv_buf,
        2 * std.time.ns_per_s,
    );
    try std.testing.expect(!received.truncated);
    try std.testing.expectEqualStrings(message, received.data);
    try std.testing.expectEqual(sender.local_endpoint.port, received.from.port);
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &received.from.ip);

    // Receiving again with a short timeout must propagate error.Timeout explicitly.
    try std.testing.expectError(
        error.Timeout,
        receiver.recv_from_timeout(io, &recv_buf, 10 * std.time.ns_per_ms),
    );
}

test "udp socket configuration propagates errors explicitly without panicking (DIV-014)" {
    const io = std.testing.io;

    // Invalid file descriptor propagates BadFileDescriptor instead of hitting unreachable.
    try std.testing.expectError(
        error.BadFileDescriptor,
        set_recv_buffer_size(-1, 64 * 1024),
    );
    try std.testing.expectError(
        error.InvalidOption,
        set_recv_buffer_size(-1, 0),
    );

    // Requesting a buffer larger than kernel rmem_max propagates RecvBufferTooSmall cleanly.
    const impossible_cfg = UdpSocketConfig{
        .recv_buffer_bytes = 1024 * 1024 * 1024,
        .send_buffer_bytes = null,
        .omit_pmtu_discovery = false,
    };
    const bind_res = UdpSocket.bind(io, Ipv4Endpoint.loopback(0), impossible_cfg);
    if (bind_res) |sock| {
        // Only if the host kernel actually granted >= 1 GiB rmem_max.
        sock.close(io);
    } else |err| {
        try std.testing.expect(
            err == error.RecvBufferTooSmall or
                err == error.SystemResources or
                err == error.PermissionDenied,
        );
    }
}
