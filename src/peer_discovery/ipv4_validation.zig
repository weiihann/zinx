const std = @import("std");
const stdx = @import("stdx");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const Ipv4Addr = [4]u8;

pub const SocketAddrV4 = struct {
    ip: Ipv4Addr,
    port: u16,

    pub fn init(ip: Ipv4Addr, port: u16) SocketAddrV4 {
        const addr = SocketAddrV4{
            .ip = ip,
            .port = port,
        };
        assert(addr.port == port);
        assert(std.mem.eql(u8, &addr.ip, &ip));
        return addr;
    }

    pub fn eql(self: SocketAddrV4, other: SocketAddrV4) bool {
        assert(self.ip.len == 4);
        assert(other.ip.len == 4);
        return self.port == other.port and std.mem.eql(u8, &self.ip, &other.ip);
    }
};

pub const IpCheckError = error{
    UnspecifiedIp,
    SpecialIp,
    PrivateIp,
    LoopbackIp,
    LinkLocalIp,
};

comptime {
    comptime_assert(@sizeOf(Ipv4Addr) == 4);
    comptime_assert(@sizeOf(SocketAddrV4) <= 8);
}

pub fn is_unspecified(ip: Ipv4Addr) bool {
    assert(ip.len == 4);
    // RFC 1122 "this host on this network" range: 0.0.0.0/8.
    const result = ip[0] == 0;
    assert(result == (ip[0] == 0));
    return result;
}

pub fn is_multicast(ip: Ipv4Addr) bool {
    assert(ip.len == 4);
    // Multicast range 224.0.0.0/4 (first octet 224..=239).
    const result = ip[0] >= 224 and ip[0] <= 239;
    assert(!result or (ip[0] & 0xf0) == 0xe0);
    return result;
}

pub fn is_broadcast(ip: Ipv4Addr) bool {
    assert(ip.len == 4);
    const result = ip[0] == 255 and ip[1] == 255 and ip[2] == 255 and ip[3] == 255;
    assert(!result or ip[0] == 255);
    return result;
}

pub fn is_documentation(ip: Ipv4Addr) bool {
    assert(ip.len == 4);
    // RFC 5737 documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24.
    const test_net_1 = ip[0] == 192 and ip[1] == 0 and ip[2] == 2;
    const test_net_2 = ip[0] == 198 and ip[1] == 51 and ip[2] == 100;
    const test_net_3 = ip[0] == 203 and ip[1] == 0 and ip[2] == 113;
    const result = test_net_1 or test_net_2 or test_net_3;
    assert(!result or ip[0] == 192 or ip[0] == 198 or ip[0] == 203);
    return result;
}

pub fn is_loopback(ip: Ipv4Addr) bool {
    assert(ip.len == 4);
    // Loopback range 127.0.0.0/8.
    const result = ip[0] == 127;
    assert(result == (ip[0] == 127));
    return result;
}

pub fn is_private(ip: Ipv4Addr) bool {
    assert(ip.len == 4);
    // RFC 1918 private ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.
    const class_a = ip[0] == 10;
    const class_b = ip[0] == 172 and ip[1] >= 16 and ip[1] <= 31;
    const class_c = ip[0] == 192 and ip[1] == 168;
    const result = class_a or class_b or class_c;
    assert(!result or ip[0] == 10 or ip[0] == 172 or ip[0] == 192);
    return result;
}

pub fn is_link_local(ip: Ipv4Addr) bool {
    assert(ip.len == 4);
    // RFC 3927 link-local range: 169.254.0.0/16.
    const result = ip[0] == 169 and ip[1] == 254;
    assert(!result or ip[0] == 169);
    return result;
}

pub fn is_cgnat(ip: Ipv4Addr) bool {
    assert(ip.len == 4);
    // RFC 6598 shared address space (CGNAT): 100.64.0.0/10.
    const result = ip[0] == 100 and ip[1] >= 64 and ip[1] <= 127;
    assert(!result or (ip[1] & 0xc0) == 64);
    return result;
}

pub fn is_benchmarking(ip: Ipv4Addr) bool {
    assert(ip.len == 4);
    // RFC 2544 benchmarking range: 198.18.0.0/15.
    const result = ip[0] == 198 and (ip[1] == 18 or ip[1] == 19);
    assert(!result or (ip[1] & 0xfe) == 18);
    return result;
}

pub fn is_reserved(ip: Ipv4Addr) bool {
    assert(ip.len == 4);
    // RFC 1112 reserved future-use range: 240.0.0.0/4.
    const result = ip[0] >= 240;
    assert(!result or (ip[0] & 0xf0) == 0xf0);
    return result;
}

/// Validates a peer IPv4 address against local IPv4 class rules matching
/// `monad-peer-discovery/src/ipv4_validation.rs` plus `DIV-021` non-routable rejections.
pub fn validate_ipv4(peer_ip: Ipv4Addr, self_ip: Ipv4Addr) IpCheckError!void {
    assert(peer_ip.len == 4);
    assert(self_ip.len == 4);

    if (is_unspecified(peer_ip)) {
        return error.UnspecifiedIp;
    }
    if (is_multicast(peer_ip)) {
        return error.SpecialIp;
    }
    if (is_broadcast(peer_ip)) {
        return error.SpecialIp;
    }
    if (is_documentation(peer_ip)) {
        return error.SpecialIp;
    }
    if (is_cgnat(peer_ip) or is_benchmarking(peer_ip) or is_reserved(peer_ip)) {
        return error.SpecialIp;
    }
    if (is_loopback(peer_ip) and !is_loopback(self_ip)) {
        return error.LoopbackIp;
    }
    if (is_private(peer_ip) and !is_private(self_ip)) {
        return error.PrivateIp;
    }
    if (is_link_local(peer_ip) and !is_link_local(self_ip)) {
        return error.LinkLocalIp;
    }

    assert(!is_unspecified(peer_ip));
    assert(!is_multicast(peer_ip));
    assert(!is_broadcast(peer_ip));
    assert(!is_documentation(peer_ip));
    assert(!is_cgnat(peer_ip));
    assert(!is_benchmarking(peer_ip));
    assert(!is_reserved(peer_ip));
}

pub fn validate_socket_ipv4_address(
    socket_address: SocketAddrV4,
    self_address: SocketAddrV4,
) IpCheckError!void {
    assert(socket_address.ip.len == 4);
    assert(self_address.ip.len == 4);
    return validate_ipv4(socket_address.ip, self_address.ip);
}

test "ipv4 validation matrix matches monad-peer-discovery rules" {
    const public_self = SocketAddrV4.init(.{ 45, 22, 13, 14 }, 8080);

    try std.testing.expectError(
        error.UnspecifiedIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 0, 0, 0, 0 }, 8080), public_self),
    );
    try std.testing.expectError(
        error.UnspecifiedIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 0, 1, 2, 3 }, 8080), public_self),
    );
    try std.testing.expectError(
        error.SpecialIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 224, 0, 0, 1 }, 8080), public_self),
    );
    try std.testing.expectError(
        error.SpecialIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 255, 255, 255, 255 }, 8080), public_self),
    );
    try std.testing.expectError(
        error.SpecialIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 192, 0, 2, 1 }, 8080), public_self),
    );
    try std.testing.expectError(
        error.SpecialIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 198, 51, 100, 1 }, 8080), public_self),
    );
    try std.testing.expectError(
        error.SpecialIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 203, 0, 113, 1 }, 8080), public_self),
    );

    // Loopback: rejected from public self, allowed from loopback self.
    try std.testing.expectError(
        error.LoopbackIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 127, 0, 0, 1 }, 8080), public_self),
    );
    try validate_socket_ipv4_address(
        SocketAddrV4.init(.{ 127, 0, 0, 1 }, 8080),
        SocketAddrV4.init(.{ 127, 0, 0, 2 }, 8080),
    );

    // Private: rejected from public self, allowed across RFC 1918 ranges when self is private.
    try std.testing.expectError(
        error.PrivateIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 10, 0, 0, 1 }, 8080), public_self),
    );
    try std.testing.expectError(
        error.PrivateIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 172, 16, 0, 1 }, 8080), public_self),
    );
    try std.testing.expectError(
        error.PrivateIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 192, 168, 1, 1 }, 8080), public_self),
    );
    try validate_socket_ipv4_address(
        SocketAddrV4.init(.{ 10, 0, 0, 1 }, 8080),
        SocketAddrV4.init(.{ 10, 0, 0, 2 }, 8080),
    );
    // 172.15.x.x and 172.32.x.x are public, not private.
    try validate_socket_ipv4_address(SocketAddrV4.init(.{ 172, 15, 0, 1 }, 8080), public_self);
    try validate_socket_ipv4_address(SocketAddrV4.init(.{ 172, 32, 0, 1 }, 8080), public_self);

    // Link-local: rejected from public self, allowed from link-local self.
    try std.testing.expectError(
        error.LinkLocalIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 169, 254, 1, 1 }, 8080), public_self),
    );
    try validate_socket_ipv4_address(
        SocketAddrV4.init(.{ 169, 254, 1, 1 }, 8080),
        SocketAddrV4.init(.{ 169, 254, 1, 2 }, 8080),
    );

    // Public peer with public self is valid.
    try validate_socket_ipv4_address(SocketAddrV4.init(.{ 45, 22, 13, 15 }, 8080), public_self);
}

test "DIV-021 rejects CGNAT, benchmarking, and reserved future-use IPv4 ranges" {
    const public_self = SocketAddrV4.init(.{ 45, 22, 13, 14 }, 8080);

    try std.testing.expectError(
        error.SpecialIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 100, 64, 0, 1 }, 8080), public_self),
    );
    try std.testing.expectError(
        error.SpecialIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 100, 127, 255, 254 }, 8080), public_self),
    );
    try validate_socket_ipv4_address(SocketAddrV4.init(.{ 100, 63, 255, 255 }, 8080), public_self);
    try validate_socket_ipv4_address(SocketAddrV4.init(.{ 100, 128, 0, 1 }, 8080), public_self);

    try std.testing.expectError(
        error.SpecialIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 198, 18, 0, 1 }, 8080), public_self),
    );
    try std.testing.expectError(
        error.SpecialIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 198, 19, 255, 254 }, 8080), public_self),
    );
    try validate_socket_ipv4_address(SocketAddrV4.init(.{ 198, 17, 255, 255 }, 8080), public_self);
    try validate_socket_ipv4_address(SocketAddrV4.init(.{ 198, 20, 0, 1 }, 8080), public_self);

    try std.testing.expectError(
        error.SpecialIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 240, 0, 0, 1 }, 8080), public_self),
    );
    try std.testing.expectError(
        error.SpecialIp,
        validate_socket_ipv4_address(SocketAddrV4.init(.{ 255, 255, 255, 254 }, 8080), public_self),
    );
}
