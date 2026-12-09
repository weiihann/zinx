const std = @import("std");
const stdx = @import("stdx");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;
const StaticAllocator = stdx.StaticAllocator;

pub const tcp_framing = @import("dataplane/tcp_framing.zig");
pub const pacing = @import("dataplane/pacing.zig");
pub const addrlist = @import("dataplane/addrlist.zig");
pub const socket = @import("dataplane/socket.zig");
pub const io_uring = @import("dataplane/io_uring.zig");

pub const TcpMsgHdr = tcp_framing.TcpMsgHdr;
pub const StreamFramer = tcp_framing.StreamFramer;
pub const PacingQueue = pacing.PacingQueue;
pub const UdpPriority = pacing.UdpPriority;
pub const PeerAddr = pacing.PeerAddr;
pub const Packet = pacing.Packet;
pub const Scheduled = pacing.Scheduled;
pub const Addrlist = addrlist.Addrlist;
pub const AddrStatus = addrlist.Status;
pub const Ipv4Addr = addrlist.Ipv4Addr;
pub const UdpSocket = socket.UdpSocket;
pub const UdpSocketConfig = socket.UdpSocketConfig;
pub const Ipv4Endpoint = socket.Ipv4Endpoint;
pub const IoUringRuntime = io_uring.IoUringRuntime;
pub const IoUringConfig = io_uring.IoUringConfig;
pub const UdpChannel = io_uring.UdpChannel;
pub const CompletionEvent = io_uring.CompletionEvent;

comptime {
    comptime_assert(tcp_framing.header_bytes == 16);
    comptime_assert(tcp_framing.header_magic == 0x434e5353);
    comptime_assert(tcp_framing.tcp_message_bytes_max == 3 * 1024 * 1024);
    comptime_assert(pacing.packet_overhead_bytes == 28);
    comptime_assert(pacing.max_catch_up_ns == 5 * 1_000_000);
    comptime_assert(addrlist.default_ban_duration_ns == 5 * 60 * 1_000_000_000);
}

test {
    _ = tcp_framing;
    _ = pacing;
    _ = addrlist;
    _ = socket;
    _ = io_uring;
}

test "dataplane components operate end-to-end under a single sealed StaticAllocator" {
    var backing: [128 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    var framer: StreamFramer = undefined;
    try framer.init(gpa, 2048);

    var queue: PacingQueue = undefined;
    try queue.init(gpa, .{
        .global_bytes_per_sec = 10_000,
        .peer_bytes_per_sec = 5_000,
        .queued_bytes_max = 8192,
        .peers_max = 16,
        .items_max = 64,
    });

    var addrs: Addrlist = undefined;
    try addrs.init(gpa, .{
        .entries_max = 32,
        .ban_duration_ns = addrlist.default_ban_duration_ns,
    });

    // Seal static allocator: any subsequent allocation or free will fail an assertion.
    static_alloc.seal();
    try std.testing.expect(static_alloc.is_sealed());
    assert(static_alloc.bytes_used() > 0);
    assert(static_alloc.bytes_remaining() < backing.len);

    // 1. Trust and temporarily ban a peer, verifying ban precedence and clean expiry.
    const peer_ip: Ipv4Addr = .{ 127, 0, 0, 1 };
    try addrs.add_trusted(peer_ip);
    try std.testing.expectEqual(AddrStatus.trusted, addrs.status(peer_ip, 0));

    try addrs.ban(peer_ip, 1_000);
    try std.testing.expectEqual(AddrStatus.banned, addrs.status(peer_ip, 1_000));
    const after_expiry = 1_000 + addrlist.default_ban_duration_ns;
    try std.testing.expectEqual(AddrStatus.trusted, addrs.status(peer_ip, after_expiry));

    // 2. Frame a TCP message, feed it incrementally, and schedule the decoded payload via pacing.
    var wire_buf: [128]u8 = undefined;
    const payload = "monad-dataplane-sealed-test-payload";
    const framed = try tcp_framing.encode_frame(payload, &wire_buf);

    const part1 = try framer.feed(framed[0..10]);
    try std.testing.expect(part1.frame == null);
    const part2 = try framer.feed(framed[10..]);
    try std.testing.expectEqualStrings(payload, part2.frame.?);

    const pkt = Packet{
        .id = 42,
        .payload_offset = 0,
        .payload_bytes = @intCast(part2.frame.?.len),
        .stride_bytes = 16,
    };
    const peer = PeerAddr{ .ip = peer_ip, .port = 9000 };
    try queue.enqueue(peer, .high, &pkt);

    // 3. Transmit paced chunks over a real localhost UDP socket and reassemble on receiver.
    const io = std.testing.io;
    const sock_cfg = UdpSocketConfig{
        .recv_buffer_bytes = 64 * 1024,
        .send_buffer_bytes = 64 * 1024,
        .omit_pmtu_discovery = false,
    };
    const receiver = try UdpSocket.bind(io, Ipv4Endpoint.loopback(0), sock_cfg);
    defer receiver.close(io);
    const sender = try UdpSocket.bind(io, Ipv4Endpoint.loopback(0), sock_cfg);
    defer sender.close(io);

    var reassembled: [128]u8 = undefined;
    var reassembled_len: u32 = 0;
    var now_ns: u64 = 0;
    var rounds: u32 = 0;
    while (rounds < 16 and !queue.is_empty()) : (rounds += 1) {
        now_ns = queue.next_wakeup_ns(now_ns).?;
        var sched = queue.dequeue(now_ns, 64).?;
        const start = sched.packet.payload_offset;
        const end = start + sched.batch_bytes;
        try sender.send_to(io, receiver.local_endpoint, payload[start..end]);

        var recv_buf: [64]u8 = undefined;
        const recvd = try receiver.recv_from_timeout(io, &recv_buf, 2 * std.time.ns_per_s);
        @memcpy(reassembled[reassembled_len .. reassembled_len + recvd.data.len], recvd.data);
        reassembled_len += @intCast(recvd.data.len);

        if (sched.advance_chunk()) {
            try queue.requeue(&sched);
        }
    }

    try std.testing.expectEqual(@as(u32, 3), rounds);
    try std.testing.expectEqualStrings(payload, reassembled[0..reassembled_len]);
    try std.testing.expectEqual(@as(u64, 3), queue.metrics.messages_dequeued);
}
