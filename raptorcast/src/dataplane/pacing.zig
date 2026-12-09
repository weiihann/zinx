const std = @import("std");
const stdx = @import("stdx");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;
const StaticAllocator = stdx.StaticAllocator;

/// Wire-accurate UDP pacing constants matching `monad-dataplane/src/pacing.rs`.
pub const ipv4_header_bytes: u16 = 20;
pub const udp_header_bytes: u16 = 8;
pub const packet_overhead_bytes: u64 = ipv4_header_bytes + udp_header_bytes;
pub const max_catch_up_ns: u64 = 5 * 1_000_000;
pub const priority_count: u8 = 2;
const none_index: u32 = std.math.maxInt(u32);

comptime {
    comptime_assert(ipv4_header_bytes == 20);
    comptime_assert(udp_header_bytes == 8);
    comptime_assert(packet_overhead_bytes == 28);
    comptime_assert(max_catch_up_ns == 5_000_000);
    comptime_assert(priority_count == 2);
    // Guarantee `bytes * ns_per_s + denom` cannot overflow u128 in `advance_ns`.
    comptime_assert(
        (@as(u128, std.math.maxInt(u64)) * @as(u128, std.time.ns_per_s)) +
            @as(u128, std.math.maxInt(u64)) < std.math.maxInt(u128),
    );
}

pub const UdpPriority = enum(u8) {
    high = 0,
    regular = 1,
};

pub const PeerAddr = struct {
    ip: [4]u8,
    port: u16,

    pub fn eql(a: PeerAddr, b: PeerAddr) bool {
        const ip_eq = std.mem.eql(u8, &a.ip, &b.ip);
        const port_eq = a.port == b.port;
        const a_ip = std.mem.readInt(u32, &a.ip, .big);
        const b_ip = std.mem.readInt(u32, &b.ip, .big);
        assert(ip_eq == (a_ip == b_ip));
        assert((ip_eq and port_eq) == (a.port == b.port and a_ip == b_ip));
        return ip_eq and port_eq;
    }

    pub fn order(a: PeerAddr, b: PeerAddr) std.math.Order {
        const a_ip = std.mem.readInt(u32, &a.ip, .big);
        const b_ip = std.mem.readInt(u32, &b.ip, .big);
        const result = switch (std.math.order(a_ip, b_ip)) {
            .eq => std.math.order(a.port, b.port),
            else => |ord| ord,
        };
        assert((result == .eq) == eql(a, b));
        if (result == .lt) assert(a_ip < b_ip or (a_ip == b_ip and a.port < b.port));
        return result;
    }

    pub fn hash(self: PeerAddr) u32 {
        const ip_u32 = std.mem.readInt(u32, &self.ip, .big);
        var h: u64 = (@as(u64, ip_u32) << 16) | @as(u64, self.port);
        h ^= h >> 30;
        h *%= 0xbf58476d1ce4e5b9;
        h ^= h >> 27;
        h *%= 0x94d049bb133111eb;
        h ^= h >> 31;
        const result: u32 = @truncate(h);
        assert(result == @as(u32, @truncate(h)));
        assert(self.port == @as(u16, @truncate((@as(u64, ip_u32) << 16) | @as(u64, self.port))));
        return result;
    }
};

/// Payload descriptor tracked by `PacingQueue` without owning heap buffers.
/// Setting `stride_bytes == 0` sends the full remaining `payload_bytes` in one burst.
pub const Packet = struct {
    id: u64,
    payload_offset: u32,
    payload_bytes: u32,
    stride_bytes: u16,

    pub fn queued_bytes(self: *const Packet) u32 {
        assert(@intFromPtr(self) != 0);
        const bytes = self.payload_bytes;
        assert(bytes == self.payload_bytes);
        return bytes;
    }

    pub fn next_payload_bytes(self: *const Packet) u32 {
        assert(@intFromPtr(self) != 0);
        const next_bytes: u32 = if (self.stride_bytes == 0)
            self.payload_bytes
        else
            @min(self.payload_bytes, @as(u32, self.stride_bytes));
        assert(next_bytes <= self.payload_bytes);
        return next_bytes;
    }

    pub fn next_pacing_bytes(self: *const Packet) u64 {
        const payload = self.next_payload_bytes();
        const total = @as(u64, payload) +| packet_overhead_bytes;
        assert(total >= packet_overhead_bytes);
        assert(total >= @as(u64, payload));
        return total;
    }
};

/// One dequeued transmission unit, retaining priority and FIFO order for stride requeuing.
pub const Scheduled = struct {
    peer: PeerAddr,
    packet: Packet,
    batch_bytes: u32,
    priority: UdpPriority,
    order: u64,

    /// Advances the packet window by `batch_bytes` and reports whether bytes remain.
    pub fn advance_chunk(self: *Scheduled) bool {
        assert(self.batch_bytes <= self.packet.payload_bytes);
        assert(self.packet.payload_offset <= std.math.maxInt(u32) - self.batch_bytes);

        self.packet.payload_offset += self.batch_bytes;
        self.packet.payload_bytes -= self.batch_bytes;
        return self.packet.payload_bytes > 0;
    }
};

pub const Options = struct {
    global_bytes_per_sec: u64,
    peer_bytes_per_sec: u64,
    queued_bytes_max: u64,
    peers_max: u32,
    items_max: u32,
};

pub const Metrics = struct {
    peers_active: u64 = 0,
    queued_bytes_total: u64 = 0,
    queued_bytes_high: u64 = 0,
    queued_bytes_regular: u64 = 0,
    messages_enqueued: u64 = 0,
    messages_dequeued: u64 = 0,
    messages_dropped: u64 = 0,
    memory_limit_drops: u64 = 0,
    capacity_drops: u64 = 0,
    tombstones_expired: u64 = 0,
};

pub const EnqueueError = error{
    MemoryLimitExceeded,
    ItemCapacityFull,
    PeerCapacityFull,
};

const PeerState = enum(u8) {
    free,
    waiting,
    ready,
};

const PeerSlot = struct {
    state: PeerState,
    addr: PeerAddr,
    next_at_ns: u64,
    ready_heap_pos: u32,
    heads: [priority_count]u32,
    tails: [priority_count]u32,
    item_count: u32,
    next_free: u32,
};

const ItemSlot = struct {
    in_use: bool,
    priority: UdpPriority,
    order: u64,
    packet: Packet,
    queued_bytes: u32,
    prev: u32,
    next: u32,
};

const QueueMemory = struct {
    limit: u64,
    used: u64,
};

/// Static-memory dual global and per-peer UDP pacing queue with injectable monotonic time.
pub const PacingQueue = struct {
    peers: []PeerSlot,
    peer_hash: []u32,
    wait_heap: []u32,
    ready_heap: []u32,
    items: []ItemSlot,
    peers_max: u32,
    peer_hash_mask: u32,
    items_max: u32,
    wait_len: u32,
    ready_len: u32,
    free_peer_head: u32,
    free_item_head: u32,
    pending_count: u32,
    global_bytes_per_sec: u64,
    peer_bytes_per_sec: u64,
    service_at_ns: u64,
    memory: [priority_count]QueueMemory,
    next_order: u64,
    metrics: Metrics,

    pub fn init(
        target: *PacingQueue,
        gpa: std.mem.Allocator,
        options: Options,
    ) error{OutOfMemory}!void {
        assert(options.global_bytes_per_sec > 0);
        assert(options.peer_bytes_per_sec > 0);
        assert(options.queued_bytes_max > 0);
        assert(options.peers_max > 0);
        assert(options.items_max > 0);
        assert(options.peers_max <= (std.math.maxInt(u32) / 4));

        const hash_cap: u32 = next_pow2_u32(options.peers_max * 2);
        assert(std.math.isPowerOfTwo(hash_cap));
        assert(hash_cap >= options.peers_max * 2);

        const peers = try gpa.alloc(PeerSlot, options.peers_max);
        const peer_hash = try gpa.alloc(u32, hash_cap);
        const wait_heap = try gpa.alloc(u32, options.peers_max);
        const ready_heap = try gpa.alloc(u32, options.peers_max);
        const items = try gpa.alloc(ItemSlot, options.items_max);

        target.* = .{
            .peers = peers,
            .peer_hash = peer_hash,
            .wait_heap = wait_heap,
            .ready_heap = ready_heap,
            .items = items,
            .peers_max = options.peers_max,
            .peer_hash_mask = hash_cap - 1,
            .items_max = options.items_max,
            .wait_len = 0,
            .ready_len = 0,
            .free_peer_head = 0,
            .free_item_head = 0,
            .pending_count = 0,
            .global_bytes_per_sec = options.global_bytes_per_sec,
            .peer_bytes_per_sec = options.peer_bytes_per_sec,
            .service_at_ns = 0,
            .memory = [_]QueueMemory{.{
                .limit = options.queued_bytes_max,
                .used = 0,
            }} ** priority_count,
            .next_order = 0,
            .metrics = .{},
        };

        target.init_pools();
        assert(target.pending_count == 0);
        assert(target.wait_len == 0);
    }

    fn init_pools(self: *PacingQueue) void {
        assert(self.peers.len == self.peers_max);
        assert(self.items.len == self.items_max);

        @memset(self.peer_hash, none_index);
        for (self.peers, 0..) |*slot, idx| {
            const next_idx: u32 = if (idx + 1 < self.peers_max)
                @intCast(idx + 1)
            else
                none_index;
            slot.* = .{
                .state = .free,
                .addr = .{ .ip = .{ 0, 0, 0, 0 }, .port = 0 },
                .next_at_ns = 0,
                .ready_heap_pos = none_index,
                .heads = .{ none_index, none_index },
                .tails = .{ none_index, none_index },
                .item_count = 0,
                .next_free = next_idx,
            };
        }

        for (self.items, 0..) |*slot, idx| {
            const next_idx: u32 = if (idx + 1 < self.items_max)
                @intCast(idx + 1)
            else
                none_index;
            slot.* = .{
                .in_use = false,
                .priority = .regular,
                .order = 0,
                .packet = .{ .id = 0, .payload_offset = 0, .payload_bytes = 0, .stride_bytes = 0 },
                .queued_bytes = 0,
                .prev = none_index,
                .next = next_idx,
            };
        }
    }

    pub fn len(self: *const PacingQueue) u32 {
        assert(self.pending_count <= self.items_max);
        assert(self.wait_len + self.ready_len <= self.peers_max);
        return self.pending_count;
    }

    pub fn is_empty(self: *const PacingQueue) bool {
        assert(self.pending_count <= self.items_max);
        assert(self.wait_len + self.ready_len <= self.peers_max);
        return self.pending_count == 0;
    }

    pub fn next_wakeup_ns(self: *const PacingQueue, now_ns: u64) ?u64 {
        assert(self.wait_len <= self.peers_max);
        assert(self.ready_len <= self.peers_max);

        const scheduled_at = if (self.ready_len == 0) blk: {
            if (self.wait_len == 0) return null;
            const earliest_peer = self.peers[self.wait_heap[0]];
            assert(earliest_peer.state == .waiting);
            break :blk @max(self.service_at_ns, earliest_peer.next_at_ns);
        } else self.service_at_ns;

        return @max(scheduled_at, now_ns);
    }

    pub fn enqueue(
        self: *PacingQueue,
        addr: PeerAddr,
        priority: UdpPriority,
        packet: *const Packet,
    ) EnqueueError!void {
        assert(@intFromPtr(packet) != 0);
        const order = self.next_order;
        try self.enqueue_inner(addr, priority, packet, order);
        self.next_order +%= 1;
        assert(self.pending_count > 0);
    }

    /// Re-enqueues a partially transmitted message preserving its original priority and FIFO order.
    pub fn requeue(self: *PacingQueue, scheduled: *const Scheduled) EnqueueError!void {
        assert(@intFromPtr(scheduled) != 0);
        assert(scheduled.packet.payload_bytes > 0);
        try self.enqueue_inner(
            scheduled.peer,
            scheduled.priority,
            &scheduled.packet,
            scheduled.order,
        );
    }

    fn enqueue_inner(
        self: *PacingQueue,
        addr: PeerAddr,
        priority: UdpPriority,
        packet: *const Packet,
        order: u64,
    ) EnqueueError!void {
        const prio_idx: u8 = @intFromEnum(priority);
        const queued_bytes: u32 = packet.queued_bytes();
        const mem = &self.memory[prio_idx];
        if (@as(u64, queued_bytes) > mem.limit -| mem.used) {
            self.metrics.messages_dropped +|= 1;
            self.metrics.memory_limit_drops +|= 1;
            return error.MemoryLimitExceeded;
        }
        if (self.free_item_head == none_index) {
            self.metrics.messages_dropped +|= 1;
            self.metrics.capacity_drops +|= 1;
            return error.ItemCapacityFull;
        }

        const existing_peer = self.hash_find(addr);
        if (existing_peer == none_index and self.free_peer_head == none_index) {
            self.metrics.messages_dropped +|= 1;
            self.metrics.capacity_drops +|= 1;
            return error.PeerCapacityFull;
        }

        const item_idx = self.alloc_item(priority, order, packet, queued_bytes);
        if (existing_peer != none_index) {
            self.peer_insert_item(existing_peer, item_idx);
            if (self.peers[existing_peer].state == .ready) {
                self.ready_heap_sift_up(self.peers[existing_peer].ready_heap_pos);
            }
        } else {
            const peer_idx = self.alloc_peer(addr);
            self.peer_insert_item(peer_idx, item_idx);
            self.wait_heap_push(peer_idx);
        }

        mem.used += @as(u64, queued_bytes);
        self.pending_count += 1;
        self.metrics.messages_enqueued +|= 1;
        self.metrics.queued_bytes_total +|= @as(u64, queued_bytes);
        if (priority == .high) {
            self.metrics.queued_bytes_high +|= @as(u64, queued_bytes);
        } else {
            self.metrics.queued_bytes_regular +|= @as(u64, queued_bytes);
        }
        assert(self.pending_count <= self.items_max);
        assert(mem.used <= mem.limit);
    }

    pub fn dequeue(self: *PacingQueue, now_ns: u64, max_bytes: u32) ?Scheduled {
        self.prepare(now_ns);
        if (self.ready_len == 0) return null;

        const peer_idx = self.ready_heap[0];
        const top_idx = self.peer_top_item(peer_idx);
        assert(top_idx != none_index);

        const next_bytes = self.items[top_idx].packet.next_payload_bytes();
        if (next_bytes > max_bytes) return null;

        const popped_peer = self.ready_heap_pop();
        assert(popped_peer == peer_idx);
        const popped_item = self.peer_pop_top_item(peer_idx);
        assert(popped_item == top_idx);

        const slot = self.items[popped_item];
        self.free_item(popped_item);

        const pacing_bytes = slot.packet.next_pacing_bytes();
        const peer = &self.peers[peer_idx];
        peer.next_at_ns = advance_ns(self.service_at_ns, pacing_bytes, self.peer_bytes_per_sec);
        self.service_at_ns = advance_ns(
            self.service_at_ns,
            pacing_bytes,
            self.global_bytes_per_sec,
        );
        peer.state = .waiting;
        self.wait_heap_push(peer_idx);

        self.account_dequeue(slot.priority, slot.queued_bytes);
        return .{
            .peer = peer.addr,
            .packet = slot.packet,
            .batch_bytes = next_bytes,
            .priority = slot.priority,
            .order = slot.order,
        };
    }

    fn account_dequeue(self: *PacingQueue, priority: UdpPriority, queued_bytes: u32) void {
        const prio_idx: u8 = @intFromEnum(priority);
        assert(self.memory[prio_idx].used >= @as(u64, queued_bytes));
        assert(self.pending_count > 0);

        self.memory[prio_idx].used -|= @as(u64, queued_bytes);
        self.pending_count -= 1;
        self.metrics.messages_dequeued +|= 1;
        self.metrics.queued_bytes_total -|= @as(u64, queued_bytes);
        if (priority == .high) {
            self.metrics.queued_bytes_high -|= @as(u64, queued_bytes);
        } else {
            self.metrics.queued_bytes_regular -|= @as(u64, queued_bytes);
        }
    }

    /// Promotes eligible waiting peers to ready and reaps expired peer tombstones.
    pub fn prepare(self: *PacingQueue, now_ns: u64) void {
        assert(self.wait_len <= self.peers_max);
        assert(self.ready_len <= self.peers_max);

        if (now_ns -| self.service_at_ns > max_catch_up_ns) {
            self.service_at_ns = @max(self.service_at_ns, now_ns);
        } else if (self.ready_len == 0) {
            const target_ns = if (self.wait_len > 0)
                @min(self.peers[self.wait_heap[0]].next_at_ns, now_ns)
            else
                now_ns;
            self.service_at_ns = @max(self.service_at_ns, target_ns);
        }

        var promoted: u32 = 0;
        while (promoted < self.peers_max and self.wait_len > 0) : (promoted += 1) {
            const peer_idx = self.wait_heap[0];
            if (self.peers[peer_idx].next_at_ns > self.service_at_ns) break;

            const popped = self.wait_heap_pop();
            assert(popped == peer_idx);
            if (self.peers[peer_idx].item_count > 0) {
                self.peers[peer_idx].state = .ready;
                self.ready_heap_push(peer_idx);
            } else {
                self.free_peer(peer_idx);
                self.metrics.tombstones_expired +|= 1;
            }
        }
        assert(promoted <= self.peers_max);
    }

    fn alloc_item(
        self: *PacingQueue,
        priority: UdpPriority,
        order: u64,
        packet: *const Packet,
        queued_bytes: u32,
    ) u32 {
        assert(self.free_item_head != none_index);
        const idx = self.free_item_head;
        assert(idx < self.items_max);
        assert(!self.items[idx].in_use);

        self.free_item_head = self.items[idx].next;
        self.items[idx] = .{
            .in_use = true,
            .priority = priority,
            .order = order,
            .packet = packet.*,
            .queued_bytes = queued_bytes,
            .prev = none_index,
            .next = none_index,
        };
        return idx;
    }

    fn free_item(self: *PacingQueue, idx: u32) void {
        assert(idx < self.items_max);
        assert(self.items[idx].in_use);

        self.items[idx].in_use = false;
        self.items[idx].prev = none_index;
        self.items[idx].next = self.free_item_head;
        self.free_item_head = idx;
    }

    fn alloc_peer(self: *PacingQueue, addr: PeerAddr) u32 {
        assert(self.free_peer_head != none_index);
        const idx = self.free_peer_head;
        assert(idx < self.peers_max);
        assert(self.peers[idx].state == .free);

        self.free_peer_head = self.peers[idx].next_free;
        self.peers[idx] = .{
            .state = .waiting,
            .addr = addr,
            .next_at_ns = self.service_at_ns,
            .ready_heap_pos = none_index,
            .heads = .{ none_index, none_index },
            .tails = .{ none_index, none_index },
            .item_count = 0,
            .next_free = none_index,
        };
        self.hash_insert(addr, idx);
        self.metrics.peers_active +|= 1;
        return idx;
    }

    fn free_peer(self: *PacingQueue, idx: u32) void {
        assert(idx < self.peers_max);
        assert(self.peers[idx].state != .free);
        assert(self.peers[idx].item_count == 0);

        self.hash_remove(self.peers[idx].addr, idx);
        self.peers[idx].state = .free;
        self.peers[idx].ready_heap_pos = none_index;
        self.peers[idx].next_free = self.free_peer_head;
        self.free_peer_head = idx;
        self.metrics.peers_active -|= 1;
    }

    fn peer_top_item(self: *const PacingQueue, peer_idx: u32) u32 {
        assert(peer_idx < self.peers_max);
        const peer = &self.peers[peer_idx];
        assert(peer.state != .free);

        if (peer.heads[@intFromEnum(UdpPriority.high)] != none_index) {
            return peer.heads[@intFromEnum(UdpPriority.high)];
        }
        return peer.heads[@intFromEnum(UdpPriority.regular)];
    }

    fn peer_insert_item(self: *PacingQueue, peer_idx: u32, item_idx: u32) void {
        assert(peer_idx < self.peers_max);
        assert(item_idx < self.items_max);

        const peer = &self.peers[peer_idx];
        const prio: u8 = @intFromEnum(self.items[item_idx].priority);
        const head = peer.heads[prio];
        const tail = peer.tails[prio];
        const order = self.items[item_idx].order;

        if (head == none_index) {
            peer.heads[prio] = item_idx;
            peer.tails[prio] = item_idx;
        } else if (order >= self.items[tail].order) {
            self.items[tail].next = item_idx;
            self.items[item_idx].prev = tail;
            peer.tails[prio] = item_idx;
        } else if (order <= self.items[head].order) {
            self.items[item_idx].next = head;
            self.items[head].prev = item_idx;
            peer.heads[prio] = item_idx;
        } else {
            self.peer_insert_item_middle(head, item_idx);
        }
        peer.item_count += 1;
    }

    fn peer_insert_item_middle(self: *PacingQueue, head: u32, item_idx: u32) void {
        assert(head != none_index);
        assert(item_idx < self.items_max);

        const order = self.items[item_idx].order;
        var cur = head;
        var steps: u32 = 0;
        while (steps < self.items_max and cur != none_index) : (steps += 1) {
            if (order < self.items[cur].order) {
                const prev = self.items[cur].prev;
                assert(prev != none_index);
                self.items[prev].next = item_idx;
                self.items[item_idx].prev = prev;
                self.items[item_idx].next = cur;
                self.items[cur].prev = item_idx;
                return;
            }
            cur = self.items[cur].next;
        }
        unreachable;
    }

    fn peer_pop_top_item(self: *PacingQueue, peer_idx: u32) u32 {
        assert(peer_idx < self.peers_max);
        const peer = &self.peers[peer_idx];
        assert(peer.item_count > 0);

        const prio: u8 = if (peer.heads[0] != none_index) 0 else 1;
        const head = peer.heads[prio];
        assert(head != none_index);

        const next = self.items[head].next;
        peer.heads[prio] = next;
        if (next != none_index) {
            self.items[next].prev = none_index;
        } else {
            peer.tails[prio] = none_index;
        }
        self.items[head].prev = none_index;
        self.items[head].next = none_index;
        peer.item_count -= 1;
        return head;
    }

    fn hash_find(self: *const PacingQueue, addr: PeerAddr) u32 {
        assert(self.peer_hash.len == @as(usize, self.peer_hash_mask) + 1);
        var slot: u32 = addr.hash() & self.peer_hash_mask;
        var probes: u32 = 0;
        while (probes <= self.peer_hash_mask) : (probes += 1) {
            const peer_idx = self.peer_hash[slot];
            if (peer_idx == none_index) return none_index;
            if (self.peers[peer_idx].addr.eql(addr)) return peer_idx;
            slot = (slot + 1) & self.peer_hash_mask;
        }
        assert(probes <= self.peer_hash_mask + 1);
        return none_index;
    }

    fn hash_insert(self: *PacingQueue, addr: PeerAddr, peer_idx: u32) void {
        assert(peer_idx < self.peers_max);
        var slot: u32 = addr.hash() & self.peer_hash_mask;
        var probes: u32 = 0;
        while (probes <= self.peer_hash_mask) : (probes += 1) {
            if (self.peer_hash[slot] == none_index) {
                self.peer_hash[slot] = peer_idx;
                assert(self.hash_find(addr) == peer_idx);
                return;
            }
            slot = (slot + 1) & self.peer_hash_mask;
        }
        unreachable;
    }

    fn hash_remove(self: *PacingQueue, addr: PeerAddr, peer_idx: u32) void {
        assert(peer_idx < self.peers_max);
        const mask = self.peer_hash_mask;
        var slot: u32 = addr.hash() & mask;
        var probes: u32 = 0;
        while (probes <= mask) : (probes += 1) {
            if (self.peer_hash[slot] == peer_idx) break;
            slot = (slot + 1) & mask;
        }
        assert(self.peer_hash[slot] == peer_idx);

        // Backward-shift deletion preserves linear-probe chains without hash tombstones.
        var cur: u32 = (slot + 1) & mask;
        var shifts: u32 = 0;
        while (shifts <= mask) : (shifts += 1) {
            const candidate = self.peer_hash[cur];
            if (candidate == none_index) break;
            const ideal: u32 = self.peers[candidate].addr.hash() & mask;
            const dist_cur: u32 = (cur -% ideal) & mask;
            const dist_slot: u32 = (cur -% slot) & mask;
            if (dist_cur >= dist_slot) {
                self.peer_hash[slot] = candidate;
                slot = cur;
            }
            cur = (cur + 1) & mask;
        }
        self.peer_hash[slot] = none_index;
    }

    fn wait_less(self: *const PacingQueue, a_idx: u32, b_idx: u32) bool {
        assert(a_idx < self.peers_max);
        assert(b_idx < self.peers_max);
        const a = &self.peers[a_idx];
        const b = &self.peers[b_idx];
        if (a.next_at_ns != b.next_at_ns) {
            return a.next_at_ns < b.next_at_ns;
        }
        return PeerAddr.order(a.addr, b.addr) == .lt;
    }

    fn wait_heap_push(self: *PacingQueue, peer_idx: u32) void {
        assert(self.wait_len < self.peers_max);
        assert(self.peers[peer_idx].state == .waiting);

        var pos: u32 = self.wait_len;
        self.wait_heap[pos] = peer_idx;
        self.wait_len += 1;

        var steps: u32 = 0;
        while (pos > 0 and steps < self.peers_max) : (steps += 1) {
            const parent: u32 = (pos - 1) / 2;
            if (!self.wait_less(self.wait_heap[pos], self.wait_heap[parent])) break;
            const tmp = self.wait_heap[parent];
            self.wait_heap[parent] = self.wait_heap[pos];
            self.wait_heap[pos] = tmp;
            pos = parent;
        }
    }

    fn wait_heap_pop(self: *PacingQueue) u32 {
        assert(self.wait_len > 0);
        const top = self.wait_heap[0];
        self.wait_len -= 1;
        if (self.wait_len == 0) return top;

        self.wait_heap[0] = self.wait_heap[self.wait_len];
        var pos: u32 = 0;
        var steps: u32 = 0;
        while (steps < self.peers_max) : (steps += 1) {
            const left: u32 = pos * 2 + 1;
            if (left >= self.wait_len) break;
            const right: u32 = left + 1;
            var best = left;
            if (right < self.wait_len and
                self.wait_less(self.wait_heap[right], self.wait_heap[left]))
            {
                best = right;
            }
            if (!self.wait_less(self.wait_heap[best], self.wait_heap[pos])) break;
            const tmp = self.wait_heap[pos];
            self.wait_heap[pos] = self.wait_heap[best];
            self.wait_heap[best] = tmp;
            pos = best;
        }
        assert(top < self.peers_max);
        return top;
    }

    fn ready_less(self: *const PacingQueue, a_idx: u32, b_idx: u32) bool {
        assert(a_idx < self.peers_max);
        assert(b_idx < self.peers_max);
        const a_item = &self.items[self.peer_top_item(a_idx)];
        const b_item = &self.items[self.peer_top_item(b_idx)];
        if (a_item.priority != b_item.priority) {
            return @intFromEnum(a_item.priority) < @intFromEnum(b_item.priority);
        }
        if (a_item.order != b_item.order) {
            return a_item.order < b_item.order;
        }
        return PeerAddr.order(self.peers[a_idx].addr, self.peers[b_idx].addr) == .lt;
    }

    fn ready_heap_push(self: *PacingQueue, peer_idx: u32) void {
        assert(self.ready_len < self.peers_max);
        assert(self.peers[peer_idx].state == .ready);

        const pos: u32 = self.ready_len;
        self.ready_heap[pos] = peer_idx;
        self.peers[peer_idx].ready_heap_pos = pos;
        self.ready_len += 1;
        self.ready_heap_sift_up(pos);
    }

    fn ready_heap_sift_up(self: *PacingQueue, start_pos: u32) void {
        assert(start_pos < self.ready_len);
        var pos: u32 = start_pos;
        var steps: u32 = 0;
        while (pos > 0 and steps < self.peers_max) : (steps += 1) {
            const parent: u32 = (pos - 1) / 2;
            const cur_peer = self.ready_heap[pos];
            const par_peer = self.ready_heap[parent];
            if (!self.ready_less(cur_peer, par_peer)) break;
            self.ready_heap[parent] = cur_peer;
            self.ready_heap[pos] = par_peer;
            self.peers[cur_peer].ready_heap_pos = parent;
            self.peers[par_peer].ready_heap_pos = pos;
            pos = parent;
        }
        assert(self.peers[self.ready_heap[pos]].ready_heap_pos == pos);
    }

    fn ready_heap_pop(self: *PacingQueue) u32 {
        assert(self.ready_len > 0);
        const top = self.ready_heap[0];
        self.peers[top].ready_heap_pos = none_index;
        self.ready_len -= 1;
        if (self.ready_len == 0) return top;

        const last = self.ready_heap[self.ready_len];
        self.ready_heap[0] = last;
        self.peers[last].ready_heap_pos = 0;
        self.ready_heap_sift_down(0);
        assert(top < self.peers_max);
        return top;
    }

    fn ready_heap_sift_down(self: *PacingQueue, start_pos: u32) void {
        assert(start_pos < self.ready_len);
        var pos: u32 = start_pos;
        var steps: u32 = 0;
        while (steps < self.peers_max) : (steps += 1) {
            const left: u32 = pos * 2 + 1;
            if (left >= self.ready_len) break;
            const right: u32 = left + 1;
            var best = left;
            if (right < self.ready_len and
                self.ready_less(self.ready_heap[right], self.ready_heap[left]))
            {
                best = right;
            }
            const cur_peer = self.ready_heap[pos];
            const best_peer = self.ready_heap[best];
            if (!self.ready_less(best_peer, cur_peer)) break;
            self.ready_heap[pos] = best_peer;
            self.ready_heap[best] = cur_peer;
            self.peers[best_peer].ready_heap_pos = pos;
            self.peers[cur_peer].ready_heap_pos = best;
            pos = best;
        }
        assert(self.peers[self.ready_heap[pos]].ready_heap_pos == pos);
    }
};

fn advance_ns(at_ns: u64, bytes: u64, bytes_per_sec: u64) u64 {
    assert(bytes_per_sec > 0);
    const numerator: u128 = @as(u128, bytes) * @as(u128, std.time.ns_per_s);
    const denom: u128 = @as(u128, bytes_per_sec);
    const delta_u128: u128 = (numerator + denom - 1) / denom;
    const delta_ns: u64 = if (delta_u128 > std.math.maxInt(u64))
        std.math.maxInt(u64)
    else
        @intCast(delta_u128);
    const result = at_ns +| delta_ns;
    assert(result >= at_ns);
    return result;
}

fn next_pow2_u32(value: u32) u32 {
    assert(value > 0);
    assert(value <= (1 << 31));
    const result = std.math.ceilPowerOfTwoAssert(u32, value);
    assert(result >= value);
    return result;
}

fn test_peer(port: u16) PeerAddr {
    assert(port < std.math.maxInt(u16));
    const peer = PeerAddr{ .ip = .{ 127, 0, 0, 1 }, .port = port };
    assert(peer.port == port);
    return peer;
}

fn test_packet(id: u64, bytes: u32, stride: u16) Packet {
    assert(bytes <= 1024 * 1024);
    const pkt = Packet{
        .id = id,
        .payload_offset = 0,
        .payload_bytes = bytes,
        .stride_bytes = stride,
    };
    assert(pkt.payload_bytes == bytes);
    return pkt;
}

test "pacing enforces per-peer rate with 28-byte header overhead and tombstone expiry" {
    var backing: [64 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    var queue: PacingQueue = undefined;
    try queue.init(static_alloc.allocator(), .{
        .global_bytes_per_sec = 1_000_000_000_000,
        .peer_bytes_per_sec = 1_000,
        .queued_bytes_max = 1024 * 1024,
        .peers_max = 16,
        .items_max = 64,
    });
    static_alloc.seal();

    var id: u64 = 0;
    while (id < 3) : (id += 1) {
        const pkt = test_packet(id, 100, 0);
        try queue.enqueue(test_peer(1), .regular, &pkt);
    }

    try std.testing.expectEqual(@as(u64, 0), queue.dequeue(0, 1024).?.packet.id);
    try std.testing.expect(queue.dequeue(127 * std.time.ns_per_ms, 1024) == null);
    try std.testing.expectEqual(
        @as(u64, 1),
        queue.dequeue(128 * std.time.ns_per_ms, 1024).?.packet.id,
    );
    try std.testing.expect(queue.dequeue(255 * std.time.ns_per_ms, 1024) == null);
    try std.testing.expectEqual(
        @as(u64, 2),
        queue.dequeue(256 * std.time.ns_per_ms, 1024).?.packet.id,
    );

    // Tombstone remains active until 384ms, then expires cleanly.
    try std.testing.expectEqual(@as(u64, 1), queue.metrics.peers_active);
    try std.testing.expectEqual(
        @as(?u64, 384 * std.time.ns_per_ms),
        queue.next_wakeup_ns(256 * std.time.ns_per_ms),
    );
    try std.testing.expect(queue.dequeue(384 * std.time.ns_per_ms, 1024) == null);
    try std.testing.expectEqual(@as(?u64, null), queue.next_wakeup_ns(384 * std.time.ns_per_ms));
    try std.testing.expectEqual(@as(u64, 0), queue.metrics.peers_active);
    try std.testing.expectEqual(@as(u64, 1), queue.metrics.tombstones_expired);
}

test "pacing global catch-up window clamps beyond 5ms" {
    var backing: [64 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    var queue: PacingQueue = undefined;
    try queue.init(static_alloc.allocator(), .{
        .global_bytes_per_sec = 1_000,
        .peer_bytes_per_sec = 1_000_000_000_000,
        .queued_bytes_max = 1024 * 1024,
        .peers_max = 8,
        .items_max = 16,
    });
    static_alloc.seal();

    const p1 = test_packet(1, 100, 0);
    const p2 = test_packet(2, 100, 0);
    const p3 = test_packet(3, 100, 0);
    try queue.enqueue(test_peer(1), .regular, &p1);
    try queue.enqueue(test_peer(2), .regular, &p2);
    try queue.enqueue(test_peer(3), .regular, &p3);

    _ = queue.dequeue(0, 1024).?;
    try std.testing.expectEqual(@as(u64, 128 * std.time.ns_per_ms), queue.service_at_ns);

    // 133ms is within 5ms catch-up of 128ms -> service_at stays 128ms, advances to 256ms.
    _ = queue.dequeue(133 * std.time.ns_per_ms, 1024).?;
    try std.testing.expectEqual(@as(u64, 256 * std.time.ns_per_ms), queue.service_at_ns);

    // 262ms exceeds 5ms catch-up of 256ms -> clamps to 262ms, advances to 390ms.
    _ = queue.dequeue(262 * std.time.ns_per_ms, 1024).?;
    try std.testing.expectEqual(@as(u64, 390 * std.time.ns_per_ms), queue.service_at_ns);
}

test "pacing preserves FIFO across stride slicing and independent per-priority budgets" {
    var backing: [64 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    var queue: PacingQueue = undefined;
    try queue.init(static_alloc.allocator(), .{
        .global_bytes_per_sec = 1_000,
        .peer_bytes_per_sec = 1_000,
        .queued_bytes_max = 10,
        .peers_max = 8,
        .items_max = 16,
    });
    static_alloc.seal();

    const big_reg = test_packet(10, 5, 2);
    const next_reg = test_packet(11, 5, 0);
    const over_reg = test_packet(12, 1, 0);
    const hi_pkt = test_packet(20, 10, 0);

    try queue.enqueue(test_peer(1), .regular, &big_reg);
    try queue.enqueue(test_peer(1), .regular, &next_reg);
    try std.testing.expectError(
        error.MemoryLimitExceeded,
        queue.enqueue(test_peer(1), .regular, &over_reg),
    );
    // High priority has its own independent 10-byte budget.
    try queue.enqueue(test_peer(2), .high, &hi_pkt);
    try std.testing.expectEqual(@as(u64, 1), queue.metrics.memory_limit_drops);
    try std.testing.expectEqual(@as(u64, 1), queue.metrics.messages_dropped);

    // High priority dequeues first.
    const hi = queue.dequeue(0, 1024).?;
    try std.testing.expectEqual(@as(u64, 20), hi.packet.id);

    // Next comes first 2-byte stride of packet 10; requeuing keeps it ahead of packet 11.
    var first = queue.dequeue(0, 1024).?;
    try std.testing.expectEqual(@as(u64, 10), first.packet.id);
    try std.testing.expectEqual(@as(u32, 2), first.batch_bytes);
    const original_order = first.order;
    try std.testing.expect(first.advance_chunk());
    try std.testing.expectEqual(@as(u32, 2), first.packet.payload_offset);
    try std.testing.expectEqual(@as(u32, 3), first.packet.payload_bytes);
    try queue.requeue(&first);

    var second = queue.dequeue(0, 1024).?;
    try std.testing.expectEqual(@as(u64, 10), second.packet.id);
    try std.testing.expectEqual(original_order, second.order);
    try std.testing.expectEqual(@as(u32, 2), second.batch_bytes);
    try std.testing.expect(second.advance_chunk());
    try queue.requeue(&second);

    var third = queue.dequeue(0, 1024).?;
    try std.testing.expectEqual(@as(u64, 10), third.packet.id);
    try std.testing.expectEqual(@as(u32, 1), third.batch_bytes);
    try std.testing.expect(!third.advance_chunk());

    const fourth = queue.dequeue(0, 1024).?;
    try std.testing.expectEqual(@as(u64, 11), fourth.packet.id);
}

test "pacing promotes high-priority message enqueued to already-ready peer" {
    var backing: [64 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    var queue: PacingQueue = undefined;
    try queue.init(static_alloc.allocator(), .{
        .global_bytes_per_sec = 1_000_000_000_000,
        .peer_bytes_per_sec = 1_000_000_000_000,
        .queued_bytes_max = 1024,
        .peers_max = 8,
        .items_max = 16,
    });
    static_alloc.seal();

    const p1 = test_packet(1, 10, 0);
    const p2 = test_packet(2, 10, 0);
    const p3 = test_packet(3, 10, 0);
    try queue.enqueue(test_peer(1), .regular, &p1);
    try queue.enqueue(test_peer(2), .regular, &p2);

    // Promote both peers to ready without dequeuing (max_bytes = 0).
    try std.testing.expect(queue.dequeue(0, 0) == null);
    // Enqueue high-priority message to peer 2 while already ready.
    try queue.enqueue(test_peer(2), .high, &p3);

    try std.testing.expectEqual(@as(u64, 3), queue.dequeue(0, 1024).?.packet.id);
    try std.testing.expectEqual(@as(u64, 1), queue.dequeue(0, 1024).?.packet.id);
    try std.testing.expectEqual(@as(u64, 2), queue.dequeue(0, 1024).?.packet.id);
}

test "pacing tombstones prevent rate overrun and enforce bounded peer/item limits" {
    var backing: [32 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    var queue: PacingQueue = undefined;
    try queue.init(static_alloc.allocator(), .{
        .global_bytes_per_sec = 2_000,
        .peer_bytes_per_sec = 1_000,
        .queued_bytes_max = 4096,
        .peers_max = 2,
        .items_max = 3,
    });
    static_alloc.seal();

    const p1 = test_packet(1, 100, 0);
    const p2 = test_packet(2, 100, 0);
    const p3 = test_packet(3, 100, 0);
    const p4 = test_packet(4, 100, 0);

    try queue.enqueue(test_peer(1), .regular, &p1);
    try queue.enqueue(test_peer(2), .regular, &p2);
    // Peer table is full (2 peers max).
    try std.testing.expectError(
        error.PeerCapacityFull,
        queue.enqueue(test_peer(3), .regular, &p3),
    );
    // Existing peer can still enqueue up to items_max (3), then rejects cleanly.
    try queue.enqueue(test_peer(2), .regular, &p3);
    try std.testing.expectError(
        error.ItemCapacityFull,
        queue.enqueue(test_peer(2), .regular, &p4),
    );

    // Dequeue peer 1: peer 1 becomes a tombstone waiting until 128ms.
    try std.testing.expectEqual(@as(u64, 1), queue.dequeue(0, 1024).?.packet.id);
    // Re-enqueuing to peer 1 at t=50ms reuses its 128ms deadline rather than resetting it.
    try queue.enqueue(test_peer(1), .high, &p4);
    try std.testing.expectEqual(
        @as(u64, 2),
        queue.dequeue(64 * std.time.ns_per_ms, 1024).?.packet.id,
    );
    // At t=128ms, peer 1's high-priority message becomes eligible ahead of peer 2's regular msg.
    try std.testing.expectEqual(
        @as(u64, 4),
        queue.dequeue(128 * std.time.ns_per_ms, 1024).?.packet.id,
    );
    try std.testing.expectEqual(
        @as(u64, 3),
        queue.dequeue(256 * std.time.ns_per_ms, 1024).?.packet.id,
    );

    // Expire tombstones at t=1s, freeing both peer slots for peer 3.
    queue.prepare(1 * std.time.ns_per_s);
    try std.testing.expectEqual(@as(u64, 0), queue.metrics.peers_active);
    try queue.enqueue(test_peer(3), .regular, &p1);
    try std.testing.expectEqual(
        @as(u64, 1),
        queue.dequeue(1 * std.time.ns_per_s, 1024).?.packet.id,
    );
}
