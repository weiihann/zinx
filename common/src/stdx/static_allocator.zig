const std = @import("std");
const assert = @import("assert.zig").assert;
const maybe = @import("assert.zig").maybe;

/// Startup-only bump allocator backed by caller-owned static memory.
/// Once sealed, any allocation, resize, remap, or free triggers an assertion failure.
pub const StaticAllocator = struct {
    buffer: []u8,
    offset_bytes: u64,
    allocations_count: u64,
    state: State,

    pub const State = enum(u8) {
        init,
        sealed,
    };

    pub fn init(target: *StaticAllocator, buffer: []u8) void {
        assert(buffer.len > 0);
        assert(@intFromPtr(target) != 0);

        target.* = .{
            .buffer = buffer,
            .offset_bytes = 0,
            .allocations_count = 0,
            .state = .init,
        };

        assert(target.offset_bytes == 0);
        assert(target.state == .init);
    }

    pub fn seal(self: *StaticAllocator) void {
        assert(self.state == .init);
        assert(self.offset_bytes <= self.buffer.len);

        self.state = .sealed;

        assert(self.state == .sealed);
    }

    pub fn is_sealed(self: *const StaticAllocator) bool {
        assert(self.offset_bytes <= self.buffer.len);
        assert(self.state == .init or self.state == .sealed);
        return self.state == .sealed;
    }

    pub fn bytes_used(self: *const StaticAllocator) u64 {
        assert(self.offset_bytes <= self.buffer.len);
        assert(self.allocations_count <= self.offset_bytes or self.allocations_count > 0 or
            self.offset_bytes == 0);
        return self.offset_bytes;
    }

    pub fn bytes_remaining(self: *const StaticAllocator) u64 {
        const buffer_bytes: u64 = @intCast(self.buffer.len);
        assert(self.offset_bytes <= buffer_bytes);
        const remaining = buffer_bytes - self.offset_bytes;
        assert(remaining + self.offset_bytes == buffer_bytes);
        return remaining;
    }

    pub fn allocator(self: *StaticAllocator) std.mem.Allocator {
        assert(self.offset_bytes <= self.buffer.len);
        assert(self.buffer.len > 0);
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = alloc_impl,
        .resize = resize_impl,
        .remap = remap_impl,
        .free = free_impl,
    };

    fn alloc_impl(
        context: *anyopaque,
        len: usize,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) ?[*]u8 {
        _ = ret_addr;
        const self: *StaticAllocator = @ptrCast(@alignCast(context));
        assert(self.state == .init);
        assert(self.offset_bytes <= self.buffer.len);

        const base_addr: u64 = @intFromPtr(self.buffer.ptr);
        const align_bytes: u64 = alignment.toByteUnits();
        assert(align_bytes > 0);
        assert(std.math.isPowerOfTwo(align_bytes));

        const current_addr = base_addr + self.offset_bytes;
        const aligned_addr = std.mem.alignForward(u64, current_addr, align_bytes);
        const start_offset = aligned_addr - base_addr;
        const request_bytes: u64 = @intCast(len);
        const end_offset = std.math.add(u64, start_offset, request_bytes) catch return null;
        const capacity_bytes: u64 = @intCast(self.buffer.len);

        if (end_offset <= capacity_bytes) {
            self.offset_bytes = end_offset;
            self.allocations_count += 1;
            const start_index: usize = @intCast(start_offset);
            const result = self.buffer.ptr + start_index;
            assert(@intFromPtr(result) % align_bytes == 0);
            return result;
        } else {
            maybe(end_offset > capacity_bytes);
            return null;
        }
    }

    fn resize_impl(
        context: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        _ = memory;
        _ = alignment;
        _ = new_len;
        _ = ret_addr;
        const self: *StaticAllocator = @ptrCast(@alignCast(context));
        assert(self.state == .init);
        assert(self.offset_bytes <= self.buffer.len);
        return false;
    }

    fn remap_impl(
        context: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        _ = memory;
        _ = alignment;
        _ = new_len;
        _ = ret_addr;
        const self: *StaticAllocator = @ptrCast(@alignCast(context));
        assert(self.state == .init);
        assert(self.offset_bytes <= self.buffer.len);
        return null;
    }

    fn free_impl(
        context: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) void {
        _ = memory;
        _ = alignment;
        _ = ret_addr;
        const self: *StaticAllocator = @ptrCast(@alignCast(context));
        assert(self.state == .init);
        assert(self.offset_bytes <= self.buffer.len);
    }
};

test "static allocator allocates aligned slices until full and seals" {
    var backing: [128]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);

    const gpa = static_alloc.allocator();
    const first = try gpa.alloc(u64, 4);
    try std.testing.expectEqual(@as(usize, 4), first.len);
    try std.testing.expectEqual(@as(u64, 32), static_alloc.bytes_used());
    try std.testing.expectEqual(@as(u64, 96), static_alloc.bytes_remaining());

    const second = try gpa.alloc(u8, 96);
    try std.testing.expectEqual(@as(usize, 96), second.len);
    try std.testing.expectEqual(@as(u64, 0), static_alloc.bytes_remaining());

    try std.testing.expectError(error.OutOfMemory, gpa.alloc(u8, 1));

    static_alloc.seal();
    try std.testing.expect(static_alloc.is_sealed());
}
