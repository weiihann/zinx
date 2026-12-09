const std = @import("std");
const assert = std.debug.assert;

const line_length_max: u32 = 100;
const fn_lines_max: u32 = 70;
const assertions_per_fn_min: u32 = 2;
const files_max: u32 = 4096;
const file_bytes_max: u32 = 2 * 1024 * 1024;

const AuditStats = struct {
    files_checked: u32 = 0,
    errors_count: u32 = 0,
    src_functions_count: u32 = 0,
    src_assertions_count: u32 = 0,
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    var stats: AuditStats = .{};

    try audit_single_file(gpa, io, "build.zig", false, &stats);
    try audit_directory(gpa, io, "common/src", true, &stats);
    try audit_directory(gpa, io, "raptorcast/src", true, &stats);
    try audit_directory(gpa, io, "monaddb/src", true, &stats);
    try audit_directory(gpa, io, "tools", false, &stats);

    check_assertion_density(&stats);

    assert(stats.files_checked > 0);
    if (stats.errors_count > 0) {
        std.debug.print("tidy: FAILED with {d} TigerStyle violation(s)\n", .{stats.errors_count});
        std.process.exit(1);
    }

    std.debug.print(
        "tidy: OK ({d} files, {d} src functions, {d} src assertions)\n",
        .{ stats.files_checked, stats.src_functions_count, stats.src_assertions_count },
    );
}

fn check_assertion_density(stats: *AuditStats) void {
    assert(stats.files_checked <= files_max);
    if (stats.src_functions_count == 0) return;

    const required = stats.src_functions_count * assertions_per_fn_min;
    assert(required >= stats.src_functions_count);
    if (stats.src_assertions_count < required) {
        std.debug.print(
            "tidy: src assertion density too low: {d} assertions across {d} functions (min {d})\n",
            .{ stats.src_assertions_count, stats.src_functions_count, required },
        );
        stats.errors_count += 1;
    }
}

fn audit_directory(
    gpa: std.mem.Allocator,
    io: std.Io,
    dir_path: []const u8,
    is_src: bool,
    stats: *AuditStats,
) !void {
    assert(dir_path.len > 0);
    var dir = std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch |err| {
        if (err == error.FileNotFound) return;
        return err;
    };
    defer dir.close(io);

    var walker = try dir.walk(gpa);
    defer walker.deinit();

    var iterations: u32 = 0;
    while (iterations < files_max) : (iterations += 1) {
        const entry = try walker.next(io) orelse break;
        if (entry.kind != .file) continue;
        if (std.mem.indexOf(u8, entry.path, "target/") != null) continue;
        if (!std.mem.endsWith(u8, entry.basename, ".zig")) continue;

        const full_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ dir_path, entry.path });
        defer gpa.free(full_path);

        try audit_single_file(gpa, io, full_path, is_src, stats);
    }
    assert(iterations < files_max);
}

fn audit_single_file(
    gpa: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    is_src: bool,
    stats: *AuditStats,
) !void {
    assert(path.len > 0);
    assert(stats.files_checked < files_max);

    check_filename_snake_case(path, stats);

    const source = try std.Io.Dir.cwd().readFileAllocOptions(
        io,
        path,
        gpa,
        .limited(file_bytes_max),
        .of(u8),
        0,
    );
    defer gpa.free(source);

    check_lines(path, source, stats);
    try check_ast(gpa, path, source, is_src, stats);
    stats.files_checked += 1;
}

fn check_filename_snake_case(path: []const u8, stats: *AuditStats) void {
    assert(path.len > 0);
    const base = std.fs.path.basename(path);
    assert(std.mem.endsWith(u8, base, ".zig"));
    const stem = base[0 .. base.len - 4];

    for (stem) |byte| {
        const valid = (byte >= 'a' and byte <= 'z') or
            (byte >= '0' and byte <= '9') or
            byte == '_';
        if (!valid) {
            std.debug.print("tidy: {s}: filename must be snake_case\n", .{path});
            stats.errors_count += 1;
            return;
        }
    }
}

fn check_lines(path: []const u8, source: []const u8, stats: *AuditStats) void {
    assert(path.len > 0);
    var line_num: u32 = 1;
    var iter = std.mem.splitScalar(u8, source, '\n');

    while (iter.next()) |line| : (line_num += 1) {
        if (std.mem.indexOfScalar(u8, line, '\r') != null) {
            std.debug.print("tidy: {s}:{d}: CR line ending forbidden\n", .{ path, line_num });
            stats.errors_count += 1;
        }
        if (std.mem.indexOfScalar(u8, line, '\t') != null) {
            std.debug.print("tidy: {s}:{d}: tab character forbidden\n", .{ path, line_num });
            stats.errors_count += 1;
        }
        if (line.len > 0 and line[line.len - 1] == ' ') {
            std.debug.print("tidy: {s}:{d}: trailing whitespace\n", .{ path, line_num });
            stats.errors_count += 1;
        }
        if (line.len > line_length_max) {
            std.debug.print(
                "tidy: {s}:{d}: line length {d} exceeds {d}\n",
                .{ path, line_num, line.len, line_length_max },
            );
            stats.errors_count += 1;
        }
    }
    assert(line_num >= 1);
}

fn check_ast(
    gpa: std.mem.Allocator,
    path: []const u8,
    source: [:0]const u8,
    is_src: bool,
    stats: *AuditStats,
) !void {
    assert(path.len > 0);
    var tree = try std.zig.Ast.parse(gpa, source, .zig);
    defer tree.deinit(gpa);

    if (tree.errors.len > 0) {
        std.debug.print("tidy: {s}: {d} Zig parse error(s)\n", .{ path, tree.errors.len });
        stats.errors_count += 1;
        return;
    }

    const node_count: u32 = @intCast(tree.nodes.len);
    assert(node_count > 0);
    var index: u32 = 0;
    while (index < node_count) : (index += 1) {
        const node: std.zig.Ast.Node.Index = @enumFromInt(index);
        const tag = tree.nodeTag(node);
        if (tag == .fn_decl) {
            check_fn_decl(&tree, path, node, is_src, stats);
        } else if (is_src and is_container_field(tag)) {
            check_no_usize_field(&tree, path, node, stats);
        }
    }
}

fn is_container_field(tag: std.zig.Ast.Node.Tag) bool {
    const result = tag == .container_field or
        tag == .container_field_init or
        tag == .container_field_align;
    assert(result == (tag == .container_field or
        tag == .container_field_init or
        tag == .container_field_align));
    return result;
}

fn check_fn_decl(
    tree: *const std.zig.Ast,
    path: []const u8,
    node: std.zig.Ast.Node.Index,
    is_src: bool,
    stats: *AuditStats,
) void {
    assert(tree.nodeTag(node) == .fn_decl);

    const first_tok = tree.firstToken(node);
    const last_tok = tree.lastToken(node);
    const start_loc = tree.tokenLocation(0, first_tok);
    const end_loc = tree.tokenLocation(0, last_tok);
    const line_count: u32 = @intCast((end_loc.line - start_loc.line) + 1);
    assert(line_count >= 1);

    const pair = tree.nodeData(node).node_and_node;
    var proto_buf: [1]std.zig.Ast.Node.Index = undefined;
    const proto = tree.fullFnProto(&proto_buf, pair[0]) orelse return;
    const fn_name = if (proto.name_token) |tok| tree.tokenSlice(tok) else "<anon>";

    if (line_count > fn_lines_max) {
        std.debug.print(
            "tidy: {s}:{d}: function `{s}` is {d} lines (limit {d})\n",
            .{ path, start_loc.line + 1, fn_name, line_count, fn_lines_max },
        );
        stats.errors_count += 1;
    }

    const body_first = tree.firstToken(pair[1]);
    const body_last = tree.lastToken(pair[1]);
    const assertions_found = scan_fn_body(tree, path, fn_name, body_first, body_last, stats);
    if (is_src) {
        stats.src_functions_count += 1;
        stats.src_assertions_count += assertions_found;
    }
}

fn scan_fn_body(
    tree: *const std.zig.Ast,
    path: []const u8,
    fn_name: []const u8,
    body_first: std.zig.Ast.TokenIndex,
    body_last: std.zig.Ast.TokenIndex,
    stats: *AuditStats,
) u32 {
    assert(body_first <= body_last);
    var assertions_found: u32 = 0;
    var tok: u32 = body_first;
    while (tok <= body_last) : (tok += 1) {
        if (tree.tokenTag(tok) != .identifier) continue;
        if (tok + 1 > body_last or tree.tokenTag(tok + 1) != .l_paren) continue;

        const ident = tree.tokenSlice(tok);
        if (is_assert_ident(ident)) {
            assertions_found += 1;
        }
        if (std.mem.eql(u8, ident, fn_name)) {
            const is_qualified = tok > body_first and tree.tokenTag(tok - 1) == .period;
            const is_self_call = is_qualified and tok >= body_first + 2 and
                std.mem.eql(u8, tree.tokenSlice(tok - 2), "self");
            if (!is_qualified or is_self_call) {
                const loc = tree.tokenLocation(0, tok);
                std.debug.print(
                    "tidy: {s}:{d}: direct recursion in `{s}` forbidden\n",
                    .{ path, loc.line + 1, fn_name },
                );
                stats.errors_count += 1;
            }
        }
    }
    assert(tok > body_last);
    return assertions_found;
}

fn is_assert_ident(ident: []const u8) bool {
    assert(ident.len > 0);
    const match = std.mem.eql(u8, ident, "assert") or
        std.mem.eql(u8, ident, "comptime_assert");
    assert(!match or ident.len >= 6);
    return match;
}

fn check_no_usize_field(
    tree: *const std.zig.Ast,
    path: []const u8,
    node: std.zig.Ast.Node.Index,
    stats: *AuditStats,
) void {
    const field = tree.fullContainerField(node) orelse return;
    const type_node = field.ast.type_expr.unwrap() orelse return;
    const first_tok = tree.firstToken(type_node);
    const last_tok = tree.lastToken(type_node);
    assert(first_tok <= last_tok);

    var tok: u32 = first_tok;
    while (tok <= last_tok) : (tok += 1) {
        if (tree.tokenTag(tok) != .identifier) continue;
        if (std.mem.eql(u8, tree.tokenSlice(tok), "usize")) {
            const loc = tree.tokenLocation(0, tok);
            std.debug.print(
                "tidy: {s}:{d}: `usize` field forbidden in src/ structs; use explicit width\n",
                .{ path, loc.line + 1 },
            );
            stats.errors_count += 1;
            return;
        }
    }
    assert(tok > last_tok);
}
