const std = @import("std");
const stdx = @import("stdx");
const merkle = @import("merkle");
const raptor = @import("raptor");
const viz_html = @embedFile("viz_html");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;
const StaticAllocator = stdx.StaticAllocator;
const Prng = stdx.Prng;

const default_port: u16 = 8787;
const max_requests: u32 = 100_000;
const symbol_bytes: u32 = 1159;
const k_min: u16 = 8;
const k_max: u16 = 64;
const max_chunks: u16 = 256;
const merkle_depth: u8 = 9;
const payload_bytes_max: u32 = @as(u32, k_max) * symbol_bytes;
const workspace_backing_bytes: u32 = 8 * 1024 * 1024;
const merkle_nodes_cap: u16 = (@as(u16, 1) << merkle_depth) - 1;
const http_read_buf_bytes: u32 = 4096;
const http_write_buf_bytes: u32 = 8192;
const json_buf_bytes: u32 = 4096;

comptime {
    comptime_assert(k_min >= raptor.source_symbols_min);
    comptime_assert(k_max <= raptor.source_symbols_max);
    comptime_assert(max_chunks == (@as(u16, 1) << (merkle_depth - 1)));
    comptime_assert(merkle_nodes_cap == 511);
    comptime_assert(payload_bytes_max <= 128 * 1024);
}

const TraceParams = struct {
    k: u16 = 32,
    drop_pct: u8 = 30,
    seed: u64 = 1337,
};

const TraceResult = struct {
    payload_bytes: u32,
    source_symbols: u16,
    encoded_symbols: u16,
    symbol_bytes: u32,
    merkle_root: merkle.Hash20,
    merkle_depth: u8,
    proof_siblings: u8,
    merkle_proof_ok: bool,
    drop_pct: u8,
    dropped_chunks: u16,
    received_chunks: u16,
    decoded_ok: bool,
    encode_us: u64,
    merkle_us: u64,
    decode_us: u64,
};

const TraceWorkspace = struct {
    backing: [workspace_backing_bytes]u8,
    source: [payload_bytes_max]u8,
    reconstructed: [payload_bytes_max]u8,
    symbols: [max_chunks][symbol_bytes]u8,
    leaves: [max_chunks]merkle.Hash20,
    read_buf: [http_read_buf_bytes]u8,
    write_buf: [http_write_buf_bytes]u8,
    json_buf: [json_buf_bytes]u8,
};

const CliConfig = struct {
    port: u16 = default_port,
    smoke: bool = false,
};

pub fn main(init: std.process.Init) !void {
    const cli = parse_cli(init.minimal.args);
    const ws = try init.gpa.create(TraceWorkspace);
    defer init.gpa.destroy(ws);

    if (cli.smoke) {
        const res = try run_trace(ws, init.io, .{ .k = 32, .drop_pct = 30, .seed = 42 });
        assert(res.decoded_ok);
        assert(res.merkle_proof_ok);
        std.debug.print(
            "viz smoke: OK (K={d} N={d} drop={d}% encode={d}us merkle={d}us decode={d}us)\n",
            .{
                res.source_symbols,
                res.encoded_symbols,
                res.drop_pct,
                res.encode_us,
                res.merkle_us,
                res.decode_us,
            },
        );
        return;
    }

    try serve_http(ws, init.io, cli.port);
}

fn parse_cli(args: std.process.Args) CliConfig {
    var cfg: CliConfig = .{};
    var iter = args.iterate();
    _ = iter.next();

    var step: u16 = 0;
    while (step < 64) : (step += 1) {
        const arg = iter.next() orelse break;
        if (std.mem.eql(u8, arg, "--smoke")) {
            cfg.smoke = true;
        } else if (std.mem.eql(u8, arg, "--port")) {
            if (iter.next()) |val| {
                cfg.port = std.fmt.parseInt(u16, val, 10) catch default_port;
            }
        }
    }
    assert(cfg.port > 0);
    assert(step <= 64);
    return cfg;
}

fn monotonic_ns(io: std.Io) u64 {
    const ts = std.Io.Clock.awake.now(io);
    const ns_i96 = ts.nanoseconds;
    assert(ns_i96 >= 0);
    const ns: u64 = @intCast(ns_i96);
    assert(ns > 0);
    return ns;
}

fn run_trace(ws: *TraceWorkspace, io: std.Io, raw_params: TraceParams) !TraceResult {
    const k = std.math.clamp(raw_params.k, k_min, k_max);
    const drop_pct = @min(raw_params.drop_pct, 60);
    const payload_len: u32 = @as(u32, k) * symbol_bytes;
    const n_chunks: u16 = @min(max_chunks, (@as(u16, k) * 5) / 2);
    assert(n_chunks >= k);
    assert(payload_len <= payload_bytes_max);

    var prng = Prng.from_seed(raw_params.seed);
    prng.fill(ws.source[0..payload_len]);

    var alloc: StaticAllocator = undefined;
    alloc.init(&ws.backing);
    const gpa = alloc.allocator();

    const t0 = monotonic_ns(io);
    var enc: raptor.Encoder = undefined;
    try enc.init(gpa, .{ .source_data = ws.source[0..payload_len], .symbol_len = symbol_bytes });
    var dec: raptor.ManagedDecoder = undefined;
    try dec.init(gpa, .{
        .num_source_symbols = k,
        .encoded_symbol_capacity = n_chunks,
        .symbol_len = symbol_bytes,
    });
    var tree: merkle.MerkleTree = undefined;
    try tree.init(gpa, merkle_depth);
    alloc.seal();
    assert(alloc.is_sealed());

    var esi: u16 = 0;
    while (esi < n_chunks) : (esi += 1) {
        try enc.encode_symbol(&ws.symbols[esi], esi);
    }
    const t1 = monotonic_ns(io);

    const merkle_out = build_and_verify_merkle(ws, &tree, n_chunks);
    const t2 = monotonic_ns(io);

    const dec_out = try decode_with_drops(ws, &dec, &prng, n_chunks, drop_pct, payload_len);
    const t3 = monotonic_ns(io);

    return .{
        .payload_bytes = payload_len,
        .source_symbols = k,
        .encoded_symbols = n_chunks,
        .symbol_bytes = symbol_bytes,
        .merkle_root = merkle_out.root,
        .merkle_depth = merkle_depth,
        .proof_siblings = merkle_out.siblings,
        .merkle_proof_ok = merkle_out.verified,
        .drop_pct = drop_pct,
        .dropped_chunks = dec_out.dropped,
        .received_chunks = dec_out.received,
        .decoded_ok = dec_out.decoded_ok,
        .encode_us = (t1 - t0) / 1000,
        .merkle_us = (t2 - t1) / 1000,
        .decode_us = (t3 - t2) / 1000,
    };
}

const MerkleSummary = struct {
    root: merkle.Hash20,
    siblings: u8,
    verified: bool,
};

fn build_and_verify_merkle(
    ws: *TraceWorkspace,
    tree: *merkle.MerkleTree,
    n_chunks: u16,
) MerkleSummary {
    assert(n_chunks > 0);
    assert(n_chunks <= max_chunks);

    var idx: u16 = 0;
    while (idx < n_chunks) : (idx += 1) {
        ws.leaves[idx] = merkle.hash_leaf(&ws.symbols[idx]);
    }
    tree.build(ws.leaves[0..n_chunks], merkle_depth);

    const root = tree.root();
    var proof_buf: [merkle.siblings_max]merkle.Hash20 = undefined;
    const sibling_count = tree.proof(0, &proof_buf);
    const recomputed = merkle.compute_root(&ws.leaves[0], 0, proof_buf[0..sibling_count]);
    const verified = if (recomputed) |r| std.mem.eql(u8, &r, &root) else false;
    return .{ .root = root, .siblings = sibling_count, .verified = verified };
}

const DecodeSummary = struct {
    dropped: u16,
    received: u16,
    decoded_ok: bool,
};

fn decode_with_drops(
    ws: *TraceWorkspace,
    dec: *raptor.ManagedDecoder,
    prng: *Prng,
    n_chunks: u16,
    drop_pct: u8,
    payload_len: u32,
) !DecodeSummary {
    assert(n_chunks <= max_chunks);
    assert(payload_len <= payload_bytes_max);

    var dropped: u16 = 0;
    var received: u16 = 0;
    var idx: u16 = 0;
    while (idx < n_chunks) : (idx += 1) {
        if (drop_pct > 0 and prng.int_inclusive(u8, 99) < drop_pct) {
            dropped += 1;
            continue;
        }
        received += 1;
        try dec.received_encoded_symbol(&ws.symbols[idx], idx);
        if (dec.try_decode()) break;
    }

    var decoded_ok = false;
    if (dec.decoding_done()) {
        if (dec.reconstruct_source_data(ws.reconstructed[0..payload_len])) |written| {
            decoded_ok = written == payload_len and
                std.mem.eql(u8, ws.reconstructed[0..payload_len], ws.source[0..payload_len]);
        }
    }
    return .{ .dropped = dropped, .received = received, .decoded_ok = decoded_ok };
}

fn serve_http(ws: *TraceWorkspace, io: std.Io, port: u16) !void {
    assert(port > 0);
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", port);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);

    std.debug.print("RaptorCast visualizer listening at http://127.0.0.1:{d}\n", .{port});

    var req_count: u32 = 0;
    while (req_count < max_requests) : (req_count += 1) {
        var stream = server.accept(io) catch continue;
        defer stream.close(io);
        handle_connection(ws, io, stream) catch {};
    }
    assert(req_count <= max_requests);
}

fn handle_connection(ws: *TraceWorkspace, io: std.Io, stream: std.Io.net.Stream) !void {
    assert(ws.read_buf.len == http_read_buf_bytes);
    assert(ws.write_buf.len == http_write_buf_bytes);

    var reader = stream.reader(io, &ws.read_buf);
    const req_line = try reader.interface.takeDelimiterInclusive('\n');
    const target = extract_request_target(req_line);

    var writer = stream.writer(io, &ws.write_buf);
    if (std.mem.startsWith(u8, target, "/api/trace")) {
        const params = parse_query(target);
        const res = try run_trace(ws, io, params);
        const json = try format_trace_json(&ws.json_buf, &res);
        try write_http_response(&writer.interface, "200 OK", "application/json", json);
        return;
    }

    if (std.mem.eql(u8, target, "/") or std.mem.eql(u8, target, "/index.html")) {
        try write_http_response(
            &writer.interface,
            "200 OK",
            "text/html; charset=utf-8",
            viz_html,
        );
        return;
    }

    try write_http_response(&writer.interface, "404 Not Found", "text/plain", "not found");
}

fn extract_request_target(req_line: []const u8) []const u8 {
    assert(req_line.len <= http_read_buf_bytes);
    var parts = std.mem.splitScalar(u8, req_line, ' ');
    _ = parts.next();
    const target = parts.next() orelse "/";
    assert(target.len <= req_line.len);
    return target;
}

fn parse_query(target: []const u8) TraceParams {
    assert(target.len > 0);
    var params: TraceParams = .{};
    const q_pos = std.mem.indexOfScalar(u8, target, '?') orelse return params;
    var pairs = std.mem.splitScalar(u8, target[q_pos + 1 ..], '&');

    var count: u8 = 0;
    while (count < 16) : (count += 1) {
        const pair = pairs.next() orelse break;
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        const key = pair[0..eq];
        const val = pair[eq + 1 ..];
        if (std.mem.eql(u8, key, "k")) {
            params.k = std.fmt.parseInt(u16, val, 10) catch params.k;
        } else if (std.mem.eql(u8, key, "drop")) {
            params.drop_pct = std.fmt.parseInt(u8, val, 10) catch params.drop_pct;
        } else if (std.mem.eql(u8, key, "seed")) {
            params.seed = std.fmt.parseInt(u64, val, 10) catch params.seed;
        }
    }
    assert(count <= 16);
    return params;
}

fn format_trace_json(buf: []u8, res: *const TraceResult) ![]const u8 {
    assert(buf.len >= 512);
    var root_hex: [40]u8 = undefined;
    format_hex20(&res.merkle_root, &root_hex);
    const out = try std.fmt.bufPrint(
        buf,
        "{{\"payload_bytes\":{d},\"source_symbols\":{d},\"encoded_symbols\":{d}," ++
            "\"symbol_bytes\":{d},\"merkle_root\":\"{s}\",\"merkle_depth\":{d}," ++
            "\"proof_siblings\":{d},\"merkle_proof_ok\":{},\"drop_pct\":{d}," ++
            "\"dropped_chunks\":{d},\"received_chunks\":{d},\"decoded_ok\":{}," ++
            "\"encode_us\":{d},\"merkle_us\":{d},\"decode_us\":{d}}}",
        .{
            res.payload_bytes,
            res.source_symbols,
            res.encoded_symbols,
            res.symbol_bytes,
            &root_hex,
            res.merkle_depth,
            res.proof_siblings,
            res.merkle_proof_ok,
            res.drop_pct,
            res.dropped_chunks,
            res.received_chunks,
            res.decoded_ok,
            res.encode_us,
            res.merkle_us,
            res.decode_us,
        },
    );
    assert(out.len > 0);
    return out;
}

fn format_hex20(hash: *const merkle.Hash20, out: *[40]u8) void {
    const alphabet = "0123456789abcdef";
    var idx: u8 = 0;
    while (idx < 20) : (idx += 1) {
        const b = hash[idx];
        out[@as(u16, idx) * 2] = alphabet[b >> 4];
        out[@as(u16, idx) * 2 + 1] = alphabet[b & 0x0f];
    }
    assert(idx == 20);
    assert(out.len == 40);
}

fn write_http_response(
    writer: *std.Io.Writer,
    status: []const u8,
    content_type: []const u8,
    body: []const u8,
) !void {
    assert(status.len > 0);
    assert(content_type.len > 0);
    var hdr_buf: [256]u8 = undefined;
    const hdr = try std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ status, content_type, body.len },
    );
    try writer.writeAll(hdr);
    try writer.writeAll(body);
    try writer.flush();
}
