//! A session's windows and their layouts, read from Rex's `session.view` answer and flattened into
//! the shape rweb uses: per window, its panes in Rex's layout order with each pane's rect, and its
//! splits. Rex computes every rect (fractions of the window), so nothing here does layout
//! arithmetic; it only walks the tree, checks it and bounds it.
//!
//! The answer is Rex's, not the browser's, but it is still read as untrusted: every count, depth and
//! string is bounded, every rect must be finite and near the unit square, and anything else is
//! `BadShape` rather than a partial view.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;

pub const Error = error{BadShape} || Allocator.Error;

/// Bounds on what one answer may hold. Far above any layout a person makes; an answer beyond them
/// is refused, not cut.
pub const max_windows = 64;
pub const max_layers = 16;
/// Panes (leaves) per layer; a binary tree of that many leaves has one fewer split.
pub const max_panes_per_layer = 64;
/// Panes in a whole answer: the tree frame carries every session's view, so the bounds above
/// multiplied (64 windows of 16 layers of 64 panes) are not a bound on it.
pub const max_panes_per_view = 512;
/// Nesting of splits in one layer.
pub const max_depth = 32;
pub const max_id_bytes = 200;
pub const max_label_bytes = 256;

pub const Rect = [4]f32;

pub const Layer = struct {
    layer_id: []const u8,
    /// Index of the layer in the window (0 is the tiled layer; higher indices are floating, back to front).
    index: u8,
    bounds: Rect,
    floating: bool,
    minimized: bool,
};

pub const Pane = struct {
    block_id: []const u8,
    rect: Rect,
    /// Index of its layer in the window (0 is the tiled layer).
    layer: u8,
    floating: bool,
    /// In a minimized floating layer: running, not drawn.
    minimized: bool,
    /// A terminal block (one rweb can show); others are drawn as placeholders.
    terminal: bool,
    label: []const u8,
};

pub const Split = struct {
    split_id: []const u8,
    /// True for `vertical` (before above after); everything else, unknown values included, is
    /// horizontal, as Rex says to draw them.
    vertical: bool,
    ratio: f32,
    rect: Rect,
    layer: u8,
};

pub const Window = struct {
    window_id: []const u8,
    label: []const u8,
    focused: ?[]const u8,
    zoomed: ?[]const u8,
    tiled_zoomed: ?[]const u8,
    /// Rex's layout order: the tiled layer depth first (before, then after), then the floating
    /// layers back to front, and the panes of minimized layers last.
    panes: []const Pane,
    splits: []const Split,
    /// All layers in Rex's back-to-front order (index matches `Pane.layer` and `Split.layer`).
    layers: []const Layer,
};

pub const SessionView = struct {
    revision: u64,
    active_window_id: ?[]const u8,
    windows: []const Window,
};

/// Read a `session.view` payload. Strings are copied into `arena`.
pub fn fromValue(arena: Allocator, payload: Value) Error!SessionView {
    const o = try obj(payload);
    const revision: u64 = switch (o.get("revision") orelse return error.BadShape) {
        .integer => |n| if (n < 0) return error.BadShape else @intCast(n),
        else => return error.BadShape,
    };
    const active = try optId(arena, o.get("active_window_id"));
    const items = try list(o.get("windows") orelse Value.null);
    if (items.len > max_windows) return error.BadShape;
    const windows = try arena.alloc(Window, items.len);
    var panes: usize = 0;
    for (items, windows) |w, *out| {
        out.* = try window(arena, w);
        panes += out.panes.len;
        if (panes > max_panes_per_view) return error.BadShape;
    }
    return .{ .revision = revision, .active_window_id = active, .windows = windows };
}

/// Parse `bytes` (a `session.view` payload as JSON) and read it: for tests and the fuzzer.
pub fn fromSlice(arena: Allocator, bytes: []const u8) Error!SessionView {
    const v = std.json.parseFromSliceLeaky(Value, arena, bytes, .{}) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.BadShape,
    };
    return fromValue(arena, v);
}

fn obj(v: Value) Error!std.json.ObjectMap {
    return switch (v) {
        .object => |o| o,
        else => error.BadShape,
    };
}

/// An array, or null read as empty.
fn list(v: Value) Error![]const Value {
    return switch (v) {
        .null => &.{},
        .array => |a| a.items,
        else => error.BadShape,
    };
}

fn str(v: ?Value, max: usize) Error![]const u8 {
    const s = switch (v orelse return error.BadShape) {
        .string => |s| s,
        else => return error.BadShape,
    };
    if (s.len > max) return error.BadShape;
    return s;
}

fn optId(arena: Allocator, v: ?Value) Error!?[]const u8 {
    const x = v orelse return null;
    if (x == .null) return null;
    return try arena.dupe(u8, try str(x, max_id_bytes));
}

fn optLabel(arena: Allocator, v: ?Value) Error![]const u8 {
    const x = v orelse return "";
    if (x == .null) return "";
    return try arena.dupe(u8, try str(x, max_label_bytes));
}

fn num(v: Value) Error!f32 {
    const f: f64 = switch (v) {
        .integer => |n| @floatFromInt(n),
        .float => |f| f,
        .number_string => |s| std.fmt.parseFloat(f64, s) catch return error.BadShape,
        else => return error.BadShape,
    };
    if (!std.math.isFinite(f) or @abs(f) > 1e6) return error.BadShape;
    return @floatCast(f);
}

/// A rect inside the window (a little slack for rounding).
fn rect(v: ?Value) Error!Rect {
    const a = switch (v orelse return error.BadShape) {
        .array => |a| a.items,
        else => return error.BadShape,
    };
    if (a.len != 4) return error.BadShape;
    var r: Rect = undefined;
    for (a, &r) |x, *o| o.* = try num(x);
    const slack = 0.001;
    if (r[0] < -slack or r[1] < -slack or r[2] < 0 or r[3] < 0) return error.BadShape;
    if (r[0] + r[2] > 1 + slack or r[1] + r[3] > 1 + slack) return error.BadShape;
    return r;
}

const BlockInfo = struct { terminal: bool, label: []const u8 };

fn window(arena: Allocator, v: Value) Error!Window {
    const o = try obj(v);
    const id = (try optId(arena, o.get("window_id"))) orelse return error.BadShape;
    const layers = try list(o.get("layers") orelse return error.BadShape);
    if (layers.len > max_layers) return error.BadShape;

    var shown: std.ArrayList(Pane) = .empty;
    var hidden: std.ArrayList(Pane) = .empty;
    var splits: std.ArrayList(Split) = .empty;
    const layer_list = try arena.alloc(Layer, layers.len);
    for (layers, 0..) |lv, li| {
        const lo = try obj(lv);
        const layer_id = (try optId(arena, lo.get("layer_id"))) orelse "";
        const kind = try str(lo.get("kind"), 64);
        const bounds = try rect(lo.get("bounds"));
        // Rex: the first layer is the tiled one; draw a kind it does not know as floating.
        const floating = li != 0 or !std.mem.eql(u8, kind, "tiled");
        const minimized = floating and if (lo.get("state")) |s| (s == .string and std.mem.eql(u8, s.string, "minimized")) else false;
        layer_list[li] = .{
            .layer_id = layer_id,
            .index = @intCast(li),
            .bounds = bounds,
            .floating = floating,
            .minimized = minimized,
        };

        // The layer's blocks, for each pane's kind and label.
        var info: std.StringHashMapUnmanaged(BlockInfo) = .empty;
        const blocks = try list(lo.get("blocks") orelse return error.BadShape);
        if (blocks.len > max_panes_per_layer) return error.BadShape;
        for (blocks) |bv| {
            const bo = try obj(bv);
            const bid = try str(bo.get("block_id"), max_id_bytes);
            try info.put(arena, bid, .{
                .terminal = isTerminal(optStr(bo.get("flavor")), optStr(bo.get("creator_name"))),
                .label = try optLabel(arena, bo.get("label")),
            });
        }

        const layout = lo.get("layout") orelse return error.BadShape;
        if (layout == .null) continue;
        var leaves: usize = 0;
        const ctx: Walk = .{ .arena = arena, .layer = @intCast(li), .floating = floating, .minimized = minimized, .info = &info };
        try ctx.walk(layout, 0, if (minimized) &hidden else &shown, &splits, &leaves);
    }
    try shown.appendSlice(arena, hidden.items);
    return .{
        .window_id = id,
        .label = try optLabel(arena, o.get("label")),
        .focused = try optId(arena, o.get("focused_block_id")),
        .zoomed = try optId(arena, o.get("zoomed_block_id")),
        .tiled_zoomed = try optId(arena, o.get("tiled_zoomed_block_id")),
        .panes = shown.items,
        .splits = splits.items,
        .layers = layer_list,
    };
}

fn optStr(v: ?Value) ?[]const u8 {
    const x = v orelse return null;
    return if (x == .string) x.string else null;
}

/// A block of Rex's terminal creator, or one with no flavor or creator (an older server may leave
/// them out), as the hub's tree decides.
fn isTerminal(flavor: ?[]const u8, creator: ?[]const u8) bool {
    if (flavor) |f| return std.mem.startsWith(u8, f, "com.superlogical.terminal.");
    if (creator) |c| return std.mem.eql(u8, c, "com.superlogical.terminal");
    return true;
}

const Walk = struct {
    arena: Allocator,
    layer: u8,
    floating: bool,
    minimized: bool,
    info: *const std.StringHashMapUnmanaged(BlockInfo),

    fn walk(w: Walk, v: Value, depth: usize, panes: *std.ArrayList(Pane), splits: *std.ArrayList(Split), leaves: *usize) Error!void {
        if (depth > max_depth) return error.BadShape;
        const o = try obj(v);
        const r = try rect(o.get("rect"));
        const split = o.get("split") orelse Value.null;
        const block = o.get("block_id") orelse Value.null;
        if (split != .null) {
            if (block != .null) return error.BadShape;
            const so = try obj(split);
            const ratio = try num(so.get("ratio") orelse return error.BadShape);
            if (ratio < 0 or ratio > 1) return error.BadShape;
            const dir = try str(so.get("direction"), 64);
            try splits.append(w.arena, .{
                .split_id = (try optId(w.arena, so.get("split_id"))) orelse "",
                .vertical = std.mem.eql(u8, dir, "vertical"),
                .ratio = ratio,
                .rect = r,
                .layer = w.layer,
            });
            try w.walk(so.get("before") orelse return error.BadShape, depth + 1, panes, splits, leaves);
            try w.walk(so.get("after") orelse return error.BadShape, depth + 1, panes, splits, leaves);
            return;
        }
        const bid = try str(block, max_id_bytes);
        leaves.* += 1;
        if (leaves.* > max_panes_per_layer) return error.BadShape;
        const bi = w.info.get(bid) orelse BlockInfo{ .terminal = true, .label = "" };
        try panes.append(w.arena, .{
            .block_id = try w.arena.dupe(u8, bid),
            .rect = r,
            .layer = w.layer,
            .floating = w.floating,
            .minimized = w.minimized,
            .terminal = bi.terminal,
            .label = bi.label,
        });
    }
};

// ---- tests ----

const testing = std.testing;

/// The window the observation in docs/split-layout.md used: A top left, C bottom left, B the right
/// half (here not a terminal); a second window with one pane; a third with an unknown layer kind
/// and a minimized floating layer.
pub const sample =
    \\{"revision":14,"session_id":"session:s","label":"t","active_window_id":"window:1","windows":[
    \\ {"window_id":"window:1","label":"one","focused_block_id":"block:C","layers":[{"layer_id":"layer:1","kind":"tiled","bounds":[0,0,1,1],
    \\  "layout":{"rect":[0,0,1,1],"split":{"split_id":"split:h","direction":"horizontal","ratio":0.5,
    \\   "before":{"rect":[0,0,0.5,1],"split":{"split_id":"split:v","direction":"vertical","ratio":0.5,
    \\     "before":{"rect":[0,0,0.5,0.5],"block_id":"block:A"},"after":{"rect":[0,0.5,0.5,0.5],"block_id":"block:C"}}},
    \\   "after":{"rect":[0.5,0,0.5,1],"block_id":"block:B"}}},
    \\  "blocks":[{"block_id":"block:A","label":"a","flavor":"com.superlogical.terminal.shell"},{"block_id":"block:C","label":"c","flavor":"com.superlogical.terminal.shell"},{"block_id":"block:B","label":"files","flavor":"com.superlogical.fs.browser"}]}]},
    \\ {"window_id":"window:2","label":"two","layers":[{"layer_id":"layer:2","kind":"tiled","bounds":[0,0,1,1],"layout":{"rect":[0,0,1,1],"block_id":"block:D"},"blocks":[{"block_id":"block:D"}]}]},
    \\ {"window_id":"window:3","layers":[
    \\  {"layer_id":"layer:3","kind":"tiled","bounds":[0,0,1,1],"layout":{"rect":[0,0,1,1],"block_id":"block:E"},"blocks":[]},
    \\  {"layer_id":"layer:4","kind":"floating","state":"minimized","bounds":[0.1,0.1,0.5,0.5],"layout":{"rect":[0.1,0.1,0.5,0.5],"block_id":"block:M"},"blocks":[]},
    \\  {"layer_id":"layer:5","kind":"popover","bounds":[0.2,0.2,0.3,0.3],"layout":{"rect":[0.2,0.2,0.3,0.3],"block_id":"block:P"},"blocks":[]},
    \\  {"layer_id":"layer:6","kind":"floating","bounds":[0,0,1,1],"layout":null,"blocks":null}]}
    \\]}
;

test "view: panes in Rex's layout order, with rects, splits, kinds and focus" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const v = try fromSlice(arena.allocator(), sample);
    try testing.expectEqual(@as(u64, 14), v.revision);
    try testing.expectEqualStrings("window:1", v.active_window_id.?);
    try testing.expectEqual(@as(usize, 3), v.windows.len);

    const w1 = v.windows[0];
    try testing.expectEqualStrings("one", w1.label);
    try testing.expectEqualStrings("block:C", w1.focused.?);
    try testing.expectEqual(@as(usize, 3), w1.panes.len);
    try testing.expectEqualStrings("block:A", w1.panes[0].block_id);
    try testing.expectEqualStrings("block:C", w1.panes[1].block_id);
    try testing.expectEqualStrings("block:B", w1.panes[2].block_id);
    try testing.expectEqual(Rect{ 0, 0.5, 0.5, 0.5 }, w1.panes[1].rect);
    try testing.expect(w1.panes[0].terminal);
    try testing.expect(!w1.panes[2].terminal);
    try testing.expectEqualStrings("files", w1.panes[2].label);
    try testing.expectEqual(@as(usize, 2), w1.splits.len);
    try testing.expect(!w1.splits[0].vertical);
    try testing.expect(w1.splits[1].vertical);
    try testing.expectEqualStrings("split:v", w1.splits[1].split_id);

    const w2 = v.windows[1];
    try testing.expectEqual(@as(usize, 1), w2.panes.len);
    try testing.expect(w2.panes[0].terminal); // no flavor: an older server; drawn as a terminal
    try testing.expect(w2.focused == null);

    // The minimized floating pane comes last; an unknown layer kind is floating; an empty layer adds nothing.
    const w3 = v.windows[2];
    try testing.expectEqualStrings("", w3.label);
    try testing.expectEqual(@as(usize, 3), w3.panes.len);
    try testing.expectEqualStrings("block:E", w3.panes[0].block_id);
    try testing.expect(!w3.panes[0].floating);
    try testing.expectEqualStrings("block:P", w3.panes[1].block_id);
    try testing.expect(w3.panes[1].floating and !w3.panes[1].minimized);
    try testing.expectEqualStrings("block:M", w3.panes[2].block_id);
    try testing.expect(w3.panes[2].floating and w3.panes[2].minimized);
    try testing.expectEqual(@as(u8, 1), w3.panes[2].layer);
    try testing.expectEqual(@as(u8, 2), w3.panes[1].layer);
    try testing.expectEqual(@as(usize, 4), w3.layers.len);
    try testing.expectEqualStrings("layer:3", w3.layers[0].layer_id);
    try testing.expect(!w3.layers[0].floating);
    try testing.expectEqualStrings("layer:4", w3.layers[1].layer_id);
    try testing.expect(w3.layers[1].floating and w3.layers[1].minimized);
    try testing.expectEqual(Rect{ 0.1, 0.1, 0.5, 0.5 }, w3.layers[1].bounds);
    try testing.expectEqualStrings("layer:5", w3.layers[2].layer_id);
    try testing.expect(w3.layers[2].floating and !w3.layers[2].minimized);
    try testing.expectEqual(Rect{ 0.2, 0.2, 0.3, 0.3 }, w3.layers[2].bounds);
}

test "view: a session with no windows" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const v = try fromSlice(arena.allocator(), "{\"revision\":0,\"session_id\":null,\"windows\":null}");
    try testing.expectEqual(@as(usize, 0), v.windows.len);
    try testing.expect(v.active_window_id == null);
}

test "view: malformed or unbounded answers are BadShape, not a partial view" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bad = [_][]const u8{
        "[]",
        "{}",
        "{\"revision\":-1,\"windows\":[]}",
        "{\"revision\":1,\"windows\":{}}",
        // no window id; no layers
        "{\"revision\":1,\"windows\":[{\"layers\":[]}]}",
        "{\"revision\":1,\"windows\":[{\"window_id\":\"w\"}]}",
        // a rect outside the window, of the wrong length, or not a number
        "{\"revision\":1,\"windows\":[{\"window_id\":\"w\",\"layers\":[{\"kind\":\"tiled\",\"bounds\":[0,0,1,1],\"layout\":{\"rect\":[0.5,0,0.6,1],\"block_id\":\"b\"},\"blocks\":[]}]}]}",
        "{\"revision\":1,\"windows\":[{\"window_id\":\"w\",\"layers\":[{\"kind\":\"tiled\",\"bounds\":[0,0,1],\"layout\":null,\"blocks\":[]}]}]}",
        "{\"revision\":1,\"windows\":[{\"window_id\":\"w\",\"layers\":[{\"kind\":\"tiled\",\"bounds\":[0,0,1,\"1\"],\"layout\":null,\"blocks\":[]}]}]}",
        // a node with both a block and a split, or neither
        "{\"revision\":1,\"windows\":[{\"window_id\":\"w\",\"layers\":[{\"kind\":\"tiled\",\"bounds\":[0,0,1,1],\"layout\":{\"rect\":[0,0,1,1],\"block_id\":\"b\",\"split\":{\"direction\":\"horizontal\",\"ratio\":0.5,\"before\":{\"rect\":[0,0,1,1],\"block_id\":\"x\"},\"after\":{\"rect\":[0,0,1,1],\"block_id\":\"y\"}}},\"blocks\":[]}]}]}",
        "{\"revision\":1,\"windows\":[{\"window_id\":\"w\",\"layers\":[{\"kind\":\"tiled\",\"bounds\":[0,0,1,1],\"layout\":{\"rect\":[0,0,1,1]},\"blocks\":[]}]}]}",
        // a ratio outside 0..1
        "{\"revision\":1,\"windows\":[{\"window_id\":\"w\",\"layers\":[{\"kind\":\"tiled\",\"bounds\":[0,0,1,1],\"layout\":{\"rect\":[0,0,1,1],\"split\":{\"direction\":\"vertical\",\"ratio\":2,\"before\":{\"rect\":[0,0,1,1],\"block_id\":\"x\"},\"after\":{\"rect\":[0,0,1,1],\"block_id\":\"y\"}}},\"blocks\":[]}]}]}",
        "not json",
    };
    for (bad) |b| try testing.expectError(error.BadShape, fromSlice(a, b));
}

test "view: nesting deeper than max_depth is refused" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var buf: std.ArrayList(u8) = .empty;
    const levels = max_depth + 2;
    try buf.appendSlice(a, "{\"revision\":1,\"windows\":[{\"window_id\":\"w\",\"layers\":[{\"kind\":\"tiled\",\"bounds\":[0,0,1,1],\"layout\":");
    for (0..levels) |_| try buf.appendSlice(a, "{\"rect\":[0,0,1,1],\"split\":{\"direction\":\"vertical\",\"ratio\":0.5,\"after\":{\"rect\":[0,0,1,1],\"block_id\":\"y\"},\"before\":");
    try buf.appendSlice(a, "{\"rect\":[0,0,1,1],\"block_id\":\"x\"}");
    for (0..levels) |_| try buf.appendSlice(a, "}}");
    try buf.appendSlice(a, ",\"blocks\":[]}]}]}");
    try testing.expectError(error.BadShape, fromSlice(a, buf.items));
}

fn balancedTree(a: Allocator, out: *std.ArrayList(u8), depth: u32) !void {
    if (depth == 0) return out.appendSlice(a, "{\"rect\":[0,0,1,1],\"block_id\":\"x\"}");
    try out.appendSlice(a, "{\"rect\":[0,0,1,1],\"split\":{\"direction\":\"horizontal\",\"ratio\":0.5,\"before\":");
    try balancedTree(a, out, depth - 1);
    try out.appendSlice(a, ",\"after\":");
    try balancedTree(a, out, depth - 1);
    try out.appendSlice(a, "}}");
}

test "view: more panes in one answer than max_panes_per_view is refused" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // Nine windows of 64 panes each (a balanced tree of splits, depth 6): each window is within its bounds.
    var win: std.ArrayList(u8) = .empty;
    try win.appendSlice(a, "{\"window_id\":\"w\",\"layers\":[{\"kind\":\"tiled\",\"bounds\":[0,0,1,1],\"layout\":");
    try balancedTree(a, &win, 6);
    try win.appendSlice(a, ",\"blocks\":[]}]}");
    var buf: std.ArrayList(u8) = .empty;
    try buf.appendSlice(a, "{\"revision\":1,\"windows\":[");
    for (0..9) |i| {
        if (i > 0) try buf.append(a, ',');
        try buf.appendSlice(a, win.items);
    }
    try buf.appendSlice(a, "]}");
    try testing.expectError(error.BadShape, fromSlice(a, buf.items));
    // Eight of them (512 panes) are read.
    const eight = buf.items[0 .. buf.items.len - win.items.len - 3];
    const ok = try std.mem.concat(a, u8, &.{ eight, "]}" });
    const v = try fromSlice(a, ok);
    try testing.expectEqual(@as(usize, 8), v.windows.len);
}

fn readSample(gpa: Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    _ = try fromSlice(arena.allocator(), sample);
}

test "view: every allocation failure is reported, and nothing leaks" {
    try testing.checkAllAllocationFailures(testing.allocator, readSample, .{});
}
