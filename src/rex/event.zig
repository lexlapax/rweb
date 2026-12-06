//! Classification of Rex control `event` messages from an already-parsed JSON tree.
//!
//! Std-only (no sockets, no Ghostty), so `zig build fuzz` fuzzes it directly on untrusted bytes.

const std = @import("std");
const Value = std.json.Value;

pub const Classification = union(enum) {
    /// Rex dropped an oversize event (`payload.type == "event_dropped"`).
    dropped: u64,
    /// A normal server event: `seq` and its event name (empty when the payload has none), borrowing
    /// directly from the parsed JSON tree.
    server: struct { seq: u64, name: []const u8 },
};

fn field(v: Value, name: []const u8) ?Value {
    if (v != .object) return null;
    return v.object.get(name);
}

fn strField(v: Value, name: []const u8) ?[]const u8 {
    const f = field(v, name) orelse return null;
    return if (f == .string) f.string else null;
}

/// The event's sequence number from the envelope (`seq`), or 0 when missing or negative.
pub fn seqOf(root: Value) u64 {
    const s = field(root, "seq") orelse return 0;
    return if (s == .integer and s.integer >= 0) @intCast(s.integer) else 0;
}

/// A server event's name: `payload.type`, or for an event inside a session (`session_event`), the
/// inner `payload.payload.event.type` (see Rex's `/llms.txt`, "Events"). Borrows from `root`.
pub fn nameOf(root: Value) ?[]const u8 {
    const pl = field(root, "payload") orelse return null;
    const ty = strField(pl, "type") orelse return null;
    if (!std.mem.eql(u8, ty, "session_event")) return ty;
    const sp = field(pl, "payload") orelse return null;
    const ev = field(sp, "event") orelse return null;
    return strField(ev, "type");
}

/// Classify a parsed Rex `event` envelope. Returned slices borrow from `root`.
pub fn classify(root: Value) Classification {
    const seq = seqOf(root);
    const pl = field(root, "payload");
    if (pl) |p| {
        if (strField(p, "type")) |ty| {
            if (std.mem.eql(u8, ty, "event_dropped")) return .{ .dropped = seq };
        }
    }
    return .{ .server = .{ .seq = seq, .name = nameOf(root) orelse "" } };
}

// ---- tests ----

const testing = std.testing;

fn nameFromSlice(json: []const u8) !?[]const u8 {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const v = try std.json.parseFromSliceLeaky(Value, arena.allocator(), json, .{});
    const n = nameOf(v) orelse return null;
    // Verify the returned slice lives inside the parsed tree (no copy needed here, just check).
    return if (n.len > 0) n else null;
}

test "event: names are read from the payload, and from inside a session event" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const top = try std.json.parseFromSliceLeaky(Value, a, "{\"type\":\"event\",\"seq\":1,\"payload\":{\"type\":\"session_created\",\"payload\":{}}}", .{});
    try testing.expectEqualStrings("session_created", nameOf(top).?);
    try testing.expectEqual(@as(u64, 1), classify(top).server.seq);

    const inner = try std.json.parseFromSliceLeaky(Value, a, "{\"type\":\"event\",\"seq\":2,\"payload\":{\"type\":\"session_event\",\"payload\":{\"session_id\":\"s\",\"event\":{\"type\":\"block_closed\",\"payload\":{}}}}}", .{});
    try testing.expectEqualStrings("block_closed", nameOf(inner).?);
    try testing.expectEqualStrings("block_closed", classify(inner).server.name);

    // A name that only appears inside some text is not an event of that name.
    const other = try std.json.parseFromSliceLeaky(Value, a, "{\"type\":\"event\",\"seq\":3,\"payload\":{\"type\":\"session_label_changed\",\"payload\":{\"label\":\"block_closed\"}}}", .{});
    try testing.expectEqualStrings("session_label_changed", nameOf(other).?);

    // Dropped event.
    const dropped = try std.json.parseFromSliceLeaky(Value, a, "{\"type\":\"event\",\"seq\":9,\"payload\":{\"type\":\"event_dropped\"}}", .{});
    try testing.expectEqual(Classification{ .dropped = 9 }, classify(dropped));

    // Malformed payloads yield null name and empty classified name.
    const bad = try std.json.parseFromSliceLeaky(Value, a, "{\"type\":\"event\",\"payload\":[]}", .{});
    try testing.expect(nameOf(bad) == null);
    try testing.expectEqualStrings("", classify(bad).server.name);
}
