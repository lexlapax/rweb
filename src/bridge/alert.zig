//! Terminal attention alerts parsed from Rex `block_event` messages and turned into
//! bridge-independent `alert` frames for browsers.
//!
//! Pure parsing, sanitization and bounded rate-limiting: no sockets, no Ghostty, so `zig build fuzz`
//! fuzzes `parse` directly on untrusted bytes.

const std = @import("std");
const Allocator = std.mem.Allocator;
const protocol = @import("protocol.zig");

pub const max_app_bytes = 48;
pub const max_text_bytes = 160;
pub const max_tracked_terminals = 256;

/// Minimum interval between alerts for one terminal, regardless of text changes.
pub const bell_cooldown_ms: i64 = 1_000;
pub const notice_cooldown_ms: i64 = 1_500;
/// Maximum non-clear alerts forwarded across all terminals in any one-second window.
pub const max_global_alerts_per_sec: u32 = 16;

pub const Kind = enum { blocked, @"error", notify, bell, clear };
pub const Detail = enum { permission, question, auth };

pub const Parsed = struct {
    session: []const u8,
    block: []const u8,
    kind: Kind,
    detail: ?Detail = null,
    app: ?[]const u8 = null,
    title: ?[]const u8 = null,
    msg: ?[]const u8 = null,
};

pub const OwnedParsed = struct {
    arena: std.heap.ArenaAllocator,
    value: Parsed,

    pub fn deinit(o: *OwnedParsed) void {
        o.arena.deinit();
    }
};

/// Parse one Rex `event` JSON frame. Returns an owned `Parsed` alert when the event is a terminal
/// `block_event` worth forwarding (`program_status_changed`, `program_status_removed`,
/// `desktop_notification`, `bell`), or null for any other or malformed event.
/// Parses into a temporary arena and copies only the bounded validated fields so the raw JSON DOM
/// is freed before returning.
pub fn parse(gpa: Allocator, json: []const u8) Allocator.Error!?OwnedParsed {
    var parse_arena = std.heap.ArenaAllocator.init(gpa);
    defer parse_arena.deinit();

    const root = std.json.parseFromSliceLeaky(std.json.Value, parse_arena.allocator(), json, .{}) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    return fromValue(gpa, root);
}

/// Read an alert from an already-parsed Rex `event` JSON tree (no second JSON parse). Copies only
/// the bounded validated fields into the returned arena.
pub fn fromValue(gpa: Allocator, root: std.json.Value) Allocator.Error!?OwnedParsed {
    var out_arena = std.heap.ArenaAllocator.init(gpa);
    errdefer out_arena.deinit();
    const out_al = out_arena.allocator();

    const parsed = try parseValue(out_al, root) orelse {
        out_arena.deinit();
        return null;
    };
    return .{ .arena = out_arena, .value = parsed };
}

fn parseValue(al: Allocator, root: std.json.Value) Allocator.Error!?Parsed {
    const outer = field(root, "payload") orelse return null;
    const outer_ty = strField(outer, "type") orelse return null;
    if (!std.mem.eql(u8, outer_ty, "session_event")) return null;

    const sp = field(outer, "payload") orelse return null;
    const sid = strField(sp, "session_id") orelse return null;
    if (sid.len == 0 or sid.len > protocol.max_id_bytes) return null;

    const ev = field(sp, "event") orelse return null;
    const ev_ty = strField(ev, "type") orelse return null;
    if (!std.mem.eql(u8, ev_ty, "block_event")) return null;

    const bp = field(ev, "payload") orelse return null;
    const bid = strField(bp, "block_id") orelse return null;
    if (bid.len == 0 or bid.len > protocol.max_id_bytes) return null;

    // Require `creator_name` == `"com.superlogical.terminal"` whenever the field is present.
    if (field(bp, "creator_name")) |creator| {
        if (creator != .string or !std.mem.eql(u8, creator.string, "com.superlogical.terminal")) return null;
    }

    const name = strField(bp, "name") orelse return null;
    const ev_pl = field(bp, "payload");

    if (std.mem.eql(u8, name, "bell")) {
        return .{ .session = try al.dupe(u8, sid), .block = try al.dupe(u8, bid), .kind = .bell };
    }
    if (std.mem.eql(u8, name, "desktop_notification")) {
        const pl = ev_pl orelse return null;
        const title = if (strField(pl, "title")) |t| try cleanText(al, t, max_text_bytes) else null;
        const body = if (strField(pl, "body")) |b| try cleanText(al, b, max_text_bytes) else null;
        if (title == null and body == null) return null;
        return .{ .session = try al.dupe(u8, sid), .block = try al.dupe(u8, bid), .kind = .notify, .title = title, .msg = body };
    }
    if (std.mem.eql(u8, name, "program_status_removed")) {
        return .{ .session = try al.dupe(u8, sid), .block = try al.dupe(u8, bid), .kind = .clear };
    }
    if (std.mem.eql(u8, name, "program_status_changed")) {
        const pl = ev_pl orelse return null;
        const rec = field(pl, "record") orelse return null;
        const st = strField(rec, "state") orelse return null;
        if (std.mem.eql(u8, st, "blocked") or std.mem.eql(u8, st, "error")) {
            const kind: Kind = if (std.mem.eql(u8, st, "blocked")) .blocked else .@"error";
            const detail: ?Detail = if (kind == .blocked) parseDetail(strField(rec, "kind")) else null;
            const raw_app = strField(rec, "effective_app") orelse strField(rec, "app");
            const app = if (raw_app) |x| try cleanText(al, x, max_app_bytes) else null;
            const title = if (strField(rec, "title")) |x| try cleanText(al, x, max_text_bytes) else null;
            const msg = if (strField(rec, "msg")) |x| try cleanText(al, x, max_text_bytes) else null;
            return .{ .session = try al.dupe(u8, sid), .block = try al.dupe(u8, bid), .kind = kind, .detail = detail, .app = app, .title = title, .msg = msg };
        }
        // Any other known or unknown state clears an earlier waiting/error status.
        return .{ .session = try al.dupe(u8, sid), .block = try al.dupe(u8, bid), .kind = .clear };
    }
    return null;
}

/// Known `program_status` blocked kinds per Rex's schema; unknown values are omitted.
pub fn parseDetail(s: ?[]const u8) ?Detail {
    const v = s orelse return null;
    if (std.mem.eql(u8, v, "permission")) return .permission;
    if (std.mem.eql(u8, v, "question")) return .question;
    if (std.mem.eql(u8, v, "auth")) return .auth;
    return null;
}

fn field(v: std.json.Value, name: []const u8) ?std.json.Value {
    if (v != .object) return null;
    return v.object.get(name);
}

fn strField(v: std.json.Value, name: []const u8) ?[]const u8 {
    const f = field(v, name) orelse return null;
    return if (f == .string) f.string else null;
}

/// Plain one-line text safe for titles, badges and notifications: strips C0 controls (turning
/// whitespace controls and U+2028/U+2029 into single spaces), DEL, UTF-8 C1 controls
/// (U+0080..U+009F), Unicode bidirectional controls and zero-width characters, collapses runs of
/// spaces, trims ends, and caps at a valid UTF-8 boundary of at most `max_bytes`. Returns null if
/// nothing remains or the input is not valid UTF-8.
pub fn cleanText(al: Allocator, input: []const u8, max_bytes: usize) Allocator.Error!?[]u8 {
    if (!std.unicode.utf8ValidateSlice(input) or max_bytes == 0) return null;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(al);
    var pending_space = false;
    var it = std.unicode.Utf8View.initUnchecked(input).iterator();
    while (it.nextCodepointSlice()) |slice| {
        const cp = std.unicode.utf8Decode(slice) catch unreachable; // validated above
        switch (cp) {
            ' ', '\t', '\n', '\r', 0x0b, 0x0c, 0x2028, 0x2029 => {
                if (out.items.len > 0) pending_space = true;
                continue;
            },
            0x00...0x08,
            0x0e...0x1f,
            0x7f,
            0x80...0x9f,
            0x061C,
            0x200B...0x200F,
            0x202A...0x202E,
            0x2066...0x2069,
            0xFEFF,
            => continue,
            else => {},
        }
        const need = slice.len + @as(usize, if (pending_space) 1 else 0);
        if (out.items.len + need > max_bytes) break;
        if (pending_space) {
            try out.append(al, ' ');
            pending_space = false;
        }
        try out.appendSlice(al, slice);
    }
    if (out.items.len == 0) {
        out.deinit(al);
        return null;
    }
    return try out.toOwnedSlice(al);
}

/// Encode one browser `alert` frame. Caller frees.
pub fn formatJson(gpa: Allocator, p: Parsed) Allocator.Error![]u8 {
    return std.json.Stringify.valueAlloc(gpa, .{
        .t = "alert",
        .session = p.session,
        .block = p.block,
        .kind = @tagName(p.kind),
        .detail = if (p.detail) |d| @tagName(d) else null,
        .app = p.app,
        .title = p.title,
        .msg = p.msg,
    }, .{ .emit_null_optional_fields = false });
}

/// Bounded per-terminal rate limiter and hub-wide alert budget for outgoing browser alerts.
/// Keeps at most `max_tracked_terminals` entries; evicts cleared and transient entries before
/// active blocked/error entries when full.
pub const Tracker = struct {
    entries: std.StringHashMapUnmanaged(Entry) = .empty,
    global_window_ms: i64 = std.math.minInt(i64),
    global_count: u32 = 0,

    const Entry = struct {
        kind: Kind,
        last_ms: i64,
        escalated: bool = false,
    };

    pub fn deinit(t: *Tracker, gpa: Allocator) void {
        t.clearAll(gpa);
        t.entries.deinit(gpa);
    }

    pub fn clearAll(t: *Tracker, gpa: Allocator) void {
        var it = t.entries.keyIterator();
        while (it.next()) |k| gpa.free(k.*);
        t.entries.clearRetainingCapacity();
    }

    fn priority(k: Kind) u8 {
        return switch (k) {
            .clear => 0,
            .bell => 1,
            .notify => 2,
            .blocked, .@"error" => 3,
        };
    }

    fn allowGlobal(t: *Tracker, now_ms: i64) bool {
        if (t.global_window_ms == std.math.minInt(i64) or now_ms - t.global_window_ms >= 1_000) {
            t.global_window_ms = now_ms;
            t.global_count = 0;
        }
        if (t.global_count >= max_global_alerts_per_sec) return false;
        t.global_count += 1;
        return true;
    }

    /// Decide whether `p` at time `now_ms` should be forwarded to viewers, updating tracked state.
    /// Per-terminal cooldown applies regardless of alert text so varying one character or
    /// oscillating clear/blocked cannot bypass rate limits.
    pub fn allow(t: *Tracker, gpa: Allocator, p: Parsed, now_ms: i64) Allocator.Error!bool {
        var kb: [512]u8 = undefined;
        const key = std.fmt.bufPrint(&kb, "{s}|{s}", .{ p.session, p.block }) catch return false;

        if (p.kind == .clear) {
            // Only forward a clear if this terminal had an active alert; keep the entry with
            // `last_ms` intact so clear -> blocked oscillation cannot bypass cooldown.
            if (t.entries.getPtr(key)) |e| {
                if (e.kind == .clear) return false;
                e.kind = .clear;
                return true;
            }
            return false;
        }

        const cooldown: i64 = switch (p.kind) {
            .bell => bell_cooldown_ms,
            .blocked, .@"error", .notify => notice_cooldown_ms,
            .clear => 0,
        };

        if (t.entries.getPtr(key)) |e| {
            const elapsed = now_ms - e.last_ms;
            const in_window = elapsed < cooldown;
            // Allow at most one immediate escalation per cooldown window (e.g. bell -> blocked),
            // never from `.clear` (prevents blocked -> clear -> blocked flood).
            const can_escalate = e.kind != .clear and !e.escalated and priority(p.kind) > priority(e.kind);
            if (in_window and !can_escalate) return false;
            if (!t.allowGlobal(now_ms)) return false;
            e.* = .{
                .kind = p.kind,
                .last_ms = now_ms,
                .escalated = if (in_window) true else false,
            };
            return true;
        }

        if (!t.allowGlobal(now_ms)) return false;
        if (t.entries.count() >= max_tracked_terminals) t.evictOne(gpa);
        const owned = try gpa.dupe(u8, key);
        errdefer gpa.free(owned);
        try t.entries.put(gpa, owned, .{ .kind = p.kind, .last_ms = now_ms, .escalated = false });
        return true;
    }

    /// Remove any tracked terminal whose key is no longer in `known` (and whose session wildcard
    /// `session|*` is not in `known`).
    pub fn prune(t: *Tracker, gpa: Allocator, known: *const std.StringHashMapUnmanaged(void)) void {
        var to_drop: [max_tracked_terminals][]const u8 = undefined;
        var n: usize = 0;
        var it = t.entries.keyIterator();
        while (it.next()) |kp| {
            const key = kp.*;
            if (known.contains(key)) continue;
            if (std.mem.indexOfScalar(u8, key, '|')) |sep| {
                var wb: [256]u8 = undefined;
                if (std.fmt.bufPrint(&wb, "{s}|*", .{key[0..sep]})) |wc| {
                    if (known.contains(wc)) continue;
                } else |_| {}
            }
            if (n < to_drop.len) {
                to_drop[n] = key;
                n += 1;
            }
        }
        for (to_drop[0..n]) |key| {
            if (t.entries.fetchRemove(key)) |kv| gpa.free(kv.key);
        }
    }

    /// Evict the lowest-priority oldest entry: `.clear` first, then `.bell`/`.notify`, then
    /// `.blocked`/`.@"error"`.
    fn evictOne(t: *Tracker, gpa: Allocator) void {
        var pick_key: ?[]const u8 = null;
        var pick_tier: u8 = std.math.maxInt(u8);
        var pick_ms: i64 = std.math.maxInt(i64);
        var it = t.entries.iterator();
        while (it.next()) |e| {
            const tier: u8 = switch (e.value_ptr.kind) {
                .clear => 0,
                .bell, .notify => 1,
                .blocked, .@"error" => 2,
            };
            if (tier < pick_tier or (tier == pick_tier and e.value_ptr.last_ms < pick_ms)) {
                pick_tier = tier;
                pick_ms = e.value_ptr.last_ms;
                pick_key = e.key_ptr.*;
            }
        }
        if (pick_key) |k| if (t.entries.fetchRemove(k)) |kv| gpa.free(kv.key);
    }
};

// ---- tests ----

const testing = std.testing;

test "parse: program_status_changed blocked with kind and sanitization" {
    const raw =
        \\{"type":"event","seq":7,"payload":{"type":"session_event","payload":{
        \\"session_id":"session:1","event":{"type":"block_event","payload":{
        \\"block_id":"block:2","creator_name":"com.superlogical.terminal",
        \\"name":"program_status_changed","payload":{"id":"","reason":"report","record":{
        \\"state":"blocked","kind":"permission","effective_app":"claude\u001b[31m",
        \\"title":"Run\tshell\ncommand","msg":"Allow\u0007  rm  ?\u009b31m",
        \\"updated_at":"2026-12-03T00:00:00Z"}}}}}}}
    ;
    var got = (try parse(testing.allocator, raw)).?;
    defer got.deinit();
    try testing.expectEqualStrings("session:1", got.value.session);
    try testing.expectEqualStrings("block:2", got.value.block);
    try testing.expectEqual(Kind.blocked, got.value.kind);
    try testing.expectEqual(Detail.permission, got.value.detail.?);
    try testing.expectEqualStrings("claude[31m", got.value.app.?);
    try testing.expectEqualStrings("Run shell command", got.value.title.?);
    try testing.expectEqualStrings("Allow rm ?31m", got.value.msg.?);

    const frame = try formatJson(testing.allocator, got.value);
    defer testing.allocator.free(frame);
    try testing.expect(std.mem.indexOf(u8, frame, "\"t\":\"alert\"") != null);
    try testing.expect(std.mem.indexOf(u8, frame, "\"kind\":\"blocked\"") != null);
    try testing.expect(std.mem.indexOf(u8, frame, "\"detail\":\"permission\"") != null);
}

test "parse: bell, desktop_notification, clear and non-terminal events" {
    const bell_raw =
        \\{"type":"event","seq":1,"payload":{"type":"session_event","payload":{
        \\"session_id":"session:1","event":{"type":"block_event","payload":{
        \\"block_id":"block:9","creator_name":"com.superlogical.terminal","name":"bell","payload":{}}}}}}
    ;
    var b = (try parse(testing.allocator, bell_raw)).?;
    defer b.deinit();
    try testing.expectEqual(Kind.bell, b.value.kind);

    const notif_raw =
        \\{"type":"event","seq":2,"payload":{"type":"session_event","payload":{
        \\"session_id":"session:1","event":{"type":"block_event","payload":{
        \\"block_id":"block:9","creator_name":"com.superlogical.terminal","name":"desktop_notification",
        \\"payload":{"title":"","body":"Waiting for approval"}}}}}}
    ;
    var n = (try parse(testing.allocator, notif_raw)).?;
    defer n.deinit();
    try testing.expectEqual(Kind.notify, n.value.kind);
    try testing.expect(n.value.title == null);
    try testing.expectEqualStrings("Waiting for approval", n.value.msg.?);

    const removed_raw =
        \\{"type":"event","seq":3,"payload":{"type":"session_event","payload":{
        \\"session_id":"session:1","event":{"type":"block_event","payload":{
        \\"block_id":"block:9","creator_name":"com.superlogical.terminal","name":"program_status_removed",
        \\"payload":{"ids":[""],"reason":"prompt"}}}}}}
    ;
    var r = (try parse(testing.allocator, removed_raw)).?;
    defer r.deinit();
    try testing.expectEqual(Kind.clear, r.value.kind);

    const other_creator =
        \\{"type":"event","seq":4,"payload":{"type":"session_event","payload":{
        \\"session_id":"session:1","event":{"type":"block_event","payload":{
        \\"block_id":"block:9","creator_name":"com.superlogical.fs","name":"bell","payload":{}}}}}}
    ;
    try testing.expect((try parse(testing.allocator, other_creator)) == null);
}

test "cleanText: UTF-8 boundary truncation, C1, BiDi and zero-width stripping" {
    // 3-byte UTF-8 check mark repeated 4 times = 12 bytes; cap at 10 -> 3 check marks (9 bytes).
    const s = (try cleanText(testing.allocator, "  ✓✓✓✓  ", 10)).?;
    defer testing.allocator.free(s);
    try testing.expectEqualStrings("✓✓✓", s);
    try testing.expect(std.unicode.utf8ValidateSlice(s));
    try testing.expect((try cleanText(testing.allocator, "\x00\x07\x1b\xc2\x9b   ", 32)) == null);

    // BiDi overrides, zero-width characters, and U+2028/U+2029 line separators.
    const dirty = "foo\u{202E}bar\u{200B}\u{FEFF}\u{2028}baz\u{061C}\x0bqux";
    const cleaned = (try cleanText(testing.allocator, dirty, 64)).?;
    defer testing.allocator.free(cleaned);
    try testing.expectEqualStrings("foobar baz qux", cleaned);
}

test "Tracker: per-terminal cooldown ignores text changes, global budget, priority eviction" {
    const a = testing.allocator;
    var tr: Tracker = .{};
    defer tr.deinit(a);

    const bell: Parsed = .{ .session = "s1", .block = "b1", .kind = .bell };
    try testing.expect(try tr.allow(a, bell, 1000));
    try testing.expect(!try tr.allow(a, bell, 1500));
    try testing.expect(try tr.allow(a, bell, 2000));

    const blocked: Parsed = .{ .session = "s1", .block = "b1", .kind = .blocked, .detail = .question, .msg = "Proceed?" };
    // First escalation from bell -> blocked is allowed immediately.
    try testing.expect(try tr.allow(a, blocked, 2050));
    // Identical or changed text within cooldown is suppressed (text variation cannot bypass cooldown).
    try testing.expect(!try tr.allow(a, blocked, 2200));
    const blocked2: Parsed = .{ .session = "s1", .block = "b1", .kind = .blocked, .detail = .question, .msg = "Deploy?" };
    try testing.expect(!try tr.allow(a, blocked2, 2250));
    // Lower-priority notify within cooldown is also suppressed.
    const notif: Parsed = .{ .session = "s1", .block = "b1", .kind = .notify, .msg = "Hi" };
    try testing.expect(!try tr.allow(a, notif, 2300));

    // Clear fires once, then suppresses duplicates; blocked right after clear still respects cooldown.
    const clr: Parsed = .{ .session = "s1", .block = "b1", .kind = .clear };
    try testing.expect(try tr.allow(a, clr, 2400));
    try testing.expect(!try tr.allow(a, clr, 2450));
    try testing.expect(!try tr.allow(a, blocked2, 2500));
    // Once cooldown elapses from last_ms (2050 + 1500 = 3550), allowed again.
    try testing.expect(try tr.allow(a, blocked2, 3600));

    // Hub-wide global budget: at most max_global_alerts_per_sec non-clear alerts in 1 second.
    var g: usize = 0;
    while (g < max_global_alerts_per_sec + 4) : (g += 1) {
        var bbuf: [32]u8 = undefined;
        const bid = std.fmt.bufPrint(&bbuf, "g{d}", .{g}) catch unreachable;
        const ok = try tr.allow(a, .{ .session = "sg", .block = bid, .kind = .bell }, 5_000);
        try testing.expectEqual(g < max_global_alerts_per_sec, ok);
    }

    // Bounded capacity & priority eviction: active blocked entry survives a flood of bells.
    try testing.expect(try tr.allow(a, .{ .session = "vip", .block = "b0", .kind = .blocked, .msg = "Auth" }, 7_000));
    var i: usize = 0;
    while (i < max_tracked_terminals + 10) : (i += 1) {
        var bbuf: [32]u8 = undefined;
        const bid = std.fmt.bufPrint(&bbuf, "b{d}", .{i}) catch unreachable;
        // Advance time by 100ms per alert so global budget (16/s) stays open.
        try testing.expect(try tr.allow(a, .{ .session = "s", .block = bid, .kind = .bell }, @intCast(10_000 + i * 100)));
    }
    try testing.expectEqual(@as(usize, max_tracked_terminals), tr.entries.count());
    try testing.expect(tr.entries.contains("vip|b0"));
}

test "Tracker and parse: checkAllAllocationFailures" {
    const raw =
        \\{"type":"event","seq":1,"payload":{"type":"session_event","payload":{
        \\"session_id":"session:1","event":{"type":"block_event","payload":{
        \\"block_id":"block:2","creator_name":"com.superlogical.terminal",
        \\"name":"program_status_changed","payload":{"id":"","reason":"report","record":{
        \\"state":"blocked","kind":"auth","app":"sudo","msg":"Password required",
        \\"updated_at":"2026-12-03T00:00:00Z"}}}}}}}
    ;
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(al: Allocator, input: []const u8) !void {
            var p = (try parse(al, input)) orelse return error.UnexpectedNull;
            defer p.deinit();
            var tr: Tracker = .{};
            defer tr.deinit(al);
            _ = try tr.allow(al, p.value, 1000);
            const js = try formatJson(al, p.value);
            al.free(js);
        }
    }.run, .{raw});
}
