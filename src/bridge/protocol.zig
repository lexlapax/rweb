//! The browser protocol: the bridge's own, independent of Rex's. JSON text frames carry
//! commands and notices; binary frames carry terminal output for the terminal being viewed.
//!
//! Client to server (`t` names the message):
//!   tree                          refresh the session tree
//!   open {session, block}         view a terminal (replaces the one being viewed)
//!   close_view                    stop viewing
//!   in {d}                        typed or composed text (xterm.js onData)
//!   key {key}                     a physical key, as Rex's `client.key` takes it
//!   paste {d, force?, session, block}
//!                                 a `block.event`; a multi-line paste into a program without
//!                                 bracketed paste is refused (`code: confirm_multiline`) unless
//!                                 `force` says the user confirmed it
//!   fit {cols, rows, session, block}
//!                                 take ownership and resize (only when the user asks)
//!   term_action {action, session, block} / ul {name, size, session, block}
//!   ls {path, session, block} / dl {path, session, block}
//!   (`paste`, `fit`, `term_action`, `ul`, `ls` and `dl` can follow a wait in the page: for the clipboard, an
//!   answer, an upload's turn. They name the terminal they were asked for, and the bridge does them
//!   only if that is the terminal it has open for this page: `code: stale` otherwise, and
//!   `code: reload` for a page that names none, which an earlier rweb served.)
//!   redraw / more_history         a fresh redraw, the latter with all the scrollback
//!   text                          the screen and scrollback as plain text (reply: `text`)
//!   observe {on}                  this browser's read-only switch
//!   new_session {label?} / new_terminal {session} / rename_session {session, label}
//!   rename_block {session, block, label} / close_block {session, block} / destroy_session {session}
//!   peek {session, block}         the last lines of any terminal, for the switcher's thumbnails
//!                                 (reply: `peek`)
//!   focus_block {session, block} / focus_window {session, window}
//!                                 move Rex's focus as Rex for iOS does when a pane or a tab is picked
//!                                 on the phone (`session.focus_block`, `session.focus_window`)
//!   split {session, block, below?}
//!                                 split a pane and start a shell right of it (or below), as Rex for
//!                                 iOS's `+` does (`session.new_split`, focus on the new pane)
//!   resize_split {session, before, after, v, ratio}
//!                                 move the border between two panes (`session.resize_pane`); `v`: a
//!                                 border between top and bottom; `ratio` in [0.05, 0.95]
//!   size_pane {session, block, cols, rows}
//!                                 ask Rex for a pane's new size after a split or a border moved from the
//!                                 page; without taking the block, so it applies only when no other
//!                                 client owns it (`com.superlogical.terminal.resize`)
//!   move_pane {session, block, anchor, side}
//!                                 move `block` next to `anchor` (`left`|`right`|`top`|`bottom`),
//!                                 same session only (`session.move_block`; also used to dock a floating pane)
//!   swap_panes {session, block, other}
//!                                 swap two panes within one session (`session.swap_blocks`)
//!   move_tab {session, window, before?}
//!                                 reorder a window before `before` (or to the end when omitted; `session.move_window`)
//!   float {session, block, bounds?}
//!                                 float a tiled pane into a new floating layer (`session.float_block`)
//!   layer {session, block, action}
//!                                 `raise`, `minimize` or `restore` the floating layer holding `block`
//!   place_layer {session, block, bounds}
//!                                 move or resize the floating layer holding `block` (`session.resize_layer`)
//!   float_new {session, window?, bounds?}
//!                                 start a new floating terminal layer (`session.new_layer`)
//!   pane                          make this connection a pane socket, for good: it shows one terminal of
//!                                 a split and takes only `open`, `close_view`, `redraw` and `ping`; no
//!                                 tree or alerts are sent to it
//!   ping
//!   dbg                           keyboard diagnostics (`?dbg=1`), logged only with --debug-input
//! Server to client: see `hub.zig` (`tree`, `opened`, `theme`, `exited`, `closed`, `mode`, `rex`,
//! `info`, `alert`, `text`, `clip`, `ls`, `xfer`, `notice`, `error`, `pong`).
//!
//! Everything here is untrusted input: bounded, validated, and never trusted to be well formed.

const std = @import("std");
const Allocator = std.mem.Allocator;

/// Largest text frame the bridge reads from a browser.
pub const max_message_bytes = 64 * 1024;
/// Largest `in` or `paste` payload in one message.
pub const max_input_bytes = 32 * 1024;
pub const max_id_bytes = 200;
pub const max_label_bytes = 128;
pub const max_cols_rows = 1000;
/// A transfer is never announced as larger than this (the bridge's own cap is lower).
pub const max_transfer_size: i64 = 1 << 40;
pub const max_path_bytes = 1024;

/// The terminal a message was asked for (see the note on `paste` above).
pub const Target = struct { session: []const u8, block: []const u8 };

pub const Msg = union(enum) {
    tree,
    open: struct { session: []const u8, block: []const u8 },
    close_view,
    in: []const u8,
    /// The `key` object as JSON text, forwarded to `client.key`.
    key: []const u8,
    paste: struct { text: []const u8, force: bool = false, at: ?Target = null },
    fit: struct { cols: u16, rows: u16, at: ?Target = null },
    redraw,
    more_history,
    /// The screen and scrollback as plain text, for the page's Copy view.
    text,
    /// Title, folder, program and listening ports of the open terminal, for the page's header.
    info,
    /// List a directory (empty: the terminal's folder) for the download picker.
    ls: struct { path: []const u8, at: ?Target = null },
    /// Ask for a download token for a file.
    dl: struct { path: []const u8, at: ?Target = null },
    /// Ask for an upload token for a file the browser is about to send.
    ul: struct { name: []const u8, size: u64, at: ?Target = null },
    /// The newest text a program in the terminal copied (OSC 52).
    clip,
    /// `clear` or `reset` the open terminal.
    term_action: struct { action: TermAction, at: ?Target = null },
    observe: bool,
    new_session: ?[]const u8,
    new_terminal: []const u8,
    rename_session: struct { session: []const u8, label: []const u8 },
    rename_block: struct { session: []const u8, block: []const u8, label: []const u8 },
    close_block: struct { session: []const u8, block: []const u8 },
    destroy_session: []const u8,
    peek: struct { session: []const u8, block: []const u8 },
    focus_block: struct { session: []const u8, block: []const u8 },
    focus_window: struct { session: []const u8, window: []const u8 },
    split: struct { session: []const u8, block: []const u8, below: bool = false },
    resize_split: struct { session: []const u8, before: []const u8, after: []const u8, vertical: bool, ratio: f64 },
    size_pane: struct { session: []const u8, block: []const u8, cols: u16, rows: u16 },
    move_pane: struct { session: []const u8, block: []const u8, anchor: []const u8, side: MoveSide },
    swap_panes: struct { session: []const u8, block: []const u8, other: []const u8 },
    move_tab: struct { session: []const u8, window: []const u8, before: ?[]const u8 = null },
    float: struct { session: []const u8, block: []const u8, bounds: ?Bounds = null },
    layer: struct { session: []const u8, block: []const u8, action: LayerAction },
    place_layer: struct { session: []const u8, block: []const u8, bounds: Bounds },
    float_new: struct { session: []const u8, window: ?[]const u8 = null, bounds: ?Bounds = null },
    /// Make this connection a pane socket (see the list above).
    pane,
    ping,
    /// Keyboard diagnostics from the page (`?dbg=1`); logged by a bridge started with
    /// `--debug-input`, ignored otherwise.
    dbg,
};

pub const TermAction = enum { clear, reset };
pub const MoveSide = enum { left, right, top, bottom };
pub const LayerAction = enum { raise, minimize, restore };
/// Fractional window bounds `[x, y, w, h]` within `[0, 1]`, at least `min_layer_span` per side.
pub const Bounds = [4]f64;
pub const min_layer_span: f64 = 0.05;

pub const ParseError = error{ Malformed, TooLarge, UnknownType, BadField } || Allocator.Error;

/// Parse one text frame. Strings in the result live in `arena`.
pub fn parse(arena: Allocator, text: []const u8) ParseError!Msg {
    if (text.len > max_message_bytes) return error.TooLarge;
    const v = std.json.parseFromSliceLeaky(std.json.Value, arena, text, .{}) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Malformed,
    };
    if (v != .object) return error.Malformed;
    const o = v.object;
    const t = try str(o, "t", 32);
    // Every message type is a tag of `Msg`, and the switch is exhaustive: a new type does not
    // compile until it is parsed here (and given a rate class in `hub.zig`).
    const tag = std.meta.stringToEnum(std.meta.Tag(Msg), t) orelse return error.UnknownType;
    return switch (tag) {
        .tree => .tree,
        .close_view => .close_view,
        .redraw => .redraw,
        .more_history => .more_history,
        .text => .text,
        .info => .info,
        .clip => .clip,
        .ping => .ping,
        .pane => .pane,
        .dbg => .dbg,
        .ls => .{ .ls = .{ .path = try pathField(o, "path", true), .at = try target(o) } },
        .dl => .{ .dl = .{ .path = try pathField(o, "path", false), .at = try target(o) } },
        .ul => blk: {
            const name = try str(o, "name", 255);
            if (name.len == 0 or !std.unicode.utf8ValidateSlice(name)) return error.BadField;
            for (name) |c| if (c < 0x20 or c == 0x7f) return error.BadField;
            const sv = o.get("size") orelse return error.BadField;
            if (sv != .integer or sv.integer < 0 or sv.integer > max_transfer_size) return error.BadField;
            break :blk .{ .ul = .{ .name = name, .size = @intCast(sv.integer), .at = try target(o) } };
        },
        .term_action => blk: {
            const a = try str(o, "action", 16);
            const act = std.meta.stringToEnum(TermAction, a) orelse return error.BadField;
            break :blk .{ .term_action = .{ .action = act, .at = try target(o) } };
        },
        .open => .{ .open = .{ .session = try str(o, "session", max_id_bytes), .block = try str(o, "block", max_id_bytes) } },
        .in => .{ .in = try str(o, "d", max_input_bytes) },
        .paste => blk: {
            const force = if (o.get("force")) |f| (if (f == .bool) f.bool else return error.BadField) else false;
            break :blk .{ .paste = .{ .text = try str(o, "d", max_input_bytes), .force = force, .at = try target(o) } };
        },
        .key => .{ .key = try keyJson(arena, o) },
        .fit => .{ .fit = .{ .cols = try dim(o, "cols"), .rows = try dim(o, "rows"), .at = try target(o) } },
        .observe => blk: {
            const on = o.get("on") orelse return error.BadField;
            if (on != .bool) return error.BadField;
            break :blk .{ .observe = on.bool };
        },
        .new_session => .{ .new_session = if (o.get("label") != null) try label(o, "label") else null },
        .new_terminal => .{ .new_terminal = try str(o, "session", max_id_bytes) },
        .destroy_session => .{ .destroy_session = try str(o, "session", max_id_bytes) },
        .rename_session => .{ .rename_session = .{ .session = try str(o, "session", max_id_bytes), .label = try label(o, "label") } },
        .rename_block => .{ .rename_block = .{ .session = try str(o, "session", max_id_bytes), .block = try str(o, "block", max_id_bytes), .label = try label(o, "label") } },
        .close_block => .{ .close_block = .{ .session = try str(o, "session", max_id_bytes), .block = try str(o, "block", max_id_bytes) } },
        .peek => .{ .peek = .{ .session = try str(o, "session", max_id_bytes), .block = try str(o, "block", max_id_bytes) } },
        .focus_block => .{ .focus_block = .{ .session = try str(o, "session", max_id_bytes), .block = try str(o, "block", max_id_bytes) } },
        .focus_window => .{ .focus_window = .{ .session = try str(o, "session", max_id_bytes), .window = try str(o, "window", max_id_bytes) } },
        .split => .{ .split = .{ .session = try str(o, "session", max_id_bytes), .block = try str(o, "block", max_id_bytes), .below = try optBool(o, "below") } },
        .resize_split => blk: {
            const before = try str(o, "before", max_id_bytes);
            const after = try str(o, "after", max_id_bytes);
            if (std.mem.eql(u8, before, after)) return error.BadField;
            const rv = o.get("ratio") orelse return error.BadField;
            const ratio: f64 = switch (rv) {
                .float => |f| f,
                .integer => |i| @floatFromInt(i),
                else => return error.BadField,
            };
            if (!std.math.isFinite(ratio) or ratio < min_split_ratio or ratio > 1 - min_split_ratio) return error.BadField;
            break :blk .{ .resize_split = .{ .session = try str(o, "session", max_id_bytes), .before = before, .after = after, .vertical = try optBool(o, "v"), .ratio = ratio } };
        },
        .size_pane => .{ .size_pane = .{ .session = try str(o, "session", max_id_bytes), .block = try str(o, "block", max_id_bytes), .cols = try dim(o, "cols"), .rows = try dim(o, "rows") } },
        .move_pane => blk: {
            const session = try nonEmptyStr(o, "session", max_id_bytes);
            const block = try nonEmptyStr(o, "block", max_id_bytes);
            const anchor = try nonEmptyStr(o, "anchor", max_id_bytes);
            if (std.mem.eql(u8, block, anchor)) return error.BadField;
            const side_s = try str(o, "side", 16);
            const side = std.meta.stringToEnum(MoveSide, side_s) orelse return error.BadField;
            break :blk .{ .move_pane = .{ .session = session, .block = block, .anchor = anchor, .side = side } };
        },
        .swap_panes => blk: {
            const session = try nonEmptyStr(o, "session", max_id_bytes);
            const block = try nonEmptyStr(o, "block", max_id_bytes);
            const other = try nonEmptyStr(o, "other", max_id_bytes);
            if (std.mem.eql(u8, block, other)) return error.BadField;
            break :blk .{ .swap_panes = .{ .session = session, .block = block, .other = other } };
        },
        .move_tab => blk: {
            const session = try nonEmptyStr(o, "session", max_id_bytes);
            const window = try nonEmptyStr(o, "window", max_id_bytes);
            const before = try optNonEmptyStr(o, "before", max_id_bytes);
            if (before) |b| if (std.mem.eql(u8, window, b)) return error.BadField;
            break :blk .{ .move_tab = .{ .session = session, .window = window, .before = before } };
        },
        .float => .{ .float = .{
            .session = try nonEmptyStr(o, "session", max_id_bytes),
            .block = try nonEmptyStr(o, "block", max_id_bytes),
            .bounds = try optBounds(o, "bounds"),
        } },
        .layer => blk: {
            const session = try nonEmptyStr(o, "session", max_id_bytes);
            const block = try nonEmptyStr(o, "block", max_id_bytes);
            const act_s = try str(o, "action", 16);
            const action = std.meta.stringToEnum(LayerAction, act_s) orelse return error.BadField;
            break :blk .{ .layer = .{ .session = session, .block = block, .action = action } };
        },
        .place_layer => .{ .place_layer = .{
            .session = try nonEmptyStr(o, "session", max_id_bytes),
            .block = try nonEmptyStr(o, "block", max_id_bytes),
            .bounds = (try optBounds(o, "bounds")) orelse return error.BadField,
        } },
        .float_new => .{ .float_new = .{
            .session = try nonEmptyStr(o, "session", max_id_bytes),
            .window = try optNonEmptyStr(o, "window", max_id_bytes),
            .bounds = try optBounds(o, "bounds"),
        } },
    };
}

/// A border is never moved closer than this to a split's edge.
pub const min_split_ratio: f64 = 0.05;

/// An optional true/false field: false when absent, anything but a boolean is malformed.
fn optBool(o: std.json.ObjectMap, name: []const u8) ParseError!bool {
    const v = o.get(name) orelse return false;
    if (v != .bool) return error.BadField;
    return v.bool;
}

/// The terminal a message names: both `session` and `block`, or neither (a page from before they
/// were sent; the hub refuses it with a request to reload). One without the other is malformed.
fn target(o: std.json.ObjectMap) ParseError!?Target {
    if (!o.contains("session") and !o.contains("block")) return null;
    return .{ .session = try str(o, "session", max_id_bytes), .block = try str(o, "block", max_id_bytes) };
}

fn str(o: std.json.ObjectMap, name: []const u8, max: usize) ParseError![]const u8 {
    const v = o.get(name) orelse return error.BadField;
    if (v != .string) return error.BadField;
    if (v.string.len > max) return error.TooLarge;
    return v.string;
}

fn nonEmptyStr(o: std.json.ObjectMap, name: []const u8, max: usize) ParseError![]const u8 {
    const s = try str(o, name, max);
    if (s.len == 0) return error.BadField;
    return s;
}

fn optNonEmptyStr(o: std.json.ObjectMap, name: []const u8, max: usize) ParseError!?[]const u8 {
    const v = o.get(name) orelse return null;
    if (v == .null) return null;
    if (v != .string) return error.BadField;
    if (v.string.len == 0) return error.BadField;
    if (v.string.len > max) return error.TooLarge;
    return v.string;
}

fn optBounds(o: std.json.ObjectMap, name: []const u8) ParseError!?Bounds {
    const v = o.get(name) orelse return null;
    if (v == .null) return null;
    if (v != .array or v.array.items.len != 4) return error.BadField;
    var b: Bounds = undefined;
    for (v.array.items, &b) |item, *out| {
        out.* = switch (item) {
            .float => |f| f,
            .integer => |i| @floatFromInt(i),
            else => return error.BadField,
        };
        if (!std.math.isFinite(out.*)) return error.BadField;
    }
    if (b[0] < 0 or b[1] < 0 or b[2] < min_layer_span or b[3] < min_layer_span) return error.BadField;
    if (b[0] + b[2] > 1.0 + 1e-9 or b[1] + b[3] > 1.0 + 1e-9) return error.BadField;
    b[2] = @min(b[2], 1.0 - b[0]);
    b[3] = @min(b[3], 1.0 - b[1]);
    return b;
}

/// A label: no control characters, at most 128 bytes (Rex's own rule).
fn label(o: std.json.ObjectMap, name: []const u8) ParseError![]const u8 {
    const s = try str(o, name, max_label_bytes);
    for (s) |c| if (c < 0x20 or c == 0x7f) return error.BadField;
    return s;
}

fn dim(o: std.json.ObjectMap, name: []const u8) ParseError!u16 {
    const v = o.get(name) orelse return error.BadField;
    if (v != .integer or v.integer < 1 or v.integer > max_cols_rows) return error.BadField;
    return @intCast(v.integer);
}

/// The JSON text of an object-valued field.
/// A key press, rebuilt from fields checked one by one so that nothing the browser adds reaches
/// Rex's `client.key`, and with every value of the shape Rex expects.
fn keyJson(arena: Allocator, o: std.json.ObjectMap) ParseError![]const u8 {
    const v = o.get("key") orelse return error.BadField;
    if (v != .object) return error.BadField;
    const k = v.object;
    var it = k.iterator();
    while (it.next()) |e| {
        const known = [_][]const u8{ "key", "mods", "consumed_mods", "text", "unshifted_codepoint", "composing", "action" };
        for (known) |name| if (std.mem.eql(u8, e.key_ptr.*, name)) break else {} else return error.BadField;
    }
    const key = try wordField(k, "key", 40);
    const mods = if (k.contains("mods")) try wordField(k, "mods", 40) else "";
    const consumed = if (k.contains("consumed_mods")) try wordField(k, "consumed_mods", 40) else "";
    const action = if (k.contains("action")) try wordField(k, "action", 8) else "press";
    if (!std.mem.eql(u8, action, "press") and !std.mem.eql(u8, action, "repeat") and !std.mem.eql(u8, action, "release")) return error.BadField;
    var text: []const u8 = "";
    if (k.get("text")) |t| {
        if (t != .string or t.string.len > 16 or !std.unicode.utf8ValidateSlice(t.string)) return error.BadField;
        text = t.string;
    }
    var cp: i64 = 0;
    if (k.get("unshifted_codepoint")) |c| {
        if (c != .integer or c.integer < 0 or c.integer > 0x10FFFF) return error.BadField;
        cp = c.integer;
    }
    var composing = false;
    if (k.get("composing")) |c| {
        if (c != .bool) return error.BadField;
        composing = c.bool;
    }
    return std.json.Stringify.valueAlloc(arena, .{
        .key = key,
        .mods = mods,
        .consumed_mods = consumed,
        .text = text,
        .unshifted_codepoint = cp,
        .composing = composing,
        .action = action,
    }, .{}) catch return error.OutOfMemory;
}

/// A file or folder path from the browser: bounded, valid UTF-8, no control characters (no NUL,
/// no newline), and no leading UNC/network-share prefix (`\\` or `//`). `allow_empty` for a
/// listing of the terminal's own folder.
fn pathField(o: std.json.ObjectMap, name: []const u8, allow_empty: bool) ParseError![]const u8 {
    const p = try str(o, name, max_path_bytes);
    if (p.len == 0 and !allow_empty) return error.BadField;
    if (!std.unicode.utf8ValidateSlice(p)) return error.BadField;
    if (p.len >= 2 and ((p[0] == '\\' and p[1] == '\\') or (p[0] == '/' and p[1] == '/'))) return error.BadField;
    for (p) |c| if (c < 0x20 or c == 0x7f) return error.BadField;
    return p;
}

/// A short field made of letters, digits, `_`, `+`, `,` and `-` only (key names and modifier lists).
fn wordField(o: std.json.ObjectMap, name: []const u8, max: usize) ParseError![]const u8 {
    const v = o.get(name) orelse return error.BadField;
    if (v != .string or v.string.len > max) return error.BadField;
    for (v.string) |c| if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '+' and c != ',' and c != '-') return error.BadField;
    return v.string;
}

/// Code points stripped from browser pastes before they reach a terminal:
/// - C0 controls except TAB, LF and CR (NUL..BS, VT, FF, SO..US, including ESC)
/// - DEL (0x7F)
/// - C1 controls (U+0080..U+009F, including single-character CSI U+009B)
/// - Unicode bidirectional override/isolate controls (U+061C, U+200E..U+200F, U+202A..U+202E,
///   U+2066..U+2069) that can disguise pasted text in a confirmation dialog.
pub fn isStrippedPasteCodepoint(cp: u21) bool {
    if (cp < 0x20) return cp != '\t' and cp != '\n' and cp != '\r';
    if (cp == 0x7f) return true;
    if (cp >= 0x80 and cp <= 0x9f) return true;
    return switch (cp) {
        0x061C, 0x200E, 0x200F, 0x202A...0x202E, 0x2066...0x2069 => true,
        else => false,
    };
}

/// What a browser's paste may send to a terminal: `text` without control characters other than
/// TAB, LF and CR, without DEL, C1 controls (U+0080..U+009F) and without Unicode bidirectional
/// controls. Ordinary text and Unicode characters (including ones whose UTF-8 continuation bytes
/// fall in 0x80..0x9F) are kept whole. The result is valid UTF-8 when `text` is; `error.InvalidUtf8`
/// otherwise. Caller frees.
pub fn cleanPaste(gpa: Allocator, text: []const u8) error{ InvalidUtf8, OutOfMemory }![]u8 {
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidUtf8;
    var out = try std.ArrayList(u8).initCapacity(gpa, text.len);
    errdefer out.deinit(gpa);
    var it = std.unicode.Utf8View.initUnchecked(text).iterator();
    while (it.nextCodepointSlice()) |slice| {
        const cp = std.unicode.utf8Decode(slice) catch unreachable; // validated above
        if (isStrippedPasteCodepoint(cp)) continue;
        out.appendSliceAssumeCapacity(slice);
    }
    return out.toOwnedSlice(gpa);
}

// ---- tests ----

const testing = std.testing;

fn parseT(text: []const u8) ParseError!Msg {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const m = try parse(arena.allocator(), text);
    // Copy out nothing: only check tags and simple values in the tests below.
    return switch (m) {
        .in, .paste, .key, .ls, .dl, .ul, .open, .new_session, .new_terminal, .rename_session, .rename_block, .close_block, .destroy_session, .peek, .focus_block, .focus_window, .split, .resize_split, .size_pane, .move_pane, .swap_panes, .move_tab, .float, .layer, .place_layer, .float_new => .tree, // marker: parsed
        else => m,
    };
}

test "simple messages" {
    try testing.expectEqual(Msg.tree, try parseT("{\"t\":\"tree\"}"));
    try testing.expectEqual(Msg.ping, try parseT("{\"t\":\"ping\"}"));
    try testing.expectEqual(Msg.pane, try parseT("{\"t\":\"pane\"}"));
    // A border moves only inside the split, between two different panes; `below` and `v` are booleans.
    try testing.expectError(error.BadField, parseT("{\"t\":\"resize_split\",\"session\":\"s\",\"before\":\"a\",\"after\":\"b\",\"ratio\":0.99}"));
    try testing.expectError(error.BadField, parseT("{\"t\":\"resize_split\",\"session\":\"s\",\"before\":\"a\",\"after\":\"b\",\"ratio\":0}"));
    try testing.expectError(error.BadField, parseT("{\"t\":\"resize_split\",\"session\":\"s\",\"before\":\"a\",\"after\":\"a\",\"ratio\":0.5}"));
    try testing.expectError(error.BadField, parseT("{\"t\":\"resize_split\",\"session\":\"s\",\"before\":\"a\",\"after\":\"b\",\"ratio\":\"0.5\"}"));
    try testing.expectError(error.BadField, parseT("{\"t\":\"resize_split\",\"session\":\"s\",\"before\":\"a\",\"after\":\"b\"}"));
    try testing.expectError(error.BadField, parseT("{\"t\":\"split\",\"session\":\"s\",\"block\":\"b\",\"below\":1}"));
    {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const m = try parse(arena.allocator(), "{\"t\":\"resize_split\",\"session\":\"s\",\"before\":\"a\",\"after\":\"b\",\"v\":true,\"ratio\":1e-1}");
        try testing.expect(m.resize_split.vertical and m.resize_split.ratio == 0.1);
        const sp = try parse(arena.allocator(), "{\"t\":\"split\",\"session\":\"s\",\"block\":\"b\"}");
        try testing.expect(!sp.split.below);
    }
    try testing.expectError(error.BadField, parseT("{\"t\":\"size_pane\",\"session\":\"s\",\"block\":\"b\",\"cols\":0,\"rows\":5}"));
    try testing.expectError(error.BadField, parseT("{\"t\":\"size_pane\",\"session\":\"s\",\"block\":\"b\",\"cols\":80}"));
    try testing.expectError(error.BadField, parseT("{\"t\":\"size_pane\",\"session\":\"s\",\"cols\":80,\"rows\":24}"));
    {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const m = try parse(arena.allocator(), "{\"t\":\"size_pane\",\"session\":\"s\",\"block\":\"b\",\"cols\":70,\"rows\":40}");
        try testing.expect(m.size_pane.cols == 70 and m.size_pane.rows == 40 and std.mem.eql(u8, m.size_pane.block, "b"));
    }
    try testing.expectEqual(Msg.redraw, try parseT("{\"t\":\"redraw\"}"));
    try testing.expectEqual(Msg.info, try parseT("{\"t\":\"info\"}"));
    try testing.expectEqual(Msg{ .term_action = .{ .action = .clear } }, try parseT("{\"t\":\"term_action\",\"action\":\"clear\"}"));
    try testing.expectError(error.BadField, parseT("{\"t\":\"term_action\",\"action\":\"rm\"}"));
    try testing.expectEqual(Msg{ .observe = true }, try parseT("{\"t\":\"observe\",\"on\":true}"));
    try testing.expectEqual(Msg{ .fit = .{ .cols = 100, .rows = 30 } }, try parseT("{\"t\":\"fit\",\"cols\":100,\"rows\":30}"));
}

test "values are carried" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const m = try parse(arena.allocator(), "{\"t\":\"open\",\"session\":\"session:1\",\"block\":\"block:2\"}");
    try testing.expectEqualStrings("session:1", m.open.session);
    try testing.expectEqualStrings("block:2", m.open.block);
    const k = try parse(arena.allocator(), "{\"t\":\"key\",\"key\":{\"key\":\"key_a\",\"mods\":\"ctrl\"}}");
    try testing.expectEqualStrings("{\"key\":\"key_a\",\"mods\":\"ctrl\",\"consumed_mods\":\"\",\"text\":\"\",\"unshifted_codepoint\":0,\"composing\":false,\"action\":\"press\"}", k.key);
    const i = try parse(arena.allocator(), "{\"t\":\"in\",\"d\":\"ls\\r\"}");
    try testing.expectEqualStrings("ls\r", i.in);
    const s = try parse(arena.allocator(), "{\"t\":\"new_session\"}");
    try testing.expect(s.new_session == null);
}

test "rejects what it should" {
    const t = testing;
    try t.expectError(error.Malformed, parseT("not json"));
    try t.expectError(error.Malformed, parseT("[]"));
    try t.expectError(error.BadField, parseT("{}"));
    try t.expectError(error.UnknownType, parseT("{\"t\":\"rm -rf\"}"));
    try t.expectError(error.BadField, parseT("{\"t\":\"in\",\"d\":5}"));
    try t.expectError(error.BadField, parseT("{\"t\":\"key\",\"key\":\"x\"}"));
    try t.expectError(error.BadField, parseT("{\"t\":\"fit\",\"cols\":0,\"rows\":5}"));
    try t.expectError(error.BadField, parseT("{\"t\":\"fit\",\"cols\":100000,\"rows\":5}"));
    try t.expectError(error.BadField, parseT("{\"t\":\"fit\",\"cols\":\"8\",\"rows\":5}"));
    try t.expectError(error.BadField, parseT("{\"t\":\"observe\",\"on\":1}"));
    try t.expectError(error.BadField, parseT("{\"t\":\"rename_session\",\"session\":\"s\",\"label\":\"a\\nb\"}"));
    const long: [max_id_bytes + 1]u8 = @splat('x');
    const lj = try testing.allocator.print("{{\"t\":\"new_terminal\",\"session\":\"{s}\"}}", .{long});
    defer testing.allocator.free(lj);
    try t.expectError(error.TooLarge, parseT(lj));
    const big = try testing.allocator.alloc(u8, max_message_bytes + 1);
    defer testing.allocator.free(big);
    @memset(big, ' ');
    try t.expectError(error.TooLarge, parseT(big));
}

test "a key press is rebuilt from checked fields only" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const good = "{\"t\":\"key\",\"key\":{\"key\":\"key_a\",\"mods\":\"ctrl,shift\",\"consumed_mods\":\"\",\"text\":\"a\",\"unshifted_codepoint\":97,\"composing\":false,\"action\":\"press\"}}";
    const m = try parse(arena.allocator(), good);
    try testing.expectEqualStrings("{\"key\":\"key_a\",\"mods\":\"ctrl,shift\",\"consumed_mods\":\"\",\"text\":\"a\",\"unshifted_codepoint\":97,\"composing\":false,\"action\":\"press\"}", m.key);
    // An extra field, a missing one, a wrong type, a key name with odd characters, a bad action.
    const bad = [_][]const u8{
        "{\"t\":\"key\",\"key\":{\"key\":\"a\",\"mods\":\"\",\"consumed_mods\":\"\",\"text\":\"\",\"unshifted_codepoint\":0,\"composing\":false,\"action\":\"press\",\"session_id\":\"x\"}}",
        "{\"t\":\"key\",\"key\":{\"mods\":\"ctrl\"}}",
        "{\"t\":\"key\",\"key\":{\"key\":\"a\",\"mods\":\"\",\"consumed_mods\":\"\",\"text\":\"\",\"unshifted_codepoint\":\"97\",\"composing\":false,\"action\":\"press\"}}",
        "{\"t\":\"key\",\"key\":{\"key\":\"a\\\"}\",\"mods\":\"\",\"consumed_mods\":\"\",\"text\":\"\",\"unshifted_codepoint\":0,\"composing\":false,\"action\":\"press\"}}",
        "{\"t\":\"key\",\"key\":{\"key\":\"a\",\"mods\":\"\",\"consumed_mods\":\"\",\"text\":\"\",\"unshifted_codepoint\":0,\"composing\":false,\"action\":\"explode\"}}",
        "{\"t\":\"key\",\"key\":{\"key\":\"a\",\"mods\":\"\",\"consumed_mods\":\"\",\"text\":\"\",\"unshifted_codepoint\":99999999,\"composing\":false,\"action\":\"press\"}}",
        "{\"t\":\"mouse\",\"payload\":{}}",
    };
    for (bad) |b| try testing.expect(std.meta.isError(parse(arena.allocator(), b)));
}

test "transfer messages are checked" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("/etc", (try parse(a, "{\"t\":\"ls\",\"path\":\"/etc\"}")).ls.path);
    try testing.expectEqualStrings("", (try parse(a, "{\"t\":\"ls\",\"path\":\"\"}")).ls.path);
    try testing.expectEqualStrings("a b/c.txt", (try parse(a, "{\"t\":\"dl\",\"path\":\"a b/c.txt\"}")).dl.path);
    const u = try parse(a, "{\"t\":\"ul\",\"name\":\"pic.png\",\"size\":1234}");
    try testing.expectEqualStrings("pic.png", u.ul.name);
    try testing.expectEqual(@as(u64, 1234), u.ul.size);
    const bad = [_][]const u8{
        "{\"t\":\"dl\",\"path\":\"\"}", // nothing to download
        "{\"t\":\"dl\",\"path\":\"\\\\\\\\evil\\\\share\\\\a\"}", // UNC/SMB path
        "{\"t\":\"dl\",\"path\":\"//evil/share/a\"}", // double-slash UNC path
        "{\"t\":\"ls\",\"path\":\"\\\\\\\\.\\\\pipe\\\\rex\"}", // Windows device path
        "{\"t\":\"dl\",\"path\":\"a\\nb\"}", // a newline in a path
        "{\"t\":\"dl\",\"path\":\"a\\u0000b\"}", // NUL
        "{\"t\":\"ls\",\"path\":5}",
        "{\"t\":\"ul\",\"name\":\"\",\"size\":1}",
        "{\"t\":\"ul\",\"name\":\"a\\u0001\",\"size\":1}",
        "{\"t\":\"ul\",\"name\":\"a\",\"size\":-1}",
        "{\"t\":\"ul\",\"name\":\"a\",\"size\":1099511627777}",
        "{\"t\":\"ul\",\"name\":\"a\",\"size\":\"1\"}",
    };
    for (bad) |b| try testing.expect(std.meta.isError(parse(a, b)));
}

test "every message type is parsed as itself" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    for (std.meta.tags(std.meta.Tag(Msg))) |tag| {
        const text = try arena.allocator().print("{{\"t\":\"{s}\"}}", .{@tagName(tag)});
        // Without its fields a message may be refused, but never as an unknown type.
        if (parse(arena.allocator(), text)) |m| {
            try testing.expectEqual(tag, std.meta.activeTag(m));
        } else |e| try testing.expect(e != error.UnknownType);
    }
}

test "messages that can follow a wait name their terminal: both ids or neither" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const named = [_][]const u8{
        "{\"t\":\"paste\",\"d\":\"x\",\"session\":\"s1\",\"block\":\"b1\"}",
        "{\"t\":\"fit\",\"cols\":80,\"rows\":24,\"session\":\"s1\",\"block\":\"b1\"}",
        "{\"t\":\"term_action\",\"action\":\"reset\",\"session\":\"s1\",\"block\":\"b1\"}",
        "{\"t\":\"ul\",\"name\":\"a\",\"size\":1,\"session\":\"s1\",\"block\":\"b1\"}",
    };
    for (named) |text| {
        const at: ?Target = switch (try parse(a, text)) {
            .paste => |p| p.at,
            .fit => |f| f.at,
            .term_action => |t| t.at,
            .ul => |u| u.at,
            else => return error.TestUnexpectedResult,
        };
        try testing.expectEqualStrings("s1", at.?.session);
        try testing.expectEqualStrings("b1", at.?.block);
    }
    // None: parsed, for the hub to refuse with a request to reload.
    try testing.expect((try parse(a, "{\"t\":\"paste\",\"d\":\"x\"}")).paste.at == null);
    // Half a name, or one of the wrong shape or length, is malformed.
    for ([_][]const u8{
        "{\"t\":\"paste\",\"d\":\"x\",\"session\":\"s1\"}",
        "{\"t\":\"paste\",\"d\":\"x\",\"block\":\"b1\"}",
        "{\"t\":\"fit\",\"cols\":80,\"rows\":24,\"session\":1,\"block\":\"b1\"}",
        "{\"t\":\"term_action\",\"action\":\"clear\",\"session\":\"s1\",\"block\":null}",
    }) |text| try testing.expectError(error.BadField, parse(a, text));
    const long = try a.print("{{\"t\":\"ul\",\"name\":\"a\",\"size\":1,\"session\":\"{s}\",\"block\":\"b\"}}", .{@as([]const u8, &@as([max_id_bytes + 1]u8, @splat('s')))});
    try testing.expectError(error.TooLarge, parse(a, long));
}

/// Every message type, one each, as a page sends it (with its terminal named where it takes one).
const one_of_each = [_][]const u8{
    "{\"t\":\"tree\"}",
    "{\"t\":\"open\",\"session\":\"s\",\"block\":\"b\"}",
    "{\"t\":\"close_view\"}",
    "{\"t\":\"in\",\"d\":\"ls -la\"}",
    "{\"t\":\"key\",\"key\":{\"key\":\"enter\",\"mods\":\"ctrl\",\"action\":\"press\",\"text\":\"x\"}}",
    "{\"t\":\"paste\",\"d\":\"two\\nlines\",\"force\":true,\"session\":\"s\",\"block\":\"b\"}",
    "{\"t\":\"fit\",\"cols\":80,\"rows\":24,\"session\":\"s\",\"block\":\"b\"}",
    "{\"t\":\"redraw\"}",
    "{\"t\":\"more_history\"}",
    "{\"t\":\"text\"}",
    "{\"t\":\"info\"}",
    "{\"t\":\"ls\",\"path\":\"/tmp\",\"session\":\"s\",\"block\":\"b\"}",
    "{\"t\":\"dl\",\"path\":\"/tmp/a b\",\"session\":\"s\",\"block\":\"b\"}",
    "{\"t\":\"ul\",\"name\":\"a.txt\",\"size\":3,\"session\":\"s\",\"block\":\"b\"}",
    "{\"t\":\"clip\"}",
    "{\"t\":\"term_action\",\"action\":\"reset\",\"session\":\"s\",\"block\":\"b\"}",
    "{\"t\":\"observe\",\"on\":true}",
    "{\"t\":\"new_session\",\"label\":\"work\"}",
    "{\"t\":\"new_terminal\",\"session\":\"s\"}",
    "{\"t\":\"rename_session\",\"session\":\"s\",\"label\":\"x\"}",
    "{\"t\":\"rename_block\",\"session\":\"s\",\"block\":\"b\",\"label\":\"y\"}",
    "{\"t\":\"close_block\",\"session\":\"s\",\"block\":\"b\"}",
    "{\"t\":\"destroy_session\",\"session\":\"s\"}",
    "{\"t\":\"peek\",\"session\":\"s\",\"block\":\"b\"}",
    "{\"t\":\"focus_block\",\"session\":\"s\",\"block\":\"b\"}",
    "{\"t\":\"focus_window\",\"session\":\"s\",\"window\":\"w\"}",
    "{\"t\":\"split\",\"session\":\"s\",\"block\":\"b\",\"below\":true}",
    "{\"t\":\"resize_split\",\"session\":\"s\",\"before\":\"a\",\"after\":\"b\",\"v\":false,\"ratio\":0.6}",
    "{\"t\":\"size_pane\",\"session\":\"s\",\"block\":\"b\",\"cols\":80,\"rows\":24}",
    "{\"t\":\"move_pane\",\"session\":\"s\",\"block\":\"b1\",\"anchor\":\"b2\",\"side\":\"right\"}",
    "{\"t\":\"swap_panes\",\"session\":\"s\",\"block\":\"b1\",\"other\":\"b2\"}",
    "{\"t\":\"move_tab\",\"session\":\"s\",\"window\":\"w1\",\"before\":\"w2\"}",
    "{\"t\":\"float\",\"session\":\"s\",\"block\":\"b1\",\"bounds\":[0.1,0.1,0.5,0.5]}",
    "{\"t\":\"layer\",\"session\":\"s\",\"block\":\"b1\",\"action\":\"raise\"}",
    "{\"t\":\"place_layer\",\"session\":\"s\",\"block\":\"b1\",\"bounds\":[0.2,0.2,0.5,0.5]}",
    "{\"t\":\"float_new\",\"session\":\"s\",\"window\":\"w1\",\"bounds\":[0.15,0.1,0.7,0.75]}",
    "{\"t\":\"pane\"}",
    "{\"t\":\"ping\"}",
    "{\"t\":\"dbg\",\"what\":\"anything\"}",
};

comptime {
    // A new message type does not compile until it has a sample above.
    if (one_of_each.len != @typeInfo(Msg).@"union".field_names.len) @compileError("protocol: one_of_each needs a sample of every message type");
}

fn parseEach(a: Allocator, texts: []const []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var seen: std.EnumSet(std.meta.Tag(Msg)) = .init(.{});
    for (texts) |t| seen.insert(std.meta.activeTag(try parse(arena.allocator(), t)));
    if (seen.count() != texts.len) return error.TestUnexpectedResult;
}

test "protocol: every message type parses, and a failed allocation at any point is OutOfMemory with nothing leaked" {
    try testing.checkAllAllocationFailures(testing.allocator, parseEach, .{@as([]const []const u8, &one_of_each)});
}

test "cleanPaste removes C0 (except TAB/LF/CR), DEL, C1 and BiDi controls and keeps ordinary Unicode" {
    const a = testing.allocator;
    const out = try cleanPaste(a, "a\x1bb\xc2\x9bc\xc2\xa0e\u{00e9}\t\n\r");
    defer a.free(out);
    try testing.expectEqualStrings("abc\xc2\xa0e\u{00e9}\t\n\r", out);

    // Exhaustively check every ASCII control byte 0x00..0x1f and 0x7f.
    var all_ctrl: [33]u8 = undefined;
    for (0..32) |i| all_ctrl[i] = @intCast(i);
    all_ctrl[32] = 0x7f;
    const stripped_ctrl = try cleanPaste(a, &all_ctrl);
    defer a.free(stripped_ctrl);
    try testing.expectEqualStrings("\t\n\r", stripped_ctrl);

    // Every C1 control U+0080..U+009F is stripped.
    var c1: std.ArrayList(u8) = .empty;
    defer c1.deinit(a);
    try c1.append(a, 'x');
    for (0x80..0xa0) |cp| {
        var enc: [4]u8 = undefined;
        const n = std.unicode.utf8Encode(@intCast(cp), &enc) catch unreachable;
        try c1.appendSlice(a, enc[0..n]);
    }
    try c1.append(a, 'y');
    const stripped_c1 = try cleanPaste(a, c1.items);
    defer a.free(stripped_c1);
    try testing.expectEqualStrings("xy", stripped_c1);

    // Unicode BiDi controls are stripped.
    const bidi = "a\u{061C}\u{200E}\u{200F}\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}\u{2066}\u{2067}\u{2068}\u{2069}b";
    const stripped_bidi = try cleanPaste(a, bidi);
    defer a.free(stripped_bidi);
    try testing.expectEqualStrings("ab", stripped_bidi);

    // Characters whose UTF-8 holds bytes 0x80 to 0x9f are ordinary text, not C1 controls.
    const text = "it\u{2019}s \u{201c}fine\u{201d} \u{2014} 5\u{20ac} Stra\u{00df}e \u{0410}\u{0411} \u{1f600} \u{65e5}\u{672c}";
    const kept = try cleanPaste(a, text);
    defer a.free(kept);
    try testing.expectEqualStrings(text, kept);
    // A bare 0x9b is not UTF-8: refused, never sent half-cleaned.
    try testing.expectError(error.InvalidUtf8, cleanPaste(a, "x\x9by"));
}

fn cleanAndFree(a: Allocator, text: []const u8) !void {
    a.free(try cleanPaste(a, text));
}

test "cleanPaste fails cleanly at every allocation" {
    try testing.checkAllAllocationFailures(testing.allocator, cleanAndFree, .{"a\x1bb\xc2\x9bc it\u{2019}s \u{1f600}\n"});
}

test "pane move and floating layer messages validate fields and bounds" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const mp = try parse(a, "{\"t\":\"move_pane\",\"session\":\"s\",\"block\":\"b1\",\"anchor\":\"b2\",\"side\":\"top\"}");
    try testing.expectEqual(MoveSide.top, mp.move_pane.side);
    const mt = try parse(a, "{\"t\":\"move_tab\",\"session\":\"s\",\"window\":\"w1\"}");
    try testing.expect(mt.move_tab.before == null);
    const fl = try parse(a, "{\"t\":\"float\",\"session\":\"s\",\"block\":\"b1\"}");
    try testing.expect(fl.float.bounds == null);
    const la = try parse(a, "{\"t\":\"layer\",\"session\":\"s\",\"block\":\"b1\",\"action\":\"minimize\"}");
    try testing.expectEqual(LayerAction.minimize, la.layer.action);
    const pl = try parse(a, "{\"t\":\"place_layer\",\"session\":\"s\",\"block\":\"b1\",\"bounds\":[0.1,0.2,0.5,0.6]}");
    try testing.expectEqual(Bounds{ 0.1, 0.2, 0.5, 0.6 }, pl.place_layer.bounds);
    const fnw = try parse(a, "{\"t\":\"float_new\",\"session\":\"s\"}");
    try testing.expect(fnw.float_new.window == null and fnw.float_new.bounds == null);

    // No close_layer message exists.
    try testing.expectError(error.UnknownType, parse(a, "{\"t\":\"close_layer\",\"session\":\"s\",\"block\":\"b1\"}"));

    const bad = [_][]const u8{
        "{\"t\":\"move_pane\",\"session\":\"s\",\"block\":\"b1\",\"anchor\":\"b1\",\"side\":\"left\"}", // same block
        "{\"t\":\"move_pane\",\"session\":\"s\",\"block\":\"b1\",\"anchor\":\"b2\",\"side\":\"center\"}", // bad side
        "{\"t\":\"move_pane\",\"session\":\"\",\"block\":\"b1\",\"anchor\":\"b2\",\"side\":\"left\"}", // empty id
        "{\"t\":\"swap_panes\",\"session\":\"s\",\"block\":\"b1\",\"other\":\"b1\"}", // same block
        "{\"t\":\"move_tab\",\"session\":\"s\",\"window\":\"w1\",\"before\":\"w1\"}", // same window
        "{\"t\":\"move_tab\",\"session\":\"s\",\"window\":\"w1\",\"before\":\"\"}", // empty before
        "{\"t\":\"float\",\"session\":\"s\",\"block\":\"b1\",\"bounds\":[0,0,0.01,0.5]}", // too narrow
        "{\"t\":\"float\",\"session\":\"s\",\"block\":\"b1\",\"bounds\":[-0.1,0,0.5,0.5]}", // negative x
        "{\"t\":\"float\",\"session\":\"s\",\"block\":\"b1\",\"bounds\":[0.6,0,0.5,0.5]}", // x + w > 1
        "{\"t\":\"float\",\"session\":\"s\",\"block\":\"b1\",\"bounds\":[0,0,0.5]}", // short array
        "{\"t\":\"layer\",\"session\":\"s\",\"block\":\"b1\",\"action\":\"close\"}", // bad action
        "{\"t\":\"place_layer\",\"session\":\"s\",\"block\":\"b1\"}", // missing bounds
        "{\"t\":\"place_layer\",\"session\":\"s\",\"block\":\"b1\",\"bounds\":[0,0.7,0.5,0.5]}", // y + h > 1
        "{\"t\":\"float_new\",\"session\":\"s\",\"window\":\"\"}", // empty window
    };
    for (bad) |b| try testing.expectError(error.BadField, parse(a, b));
}
