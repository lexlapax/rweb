//! The bridge's core: one Rex client, the session tree, the open terminals, and the browsers
//! (viewers) looking at them. It knows nothing about HTTP; a viewer is a bounded queue of
//! frames that a connection drains, so it is tested without sockets.
//!
//! Lock order, outermost first: `Hub.mu`, `Terminal.tmu`, the mirror's lock, `Terminal.vmu`,
//! `Viewer.mu`. Rex calls take no hub lock (each task calls through its own `Api`, from `Hub.rexApi`).
//! Nothing waits on Rex (a call, a stream, a snapshot) while holding `Hub.mu`. Output reaches viewers from the mirror's lock, so
//! pushing to a viewer never blocks: queues are bounded and an overflowing viewer is told to
//! redraw instead.
//!
//! A terminal lives while anything holds a reference to it (`Terminal.refs`, under `Hub.mu`): each
//! viewer looking at it (`Viewer.term`), and each task using it for a while (a handler, a redraw, a
//! restart; see `pin`). The last reference to go destroys it, outside `Hub.mu`.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const rex = @import("rex");
const Control = rex.control.Control;
const Api = rex.api.Api;
const Mirror = rex.mirror.Mirror;
const TerminalStream = rex.data.TerminalStream;
const Input = rex.input.Input;
const peek = @import("peek.zig");
const protocol = @import("protocol.zig");
const alert = @import("alert.zig");
const xfer = @import("xfer.zig");

const log = std.log.scoped(.hub);
const assert = std.debug.assert;
const lockHeld = rex.sync.held;

pub const Config = struct {
    /// The bridge never writes, resizes or takes ownership, whatever a browser asks.
    observe_only: bool = false,
    /// Scrollback rows sent when a terminal is opened. `more_history` sends more (see
    /// `max_redraw_history_rows`).
    history_lines: u32 = 1000,
    /// Live output held for one viewer before it is dropped to a redraw.
    max_live_bytes: usize = 1 << 20,
    /// File transfer: off unless the owner turns it on. See `xfer.zig`.
    transfer: xfer.Config = .{},
    /// The bridge logs what the page reports about typing (`--debug-input`); the page sends those
    /// reports only when the mode frame says this is on.
    debug_input: bool = false,
    /// Browsers sign in with a token (the SSH-tunnel layout): the page then reconnects only when asked,
    /// so a credential is never re-sent to a local port nobody checked after the tunnel dropped.
    token_mode: bool = false,
    /// This rweb's version (`build.zig.zon`), for the page's About item. The mode frame carries it only
    /// to a page that has passed every access check; null leaves it out (tests that do not set it).
    version: ?[]const u8 = null,
};

/// What a queued frame is, so that stale ones are replaced instead of piling up.
pub const Kind = enum { live, reply, copy, alert, opened, theme, redraw, mode, rex, tree, closed, exited };

pub const Frame = struct {
    binary: bool,
    data: []u8,
    kind: Kind = .reply,
    /// `data` is the front of a live buffer of `max_live_frame` bytes (see `Viewer.pushLive`), which is
    /// handed back to the viewer's pool after sending (`Viewer.recycle`) or freed whole.
    pooled: bool = false,
    /// Non-zero hash of `(session, block)` for `.alert` frames so newer alerts for the same terminal
    /// coalesce in place; `alert_clear` marks `.clear`/`.reset` frames that must not be dropped.
    alert_key_hash: u64 = 0,
    alert_clear: bool = false,

    pub fn deinit(f: Frame, gpa: Allocator) void {
        gpa.free(if (f.pooled) f.data.ptr[0..max_live_frame] else f.data);
    }
};

/// Live buffers a viewer keeps for reuse once sent: with one being written to the browser and one
/// being filled, live output needs no allocation once warm. At most this many times `max_live_frame`
/// stays allocated per viewer.
pub const live_pool_max = 2;

/// Most text the Copy view is sent (the end of the scrollback if there is more), and most rows it is
/// built from: the rows are chosen before anything is formatted.
pub const max_copy_bytes: usize = 1 << 20;
pub const max_copy_rows: u32 = 20_000;
/// A switcher thumbnail (`peek`): the end of a terminal's text read from Rex, and the lines of it kept.
pub const peek_tail_bytes: u32 = 2048;
pub const max_peek_lines: usize = 24;

/// Most scrollback rows in a redraw, even when a viewer asked for all of it.
pub const max_redraw_history_rows: u32 = 10_000;
/// Most reply frames, and their bytes, held for one viewer. State frames (mode, Rex state, theme)
/// and the tree replace their own queued copy instead; `closed` and `exited` always get through. With the
/// live-output cap and at most one queued redraw (bounded in rows), this bounds a viewer's queue.
pub const max_text_frames = 256;
pub const max_text_bytes: usize = 8 << 20;
/// Most alert frames queued for one viewer: bounded apart from replies so a burst of terminal bells
/// cannot crowd out replies or grow a slow viewer's queue.
pub const max_alert_frames = 32;
/// Live output joins the last unsent live frame up to this size, and every live frame is charged this
/// much on top of its bytes, so output in tiny pieces cannot fill a queue with tiny frames.
pub const max_live_frame: usize = 64 << 10;
pub const live_frame_overhead: usize = 64;
/// Cells (rows times columns) a redraw's scrollback, or the Copy view's text, is built from at most.
pub const max_redraw_cells: usize = 1_000_000;
pub const max_copy_cells: usize = 2_000_000;
/// A viewer that fell behind is redrawn at most this often.
pub const overflow_redraw_ms: i64 = 1000;

pub const Viewer = struct {
    hub: *Hub,
    /// Unique for the hub's lifetime; upload tokens name it (see `Hub.mayUpload`).
    id: u64 = 0,
    mu: Io.Mutex = .init,
    wake: Io.Event = .unset,
    /// Queued frames; those before `head` are sent.
    frames: std.ArrayList(Frame) = .empty,
    head: usize = 0,
    /// Sent live buffers kept for reuse (see `Frame.pooled`), guarded by `mu`.
    live_pool: [live_pool_max][]u8 = undefined,
    live_pool_len: usize = 0,
    /// Bytes of live output queued.
    live_bytes: usize = 0,
    /// Reply frames queued, and their bytes.
    text_frames: usize = 0,
    text_bytes: usize = 0,
    /// Alert frames queued.
    alert_frames: usize = 0,
    closed: bool = false,
    needs_redraw: bool = false,
    /// Goes up with every redraw request, so a redraw that fails clears only the requests it saw.
    redraw_seq: u64 = 0,
    /// No redraw before this time (awake clock, ms): set when the viewer falls behind.
    redraw_after_ms: i64 = 0,
    /// The tree generation last queued for this viewer.
    tree_gen: u64 = 0,
    /// Rows of scrollback in the next redraw; null for as much as a redraw may carry.
    history_lines: ?u32,
    /// This viewer's read-only switch.
    observe: bool,
    /// A pane socket (`pane` message): shows one terminal of a split and nothing else; never cleared.
    /// Set holding both `Hub.mu` and `mu`, so either lock reads it.
    pane: bool = false,
    /// The terminal being viewed. Set and cleared holding both `Hub.mu` and `mu`, so either lock
    /// reads it. While set, the viewer holds one of the terminal's references.
    term: ?*Terminal = null,
    /// Raised each time `term` is set or cleared (guarded by `mu`), so an upload started before
    /// switching away from a terminal cannot finish or paste even if the viewer switches back.
    view_gen: u64 = 0,
    /// The `closed` frame for `term`, made when the viewer was pointed at it (guarded by `mu`). With
    /// the frame slot every queueing keeps free (see `reserveLocked`), telling a viewer that its
    /// terminal went never needs memory: the page must not go on showing a terminal that is gone.
    closed_frame: ?[]u8 = null,
    /// Frames dropped because the viewer fell behind, for tests and logs.
    overflows: u32 = 0,
    /// Calls that make Rex or the mirror do real work, counted per second: a page cannot turn one
    /// browser tab into a load on Rex.
    heavy_window_start: i64 = std.math.minInt(i64),
    heavy_count: u32 = 0,
    read_window_start: i64 = std.math.minInt(i64),
    read_count: u32 = 0,

    /// Wait up to `timeout_ms` for the next frame; null on timeout or when closed. Does any
    /// pending redraw first. The caller frees the frame.
    pub fn next(v: *Viewer, timeout_ms: u32) !?Frame {
        while (true) {
            v.mu.lockUncancelable(v.hub.io);
            if (v.closed) {
                v.mu.unlock(v.hub.io);
                return null;
            }
            const now = std.Io.Clock.awake.now(v.hub.io).toMilliseconds();
            const due = v.needs_redraw and v.term != null;
            const redraw = due and now >= v.redraw_after_ms;
            // Queued frames go out while a paced redraw waits (output was dropped; replies stay).
            if (!redraw and v.head < v.frames.items.len) {
                const f = v.frames.items[v.head];
                v.head += 1;
                // Only output and the redraw are binary.
                assert(f.binary == (f.kind == .live or f.kind == .redraw));
                // The counts are exact: each frame takes back what queueing it charged.
                switch (f.kind) {
                    .live => {
                        assert(v.live_bytes >= f.data.len + live_frame_overhead);
                        v.live_bytes -= f.data.len + live_frame_overhead;
                    },
                    .reply, .copy => {
                        assert(v.text_frames >= 1 and v.text_bytes >= f.data.len);
                        v.text_frames -= 1;
                        v.text_bytes -= f.data.len;
                    },
                    .alert => {
                        assert(v.alert_frames >= 1);
                        v.alert_frames -= 1;
                    },
                    .opened, .theme, .redraw, .mode, .rex, .tree, .closed, .exited => {},
                }
                if (v.head == v.frames.items.len) {
                    v.frames.clearRetainingCapacity();
                    v.head = 0;
                    // Nothing queued: nothing counted.
                    assert(v.live_bytes == 0 and v.text_frames == 0 and v.text_bytes == 0 and v.alert_frames == 0);
                } else if (v.head >= 64 and v.head * 2 >= v.frames.items.len) v.compactLocked();
                v.mu.unlock(v.hub.io);
                return f;
            }
            if (redraw) {
                v.mu.unlock(v.hub.io);
                v.hub.redrawFor(v) catch |e| log.debug("redraw: {t}", .{e});
                continue;
            }
            // A redraw that is due later: wait for it (or for anything else) at most that long.
            const wait: u32 = if (due) @intCast(std.math.clamp(v.redraw_after_ms - now, 1, @as(i64, timeout_ms))) else timeout_ms;
            v.wake.reset();
            v.mu.unlock(v.hub.io);
            v.wake.waitTimeout(v.hub.io, .{ .duration = .{ .raw = .fromMilliseconds(wait), .clock = .awake } }) catch |e| switch (e) {
                error.Timeout => if (due) continue else return null,
                else => |x| return x,
            };
        }
    }

    /// Move the unsent frames to the front of the list.
    fn compactLocked(v: *Viewer) void {
        assert(lockHeld(&v.mu));
        const rest = v.frames.items[v.head..];
        std.mem.copyForwards(Frame, v.frames.items[0..rest.len], rest);
        v.frames.items.len = rest.len;
        v.head = 0;
    }

    /// A reply to something this viewer asked. Dropped when the viewer's reply budget is full.
    pub fn pushText(v: *Viewer, text: []const u8) void {
        v.push(.reply, text);
    }

    /// A text frame of `kind`. Never blocks. Mode, Rex state and theme frames replace a queued
    /// copy of themselves; `closed` and `exited` are always queued; replies count against the
    /// budget.
    pub fn push(v: *Viewer, kind: Kind, text: []const u8) void {
        const copy = v.hub.gpa.dupe(u8, text) catch return;
        v.pushOwned(kind, copy);
    }

    /// A reply made with the hub's allocator, queued as it is (no copy). The viewer owns it from
    /// here, queued or not.
    pub fn pushTextOwned(v: *Viewer, owned: []u8) void {
        v.pushOwned(.reply, owned);
    }

    /// As `push`, taking `copy` (made with the hub's allocator) instead of copying the text: the
    /// viewer owns it from here, and frees it if it is not queued.
    pub fn pushOwned(v: *Viewer, kind: Kind, copy: []u8) void {
        const gpa = v.hub.gpa;
        v.mu.lockUncancelable(v.hub.io);
        defer v.mu.unlock(v.hub.io);
        if (v.closed) return gpa.free(copy);
        switch (kind) {
            // Latest value wins: the first queued copy takes the new value, any later copy goes.
            .mode, .rex, .theme, .tree, .exited => {
                var placed = false;
                var w: usize = v.head;
                for (v.frames.items[v.head..]) |f| {
                    if (f.kind == kind) {
                        gpa.free(f.data);
                        if (placed) continue;
                        v.frames.items[w] = .{ .binary = false, .data = copy, .kind = kind };
                        placed = true;
                    } else v.frames.items[w] = f;
                    w += 1;
                }
                v.frames.items.len = w;
                if (placed) {
                    v.wake.set(v.hub.io);
                    return;
                }
            },
            .reply, .copy => if (v.text_frames >= max_text_frames or v.text_bytes + copy.len > max_text_bytes) {
                v.overflows +|= 1;
                return gpa.free(copy);
            },
            .alert => if (v.alert_frames >= max_alert_frames) {
                v.overflows +|= 1;
                return gpa.free(copy);
            },
            .live, .opened, .redraw, .closed => {},
        }
        v.reserveLocked(1) catch return gpa.free(copy);
        v.frames.appendAssumeCapacity(.{ .binary = false, .data = copy, .kind = kind });
        if (kind == .reply or kind == .copy) {
            v.text_frames += 1;
            v.text_bytes += copy.len;
        } else if (kind == .alert) {
            v.alert_frames += 1;
        }
        v.wake.set(v.hub.io);
    }

    /// Queue an alert frame for one terminal (`key_hash != 0`) or a global alert reset
    /// (`key_hash == 0, is_clear == true`). Alerts for the same terminal coalesce in place; clear
    /// and reset frames are never dropped at `max_alert_frames`.
    pub fn pushAlert(v: *Viewer, key_hash: u64, is_clear: bool, text: []const u8) void {
        const copy = v.hub.gpa.dupe(u8, text) catch return;
        v.pushAlertOwned(key_hash, is_clear, copy);
    }

    pub fn pushAlertOwned(v: *Viewer, key_hash: u64, is_clear: bool, copy: []u8) void {
        const gpa = v.hub.gpa;
        v.mu.lockUncancelable(v.hub.io);
        defer v.mu.unlock(v.hub.io);
        if (v.closed) return gpa.free(copy);

        // Global alert reset replaces every queued alert frame.
        if (key_hash == 0 and is_clear) {
            var w: usize = v.head;
            for (v.frames.items[v.head..]) |f| {
                if (f.kind == .alert) {
                    f.deinit(gpa);
                } else {
                    v.frames.items[w] = f;
                    w += 1;
                }
            }
            v.frames.items.len = w;
            v.alert_frames = 0;
            v.reserveLocked(1) catch return gpa.free(copy);
            v.frames.appendAssumeCapacity(.{ .binary = false, .data = copy, .kind = .alert, .alert_key_hash = 0, .alert_clear = true });
            v.alert_frames = 1;
            v.wake.set(v.hub.io);
            return;
        }

        // Coalesce with any already-queued alert for the same terminal.
        if (key_hash != 0) {
            for (v.frames.items[v.head..]) |*f| {
                if (f.kind == .alert and f.alert_key_hash == key_hash) {
                    gpa.free(f.data);
                    f.data = copy;
                    f.alert_clear = is_clear;
                    v.wake.set(v.hub.io);
                    return;
                }
            }
        }

        if (v.alert_frames >= max_alert_frames) {
            if (!is_clear) {
                v.overflows +|= 1;
                return gpa.free(copy);
            }
            // Never drop a `.clear`: evict the oldest non-clear alert frame to make room.
            var evicted = false;
            for (v.frames.items[v.head..], v.head..) |f, idx| {
                if (f.kind == .alert and !f.alert_clear) {
                    f.deinit(gpa);
                    _ = v.frames.orderedRemove(idx);
                    v.alert_frames -= 1;
                    evicted = true;
                    break;
                }
            }
            if (!evicted) {
                v.overflows +|= 1;
                return gpa.free(copy);
            }
        }

        v.reserveLocked(1) catch return gpa.free(copy);
        v.frames.appendAssumeCapacity(.{ .binary = false, .data = copy, .kind = .alert, .alert_key_hash = key_hash, .alert_clear = is_clear });
        v.alert_frames += 1;
        v.wake.set(v.hub.io);
    }

    /// Live terminal output. Never blocks and never fails: past the cap the queue is dropped and
    /// the viewer is marked for a redraw.
    pub fn pushLive(v: *Viewer, bytes: []const u8) void {
        v.mu.lockUncancelable(v.hub.io);
        defer v.mu.unlock(v.hub.io);
        if (v.closed or v.needs_redraw) return; // a redraw is coming, which includes this
        const gpa = v.hub.gpa;
        // Join the last unsent live frame when there is room: output often arrives in tiny pieces.
        if (v.frames.items.len > v.head) {
            const last = &v.frames.items[v.frames.items.len - 1];
            if (last.kind == .live and last.data.len + bytes.len <= max_live_frame) {
                if (v.live_bytes + bytes.len > v.hub.cfg.max_live_bytes) return v.overflowLocked();
                if (last.pooled) {
                    // The buffer is `max_live_frame` long: there is room in place.
                    const n = last.data.len;
                    last.data = last.data.ptr[0 .. n + bytes.len];
                    @memcpy(last.data[n..], bytes);
                    v.live_bytes += bytes.len;
                    v.wake.set(v.hub.io);
                    return;
                }
                if (gpa.realloc(last.data, last.data.len + bytes.len)) |grown| {
                    @memcpy(grown[last.data.len..], bytes);
                    last.data = grown;
                    v.live_bytes += bytes.len;
                    v.wake.set(v.hub.io);
                    return;
                } else |_| return v.overflowLocked();
            }
        }
        if (v.live_bytes + bytes.len + live_frame_overhead > v.hub.cfg.max_live_bytes) return v.overflowLocked();
        v.reserveLocked(1) catch return v.overflowLocked();
        if (bytes.len <= max_live_frame) {
            // A pooled buffer when one is free, else a new one of the full size (kept for reuse).
            const buf = if (v.live_pool_len > 0) blk: {
                v.live_pool_len -= 1;
                break :blk v.live_pool[v.live_pool_len];
            } else gpa.alloc(u8, max_live_frame) catch return v.overflowLocked();
            @memcpy(buf[0..bytes.len], bytes);
            v.frames.appendAssumeCapacity(.{ .binary = true, .data = buf[0..bytes.len], .kind = .live, .pooled = true });
        } else {
            const copy = gpa.dupe(u8, bytes) catch return v.overflowLocked();
            v.frames.appendAssumeCapacity(.{ .binary = true, .data = copy, .kind = .live });
        }
        v.live_bytes += bytes.len + live_frame_overhead;
        v.wake.set(v.hub.io);
    }

    /// The viewer fell behind: drop its queued screen content and redraw it, at most once a second.
    fn overflowLocked(v: *Viewer) void {
        assert(lockHeld(&v.mu));
        v.dropScreenLocked();
        v.needs_redraw = true;
        v.redraw_seq +%= 1;
        v.overflows +|= 1;
        const now = std.Io.Clock.awake.now(v.hub.io).toMilliseconds();
        v.redraw_after_ms = @max(v.redraw_after_ms, now + overflow_redraw_ms);
        v.wake.set(v.hub.io);
    }

    /// Room for `n` more frames, and one slot more that only `queueClosedLocked` uses. Every other
    /// queueing goes through here, so once a viewer has been pointed at a terminal (`claimLocked`
    /// reserves the slot) a `closed` always has room.
    fn reserveLocked(v: *Viewer, n: usize) Allocator.Error!void {
        assert(lockHeld(&v.mu));
        try v.frames.ensureUnusedCapacity(v.hub.gpa, n + 1);
    }

    /// Tell the viewer its terminal went, with the frame made when it was opened. Never allocates.
    fn queueClosedLocked(v: *Viewer) void {
        assert(lockHeld(&v.mu));
        const text = v.closed_frame orelse return;
        v.closed_frame = null;
        if (v.closed) return v.hub.gpa.free(text);
        // The kept slot is there (see `reserveLocked`); the screen content queued for a terminal that
        // is gone goes first anyway, so this frame cannot be left out.
        if (v.frames.items.len == v.frames.capacity) v.dropScreenLocked();
        if (v.frames.items.len == v.frames.capacity) {
            log.warn("no room to tell a viewer its terminal closed", .{});
            return v.hub.gpa.free(text);
        }
        v.frames.appendAssumeCapacity(.{ .binary = false, .data = text, .kind = .closed });
        v.wake.set(v.hub.io);
    }

    /// Drop queued screen content (live output, and any earlier redraw with its `opened` and theme
    /// frames): a redraw replaces all of it. Replies and state frames stay, in order.
    fn dropScreenLocked(v: *Viewer) void {
        assert(lockHeld(&v.mu));
        const gpa = v.hub.gpa;
        var w: usize = 0;
        for (v.frames.items[v.head..]) |f| switch (f.kind) {
            .live, .redraw, .opened, .theme => f.deinit(gpa), // a redraw brings the current theme
            .reply, .copy, .alert, .mode, .rex, .tree, .closed, .exited => {
                v.frames.items[w] = f;
                w += 1;
            },
        };
        v.frames.items.len = w;
        v.head = 0;
        v.live_bytes = 0;
    }

    pub fn isClosed(v: *Viewer) bool {
        v.mu.lockUncancelable(v.hub.io);
        defer v.mu.unlock(v.hub.io);
        return v.closed;
    }

    /// The view generation if `term` is the terminal this viewer looks at now, else null. Returns
    /// with the lock released, so the caller may answer the viewer.
    fn viewGenOf(v: *Viewer, term: *const Terminal) ?u64 {
        v.mu.lockUncancelable(v.hub.io);
        defer v.mu.unlock(v.hub.io);
        return if (v.term == term) v.view_gen else null;
    }

    pub fn viewGen(v: *Viewer) u64 {
        v.mu.lockUncancelable(v.hub.io);
        defer v.mu.unlock(v.hub.io);
        return v.view_gen;
    }

    pub fn requestRedraw(v: *Viewer) void {
        v.mu.lockUncancelable(v.hub.io);
        defer v.mu.unlock(v.hub.io);
        v.needs_redraw = true;
        v.redraw_seq +%= 1;
        v.wake.set(v.hub.io);
    }

    /// A frame the writer has sent: a live buffer goes back to the pool (if there is room and the
    /// viewer is still open), anything else is freed.
    pub fn recycle(v: *Viewer, f: Frame) void {
        if (!f.pooled) return f.deinit(v.hub.gpa);
        v.mu.lockUncancelable(v.hub.io);
        defer v.mu.unlock(v.hub.io);
        if (v.closed or v.live_pool_len == live_pool_max) return f.deinit(v.hub.gpa);
        v.live_pool[v.live_pool_len] = f.data.ptr[0..max_live_frame];
        v.live_pool_len += 1;
    }

    fn freeFrames(v: *Viewer) void {
        for (v.live_pool[0..v.live_pool_len]) |b| v.hub.gpa.free(b);
        v.live_pool_len = 0;
        if (v.closed_frame) |x| v.hub.gpa.free(x);
        v.closed_frame = null;
        for (v.frames.items[v.head..]) |f| f.deinit(v.hub.gpa);
        v.frames.deinit(v.hub.gpa);
        v.frames = .empty;
        v.head = 0;
    }
};

/// One open Rex terminal, shared by every viewer of it.
pub const Terminal = struct {
    hub: *Hub,
    session_id: []u8,
    block_id: []u8,
    input: *Input,
    /// Guards `mirror` and `data`, which a restart replaces.
    tmu: Io.Mutex = .init,
    mirror: *Mirror,
    data: *TerminalStream,
    /// Guards `viewers`: who gets live output.
    vmu: Io.Mutex = .init,
    viewers: std.ArrayList(*Viewer) = .empty,
    /// References (guarded by `Hub.mu`): viewers looking at it plus tasks using it. At zero it is
    /// destroyed.
    refs: u32 = 0,
    /// In `Hub.terminals` (guarded by `Hub.mu`). A closed terminal is taken out at once and destroyed
    /// when its last reference goes.
    registered: bool = false,
    /// A restart is under way (guarded by `Hub.mu`).
    restarting: bool = false,
    /// Set by the mirror when its stream ended; read by the supervisor.
    ended: std.atomic.Value(u8) = .init(0), // 0 none, else 1 + End
    restart_after_ms: i64 = 0,
    restarts: u32 = 0,
    /// The next terminal in a list one supervisor pass makes (ended, to restart, to destroy), so
    /// making it never needs memory. Written under `Hub.mu`; a list used after `mu` is released
    /// holds only terminals no other task links: being restarted (`restarting`), or closed with no
    /// reference left.
    link: ?*Terminal = null,

    fn observer(t: *Terminal) rex.mirror.Observer {
        return .{ .ctx = t, .output = onOutput, .resized = onResized, .theme = onTheme, .exited = onExited, .ended = onEnded };
    }

    // Callbacks run under the mirror's lock.
    fn onOutput(ctx: *anyopaque, bytes: []const u8) void {
        const t: *Terminal = @ptrCast(@alignCast(ctx));
        t.vmu.lockUncancelable(t.hub.io);
        defer t.vmu.unlock(t.hub.io);
        for (t.viewers.items) |v| v.pushLive(bytes);
    }

    fn onResized(ctx: *anyopaque, _: u16, _: u16) void {
        // Reflow differs between emulators: every viewer gets an authoritative redraw.
        const t: *Terminal = @ptrCast(@alignCast(ctx));
        t.vmu.lockUncancelable(t.hub.io);
        defer t.vmu.unlock(t.hub.io);
        for (t.viewers.items) |v| v.requestRedraw();
    }

    fn onTheme(ctx: *anyopaque, theme: *const rex.mirror.Theme) void {
        const t: *Terminal = @ptrCast(@alignCast(ctx));
        const text = themeFrame(t.hub.gpa, theme) catch return;
        defer t.hub.gpa.free(text);
        t.vmu.lockUncancelable(t.hub.io);
        defer t.vmu.unlock(t.hub.io);
        for (t.viewers.items) |v| v.push(.theme, text);
    }

    fn onExited(ctx: *anyopaque, code: i64) void {
        const t: *Terminal = @ptrCast(@alignCast(ctx));
        var buf: [64]u8 = undefined;
        const text = std.fmt.bufPrint(&buf, "{{\"t\":\"exited\",\"code\":{d}}}", .{code}) catch return;
        t.vmu.lockUncancelable(t.hub.io);
        defer t.vmu.unlock(t.hub.io);
        for (t.viewers.items) |v| v.push(.exited, text);
    }

    fn onEnded(ctx: *anyopaque, why: rex.data.End) void {
        const t: *Terminal = @ptrCast(@alignCast(ctx));
        if (why == .closed_by_us) return;
        t.ended.store(1 + @as(u8, @backingInt(why)), .release);
        t.hub.wakeSupervisor();
    }
};

fn themeFrame(gpa: Allocator, theme: *const rex.mirror.Theme) ![]u8 {
    return std.json.Stringify.valueAlloc(gpa, .{
        .t = "theme",
        .foreground = theme.foreground,
        .background = theme.background,
        .cursor = theme.cursor,
        .scheme = theme.scheme,
        .palette = theme.palette,
    }, .{});
}

/// Immutable text shared by reference (the session tree): copied for each viewer outside `Hub.mu`.
const SharedText = struct {
    refs: std.atomic.Value(u32) = .init(1),
    bytes: []u8,

    fn retain(t: *SharedText) void {
        _ = t.refs.fetchAdd(1, .monotonic);
    }

    fn release(t: *SharedText, gpa: Allocator) void {
        if (t.refs.fetchSub(1, .acq_rel) != 1) return;
        gpa.free(t.bytes);
        gpa.destroy(t);
    }
};

/// Server events that change the tree.
const tree_events = [_][]const u8{ "session_created", "session_destroyed", "session_label_changed", "session_view_changed", "block_created", "block_closed", "block_owner_changed", "window_created", "window_closed" };

pub const Hub = struct {
    gpa: Allocator,
    io: Io,
    cfg: Config,
    ctl: *Control,
    /// The timeout of the calls `Api` calls quick (listings, downloads, terminal info); tests lower it.
    quick_timeout_ms: u32 = rex.api.quick_call_timeout_ms,
    /// One-time tokens for file transfers (see `xfer.zig`).
    xfers: xfer.Registry,

    mu: Io.Mutex = .init,
    terminals: std.StringHashMapUnmanaged(*Terminal) = .empty,
    viewers: std.ArrayList(*Viewer) = .empty,
    next_viewer_id: u64 = 0,
    /// Sessions this bridge has attached (to open data streams), to redo after a reconnect.
    attached: std.StringHashMapUnmanaged(void) = .empty,
    /// The session tree as JSON, and its generation (goes up with every new tree).
    tree: ?*SharedText = null,
    tree_gen: u64 = 0,
    /// The hub-wide budget for work done under a mirror's lock (redraws, Copy), over all
    /// viewers. Guarded by `rate_mu`.
    rate_mu: Io.Mutex = .init,
    work_window_start: i64 = std.math.minInt(i64),
    work_count: u32 = 0,
    /// Terminal keys (`session|block`) in the last tree, and `session|*` for a session whose blocks
    /// could not be read (its terminals are kept). Null before the first tree.
    known: ?Known = null,
    tree_dirty: bool = true,
    rex_up: bool = true,
    closing: bool = false,
    /// A newer rweb release, once the update check has found one (`setUpdate`), as `X.Y.Z`; in every
    /// page's `mode` frame.
    update: ?[]u8 = null,
    /// The control connection's generation this hub has already set itself up for.
    seen_generation: u32 = 0,
    /// Per-terminal alert cooldowns and active alert state (guarded by `mu`).
    alerts: alert.Tracker = .{},

    supervisor: ?Io.Future(void) = null,
    /// Rounds of the supervisor's loop, for tests of how often it wakes.
    supervisor_rounds: std.atomic.Value(u64) = .init(0),

    const Known = struct {
        arena: std.heap.ArenaAllocator,
        keys: std.StringHashMapUnmanaged(void) = .empty,
    };

    pub fn open(gpa: Allocator, io: Io, ctl: *Control, cfg: Config) !*Hub {
        const h = try gpa.create(Hub);
        errdefer gpa.destroy(h);
        h.* = .{ .gpa = gpa, .io = io, .cfg = cfg, .ctl = ctl, .xfers = xfer.Registry.init(gpa, io) };
        ctl.mu.lockUncancelable(io);
        h.seen_generation = ctl.generation;
        ctl.mu.unlock(io);
        // A failed open (Rex not ready yet: main tries again) frees what it made so far.
        errdefer {
            var ai = h.attached.keyIterator();
            while (ai.next()) |k| gpa.free(k.*);
            h.attached.deinit(gpa);
            if (h.tree) |t| t.release(gpa);
            if (h.known) |*k| k.arena.deinit();
            h.xfers.deinit();
        }
        try h.subscribeAndRefresh();
        h.supervisor = try io.concurrent(supervise, .{h});
        return h;
    }

    /// A Rex API client for one task's calls. Calls through different values run side by side (the
    /// connection matches answers to calls); each keeps its own last error text, so no lock is held
    /// across a call. The caller deinits it.
    fn rexApi(h: *Hub) Api {
        var a = Api.init(h.gpa, h.ctl);
        a.quick_timeout_ms = h.quick_timeout_ms;
        return a;
    }

    pub fn close(h: *Hub) void {
        h.mu.lockUncancelable(h.io);
        h.closing = true;
        h.mu.unlock(h.io);
        if (h.supervisor) |*s| s.cancel(h.io);
        // Viewers are the connections' to close; terminals are ours.
        var it = h.terminals.iterator();
        while (it.next()) |e| {
            h.gpa.free(e.key_ptr.*);
            h.destroyTerminal(e.value_ptr.*);
        }
        h.terminals.deinit(h.gpa);
        var ai = h.attached.keyIterator();
        while (ai.next()) |k| h.gpa.free(k.*);
        h.attached.deinit(h.gpa);
        h.viewers.deinit(h.gpa);
        if (h.tree) |t| t.release(h.gpa);
        if (h.known) |*k| k.arena.deinit();
        if (h.update) |u| h.gpa.free(u);
        h.alerts.deinit(h.gpa);
        h.xfers.deinit();
        h.gpa.destroy(h);
    }

    // ---- viewers ----

    pub fn addViewer(h: *Hub) !*Viewer {
        const v = try h.gpa.create(Viewer);
        errdefer h.gpa.destroy(v);
        v.* = .{ .hub = h, .history_lines = h.cfg.history_lines, .observe = h.cfg.observe_only };
        // Room for the mode, the tree and the slot kept for a `closed`.
        try v.frames.ensureTotalCapacity(h.gpa, 3);
        errdefer v.frames.deinit(h.gpa);
        h.mu.lockUncancelable(h.io);
        defer h.mu.unlock(h.io);
        // The first frame is always the mode (with the Rex state): a page in token mode closes a
        // connection whose first frame is anything else. A viewer it cannot be made for is not added.
        const mode = try h.modeJson(v.observe);
        errdefer h.gpa.free(mode);
        try h.viewers.append(h.gpa, v);
        h.next_viewer_id += 1;
        v.id = h.next_viewer_id;
        v.frames.appendAssumeCapacity(.{ .binary = false, .data = mode, .kind = .mode });
        if (h.tree) |t| {
            v.push(.tree, t.bytes);
            v.tree_gen = h.tree_gen;
        }
        return v;
    }

    /// Detach and free a viewer. The caller has stopped using it.
    pub fn removeViewer(h: *Hub, v: *Viewer) void {
        h.unsubscribe(v);
        h.mu.lockUncancelable(h.io);
        for (h.viewers.items, 0..) |x, i| if (x == v) {
            _ = h.viewers.swapRemove(i);
            break;
        };
        h.mu.unlock(h.io);
        h.xfers.revokeViewer(v.id);
        v.mu.lockUncancelable(h.io);
        v.closed = true;
        v.freeFrames();
        v.mu.unlock(h.io);
        h.gpa.destroy(v);
    }

    /// Wake a viewer's waiting `next` so its connection can notice it is going away.
    pub fn closeViewer(h: *Hub, v: *Viewer) void {
        v.mu.lockUncancelable(h.io);
        v.closed = true;
        v.wake.set(h.io);
        v.mu.unlock(h.io);
    }

    /// Caller holds `mu`.
    fn pushModeLocked(h: *Hub, v: *Viewer) void {
        assert(lockHeld(&h.mu));
        v.mu.lockUncancelable(h.io);
        const observe = v.observe;
        v.mu.unlock(h.io);
        const text = h.modeJson(observe) catch return;
        v.pushOwned(.mode, text);
    }

    /// The `mode` frame for a viewer whose read-only switch is `observe`. Caller holds `mu`
    /// (`rex_up`) and frees the result.
    fn modeJson(h: *Hub, observe: bool) Allocator.Error![]u8 {
        return std.json.Stringify.valueAlloc(h.gpa, .{
            .t = "mode",
            .observe = observe,
            .locked = h.cfg.observe_only,
            .rex_up = h.rex_up,
            .download = h.cfg.transfer.enabled and !h.cfg.observe_only,
            .upload = h.cfg.transfer.enabled and !h.cfg.observe_only and h.cfg.transfer.upload_dir != null,
            .debug = h.cfg.debug_input,
            .auth = if (h.cfg.token_mode) "token" else null,
            .update = h.update,
            .version = h.cfg.version,
        }, .{ .emit_null_optional_fields = false });
    }

    /// A newer release is out (`version`, `X.Y.Z`): every page is told, through its `mode` frame, and
    /// every page that connects later. Best effort: without memory for it, pages are not told.
    pub fn setUpdate(h: *Hub, version: []const u8) void {
        const copy = h.gpa.dupe(u8, version) catch return;
        h.mu.lockUncancelable(h.io);
        defer h.mu.unlock(h.io);
        if (h.update) |old| h.gpa.free(old);
        h.update = copy;
        for (h.viewers.items) |v| h.pushModeLocked(v);
    }

    /// Whether an upload token issued to viewer `viewer_id` for view `view_gen` of this terminal may
    /// still be used: the viewer is still here, may write, and is still in that same view of that
    /// terminal (switching away and back raises `view_gen`). Checked when the upload arrives and
    /// again before its path is pasted.
    pub fn mayUpload(h: *Hub, viewer_id: u64, session_id: []const u8, block_id: []const u8, view_gen: u64) bool {
        if (h.cfg.observe_only) return false;
        h.mu.lockUncancelable(h.io);
        defer h.mu.unlock(h.io);
        for (h.viewers.items) |v| if (v.id == viewer_id) {
            v.mu.lockUncancelable(h.io);
            defer v.mu.unlock(h.io);
            if (v.closed or v.observe or v.view_gen != view_gen) return false;
            const t = v.term orelse return false;
            return std.mem.eql(u8, t.session_id, session_id) and std.mem.eql(u8, t.block_id, block_id);
        };
        return false;
    }

    /// Paste an uploaded file's path into the terminal its token was issued for, if viewer
    /// `viewer_id` is still here, may write, and is still in view `view_gen` of that terminal. The
    /// check and the queueing are one step under the viewer's lock, and the paste goes into the
    /// terminal's own input queue: it is ordered against that page's switching terminals, turning
    /// read-only or leaving exactly as its typing is, and against the typing itself. False: not
    /// pasted.
    pub fn pasteUpload(h: *Hub, viewer_id: u64, session_id: []const u8, block_id: []const u8, view_gen: u64, text: []const u8) bool {
        if (h.cfg.observe_only) return false;
        const clean = protocol.cleanPaste(h.gpa, text) catch return false;
        defer h.gpa.free(clean);
        if (clean.len == 0) return false;
        const body = std.json.Stringify.valueAlloc(h.gpa, .{ .text = clean }, .{}) catch return false;
        defer h.gpa.free(body);
        h.mu.lockUncancelable(h.io);
        defer h.mu.unlock(h.io);
        for (h.viewers.items) |v| if (v.id == viewer_id) {
            v.mu.lockUncancelable(h.io);
            defer v.mu.unlock(h.io);
            if (v.closed or v.observe or v.view_gen != view_gen) return false;
            const t = v.term orelse return false;
            if (!std.mem.eql(u8, t.session_id, session_id) or !std.mem.eql(u8, t.block_id, block_id)) return false;
            // Only queues (the terminal's input worker makes the Rex call), so nothing waits here.
            t.input.blockEvent("paste", body) catch return false;
            return true;
        };
        return false;
    }

    // ---- commands from a browser ----

    /// At most this many requests a second from one browser that make Rex or the mirror work
    /// (opening, sizing, redraws, Copy, transfers, terminal actions, management), and this many reads
    /// (info, clipboard, tree): a tab switch (open, fit, two info polls) stays well inside both.
    pub const max_heavy_per_second: u32 = 8;
    pub const max_reads_per_second: u32 = 16;
    /// Work under a mirror's lock (open, redraw, more history, Copy) a second over all browsers.
    pub const max_hub_work_per_second: u32 = 32;

    const Class = enum { free, read, work };
    const MsgTag = std.meta.Tag(protocol.Msg);

    /// Every message type is listed, with no `else`: a new one does not compile until someone
    /// decides its rate class.
    fn classOf(tag: MsgTag) Class {
        return switch (tag) {
            // A peek is two quick Rex reads; the page asks for each card at most every few seconds.
            .info, .clip, .tree, .peek => .read,
            .text, .ls, .dl, .ul, .redraw, .more_history, .open, .fit, .term_action, .new_session, .new_terminal, .rename_session, .rename_block, .close_block, .destroy_session, .focus_block, .focus_window, .split, .resize_split, .size_pane, .move_pane, .swap_panes, .move_tab, .float, .layer, .place_layer, .float_new => .work,
            // Typing and pastes are bounded by the connection's message rate and the input limits;
            // `observe` only narrows what the viewer may do.
            .close_view, .in, .key, .paste, .observe, .pane, .ping, .dbg => .free,
        };
    }

    /// Work under a mirror's lock counted against the hub-wide budget. Opening is not: one viewer's
    /// open is already limited by its own allowance, and a refused open costs the user their view.
    fn underMirrorLock(tag: MsgTag) bool {
        return switch (tag) {
            .redraw, .more_history, .text => true,
            .tree, .open, .close_view, .in, .key, .paste, .fit, .info, .ls, .dl, .ul, .clip, .term_action, .observe, .new_session, .new_terminal, .rename_session, .rename_block, .close_block, .destroy_session, .peek, .focus_block, .focus_window, .split, .resize_split, .size_pane, .move_pane, .swap_panes, .move_tab, .float, .layer, .place_layer, .float_new, .pane, .ping, .dbg => false,
        };
    }

    /// What a pane socket may send: it shows a terminal and types nothing; typing goes through the
    /// page's main connection. Listed with no `else`, as above.
    fn paneAllows(tag: MsgTag) bool {
        return switch (tag) {
            .open, .close_view, .redraw, .pane, .ping => true,
            .tree, .in, .key, .paste, .fit, .more_history, .text, .info, .ls, .dl, .ul, .clip, .term_action, .observe, .new_session, .new_terminal, .rename_session, .rename_block, .close_block, .destroy_session, .peek, .focus_block, .focus_window, .split, .resize_split, .size_pane, .move_pane, .swap_panes, .move_tab, .float, .layer, .place_layer, .float_new, .dbg => false,
        };
    }

    fn isPane(h: *Hub, v: *Viewer) bool {
        v.mu.lockUncancelable(h.io);
        defer v.mu.unlock(h.io);
        return v.pane;
    }

    comptime {
        // Every message type has a class, and work under a mirror's lock is never free.
        for (std.meta.tags(MsgTag)) |tag| {
            if (underMirrorLock(tag) and classOf(tag) == .free) @compileError("message under a mirror's lock without a rate class: " ++ @tagName(tag));
        }
    }

    fn allowRate(h: *Hub, v: *Viewer, msg: protocol.Msg) bool {
        const tag = std.meta.activeTag(msg);
        const class = classOf(tag);
        if (class == .free) return true;
        const now = std.Io.Clock.awake.now(h.io).toMilliseconds();
        {
            v.mu.lockUncancelable(h.io);
            defer v.mu.unlock(h.io);
            const start = if (class == .read) &v.read_window_start else &v.heavy_window_start;
            const count = if (class == .read) &v.read_count else &v.heavy_count;
            if (now -| start.* >= 1000) {
                start.* = now;
                count.* = 0;
            }
            count.* +|= 1;
            if (count.* > (if (class == .read) max_reads_per_second else max_heavy_per_second)) return false;
        }
        if (!underMirrorLock(tag)) return true;
        h.rate_mu.lockUncancelable(h.io);
        defer h.rate_mu.unlock(h.io);
        if (now -| h.work_window_start >= 1000) {
            h.work_window_start = now;
            h.work_count = 0;
        }
        h.work_count +|= 1;
        return h.work_count <= max_hub_work_per_second;
    }

    /// Run one message from a viewer. Problems are answered as `error` frames, not returned.
    pub fn handle(h: *Hub, v: *Viewer, msg: protocol.Msg) void {
        if (!h.allowRate(v, msg)) {
            // A refused open still leaves the terminal being viewed: the page has already switched
            // its view, and typing must not go to a terminal it no longer shows.
            if (msg == .open) {
                h.unsubscribe(v);
                return h.refuseOpen(v, msg.open.session, msg.open.block, "too many requests", true, true);
            }
            const text = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "error", .@"for" = @tagName(msg), .msg = "too many requests", .rate = true }, .{}) catch return;
            return v.pushTextOwned(text);
        }
        if (!paneAllows(std.meta.activeTag(msg)) and h.isPane(v)) return h.refuse(v, @tagName(msg), "pane socket");
        switch (msg) {
            .ping => v.pushText("{\"t\":\"pong\"}"),
            .pane => {
                h.mu.lockUncancelable(h.io);
                defer h.mu.unlock(h.io);
                v.mu.lockUncancelable(h.io);
                defer v.mu.unlock(h.io);
                v.pane = true;
            },
            .dbg => {},
            .text => h.sendText(v),
            .info => h.sendInfo(v),
            .peek => |pk| h.sendPeek(v, pk.session, pk.block),
            .ls, .dl, .ul => h.transfer(v, msg),
            .clip => {
                const term = h.pin(v) orelse return h.refuse(v, "clip", "no terminal open");
                defer h.unpin(term);
                var api = h.rexApi();
                defer api.deinit();
                const got = api.clipboard(term.session_id, term.block_id);
                var res = (got catch |e| return h.fail(v, "clip", e)) orelse return v.pushText("{\"t\":\"clip\",\"text\":null}");
                defer res.deinit();
                const out = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "clip", .text = res.value }, .{}) catch return;
                v.pushTextOwned(out);
            },
            .term_action => |act| {
                if (h.isObserving(v)) return h.refuse(v, "term_action", "read-only");
                const term = h.pin(v) orelse return h.refuse(v, "term_action", "no terminal open");
                defer h.unpin(term);
                if (!h.forTerminal(v, "term_action", term, act.at)) return;
                var api = h.rexApi();
                defer api.deinit();
                api.termAction(term.session_id, term.block_id, @tagName(act.action)) catch |e| h.fail(v, "term_action", e);
            },
            .tree => h.sendTree(v),
            // A refusal names the terminal it was for, so a page that has moved on can ignore it, and
            // says whether it may pass (Rex not answering, a snapshot that did not come) or not (Rex
            // refused: no such terminal).
            .open => |o| h.openTerminal(v, o.session, o.block) catch |e| {
                log.info("open failed: {t}", .{e});
                h.refuseOpen(v, o.session, o.block, errorText(e), false, e != error.RexError);
            },
            .close_view => h.unsubscribe(v),
            .redraw => {
                v.mu.lockUncancelable(h.io);
                v.history_lines = h.cfg.history_lines;
                v.mu.unlock(h.io);
                v.requestRedraw();
            },
            .more_history => {
                v.mu.lockUncancelable(h.io);
                v.history_lines = null;
                v.mu.unlock(h.io);
                v.requestRedraw();
            },
            .observe => |on| {
                v.mu.lockUncancelable(h.io);
                // A locked bridge cannot be unlocked from a browser.
                v.observe = on or h.cfg.observe_only;
                const now_observing = v.observe;
                v.mu.unlock(h.io);
                if (now_observing) h.xfers.revokeViewer(v.id);
                h.mu.lockUncancelable(h.io);
                defer h.mu.unlock(h.io);
                h.pushModeLocked(v);
            },
            .in, .key, .paste, .fit => h.input(v, msg),
            .new_session, .new_terminal, .rename_session, .rename_block, .close_block, .destroy_session, .focus_block, .focus_window, .split, .resize_split, .size_pane, .move_pane, .swap_panes, .move_tab, .float, .layer, .place_layer, .float_new => h.manage(v, msg),
        }
    }

    /// Directory listings and the first step of a download or upload: checked here, answered with a
    /// token the page then presents over HTTP (see `server.zig`).
    fn transfer(h: *Hub, v: *Viewer, msg: protocol.Msg) void {
        const what = @tagName(msg);
        if (!h.cfg.transfer.enabled) return h.refuse(v, what, "file transfer is off on this bridge");
        if (h.isObserving(v)) return h.refuse(v, what, "read-only");
        const term = h.pin(v) orelse return h.refuse(v, what, "no terminal open");
        defer h.unpin(term);

        switch (msg) {
            .ls => |l| {
                if (!h.forTerminal(v, what, term, l.at)) return;
                const path = l.path;
                var api = h.rexApi();
                defer api.deinit();
                var d = api.listDir(term.session_id, term.block_id, path) catch |e| return h.fail(v, what, e);
                defer d.deinit();
                const Out = struct { n: []const u8, d: bool };
                var list: std.ArrayList(Out) = .empty;
                defer list.deinit(h.gpa);
                for (d.value.entries) |e| list.append(h.gpa, .{ .n = e.name, .d = e.dir }) catch return;
                const out = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "ls", .path = d.value.path, .home = d.value.home, .status = d.value.status, .entries = list.items, .truncated = d.value.truncated }, .{}) catch return;
                v.pushTextOwned(out);
            },
            .dl => |d| {
                if (!h.forTerminal(v, what, term, d.at)) return;
                if (!h.xfers.hasCapacity(v.id)) return h.refuse(v, what, "too many transfers waiting");
                const path = d.path;
                const ref = rex.transfer.newRef(h.io, "download:");
                var api = h.rexApi();
                defer api.deinit();
                var t_info = api.downloadBegin(term.session_id, term.block_id, &ref, path) catch |e| {
                    return h.refuse(v, what, if (api.last_error) |le| le else errorText(e));
                };
                defer t_info.deinit();
                if (t_info.value.size > h.cfg.transfer.max_bytes) {
                    var buf: [96]u8 = undefined;
                    return h.refuse(v, what, std.fmt.bufPrint(&buf, "too large: the limit is {d} MB", .{h.cfg.transfer.max_bytes / (1024 * 1024)}) catch "too large");
                }
                const name = h.gpa.dupe(u8, t_info.value.name) catch return;
                const token = h.xfers.add(.{ .token = undefined, .kind = .download, .expires_ms = 0, .ticket = t_info.value.ticket, .name = name, .size = t_info.value.size, .viewer_id = v.id }) catch |e| return h.refuse(v, what, transferRefusal(e));
                const out = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "xfer", .kind = "download", .token = token, .name = t_info.value.name, .size = t_info.value.size }, .{}) catch return;
                v.pushTextOwned(out);
            },
            .ul => |u| {
                if (h.cfg.transfer.upload_dir == null) return h.refuse(v, what, "uploads are off on this bridge");
                if (!h.forTerminal(v, what, term, u.at)) return;
                if (u.size > h.cfg.transfer.max_bytes) {
                    var buf: [96]u8 = undefined;
                    return h.refuse(v, what, std.fmt.bufPrint(&buf, "too large: the limit is {d} MB", .{h.cfg.transfer.max_bytes / (1024 * 1024)}) catch "too large");
                }
                // The terminal can close under the page between the pin above and here (another task
                // clears `v.term`). The refusal is sent after the viewer's lock is released: sending
                // takes that lock.
                const view_gen = v.viewGenOf(term) orelse return h.refuse(v, what, "the page showed another terminal when this was asked");
                const name = h.gpa.dupe(u8, u.name) catch return;
                const sid = h.gpa.dupe(u8, term.session_id) catch return h.gpa.free(name);
                const bid = h.gpa.dupe(u8, term.block_id) catch {
                    h.gpa.free(name);
                    return h.gpa.free(sid);
                };
                // `add` owns the strings from here, on success or failure.
                const token = h.xfers.add(.{ .token = undefined, .kind = .upload, .expires_ms = 0, .name = name, .size = u.size, .session_id = sid, .block_id = bid, .viewer_id = v.id, .view_gen = view_gen }) catch |e| return h.refuse(v, what, transferRefusal(e));
                const out = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "xfer", .kind = "upload", .token = token, .size = u.size }, .{}) catch return;
                v.pushTextOwned(out);
            },
            else => unreachable,
        }
    }

    /// What the page is told when a transfer could not be registered.
    fn transferRefusal(e: error{ TooMany, OutOfMemory, EntropyUnavailable }) []const u8 {
        return switch (e) {
            error.TooMany => "too many transfers waiting",
            error.OutOfMemory => "out of memory",
            error.EntropyUnavailable => "system randomness is unavailable",
        };
    }

    fn sendInfo(h: *Hub, v: *Viewer) void {
        const term = h.pin(v) orelse return;
        defer h.unpin(term);
        var api = h.rexApi();
        defer api.deinit();
        var res = api.termInfo(term.session_id, term.block_id) catch |e| return h.fail(v, "info", e);
        defer res.deinit();
        const i = res.value;
        const out = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "info", .state = i.state, .status_kind = i.status_kind, .status_msg = i.status_msg, .progress = i.progress, .title = i.title, .pwd = i.pwd, .program = i.program, .exit_code = i.exit_code, .ports = i.ports }, .{}) catch return;
        v.pushTextOwned(out);
    }

    /// A thumbnail's text: the last lines of a terminal, any terminal the viewer could open.
    fn sendPeek(h: *Hub, v: *Viewer, sid: []const u8, bid: []const u8) void {
        var api = h.rexApi();
        defer api.deinit();
        var res = api.textTail(sid, bid, peek_tail_bytes) catch |e| {
            const text = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "error", .@"for" = "peek", .session = sid, .block = bid, .msg = api.last_error orelse errorText(e) }, .{}) catch return;
            return v.pushTextOwned(text);
        };
        defer res.deinit();
        var buf: [peek_tail_bytes]u8 = undefined;
        const text = peek.text(&buf, res.value, max_peek_lines);
        const out = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "peek", .session = sid, .block = bid, .text = text }, .{}) catch return;
        v.pushTextOwned(out);
    }

    /// The Copy view: the terminal's text, for the browser to select from.
    fn sendText(h: *Hub, v: *Viewer) void {
        // One Copy reply at a time, refused before any work when it could not be queued (its JSON
        // can be up to six times the text).
        const busy = blk: {
            v.mu.lockUncancelable(h.io);
            defer v.mu.unlock(h.io);
            for (v.frames.items[v.head..]) |f| if (f.kind == .copy) break :blk true;
            break :blk v.text_bytes + 6 * max_copy_bytes > max_text_bytes;
        };
        if (busy) return h.refuse(v, "text", "busy: the last Copy has not been sent yet");
        const term = h.pin(v) orelse return h.refuse(v, "text", "no terminal open");
        defer h.unpin(term);
        term.tmu.lockUncancelable(h.io);
        // Capped in rows and in cells (rows times columns, read under the mirror's lock).
        const res = term.mirror.plainTextAllCells(h.gpa, max_copy_bytes, max_copy_rows, max_copy_cells);
        term.tmu.unlock(h.io);
        const pt = res catch |e| return h.fail(v, "text", e);
        defer h.gpa.free(pt.text);
        const out = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "text", .text = pt.text, .truncated = pt.truncated }, .{}) catch return;
        v.pushOwned(.copy, out);
    }

    fn refuseOpen(h: *Hub, v: *Viewer, session: []const u8, block: []const u8, msg: []const u8, rate: bool, transient: bool) void {
        const text = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "error", .@"for" = "open", .session = session, .block = block, .msg = msg, .rate = rate, .transient = transient }, .{}) catch return;
        v.pushTextOwned(text);
    }

    /// What can go wrong with a page's request, by the time it is answered.
    const BrowserError = rex.api.Error || rex.input.Input.SubmitError || error{
        NotLive,
        WriteFailed,
        // Opening a terminal.
        NoSnapshot,
        StreamFailed,
        NoSuchTerminal,
        ConcurrencyUnavailable,
        Closing,
        RedrawTooLarge,
    };

    /// A failure in words the page shows as they are (it never matches on them); the error's own name
    /// goes to the log, for whoever reads it.
    fn errorText(e: BrowserError) []const u8 {
        return switch (e) {
            error.RexError => "Rex refused it or did not answer",
            error.BadShape => "Rex answered in a form this rweb does not understand",
            error.Canceled => "rweb is stopping",
            error.OutOfMemory => "rweb is out of memory",
            error.Backpressure => "too much is waiting to be sent to the terminal; try again in a moment",
            error.Closed => "the terminal is closed",
            error.InvalidUtf8 => "the text is not valid UTF-8",
            error.NotLive => "the terminal is not showing yet",
            error.WriteFailed => "the terminal's text could not be put together",
            error.NoSnapshot => "Rex did not send the terminal's contents in time",
            error.StreamFailed => "the terminal's output could not be reached",
            error.NoSuchTerminal => "there is no such terminal",
            error.ConcurrencyUnavailable => "rweb cannot start another task now",
            error.Closing => "rweb is stopping",
            error.RedrawTooLarge => "the terminal is too large to show",
        };
    }

    fn fail(h: *Hub, v: *Viewer, what: []const u8, e: BrowserError) void {
        log.info("{s} failed: {t}", .{ what, e });
        const text = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "error", .@"for" = what, .msg = errorText(e) }, .{}) catch return;
        v.pushTextOwned(text);
    }

    fn refuse(h: *Hub, v: *Viewer, what: []const u8, msg: []const u8) void {
        const text = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "error", .@"for" = what, .msg = msg }, .{}) catch return;
        v.pushTextOwned(text);
    }

    /// Whether a message that names its terminal (`protocol.Target`) is for `term`, the one this
    /// viewer has open. What the page sends after a wait (the clipboard, a question, an upload's turn)
    /// was asked of the terminal on screen then; if the page shows another by the time it is sent, it
    /// must reach neither. The page checks that itself; this is the second line. Refused and answered
    /// here when not: `stale` for another terminal, `reload` for a page that names none (one an
    /// earlier rweb served, which could not make the promise).
    fn forTerminal(h: *Hub, v: *Viewer, what: []const u8, term: *const Terminal, at: ?protocol.Target) bool {
        const code: []const u8, const msg: []const u8 = blk: {
            const t = at orelse break :blk .{ "reload", "this page is from an earlier rweb: reload it" };
            if (std.mem.eql(u8, t.session, term.session_id) and std.mem.eql(u8, t.block, term.block_id)) return true;
            break :blk .{ "stale", "the page showed another terminal when this was asked" };
        };
        const text = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "error", .@"for" = what, .code = code, .msg = msg }, .{}) catch return false;
        v.pushTextOwned(text);
        return false;
    }

    fn isObserving(h: *Hub, v: *Viewer) bool {
        v.mu.lockUncancelable(h.io);
        defer v.mu.unlock(h.io);
        return v.observe or h.cfg.observe_only;
    }

    fn input(h: *Hub, v: *Viewer, msg: protocol.Msg) void {
        if (h.isObserving(v)) return h.refuse(v, "input", "read-only");
        const term = h.pin(v) orelse return h.refuse(v, "input", "no terminal open");
        defer h.unpin(term);
        switch (msg) {
            .in => |d| term.input.writeText(d) catch |e| h.fail(v, "in", e),
            .paste => |p| {
                if (!h.forTerminal(v, "paste", term, p.at)) return;
                // ESC and C1 never go through: a pasted "end of paste" would type the rest. The page
                // removes them too; this is the second line.
                const clean = protocol.cleanPaste(h.gpa, p.text) catch |e| return h.fail(v, "paste", e);
                defer h.gpa.free(clean);
                // Without bracketed paste a program reads a pasted newline as Enter: several lines
                // would run one by one. The page asks the user, then sends `force`.
                // Read under `tmu`: a stream restart swaps (and frees) the mirror.
                const bracketed = blk: {
                    term.tmu.lockUncancelable(h.io);
                    defer term.tmu.unlock(h.io);
                    break :blk term.mirror.bracketedPaste();
                };
                if (!p.force and std.mem.indexOfAny(u8, clean, "\r\n") != null and !bracketed) {
                    const text = std.json.Stringify.valueAlloc(h.gpa, .{ .t = "error", .@"for" = "paste", .code = "confirm_multiline", .msg = "this program does not take pastes as one block; each line would run on its own" }, .{}) catch return;
                    return v.pushTextOwned(text);
                }
                const body = std.json.Stringify.valueAlloc(h.gpa, .{ .text = clean }, .{}) catch return;
                defer h.gpa.free(body);
                term.input.blockEvent("paste", body) catch |e| h.fail(v, "paste", e);
            },
            .key => |k| term.input.key(k) catch |e| h.fail(v, "key", e),
            .fit => |f| {
                if (!h.forTerminal(v, "fit", term, f.at)) return;
                // Only on request: take the block, then ask for the size.
                var api = h.rexApi();
                defer api.deinit();
                var own = api.own(term.session_id, term.block_id, .take) catch |e| return h.fail(v, "fit", e);
                own.deinit();
                api.resize(term.session_id, term.block_id, f.cols, f.rows) catch |e| h.fail(v, "fit", e);
            },
            else => unreachable,
        }
    }

    const default_float_bounds: protocol.Bounds = .{ 0.15, 0.1, 0.7, 0.75 };

    const BlockInView = struct { pane: rex.view.Pane, layer: rex.view.Layer };

    fn viewBlock(sv: rex.view.SessionView, bid: []const u8) ?BlockInView {
        for (sv.windows) |w| {
            for (w.panes) |p| {
                if (std.mem.eql(u8, p.block_id, bid)) {
                    if (p.layer < w.layers.len) return .{ .pane = p, .layer = w.layers[p.layer] };
                    return null;
                }
            }
        }
        return null;
    }

    fn viewHasWindow(sv: rex.view.SessionView, wid: []const u8) bool {
        for (sv.windows) |w| if (std.mem.eql(u8, w.window_id, wid)) return true;
        return false;
    }

    fn manage(h: *Hub, v: *Viewer, msg: protocol.Msg) void {
        if (h.isObserving(v)) return h.refuse(v, "manage", "read-only");
        const ok = blk: {
            var api_v = h.rexApi();
            defer api_v.deinit();
            const api = &api_v;
            const result: rex.api.Error!void = switch (msg) {
                .new_session => |label| r: {
                    var made = api.createSession(label) catch |e| break :r e;
                    made.deinit();
                    break :r {};
                },
                .new_terminal => |sid| r: {
                    var nt = api.newTerminal(sid, false) catch |e| break :r e;
                    nt.deinit();
                    break :r {};
                },
                .rename_session => |r| api.renameSession(r.session, r.label),
                .rename_block => |r| api.renameBlock(r.session, r.block, r.label),
                .close_block => |r| api.closeBlock(r.session, r.block),
                .focus_block => |r| api.focusBlock(r.session, r.block),
                .focus_window => |r| api.focusWindow(r.session, r.window),
                .split => |r| api.newSplit(r.session, r.block, r.below),
                .resize_split => |r| api.resizePane(r.session, r.before, r.after, r.vertical, r.ratio),
                // Without `own`: Rex applies it only when no client owns the block (or this one does).
                .size_pane => |r| api.resize(r.session, r.block, r.cols, r.rows),
                .move_pane => |r| r: {
                    var sv = api.view(r.session) catch |e| break :r e;
                    defer sv.deinit();
                    if (viewBlock(sv.value, r.block) == null or viewBlock(sv.value, r.anchor) == null) {
                        h.refuse(v, "manage", "not in this session");
                        break :blk false;
                    }
                    const vertical = r.side == .top or r.side == .bottom;
                    const before = r.side == .left or r.side == .top;
                    break :r api.moveBlock(r.session, r.block, r.anchor, vertical, before);
                },
                .swap_panes => |r| r: {
                    var sv = api.view(r.session) catch |e| break :r e;
                    defer sv.deinit();
                    if (viewBlock(sv.value, r.block) == null or viewBlock(sv.value, r.other) == null) {
                        h.refuse(v, "manage", "not in this session");
                        break :blk false;
                    }
                    break :r api.swapBlocks(r.session, r.block, r.other);
                },
                .move_tab => |r| r: {
                    var sv = api.view(r.session) catch |e| break :r e;
                    defer sv.deinit();
                    if (!viewHasWindow(sv.value, r.window) or (r.before != null and !viewHasWindow(sv.value, r.before.?))) {
                        h.refuse(v, "manage", "not in this session");
                        break :blk false;
                    }
                    break :r api.moveWindow(r.session, r.window, r.before);
                },
                .float => |r| r: {
                    var sv = api.view(r.session) catch |e| break :r e;
                    defer sv.deinit();
                    const found = viewBlock(sv.value, r.block) orelse {
                        h.refuse(v, "manage", "not in this session");
                        break :blk false;
                    };
                    if (found.layer.floating) {
                        h.refuse(v, "manage", "pane is already floating");
                        break :blk false;
                    }
                    break :r api.floatBlock(r.session, r.block, r.bounds orelse default_float_bounds);
                },
                .layer => |r| r: {
                    var sv = api.view(r.session) catch |e| break :r e;
                    defer sv.deinit();
                    const found = viewBlock(sv.value, r.block) orelse {
                        h.refuse(v, "manage", "not in this session");
                        break :blk false;
                    };
                    if (!found.layer.floating or found.layer.layer_id.len == 0) {
                        h.refuse(v, "manage", "pane is not in a floating layer");
                        break :blk false;
                    }
                    break :r switch (r.action) {
                        .raise => api.raiseLayer(r.session, found.layer.layer_id),
                        .minimize => api.setLayerState(r.session, found.layer.layer_id, true, false),
                        .restore => api.setLayerState(r.session, found.layer.layer_id, false, true),
                    };
                },
                .place_layer => |r| r: {
                    var sv = api.view(r.session) catch |e| break :r e;
                    defer sv.deinit();
                    const found = viewBlock(sv.value, r.block) orelse {
                        h.refuse(v, "manage", "not in this session");
                        break :blk false;
                    };
                    if (!found.layer.floating or found.layer.layer_id.len == 0) {
                        h.refuse(v, "manage", "pane is not in a floating layer");
                        break :blk false;
                    }
                    break :r api.resizeLayer(r.session, found.layer.layer_id, r.bounds);
                },
                .float_new => |r| r: {
                    var sv = api.view(r.session) catch |e| break :r e;
                    defer sv.deinit();
                    if (r.window) |wid| if (!viewHasWindow(sv.value, wid)) {
                        h.refuse(v, "manage", "not in this session");
                        break :blk false;
                    };
                    break :r api.newLayer(r.session, r.window, r.bounds orelse default_float_bounds, true);
                },
                .destroy_session => |sid| r: {
                    // destroy needs an attachment
                    api.attach(sid) catch |e| break :r e;
                    break :r api.destroySession(sid);
                },
                else => unreachable,
            };
            result catch |e| {
                h.refuse(v, "manage", api.last_error orelse errorText(e));
                break :blk false;
            };
            break :blk true;
        };
        if (ok) h.markTreeDirty();
    }

    // ---- terminals ----

    fn terminalKey(buf: []u8, sid: []const u8, bid: []const u8) ![]u8 {
        return std.fmt.bufPrint(buf, "{s}|{s}", .{ sid, bid });
    }

    /// The terminal `v` looks at, with a reference the caller gives back with `unpin`: it stays alive
    /// meanwhile even if it is closed or the viewer moves on.
    fn pin(h: *Hub, v: *Viewer) ?*Terminal {
        h.mu.lockUncancelable(h.io);
        defer h.mu.unlock(h.io);
        v.mu.lockUncancelable(h.io);
        const t = v.term;
        v.mu.unlock(h.io);
        if (t) |x| x.refs += 1;
        return t;
    }

    fn unpin(h: *Hub, t: *Terminal) void {
        h.mu.lockUncancelable(h.io);
        const dead = h.unrefLocked(t);
        h.mu.unlock(h.io);
        if (dead) h.destroyTerminal(t);
    }

    /// Drop one reference; true when it was the last, and the caller must destroy `t` (after
    /// releasing `mu`).
    fn unrefLocked(h: *Hub, t: *Terminal) bool {
        assert(lockHeld(&h.mu));
        assert(t.refs > 0);
        t.refs -= 1;
        if (t.refs > 0) return false;
        h.unregisterLocked(t);
        return true;
    }

    /// Caller holds `mu`. Forget every attached session; each is attached again when needed.
    fn forgetAttachedLocked(h: *Hub) void {
        assert(lockHeld(&h.mu));
        var it = h.attached.keyIterator();
        while (it.next()) |k| h.gpa.free(k.*);
        h.attached.clearRetainingCapacity();
    }

    fn unregisterLocked(h: *Hub, t: *Terminal) void {
        assert(lockHeld(&h.mu));
        if (!t.registered) return;
        var it = h.terminals.iterator();
        while (it.next()) |e| if (e.value_ptr.* == t) {
            const key = e.key_ptr.*;
            h.terminals.removeByPtr(e.key_ptr);
            h.gpa.free(key);
            break;
        };
        t.registered = false;
    }

    /// Point `v` at `t` with a viewer's reference, plus one the caller gives back with `unpin`. The
    /// `closed` frame for `t` and a slot for it are made first: on failure nothing has changed.
    /// Caller holds `mu`.
    fn claimLocked(h: *Hub, v: *Viewer, t: *Terminal) Allocator.Error!void {
        assert(lockHeld(&h.mu));
        const closed = try std.json.Stringify.valueAlloc(h.gpa, .{ .t = "closed", .session = t.session_id, .block = t.block_id, .reason = "closed" }, .{});
        v.mu.lockUncancelable(h.io);
        defer v.mu.unlock(h.io);
        v.reserveLocked(0) catch |e| {
            h.gpa.free(closed);
            return e;
        };
        if (v.closed_frame) |old| h.gpa.free(old);
        v.closed_frame = closed;
        t.refs += 2;
        v.term = t;
        v.view_gen +%= 1;
        v.history_lines = h.cfg.history_lines;
    }

    fn openTerminal(h: *Hub, v: *Viewer, sid: []const u8, bid: []const u8) BrowserError!void {
        h.unsubscribe(v);
        var kb: [512]u8 = undefined;
        // Ids longer than a key holds (the browser's are bounded well below it) name no terminal.
        const key = terminalKey(&kb, sid, bid) catch return error.NoSuchTerminal;

        const term: *Terminal = blk: {
            h.mu.lockUncancelable(h.io);
            if (h.terminals.get(key)) |t| {
                h.claimLocked(v, t) catch |e| {
                    h.mu.unlock(h.io);
                    return e;
                };
                h.mu.unlock(h.io);
                break :blk t;
            }
            h.mu.unlock(h.io);
            // Opening waits for Rex (an attach, a stream and its snapshot): never while holding
            // `mu`, which every other viewer needs. Another viewer may open the same terminal
            // meanwhile; then the first one registered is kept and the other is closed.
            try h.ensureAttached(sid);
            const fresh = try h.newTerminal(sid, bid);
            h.mu.lockUncancelable(h.io);
            if (h.closing) {
                h.mu.unlock(h.io);
                h.destroyTerminal(fresh);
                return error.Closing;
            }
            if (h.terminals.get(key)) |other| {
                const claimed = h.claimLocked(v, other);
                h.mu.unlock(h.io);
                h.destroyTerminal(fresh);
                try claimed;
                break :blk other;
            }
            const k = h.gpa.dupe(u8, key) catch |e| {
                h.mu.unlock(h.io);
                h.destroyTerminal(fresh);
                return e;
            };
            h.terminals.put(h.gpa, k, fresh) catch |e| {
                h.mu.unlock(h.io);
                h.gpa.free(k);
                h.destroyTerminal(fresh);
                return e;
            };
            fresh.registered = true;
            h.claimLocked(v, fresh) catch |e| {
                h.unregisterLocked(fresh);
                h.mu.unlock(h.io);
                h.destroyTerminal(fresh);
                return e;
            };
            h.mu.unlock(h.io);
            break :blk fresh;
        };
        defer h.unpin(term);
        h.subscribeTo(v, term) catch |e| {
            h.unsubscribe(v); // gives back the viewer's reference
            return e;
        };
    }

    /// Opens a stream and waits for the first snapshot. Called without `mu`; the session must be
    /// attached. The caller registers the terminal.
    fn newTerminal(h: *Hub, sid: []const u8, bid: []const u8) !*Terminal {
        const gpa = h.gpa;

        const t = try gpa.create(Terminal);
        errdefer gpa.destroy(t);
        const sid_c = try gpa.dupe(u8, sid);
        errdefer gpa.free(sid_c);
        const bid_c = try gpa.dupe(u8, bid);
        errdefer gpa.free(bid_c);
        t.* = .{ .hub = h, .session_id = sid_c, .block_id = bid_c, .input = undefined, .mirror = undefined, .data = undefined };

        const live = try h.openStream(sid, bid, null);
        errdefer {
            live.data.close();
            live.mirror.deinit();
        }
        t.mirror = live.mirror;
        t.data = live.data;
        t.input = try Input.open(gpa, h.io, rex.input.Sender.forControl(h.ctl), sid, bid);
        t.mirror.setObserver(t.observer());
        if (t.mirror.endReason()) |why| Terminal.onEnded(t, why);
        return t;
    }

    const Stream = struct { mirror: *Mirror, data: *TerminalStream };

    /// Longest wait for a new stream's snapshot.
    const snapshot_wait_ms = 5000;

    /// A new mirror following a new data stream, optionally observed by `obs`.
    fn openStream(h: *Hub, sid: []const u8, bid: []const u8, obs: ?rex.mirror.Observer) error{ OutOfMemory, Canceled, NoSnapshot, StreamFailed }!Stream {
        const m = try Mirror.initPending(h.gpa, h.io);
        errdefer m.deinit();
        if (obs) |o| m.setObserver(o);
        // Opening the stream can fail in some forty ways (the socket, the upgrade, Rex's ticket): to
        // a page they are one, "the terminal's output could not be reached"; the log keeps which.
        const d = TerminalStream.openTerminal(h.gpa, h.io, h.ctl, sid, bid, m.sink()) catch |e| {
            if (e == error.OutOfMemory) return error.OutOfMemory;
            log.info("opening {s}'s output stream: {t}", .{ bid, e });
            return error.StreamFailed;
        };
        errdefer d.close();
        // Live, failed or ended: whichever comes first.
        if (!try m.waitSettled(snapshot_wait_ms)) return error.NoSnapshot;
        if (m.getStatus() != .live) return error.NoSnapshot;
        return .{ .mirror = m, .data = d };
    }

    /// Attach `sid` once, so its streams can be opened. Does not hold `mu` across the call.
    fn ensureAttached(h: *Hub, sid: []const u8) !void {
        h.mu.lockUncancelable(h.io);
        const have = h.attached.contains(sid);
        h.mu.unlock(h.io);
        if (have) return;
        {
            var api = h.rexApi();
            defer api.deinit();
            try api.attach(sid);
        }
        h.mu.lockUncancelable(h.io);
        defer h.mu.unlock(h.io);
        if (h.attached.contains(sid)) return;
        const k = try h.gpa.dupe(u8, sid);
        h.attached.put(h.gpa, k, {}) catch |e| {
            h.gpa.free(k);
            return e;
        };
    }

    fn subscribeTo(h: *Hub, v: *Viewer, t: *Terminal) !void {
        v.mu.lockUncancelable(h.io);
        v.needs_redraw = false;
        v.mu.unlock(h.io);
        h.redrawInto(v, t, true) catch |e| switch (e) {
            // Keep the terminal open and subscribed when the initial redraw exceeds the byte
            // budget so the browser can still send `fit` to resize it down (L7).
            error.RedrawTooLarge => try h.subscribeWithoutRedraw(v, t),
            else => return e,
        };
    }

    fn subscribeWithoutRedraw(h: *Hub, v: *Viewer, t: *Terminal) Allocator.Error!void {
        const gpa = h.gpa;
        t.tmu.lockUncancelable(h.io);
        defer t.tmu.unlock(h.io);
        const m = t.mirror;
        m.mu.lockUncancelable(h.io);
        defer m.mu.unlock(h.io);
        const cols: u16, const rows: u16, const history_rows: usize = if (m.emu) |*e| blk: {
            const primary = e.term.screens.get(.primary);
            const total = if (primary) |p| p.pages.total_rows else 0;
            break :blk .{ e.term.cols, e.term.rows, if (total > e.term.rows) total - e.term.rows else 0 };
        } else .{ 0, 0, 0 };
        const opened = try std.json.Stringify.valueAlloc(gpa, .{
            .t = "opened",
            .session = t.session_id,
            .block = t.block_id,
            .cols = cols,
            .rows = rows,
            .history_rows = history_rows,
            .history_max = max_redraw_history_rows,
            .owner = m.owner,
            .exited = m.exit_code,
        }, .{});
        var queued = false;
        defer if (!queued) gpa.free(opened);
        const theme = if (m.theme) |*th| try themeFrame(gpa, th) else null;
        defer if (!queued) if (theme) |x| gpa.free(x);
        const notice = try gpa.dupe(u8, "{\"t\":\"notice\",\"msg\":\"the terminal is too large to show; resize or tap Fit\"}");
        defer if (!queued) gpa.free(notice);

        t.vmu.lockUncancelable(h.io);
        defer t.vmu.unlock(h.io);
        v.mu.lockUncancelable(h.io);
        defer v.mu.unlock(h.io);
        if (v.term != t) return;
        var present = false;
        for (t.viewers.items) |x| if (x == v) {
            present = true;
        };
        if (!present) try t.viewers.append(gpa, v);
        v.dropScreenLocked();
        try v.reserveLocked(3);
        v.frames.appendAssumeCapacity(.{ .binary = false, .data = opened, .kind = .opened });
        if (theme) |x| v.frames.appendAssumeCapacity(.{ .binary = false, .data = x, .kind = .theme });
        v.frames.appendAssumeCapacity(.{ .binary = false, .data = notice, .kind = .reply });
        v.text_frames += 1;
        v.text_bytes += notice.len;
        queued = true;
        v.needs_redraw = false;
        v.wake.set(h.io);
    }

    /// Build a redraw for `v` from `t`'s mirror and, atomically with the mirror's live output,
    /// swap it in for whatever screen content `v` had queued. With `subscribe`, also add `v` to the
    /// viewers. Nothing happens if `v` no longer looks at `t` (it moved on, or `t` was closed).
    /// The caller holds a reference to `t`.
    fn redrawInto(h: *Hub, v: *Viewer, t: *Terminal, subscribe: bool) !void {
        const Ctx = struct {
            h: *Hub,
            v: *Viewer,
            t: *Terminal,
            subscribe: bool,
            /// The viewer's redraw requests seen when this redraw started.
            seq: u64,
            /// Takes `body` (the redraw, made with the hub's allocator): queued as it is, or freed.
            fn deliver(ctx: *anyopaque, body: []u8) Mirror.DeliverError!void {
                const c: *@This() = @ptrCast(@alignCast(ctx));
                const gpa = c.h.gpa;
                var queued = false;
                defer if (!queued) gpa.free(body);
                const m = c.t.mirror;
                // The mirror is locked: read its state directly. A redraw is made from its terminal,
                // so the terminal exists.
                const term = &m.emu.?.term;
                const opened = try std.json.Stringify.valueAlloc(gpa, .{
                    .t = "opened",
                    .session = c.t.session_id,
                    .block = c.t.block_id,
                    .cols = term.cols,
                    .rows = term.rows,
                    .history_rows = blk: {
                        const primary = term.screens.get(.primary) orelse break :blk @as(usize, 0);
                        const total = primary.pages.total_rows;
                        break :blk if (total > term.rows) total - term.rows else 0;
                    },
                    .history_max = max_redraw_history_rows,
                    .owner = m.owner,
                    .exited = m.exit_code,
                }, .{});
                defer if (!queued) gpa.free(opened);
                const theme = if (m.theme) |*th| try themeFrame(gpa, th) else null;
                defer if (!queued) if (theme) |x| gpa.free(x);

                c.t.vmu.lockUncancelable(c.h.io);
                defer c.t.vmu.unlock(c.h.io);
                const vw = c.v;
                vw.mu.lockUncancelable(c.h.io);
                defer vw.mu.unlock(c.h.io);
                if (vw.term != c.t) return; // closed, or the viewer moved on: nothing to show
                if (c.subscribe) {
                    var present = false;
                    for (c.t.viewers.items) |x| if (x == vw) {
                        present = true;
                    };
                    if (!present) try c.t.viewers.append(gpa, vw);
                }
                vw.dropScreenLocked();
                // Replies and state frames queued before the redraw stay; the redraw frames go last.
                try vw.reserveLocked(3);
                vw.frames.appendAssumeCapacity(.{ .binary = false, .data = opened, .kind = .opened });
                if (theme) |x| vw.frames.appendAssumeCapacity(.{ .binary = false, .data = x, .kind = .theme });
                // Not live output: one redraw at most is queued, and its rows are capped.
                vw.frames.appendAssumeCapacity(.{ .binary = true, .data = body, .kind = .redraw });
                queued = true;
                if (vw.redraw_seq == c.seq) vw.needs_redraw = false; // a later request still stands
                if (vw.history_lines == null) vw.history_lines = c.h.cfg.history_lines; // "all" is once
                vw.wake.set(c.h.io);
            }
        };
        var ctx: Ctx = .{ .h = h, .v = v, .t = t, .subscribe = subscribe, .seq = 0 };
        v.mu.lockUncancelable(h.io);
        ctx.seq = v.redraw_seq;
        const wanted = @min(v.history_lines orelse max_redraw_history_rows, max_redraw_history_rows);
        v.mu.unlock(h.io);
        t.tmu.lockUncancelable(h.io);
        defer t.tmu.unlock(h.io);
        // Scrollback is capped in cells too, so a very wide terminal sends fewer rows.
        try t.mirror.redrawLocked(h.gpa, .{ .history_lines = wanted, .history_cells = max_redraw_cells }, &ctx, Ctx.deliver);
    }

    /// From a viewer's own `next`: its queue is stale (overflow, resize, history request).
    fn redrawFor(h: *Hub, v: *Viewer) !void {
        const t = h.pin(v) orelse {
            v.mu.lockUncancelable(h.io);
            v.needs_redraw = false;
            v.mu.unlock(h.io);
            return;
        };
        defer h.unpin(t);
        v.mu.lockUncancelable(h.io);
        const seq = v.redraw_seq;
        v.mu.unlock(h.io);
        h.redrawInto(v, t, false) catch |e| {
            // A restart can leave a moment with no live mirror; the restart asks again. Clear only
            // the requests this redraw saw: one that came meanwhile (the restart's) still stands.
            v.mu.lockUncancelable(h.io);
            if (v.redraw_seq == seq) v.needs_redraw = false;
            v.mu.unlock(h.io);
            return e;
        };
    }

    /// Stop viewing; the last reference to go closes the terminal. Also revokes waiting upload
    /// tokens for this viewer so leaving a terminal invalidates uploads started before the switch.
    fn unsubscribe(h: *Hub, v: *Viewer) void {
        h.mu.lockUncancelable(h.io);
        v.mu.lockUncancelable(h.io);
        const got = v.term;
        v.term = null;
        v.view_gen +%= 1;
        v.mu.unlock(h.io);
        const t = got orelse {
            h.mu.unlock(h.io);
            return;
        };
        t.vmu.lockUncancelable(h.io);
        for (t.viewers.items, 0..) |x, i| if (x == v) {
            _ = t.viewers.swapRemove(i);
            break;
        };
        t.vmu.unlock(h.io);
        const dead = h.unrefLocked(t);
        h.mu.unlock(h.io);
        h.xfers.revokeViewerUploads(v.id);
        if (dead) h.destroyTerminal(t);
    }

    fn destroyTerminal(h: *Hub, t: *Terminal) void {
        t.data.close();
        t.input.close();
        t.mirror.deinit();
        t.viewers.deinit(h.gpa);
        h.gpa.free(t.session_id);
        h.gpa.free(t.block_id);
        h.gpa.destroy(t);
    }

    // ---- the tree ----

    /// A copy of the current tree JSON, or null before the first read. Caller frees.
    pub fn treeJson(h: *Hub) ?[]u8 {
        h.mu.lockUncancelable(h.io);
        defer h.mu.unlock(h.io);
        const t = h.tree orelse return null;
        return h.gpa.dupe(u8, t.bytes) catch null;
    }

    pub fn markTreeDirty(h: *Hub) void {
        h.mu.lockUncancelable(h.io);
        h.tree_dirty = true;
        h.mu.unlock(h.io);
        h.wakeSupervisor();
    }

    /// Have the supervisor look at the hub now (a stream ended, the tree changed, a restart is due)
    /// rather than at its next deadline.
    fn wakeSupervisor(h: *Hub) void {
        h.ctl.wakeEvents();
    }

    fn subscribeAndRefresh(h: *Hub) !void {
        {
            var api = h.rexApi();
            defer api.deinit();
            try api.attachAll();
        }
        try h.refreshTree();
    }

    /// A block of Rex's terminal creator, or one with no flavor (an older server may leave it out).
    fn isTerminalFlavor(flavor: ?[]const u8) bool {
        const f = flavor orelse return true;
        return std.mem.startsWith(u8, f, "com.superlogical.terminal.");
    }

    /// A window as the tree frame carries it: rweb's own shape (docs/split-layout.md), not Rex's.
    /// Short keys: the frame is sent whole on every change. Rects are fractions of the window,
    /// rounded to 1e-4 so a view that did not change gives the same bytes.
    pub const TreeWindow = struct {
        id: []const u8,
        label: []const u8,
        active: bool,
        focused: ?[]const u8,
        zoomed: ?[]const u8,
        tiled_zoomed: ?[]const u8,
        panes: []const TreePane,
        splits: []const TreeSplit,
        layers: []const TreeLayer = &.{},
    };
    pub const TreePane = struct {
        b: []const u8,
        r: [4]f64,
        /// Layer index in the window (0 is tiled; matches `TreeLayer.i`).
        y: u8 = 0,
        /// Floating, minimized, a terminal.
        f: bool,
        m: bool,
        t: bool,
        l: []const u8,
    };
    pub const TreeSplit = struct { id: []const u8, v: bool, ratio: f64, r: [4]f64, layer: u8 };
    /// A floating layer in Rex's back-to-front stacking order (empty layers are omitted).
    pub const TreeLayer = struct { i: u8, b: [4]f64, m: bool };

    /// Rounded in f64, so the frame says 0.1 and not the f32 nearest it.
    fn round4(r: [4]f32) [4]f64 {
        var o: [4]f64 = undefined;
        for (r, &o) |x, *y| y.* = round1(x);
        return o;
    }

    fn round1(x: f32) f64 {
        return @round(@as(f64, x) * 10000) / 10000;
    }

    /// `v`'s windows in the tree frame's shape, copied into `arena`.
    pub fn treeWindows(arena: Allocator, v: rex.view.SessionView) Allocator.Error![]const TreeWindow {
        const out = try arena.alloc(TreeWindow, v.windows.len);
        for (v.windows, out) |w, *o| {
            const panes = try arena.alloc(TreePane, w.panes.len);
            for (w.panes, panes) |p, *q| q.* = .{
                .b = try arena.dupe(u8, p.block_id),
                .r = round4(p.rect),
                .y = p.layer,
                .f = p.floating,
                .m = p.minimized,
                .t = p.terminal,
                .l = try arena.dupe(u8, p.label),
            };
            const splits = try arena.alloc(TreeSplit, w.splits.len);
            for (w.splits, splits) |sp, *q| q.* = .{
                .id = try arena.dupe(u8, sp.split_id),
                .v = sp.vertical,
                .ratio = round1(sp.ratio),
                .r = round4(sp.rect),
                .layer = sp.layer,
            };
            var layers: std.ArrayList(TreeLayer) = .empty;
            for (w.layers) |l| {
                if (!l.floating) continue;
                var has_pane = false;
                for (w.panes) |p| if (p.layer == l.index) {
                    has_pane = true;
                    break;
                };
                if (!has_pane) continue;
                try layers.append(arena, .{ .i = l.index, .b = round4(l.bounds), .m = l.minimized });
            }
            const dupeOpt = struct {
                fn f(a: Allocator, x: ?[]const u8) Allocator.Error!?[]const u8 {
                    return if (x) |y| try a.dupe(u8, y) else null;
                }
            }.f;
            o.* = .{
                .id = try arena.dupe(u8, w.window_id),
                .label = try arena.dupe(u8, w.label),
                .active = if (v.active_window_id) |a| std.mem.eql(u8, a, w.window_id) else false,
                .focused = try dupeOpt(arena, w.focused),
                .zoomed = try dupeOpt(arena, w.zoomed),
                .tiled_zoomed = try dupeOpt(arena, w.tiled_zoomed),
                .panes = panes,
                .splits = splits,
                .layers = layers.items,
            };
        }
        return out;
    }

    /// Re-read sessions and blocks and send the tree to every viewer.
    pub fn refreshTree(h: *Hub) !void {
        const gpa = h.gpa;
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const Blk = struct { id: []const u8, label: []const u8, flavor: ?[]const u8, owner: ?[]const u8, window: ?[]const u8, placement: []const u8 };
        const Ses = struct { id: []const u8, label: []const u8, blocks: []Blk, windows: ?[]const TreeWindow = null };
        var out: std.ArrayList(Ses) = .empty;
        var live_sessions: std.StringHashMapUnmanaged(void) = .empty;
        var known: Known = .{ .arena = std.heap.ArenaAllocator.init(gpa) };
        var keep_known = false;
        defer if (!keep_known) known.arena.deinit();
        const ka = known.arena.allocator();

        {
            var api = h.rexApi();
            defer api.deinit();
            var sessions = try api.sessions();
            defer sessions.deinit();
            for (sessions.value) |s| {
                const sid_copy = try arena.dupe(u8, s.session_id);
                try live_sessions.put(arena, sid_copy, {});
                var blocks = api.blocks(s.session_id) catch {
                    // A session that just went away, or one that failed to answer: keep its
                    // terminals until a tree says which blocks it has.
                    try known.keys.put(ka, try ka.print("{s}|*", .{s.session_id}), {});
                    continue;
                };
                defer blocks.deinit();
                const bl = try arena.alloc(Blk, blocks.value.len);
                var n: usize = 0;
                for (blocks.value) |b| {
                    // Only terminals: other block types (Rex's file transfers, its onboarding) have no
                    // terminal stream to show.
                    if (!isTerminalFlavor(b.flavor)) continue;
                    const o = &bl[n];
                    n += 1;
                    o.* = .{
                        .id = try arena.dupe(u8, b.block_id),
                        .label = try arena.dupe(u8, b.label),
                        .flavor = if (b.flavor) |f| try arena.dupe(u8, f) else null,
                        .owner = if (b.owner) |ow| try arena.dupe(u8, ow) else null,
                        .window = if (b.window_id) |w| try arena.dupe(u8, w) else null,
                        .placement = try arena.dupe(u8, b.placement),
                    };
                    try known.keys.put(ka, try ka.print("{s}|{s}", .{ s.session_id, b.block_id }), {});
                }
                // The windows' layouts. A server that does not answer leaves them out, and the page
                // falls back to the flat list of blocks above.
                const windows: ?[]const TreeWindow = if (api.view(s.session_id)) |vr| blk: {
                    var v = vr;
                    defer v.deinit();
                    break :blk try treeWindows(arena, v.value);
                } else |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => null,
                };
                try out.append(arena, .{ .id = sid_copy, .label = try arena.dupe(u8, s.label), .blocks = bl[0..n], .windows = windows });
            }
        }

        const text = try std.json.Stringify.valueAlloc(gpa, .{
            .t = "tree",
            .observe_only = h.cfg.observe_only,
            .sessions = out.items,
        }, .{});
        var shared: ?*SharedText = gpa.create(SharedText) catch |e| {
            gpa.free(text);
            return e;
        };
        defer if (shared) |sh| sh.release(gpa);
        shared.?.* = .{ .bytes = text };
        h.mu.lockUncancelable(h.io);
        defer h.mu.unlock(h.io);
        const changed = h.tree == null or !std.mem.eql(u8, h.tree.?.bytes, text);
        if (changed) {
            if (h.tree) |old| old.release(gpa);
            h.tree = shared;
            shared = null;
            h.tree_gen += 1;
        }
        if (h.known) |*old| old.arena.deinit();
        h.known = known;
        keep_known = true;
        // Prune attached sessions that no longer exist in Rex.
        {
            var stale: std.ArrayList([]const u8) = .empty;
            var ai = h.attached.keyIterator();
            while (ai.next()) |k| {
                if (!live_sessions.contains(k.*)) stale.append(arena, k.*) catch break;
            }
            for (stale.items) |sid| {
                if (h.attached.fetchRemove(sid)) |kv| gpa.free(kv.key);
            }
        }
        h.alerts.prune(gpa, &h.known.?.keys);
        h.tree_dirty = false;
        if (changed) {
            for (h.viewers.items) |v| {
                if (v.pane) continue;
                v.push(.tree, text);
                v.mu.lockUncancelable(h.io);
                v.tree_gen = h.tree_gen;
                v.mu.unlock(h.io);
            }
        }
    }

    /// The tree, for a viewer that asks: only if it does not have the current one queued or sent
    /// already, and copied outside `mu`.
    fn sendTree(h: *Hub, v: *Viewer) void {
        h.mu.lockUncancelable(h.io);
        const t = h.tree orelse return h.mu.unlock(h.io);
        const gen = h.tree_gen;
        t.retain();
        h.mu.unlock(h.io);
        defer t.release(h.gpa);
        v.mu.lockUncancelable(h.io);
        const have = v.tree_gen == gen;
        v.mu.unlock(h.io);
        if (have) return;
        v.push(.tree, t.bytes);
        v.mu.lockUncancelable(h.io);
        v.tree_gen = gen;
        v.mu.unlock(h.io);
    }

    // ---- supervisor: Rex events, reconnects, stream restarts ----

    /// Longest the supervisor sleeps with nothing due. Everything that needs it wakes it (an event
    /// from Rex, `wakeSupervisor`); this is only a floor under a wake that never came.
    const supervisor_idle_ms: i64 = 30_000;
    /// Least time between two tree reads: a burst of changes is read once.
    const tree_gap_ms: i64 = 150;

    fn supervise(h: *Hub) void {
        var last_tree_ms: i64 = -tree_gap_ms;
        var wait_ms: i64 = 0;
        while (true) {
            // Checked before every wait: `close` sets it before cancelling this task, and a cancel
            // that arrives inside a step that swallows it (a tree read, a restart) is delivered once.
            if (h.isClosing()) return;
            const ev = h.ctl.nextEvent(@intCast(std.math.clamp(wait_ms, 0, supervisor_idle_ms))) catch return;
            _ = h.supervisor_rounds.fetchAdd(1, .monotonic);
            if (ev) |first| {
                defer first.deinit(h.gpa);
                h.onEvent(first);
                // Drain a small batch of already-queued events before refreshing the tree so a
                // burst of Rex events coalesces into one refresh.
                var drained: u32 = 1;
                while (drained < 64 and !h.isClosing()) : (drained += 1) {
                    const more = (h.ctl.nextEvent(0) catch return) orelse break;
                    defer more.deinit(h.gpa);
                    h.onEvent(more);
                }
            }
            if (h.isClosing()) return;
            // The next thing due: a restart, or a tree read held back by `tree_gap_ms`.
            var next: i64 = h.restartEnded() orelse std.math.maxInt(i64);
            const now = std.Io.Clock.awake.now(h.io).toMilliseconds();
            h.mu.lockUncancelable(h.io);
            const dirty = h.tree_dirty;
            h.mu.unlock(h.io);
            // Not connected: the `connected` event that follows marks the tree dirty again.
            if (dirty and h.ctl.isConnected()) {
                if (now - last_tree_ms >= tree_gap_ms) {
                    last_tree_ms = now;
                    h.refreshTree() catch |e| log.debug("tree: {t}", .{e});
                } else next = @min(next, last_tree_ms + tree_gap_ms);
            }
            wait_ms = if (next == std.math.maxInt(i64)) supervisor_idle_ms else next - std.Io.Clock.awake.now(h.io).toMilliseconds();
        }
    }

    fn isClosing(h: *Hub) bool {
        h.mu.lockUncancelable(h.io);
        defer h.mu.unlock(h.io);
        return h.closing;
    }

    fn broadcastRexState(h: *Hub, up: bool) void {
        h.mu.lockUncancelable(h.io);
        defer h.mu.unlock(h.io);
        h.rex_up = up;
        const text = if (up) "{\"t\":\"rex\",\"up\":true}" else "{\"t\":\"rex\",\"up\":false}";
        for (h.viewers.items) |v| v.push(.rex, text);
    }

    fn onEvent(h: *Hub, e: rex.control.Event) void {
        switch (e) {
            .disconnected => h.broadcastRexState(false),
            .connected => |c| {
                // Generations up to the one `open` used are already set up (its own first connection
                // included): nothing to announce or re-read.
                if (c.generation <= h.seen_generation) return;
                h.seen_generation = c.generation;
                h.resetAlerts();
                h.broadcastRexState(true);
                if (!c.resumed) h.reattachAfterRestart();
                h.markTreeDirty();
            },
            .dropped => {
                h.resetAlerts();
                h.markTreeDirty();
            },
            .server => |s| {
                const ty = s.name;
                if (ty.len == 0) return;
                if (std.mem.eql(u8, ty, "block_event")) {
                    h.handleAlert(s.parsed.value);
                    return;
                }
                for (tree_events) |name| if (std.mem.eql(u8, ty, name)) {
                    h.markTreeDirty();
                    break;
                };
                if (std.mem.eql(u8, ty, "session_destroyed") or std.mem.eql(u8, ty, "block_closed"))
                    h.dropGoneTerminals();
            },
        }
    }

    fn resetAlerts(h: *Hub) void {
        h.mu.lockUncancelable(h.io);
        defer h.mu.unlock(h.io);
        h.alerts.clearAll(h.gpa);
        for (h.viewers.items) |v| if (!v.pane) v.pushAlert(0, true, "{\"t\":\"alert\",\"kind\":\"reset\"}");
    }

    fn knownTerminalLocked(h: *Hub, sid: []const u8, bid: []const u8) bool {
        const known = h.known orelse return true;
        var kb: [512]u8 = undefined;
        const key = std.fmt.bufPrint(&kb, "{s}|{s}", .{ sid, bid }) catch return false;
        if (known.keys.contains(key)) return true;
        var wb: [256]u8 = undefined;
        const wc = std.fmt.bufPrint(&wb, "{s}|*", .{sid}) catch return false;
        return known.keys.contains(wc);
    }

    fn alertKeyHash(sid: []const u8, bid: []const u8) u64 {
        var hasher = std.hash.Wyhash.init(0x9e3779b97f4a7c15);
        hasher.update(sid);
        hasher.update("\x00");
        hasher.update(bid);
        const v = hasher.final();
        return if (v == 0) 1 else v;
    }

    fn handleAlert(h: *Hub, root: std.json.Value) void {
        var parsed = (alert.fromValue(h.gpa, root) catch return) orelse return;
        defer parsed.deinit();
        const now = std.Io.Clock.awake.now(h.io).toMilliseconds();
        h.mu.lockUncancelable(h.io);
        if (!h.knownTerminalLocked(parsed.value.session, parsed.value.block)) {
            h.mu.unlock(h.io);
            return;
        }
        const allow = h.alerts.allow(h.gpa, parsed.value, now) catch {
            h.mu.unlock(h.io);
            return;
        };
        if (!allow or h.viewers.items.len == 0) {
            h.mu.unlock(h.io);
            return;
        }
        h.mu.unlock(h.io);

        const text = alert.formatJson(h.gpa, parsed.value) catch return;
        defer h.gpa.free(text);
        const key_hash = alertKeyHash(parsed.value.session, parsed.value.block);
        const is_clear = parsed.value.kind == .clear;
        h.mu.lockUncancelable(h.io);
        defer h.mu.unlock(h.io);
        for (h.viewers.items) |v| if (!v.pane) v.pushAlert(key_hash, is_clear, text);
    }

    /// A restarted Rex knows nothing about this client: attach again, and rebuild every stream.
    fn reattachAfterRestart(h: *Hub) void {
        var api = h.rexApi();
        defer api.deinit();
        api.attachAll() catch |e| log.debug("attach_all: {t}", .{e});
        // The sessions to attach again. Their ids are the set's own keys, borrowed: a key is freed
        // only below (on this task) and by `close`, which stops this task first. A session that is
        // not attached again is forgotten, and attached when its terminal restarts or is next opened
        // (`ensureAttached`), so no failure here leaves a terminal without its session.
        const Id = struct { sid: []const u8, ok: bool = true };
        var ids: std.ArrayList(Id) = .empty;
        defer ids.deinit(h.gpa);
        h.mu.lockUncancelable(h.io);
        if (ids.ensureTotalCapacityPrecise(h.gpa, h.attached.count())) {
            var it = h.attached.keyIterator();
            while (it.next()) |k| ids.appendAssumeCapacity(.{ .sid = k.* });
        } else |_| h.forgetAttachedLocked();
        h.mu.unlock(h.io);
        for (ids.items) |*id| api.attach(id.sid) catch |e| {
            log.debug("re-attach: {t}", .{e});
            id.ok = false;
        };
        // Every stream is gone: rebuild each from a new snapshot.
        h.mu.lockUncancelable(h.io);
        defer h.mu.unlock(h.io);
        for (ids.items) |id| if (!id.ok) if (h.attached.fetchRemove(id.sid)) |kv| h.gpa.free(kv.key);
        var ti = h.terminals.valueIterator();
        while (ti.next()) |t| {
            t.*.ended.store(1 + @as(u8, @backingInt(rex.data.End.restart_needed)), .release);
            t.*.restart_after_ms = 0;
        }
        h.wakeSupervisor(); // (when not on the supervisor's own task)
    }

    /// Terminals whose block or session is not in a fresh tree: tell their viewers and drop them.
    /// Needs no memory past the tree.
    fn dropGoneTerminals(h: *Hub) void {
        h.refreshTree() catch return;
        var detached: [64]u64 = undefined;
        var detached_n: usize = 0;
        h.mu.lockUncancelable(h.io);
        const dead = h.closeGoneLockedWith(&detached, &detached_n);
        h.mu.unlock(h.io);
        for (detached[0..detached_n]) |id| h.xfers.revokeViewerUploads(id);
        h.destroyList(dead);
    }

    /// Caller holds `mu`. Close every terminal the last tree does not have; returns those the caller
    /// destroys after releasing `mu`.
    fn closeGoneLocked(h: *Hub) ?*Terminal {
        var n: usize = 0;
        return h.closeGoneLockedWith(&.{}, &n);
    }

    fn closeGoneLockedWith(h: *Hub, detached: []u64, detached_n: *usize) ?*Terminal {
        assert(lockHeld(&h.mu));
        const known = if (h.known) |*k| k else return null;
        var dead: ?*Terminal = null;
        // One at a time: closing takes a terminal out of `terminals`, which must not change while it
        // is iterated.
        while (h.goneLocked(known)) |t| if (h.closeTerminalLockedWith(t, detached, detached_n)) {
            assert(t.link == null); // on no other list
            t.link = dead;
            dead = t;
        };
        return dead;
    }

    /// Caller holds `mu`. A terminal whose block, and whose session's blocks, are not in `known`.
    fn goneLocked(h: *Hub, known: *const Known) ?*Terminal {
        assert(lockHeld(&h.mu));
        var it = h.terminals.valueIterator();
        while (it.next()) |tp| {
            const t = tp.*;
            var kb: [512]u8 = undefined;
            const key = terminalKey(&kb, t.session_id, t.block_id) catch continue;
            if (known.keys.contains(key)) continue;
            var ab: [512]u8 = undefined;
            const session_unknown = terminalKey(&ab, t.session_id, "*") catch continue;
            if (known.keys.contains(session_unknown)) continue;
            return t;
        }
        return null;
    }

    /// Destroy every terminal on a list of closed ones (linked by `link`). Call without `mu`.
    fn destroyList(h: *Hub, first: ?*Terminal) void {
        var next = first;
        while (next) |t| {
            next = t.link;
            h.destroyTerminal(t);
        }
    }

    /// Caller holds `mu`. Take `t` out, tell its viewers and detach them. True when no reference is
    /// left and the caller must destroy `t` after releasing `mu`; otherwise the last task holding
    /// it does. Never allocates: every viewer of `t` is told `closed` (see `Viewer.closed_frame`).
    fn closeTerminalLocked(h: *Hub, t: *Terminal) bool {
        var n: usize = 0;
        return h.closeTerminalLockedWith(t, &.{}, &n);
    }

    fn closeTerminalLockedWith(h: *Hub, t: *Terminal, detached: []u64, detached_n: *usize) bool {
        assert(lockHeld(&h.mu));
        h.unregisterLocked(t);
        // Detach every viewer and empty the list in one step under `vmu`: a subscribe in progress
        // either finishes before (and is emptied out) or finds `term` cleared (and adds nothing).
        t.vmu.lockUncancelable(h.io);
        for (h.viewers.items) |v| {
            v.mu.lockUncancelable(h.io);
            defer v.mu.unlock(h.io);
            if (v.term != t) continue;
            v.term = null;
            v.view_gen +%= 1;
            if (detached_n.* < detached.len) {
                detached[detached_n.*] = v.id;
                detached_n.* += 1;
            }
            v.queueClosedLocked();
            assert(t.refs > 0);
            t.refs -= 1;
        }
        t.viewers.clearRetainingCapacity();
        t.vmu.unlock(h.io);
        return t.refs == 0;
    }

    /// Rebuild the stream of every terminal whose stream ended. The streams are opened without
    /// `mu`; a terminal is held by a reference meanwhile, and gets its new stream only if it is still
    /// open by then. Returns when the next restart that is waiting out its backoff is due, if any.
    fn restartEnded(h: *Hub) ?i64 {
        var next: ?i64 = null;
        // Lists linked through `Terminal.link`: no memory needed, so no terminal is skipped or leaked.
        var todo: ?*Terminal = null;
        var dead: ?*Terminal = null;
        var detached: [64]u64 = undefined;
        var detached_n: usize = 0;
        const now = std.Io.Clock.awake.now(h.io).toMilliseconds();
        {
            h.mu.lockUncancelable(h.io);
            defer h.mu.unlock(h.io);
            // Listed first: closing takes a terminal out of `terminals`.
            var ended: ?*Terminal = null;
            var it = h.terminals.valueIterator();
            while (it.next()) |tp| {
                const t = tp.*;
                if (t.ended.load(.acquire) == 0 or t.restarting) continue;
                assert(t.link == null); // on no other list
                t.link = ended;
                ended = t;
            }
            while (ended) |t| {
                ended = t.link;
                t.link = null;
                const why: rex.data.End = @fromBackingInt(@intCast(t.ended.load(.acquire) - 1));
                if (why == .block_closed) {
                    if (h.closeTerminalLockedWith(t, &detached, &detached_n)) {
                        t.link = dead;
                        dead = t;
                    }
                    continue;
                }
                if (now < t.restart_after_ms) {
                    next = @min(next orelse t.restart_after_ms, t.restart_after_ms);
                    continue;
                }
                t.refs += 1;
                t.restarting = true;
                t.link = todo;
                todo = t;
            }
        }
        for (detached[0..detached_n]) |id| h.xfers.revokeViewerUploads(id);
        h.destroyList(dead);
        while (todo) |t| {
            todo = t.link;
            t.link = null;
            h.restartTerminal(t) catch |e| {
                log.debug("restart {s}: {t}", .{ t.block_id, e });
                h.mu.lockUncancelable(h.io);
                t.restarts += 1;
                t.restart_after_ms = std.Io.Clock.awake.now(h.io).toMilliseconds() + @min(@as(i64, 500) << @intCast(@min(t.restarts, 4)), 8000);
                next = @min(next orelse t.restart_after_ms, t.restart_after_ms);
                h.mu.unlock(h.io);
            };
            h.mu.lockUncancelable(h.io);
            t.restarting = false;
            // Still or again ended (the try failed, or the new stream ended meanwhile): due at its
            // backoff, which is past for a stream that had opened.
            if (t.ended.load(.acquire) != 0) next = @min(next orelse t.restart_after_ms, t.restart_after_ms);
            h.mu.unlock(h.io);
            h.unpin(t);
        }
        return next;
    }

    /// Open a new stream for `t` (the caller holds a reference) and swap it in.
    fn restartTerminal(h: *Hub, t: *Terminal) !void {
        // After a Rex restart its session may not be attached yet (see `reattachAfterRestart`).
        try h.ensureAttached(t.session_id);
        // Taken now, so an end of the new stream that comes while it opens is not lost.
        const code = t.ended.swap(0, .acq_rel);
        const live = h.openStream(t.session_id, t.block_id, null) catch |e| {
            // Still to do; unless the new stream already said why it ended.
            _ = t.ended.cmpxchgStrong(0, code, .acq_rel, .acquire);
            return e;
        };
        h.mu.lockUncancelable(h.io);
        const current = t.registered;
        if (current) t.restarts = 0;
        h.mu.unlock(h.io);
        if (!current) {
            // Closed while the stream opened: nobody will look at it.
            live.data.close();
            live.mirror.deinit();
            return;
        }
        t.tmu.lockUncancelable(h.io);
        const old_m = t.mirror;
        const old_d = t.data;
        old_m.setObserver(null);
        t.mirror = live.mirror;
        t.data = live.data;
        live.mirror.setObserver(t.observer());
        if (live.mirror.endReason()) |why| Terminal.onEnded(t, why);
        t.tmu.unlock(h.io);
        old_d.close();
        old_m.deinit();
        // Viewers get a fresh redraw from the new stream, and are told why.
        t.vmu.lockUncancelable(h.io);
        defer t.vmu.unlock(h.io);
        for (t.viewers.items) |v| {
            v.pushText("{\"t\":\"notice\",\"msg\":\"Rex restarted this terminal; the screen was reset\"}");
            v.requestRedraw();
        }
    }
};

// ---- tests ----

const testing = std.testing;
const fake = @import("rex_fake");

const Harness = struct {
    f: *fake.Fake,
    ctl: *Control,
    hub: *Hub,
    session_id: []const u8,
    block_id: []const u8,

    /// The harness's terminal, as a message names it.
    fn at(hs: Harness) protocol.Target {
        return .{ .session = hs.session_id, .block = hs.block_id };
    }

    fn init(cfg: Config) !Harness {
        return initAlloc(testing.allocator, cfg);
    }

    /// With the hub (and the streams it opens) on `gpa`.
    fn initAlloc(gpa: Allocator, cfg: Config) !Harness {
        const a = testing.allocator;
        const f = try fake.Fake.start(a, testing.io);
        errdefer f.deinit();
        const made = try f.createSession("rweb-test-hub");
        const ctl = try Control.open(a, testing.io, .{ .socket_path = f.path });
        errdefer ctl.close();
        const h = try Hub.open(gpa, testing.io, ctl, cfg);
        return .{ .f = f, .ctl = ctl, .hub = h, .session_id = made.session_id, .block_id = made.block_id };
    }

    fn deinit(hs: Harness) void {
        hs.hub.close();
        hs.ctl.close();
        hs.f.deinit();
    }

    fn openViewer(hs: Harness) !*Viewer {
        const v = try hs.hub.addViewer();
        hs.hub.handle(v, .{ .open = .{ .session = hs.session_id, .block = hs.block_id } });
        return v;
    }
};

/// Collects frames from a viewer until `pred` says one matches (or 3 s pass).
fn waitFrame(v: *Viewer, comptime pred: fn ([]const u8, bool) bool) !?Frame {
    var tries: u32 = 0;
    while (tries < 60) : (tries += 1) {
        const f = (try v.next(50)) orelse continue;
        if (pred(f.data, f.binary)) return f;
        f.deinit(testing.allocator);
    }
    return null;
}

fn isOpened(d: []const u8, bin: bool) bool {
    return !bin and std.mem.indexOf(u8, d, "\"t\":\"opened\"") != null;
}
fn isRedraw(d: []const u8, bin: bool) bool {
    return bin and std.mem.startsWith(u8, d, "\x1bc");
}
fn isTree(d: []const u8, bin: bool) bool {
    return !bin and std.mem.indexOf(u8, d, "\"t\":\"tree\"") != null;
}
fn isPeek(d: []const u8, bin: bool) bool {
    return !bin and std.mem.indexOf(u8, d, "\"t\":\"peek\"") != null;
}
fn isError(d: []const u8, bin: bool) bool {
    return !bin and std.mem.indexOf(u8, d, "\"t\":\"error\"") != null;
}
fn isNotice(d: []const u8, bin: bool) bool {
    return !bin and std.mem.indexOf(u8, d, "\"t\":\"notice\"") != null;
}
fn hasHi(d: []const u8, bin: bool) bool {
    return bin and std.mem.indexOf(u8, d, "hi-there") != null;
}

test "hub: a viewer gets mode, tree, then an opened terminal with a redraw" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    try hs.f.feed(hs.block_id, "already here\r\n");
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);

    const tree = (try waitFrame(v, isTree)).?;
    defer tree.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, tree.data, hs.session_id) != null);
    try testing.expect(std.mem.indexOf(u8, tree.data, hs.block_id) != null);

    const opened = (try waitFrame(v, isOpened)).?;
    defer opened.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, opened.data, "\"cols\":80") != null);
    const redraw = (try waitFrame(v, isRedraw)).?;
    defer redraw.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, redraw.data, "already here") != null);
}

test "hub: live output and typed input reach the viewer" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    const redraw = (try waitFrame(v, isRedraw)).?;
    redraw.deinit(testing.allocator);

    hs.hub.handle(v, .{ .in = "hi-there\n" });
    const live = (try waitFrame(v, hasHi)).?;
    live.deinit(testing.allocator);
}

test "hub: two viewers share one terminal and one stream; the last to leave closes it" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const a = try hs.openViewer();
    const b = try hs.openViewer();
    hs.hub.mu.lockUncancelable(testing.io);
    try testing.expectEqual(@as(u32, 1), hs.hub.terminals.count());
    hs.hub.mu.unlock(testing.io);
    for ([_]*Viewer{ a, b }) |v| (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);

    try hs.f.feed(hs.block_id, "hi-there");
    for ([_]*Viewer{ a, b }) |v| (try waitFrame(v, hasHi)).?.deinit(testing.allocator);

    hs.hub.removeViewer(a);
    hs.hub.mu.lockUncancelable(testing.io);
    try testing.expectEqual(@as(u32, 1), hs.hub.terminals.count());
    hs.hub.mu.unlock(testing.io);
    hs.hub.removeViewer(b);
    hs.hub.mu.lockUncancelable(testing.io);
    try testing.expectEqual(@as(u32, 0), hs.hub.terminals.count());
    hs.hub.mu.unlock(testing.io);
}

test "hub: a terminal whose snapshot is slow does not hold up other viewers" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    hs.f.mu.lockUncancelable(testing.io);
    hs.f.hold_data_ms = 1500;
    hs.f.mu.unlock(testing.io);
    // One viewer opens the terminal and waits for its snapshot...
    var opening = try testing.io.concurrent(Harness.openViewer, .{hs});
    try testing.io.sleep(.fromMilliseconds(200), .awake);
    // ...while the hub keeps answering everyone else.
    const t0 = std.Io.Clock.awake.now(testing.io).toMilliseconds();
    const tree = hs.hub.treeJson();
    if (tree) |t| testing.allocator.free(t);
    const other = try hs.hub.addViewer();
    hs.hub.removeViewer(other);
    const waited = std.Io.Clock.awake.now(testing.io).toMilliseconds() - t0;
    try testing.expect(waited < 500);
    const v = try opening.await(testing.io);
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    hs.hub.mu.lockUncancelable(testing.io);
    try testing.expectEqual(@as(u32, 1), hs.hub.terminals.count());
    hs.hub.mu.unlock(testing.io);
}

test "hub: two viewers opening one terminal at once end up sharing one" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    hs.f.mu.lockUncancelable(testing.io);
    hs.f.hold_data_ms = 300;
    hs.f.mu.unlock(testing.io);
    var fa = try testing.io.concurrent(Harness.openViewer, .{hs});
    var fb = try testing.io.concurrent(Harness.openViewer, .{hs});
    const a = try fa.await(testing.io);
    const b = try fb.await(testing.io);
    for ([_]*Viewer{ a, b }) |v| (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    hs.hub.mu.lockUncancelable(testing.io);
    try testing.expectEqual(@as(u32, 1), hs.hub.terminals.count());
    hs.hub.mu.unlock(testing.io);
    try hs.f.feed(hs.block_id, "hi-there");
    for ([_]*Viewer{ a, b }) |v| (try waitFrame(v, hasHi)).?.deinit(testing.allocator);
    hs.hub.removeViewer(a);
    hs.hub.removeViewer(b);
    hs.hub.mu.lockUncancelable(testing.io);
    try testing.expectEqual(@as(u32, 0), hs.hub.terminals.count());
    hs.hub.mu.unlock(testing.io);
}

test "hub: observe mode refuses input, resize and management" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    hs.hub.handle(v, .{ .observe = true });
    hs.hub.handle(v, .{ .in = "hi-there\n" });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    hs.hub.handle(v, .{ .fit = .{ .cols = 100, .rows = 30, .at = hs.at() } });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    hs.hub.handle(v, .{ .new_session = "x" });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    // Nothing reached Rex: no echo, same size, one session.
    try testing.expect((try waitFrame(v, hasHi)) == null);
    hs.f.mu.lockUncancelable(testing.io);
    defer hs.f.mu.unlock(testing.io);
    try testing.expectEqual(@as(usize, 1), hs.f.sessions.items.len);
    try testing.expectEqual(@as(u16, 80), hs.f.sessions.items[0].block.term.cols);
}

test "hub: peek answers with the end of a terminal's text, read in two calls when it is long" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    const at = hs.at();
    var long: std.ArrayList(u8) = .empty;
    defer long.deinit(testing.allocator);
    for (0..400) |k| try long.print(testing.allocator, "line {d}\n", .{k});
    {
        hs.f.mu.lockUncancelable(testing.io);
        defer hs.f.mu.unlock(testing.io);
        hs.f.format_text = long.items;
    }
    hs.hub.handle(v, .{ .peek = .{ .session = at.session, .block = at.block } });
    const fr = (try waitFrame(v, isPeek)).?;
    defer fr.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, fr.data, "line 399") != null);
    try testing.expect(std.mem.indexOf(u8, fr.data, "line 376") != null);
    try testing.expect(std.mem.indexOf(u8, fr.data, "line 375") == null);
    // A terminal Rex does not know is an error frame naming it.
    hs.hub.handle(v, .{ .peek = .{ .session = "session:none", .block = at.block } });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
}

test "hub: splitting a pane and moving a border reach Rex, and not in observe mode" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    const at = hs.at();
    var buf: [256]u8 = undefined;
    hs.hub.handle(v, .{ .split = .{ .session = at.session, .block = at.block, .below = true } });
    const want_split = try std.fmt.allocPrint(testing.allocator, "split {s} vertical", .{at.block});
    defer testing.allocator.free(want_split);
    try testing.expectEqualStrings(want_split, hs.f.lastFocus(&buf));
    hs.hub.handle(v, .{ .resize_split = .{ .session = at.session, .before = at.block, .after = "block:other", .vertical = false, .ratio = 0.65 } });
    const want_resize = try std.fmt.allocPrint(testing.allocator, "resize {s} block:other horizontal 0.65", .{at.block});
    defer testing.allocator.free(want_resize);
    try testing.expectEqualStrings(want_resize, hs.f.lastFocus(&buf));
    // Rex's refusal is told to the page.
    hs.hub.handle(v, .{ .split = .{ .session = at.session, .block = "block:none" } });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    // In observe mode neither reaches Rex.
    hs.hub.handle(v, .{ .observe = true });
    hs.hub.handle(v, .{ .split = .{ .session = at.session, .block = at.block } });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    hs.hub.handle(v, .{ .resize_split = .{ .session = at.session, .before = at.block, .after = "block:x", .vertical = true, .ratio = 0.3 } });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    try testing.expectEqualStrings(want_resize, hs.f.lastFocus(&buf));
}

test "hub: size_pane asks Rex for a pane's size without taking the block, and not in observe mode" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    const at = hs.at();
    var buf: [256]u8 = undefined;
    const owns = hs.f.ownCalls();
    hs.hub.handle(v, .{ .size_pane = .{ .session = at.session, .block = at.block, .cols = 70, .rows = 40 } });
    const want = try std.fmt.allocPrint(testing.allocator, "size {s} 70x40", .{at.block});
    defer testing.allocator.free(want);
    try testing.expectEqualStrings(want, hs.f.lastFocus(&buf));
    try testing.expectEqual(owns, hs.f.ownCalls());
    // In observe mode it does not reach Rex.
    hs.hub.handle(v, .{ .observe = true });
    hs.hub.handle(v, .{ .size_pane = .{ .session = at.session, .block = at.block, .cols = 50, .rows = 20 } });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    try testing.expectEqualStrings(want, hs.f.lastFocus(&buf));
}

test "hub: a pane socket shows its terminal and takes nothing else" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    const w = try hs.openViewer();
    defer hs.hub.removeViewer(w);
    (try waitFrame(w, isRedraw)).?.deinit(testing.allocator);
    hs.hub.handle(v, .pane);
    // Typing, management and reads are refused on it...
    hs.hub.handle(v, .{ .in = "hi-there\n" });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    hs.hub.handle(v, .{ .new_session = "x" });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    hs.hub.handle(v, .tree);
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    const at = hs.at();
    hs.hub.handle(v, .{ .peek = .{ .session = at.session, .block = at.block } });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    // ...while its terminal's output still reaches it, and a redraw is answered.
    try hs.f.feed(hs.block_id, "hi-there");
    (try waitFrame(v, hasHi)).?.deinit(testing.allocator);
    hs.hub.handle(v, .redraw);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    // A new tree goes to the page's main connection and not to the pane socket.
    hs.hub.handle(w, .{ .new_session = "two" });
    try hs.hub.refreshTree();
    (try waitFrame(w, isTree)).?.deinit(testing.allocator);
    try testing.expect((try waitFrame(v, isTree)) == null);
    // Nothing typed reached Rex: one session made, by the main connection.
    hs.f.mu.lockUncancelable(testing.io);
    defer hs.f.mu.unlock(testing.io);
    try testing.expectEqual(@as(usize, 2), hs.f.sessions.items.len);
}

test "hub: picking a pane or a tab moves Rex's focus, and not in observe mode" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    const at = hs.at();
    var buf: [256]u8 = undefined;
    hs.hub.handle(v, .{ .focus_block = .{ .session = at.session, .block = at.block } });
    const want_block = try std.fmt.allocPrint(testing.allocator, "block {s}", .{at.block});
    defer testing.allocator.free(want_block);
    try testing.expectEqualStrings(want_block, hs.f.lastFocus(&buf));
    const wid = blk: {
        hs.f.mu.lockUncancelable(testing.io);
        defer hs.f.mu.unlock(testing.io);
        break :blk try testing.allocator.dupe(u8, hs.f.sessions.items[0].window_id);
    };
    defer testing.allocator.free(wid);
    hs.hub.handle(v, .{ .focus_window = .{ .session = at.session, .window = wid } });
    const want_window = try std.fmt.allocPrint(testing.allocator, "window {s}", .{wid});
    defer testing.allocator.free(want_window);
    try testing.expectEqualStrings(want_window, hs.f.lastFocus(&buf));
    // A window Rex does not know is refused with Rex's reason, and changes nothing.
    hs.hub.handle(v, .{ .focus_window = .{ .session = at.session, .window = "window:none" } });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    try testing.expectEqualStrings(want_window, hs.f.lastFocus(&buf));
    // Observe mode: refused before Rex is asked.
    hs.hub.handle(v, .{ .observe = true });
    hs.hub.handle(v, .{ .focus_block = .{ .session = at.session, .block = at.block } });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    try testing.expectEqualStrings(want_window, hs.f.lastFocus(&buf));
}

test "hub: a bridge started observe-only cannot be unlocked from a browser" {
    const hs = try Harness.init(.{ .observe_only = true });
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    hs.hub.handle(v, .{ .observe = false });
    hs.hub.handle(v, .{ .in = "hi-there\n" });
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
    try testing.expect((try waitFrame(v, hasHi)) == null);
}

fn isBig(d: []const u8, bin: bool) bool {
    return !bin and std.mem.indexOf(u8, d, "\"cols\":100") != null and std.mem.indexOf(u8, d, "\"t\":\"opened\"") != null;
}

test "hub: fit takes ownership and resizes, and every viewer gets a fresh redraw" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const a = try hs.openViewer();
    defer hs.hub.removeViewer(a);
    const b = try hs.openViewer();
    defer hs.hub.removeViewer(b);
    for ([_]*Viewer{ a, b }) |v| (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    hs.hub.handle(a, .{ .fit = .{ .cols = 100, .rows = 30, .at = hs.at() } });
    for ([_]*Viewer{ a, b }) |v| {
        (try waitFrame(v, isBig)).?.deinit(testing.allocator);
        (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    }
}

test "hub: a viewer that falls behind is dropped to a redraw, never buffered without limit" {
    const cap: usize = 16 * 1024;
    const hs = try Harness.init(.{ .max_live_bytes = cap });
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    // Flood without reading.
    const chunk: [4096]u8 = @splat('x');
    var i: usize = 0;
    while (i < cap / chunk.len + 4) : (i += 1) try hs.f.feed(hs.block_id, &chunk);
    var tries: u32 = 0;
    while (v.overflows == 0 and tries < 400) : (tries += 1) {
        try testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    try testing.expect(v.overflows >= 1);
    v.mu.lockUncancelable(testing.io);
    try testing.expect(v.live_bytes <= cap);
    v.mu.unlock(testing.io);
    // Reading now yields a fresh redraw, and the viewer is current again.
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
}

test "hub: new sessions show up in the tree for everyone" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isTree)).?.deinit(testing.allocator);
    _ = try hs.f.createSession("rweb-test-second");
    hs.f.broadcastEvent("{\"type\":\"session_event\",\"payload\":{\"event\":{\"type\":\"session_created\"}}}");
    var found = false;
    var tries: u32 = 0;
    while (!found and tries < 40) : (tries += 1) {
        const f = (try waitFrame(v, isTree)) orelse break;
        defer f.deinit(testing.allocator);
        found = std.mem.indexOf(u8, f.data, "rweb-test-second") != null;
    }
    try testing.expect(found);
}

test "hub: a Rex restart rebuilds the stream and tells the viewer" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    try hs.f.feed(hs.block_id, "before-restart\r\n");
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);

    try hs.f.restart();
    (try waitFrame(v, isNotice)).?.deinit(testing.allocator);
    const redraw = (try waitFrame(v, isRedraw)).?;
    defer redraw.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, redraw.data, "before-restart") == null); // the screen was reset
    // And it works again.
    hs.hub.handle(v, .{ .in = "hi-there\n" });
    (try waitFrame(v, hasHi)).?.deinit(testing.allocator);
}

test "hub: a stream that needs a new snapshot (1013) is rebuilt" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    hs.f.endStreams(hs.block_id, 1013, "data reconnect required");
    (try waitFrame(v, isNotice)).?.deinit(testing.allocator);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    hs.hub.handle(v, .{ .in = "hi-there\n" });
    (try waitFrame(v, hasHi)).?.deinit(testing.allocator);
}

fn isText(d: []const u8, bin: bool) bool {
    return !bin and std.mem.startsWith(u8, d, "{\"t\":\"text\"");
}

test "hub: the Copy view gets the screen and scrollback as plain text" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    var i: u32 = 0;
    while (i < 120) : (i += 1) {
        var buf: [40]u8 = undefined;
        try hs.f.feed(hs.block_id, try std.fmt.bufPrint(&buf, "copy-line-{d:0>3} \x1b[31mred\x1b[0m\r\n", .{i}));
    }
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    hs.hub.handle(v, .text);
    const f = (try waitFrame(v, isText)).?;
    defer f.deinit(testing.allocator);
    // Whole history, no escape sequences, nothing cut.
    try testing.expect(std.mem.indexOf(u8, f.data, "copy-line-000 red") != null);
    try testing.expect(std.mem.indexOf(u8, f.data, "copy-line-119 red") != null);
    try testing.expect(std.mem.indexOf(u8, f.data, "\\u001b") == null);
    try testing.expect(std.mem.indexOf(u8, f.data, "\"truncated\":false") != null);
}

test "hub: Copy with no terminal open is an error frame" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    hs.hub.handle(v, .text);
    (try waitFrame(v, isError)).?.deinit(testing.allocator);
}

test "hub: opening a terminal that does not exist is an error frame" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    hs.hub.handle(v, .{ .open = .{ .session = "session:nope", .block = "block:nope" } });
    const e = (try waitFrame(v, isError)).?;
    defer e.deinit(testing.allocator);
    // It names the terminal, and Rex's refusal is not something to retry.
    try testing.expect(std.mem.indexOf(u8, e.data, "\"session\":\"session:nope\"") != null);
    try testing.expect(std.mem.indexOf(u8, e.data, "\"block\":\"block:nope\"") != null);
    try testing.expect(std.mem.indexOf(u8, e.data, "\"transient\":false") != null);
}

fn isClosed(d: []const u8, bin: bool) bool {
    return !bin and std.mem.indexOf(u8, d, "\"t\":\"closed\"") != null;
}

fn terminalCount(hs: Harness) u32 {
    hs.hub.mu.lockUncancelable(testing.io);
    defer hs.hub.mu.unlock(testing.io);
    return hs.hub.terminals.count();
}

test "hub: state frames replace their queued copy; closed gets through a full reply queue" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    for (0..50) |_| v.push(.tree, "{\"t\":\"tree\"}");
    for (0..max_text_frames + 50) |_| v.pushText("{\"t\":\"pong\"}");
    v.push(.closed, "{\"t\":\"closed\"}");
    v.mu.lockUncancelable(testing.io);
    var trees: u32 = 0;
    var closed: u32 = 0;
    for (v.frames.items[v.head..]) |f| switch (f.kind) {
        .tree => trees += 1,
        .closed => closed += 1,
        else => {},
    };
    const replies = v.text_frames;
    v.mu.unlock(testing.io);
    try testing.expectEqual(@as(u32, 1), trees);
    try testing.expectEqual(@as(u32, 1), closed);
    try testing.expectEqual(@as(usize, max_text_frames), replies);
}

test "hub: opening again and again without reading keeps one redraw queued" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    for (0..Hub.max_heavy_per_second) |_| hs.hub.handle(v, .{ .open = .{ .session = hs.session_id, .block = hs.block_id } });
    v.mu.lockUncancelable(testing.io);
    var screens: u32 = 0;
    for (v.frames.items[v.head..]) |f| if (f.kind == .redraw or f.kind == .opened) {
        screens += 1;
    };
    v.mu.unlock(testing.io);
    try testing.expectEqual(@as(u32, 2), screens); // one `opened` and its redraw
}

test "hub: a closed block reaches its viewers while they type and leave, without a crash" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    for (0..5) |_| {
        const v = try hs.openViewer();
        (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
        const Typer = struct {
            fn run(h: *Hub, vw: *Viewer) void {
                for (0..200) |_| h.handle(vw, .{ .in = "x" });
            }
        };
        var typing = try testing.io.concurrent(Typer.run, .{ hs.hub, v });
        hs.f.endStreams(hs.block_id, 4000, "block closed");
        typing.await(testing.io);
        hs.hub.removeViewer(v);
    }
}

test "hub: a block that closes is told to its viewer, and the terminal goes" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    hs.f.endStreams(hs.block_id, 4000, "block closed");
    (try waitFrame(v, isClosed)).?.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 0), terminalCount(hs));
    v.mu.lockUncancelable(testing.io);
    const t = v.term;
    v.mu.unlock(testing.io);
    try testing.expect(t == null);
}

test "hub: a slow stream restart does not hold up other viewers" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    hs.f.holdNext("data.connect");
    defer hs.f.releaseHeld();
    hs.f.endStreams(hs.block_id, 1013, "data reconnect required");
    try hs.f.waitHeld(3000); // the supervisor is now opening the new stream
    const t0 = std.Io.Clock.awake.now(testing.io).toMilliseconds();
    const other = try hs.hub.addViewer();
    hs.hub.handle(other, .{ .tree = {} });
    hs.hub.removeViewer(other);
    try testing.expect(std.Io.Clock.awake.now(testing.io).toMilliseconds() - t0 < 500);
    hs.f.releaseHeld();
    (try waitFrame(v, isNotice)).?.deinit(testing.allocator);
}

test "hub: management calls racing the first open of new sessions do not deadlock" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    var ids: [6][]const u8 = undefined;
    var blocks: [6][]const u8 = undefined;
    for (&ids, &blocks) |*s, *b| {
        const made = try hs.f.createSession(null);
        s.* = made.session_id;
        b.* = made.block_id;
    }
    const Manager = struct {
        fn run(h: *Hub, vw: *Viewer, sid: []const u8) void {
            for (0..40) |i| {
                h.handle(vw, .{ .rename_session = .{ .session = sid, .label = if (i % 2 == 0) "rweb-test-a" else "rweb-test-b" } });
                vw.mu.lockUncancelable(testing.io);
                vw.heavy_window_start = 0; // not what this test is about
                vw.mu.unlock(testing.io);
            }
        }
    };
    const m = try hs.hub.addViewer();
    defer hs.hub.removeViewer(m);
    var managing = try testing.io.concurrent(Manager.run, .{ hs.hub, m, hs.session_id });
    const o = try hs.hub.addViewer();
    defer hs.hub.removeViewer(o);
    for (ids, blocks) |sid, bid| hs.hub.handle(o, .{ .open = .{ .session = sid, .block = bid } });
    managing.await(testing.io);
}

test "hub: an upload token is good only while its viewer stays in that view of that terminal" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    const gen = v.viewGen();
    try testing.expect(hs.hub.mayUpload(v.id, hs.session_id, hs.block_id, gen));
    try testing.expect(!hs.hub.mayUpload(v.id, hs.session_id, "block:other", gen));
    try testing.expect(!hs.hub.mayUpload(v.id + 100, hs.session_id, hs.block_id, gen));
    hs.hub.handle(v, .{ .observe = true });
    try testing.expect(!hs.hub.mayUpload(v.id, hs.session_id, hs.block_id, gen));
    hs.hub.handle(v, .{ .observe = false });
    hs.hub.handle(v, .{ .close_view = {} });
    try testing.expect(!hs.hub.mayUpload(v.id, hs.session_id, hs.block_id, gen));
    // Switching away and back to the same terminal is a new view: the earlier upload is still refused.
    hs.hub.handle(v, .{ .open = .{ .session = hs.session_id, .block = hs.block_id } });
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    try testing.expect(!hs.hub.mayUpload(v.id, hs.session_id, hs.block_id, gen));
    try testing.expect(hs.hub.mayUpload(v.id, hs.session_id, hs.block_id, v.viewGen()));
    const id = v.id;
    const gen2 = v.viewGen();
    hs.hub.removeViewer(v);
    try testing.expect(!hs.hub.mayUpload(id, hs.session_id, hs.block_id, gen2));
}

test "hub: an upload's path is pasted in the terminal's input order, and only while its viewer stays in that view" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    const gen = v.viewGen();
    // Between two pieces of typing it arrives between them: it went through the same queue.
    hs.hub.handle(v, .{ .in = "one-" });
    try testing.expect(hs.hub.pasteUpload(v.id, hs.session_id, hs.block_id, gen, "'/up/a.txt' "));
    hs.hub.handle(v, .{ .in = "-two" });
    var seen: std.ArrayList(u8) = .empty;
    defer seen.deinit(testing.allocator);
    var tries: u32 = 0;
    while (std.mem.indexOf(u8, seen.items, "one-'/up/a.txt' -two") == null and tries < 200) : (tries += 1) {
        const f = (try v.next(20)) orelse continue;
        defer f.deinit(testing.allocator);
        if (f.binary) try seen.appendSlice(testing.allocator, f.data);
    }
    try testing.expect(std.mem.indexOf(u8, seen.items, "one-'/up/a.txt' -two") != null);
    // Another terminal, another viewer, read-only, no terminal, away-and-back, gone: refused.
    try testing.expect(!hs.hub.pasteUpload(v.id, hs.session_id, "block:other", gen, "x"));
    try testing.expect(!hs.hub.pasteUpload(v.id + 100, hs.session_id, hs.block_id, gen, "x"));
    hs.hub.handle(v, .{ .observe = true });
    try testing.expect(!hs.hub.pasteUpload(v.id, hs.session_id, hs.block_id, gen, "x"));
    hs.hub.handle(v, .{ .observe = false });
    hs.hub.handle(v, .{ .close_view = {} });
    try testing.expect(!hs.hub.pasteUpload(v.id, hs.session_id, hs.block_id, gen, "x"));
    hs.hub.handle(v, .{ .open = .{ .session = hs.session_id, .block = hs.block_id } });
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    try testing.expect(!hs.hub.pasteUpload(v.id, hs.session_id, hs.block_id, gen, "x"));
    const id = v.id;
    const gen2 = v.viewGen();
    hs.hub.removeViewer(v);
    try testing.expect(!hs.hub.pasteUpload(id, hs.session_id, hs.block_id, gen2, "x"));
}

test "hub: an upload asked for as its terminal closes is refused, and the viewer is not left locked" {
    const hs = try Harness.init(.{ .transfer = .{ .enabled = true, .upload_dir = "/nonexistent" } });
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    // The viewer's terminal, pinned as a message handler pins it; then the view ends, as when the
    // terminal closes between the pin and the check.
    const term = hs.hub.pin(v).?;
    defer hs.hub.unpin(term);
    try testing.expect(v.viewGenOf(term) != null);
    hs.hub.handle(v, .{ .close_view = {} });
    try testing.expect(v.viewGenOf(term) == null);
    // The lock is free again: the viewer can be answered and asked.
    v.pushText("{\"t\":\"pong\"}");
    _ = v.viewGen();
    hs.hub.handle(v, .{ .ul = .{ .name = "a.txt", .size = 1, .at = hs.at() } });
    const f = (try waitFrame(v, isError)) orelse return error.TestUnexpectedResult;
    defer f.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, f.data, "no terminal open") != null);
}

test "hub: live output reuses a viewer's sent buffers, joins in place, and frees what it cannot keep" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    // What a new viewer is sent first (its mode, the tree) is not live output.
    while (try v.next(100)) |f| v.recycle(f);
    // A frame, sent and handed back: the next output goes into the same buffer.
    v.pushLive("first");
    const f1 = (try v.next(100)).?;
    try testing.expect(f1.pooled);
    try testing.expectEqualStrings("first", f1.data);
    const p1 = f1.data.ptr;
    v.recycle(f1);
    try testing.expectEqual(@as(usize, 1), v.live_pool_len);
    v.pushLive("second");
    // Output before the frame is sent joins it in place.
    v.pushLive(" and more");
    const f2 = (try v.next(100)).?;
    try testing.expectEqual(p1, f2.data.ptr);
    try testing.expectEqualStrings("second and more", f2.data);
    try testing.expectEqual(@as(usize, 0), v.live_pool_len);
    // Output larger than a live frame gets its own buffer, which is freed, not pooled.
    const huge = try testing.allocator.alloc(u8, max_live_frame + 1);
    defer testing.allocator.free(huge);
    @memset(huge, 'h');
    v.recycle(f2);
    v.pushLive(huge);
    const f3 = (try v.next(100)).?;
    try testing.expect(!f3.pooled);
    v.recycle(f3);
    try testing.expectEqual(@as(usize, 1), v.live_pool_len);
    // The pool holds at most `live_pool_max`; one more is freed.
    var held: [live_pool_max + 1]Frame = undefined;
    for (&held, 0..) |*h, i| {
        var b: [8]u8 = undefined;
        v.pushLive(try std.fmt.bufPrint(&b, "f{d}", .{i}));
        h.* = (try v.next(100)).?;
    }
    for (held) |h| v.recycle(h);
    try testing.expectEqual(@as(usize, live_pool_max), v.live_pool_len);
    // A closed viewer keeps nothing new; its pool is freed with it (the testing allocator checks).
    v.pushLive("last"); // takes a buffer from the pool
    const f4 = (try v.next(100)).?;
    const kept = v.live_pool_len;
    hs.hub.closeViewer(v);
    v.recycle(f4);
    try testing.expectEqual(kept, v.live_pool_len);
}

test "hub: opening, sizing and terminal actions count against the heavy-request limit" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    for (0..Hub.max_heavy_per_second + 2) |_| hs.hub.handle(v, .{ .fit = .{ .cols = 90, .rows = 30, .at = hs.at() } });
    var refused = false;
    var tries: u32 = 0;
    while (!refused and tries < 200) : (tries += 1) {
        const f = (try v.next(20)) orelse break;
        defer f.deinit(testing.allocator);
        refused = !f.binary and std.mem.indexOf(u8, f.data, "too many requests") != null;
    }
    try testing.expect(refused);
}

fn liveFrames(v: *Viewer) usize {
    v.mu.lockUncancelable(testing.io);
    defer v.mu.unlock(testing.io);
    var n: usize = 0;
    for (v.frames.items[v.head..]) |f| if (f.kind == .live) {
        n += 1;
    };
    return n;
}

fn hasText(comptime needle: []const u8) fn ([]const u8, bool) bool {
    return struct {
        fn f(d: []const u8, bin: bool) bool {
            return bin and std.mem.indexOf(u8, d, needle) != null;
        }
    }.f;
}

test "hub: an open refused by the rate limit also leaves the terminal being viewed" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    // Use up this second's work allowance, then ask to open again.
    for (0..Hub.max_heavy_per_second) |_| hs.hub.handle(v, .{ .redraw = {} });
    hs.hub.handle(v, .{ .open = .{ .session = hs.session_id, .block = hs.block_id } });
    v.mu.lockUncancelable(testing.io);
    const t = v.term;
    v.mu.unlock(testing.io);
    try testing.expect(t == null); // typing now goes nowhere, not into the old terminal
    var named = false;
    var tries: u32 = 0;
    while (!named and tries < 200) : (tries += 1) {
        const f = (try v.next(20)) orelse break;
        defer f.deinit(testing.allocator);
        named = !f.binary and std.mem.indexOf(u8, f.data, "\"for\":\"open\"") != null and std.mem.indexOf(u8, f.data, "\"rate\":true") != null;
    }
    try testing.expect(named);
    hs.hub.handle(v, .{ .in = "x" });
    (try waitFrame(v, isError)).?.deinit(testing.allocator); // "no terminal open"
}

test "hub: reads and work have separate allowances, so a tab switch's info polls do not block opening" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    for (0..Hub.max_reads_per_second) |_| try testing.expect(hs.hub.allowRate(v, .{ .tree = {} }));
    try testing.expect(!hs.hub.allowRate(v, .{ .tree = {} }));
    for (0..Hub.max_heavy_per_second) |_| try testing.expect(hs.hub.allowRate(v, .{ .fit = .{ .cols = 80, .rows = 24, .at = hs.at() } }));
    try testing.expect(!hs.hub.allowRate(v, .{ .fit = .{ .cols = 80, .rows = 24, .at = hs.at() } }));
    try testing.expect(hs.hub.allowRate(v, .{ .ping = {} }));
}

test "hub: work under a mirror's lock has a budget over all viewers" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    var vs: [8]*Viewer = undefined;
    for (&vs) |*v| v.* = try hs.hub.addViewer();
    defer for (vs) |v| hs.hub.removeViewer(v);
    var allowed: u32 = 0;
    for (0..Hub.max_heavy_per_second) |_| for (vs) |v| {
        if (hs.hub.allowRate(v, .{ .redraw = {} })) allowed += 1;
    };
    try testing.expectEqual(Hub.max_hub_work_per_second, allowed);
}

test "hub: output in tiny pieces joins one frame, and each frame costs its overhead" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    for (0..1000) |_| v.pushLive("\x1b");
    try testing.expectEqual(@as(usize, 1), liveFrames(v));
    v.mu.lockUncancelable(testing.io);
    const bytes = v.live_bytes;
    v.mu.unlock(testing.io);
    try testing.expectEqual(@as(usize, 1000 + live_frame_overhead), bytes);
    // A frame that is already sent is not added to: the next piece starts a new frame.
    while (try v.next(10)) |g| {
        const was_live = g.kind == .live;
        g.deinit(testing.allocator);
        if (was_live) break;
    }
    v.pushLive("y");
    try testing.expectEqual(@as(usize, 1), liveFrames(v));
}

test "hub: at most one theme is queued, the newest, whatever redraws and updates interleave" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    v.push(.theme, "{\"t\":\"theme\",\"n\":1}");
    v.mu.lockUncancelable(testing.io);
    // As a redraw's delivery does: drop the screen, then queue its own theme.
    v.dropScreenLocked();
    v.frames.append(testing.allocator, .{ .binary = false, .data = try testing.allocator.dupe(u8, "{\"t\":\"theme\",\"n\":2}"), .kind = .theme }) catch unreachable;
    // And a stray older copy behind it, as before this fix.
    v.frames.append(testing.allocator, .{ .binary = false, .data = try testing.allocator.dupe(u8, "{\"t\":\"theme\",\"n\":0}"), .kind = .theme }) catch unreachable;
    v.mu.unlock(testing.io);
    v.push(.theme, "{\"t\":\"theme\",\"n\":3}");
    v.mu.lockUncancelable(testing.io);
    defer v.mu.unlock(testing.io);
    var themes: u32 = 0;
    var last: []const u8 = "";
    for (v.frames.items[v.head..]) |f| if (f.kind == .theme) {
        themes += 1;
        last = f.data;
    };
    try testing.expectEqual(@as(u32, 1), themes);
    try testing.expectEqualStrings("{\"t\":\"theme\",\"n\":3}", last);
}

test "hub: a viewer that already has the current tree is not sent another copy" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isTree)).?.deinit(testing.allocator);
    hs.hub.handle(v, .{ .tree = {} });
    v.mu.lockUncancelable(testing.io);
    const queued = v.frames.items.len - v.head;
    v.mu.unlock(testing.io);
    try testing.expectEqual(@as(usize, 0), queued);
    // An unchanged refresh skips broadcasting a duplicate tree (L6).
    try hs.hub.refreshTree();
    v.mu.lockUncancelable(testing.io);
    const after_same = v.frames.items.len - v.head;
    v.mu.unlock(testing.io);
    try testing.expectEqual(@as(usize, 0), after_same);
    // Once the tree changes, viewers receive the new tree once.
    _ = try hs.f.createSession("rweb-test-tree-change");
    try hs.hub.refreshTree();
    (try waitFrame(v, isTree)).?.deinit(testing.allocator);
}

test "hub: a second Copy before the first is sent is refused before any work" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    hs.hub.handle(v, .{ .text = {} });
    hs.hub.handle(v, .{ .text = {} });
    v.mu.lockUncancelable(testing.io);
    var copies: u32 = 0;
    var busy = false;
    for (v.frames.items[v.head..]) |f| {
        if (f.kind == .copy) copies += 1;
        if (std.mem.indexOf(u8, f.data, "busy") != null) busy = true;
    }
    v.mu.unlock(testing.io);
    try testing.expectEqual(@as(u32, 1), copies);
    try testing.expect(busy);
}

test "hub: a multi-line paste needs confirming when the program has no bracketed paste; ESC never goes through" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    hs.hub.handle(v, .{ .paste = .{ .text = "one\ntwo", .at = hs.at() } });
    const asked = (try waitFrame(v, isError)).?;
    defer asked.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, asked.data, "confirm_multiline") != null);
    hs.hub.handle(v, .{ .paste = .{ .text = "line-a\x1b[201~line-b\xc2\x9b\nnext", .force = true, .at = hs.at() } });
    (try waitFrame(v, hasText("line-a[201~line-b\nnext"))).?.deinit(testing.allocator);
    // Once the program turns bracketed paste on, no confirmation is needed.
    try hs.f.feed(hs.block_id, "\x1b[?2004h");
    try testing.io.sleep(.fromMilliseconds(50), .awake);
    hs.hub.handle(v, .{ .paste = .{ .text = "three\nfour", .at = hs.at() } });
    (try waitFrame(v, hasText("three\nfour"))).?.deinit(testing.allocator);
}

test "hub: a paste, a resize, a terminal action, an upload or a file request for another terminal than the one open is refused" {
    const hs = try Harness.init(.{ .transfer = .{ .enabled = true, .upload_dir = "/nonexistent" } });
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    const other: protocol.Target = .{ .session = hs.session_id, .block = "block:other" };
    const elsewhere: protocol.Target = .{ .session = "session:other", .block = hs.block_id };
    // Asked of another terminal (the page switched while the clipboard or a question was pending).
    // (Few enough of the counted kinds to stay inside one second's allowance.)
    const msgs = [_]protocol.Msg{
        .{ .paste = .{ .text = "SECRET-CLIPBOARD", .force = true, .at = other } },
        .{ .paste = .{ .text = "SECRET-CLIPBOARD", .force = true, .at = elsewhere } },
        .{ .fit = .{ .cols = 91, .rows = 31, .at = other } },
        .{ .term_action = .{ .action = .reset, .at = elsewhere } },
        .{ .ul = .{ .name = "a.txt", .size = 1, .at = other } },
        .{ .ls = .{ .path = "/", .at = elsewhere } },
        .{ .dl = .{ .path = "/etc/hosts", .at = other } },
    };
    for (msgs) |m| {
        hs.hub.handle(v, m);
        const f = (try waitFrame(v, isError)) orelse return error.TestUnexpectedResult;
        defer f.deinit(testing.allocator);
        try testing.expect(std.mem.indexOf(u8, f.data, "\"code\":\"stale\"") != null);
    }
    // Naming none (a page an earlier rweb served): refused too, with what to do.
    hs.hub.handle(v, .{ .paste = .{ .text = "SECRET-CLIPBOARD" } });
    const reload = (try waitFrame(v, isError)) orelse return error.TestUnexpectedResult;
    defer reload.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, reload.data, "\"code\":\"reload\"") != null);
    // None of it reached the terminal, and no upload token was issued; the terminal that is open
    // takes the same paste when it is named.
    hs.hub.handle(v, .{ .paste = .{ .text = "for-this-one", .at = hs.at() } });
    var seen: std.ArrayList(u8) = .empty;
    defer seen.deinit(testing.allocator);
    var tries: u32 = 0;
    while (std.mem.indexOf(u8, seen.items, "for-this-one") == null and tries < 200) : (tries += 1) {
        const f = (try v.next(20)) orelse continue;
        defer f.deinit(testing.allocator);
        try testing.expect(std.mem.indexOf(u8, f.data, "\"t\":\"xfer\"") == null);
        if (f.binary) try seen.appendSlice(testing.allocator, f.data);
    }
    try testing.expect(std.mem.indexOf(u8, seen.items, "for-this-one") != null);
    try testing.expect(std.mem.indexOf(u8, seen.items, "SECRET-CLIPBOARD") == null);
}

test "hub: a viewer that falls behind is redrawn at most once a second" {
    const hs = try Harness.init(.{ .max_live_bytes = 4096 });
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    const before = std.Io.Clock.awake.now(testing.io).toMilliseconds();
    var big: [5000]u8 = @splat('x');
    v.pushLive(&big);
    v.mu.lockUncancelable(testing.io);
    defer v.mu.unlock(testing.io);
    try testing.expect(v.needs_redraw);
    try testing.expect(v.redraw_after_ms >= before + overflow_redraw_ms);
}

fn isMode(d: []const u8, bin: bool) bool {
    return !bin and std.mem.indexOf(u8, d, "\"t\":\"mode\"") != null;
}

test "hub: the mode frame says token mode only when the bridge signs in with a token" {
    {
        const hs = try Harness.init(.{ .token_mode = true });
        defer hs.deinit();
        const v = try hs.hub.addViewer();
        defer hs.hub.removeViewer(v);
        const m = (try waitFrame(v, isMode)).?;
        defer m.deinit(testing.allocator);
        try testing.expect(std.mem.indexOf(u8, m.data, "\"auth\":\"token\"") != null);
    }
    {
        const hs = try Harness.init(.{});
        defer hs.deinit();
        const v = try hs.hub.addViewer();
        defer hs.hub.removeViewer(v);
        const m = (try waitFrame(v, isMode)).?;
        defer m.deinit(testing.allocator);
        try testing.expect(std.mem.indexOf(u8, m.data, "\"auth\"") == null);
    }
}

test "hub: the mode frame names this rweb's version when it is set, and nothing else when not" {
    {
        const hs = try Harness.init(.{ .version = "0.3.1" });
        defer hs.deinit();
        const v = try hs.hub.addViewer();
        defer hs.hub.removeViewer(v);
        const m = (try waitFrame(v, isMode)).?;
        defer m.deinit(testing.allocator);
        try testing.expect(std.mem.indexOf(u8, m.data, "\"version\":\"0.3.1\"") != null);
    }
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    const m = (try waitFrame(v, isMode)).?;
    defer m.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, m.data, "\"version\"") == null);
}

test "hub: a newer release reaches every page's mode frame, and pages that connect later" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    {
        const m = (try waitFrame(v, isMode)).?;
        defer m.deinit(testing.allocator);
        try testing.expect(std.mem.indexOf(u8, m.data, "\"update\"") == null);
    }
    hs.hub.setUpdate("0.3.0");
    {
        const m = (try waitFrame(v, isMode)).?;
        defer m.deinit(testing.allocator);
        try testing.expect(std.mem.indexOf(u8, m.data, "\"update\":\"0.3.0\"") != null);
    }
    hs.hub.setUpdate("0.3.1"); // a newer one replaces it
    const later = try hs.hub.addViewer();
    defer hs.hub.removeViewer(later);
    const m = (try waitFrame(later, isMode)).?;
    defer m.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, m.data, "\"update\":\"0.3.1\"") != null);
}

// ---- running out of memory (F7) ----

/// An allocator that refuses every allocation while `fail` is set, and is safe to switch while the
/// hub's own tasks allocate (`std.testing.FailingAllocator` counts without atomics, and the hub's
/// supervisor runs beside the test). Frees always go through.
const Flaky = struct {
    inner: Allocator,
    fail: std.atomic.Value(bool) = .init(false),

    fn allocator(f: *Flaky) Allocator {
        return .{ .ptr = f, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const f: *Flaky = @ptrCast(@alignCast(ctx));
        if (f.fail.load(.acquire)) return null;
        return f.inner.rawAlloc(len, a, ra);
    }
    fn resize(ctx: *anyopaque, buf: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const f: *Flaky = @ptrCast(@alignCast(ctx));
        if (new_len > buf.len and f.fail.load(.acquire)) return false;
        return f.inner.rawResize(buf, a, new_len, ra);
    }
    fn remap(ctx: *anyopaque, buf: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const f: *Flaky = @ptrCast(@alignCast(ctx));
        if (new_len > buf.len and f.fail.load(.acquire)) return null;
        return f.inner.rawRemap(buf, a, new_len, ra);
    }
    fn free(ctx: *anyopaque, buf: []u8, a: std.mem.Alignment, ra: usize) void {
        const f: *Flaky = @ptrCast(@alignCast(ctx));
        f.inner.rawFree(buf, a, ra);
    }
};

fn viewedTerminal(v: *Viewer) ?*Terminal {
    v.mu.lockUncancelable(testing.io);
    defer v.mu.unlock(testing.io);
    return v.term;
}

/// The `closed` frame names the terminal it is about.
fn expectClosedFor(v: *Viewer, hs: Harness) !void {
    const f = (try waitFrame(v, isClosed)) orelse return error.NoClosedFrame;
    defer f.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, f.data, hs.session_id) != null);
    try testing.expect(std.mem.indexOf(u8, f.data, hs.block_id) != null);
}

test "hub: every message type has a rate class; only typing, pastes and housekeeping are free" {
    const free = [_]Hub.MsgTag{ .close_view, .in, .key, .paste, .observe, .pane, .ping, .dbg };
    for (std.meta.tags(Hub.MsgTag)) |tag| {
        const is_free = std.mem.indexOfScalar(Hub.MsgTag, &free, tag) != null;
        try testing.expectEqual(is_free, Hub.classOf(tag) == .free);
        if (Hub.underMirrorLock(tag)) try testing.expect(Hub.classOf(tag) == .work);
    }
}

test "hub: a block that closes while no memory can be had is still told to its viewer, and freed" {
    var flaky: Flaky = .{ .inner = testing.allocator };
    const hs = try Harness.initAlloc(flaky.allocator(), .{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    const t = viewedTerminal(v).?;
    flaky.fail.store(true, .release);
    // What the stream's end does; the supervisor may get to it first, either way with no memory.
    t.ended.store(1 + @as(u8, @backingInt(rex.data.End.block_closed)), .release);
    _ = hs.hub.restartEnded();
    flaky.fail.store(false, .release);
    try expectClosedFor(v, hs);
    try testing.expect(viewedTerminal(v) == null);
    try testing.expectEqual(@as(u32, 0), terminalCount(hs));
    // The terminal itself was destroyed: the leak check at the end of the test says so.
}

test "hub: a terminal gone from the tree is closed and told without memory" {
    var flaky: Flaky = .{ .inner = testing.allocator };
    const hs = try Harness.initAlloc(flaky.allocator(), .{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    const dead = blk: {
        hs.hub.mu.lockUncancelable(testing.io);
        defer hs.hub.mu.unlock(testing.io);
        // As if the last tree had neither the block nor its session.
        hs.hub.known.?.keys.clearRetainingCapacity();
        flaky.fail.store(true, .release);
        defer flaky.fail.store(false, .release);
        break :blk hs.hub.closeGoneLocked();
    };
    try testing.expect(dead != null);
    hs.hub.destroyList(dead);
    try expectClosedFor(v, hs);
    try testing.expectEqual(@as(u32, 0), terminalCount(hs));
}

test "hub: a viewer that cannot be pointed at a terminal is left as it was" {
    var flaky: Flaky = .{ .inner = testing.allocator };
    const hs = try Harness.initAlloc(flaky.allocator(), .{});
    defer hs.deinit();
    const a = try hs.openViewer();
    defer hs.hub.removeViewer(a);
    (try waitFrame(a, isRedraw)).?.deinit(testing.allocator);
    const b = try hs.hub.addViewer();
    defer hs.hub.removeViewer(b);
    const t = viewedTerminal(a).?;
    {
        hs.hub.mu.lockUncancelable(testing.io);
        defer hs.hub.mu.unlock(testing.io);
        const refs = t.refs;
        flaky.fail.store(true, .release);
        defer flaky.fail.store(false, .release);
        try testing.expectError(error.OutOfMemory, hs.hub.claimLocked(b, t));
        try testing.expectEqual(refs, t.refs);
    }
    try testing.expect(viewedTerminal(b) == null);
    // A viewer that cannot be sent its mode frame first is not added at all.
    flaky.fail.store(true, .release);
    const added = hs.hub.addViewer();
    flaky.fail.store(false, .release);
    try testing.expectError(error.OutOfMemory, added);
    hs.hub.mu.lockUncancelable(testing.io);
    const viewers = hs.hub.viewers.items.len;
    hs.hub.mu.unlock(testing.io);
    try testing.expectEqual(@as(usize, 2), viewers);
}

test "hub: re-attaching after a Rex restart with no memory forgets the sessions, and the terminal comes back" {
    var flaky: Flaky = .{ .inner = testing.allocator };
    const hs = try Harness.initAlloc(flaky.allocator(), .{});
    defer hs.deinit();
    const v = try hs.openViewer();
    defer hs.hub.removeViewer(v);
    (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    flaky.fail.store(true, .release);
    hs.hub.reattachAfterRestart();
    flaky.fail.store(false, .release);
    // The stream is rebuilt, its session attached again on the way (restarts back off: wait a while).
    var told = false;
    var tries: u32 = 0;
    while (!told and tries < 200) : (tries += 1) {
        const f = (try v.next(50)) orelse continue;
        defer f.deinit(testing.allocator);
        told = isNotice(f.data, f.binary);
    }
    try testing.expect(told);
    hs.hub.mu.lockUncancelable(testing.io);
    const attached = hs.hub.attached.contains(hs.session_id);
    hs.hub.mu.unlock(testing.io);
    try testing.expect(attached);
}

/// Fails every allocation from the `fail_from`th on (counted from 0), like `std.testing.FailingAllocator`,
/// but safe to share with the hub's own tasks (atomic counters). Frees and shrinking always go through.
const FailFrom = struct {
    inner: Allocator,
    fail_from: usize,
    count: std.atomic.Value(usize) = .init(0),
    induced: std.atomic.Value(bool) = .init(false),

    fn allocator(f: *FailFrom) Allocator {
        return .{ .ptr = f, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn refuse(f: *FailFrom) bool {
        if (f.count.fetchAdd(1, .monotonic) < f.fail_from) return false;
        f.induced.store(true, .monotonic);
        return true;
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const f: *FailFrom = @ptrCast(@alignCast(ctx));
        if (f.refuse()) return null;
        return f.inner.rawAlloc(len, a, ra);
    }
    fn resize(ctx: *anyopaque, buf: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const f: *FailFrom = @ptrCast(@alignCast(ctx));
        if (new_len > buf.len and f.refuse()) return false;
        return f.inner.rawResize(buf, a, new_len, ra);
    }
    fn remap(ctx: *anyopaque, buf: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const f: *FailFrom = @ptrCast(@alignCast(ctx));
        if (new_len > buf.len and f.refuse()) return null;
        return f.inner.rawRemap(buf, a, new_len, ra);
    }
    fn free(ctx: *anyopaque, buf: []u8, a: std.mem.Alignment, ra: usize) void {
        const f: *FailFrom = @ptrCast(@alignCast(ctx));
        f.inner.rawFree(buf, a, ra);
    }
};

/// One of every browser message, as `handle` gets it (targets filled in by `oneOfEach`).
fn oneOfEach(sid: []const u8, bid: []const u8) [@typeInfo(protocol.Msg).@"union".field_names.len]protocol.Msg {
    const at: protocol.Target = .{ .session = sid, .block = bid };
    return .{
        .tree,
        .{ .open = .{ .session = sid, .block = bid } },
        .{ .in = "echo typed\r" },
        .{ .key = "{\"key\":\"enter\",\"action\":\"press\"}" },
        .{ .paste = .{ .text = "pasted", .at = at } },
        .{ .fit = .{ .cols = 90, .rows = 30, .at = at } },
        .redraw,
        .more_history,
        .text,
        .info,
        .{ .ls = .{ .path = "", .at = at } },
        .{ .dl = .{ .path = "/nonexistent/file", .at = at } },
        .{ .ul = .{ .name = "a.txt", .size = 3, .at = at } },
        .clip,
        .{ .term_action = .{ .action = .clear, .at = at } },
        .{ .observe = true },
        .{ .new_session = "rweb-test-oom" },
        .{ .new_terminal = sid },
        .{ .rename_session = .{ .session = sid, .label = "renamed" } },
        .{ .rename_block = .{ .session = sid, .block = bid, .label = "renamed" } },
        .{ .close_block = .{ .session = "session:none", .block = "block:none" } },
        .{ .destroy_session = "session:none" },
        .{ .peek = .{ .session = sid, .block = bid } },
        .{ .focus_block = .{ .session = sid, .block = bid } },
        .{ .focus_window = .{ .session = sid, .window = "window:none" } },
        .{ .split = .{ .session = sid, .block = bid } },
        .{ .resize_split = .{ .session = sid, .before = bid, .after = "block:none", .vertical = false, .ratio = 0.6 } },
        .{ .size_pane = .{ .session = sid, .block = bid, .cols = 70, .rows = 20 } },
        .{ .move_pane = .{ .session = sid, .block = bid, .anchor = "block:none", .side = .right } },
        .{ .swap_panes = .{ .session = sid, .block = bid, .other = "block:none" } },
        .{ .move_tab = .{ .session = sid, .window = "window:none", .before = null } },
        .{ .float = .{ .session = sid, .block = bid, .bounds = null } },
        .{ .layer = .{ .session = sid, .block = bid, .action = .raise } },
        .{ .place_layer = .{ .session = sid, .block = bid, .bounds = .{ 0.1, 0.1, 0.5, 0.5 } } },
        .{ .float_new = .{ .session = sid, .window = null, .bounds = null } },
        .ping,
        .dbg,
        .close_view,
        // Last: after it the viewer takes only what a pane socket may send.
        .pane,
    };
}

comptime {
    // Every message type is in `oneOfEach`: a new one does not compile until it is added.
    var seen: std.EnumSet(std.meta.Tag(protocol.Msg)) = .init(.{});
    for (oneOfEach("s", "b")) |m| seen.insert(std.meta.activeTag(m));
    if (seen.count() != @typeInfo(protocol.Msg).@"union".field_names.len) @compileError("hub: oneOfEach needs every message type");
}

/// A hub on `a`, a viewer, one of every message (observe turned off again before the ones that
/// write), then everything closed. Anything may fail for want of memory; nothing may leak or crash.
fn hubRound(a: Allocator, f: *fake.Fake, ctl: *Control, sid: []const u8, bid: []const u8) void {
    const h = Hub.open(a, testing.io, ctl, .{ .transfer = .{ .enabled = true, .upload_dir = "/nonexistent" } }) catch return;
    defer h.close();
    _ = f;
    const v = h.addViewer() catch return;
    defer h.removeViewer(v);
    for (oneOfEach(sid, bid)) |m| {
        h.handle(v, m);
        if (m == .observe) h.handle(v, .{ .observe = false });
    }
    // What was queued for the viewer is freed with it (`removeViewer`); take a few to exercise that too.
    var n: u32 = 0;
    while (n < 8) : (n += 1) {
        const fr = (v.next(20) catch break) orelse break;
        v.recycle(fr);
    }
}

test "hub: a hub and every message type, with allocations failing from each point on, leak nothing" {
    const fk = try fake.Fake.start(testing.allocator, testing.io);
    defer fk.deinit();
    const made = try fk.createSession("rweb-test-oom");
    const ctl = try Control.open(testing.allocator, testing.io, .{ .socket_path = fk.path });
    defer ctl.close();
    // How many allocations a whole round makes, then a round failing from each of them on (every
    // `stride`th, to keep the test's time bounded; the hub's tasks make the count vary a little).
    var full: FailFrom = .{ .inner = testing.allocator, .fail_from = std.math.maxInt(usize) };
    hubRound(full.allocator(), fk, ctl, made.session_id, made.block_id);
    const total = full.count.load(.monotonic);
    try testing.expect(total > 50);
    const stride = @max(1, total / 150);
    var rounds: usize = 0;
    var i: usize = 0;
    while (i < total) : (i += stride) {
        var fa: FailFrom = .{ .inner = testing.allocator, .fail_from = i };
        hubRound(fa.allocator(), fk, ctl, made.session_id, made.block_id);
        rounds += 1;
    }
    std.debug.print("hub out-of-memory rounds: {d} (a whole round makes {d} allocations)\n", .{ rounds, total });
}

fn usSince(t0: i96) i64 {
    return @intCast(@divTrunc(std.Io.Clock.awake.now(testing.io).nanoseconds - t0, 1000));
}

/// A listing Rex never answers, on viewer `a`; then how long viewer `b`'s fit takes meanwhile (µs).
fn fitBehindSlowListing(hs: Harness, a: *Viewer, b: *Viewer) !i64 {
    hs.f.mu.lockUncancelable(testing.io);
    const before_calls = hs.f.method_calls;
    hs.f.silent_method = "com.superlogical.terminal.list_dir";
    hs.f.mu.unlock(testing.io);
    defer {
        hs.f.mu.lockUncancelable(testing.io);
        hs.f.silent_method = null;
        hs.f.mu.unlock(testing.io);
    }
    const Lister = struct {
        fn run(h: *Hub, v: *Viewer, at: protocol.Target) void {
            h.handle(v, .{ .ls = .{ .path = "", .at = at } });
        }
    };
    var listing = try testing.io.concurrent(Lister.run, .{ hs.hub, a, hs.at() });
    defer listing.await(testing.io);
    try hs.f.waitUntil(before_calls, struct {
        fn ok(f: *const fake.Fake, prev: u32) bool {
            return f.method_calls > prev and std.mem.eql(u8, f.lastMethodLocked(), "com.superlogical.terminal.list_dir");
        }
    }.ok, 3000); // the listing is waiting on Rex
    const t0 = std.Io.Clock.awake.now(testing.io).nanoseconds;
    hs.hub.handle(b, .{ .fit = .{ .cols = 90, .rows = 30, .at = hs.at() } });
    return usSince(t0);
}

test "hub: measure: opening, a block closing, and a fit behind a slow listing (only with RWEB_MEASURE)" {
    if (!testing.environ.containsUnemptyConstant("RWEB_MEASURE")) return error.SkipZigTest;
    const hs = try Harness.init(.{ .transfer = .{ .enabled = true } });
    defer hs.deinit();
    const rounds = 20;
    var open_us: [rounds]i64 = undefined;
    var closed_us: [rounds]i64 = undefined;
    for (0..rounds) |i| {
        const t0 = std.Io.Clock.awake.now(testing.io).nanoseconds;
        const v = try hs.openViewer();
        defer hs.hub.removeViewer(v);
        (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
        open_us[i] = usSince(t0);
        const t1 = std.Io.Clock.awake.now(testing.io).nanoseconds;
        hs.f.endStreams(hs.block_id, 4000, "block closed");
        (try waitFrame(v, isClosed)).?.deinit(testing.allocator);
        closed_us[i] = usSince(t1);
    }
    std.mem.sort(i64, &open_us, {}, std.sort.asc(i64));
    std.mem.sort(i64, &closed_us, {}, std.sort.asc(i64));
    std.debug.print("measure hub: open a terminal: median {d} us, max {d} us\n", .{ open_us[rounds / 2], open_us[rounds - 1] });
    std.debug.print("measure hub: block closed to the viewer's closed frame: median {d} us, max {d} us\n", .{ closed_us[rounds / 2], closed_us[rounds - 1] });

    const a = try hs.openViewer();
    defer hs.hub.removeViewer(a);
    const b = try hs.openViewer();
    defer hs.hub.removeViewer(b);
    for ([_]*Viewer{ a, b }) |v| (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    std.debug.print("measure hub: a fit while another viewer's listing waits on Rex: {d} us\n", .{try fitBehindSlowListing(hs, a, b)});
}

test "hub: an idle hub's supervisor sleeps instead of polling" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    try testing.io.sleep(.fromMilliseconds(300), .awake); // the start-up's tree read and its gap
    const r0 = hs.hub.supervisor_rounds.load(.monotonic);
    try testing.io.sleep(.fromMilliseconds(1_000), .awake);
    // It woke every 200 ms before, whatever happened.
    try testing.expect(hs.hub.supervisor_rounds.load(.monotonic) - r0 <= 1);
}

test "hub: a closed block reaches its viewer at once, not at the supervisor's next look" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    var total_us: i64 = 0;
    for (0..5) |_| {
        const v = try hs.openViewer();
        defer hs.hub.removeViewer(v);
        (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
        const t0 = std.Io.Clock.awake.now(testing.io).nanoseconds;
        hs.f.endStreams(hs.block_id, 4000, "block closed");
        (try waitFrame(v, isClosed)).?.deinit(testing.allocator);
        total_us += usSince(t0);
    }
    // About 200 ms each before (the supervisor's poll); a few ms now. Generous for a busy machine.
    try testing.expect(total_us < 250_000);
}

test "hub: a fit does not wait for another viewer's call to Rex" {
    const hs = try Harness.init(.{ .transfer = .{ .enabled = true } });
    defer hs.deinit();
    hs.hub.quick_timeout_ms = 1_500;
    const a = try hs.openViewer();
    defer hs.hub.removeViewer(a);
    const b = try hs.openViewer();
    defer hs.hub.removeViewer(b);
    for ([_]*Viewer{ a, b }) |v| (try waitFrame(v, isRedraw)).?.deinit(testing.allocator);
    // One lock around every Rex call made it wait out the listing's timeout.
    try testing.expect(try fitBehindSlowListing(hs, a, b) < 1_000_000);
    // The listing still ends, refused as not answered.
    (try waitFrame(a, isError)).?.deinit(testing.allocator);
}

test "hub: the tree lists terminals only, not Rex's other block types" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const extra = "block:00000000-0000-0000-0000-0000000e7a2a";
    for ([_]?[]const u8{ "com.superlogical.fs.fs", "com.superlogical.onboarding.onboarding", null }) |flavor| {
        hs.f.mu.lockUncancelable(testing.io);
        hs.f.extra_block = .{ .flavor = flavor };
        hs.f.mu.unlock(testing.io);
        try hs.hub.refreshTree();
        const tree = hs.hub.treeJson().?;
        defer testing.allocator.free(tree);
        try testing.expect(std.mem.indexOf(u8, tree, hs.block_id) != null);
        // A block with no flavor is taken for a terminal (an older server may leave it out).
        try testing.expectEqual(flavor == null, std.mem.indexOf(u8, tree, extra) != null);
    }
}

test "hub: the tree carries each window's panes in Rex's order, and leaves the windows out when Rex will not say" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    // The fake's own view: one window, one pane.
    {
        try hs.hub.refreshTree();
        const tree = hs.hub.treeJson().?;
        defer testing.allocator.free(tree);
        try testing.expect(std.mem.indexOf(u8, tree, "\"windows\":[{\"id\":\"") != null);
        try testing.expect(std.mem.indexOf(u8, tree, "\"active\":true") != null);
        try testing.expect(std.mem.indexOf(u8, tree, "\"r\":[0,0,1,1]") != null);
    }
    // A split view: panes A, C, B in that order, B not a terminal, the minimized pane last.
    {
        hs.f.mu.lockUncancelable(testing.io);
        hs.f.view_payload = rex.view.sample;
        hs.f.mu.unlock(testing.io);
        try hs.hub.refreshTree();
        const tree = hs.hub.treeJson().?;
        defer testing.allocator.free(tree);
        const a = std.mem.indexOf(u8, tree, "\"b\":\"block:A\"").?;
        const c = std.mem.indexOf(u8, tree, "\"b\":\"block:C\"").?;
        const b = std.mem.indexOf(u8, tree, "\"b\":\"block:B\"").?;
        try testing.expect(a < c and c < b);
        try testing.expect(std.mem.indexOf(u8, tree, "\"r\":[0,0.5,0.5,0.5]") != null);
        try testing.expect(std.mem.indexOf(u8, tree, "\"focused\":\"block:C\"") != null);
        try testing.expect(std.mem.indexOf(u8, tree, "\"b\":\"block:M\",\"r\":[0.1,0.1,0.5,0.5],\"y\":1,\"f\":true,\"m\":true") != null);
        try testing.expect(std.mem.indexOf(u8, tree, "\"layers\":[{\"i\":1,\"b\":[0.1,0.1,0.5,0.5],\"m\":true},{\"i\":2,\"b\":[0.2,0.2,0.3,0.3],\"m\":false}]") != null);
    }
    // A view Rex sends in a shape rweb does not accept: the session is still listed, without windows.
    {
        hs.f.mu.lockUncancelable(testing.io);
        hs.f.view_payload = "{\"revision\":1,\"windows\":[{\"window_id\":\"w\"}]}";
        hs.f.mu.unlock(testing.io);
        try hs.hub.refreshTree();
        const tree = hs.hub.treeJson().?;
        defer testing.allocator.free(tree);
        try testing.expect(std.mem.indexOf(u8, tree, hs.block_id) != null);
        try testing.expect(std.mem.indexOf(u8, tree, "\"windows\":null") != null);
    }
}

fn isAlert(data: []const u8, binary: bool) bool {
    return !binary and std.mem.indexOf(u8, data, "\"t\":\"alert\"") != null;
}

test "hub: terminal block_events forward alert frames, rate-limit bursts, filter unknown blocks, and clear" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);

    // 0. Alerts for unknown blocks are dropped once the tree is known.
    const unknown = try testing.allocator.print(
        "{{\"type\":\"session_event\",\"payload\":{{\"session_id\":\"{s}\",\"event\":{{\"type\":\"block_event\",\"payload\":{{\"block_id\":\"block:00000000-0000-0000-0000-000000000999\",\"creator_name\":\"com.superlogical.terminal\",\"name\":\"bell\",\"payload\":{{}}}}}}}}}}",
        .{hs.session_id},
    );
    defer testing.allocator.free(unknown);
    hs.f.broadcastEvent(unknown);

    // 1. Bell from a background terminal reaches the viewer even when no terminal is open.
    const bell = try testing.allocator.print(
        "{{\"type\":\"session_event\",\"payload\":{{\"session_id\":\"{s}\",\"event\":{{\"type\":\"block_event\",\"payload\":{{\"block_id\":\"{s}\",\"creator_name\":\"com.superlogical.terminal\",\"name\":\"bell\",\"payload\":{{}}}}}}}}}}",
        .{ hs.session_id, hs.block_id },
    );
    defer testing.allocator.free(bell);
    hs.f.broadcastEvent(bell);
    // Second identical bell right away is suppressed by the cooldown.
    hs.f.broadcastEvent(bell);
    const f1 = (try waitFrame(v, isAlert)).?;
    defer f1.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, f1.data, "\"kind\":\"bell\"") != null);
    try testing.expect(std.mem.indexOf(u8, f1.data, hs.block_id) != null);

    // 2. OSC 7501 blocked with kind=permission reaches the viewer immediately (one escalation).
    const blocked = try testing.allocator.print(
        "{{\"type\":\"session_event\",\"payload\":{{\"session_id\":\"{s}\",\"event\":{{\"type\":\"block_event\",\"payload\":{{\"block_id\":\"{s}\",\"creator_name\":\"com.superlogical.terminal\",\"name\":\"program_status_changed\",\"payload\":{{\"id\":\"\",\"reason\":\"report\",\"record\":{{\"state\":\"blocked\",\"kind\":\"permission\",\"app\":\"agent\",\"msg\":\"Approve command?\",\"updated_at\":\"2026-12-03T00:00:00Z\"}}}}}}}}}}}}",
        .{ hs.session_id, hs.block_id },
    );
    defer testing.allocator.free(blocked);
    hs.f.broadcastEvent(blocked);
    const f2 = (try waitFrame(v, isAlert)).?;
    defer f2.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, f2.data, "\"kind\":\"blocked\"") != null);
    try testing.expect(std.mem.indexOf(u8, f2.data, "\"detail\":\"permission\"") != null);
    try testing.expect(std.mem.indexOf(u8, f2.data, "Approve command?") != null);

    // 3. A follow-up desktop_notification with different text inside cooldown is suppressed (M5),
    // while program_status_removed clears the active alert right away.
    const notif = try testing.allocator.print(
        "{{\"type\":\"session_event\",\"payload\":{{\"session_id\":\"{s}\",\"event\":{{\"type\":\"block_event\",\"payload\":{{\"block_id\":\"{s}\",\"creator_name\":\"com.superlogical.terminal\",\"name\":\"desktop_notification\",\"payload\":{{\"title\":\"Build\",\"body\":\"Spammy toast\"}}}}}}}}}}",
        .{ hs.session_id, hs.block_id },
    );
    defer testing.allocator.free(notif);
    hs.f.broadcastEvent(notif);

    const removed = try testing.allocator.print(
        "{{\"type\":\"session_event\",\"payload\":{{\"session_id\":\"{s}\",\"event\":{{\"type\":\"block_event\",\"payload\":{{\"block_id\":\"{s}\",\"creator_name\":\"com.superlogical.terminal\",\"name\":\"program_status_removed\",\"payload\":{{\"ids\":[\"\"],\"reason\":\"prompt\"}}}}}}}}}}",
        .{ hs.session_id, hs.block_id },
    );
    defer testing.allocator.free(removed);
    hs.f.broadcastEvent(removed);
    const f3 = (try waitFrame(v, isAlert)).?;
    defer f3.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, f3.data, "\"kind\":\"clear\"") != null);
}

test "hub: viewer alert queue coalesces per terminal, bounds separately from replies, and preserves clear" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    // Coalescing: repeated alerts for the same terminal hash stay as one slot.
    v.pushAlert(42, false, "{\"t\":\"alert\",\"session\":\"s\",\"block\":\"b\",\"kind\":\"bell\"}");
    v.pushAlert(42, false, "{\"t\":\"alert\",\"session\":\"s\",\"block\":\"b\",\"kind\":\"blocked\"}");
    v.mu.lockUncancelable(testing.io);
    const coalesced = v.alert_frames;
    v.mu.unlock(testing.io);
    try testing.expectEqual(@as(usize, 1), coalesced);

    // Fill to max_alert_frames with distinct terminals, then verify `.clear` still gets queued.
    for (1..max_alert_frames + 10) |i| {
        v.pushAlert(@intCast(100 + i), false, "{\"t\":\"alert\",\"session\":\"s\",\"block\":\"x\",\"kind\":\"bell\"}");
    }
    v.pushAlert(999, true, "{\"t\":\"alert\",\"session\":\"s\",\"block\":\"z\",\"kind\":\"clear\"}");
    v.pushText("{\"t\":\"pong\"}");
    v.mu.lockUncancelable(testing.io);
    const af = v.alert_frames;
    const tf = v.text_frames;
    var has_clear = false;
    for (v.frames.items[v.head..]) |f| if (f.kind == .alert and f.alert_clear) {
        has_clear = true;
    };
    v.mu.unlock(testing.io);
    try testing.expectEqual(@as(usize, max_alert_frames), af);
    try testing.expectEqual(@as(usize, 1), tf);
    try testing.expect(has_clear);
}

test "measure: event dispatch allocations before vs after B1 (only with RWEB_MEASURE)" {
    if (!(try testing.environ.containsUnempty(testing.allocator, "RWEB_MEASURE"))) return error.SkipZigTest;
    var counting: rex.counting.Counting = .{ .child = std.heap.smp_allocator };
    const gpa = counting.allocator();
    const tree_ev = "{\"type\":\"event\",\"seq\":1,\"payload\":{\"type\":\"session_event\",\"payload\":{\"session_id\":\"s1\",\"event\":{\"type\":\"session_view_changed\",\"payload\":{\"revision\":5}}}}}";
    const alert_ev = "{\"type\":\"event\",\"seq\":2,\"payload\":{\"type\":\"session_event\",\"payload\":{\"session_id\":\"s1\",\"event\":{\"type\":\"block_event\",\"payload\":{\"block_id\":\"b1\",\"creator_name\":\"com.superlogical.terminal\",\"name\":\"program_status_changed\",\"payload\":{\"id\":\"\",\"reason\":\"report\",\"record\":{\"state\":\"blocked\",\"kind\":\"permission\",\"effective_app\":\"claude\",\"title\":\"Run\",\"msg\":\"Allow?\"}}}}}}}";
    const n: u64 = 500;

    // After B1: parse once, classify in place, and (for alerts) read fromValue directly.
    const b_tree_after = counting.snap();
    for (0..n) |_| {
        var p = try std.json.parseFromSlice(std.json.Value, gpa, tree_ev, .{});
        defer p.deinit();
        const c = rex.event.classify(p.value);
        std.mem.doNotOptimizeAway(c);
    }
    const a_tree_after = counting.snap();

    const b_alert_after = counting.snap();
    for (0..n) |_| {
        var p = try std.json.parseFromSlice(std.json.Value, gpa, alert_ev, .{});
        defer p.deinit();
        const c = rex.event.classify(p.value);
        if (c == .server and std.mem.eql(u8, c.server.name, "block_event")) {
            var al = (try alert.fromValue(gpa, p.value)).?;
            al.deinit();
        }
    }
    const a_alert_after = counting.snap();

    // Old path simulation: parse + dupe + parse name + alert.parse.
    const b_tree_before = counting.snap();
    for (0..n) |_| {
        var p1 = try std.json.parseFromSlice(std.json.Value, gpa, tree_ev, .{});
        p1.deinit();
        const dup = try gpa.dupe(u8, tree_ev);
        defer gpa.free(dup);
        var p2 = try std.json.parseFromSlice(std.json.Value, gpa, dup, .{});
        defer p2.deinit();
        std.mem.doNotOptimizeAway(rex.event.nameOf(p2.value));
    }
    const a_tree_before = counting.snap();

    const b_alert_before = counting.snap();
    for (0..n) |_| {
        var p1 = try std.json.parseFromSlice(std.json.Value, gpa, alert_ev, .{});
        p1.deinit();
        const dup = try gpa.dupe(u8, alert_ev);
        defer gpa.free(dup);
        var p2 = try std.json.parseFromSlice(std.json.Value, gpa, dup, .{});
        p2.deinit();
        var al = (try alert.parse(gpa, dup)).?;
        al.deinit();
    }
    const a_alert_before = counting.snap();

    std.debug.print(
        "\nmeasure B1 tree event:  before {d} allocs / {d} B -> after {d} allocs / {d} B\n" ++
            "measure B1 alert event: before {d} allocs / {d} B -> after {d} allocs / {d} B\n",
        .{
            (a_tree_before[0] - b_tree_before[0]) / n,
            (a_tree_before[1] - b_tree_before[1]) / n,
            (a_tree_after[0] - b_tree_after[0]) / n,
            (a_tree_after[1] - b_tree_after[1]) / n,
            (a_alert_before[0] - b_alert_before[0]) / n,
            (a_alert_before[1] - b_alert_before[1]) / n,
            (a_alert_after[0] - b_alert_after[0]) / n,
            (a_alert_after[1] - b_alert_after[1]) / n,
        },
    );
}

test "hub: C2/C3 pane and floating layer commands reach Rex, resolve layers, and respect observe, pane socket, and view bounds" {
    const hs = try Harness.init(.{});
    defer hs.deinit();
    hs.f.mu.lockUncancelable(testing.io);
    hs.f.view_payload = rex.view.sample;
    hs.f.mu.unlock(testing.io);

    const v = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v);
    var buf: [256]u8 = undefined;

    // 1. Valid commands reach Rex with view-resolved layer ids.
    hs.hub.handle(v, .{ .move_pane = .{ .session = hs.session_id, .block = "block:A", .anchor = "block:C", .side = .bottom } });
    try testing.expectEqualStrings("move block:A block:C vertical after", hs.f.lastFocus(&buf));

    hs.hub.handle(v, .{ .swap_panes = .{ .session = hs.session_id, .block = "block:A", .other = "block:B" } });
    try testing.expectEqualStrings("swap block:A block:B", hs.f.lastFocus(&buf));

    hs.hub.handle(v, .{ .move_tab = .{ .session = hs.session_id, .window = "window:2", .before = "window:1" } });
    try testing.expectEqualStrings("move_window window:2 window:1", hs.f.lastFocus(&buf));

    hs.hub.handle(v, .{ .float = .{ .session = hs.session_id, .block = "block:A", .bounds = null } });
    try testing.expectEqualStrings("float block:A", hs.f.lastFocus(&buf));

    hs.hub.handle(v, .{ .layer = .{ .session = hs.session_id, .block = "block:P", .action = .raise } });
    try testing.expectEqualStrings("raise layer:5", hs.f.lastFocus(&buf));

    hs.hub.handle(v, .{ .layer = .{ .session = hs.session_id, .block = "block:P", .action = .minimize } });
    try testing.expectEqualStrings("state layer:5 minimized", hs.f.lastFocus(&buf));

    hs.hub.handle(v, .{ .layer = .{ .session = hs.session_id, .block = "block:M", .action = .restore } });
    try testing.expectEqualStrings("state layer:4 normal", hs.f.lastFocus(&buf));

    hs.hub.handle(v, .{ .place_layer = .{ .session = hs.session_id, .block = "block:P", .bounds = .{ 0.1, 0.2, 0.5, 0.5 } } });
    try testing.expectEqualStrings("place layer:5", hs.f.lastFocus(&buf));

    const v1b = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v1b);
    hs.hub.handle(v1b, .{ .float_new = .{ .session = hs.session_id, .window = "window:1", .bounds = null } });
    try testing.expectEqualStrings("new_layer window:1", hs.f.lastFocus(&buf));

    // 2. View validation refuses cross-session / unknown ids and tiled-vs-floating mismatches.
    const v2 = try hs.hub.addViewer();
    defer hs.hub.removeViewer(v2);
    const bad_msgs = [_]protocol.Msg{
        .{ .move_pane = .{ .session = hs.session_id, .block = "block:A", .anchor = "block:other-session", .side = .left } },
        .{ .swap_panes = .{ .session = hs.session_id, .block = "block:missing", .other = "block:A" } },
        .{ .move_tab = .{ .session = hs.session_id, .window = "window:1", .before = "window:missing" } },
        .{ .float = .{ .session = hs.session_id, .block = "block:P", .bounds = null } }, // already floating
        .{ .layer = .{ .session = hs.session_id, .block = "block:A", .action = .raise } }, // tiled, not floating
        .{ .place_layer = .{ .session = hs.session_id, .block = "block:A", .bounds = .{ 0.1, 0.1, 0.5, 0.5 } } }, // tiled
        .{ .float_new = .{ .session = hs.session_id, .window = "window:missing", .bounds = null } },
    };
    for (bad_msgs) |m| {
        hs.hub.handle(v2, m);
        const ef = (try waitFrame(v2, isError)).?;
        defer ef.deinit(testing.allocator);
    }

    // 3. Observe mode refuses every one of the 7 commands.
    const vo = try hs.hub.addViewer();
    defer hs.hub.removeViewer(vo);
    hs.hub.handle(vo, .{ .observe = true });
    const all_valid = [_]protocol.Msg{
        .{ .move_pane = .{ .session = hs.session_id, .block = "block:A", .anchor = "block:C", .side = .left } },
        .{ .swap_panes = .{ .session = hs.session_id, .block = "block:A", .other = "block:C" } },
        .{ .move_tab = .{ .session = hs.session_id, .window = "window:2", .before = "window:1" } },
        .{ .float = .{ .session = hs.session_id, .block = "block:A", .bounds = null } },
        .{ .layer = .{ .session = hs.session_id, .block = "block:P", .action = .raise } },
        .{ .place_layer = .{ .session = hs.session_id, .block = "block:P", .bounds = .{ 0.1, 0.1, 0.5, 0.5 } } },
        .{ .float_new = .{ .session = hs.session_id, .window = "window:1", .bounds = null } },
    };
    for (all_valid) |m| {
        hs.hub.handle(vo, m);
        const ef = (try waitFrame(vo, isError)).?;
        defer ef.deinit(testing.allocator);
        try testing.expect(std.mem.indexOf(u8, ef.data, "read-only") != null);
    }

    // 4. Pane sockets refuse every one of the 7 commands.
    const vp = try hs.hub.addViewer();
    defer hs.hub.removeViewer(vp);
    hs.hub.handle(vp, .pane);
    for (all_valid) |m| {
        hs.hub.handle(vp, m);
        const ef = (try waitFrame(vp, isError)).?;
        defer ef.deinit(testing.allocator);
        try testing.expect(std.mem.indexOf(u8, ef.data, "pane socket") != null);
    }
}
