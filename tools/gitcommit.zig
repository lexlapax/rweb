//! Run by the build when `-Dcommit` is not given: asks `git` for the checkout's commit (and
//! whether the tree is dirty) and writes `pub const commit = "...";` to standard output. Runs on
//! Linux, macOS and Windows without needing a POSIX shell.

const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var commit: []const u8 = "unknown";
    var owned_head: ?[]u8 = null;
    defer if (owned_head) |h| gpa.free(h);
    var dirty = false;

    if (std.process.run(gpa, io, .{ .argv = &.{ "git", "rev-parse", "HEAD" }, .stdout_limit = .limited(256), .stderr_limit = .limited(256) })) |res| {
        defer gpa.free(res.stderr);
        const trimmed = std.mem.trim(u8, res.stdout, " \t\r\n");
        if (res.term == .exited and res.term.exited == 0 and trimmed.len == 40 and isHex(trimmed)) {
            owned_head = res.stdout;
            commit = trimmed;
            if (std.process.run(gpa, io, .{ .argv = &.{ "git", "status", "--porcelain" }, .stdout_limit = .limited(1024 * 1024), .stderr_limit = .limited(256) })) |st| {
                defer gpa.free(st.stdout);
                defer gpa.free(st.stderr);
                if (st.term == .exited and st.term.exited == 0 and st.stdout.len > 0) dirty = true;
            } else |_| {}
        } else {
            gpa.free(res.stdout);
        }
    } else |_| {}

    var buf: [128]u8 = undefined;
    const line = try std.fmt.bufPrint(&buf, "pub const commit = \"{s}{s}\";\n", .{ commit, if (dirty) "-dirty" else "" });
    try std.Io.File.stdout().writeStreamingAll(io, line);
}

fn isHex(s: []const u8) bool {
    for (s) |c| {
        if (!std.ascii.isHex(c)) return false;
    }
    return true;
}
