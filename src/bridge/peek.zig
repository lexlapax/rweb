//! A switcher thumbnail's text (the browser's `peek`): the end of a terminal's plain text as Rex
//! formats it, cut to its last lines and cleaned. Kept apart from the hub so the fuzz build, which
//! has no Ghostty, can reach it.

const std = @import("std");
const testing = std.testing;

/// The last `max_lines` lines of `full` that are not blank at its end, cleaned for a thumbnail and
/// written into `out`: control characters become spaces, a byte that is not part of valid UTF-8 becomes
/// `?`, and a character cut at the start or the end (Rex's read may begin inside one) is dropped. When `out` is
/// smaller, the end is kept from a line start. Never allocates; the result is a slice of `out`.
pub fn text(out: []u8, full: []const u8, max_lines: usize) []const u8 {
    var t = full;
    while (t.len > 0 and (t[t.len - 1] == '\n' or t[t.len - 1] == '\r' or t[t.len - 1] == ' ')) t = t[0 .. t.len - 1];
    var start = t.len;
    var lines: usize = 0;
    while (start > 0 and max_lines > 0) : (start -= 1) {
        if (t[start - 1] == '\n') {
            lines += 1;
            if (lines == max_lines) break;
        }
    }
    if (max_lines == 0) start = t.len;
    t = t[start..];
    if (t.len > out.len) {
        t = t[t.len - out.len ..];
        if (std.mem.indexOfScalar(u8, t, '\n')) |nl| t = t[nl + 1 ..];
    }
    while (t.len > 0 and (t[0] & 0xC0) == 0x80) t = t[1..];
    var n: usize = 0;
    var i: usize = 0;
    while (i < t.len) {
        const b = t[i];
        if (b == '\n') {
            out[n] = '\n';
            n += 1;
            i += 1;
        } else if (b < 0x20 or b == 0x7f) {
            out[n] = ' ';
            n += 1;
            i += 1;
        } else if (b < 0x80) {
            out[n] = b;
            n += 1;
            i += 1;
        } else {
            const len = std.unicode.utf8ByteSequenceLength(b) catch 0;
            if (len > 0 and i + len > t.len) break; // a character cut at the end
            const cp: ?u21 = if (len > 0 and i + len <= t.len) (std.unicode.utf8Decode(t[i .. i + len]) catch null) else null;
            if (cp) |c| {
                // A C1 control becomes one space; anything else is copied whole.
                if (c < 0xa0) {
                    out[n] = ' ';
                    n += 1;
                } else {
                    @memcpy(out[n .. n + len], t[i .. i + len]);
                    n += len;
                }
                i += len;
            } else {
                out[n] = '?';
                n += 1;
                i += 1;
            }
        }
    }
    return out[0..n];
}

test "peek: a thumbnail keeps the last lines, cleaned, within its buffer" {
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("c\nd", text(&buf, "a\nb\nc\nd\n\n  \n", 2));
    try testing.expectEqualStrings("only", text(&buf, "only", 24));
    try testing.expectEqualStrings("", text(&buf, "\n\n", 24));
    try testing.expectEqualStrings("", text(&buf, "abc", 0));
    // Controls, a C1 control, invalid bytes, a character cut at the start, one cut at the end.
    try testing.expectEqualStrings("x y z\u{e9} ?", text(&buf, "\xa9x\x1by\x7fz\u{e9}\xc2\x85\xff", 24));
    try testing.expectEqualStrings("ab", text(&buf, "ab\xe2\x82", 24));
    // Longer than the buffer: the end, from a line start.
    var small: [8]u8 = undefined;
    try testing.expectEqualStrings("3333", text(&small, "11111\n2222222\n3333", 24));
}
