'use strict';
// Pure key logic for the page: no DOM, so it is tested with `node --test tests/web`.
// Loaded as a plain script (exports RwebKeys on `window`) and as a CommonJS module in tests.
(function (root) {
  // Rex names physical keys after W3C codes in snake_case: "KeyA" -> "key_a", "Digit1" -> "digit_1".
  function snake(code) {
    return String(code).replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/([A-Za-z])([0-9])/g, '$1_$2').toLowerCase();
  }

  // Rex wants modifiers joined with "+" in this order.
  function modsString(m) {
    return [m.shift && 'shift', m.ctrl && 'ctrl', m.alt && 'alt', m.super && 'super'].filter(Boolean).join('+');
  }

  // The `key` object of Rex's `client.key`.
  function keyObject(key, mods, action, text) {
    const t = text || '';
    return {
      key, mods: modsString(mods || {}), consumed_mods: (t && mods && mods.shift) ? 'shift' : '', text: t,
      unshifted_codepoint: t ? t.toLowerCase().codePointAt(0) : 0, composing: false, action: action || 'press',
    };
  }

  // Text typed on a soft keyboard with Ctrl latched: Ctrl+A..Z -> 0x01..0x1a, and the usual few more.
  function ctrlText(ch) {
    if (ch.length !== 1) return null;
    const c = ch.toUpperCase().charCodeAt(0);
    if (c >= 65 && c <= 90) return String.fromCharCode(c - 64);
    if (ch === ' ' || ch === '@') return '\x00';
    if (ch === '[') return '\x1b';
    if (ch === '\\') return '\x1c';
    if (ch === ']') return '\x1d';
    if (ch === '^') return '\x1e';
    if (ch === '_') return '\x1f';
    if (ch === '?') return '\x7f';
    return null;
  }

  // Apply latched modifiers to soft-keyboard text. Returns the bytes to send. Anything that is not
  // a single character (a pasted word, a composition) goes through unchanged: a latched Ctrl is
  // for the next key press, not for a sentence.
  function applyLatched(latched, text) {
    if (!latched || text.length !== 1 && !(text.codePointAt(0) > 0xffff && text.length === 2)) return {text, used: false};
    let out = text, used = false;
    if (latched.shift && /[a-z]/.test(out)) { out = out.toUpperCase(); used = true; }
    if (latched.ctrl) { const c = ctrlText(out); if (c !== null) { out = c; used = true; } }
    if (latched.alt) { out = '\x1b' + out; used = true; }
    return {text: out, used};
  }

  // Touch tap-vs-scroll threshold on the key bar (CSS px) and modifier merging across
  // key-intrinsic mods, tap-to-latch modifiers, and multi-touch held modifiers.
  const KEY_TAP_SLOP = 10;
  function isKeyTap(startX, startY, endX, endY, slop) {
    const limit = typeof slop === 'number' && Number.isFinite(slop) && slop >= 0 ? slop : KEY_TAP_SLOP;
    const dx = (Number(endX) || 0) - (Number(startX) || 0);
    const dy = (Number(endY) || 0) - (Number(startY) || 0);
    return Math.hypot(dx, dy) < limit;
  }
  function mergeKeyMods(keyMods, latched, held) {
    const mods = Object.assign({}, keyMods || {});
    let usedLatched = false;
    let usedHeld = false;
    for (const m of ['shift', 'ctrl', 'alt', 'super']) {
      if (latched && latched[m]) { mods[m] = true; usedLatched = true; }
      if (held && held[m]) { mods[m] = true; usedHeld = true; }
    }
    return {mods, usedLatched, usedHeld};
  }

  // The bottom key row. `latch` keys toggle a modifier; `key` keys send a physical key; `text` keys
  // send text; `repeat` keys repeat while held.
  // Enter, ^C and Esc come first (emphasized as primary action keys) so they show without scrolling.
  const ROW_MAIN = [
    // `po` is the key's place in the phone's row and `sym` its label there, in Rex for iOS's order and
    // symbols (the owner's screenshot, 2026-12-05): Esc and ^C (rweb's), then ⌃ ⌥ ⇧ ⇥ and Enter.
    {label: 'Enter', key: 'enter', tone: 'primary', po: 14},
    {label: '^C', key: 'key_c', mods: {ctrl: true}, title: 'Ctrl+C', tone: 'danger', po: 2},
    {label: 'Esc', key: 'escape', tone: 'warn', po: 1},
    {label: 'Tab', key: 'tab', po: 13, sym: '⇥'},
    {label: 'Ctrl', latch: 'ctrl', po: 10, sym: '⌃'},
    {label: 'Alt', latch: 'alt', po: 11, sym: '⌥'},
    {label: 'Shift', latch: 'shift', po: 12, sym: '⇧'},
    {label: '↑', key: 'arrow_up', repeat: true, title: 'Up'},
    {label: '↓', key: 'arrow_down', repeat: true, title: 'Down'},
    {label: '←', key: 'arrow_left', repeat: true, title: 'Left'},
    {label: '→', key: 'arrow_right', repeat: true, title: 'Right'},
  ];
  const ROW_MORE = [
    {label: 'Home', key: 'home'},
    {label: 'End', key: 'end'},
    {label: 'PgUp', key: 'page_up', repeat: true},
    {label: 'PgDn', key: 'page_down', repeat: true},
    {label: '|', text: '|', key: 'backslash', mods: {shift: true}},
    {label: '~', text: '~', key: 'backquote', mods: {shift: true}},
    {label: '/', text: '/', key: 'slash'},
    {label: '\\', text: '\\', key: 'backslash'},
    {label: '-', text: '-', key: 'minus'},
    {label: '`', text: '`', key: 'backquote'},
  ];

  // The soft keyboard edits a hidden text box that holds what has been typed since the last Enter.
  // Instead of waiting for a word to be committed, the page mirrors every change to the shell:
  // keep the common start, delete what went, type what came. Backspace is DEL (0x7f), as xterm
  // sends it. Works on code points, so an emoji is one deletion.
  function editsBetween(prev, next) {
    const a = Array.from(prev), b = Array.from(next);
    let p = 0;
    while (p < a.length && p < b.length && a[p] === b[p]) p++;
    return {deletes: a.length - p, inserts: b.slice(p).join('')};
  }
  function editBytes(prev, next) {
    const e = editsBetween(prev, next);
    return '\x7f'.repeat(e.deletes) + e.inserts;
  }

  // The last `n` lines of `text`, ignoring blank lines at the end.
  function lastLines(text, n) {
    const lines = String(text).replace(/\s+$/, '').split('\n');
    return lines.slice(Math.max(0, lines.length - n)).join('\n');
  }

  // Tap-to-select lines in the Copy view. `sel` is {anchor, end} (line numbers, or null). Tapping
  // with nothing selected starts at that line; tapping again extends to it (either direction);
  // tapping a third time starts over from the tapped line.
  function tapLine(sel, i) {
    if (!sel) return {anchor: i, end: i, open: true};          // `open`: the next tap extends
    if (sel.open) return {anchor: sel.anchor, end: i, open: false};
    return {anchor: i, end: i, open: true};
  }
  function selectedRange(sel) {
    if (!sel) return null;
    return {from: Math.min(sel.anchor, sel.end), to: Math.max(sel.anchor, sel.end)};
  }
  function selectedText(lines, sel) {
    const r = selectedRange(sel);
    if (!r) return '';
    return lines.slice(r.from, r.to + 1).join('\n');
  }

  // What a terminal writes back to answer a program's question (cursor position, device
  // attributes, mode reports, title and colour reports, ...). Rex's own terminal has already
  // answered the program; one answered here and typed into the shell would let program output
  // type text. Keys, text, pastes, mouse and focus reports are not replies and pass.
  const REPLIES = [
    /\x1b\[[?>=]?[0-9;:]*[$ ]?[cn]/g,           // device attributes, device status (0n, ?..n, ...)
    /\x1b\[\??[0-9;]+R/g,                       // cursor position report (CPR / DECXCPR)
    /\x1b\[\??[0-9;:]*\$y/g,                    // mode report
    /\x1b\[\?[0-9;]*u/g,                        // keyboard protocol flags report
    /\x1b\[[0-9;]*[ ]?[xt]/g,                   // terminal parameters, window size reports
    /\x1b[P\]_^X][^\x1b\x07]*(?:\x1b\\|\x07|\x9c)/g, // DCS, OSC, APC, PM, SOS replies
  ];
  function stripReplies(text) {
    let out = String(text);
    for (const re of REPLIES) out = out.replace(re, '');
    return out;
  }

  // A vertical touch drag over the terminal (feedback 2). The browser scrolls the terminal's own
  // history by itself. A full-screen program (alternate screen) has no history in the browser and
  // scrolls its own, so a drag there is turned into what a desktop mouse wheel would send: wheel
  // reports if the program asked for the mouse, otherwise Up/Down keys (the "alternate scroll"
  // most terminals do). Returns 'native', 'wheel' or 'keys'.
  function dragMode({altScreen, mouseTracking, scrollable}) {
    if (altScreen) return mouseTracking ? 'wheel' : 'keys';
    if (!scrollable && mouseTracking) return 'wheel';
    return 'native';
  }
  // Whole rows a drag of `dy` pixels has moved (positive: the finger went down, towards older
  // output), and the pixels left over for the next move.
  function dragRows(dy, rowHeight) {
    const h = rowHeight > 0 ? rowHeight : 17;
    const rows = Math.trunc(dy / h);
    return {rows, rest: dy - rows * h};
  }
  // The keys for `rows` rows of scrolling: Up for older output, Down for newer, in the cursor-key
  // form the program asked for (application mode sends ESC O A).
  function scrollKeys(rows, appCursor) {
    const one = (appCursor ? '\x1bO' : '\x1b[') + (rows > 0 ? 'A' : 'B');
    return one.repeat(Math.min(Math.abs(rows), 100));
  }

  // Pasted text, made safe to hand to Rex as a paste. Disallowed C0 controls (everything except
  // TAB, LF and CR), DEL (0x7F), C1 controls (U+0080 to U+009F, including single-character CSI
  // U+009B) and Unicode bidirectional override/isolate controls are removed: with them a pasted
  // text could carry its own "end of paste" (ESC [ 201 ~), submit/edit commands without
  // confirmation in line editors (e.g. ^D, ^K, ^U, ^J/VT/FF, DEL), or disguise lines in the
  // confirmation dialog. Mirrors bridge `protocol.cleanPaste`.
  const PASTE_STRIP_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
  function cleanPaste(text) {
    return String(text).replace(PASTE_STRIP_RE, '');
  }
  // `beforeinput` and `input` types that put text in from outside: a paste, a drop, a yank (Ctrl+Y
  // in a macOS text field) or a replacement the browser or keyboard chose (spelling suggestions).
  const PASTE_INPUTS = ['insertFromPaste', 'insertFromPasteAsQuotation', 'insertFromDrop', 'insertFromYank', 'insertReplacementText'];
  function isPasteInput(inputType) { return PASTE_INPUTS.includes(inputType); }

  // Text a keyboard commits in one go (a composition, a word, a phone keyboard's clipboard chip) is
  // typed only when it looks like typing: a short word with no line end or disallowed control
  // character. Anything else goes the paste way (cleaned, bracketed when the program asked,
  // confirmed when it has lines), so a clipboard chip cannot type commands. A lone line end or tab
  // stays typed.
  const COMMIT_TYPE_MAX = 16;
  function commitIsPaste(text) {
    const s = String(text), n = Array.from(s).length;
    if (n === 0) return false;
    if (n > COMMIT_TYPE_MAX) return true;
    PASTE_STRIP_RE.lastIndex = 0;
    if (PASTE_STRIP_RE.test(s)) return true;
    return n > 1 && /[\r\n]/.test(s);
  }

  // Bytes of `text` in UTF-8 (a lone surrogate counts as U+FFFD, as a browser sends it).
  function utf8Length(text) {
    let n = 0;
    for (const ch of String(text)) {
      const c = ch.codePointAt(0);
      n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    }
    return n;
  }
  // The bridge takes at most PASTE_MAX_BYTES of text in one paste, in a message of at most
  // MESSAGE_MAX_BYTES; a larger message would close the connection. Returns the notice to show
  // instead of sending, or null when the paste fits. When `target` ({session, block}) is given,
  // its exact JSON-encoded size is checked (JSON escaping can expand characters up to 6x).
  const PASTE_MAX_BYTES = 32 * 1024, MESSAGE_MAX_BYTES = 64 * 1024, ID_MAX_BYTES = 200;
  function pasteRefusal(d, target) {
    const bytes = utf8Length(d);
    if (bytes > PASTE_MAX_BYTES) return `Too long to paste: ${Math.ceil(bytes / 1024)} KB; the limit is ${PASTE_MAX_BYTES / 1024} KB`;
    const session = target ? String(target.session) : 'x'.repeat(ID_MAX_BYTES);
    const block = target ? String(target.block) : 'x'.repeat(ID_MAX_BYTES);
    if (utf8Length(JSON.stringify({t: 'paste', d: String(d), force: true, session, block})) > MESSAGE_MAX_BYTES)
      return `Too long to paste: its control characters make it more than ${MESSAGE_MAX_BYTES / 1024} KB to send`;
    return null;
  }

  // What the "paste several lines?" question shows: up to `max` characters (matching the 32 KB
  // paste cap by default so the entire paste is inspectable), how many lines the whole text has,
  // and whether it was cut. Normalizes CR/CRLF to LF visually so carriage returns cannot hide lines.
  const PREVIEW_MAX_CHARS = 32768;
  function pastePreview(text, max) {
    const norm = String(text).replace(/\r\n|\r/g, '\n');
    const chars = Array.from(norm), limit = max === undefined ? PREVIEW_MAX_CHARS : max;
    const cut = chars.length > limit;
    const parts = norm.split('\n');                       // a line end at the very end starts no new line
    return {shown: cut ? chars.slice(0, limit).join('') : norm, lines: parts.length - (parts.length > 1 && parts[parts.length - 1] === '' ? 1 : 0), chars: chars.length, cut};
  }

  // Text a program put on the terminal's clipboard, made safe to show and copy: no C0 controls but
  // tab and line feed, no DEL, ESC or C1 controls. A program chose this text; it must not carry
  // anything that would act when pasted somewhere else.
  function cleanClip(text) {
    return String(text).replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, '');
  }

  // The Copy view shows at most COPY_MAX_LINES rows (one element each), the last ones. Returns the
  // lines to show, how many there were, and the note to show above them ('' when nothing is left
  // out). `truncated`: the bridge already sent only the end of a longer history.
  const COPY_MAX_LINES = 5000;
  function groupDigits(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','); }
  function copyView(text, truncated, max) {
    const all = String(text).split('\n'), limit = max === undefined ? COPY_MAX_LINES : max;
    const lines = all.length > limit ? all.slice(all.length - limit) : all;
    const cut = lines.length < all.length;
    let note = '';
    if (truncated) note = `The history is longer than the bridge sends: showing its last ${groupDigits(lines.length)} lines.`;
    else if (cut) note = `Showing the last ${groupDigits(lines.length)} of ${groupDigits(all.length)} lines.`;
    return {lines, total: all.length, cut, note};
  }

  // Which terminal draws the page. `?term=wterm` or `?term=xterm` in the address chooses for that
  // page load only; the choice saved on this device (by the menu's switch) is used otherwise. A link
  // someone sends must not change what this device uses from then on.
  function pickTerm(param, saved) {
    if (param === 'wterm' || param === 'xterm') return param;
    return saved === 'xterm' ? 'xterm' : 'wterm';
  }
  // Input diagnostics (`?dbg=1`) send every key event to the bridge's log. They run only when the
  // bridge says it was started to receive them (`debug: true` in its `mode` message), so a link with
  // `?dbg=1` alone does nothing.
  function debugOn(asked, mode) { return !!asked && !!mode && mode.debug === true; }
  // A newer rweb the bridge found (`update` in the mode frame): a plain `X.Y.Z`, or null. Anything else
  // is ignored, so nothing the page builds from it can be other than a version.
  function plainVersion(v) {
    return typeof v === 'string' && /^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/.test(v) ? v : null;
  }
  function updateVersion(mode) { return plainVersion(mode && mode.update); }
  // This rweb's version, from the mode frame (the page's files do not carry it), or null.
  function pageVersion(mode) { return plainVersion(mode && mode.version); }
  // The release's notes, under rweb's own page (`home`, the logo's link).
  function releaseUrl(home, version) { return home + '/releases/tag/v' + version; }

  const FONT_MIN = 8, FONT_MAX = 28, FONT_DEFAULT = 14;
  function clampFont(n) {
    n = Math.round(Number(n));
    if (!Number.isFinite(n)) return FONT_DEFAULT;
    return Math.min(FONT_MAX, Math.max(FONT_MIN, n));
  }

  // The scale that makes a terminal `screenWidth` px wide fit in `stageWidth`, never below `floor`
  // (below it the terminal scrolls sideways instead) and never above 1.
  function fitScale(stageWidth, screenWidth, floor) {
    if (!(screenWidth > 0) || !(stageWidth > 0)) return 1;
    return Math.max(floor === undefined ? 0.35 : floor, Math.min(1, stageWidth / screenWidth));
  }

  // ---- which terminal a message is about ----
  // Terminals are named by `session` and `block` (compared as strings: ids may come as numbers).
  function sameTerm(a, b) { return !!a && !!b && String(a.session) === String(b.session) && String(a.block) === String(b.block); }
  // Something the person asks for can wait before it is sent: for the clipboard, for an answer to a
  // question. (Uploads wait too, for their turn; they follow their terminal, not the view: see
  // `partitionUploads`.) It was asked of the terminal on screen then, so it is held with
  // that view (`holdView`): the terminal and `gen`, a count the page raises each time it shows another
  // terminal or none. When the wait is over it is sent only if that view is still the one on screen
  // (`stillView`); a switch away and back is another view, and what was asked before it is not sent.
  // The message names the terminal too (`session`, `block`), and the bridge refuses one that is not
  // for the terminal it has open for this page.
  // The header logo keeps turning, at the end of each turn, only if terminal output came within this
  // long: a burst of output gives a turn or two, a busy program keeps it going, and it rests upright.
  const LOGO_IDLE_MS = 1200;
  function keepTurning(now, lastOutputAt) { return now - lastOutputAt < LOGO_IDLE_MS; }

  function holdView(current, gen) { return current ? {session: current.session, block: current.block, gen} : null; }
  function stillView(held, current, gen) { return !!held && held.gen === gen && sameTerm(held, current); }
  // Whether a message that names a terminal (an `open` refusal, `closed`) is about `current`, the
  // terminal the page shows. A late one for a terminal the page has left since must not clear the one
  // it shows now (H3). A field the message leaves out is not compared; a message that names no
  // terminal at all (an older bridge) is taken as about the current one, as before.
  function aboutTerm(m, current) {
    const has = v => v !== undefined && v !== null;
    if (!m || (!has(m.session) && !has(m.block))) return true;
    if (!current) return false;
    if (has(m.session) && String(m.session) !== String(current.session)) return false;
    if (has(m.block) && String(m.block) !== String(current.block)) return false;
    return true;
  }
  // What the page does with a refused `open` (H3, H4): 'ignore' it (it is about another terminal),
  // 'retry' it (the terminal is being restored after a (re)connect and the refusal may pass: Rex not
  // answering, a snapshot late, or the rate), or 'clear' the view (the terminal is not there, or the
  // person chose it just now and should see why at once).
  function openRefusal(m, current, restoring) {
    if (!aboutTerm(m, current)) return 'ignore';
    if (restoring && current && m && (m.transient === true || m.rate === true)) return 'retry';
    return 'clear';
  }
  // Wait before retry number `attempt` (0, 1, ...): 1 s, 2 s, 4 s, 8 s, then 10 s each.
  const OPEN_RETRY_MAX_MS = 10000;
  function openRetryDelay(attempt) {
    const n = Math.max(0, Math.floor(Number(attempt) || 0));
    return Math.min(OPEN_RETRY_MAX_MS, 1000 * 2 ** Math.min(n, 4));
  }
  // Queued uploads each name the terminal (`term`) that was shown when the files were chosen (H6).
  // Before the next one is sent, those for another terminal are dropped, not sent to this one.
  function partitionUploads(queue, current) {
    const keep = [], drop = [];
    for (const u of queue || []) (u && sameTerm(u.term, current) ? keep : drop).push(u);
    return {keep, drop};
  }
  // When the WebSocket closes during uploads (0.6.0 A4): an upload whose HTTP PUT is already in
  // flight stays running so the bridge can finish saving it; anything still waiting on the socket
  // (a token request or queued files) is dropped with an honest message.
  function uploadOnSocketClose({hasXhr, hasCurrent, queueLen}) {
    const q = Math.max(0, Number(queueLen) || 0);
    if (hasXhr) {
      return {
        keepInFlight: true,
        dropCurrent: false,
        dropQueue: q > 0,
        notice: q > 0 ? (q === 1 ? 'Queued upload stopped: connection dropped' : 'Queued uploads stopped: connection dropped') : null,
      };
    }
    const dropCurrent = !!hasCurrent;
    const dropQueue = q > 0;
    return {
      keepInFlight: false,
      dropCurrent,
      dropQueue,
      notice: (dropCurrent || dropQueue) ? 'Upload stopped: connection dropped' : null,
    };
  }
  // Outcome of an upload PUT request (0.6.0 A6): status 200 succeeded; status 0 (browser network
  // error after a pre-body refusal) or 429 (too many transfers) retries through the token path.
  function uploadPutOutcome(status) {
    if (status === 200) return 'ok';
    if (status === 0 || status === 429) return 'retry';
    return 'fail';
  }

  // ---- the connection (E4, M2) ----
  // In token mode (the bridge's `mode` message says `auth: "token"`: an SSH tunnel to a loopback
  // port), whatever answers on this origin after a drop may not be rweb: another account can hold
  // the port while the tunnel or rweb is down, and every connection hands it the page's cookie. So
  // each request (loading the page, a tap on Reconnect) makes exactly one connection attempt; when
  // that attempt fails, closes before it opens, or drops later, the page waits for the next tap. No
  // timer ever reconnects in token mode. In Tailscale mode the page reconnects by itself, with backoff.
  //
  // `linkStep(s, ev, tokenMode)` is the whole decision. `s` is {phase, why}: phase 'trying' (a
  // connection is being made), 'open' (it opened) or 'waiting' (for a tap; `why` says why: 'dropped',
  // 'failed' or 'foreign'). Events: 'ask' (the page loads, or a tap), 'open' (the socket opened),
  // 'close' (it closed, or the watchdog gave up on it), 'foreign' (its first message was not rweb's;
  // see `looksLikeRweb`). Returns the new {phase, why} and `act`: 'connect' (one attempt now),
  // 'retry' (reconnect after the backoff: Tailscale mode only) or 'none'.
  const LINK_START = Object.freeze({phase: 'trying', why: null});
  function linkStep(s, ev, tokenMode) {
    const cur = s || LINK_START, token = tokenMode === true;
    switch (ev) {
      case 'ask': return {phase: 'trying', why: null, act: 'connect'};
      case 'open': return cur.phase === 'trying' ? {phase: 'open', why: null, act: 'none'} : {...cur, act: 'none'};
      case 'close':
        if (cur.phase === 'waiting') return {...cur, act: 'none'};       // a late close: still waiting
        if (!token) return {phase: 'trying', why: null, act: 'retry'};
        return {phase: 'waiting', why: cur.phase === 'open' ? 'dropped' : 'failed', act: 'none'};
      case 'foreign':
        if (!token) return {...cur, act: 'none'};
        return {phase: 'waiting', why: 'foreign', act: 'none'};
    }
    return {...cur, act: 'none'};
  }
  // What the banner says while the page waits for a tap.
  function waitText(why) {
    if (why === 'failed') return 'Could not connect. Is the SSH tunnel running?';
    if (why === 'foreign') return 'This does not look like rweb. Check the SSH tunnel.';
    return 'Disconnected. Restart the SSH tunnel, then reconnect.';
  }
  // In token mode the first message on a new connection must be rweb's `mode` message, well formed,
  // saying `auth: "token"`; otherwise the page closes the connection and shows nothing it sent. This
  // only catches accidents (another program on the tunnel's port, a wrong port): whatever holds the
  // port can send this message too, and has had the cookie by then.
  const MODE_FLAGS = ['observe', 'locked', 'rex_up', 'download', 'upload', 'debug'];
  function looksLikeRweb(data) {
    if (typeof data !== 'string') return false;
    let m;
    try { m = JSON.parse(data); } catch { return false; }
    if (!m || typeof m !== 'object' || Array.isArray(m)) return false;
    if (m.t !== 'mode' || m.auth !== 'token') return false;
    return MODE_FLAGS.every(k => typeof m[k] === 'boolean');
  }
  // Token mode, once known, stays for the page's life: a later `mode` message without `auth` (from
  // whatever answered after a reconnect) does not turn automatic reconnects back on. It is known
  // before any connection from the page's own address: only token mode serves the page under
  // `/s/<id>/`, so a page that cannot reach rweb at all on load does not retry by itself either.
  function tokenModeFrom(wasTokenMode, mode) { return wasTokenMode === true || (!!mode && mode.auth === 'token'); }
  function tokenModeFromPath(pathname) { return /^\/s\/[A-Za-z0-9_-]+\//.test(String(pathname || '')); }

  // Cross-platform path helpers for the breadcrumb (`shortPwd`) and file picker (`joinPath`,
  // `parentOf`, `isRootPath`, `shortDirPath`, `isJumpPath`). Handle POSIX `/...` and Windows
  // `C:\...` / `C:/...` / `file:///C:/...` paths without changing POSIX behaviour.
  function isWinPath(p) {
    const s = String(p || '');
    return /^[A-Za-z]:([\\/]|$)/.test(s) || s.includes('\\');
  }
  function isRootPath(dir) {
    const s = String(dir || '');
    return !s || s === '/' || /^[A-Za-z]:[\\/]?$/.test(s);
  }
  function joinPath(dir, name) {
    const d = String(dir || ''), n = String(name || '');
    if (!d || d === '/') return '/' + n;
    if (isWinPath(d)) {
      if (d.endsWith('\\') || d.endsWith('/')) return d + n;
      return d + '\\' + n;
    }
    return d.endsWith('/') ? d + n : d + '/' + n;
  }
  function parentOf(dir) {
    const d = String(dir || '');
    if (isWinPath(d)) {
      const m = d.match(/^([A-Za-z]:)/);
      const drive = m ? m[1] + '\\' : '\\';
      const trimmed = d.replace(/[\\/]+$/, '');
      if (trimmed.length <= 2) return drive;
      const i = Math.max(trimmed.lastIndexOf('\\'), trimmed.lastIndexOf('/'));
      return i <= 2 ? drive : trimmed.slice(0, i);
    }
    const trimmed = d.length > 1 ? d.replace(/\/+$/, '') : d;
    const i = trimmed.lastIndexOf('/');
    return i <= 0 ? '/' : trimmed.slice(0, i);
  }
  function shortDirPath(dir, home) {
    let p = String(dir || '');
    const h = String(home || '').replace(/[\\/]+$/, '');
    const win = isWinPath(p) || isWinPath(h);
    const sep = win ? '\\' : '/';
    if (h) {
      const match = win ? p.toLowerCase().startsWith(h.toLowerCase()) : p.startsWith(h);
      if (match && (p.length === h.length || p[h.length] === '/' || p[h.length] === '\\')) {
        p = '~' + p.slice(h.length);
      }
    }
    const parts = p.split(/[\\/]/).filter(Boolean);
    if (parts.length > 4) return '\u2026' + sep + parts.slice(-3).join(sep);
    return p;
  }
  function shortPwd(p) {
    if (!p) return '';
    let path = String(p).replace(/^file:\/\/[^/]*/, '');
    try { path = decodeURIComponent(path); } catch {}
    if (/^\/[A-Za-z]:[\\/]/.test(path)) path = path.slice(1);
    const win = isWinPath(path);
    const sep = win ? '\\' : '/';
    if (win) path = path.replace(/^[A-Za-z]:[\\/]Users[\\/][^\\/]+/i, '~');
    else path = path.replace(/^\/(Users|home)\/[^/]+/, '~');
    const parts = path.split(/[\\/]/).filter(Boolean);
    return parts.length > 3 ? '\u2026' + sep + parts.slice(-2).join(sep) : path;
  }
  function isJumpPath(v) {
    const s = String(v || '');
    return s.startsWith('/') || s.startsWith('~') || /^[A-Za-z]:[\\/]/.test(s);
  }

  // ---- terminal attention alerts ----
  const ALERT_COOLDOWN_MS = 2500;
  const ALERT_LAST_FIRE_MAX = 256;
  function cleanAlertText(s, max) {
    if (typeof s !== 'string') return '';
    const cleaned = s
      .replace(/[\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, '')
      .replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029]/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
    if (!cleaned) return '';
    const limit = max === undefined ? 160 : max;
    const chars = Array.from(cleaned);
    return chars.length > limit ? chars.slice(0, limit).join('') : cleaned;
  }
  function alertKey(session, block) {
    return JSON.stringify([String(session), String(block)]);
  }
  function detailLabel(detail) {
    if (detail === 'permission') return 'Permission needed';
    if (detail === 'question') return 'Question waiting';
    if (detail === 'auth') return 'Authentication needed';
    return 'Waiting for input';
  }
  // Turn an `alert` frame and the terminal's `{session, block}` display labels into plain text for
  // badges, toasts and browser notifications. Untrusted fields are stripped of controls and capped.
  function alertSummary(m, names) {
    const kind = m && typeof m.kind === 'string' ? m.kind : '';
    const sess = cleanAlertText(names && names.session, 64);
    const blk = cleanAlertText(names && names.block, 64);
    const where = sess && blk ? `${sess} \u203a ${blk}` : (blk || sess || 'Terminal');
    const app = cleanAlertText(m && m.app, 48);
    const titleField = cleanAlertText(m && m.title, 120);
    const msgField = cleanAlertText(m && m.msg, 160);
    let label = 'Needs attention';
    if (kind === 'blocked') label = detailLabel(m && m.detail);
    else if (kind === 'error') label = 'Program error';
    else if (kind === 'notify') label = titleField || 'Notification';
    else if (kind === 'bell') label = 'Terminal bell';
    const title = (kind === 'notify' && titleField) ? `${where}: ${titleField}` : (app ? `${where} (${app})` : where);
    const body = msgField || (kind === 'notify' ? titleField : '') || label;
    return {kind, where, label, title, body};
  }
  function alertPriority(kind) {
    if (kind === 'bell') return 1;
    if (kind === 'notify') return 2;
    if (kind === 'blocked' || kind === 'error') return 3;
    return 0;
  }
  // Client-side cooldown for toasts, sound and browser notifications so repeated alerts from one
  // terminal cannot spam or pin an overlay on screen. Allows at most one escalation per window and
  // bounds `lastMap` to `ALERT_LAST_FIRE_MAX` entries.
  function alertCooldownOk(lastMap, key, kind, now, cooldownMs) {
    const ms = cooldownMs === undefined ? ALERT_COOLDOWN_MS : cooldownMs;
    const prev = lastMap.get(key);
    const inWindow = !!prev && (now - prev.at < ms);
    const canEscalate = !!prev && !prev.escalated && alertPriority(kind) > alertPriority(prev.kind);
    if (inWindow && !canEscalate) return false;
    if (!prev && lastMap.size >= ALERT_LAST_FIRE_MAX) {
      let oldestKey = null, oldestAt = Infinity;
      for (const [k, v] of lastMap) if (v.at < oldestAt) { oldestAt = v.at; oldestKey = k; }
      if (oldestKey !== null) lastMap.delete(oldestKey);
    }
    lastMap.set(key, {kind, at: now, escalated: inWindow});
    return true;
  }
  function pageTitle(names, alertCount) {
    const s = cleanAlertText(names && names.session, 48);
    const b = cleanAlertText(names && names.block, 48);
    const base = s && b ? `${s} \u203a ${b} \u00b7 rweb` : (s ? `${s} \u00b7 rweb` : 'rweb');
    const n = Math.max(0, Math.floor(Number(alertCount) || 0));
    return n > 0 ? `(${n}) ${base}` : base;
  }
  function shouldFireAlert(kind, prefs) {
    if (kind !== 'blocked' && kind !== 'error' && kind !== 'notify' && kind !== 'bell')
      return {visual: false, sound: false, notify: false};
    return {
      visual: true,
      sound: !!(prefs && prefs.sound),
      notify: !!(prefs && prefs.notify),
    };
  }

  // ---- Rex-matching themes and live chrome derivation ----
  // Built-in presets mirror Rex's default dark/light themes (Merino Dark, Merino Light) and
  // Charcoal Atelier. When Rex sends a live `theme` frame, `deriveRexChrome` builds the full
  // semantic UI surface ladder (canvas, sidebar, top chrome, raised tabs/popovers, borders, text,
  // accents and banners) directly from Rex's live colours so dark and light themes stay cohesive.
  const REX_THEMES = {
    'merino-dark': {
      scheme: 'dark',
      canvas: '#0c0e11', panel: '#101319', panelSubtle: '#131519', raised: '#1e2023',
      termBg: '#0e1117', termFg: '#e7edf3', termCursor: '#4582f9',
      lineSubtle: '#2f3135', line: '#424549',
      control: 'rgba(231, 237, 243, 0.025)', controlHover: 'rgba(231, 237, 243, 0.055)', controlActive: 'rgba(231, 237, 243, 0.095)',
      fg: '#e7edf3', dim: '#83878b', dim2: '#676a6e',
      accent: '#4582f9', accentSolid: '#417ef6', accentOnSolid: '#0e1117', accentContainer: '#162033',
      good: '#46bd3f', warn: '#ce9923', bad: '#ff7368',
      bannerBg: '#241e12', bannerFg: '#f0ce78', bannerLine: '#4a3d1c',
      badBannerBg: '#2a1618', badBannerFg: '#ffaba4', badBannerLine: '#5a2b2f',
      selectionBg: '#203658',
      palette: ['#494f57','#ff7368','#46bd3f','#ce9923','#66a4ff','#b68bff','#3fc7d6','#b3bac3','#6f7680','#ff9d91','#5fd756','#e0b443','#84beff','#cda7ff','#5dd6e3','#ffffff'],
    },
    'merino-light': {
      scheme: 'light',
      canvas: '#f6f7f9', panel: '#f8f9fb', panelSubtle: '#eceef2', raised: '#ffffff',
      termBg: '#ffffff', termFg: '#202328', termCursor: '#0b60ed',
      lineSubtle: '#e2e4e8', line: '#cfd2d7',
      control: 'rgba(32, 35, 40, 0.025)', controlHover: 'rgba(32, 35, 40, 0.055)', controlActive: 'rgba(32, 35, 40, 0.095)',
      fg: '#202328', dim: '#6a6d71', dim2: '#878a8d',
      accent: '#0b60ed', accentSolid: '#0b60ed', accentOnSolid: '#ffffff', accentContainer: '#e6efff',
      good: '#14661e', warn: '#995c00', bad: '#c6242c',
      bannerBg: '#fef6e0', bannerFg: '#7a4b00', bannerLine: '#ebd294',
      badBannerBg: '#fdebec', badBannerFg: '#9f1c23', badBannerLine: '#f0b8bc',
      selectionBg: '#cfe0ff',
      palette: ['#25292f','#c6242c','#14661e','#995c00','#0b60ed','#7c4fdd','#1e7d88','#6f7780','#586069','#9d0f24','#1e832a','#c07a00','#3c88ff','#9e73f8','#3692b1','#8e959e'],
    },
    'charcoal-atelier': {
      scheme: 'dark',
      canvas: '#161616', panel: '#1a1a1a', panelSubtle: '#1d1d1d', raised: '#262626',
      termBg: '#161616', termFg: '#d5d2cd', termCursor: '#dc6845',
      lineSubtle: '#373635', line: '#4b4a48',
      control: 'rgba(213, 210, 205, 0.025)', controlHover: 'rgba(213, 210, 205, 0.055)', controlActive: 'rgba(213, 210, 205, 0.095)',
      fg: '#d5d2cd', dim: '#8e8c89', dim2: '#706f6c',
      accent: '#dc6845', accentSolid: '#d65f3c', accentOnSolid: '#161616', accentContainer: '#30221e',
      good: '#9dab86', warn: '#cbaf7c', bad: '#d27053',
      bannerBg: '#272219', bannerFg: '#e2ca9e', bannerLine: '#4a402c',
      badBannerBg: '#2b1c19', badBannerFg: '#e8a28e', badBannerLine: '#57332a',
      selectionBg: '#3c2a24',
      palette: ['#222222','#cf6d4f','#9dab86','#cbaf7c','#8ea0b2','#ad94a7','#93afa8','#b4b1ac','#4c4a48','#e08467','#b2bf9d','#dec394','#a5b6c7','#c2aabc','#aac4bd','#e6e3de'],
    },
  };
  const THEME_MODES = ['rex', 'merino-dark', 'merino-light', 'charcoal-atelier'];
  const THEME_LABELS = {rex: 'Follow Rex', 'merino-dark': 'Merino Dark', 'merino-light': 'Merino Light', 'charcoal-atelier': 'Charcoal Atelier'};
  function normalizeThemeMode(v) { return THEME_MODES.includes(v) ? v : 'rex'; }
  function nextThemeMode(v) { const i = THEME_MODES.indexOf(normalizeThemeMode(v)); return THEME_MODES[(i + 1) % THEME_MODES.length]; }

  function parseHexRgb(s) {
    const m = /^#?([0-9a-fA-F]{6})$/.exec(String(s || '').trim());
    if (!m) return null;
    const n = parseInt(m[1], 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  }
  function rgbHex(c) {
    return '#' + c.map(x => Math.max(0, Math.min(255, Math.round(x))).toString(16).padStart(2, '0')).join('');
  }
  function mixRgb(a, b, t) {
    return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t];
  }
  function relLuminance(c) {
    const ch = x => { const v = x / 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
    return 0.2126 * ch(c[0]) + 0.7152 * ch(c[1]) + 0.0722 * ch(c[2]);
  }
  function rgbSaturation(c) {
    const mx = Math.max(c[0], c[1], c[2]), mn = Math.min(c[0], c[1], c[2]);
    return mx === 0 ? 0 : (mx - mn) / mx;
  }
  function deriveRexChrome(live, fallbackId) {
    const fbKey = Object.hasOwn(REX_THEMES, fallbackId) ? fallbackId : 'merino-dark';
    if (!live || typeof live !== 'object') return {...REX_THEMES[fbKey], palette: REX_THEMES[fbKey].palette.slice()};
    const bg = parseHexRgb(live.background);
    let fg = parseHexRgb(live.foreground);
    if (!bg || !fg) return {...REX_THEMES[fbKey], palette: REX_THEMES[fbKey].palette.slice()};
    const bgLum = relLuminance(bg);
    const isLight = live.scheme === 'light' ? true : live.scheme === 'dark' ? false : bgLum > 0.45;
    const base = REX_THEMES[isLight ? 'merino-light' : 'merino-dark'];
    // Enforce minimum contrast between UI foreground and background so a malicious theme cannot
    // hide rweb chrome or confirmation dialog text.
    const fgLum = relLuminance(fg);
    const contrast = (Math.max(bgLum, fgLum) + 0.05) / (Math.min(bgLum, fgLum) + 0.05);
    if (contrast < 2.2) fg = parseHexRgb(base.fg);
    const pal = base.palette.slice();
    const rawPal = Array.isArray(live.palette) ? live.palette : [];
    for (const entry of rawPal) {
      const m = /^(\d+)=#?([0-9a-fA-F]{6})$/.exec(String(entry || ''));
      if (m && Number(m[1]) < 16) pal[Number(m[1])] = '#' + m[2].toLowerCase();
    }
    const cur = parseHexRgb(live.cursor);
    const palBlue = parseHexRgb(pal[4]);
    const useCurAccent = cur && rgbSaturation(cur) >= 0.25 && Math.abs(relLuminance(cur) - relLuminance(bg)) >= 0.12;
    const accentRgb = useCurAccent ? cur : (palBlue || parseHexRgb(base.accent));
    const accentHex = rgbHex(accentRgb);
    const accentOnSolid = relLuminance(accentRgb) > 0.36 ? '#0e1117' : '#ffffff';
    const goodRgb = parseHexRgb(pal[2]) || parseHexRgb(base.good);
    const warnRgb = parseHexRgb(pal[3]) || parseHexRgb(base.warn);
    const badRgb = parseHexRgb(pal[1]) || parseHexRgb(base.bad);
    const canvas = isLight ? mixRgb(bg, fg, 0.032) : mixRgb(bg, [0, 0, 0], 0.16);
    const panel = isLight ? mixRgb(bg, fg, 0.022) : mixRgb(bg, fg, 0.018);
    const panelSubtle = isLight ? mixRgb(bg, fg, 0.065) : mixRgb(bg, fg, 0.032);
    const raised = isLight ? mixRgb(bg, [255, 255, 255], 0.6) : mixRgb(bg, fg, 0.075);
    const lineSubtle = mixRgb(bg, fg, isLight ? 0.11 : 0.145);
    const line = mixRgb(bg, fg, isLight ? 0.20 : 0.235);
    const dim = mixRgb(bg, fg, isLight ? 0.64 : 0.54);
    const dim2 = mixRgb(bg, fg, isLight ? 0.48 : 0.42);
    const rgba = (c, a) => `rgba(${Math.round(c[0])}, ${Math.round(c[1])}, ${Math.round(c[2])}, ${a})`;
    return {
      scheme: isLight ? 'light' : 'dark',
      canvas: rgbHex(canvas),
      panel: rgbHex(panel),
      panelSubtle: rgbHex(panelSubtle),
      raised: rgbHex(raised),
      termBg: rgbHex(bg),
      termFg: rgbHex(fg),
      termCursor: cur ? rgbHex(cur) : accentHex,
      lineSubtle: rgbHex(lineSubtle),
      line: rgbHex(line),
      control: rgba(fg, 0.025),
      controlHover: rgba(fg, 0.055),
      controlActive: rgba(fg, 0.095),
      fg: rgbHex(fg),
      dim: rgbHex(dim),
      dim2: rgbHex(dim2),
      accent: accentHex,
      accentSolid: accentHex,
      accentOnSolid,
      accentContainer: rgbHex(mixRgb(bg, accentRgb, isLight ? 0.12 : 0.18)),
      good: rgbHex(goodRgb),
      warn: rgbHex(warnRgb),
      bad: rgbHex(badRgb),
      bannerBg: rgbHex(mixRgb(bg, warnRgb, isLight ? 0.14 : 0.16)),
      bannerFg: rgbHex(mixRgb(fg, warnRgb, isLight ? 0.55 : 0.45)),
      bannerLine: rgbHex(mixRgb(bg, warnRgb, isLight ? 0.34 : 0.36)),
      badBannerBg: rgbHex(mixRgb(bg, badRgb, isLight ? 0.12 : 0.16)),
      badBannerFg: rgbHex(mixRgb(fg, badRgb, isLight ? 0.60 : 0.45)),
      badBannerLine: rgbHex(mixRgb(bg, badRgb, isLight ? 0.32 : 0.36)),
      selectionBg: rgbHex(mixRgb(bg, accentRgb, isLight ? 0.22 : 0.30)),
      palette: pal,
    };
  }

  // ---- which of the three views the page shows (docs/split-layout.md "Three views") ----
  // Phone mirrors Rex for iOS; tablet keeps the list docked and open by default; desktop is rweb's
  // own layout. `Auto` picks from the screen: a viewport whose shorter side is under
  // PHONE_MAX_SHORT CSS px is a phone in either orientation (without touch, only a narrow window is); a touch screen that is not a phone is a
  // tablet; anything else is a desktop. A chosen view wins over Auto.
  const VIEW_SETTINGS = ['auto', 'phone', 'tablet', 'desktop'];
  const VIEW_LABELS = {auto: 'Auto', phone: 'Phone', tablet: 'Tablet', desktop: 'Desktop'};
  const PHONE_MAX_SHORT = 500;
  const NARROW_MAX = 900;
  function normalizeViewSetting(v) { return VIEW_SETTINGS.includes(v) ? v : 'auto'; }
  function nextViewSetting(v) { const i = VIEW_SETTINGS.indexOf(normalizeViewSetting(v)); return VIEW_SETTINGS[(i + 1) % VIEW_SETTINGS.length]; }
  function viewMode(setting, width, height, coarse) {
    const s = normalizeViewSetting(setting);
    if (s !== 'auto') return s;
    const w = Number(width) || 0, h = Number(height) || 0;
    const short = Math.min(w, h);
    // A short but wide desktop window is not a phone: without touch, only the width counts.
    if (short > 0 && short < PHONE_MAX_SHORT && (coarse || w < PHONE_MAX_SHORT)) return 'phone';
    return coarse ? 'tablet' : 'desktop';
  }
  // How the chosen view lays the page out: `narrow` is the compact sizing (bigger touch targets, the
  // terminal switcher), `overlay` puts the list over the terminal as a drawer that closes once a
  // terminal is picked. A phone is both; a tablet keeps the list docked; a desktop window turns
  // narrow at NARROW_MAX px, as before.
  function viewLayout(view, width) {
    const narrow = view === 'phone' || (Number(width) || 0) <= NARROW_MAX;
    return {view, narrow, overlay: view === 'phone' || (view === 'desktop' && narrow)};
  }
  // The list's state at load: a tablet opens it unless the person closed it there; a desktop
  // remembers it but starts closed when its window is narrow; a phone starts on the terminal.
  function listOpenAtStart(layout, savedDesktop, savedTablet) {
    if (layout.view === 'phone') return false;
    if (layout.view === 'tablet') return savedTablet !== false;
    if (layout.overlay) return false;
    return savedDesktop !== false;
  }

  // ---- the phone's session list: one row per tab (Rex window), as Rex for iOS shows it ----
  // From a tree session: its tabs in Rex's order, each with its terminals in layout order (keys.js
  // callers get `blocks` as ids), the terminal to open (Rex's focused pane in that window when it is a
  // terminal the tree lists, else the first), and its name (the window's label, else that terminal's).
  // Without `windows` (a Rex that would not say), the blocks are grouped by their `window`.
  function phoneTabs(s) {
    const blocks = (s && Array.isArray(s.blocks)) ? s.blocks : [];
    const byId = new Map(blocks.map(b => [b.id, b]));
    const tabs = [];
    if (Array.isArray(s.windows)) {
      for (const w of s.windows) {
        const ids = (w.panes || []).filter(p => p.t !== false && byId.has(p.b)).map(p => p.b);
        if (!ids.length) continue;
        const open = ids.includes(w.focused) ? w.focused : ids[0];
        tabs.push({id: w.id, label: String(w.label || '') || byId.get(open).label, blocks: ids, open, active: !!w.active});
      }
      // A terminal the view does not place (a race between the two reads) still gets a row.
      const placed = new Set(tabs.flatMap(t => t.blocks));
      for (const b of blocks) if (!placed.has(b.id)) tabs.push({id: b.window || b.id, label: b.label, blocks: [b.id], open: b.id, active: false});
      return tabs;
    }
    const groups = new Map();
    for (const b of blocks) {
      const k = b.window || b.id;
      if (!groups.has(k)) { const t = {id: k, label: b.label, blocks: [], open: b.id, active: false}; groups.set(k, t); tabs.push(t); }
      groups.get(k).blocks.push(b.id);
    }
    return tabs;
  }
  // The tab a terminal belongs to, or null.
  function tabOf(tabs, block) { return tabs.find(t => t.blocks.includes(block)) || null; }
  // A tile's letter: the first letter or digit of a name, upper case, else a dot.
  function tileLetter(name) { const m = String(name || '').match(/[\p{L}\p{N}]/u); return m ? m[0].toUpperCase() : '•'; }
  // The list's search: every word must appear in the tab's or the session's name, case ignored.
  function matchesFilter(query, ...names) {
    const words = String(query || '').toLowerCase().split(/\s+/).filter(Boolean);
    const hay = names.map(n => String(n || '').toLowerCase()).join('\n');
    return words.every(w => hay.includes(w));
  }
  // The name the list's header gives the machine: the first label of a DNS name, nothing for an
  // address or localhost (the page then says rweb).
  function hostLabel(hostname) {
    const h = String(hostname || '');
    if (!h || h === 'localhost' || /^[\d.]+$/.test(h) || h.includes(':') || h.startsWith('[')) return '';
    return h.split('.')[0];
  }

  // A swipe: a quick, clearly sideways stroke of at least SWIPE_MIN px that did not start within
  // SWIPE_EDGE px of the screen's sides (the browser's own back and forward), with no text selected.
  // 1 is towards the next (finger moving left), -1 the previous, 0 none.
  const SWIPE_MIN = 60, SWIPE_EDGE = 24, SWIPE_MAX_MS = 600;
  function swipeDir(x0, y0, x1, y1, ms, width, selecting) {
    const dx = x1 - x0, dy = y1 - y0;
    if (selecting || !(ms >= 0) || ms > SWIPE_MAX_MS) return 0;
    if (x0 < SWIPE_EDGE || (width > 0 && x0 > width - SWIPE_EDGE)) return 0;
    if (Math.abs(dx) < SWIPE_MIN || Math.abs(dx) < 2.5 * Math.abs(dy)) return 0;
    return dx < 0 ? 1 : -1;
  }

  // ---- the arrow joystick, with Rex for iOS's timings (its keyboard settings, 2026-12-05) ----
  // Drag from the joystick's centre past JOY_DEAD px: the arrow of the main direction is pressed at
  // once; held, it repeats after JOY_DELAY_MS, up and down every JOY_UPDOWN_MS, left and right every
  // JOY_LEFTRIGHT_MS. Moving the finger to another direction presses that arrow instead.
  const JOY_DEAD = 12, JOY_DELAY_MS = 500, JOY_UPDOWN_MS = 250, JOY_LEFTRIGHT_MS = 100;
  function joyDir(dx, dy, dead) {
    const d = dead === undefined ? JOY_DEAD : dead;
    if (!(Math.hypot(dx, dy) >= d)) return null;
    if (Math.abs(dx) > Math.abs(dy)) return dx > 0 ? 'arrow_right' : 'arrow_left';
    return dy > 0 ? 'arrow_down' : 'arrow_up';
  }
  function joyInterval(dir) { return dir === 'arrow_left' || dir === 'arrow_right' ? JOY_LEFTRIGHT_MS : JOY_UPDOWN_MS; }
  // How many key events an arrow held for `ms` has sent: the press, then the repeats.
  function joyCount(dir, ms) {
    if (!(ms >= 0)) return 0;
    return 1 + (ms >= JOY_DELAY_MS ? 1 + Math.floor((ms - JOY_DELAY_MS) / joyInterval(dir)) : 0);
  }

  // ---- S4: the live split on tablet and desktop (docs/split-layout.md "Desktop and tablet") ----
  // A pane is drawn live only where it can be read: every terminal pane at least LEGIBLE_PX, at most
  // MAX_LIVE_PANES of them. The glyph is about 0.6 of the font wide and a row 1.2 of it high.
  const LEGIBLE_PX = 9, MAX_LIVE_PANES = 8, SPLIT_HEADER_PX = 20, LAYOUT_SETTINGS = ['auto', 'one'];
  const GLYPH_W = 0.6, ROW_H = 1.2;
  function normalizeLayoutSetting(v) { return LAYOUT_SETTINGS.includes(v) ? v : 'auto'; }
  // The window of session `s` that holds terminal `block`, or null.
  function windowOf(s, block) {
    if (!s || !Array.isArray(s.windows)) return null;
    return s.windows.find(w => (w.panes || []).some(p => p.b === block)) || null;
  }
  // A window's panes in three groups, in Rex's order: tiled, floating (drawn above), minimized (chips).
  function splitPanes(w) {
    const panes = (w && Array.isArray(w.panes)) ? w.panes : [];
    return {tiled: panes.filter(p => !p.f && !p.m), floating: panes.filter(p => p.f && !p.m), minimized: panes.filter(p => p.m)};
  }
  // Floating layers of window `w` in Rex's back-to-front stacking order (0.6.0 C1).
  // Each visible layer gets `z = 10 + rank * 4` (frame at z, pane bodies at z+1, headers at z+2, handles at z+3).
  function floatingLayers(w) {
    const panes = (w && Array.isArray(w.panes)) ? w.panes : [];
    const fl = panes.filter(p => p.f);
    if (!fl.length) return {visible: [], minimized: []};
    const visible = [], minimized = [];
    if (Array.isArray(w.layers) && w.layers.length) {
      let rank = 0;
      for (const l of w.layers) {
        const lp = fl.filter(p => p.y === l.i);
        if (!lp.length) continue;
        if (l.m) minimized.push({i: l.i, b: l.b, m: true, panes: lp});
        else { visible.push({i: l.i, b: l.b, m: false, panes: lp, z: 10 + rank * 4}); rank++; }
      }
      return {visible, minimized};
    }
    let rank = 0;
    const groups = new Map();
    for (const p of fl) {
      const key = typeof p.y === 'number' ? p.y : p.b;
      if (!groups.has(key)) groups.set(key, {i: typeof p.y === 'number' ? p.y : rank + 1, b: p.r, m: !!p.m, panes: []});
      groups.get(key).panes.push(p);
    }
    for (const g of groups.values()) {
      if (g.m) minimized.push(g);
      else { visible.push({...g, z: 10 + rank * 4}); rank++; }
    }
    return {visible, minimized};
  }
  // The font size a grid of cols x rows gets in a box of w x h pixels.
  function fontFor(cols, rows, w, h) {
    if (!(cols > 0 && rows > 0 && w > 0 && h > 0)) return 0;
    return Math.min(w / (GLYPH_W * cols), h / (ROW_H * rows));
  }
  // A pane's rect in pixels on a stage of W x H, a pixel of gutter inside, and its body under the header.
  function paneBox(r, W, H) {
    const x = Math.round(r[0] * W), y = Math.round(r[1] * H);
    const w = Math.round((r[0] + r[2]) * W) - x, h = Math.round((r[1] + r[3]) * H) - y;
    const box = {x: x + 1, y: y + 1, w: Math.max(0, w - 2), h: Math.max(0, h - 2)};
    return {...box, body: {x: box.x, y: box.y + SPLIT_HEADER_PX, w: box.w, h: Math.max(0, box.h - SPLIT_HEADER_PX)}};
  }
  // Whether to draw window `w` as a live split on a W x H stage, and why not. `sizes` maps a block to
  // its grid {cols, rows} where known; a pane not yet known is estimated from a known one, since Rex
  // gives every pane of a window the same cell size: cols / rect width is the window's columns.
  function splitDecision({w, setting, view, kindOk, W, H, sizes}) {
    if (view === 'phone') return {live: false, why: 'phone'};
    if (normalizeLayoutSetting(setting) === 'one') return {live: false, why: 'setting'};
    if (!kindOk) return {live: false, why: 'terminal'};
    const {tiled, floating} = splitPanes(w);
    const visible = [...tiled, ...floating];
    const terms = visible.filter(p => p.t !== false);
    if (visible.length < 2 || terms.length < 1) return {live: false, why: 'single'};
    if (terms.length > MAX_LIVE_PANES) return {live: false, why: 'many'};
    const get = b => (sizes && (sizes.get ? sizes.get(b) : sizes[b])) || null;
    const known = tiled.find(p => p.t !== false && get(p.b) && p.r[2] > 0 && p.r[3] > 0)
      || terms.find(p => get(p.b) && p.r[2] > 0 && p.r[3] > 0);
    if (!known) return {live: false, why: 'unknown'};
    const k = get(known.b), gridCols = k.cols / known.r[2], gridRows = k.rows / known.r[3];
    let min = Infinity;
    for (const p of terms) {
      const g = get(p.b) || {cols: Math.max(1, Math.round(gridCols * p.r[2])), rows: Math.max(1, Math.round(gridRows * p.r[3]))};
      const b = paneBox(p.r, W, H).body;
      min = Math.min(min, fontFor(g.cols, g.rows, b.w, b.h));
    }
    return min >= LEGIBLE_PX ? {live: true, why: '', px: min} : {live: false, why: 'small', px: min};
  }
  // The pane next to `from` in direction dir ('left'|'right'|'up'|'down'): the nearest whose rect lies
  // that way, preferring one that overlaps it across; null at the edge.
  function paneToward(panes, from, dir) {
    const a = panes.find(p => p.b === from); if (!a) return null;
    const [ax, ay, aw, ah] = a.r, eps = 1e-3;
    let best = null, bestKey = null;
    for (const p of panes) {
      if (p.b === from) continue;
      const [x, y, w, h] = p.r;
      let gap, overlap;
      if (dir === 'right') { gap = x - (ax + aw); overlap = Math.min(ay + ah, y + h) - Math.max(ay, y); }
      else if (dir === 'left') { gap = ax - (x + w); overlap = Math.min(ay + ah, y + h) - Math.max(ay, y); }
      else if (dir === 'down') { gap = y - (ay + ah); overlap = Math.min(ax + aw, x + w) - Math.max(ax, x); }
      else if (dir === 'up') { gap = ay - (y + h); overlap = Math.min(ax + aw, x + w) - Math.max(ax, x); }
      else return null;
      if (gap < -eps) continue;
      const key = [overlap > eps ? 0 : 1, Math.round(gap * 1e4), -overlap];
      if (!bestKey || key[0] < bestKey[0] || (key[0] === bestKey[0] && (key[1] < bestKey[1] || (key[1] === bestKey[1] && key[2] < bestKey[2])))) { best = p; bestKey = key; }
    }
    return best ? best.b : null;
  }
  // S6: a split's two sides in the window ([x, y, w, h] fractions); `v` splits top and bottom.
  function splitSideRects(sp) {
    const [x, y, w, h] = sp.r, q = sp.ratio;
    return sp.v ? [[x, y, w, h * q], [x, y + h * q, w, h * (1 - q)]] : [[x, y, w * q, h], [x + w * q, y, w * (1 - q), h]];
  }
  // A pane on each side of split `sp`, for `session.resize_pane` (Rex finds the innermost split with one
  // on each side, which is `sp` itself: a deeper split lies within one side). Null when a side has none.
  function splitSides(sp, panes) {
    const inside = (p, r) => { const cx = p.r[0] + p.r[2] / 2, cy = p.r[1] + p.r[3] / 2; return cx > r[0] && cx < r[0] + r[2] && cy > r[1] && cy < r[1] + r[3]; };
    const [rb, ra] = splitSideRects(sp);
    const before = panes.find(p => inside(p, rb)), after = panes.find(p => inside(p, ra));
    return before && after ? {before: before.b, after: after.b} : null;
  }
  // After a split or a border moved from this page (owner, 2026-12-05): rweb asks Rex to size the panes
  // the change touched to their new rects, as Rex.app does when it shows the window. The window's grid
  // (columns and rows for its whole area) comes from a pane of known size before the change: Rex gives
  // every pane of a window the same cell size. Null when no pane's size is known.
  function windowGrid(w, sizes) {
    const get = b => (sizes && (sizes.get ? sizes.get(b) : sizes[b])) || null;
    const sp = splitPanes(w);
    const p = [...sp.tiled, ...sp.floating].find(q => q.t !== false && get(q.b) && q.r[2] > 0 && q.r[3] > 0);
    if (!p) return null;
    const k = get(p.b);
    return {cols: k.cols / p.r[2], rows: k.rows / p.r[3]};
  }
  // Each visible pane's rect (tiled and floating), to compare with the window after the change.
  function paneRects(w) {
    const m = {}, sp = splitPanes(w);
    for (const p of [...sp.tiled, ...sp.floating]) m[p.b] = p.r.slice();
    return m;
  }
  // The sizes to ask for: every visible terminal pane of `w` that is new or whose rect moved since
  // `before`, at the old grid's columns and rows for its new rect (rounded down, within the protocol's bounds).
  function paneSizeRequests(before, w, grid) {
    if (!w || !grid || !(grid.cols > 0 && grid.rows > 0)) return [];
    const same = (a, b) => Array.isArray(a) && a.length === b.length && a.every((v, i) => Math.abs(v - b[i]) < 1e-4);
    const out = [], sp = splitPanes(w);
    for (const p of [...sp.tiled, ...sp.floating]) {
      if (p.t === false || same(before[p.b], p.r)) continue;
      const cols = Math.max(2, Math.min(PANE_MAX_CELLS, Math.floor(grid.cols * p.r[2])));
      const rows = Math.max(1, Math.min(PANE_MAX_CELLS, Math.floor(grid.rows * p.r[3])));
      out.push({b: p.b, cols, rows});
    }
    return out;
  }
  const PANE_MAX_CELLS = 1000;                // protocol.zig max_cols_rows
  // The border's handle on a W x H stage: a strip `grip` px wide centred on the border.
  function borderBox(sp, W, H, grip) {
    const [x, y, w, h] = sp.r, q = sp.ratio, g = grip || 8;
    return sp.v
      ? {x: Math.round(x * W), y: Math.round((y + h * q) * H - g / 2), w: Math.round(w * W), h: g}
      : {x: Math.round((x + w * q) * W - g / 2), y: Math.round(y * H), w: g, h: Math.round(h * H)};
  }
  // The ratio a drag to pixel position `pos` (x, or y for `v`) asks for, kept 5 % from either edge.
  function dragRatio(sp, pos, W, H) {
    const [x, y, w, h] = sp.r;
    const q = sp.v ? (pos / H - y) / h : (pos / W - x) / w;
    if (!Number.isFinite(q)) return 0.5;
    return Math.round(Math.min(0.95, Math.max(0.05, q)) * 1000) / 1000;
  }
  // The pane to start enlarged on when a window is opened: Rex's own zoom, else none.
  // Going to the phone's terminal screen: what to do with the history entry the page is on. A reload keeps
  // `history.state`, so the entry under the page may already say 'term' while the list shows (a stale entry)
  // or because the terminal is being reopened at load (the entry below it is the list). Pushing a second
  // 'term' entry there would make back land on 'term' and stay on the terminal.
  //   'show': reopened at load on a 'term' entry; push nothing.
  //   'replace-push': a stale 'term' under the list; make it the list, then push.
  //   'push': otherwise; with restoring and no rweb state, the caller first marks the entry as the list.
  function phoneTermStep(stateRweb, restoring) {
    if (stateRweb === 'term') return restoring ? 'show' : 'replace-push';
    return 'push';
  }
  // ---- 0.6.0 C2, C3, C4: moving panes/tabs, floating layer geometry, and following Rex focus ----
  // Drop zone for dragging a pane header onto another pane's box: edges (outer 25 %) move, centre swaps.
  function dropZone(x, y, box) {
    if (!box || !(box.w > 0 && box.h > 0)) return null;
    const u = (x - box.x) / box.w, v = (y - box.y) / box.h;
    if (!(u >= 0 && u <= 1 && v >= 0 && v <= 1)) return null;
    if (u >= 0.25 && u <= 0.75 && v >= 0.25 && v <= 0.75) return 'center';
    const dLeft = u, dRight = 1 - u, dTop = v, dBottom = 1 - v;
    const m = Math.min(dLeft, dRight, dTop, dBottom);
    if (m === dLeft) return 'left';
    if (m === dRight) return 'right';
    if (m === dTop) return 'top';
    return 'bottom';
  }
  function dropHighlightBox(box, zone) {
    if (!box || !zone) return null;
    if (zone === 'center') return {x: box.x, y: box.y, w: box.w, h: box.h};
    if (zone === 'left') return {x: box.x, y: box.y, w: Math.round(box.w / 2), h: box.h};
    if (zone === 'right') return {x: box.x + Math.round(box.w / 2), y: box.y, w: box.w - Math.round(box.w / 2), h: box.h};
    if (zone === 'top') return {x: box.x, y: box.y, w: box.w, h: Math.round(box.h / 2)};
    if (zone === 'bottom') return {x: box.x, y: box.y + Math.round(box.h / 2), w: box.w, h: box.h - Math.round(box.h / 2)};
    return null;
  }
  // Target `{window, before}` for dragging `draggedWin` onto `dropWin` (`afterHalf`: drop after `dropWin`),
  // given the session's unique window ids in order. Null when the move is a no-op.
  function tabReorderTarget(windowIds, draggedWin, dropWin, afterHalf) {
    if (!Array.isArray(windowIds) || !draggedWin || !dropWin || draggedWin === dropWin) return null;
    const from = windowIds.indexOf(draggedWin), to = windowIds.indexOf(dropWin);
    if (from < 0 || to < 0) return null;
    const beforeIdx = afterHalf ? to + 1 : to;
    if (beforeIdx === from || beforeIdx === from + 1) return null;
    return {window: draggedWin, before: beforeIdx < windowIds.length ? windowIds[beforeIdx] : null};
  }
  const LAYER_MIN_SPAN = 0.05;
  function round3(n) { return Math.round(n * 1000) / 1000; }
  function clampLayerBounds(b) {
    const raw = Array.isArray(b) && b.length === 4 ? b.map(Number) : [0.15, 0.1, 0.7, 0.75];
    let w = Number.isFinite(raw[2]) ? Math.min(1, Math.max(LAYER_MIN_SPAN, raw[2])) : 0.7;
    let h = Number.isFinite(raw[3]) ? Math.min(1, Math.max(LAYER_MIN_SPAN, raw[3])) : 0.75;
    w = round3(w); h = round3(h);
    let x = Number.isFinite(raw[0]) ? Math.min(1 - w, Math.max(0, raw[0])) : 0.15;
    let y = Number.isFinite(raw[1]) ? Math.min(1 - h, Math.max(0, raw[1])) : 0.1;
    x = Math.min(round3(1 - w), Math.max(0, round3(x)));
    y = Math.min(round3(1 - h), Math.max(0, round3(y)));
    if (x + w > 1) w = round3(Math.max(LAYER_MIN_SPAN, 1 - x));
    if (y + h > 1) h = round3(Math.max(LAYER_MIN_SPAN, 1 - y));
    return [x, y, w, h];
  }
  function moveLayerBounds(b, dxFrac, dyFrac) {
    const c = clampLayerBounds(b);
    return clampLayerBounds([c[0] + (Number(dxFrac) || 0), c[1] + (Number(dyFrac) || 0), c[2], c[3]]);
  }
  function resizeLayerBounds(b, dxFrac, dyFrac) {
    const c = clampLayerBounds(b);
    const maxW = Math.max(LAYER_MIN_SPAN, round3(1 - c[0]));
    const maxH = Math.max(LAYER_MIN_SPAN, round3(1 - c[1]));
    const nw = Math.min(maxW, Math.max(LAYER_MIN_SPAN, c[2] + (Number(dxFrac) || 0)));
    const nh = Math.min(maxH, Math.max(LAYER_MIN_SPAN, c[3] + (Number(dyFrac) || 0)));
    return clampLayerBounds([c[0], c[1], nw, nh]);
  }
  // C4: opt-in following of focus moved in another Rex client.
  const FOLLOW_TYPING_GUARD_MS = 1000;
  function sessionFocusedBlock(ses) {
    if (!ses || !Array.isArray(ses.windows) || !ses.windows.length) return null;
    const w = ses.windows.find(x => x.active) || ses.windows[0];
    if (!w || !w.focused) return null;
    const blocks = Array.isArray(ses.blocks) ? ses.blocks : [];
    return blocks.some(b => b.id === w.focused) ? w.focused : null;
  }
  function followFocusDecision({enabled, prevTree, nextTree, current, ownFocus, lastKeyMs, nowMs}) {
    if (!enabled || !current || !Array.isArray(nextTree)) return {act: 'none'};
    const nextSes = nextTree.find(s => s.id === current.session);
    if (!nextSes) return {act: 'none'};
    const prevSes = Array.isArray(prevTree) ? prevTree.find(s => s.id === current.session) : null;
    const prevTarget = sessionFocusedBlock(prevSes);
    const nextTarget = sessionFocusedBlock(nextSes);
    if (!nextTarget || nextTarget === current.block || nextTarget === prevTarget) return {act: 'none'};
    if (ownFocus && ownFocus.session === current.session && ownFocus.block === nextTarget && (nowMs - ownFocus.at) < 3000) {
      return {act: 'none', clearOwn: true};
    }
    if (Number.isFinite(lastKeyMs) && lastKeyMs > 0 && (nowMs - lastKeyMs) < FOLLOW_TYPING_GUARD_MS) {
      return {act: 'notice', session: current.session, block: nextTarget};
    }
    return {act: 'switch', session: current.session, block: nextTarget};
  }
  function rexZoom(w) { return (w && (w.zoomed || w.tiled_zoomed)) || null; }

  const api = {KEY_TAP_SLOP, isKeyTap, mergeKeyMods, REX_THEMES, THEME_MODES, THEME_LABELS, normalizeThemeMode, nextThemeMode, parseHexRgb, deriveRexChrome, ALERT_COOLDOWN_MS, cleanAlertText, alertKey, detailLabel, alertSummary, alertCooldownOk, pageTitle, shouldFireAlert, isWinPath, isRootPath, joinPath, parentOf, shortDirPath, shortPwd, isJumpPath, linkStep, LINK_START, waitText, looksLikeRweb, tokenModeFrom, tokenModeFromPath, sameTerm, keepTurning, LOGO_IDLE_MS, holdView, stillView, aboutTerm, openRefusal, openRetryDelay, OPEN_RETRY_MAX_MS, partitionUploads, uploadOnSocketClose, uploadPutOutcome, snake, modsString, keyObject, ctrlText, applyLatched, editsBetween, editBytes, lastLines, tapLine, selectedRange, selectedText, ROW_MAIN, ROW_MORE, clampFont, fitScale, stripReplies, dragMode, dragRows, scrollKeys, cleanPaste, isPasteInput, commitIsPaste, COMMIT_TYPE_MAX, utf8Length, pasteRefusal, PASTE_MAX_BYTES, MESSAGE_MAX_BYTES, pastePreview, PREVIEW_MAX_CHARS, cleanClip, copyView, COPY_MAX_LINES, pickTerm, debugOn, updateVersion, pageVersion, releaseUrl, FONT_MIN, FONT_MAX, FONT_DEFAULT, VIEW_SETTINGS, VIEW_LABELS, PHONE_MAX_SHORT, NARROW_MAX, normalizeViewSetting, nextViewSetting, viewMode, viewLayout, listOpenAtStart, phoneTabs, tabOf, tileLetter, matchesFilter, hostLabel, swipeDir, SWIPE_MIN, SWIPE_EDGE, SWIPE_MAX_MS, joyDir, joyInterval, joyCount, JOY_DEAD, JOY_DELAY_MS, JOY_UPDOWN_MS, JOY_LEFTRIGHT_MS, LEGIBLE_PX, MAX_LIVE_PANES, SPLIT_HEADER_PX, LAYOUT_SETTINGS, normalizeLayoutSetting, windowOf, splitPanes, floatingLayers, fontFor, paneBox, splitDecision, paneToward, rexZoom, phoneTermStep, splitSideRects, splitSides, borderBox, dragRatio, windowGrid, paneRects, paneSizeRequests, dropZone, dropHighlightBox, tabReorderTarget, LAYER_MIN_SPAN, clampLayerBounds, moveLayerBounds, resizeLayerBounds, FOLLOW_TYPING_GUARD_MS, sessionFocusedBlock, followFocusDecision};
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.RwebKeys = api;
})(typeof window !== 'undefined' ? window : globalThis);
