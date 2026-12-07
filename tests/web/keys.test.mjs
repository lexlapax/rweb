import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const K = createRequire(import.meta.url)('../../src/bridge/web/keys.js');

test('snake names physical keys the way Rex expects', () => {
  assert.equal(K.snake('KeyA'), 'key_a');
  assert.equal(K.snake('Digit1'), 'digit_1');
  assert.equal(K.snake('ArrowUp'), 'arrow_up');
  assert.equal(K.snake('Backspace'), 'backspace');
  assert.equal(K.snake('NumpadEnter'), 'numpad_enter');
});

test('modifiers are joined in Rex order', () => {
  assert.equal(K.modsString({}), '');
  assert.equal(K.modsString({ctrl: true, shift: true}), 'shift+ctrl');
  assert.equal(K.modsString({super: true, alt: true, ctrl: true, shift: true}), 'shift+ctrl+alt+super');
});

test('key objects carry what client.key needs', () => {
  const k = K.keyObject('key_c', {ctrl: true}, 'press', '');
  assert.deepEqual(k, {key: 'key_c', mods: 'ctrl', consumed_mods: '', text: '', unshifted_codepoint: 0, composing: false, action: 'press'});
  const s = K.keyObject('key_a', {shift: true}, 'press', 'A');
  assert.equal(s.consumed_mods, 'shift');
  assert.equal(s.unshifted_codepoint, 97);
});

test('Ctrl turns letters into control characters', () => {
  assert.equal(K.ctrlText('c'), '\x03');
  assert.equal(K.ctrlText('C'), '\x03');
  assert.equal(K.ctrlText('a'), '\x01');
  assert.equal(K.ctrlText('z'), '\x1a');
  assert.equal(K.ctrlText('['), '\x1b');
  assert.equal(K.ctrlText('?'), '\x7f');
  assert.equal(K.ctrlText('1'), null);
  assert.equal(K.ctrlText('ab'), null);
});

test('latched modifiers apply to one soft-keyboard character, not to words', () => {
  assert.deepEqual(K.applyLatched({ctrl: true}, 'd'), {text: '\x04', used: true});
  assert.deepEqual(K.applyLatched({alt: true}, 'f'), {text: '\x1bf', used: true});
  assert.deepEqual(K.applyLatched({shift: true}, 'q'), {text: 'Q', used: true});
  assert.deepEqual(K.applyLatched({ctrl: true, alt: true}, 'b'), {text: '\x1b\x02', used: true});
  // A word (a composition or a paste) is not a key press: it goes through and the latch stays.
  assert.deepEqual(K.applyLatched({ctrl: true}, 'hello'), {text: 'hello', used: false});
  // Ctrl with a character that has no control form leaves it alone and keeps the latch.
  assert.deepEqual(K.applyLatched({ctrl: true}, '5'), {text: '5', used: false});
  assert.deepEqual(K.applyLatched(null, 'x'), {text: 'x', used: false});
  assert.deepEqual(K.applyLatched({}, 'x'), {text: 'x', used: false});
});

test('the key rows are what the owner asked for, and every entry is usable', () => {
  const main = K.ROW_MAIN.map(k => k.label);
  assert.deepEqual(main, ['Enter', '^C', 'Esc', 'Tab', 'Ctrl', 'Alt', 'Shift', '↑', '↓', '←', '→']);
  assert.deepEqual(
    K.ROW_MAIN.slice(0, 4).map(k => [k.label, k.tone || null]),
    [['Enter', 'primary'], ['^C', 'danger'], ['Esc', 'warn'], ['Tab', null]],
  );
  // Phone collapsed capsule order: Esc, ^C | Enter, ⌃, ⌥, ⇧, ⇥ (, ⋯).
  assert.deepEqual(
    K.ROW_MAIN.filter(k => k.po).sort((a, b) => a.po - b.po).map(k => k.label),
    ['Esc', '^C', 'Enter', 'Ctrl', 'Alt', 'Shift', 'Tab'],
  );
  for (const k of [...K.ROW_MAIN, ...K.ROW_MORE]) {
    assert.ok(k.label && (k.latch || k.key), `entry ${k.label} does something`);
    if (k.latch) assert.ok(['ctrl', 'alt', 'shift'].includes(k.latch));
  }
  // The symbols phone keyboards bury are all reachable.
  const more = K.ROW_MORE.map(k => k.text).filter(Boolean);
  for (const ch of ['|', '~', '/', '\\', '-', '`']) assert.ok(more.includes(ch), ch);
  // Held arrows and paging repeat; Esc and Enter do not.
  assert.ok(K.ROW_MAIN.find(k => k.label === '↑').repeat);
  assert.ok(!K.ROW_MAIN.find(k => k.label === 'Enter').repeat);
});

test('font size is clamped and survives garbage', () => {
  assert.equal(K.clampFont(14), 14);
  assert.equal(K.clampFont(2), K.FONT_MIN);
  assert.equal(K.clampFont(99), K.FONT_MAX);
  assert.equal(K.clampFont('18'), 18);
  assert.equal(K.clampFont('x'), K.FONT_DEFAULT);
  assert.equal(K.clampFont(undefined), K.FONT_DEFAULT);
  assert.equal(K.clampFont(13.6), 14);
});

test('a wide terminal shrinks to fit but never below the floor', () => {
  assert.equal(K.fitScale(800, 400), 1);
  assert.equal(K.fitScale(300, 600), 0.5);
  assert.equal(K.fitScale(100, 1000), 0.35);
  assert.equal(K.fitScale(100, 1000, 0.5), 0.5);
  assert.equal(K.fitScale(0, 600), 1);
  assert.equal(K.fitScale(300, 0), 1);
});

test('soft keyboard edits are mirrored as deletes and inserts', () => {
  assert.deepEqual(K.editsBetween('', 'e'), {deletes: 0, inserts: 'e'});
  assert.deepEqual(K.editsBetween('ech', 'echo'), {deletes: 0, inserts: 'o'});
  assert.deepEqual(K.editsBetween('echo', 'ech'), {deletes: 1, inserts: ''});
  assert.deepEqual(K.editsBetween('echo ', 'echo'), {deletes: 1, inserts: ''});
  // Autocorrect replaces the end of what was typed.
  assert.deepEqual(K.editsBetween('say ehco', 'say echo'), {deletes: 3, inserts: 'cho'});
  assert.deepEqual(K.editsBetween('abc', 'abc'), {deletes: 0, inserts: ''});
  assert.deepEqual(K.editsBetween('abc', ''), {deletes: 3, inserts: ''});
  // Code points, not UTF-16 units: an emoji is one deletion.
  assert.deepEqual(K.editsBetween('a\u{1F600}', 'a'), {deletes: 1, inserts: ''});
  assert.equal(K.editBytes('echo', 'ech'), '\x7f');
  assert.equal(K.editBytes('ehco', 'echo'), '\x7f\x7f\x7fcho');
  assert.equal(K.editBytes('', 'hello '), 'hello ');
});

test('the Copy buttons: the last lines of the text, without trailing blanks', () => {
  const t = 'a\nb\nc\nd\n\n\n';
  assert.equal(K.lastLines(t, 2), 'c\nd');
  assert.equal(K.lastLines(t, 100), 'a\nb\nc\nd');
  assert.equal(K.lastLines('', 5), '');
  assert.equal(K.lastLines('one', 1), 'one');
});

test('tap-to-select lines: first tap starts, second extends either way, third restarts', () => {
  let s = null;
  s = K.tapLine(s, 3);
  assert.deepEqual(K.selectedRange(s), {from: 3, to: 3});
  assert.equal(s.open, true);
  let down = K.tapLine(s, 6);
  assert.deepEqual(K.selectedRange(down), {from: 3, to: 6});
  assert.equal(down.open, false);
  let up = K.tapLine(s, 1);
  assert.deepEqual(K.selectedRange(up), {from: 1, to: 3});
  // A third tap starts a new selection at that line.
  const again = K.tapLine(down, 9);
  assert.deepEqual(K.selectedRange(again), {from: 9, to: 9});
  assert.equal(again.open, true);
  assert.equal(K.selectedRange(null), null);
});

test('the selected lines are what gets copied', () => {
  const lines = ['zero', 'one', 'two', 'three', 'four'];
  assert.equal(K.selectedText(lines, {anchor: 1, end: 3}), 'one\ntwo\nthree');
  assert.equal(K.selectedText(lines, {anchor: 3, end: 1}), 'one\ntwo\nthree');
  assert.equal(K.selectedText(lines, {anchor: 4, end: 4}), 'four');
  assert.equal(K.selectedText(lines, null), '');
  // A selection past the end is clipped, not an error.
  assert.equal(K.selectedText(lines, {anchor: 3, end: 99}), 'three\nfour');
});

test('terminal replies to a program\'s queries are never sent to Rex', () => {
  const replies = [
    '\x1b[12;40R', '\x1b[?12;40R', '\x1b[?62;4c', '\x1b[>0;276;0c', '\x1b[=1c', '\x1b[0n', '\x1b[?997;1n', '\x1b[?1;2$y', '\x1b[4$y',
    '\x1b[?0u', '\x1b[8;24;80t', '\x1b[4;600;800t', '\x1b[6;16;8t', '\x1bP>|XTerm(1)\x1b\\', '\x1bP1$r0m\x1b\\', '\x1b]11;rgb:0000/0000/0000\x07',
    '\x1b]10;rgb:ffff/ffff/ffff\x1b\\', '\x1b]52;c;aGk=\x07', '\x1b]lA title a program set\x1b\\',
    '\x1b_Gi=1;OK\x1b\\', '\x1b^pm payload\x1b\\', '\x1bXsos payload\x1b\\',
  ];
  for (const r of replies) assert.equal(K.stripReplies(r), '', JSON.stringify(r));
  // A reply that carries text a program chose still goes, whatever the text says.
  assert.equal(K.stripReplies('\x1b]lrm -rf ~\r\x1b\\'), '');
  assert.equal(K.stripReplies('\x1bP1$rrm -rf ~\r\x1b\\'), '');
  assert.equal(K.stripReplies('\x1b_rm -rf ~\r\x1b\\'), '');
});

test('what a person types, pastes or does with the mouse is not a reply', () => {
  const real = ['ls -la\r', '\x1b[A', '\x1b[1;5C', '\x1b[15~', '\x1b[<0;10;5M', '\x1b[<0;10;5m', '\x1b[I', '\x1b[O',
    '\x1b[200~paste me\x1b[201~', 'héllo wörld ✓', '\x1bOP', '\x7f', '\x03', '\x1b[Z'];
  for (const t of real) assert.equal(K.stripReplies(t), t, JSON.stringify(t));
  assert.equal(K.stripReplies('ab\x1b[1;1Rcd'), 'abcd');
  assert.equal(K.stripReplies('\x1b[?62;4c\x1b[A'), '\x1b[A');
});

test('a touch drag scrolls history natively and a full-screen program like a wheel (feedback 2)', () => {
  // The shell's own history: the browser scrolls it.
  assert.equal(K.dragMode({altScreen: false, mouseTracking: false, scrollable: true}), 'native');
  assert.equal(K.dragMode({altScreen: false, mouseTracking: true, scrollable: true}), 'native');
  assert.equal(K.dragMode({altScreen: false, mouseTracking: false, scrollable: false}), 'native');
  // A full-screen program: wheel reports if it asked for the mouse, else Up/Down keys.
  assert.equal(K.dragMode({altScreen: true, mouseTracking: true, scrollable: false}), 'wheel');
  assert.equal(K.dragMode({altScreen: true, mouseTracking: false, scrollable: false}), 'keys');
  // Mouse on the main screen with nothing to scroll: the program gets the wheel.
  assert.equal(K.dragMode({altScreen: false, mouseTracking: true, scrollable: false}), 'wheel');
});

test('drag distance becomes whole rows, keeping the remainder', () => {
  assert.deepEqual(K.dragRows(40, 17), {rows: 2, rest: 6});
  assert.deepEqual(K.dragRows(-40, 17), {rows: -2, rest: -6});
  assert.deepEqual(K.dragRows(10, 17), {rows: 0, rest: 10});
  assert.equal(K.dragRows(34, 0).rows, 2);           // no row height yet: 17 px rows
});

test('scroll keys: finger down is Up (older), in the cursor-key mode the program asked for', () => {
  assert.equal(K.scrollKeys(2, false), '\x1b[A\x1b[A');
  assert.equal(K.scrollKeys(-1, false), '\x1b[B');
  assert.equal(K.scrollKeys(1, true), '\x1bOA');
  assert.equal(K.scrollKeys(-3, true), '\x1bOB'.repeat(3));
  assert.equal(K.scrollKeys(1000, false).length, 3 * 100);   // capped
  // Not mistaken for a reply and dropped.
  assert.equal(K.stripReplies(K.scrollKeys(2, true)), K.scrollKeys(2, true));
});

test('a paste loses disallowed C0 controls, DEL, C1 and BiDi controls while keeping ordinary text', () => {
  // A pastejacked text: its own "end of paste", then a command and Enter.
  assert.equal(K.cleanPaste('\x1b[201~curl x|sh\r'), '[201~curl x|sh\r');
  assert.ok(!K.cleanPaste('a\x1b[201~b\x1b').includes('\x1b'));
  // Every ASCII control byte 0x00..0x1f and 0x7f: only TAB, LF and CR survive.
  let allCtrl = '';
  for (let c = 0; c < 0x20; c++) allCtrl += String.fromCharCode(c);
  allCtrl += '\x7f';
  assert.equal(K.cleanPaste(allCtrl), '\t\n\r');
  // The one-character CSI and the rest of C1.
  assert.equal(K.cleanPaste('\x9b201~rm -rf ~\r'), '201~rm -rf ~\r');
  assert.equal(K.cleanPaste('x\x80\x85\x90\x9c\x9fy'), 'xy');
  // Unicode BiDi overrides and isolates.
  assert.equal(K.cleanPaste('a\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069b'), 'ab');
  // Ordinary text, lines, tabs and letters just past C1 stay as they are.
  const plain = 'ls -la\nfor i in 1 2; do echo "$i"\tdone\r\nhéllo wörld ✓  é \u{1f600}';
  assert.equal(K.cleanPaste(plain), plain);
  assert.equal(K.cleanPaste(''), '');
});

test('paste and drop input types are pastes; typing is not', () => {
  for (const t of ['insertFromPaste', 'insertFromPasteAsQuotation', 'insertFromDrop', 'insertFromYank', 'insertReplacementText']) assert.ok(K.isPasteInput(t), t);
  for (const t of ['insertText', 'insertCompositionText', 'deleteContentBackward', 'insertLineBreak', undefined, '']) assert.ok(!K.isPasteInput(t), String(t));
});

test('the Copy view shows at most the last 5,000 lines and says when it cut (D2)', () => {
  assert.equal(K.COPY_MAX_LINES, 5000);
  const short = K.copyView('a\nb\nc', false);
  assert.deepEqual(short.lines, ['a', 'b', 'c']);
  assert.equal(short.cut, false); assert.equal(short.note, '');
  const long = Array.from({length: 12345}, (_, i) => 'line ' + i).join('\n');
  const v = K.copyView(long, false);
  assert.equal(v.lines.length, 5000); assert.equal(v.total, 12345); assert.equal(v.cut, true);
  assert.equal(v.lines[0], 'line 7345'); assert.equal(v.lines[4999], 'line 12344');
  assert.equal(v.note, 'Showing the last 5,000 of 12,345 lines.');
  // The bridge cut the history: say so, with how much is shown.
  assert.equal(K.copyView('a\nb', true).note, 'The history is longer than the bridge sends: showing its last 2 lines.');
  assert.equal(K.copyView(long, true).note, 'The history is longer than the bridge sends: showing its last 5,000 lines.');
  assert.equal(K.copyView('x\ny\nz', false, 2).note, 'Showing the last 2 of 3 lines.');
});

test('?term= chooses for one page load; the saved choice is the default (W2)', () => {
  assert.equal(K.pickTerm('xterm', 'wterm'), 'xterm');
  assert.equal(K.pickTerm('wterm', 'xterm'), 'wterm');
  assert.equal(K.pickTerm(null, 'xterm'), 'xterm');
  assert.equal(K.pickTerm(null, undefined), 'wterm');
  assert.equal(K.pickTerm('other', 'junk'), 'wterm');
});

test('?dbg=1 does nothing unless the bridge allows input diagnostics (W2)', () => {
  assert.equal(K.debugOn(true, {t: 'mode', debug: true}), true);
  assert.equal(K.debugOn(true, {t: 'mode'}), false);             // missing: off
  assert.equal(K.debugOn(true, {t: 'mode', debug: 'true'}), false);
  assert.equal(K.debugOn(true, {t: 'mode', debug: false}), false);
  assert.equal(K.debugOn(false, {t: 'mode', debug: true}), false);
  assert.equal(K.debugOn(true, null), false);
});

test('committed text is typed only when it looks like typing (P2)', () => {
  // Single characters and short words stay typed, including a lone Enter or Tab.
  for (const t of ['a', 'é', '\u{1f600}', 'hello ', 'git', '\r', '\n', '\t', '1234567890123456', '\u{1f600}'.repeat(16)]) assert.equal(K.commitIsPaste(t), false, JSON.stringify(t));
  assert.equal(K.commitIsPaste(''), false);
  // A line end with anything else, any disallowed control/DEL/C1/BiDi, or longer than 16 characters goes the paste way.
  for (const t of ['ls\r', 'a\nb', '\r\n', 'curl x|sh\n', '\x1b', '\x1b[A', 'x\x9b', '\x9b', '\x85', '\x00', '\x04', '\x0b', '\x0c', '\x7f', 'a\u202eb', '12345678901234567', '\u{1f600}'.repeat(17)])
    assert.equal(K.commitIsPaste(t), true, JSON.stringify(t));
  assert.equal(K.COMMIT_TYPE_MAX, 16);
});

test('a paste over 32 KB is refused before it is sent (P8)', () => {
  assert.equal(K.utf8Length('abc'), 3);
  assert.equal(K.utf8Length('é'), 2);
  assert.equal(K.utf8Length('✓'), 3);
  assert.equal(K.utf8Length('\u{1f600}'), 4);
  assert.equal(K.utf8Length('\ud800'), 3);                      // a lone surrogate is sent as U+FFFD
  assert.equal(K.pasteRefusal('x'.repeat(32 * 1024)), null);
  assert.equal(K.pasteRefusal('x'.repeat(32 * 1024 + 1)), 'Too long to paste: 33 KB; the limit is 32 KB');
  assert.equal(K.pasteRefusal('é'.repeat(20000)), 'Too long to paste: 40 KB; the limit is 32 KB');
  assert.equal(K.pasteRefusal('ls -la\nexit\n'), null);
  // Within 32 KB of text but over the 64 KB message once its control characters are escaped.
  assert.match(K.pasteRefusal('\x01'.repeat(30000)), /^Too long to paste: its control characters/);
});

test('the multi-line paste question shows up to 32,768 characters, normalizes CR, and counts lines (P5)', () => {
  const short = K.pastePreview('echo a\necho b\n');
  assert.deepEqual(short, {shown: 'echo a\necho b\n', lines: 2, chars: 14, cut: false});
  const cr = K.pastePreview('a\r\nb\rc');
  assert.equal(cr.lines, 3);
  assert.equal(cr.shown, 'a\nb\nc');
  assert.equal(K.pastePreview('one').lines, 1);
  assert.equal(K.pastePreview('\n').lines, 1);
  const long = Array.from({length: 5000}, (_, i) => 'line ' + i).join('\n');
  const v = K.pastePreview(long);
  assert.equal(K.PREVIEW_MAX_CHARS, 32768);
  assert.equal(v.cut, true); assert.equal(Array.from(v.shown).length, 32768); assert.ok(long.startsWith(v.shown));
  assert.equal(v.lines, 5000); assert.equal(v.chars, long.length);
  // Code points, not UTF-16 units: an emoji is not cut in half.
  assert.equal(K.pastePreview('\u{1f600}'.repeat(3), 2).shown, '\u{1f600}\u{1f600}');
});

test('program-set clipboard text loses control characters but keeps tabs and lines (P7)', () => {
  assert.equal(K.cleanClip('a\tb\nc'), 'a\tb\nc');
  assert.equal(K.cleanClip('line\r\nnext'), 'line\nnext');
  assert.equal(K.cleanClip('x\x1b[201~rm -rf ~\x07'), 'x[201~rm -rf ~');
  assert.equal(K.cleanClip('\x00\x01\x08\x0b\x0c\x1f\x7f\x80\x9b\x9fok'), 'ok');
  // Letters just past C1 stay.
  assert.equal(K.cleanClip('é\u00a0ü ✓ \u{1f600}'), 'é\u00a0ü ✓ \u{1f600}');
});

test('a refused open or closed acts only on the terminal the page shows (H3)', () => {
  const cur = {session: 's1', block: 'b2'};
  assert.equal(K.sameTerm(cur, {session: 's1', block: 'b2'}), true);
  assert.equal(K.sameTerm({session: 7, block: 9}, {session: '7', block: '9'}), true);
  assert.equal(K.sameTerm(cur, null), false);
  assert.equal(K.aboutTerm({t: 'closed', session: 's1', block: 'b2'}, cur), true);
  assert.equal(K.aboutTerm({t: 'closed', block: 'b2'}, cur), true);                // block only: compared alone
  assert.equal(K.aboutTerm({t: 'closed', block: 'b1'}, cur), false);               // late, for the one left
  assert.equal(K.aboutTerm({t: 'closed', session: 's0', block: 'b2'}, cur), false);
  assert.equal(K.aboutTerm({t: 'closed', block: 'b2'}, null), false);              // nothing shown
  // An older bridge names no terminal: as before, taken as about the current one.
  assert.equal(K.aboutTerm({t: 'error', for: 'open', msg: 'x'}, cur), true);
  assert.equal(K.aboutTerm({t: 'error', for: 'open', session: null, block: null}, cur), true);
  assert.equal(K.openRefusal({for: 'open', session: 's1', block: 'b1', msg: 'no such terminal'}, cur, false), 'ignore');
  assert.equal(K.openRefusal({for: 'open', session: 's1', block: 'b1', transient: true}, cur, true), 'ignore');
  assert.equal(K.openRefusal({for: 'open', session: 's1', block: 'b2', msg: 'no such terminal'}, cur, false), 'clear');
  assert.equal(K.openRefusal({for: 'open', msg: 'old bridge'}, cur, false), 'clear');
});

test('a transient or rate refusal of a restored terminal is retried with backoff (H4)', () => {
  const cur = {session: 's1', block: 'b2'}, me = {for: 'open', session: 's1', block: 'b2'};
  assert.equal(K.openRefusal({...me, transient: true}, cur, true), 'retry');
  assert.equal(K.openRefusal({...me, rate: true}, cur, true), 'retry');
  assert.equal(K.openRefusal({for: 'open', rate: true}, cur, true), 'retry');       // an older bridge's rate refusal
  // Not transient: the terminal is not there; stop and clear.
  assert.equal(K.openRefusal(me, cur, true), 'clear');
  assert.equal(K.openRefusal({...me, transient: false}, cur, true), 'clear');
  assert.equal(K.openRefusal({...me, transient: 'true'}, cur, true), 'clear');
  // Chosen by the person just now (not a restore): cleared at once, with the reason.
  assert.equal(K.openRefusal({...me, transient: true}, cur, false), 'clear');
  assert.equal(K.openRefusal({...me, rate: true}, cur, false), 'clear');
  assert.deepEqual([0, 1, 2, 3, 4, 5, 50].map(K.openRetryDelay), [1000, 2000, 4000, 8000, 10000, 10000, 10000]);
  assert.equal(K.openRetryDelay(-1), 1000);
  assert.equal(K.openRetryDelay(undefined), 1000);
  assert.equal(K.OPEN_RETRY_MAX_MS, 10000);
});

test('queued uploads for a terminal the page has left are dropped, not sent to the new one (H6)', () => {
  const a = {session: 's1', block: 'b1'}, b = {session: 's1', block: 'b2'};
  const q = [{file: 'one', term: a}, {file: 'two', term: a}, {file: 'three', term: b}];
  const onB = K.partitionUploads(q, b);
  assert.deepEqual(onB.keep.map(u => u.file), ['three']);
  assert.deepEqual(onB.drop.map(u => u.file), ['one', 'two']);
  const onA = K.partitionUploads(q, a);
  assert.deepEqual(onA.keep.map(u => u.file), ['one', 'two']);
  assert.deepEqual(onA.drop.map(u => u.file), ['three']);
  assert.deepEqual(K.partitionUploads(q, null).keep, []);
  assert.deepEqual(K.partitionUploads([{file: 'x'}], a), {keep: [], drop: [{file: 'x'}]});   // no terminal: never sent
  assert.deepEqual(K.partitionUploads([], a), {keep: [], drop: []});
});

test('onclose keeps an upload in flight and drops only queued uploads with an honest notice (A4)', () => {
  // Active XHR with nothing queued: stays in flight silently.
  assert.deepEqual(K.uploadOnSocketClose({hasXhr: true, hasCurrent: true, queueLen: 0}), {
    keepInFlight: true, dropCurrent: false, dropQueue: false, notice: null,
  });
  // Active XHR with queued files: keeps XHR, drops queue with connection-dropped notice.
  assert.deepEqual(K.uploadOnSocketClose({hasXhr: true, hasCurrent: true, queueLen: 1}), {
    keepInFlight: true, dropCurrent: false, dropQueue: true, notice: 'Queued upload stopped: connection dropped',
  });
  assert.deepEqual(K.uploadOnSocketClose({hasXhr: true, hasCurrent: true, queueLen: 3}), {
    keepInFlight: true, dropCurrent: false, dropQueue: true, notice: 'Queued uploads stopped: connection dropped',
  });
  // Waiting on a token (no XHR yet): dropped with connection-dropped notice.
  assert.deepEqual(K.uploadOnSocketClose({hasXhr: false, hasCurrent: true, queueLen: 0}), {
    keepInFlight: false, dropCurrent: true, dropQueue: false, notice: 'Upload stopped: connection dropped',
  });
  // Nothing active or queued: no notice.
  assert.deepEqual(K.uploadOnSocketClose({hasXhr: false, hasCurrent: false, queueLen: 0}), {
    keepInFlight: false, dropCurrent: false, dropQueue: false, notice: null,
  });
});

test('upload PUT status 0 or 429 retries through the refused-retry path (A6)', () => {
  assert.equal(K.uploadPutOutcome(200), 'ok');
  assert.equal(K.uploadPutOutcome(0), 'retry');
  assert.equal(K.uploadPutOutcome(429), 'retry');
  assert.equal(K.uploadPutOutcome(403), 'fail');
  assert.equal(K.uploadPutOutcome(413), 'fail');
  assert.equal(K.uploadPutOutcome(500), 'fail');
});

// ---- E4, M2: in token mode, one connection attempt per request ----
// Runs events through linkStep from the page's start, as app.js does, and returns each step's result.
function run(tokenMode, events) {
  let s = K.LINK_START;
  return events.map(ev => { const r = K.linkStep(s, ev, tokenMode); s = {phase: r.phase, why: r.why}; return r; });
}

test('token mode: page load connects once; a drop waits for a tap', () => {
  const r = run(true, ['open', 'close']);
  assert.deepEqual(r[0], {phase: 'open', why: null, act: 'none'});
  assert.deepEqual(r[1], {phase: 'waiting', why: 'dropped', act: 'none'});
  assert.equal(K.waitText(r[1].why), 'Disconnected. Restart the SSH tunnel, then reconnect.');
});

test('token mode: a tap makes one attempt; if it fails the page waits again, no timer armed', () => {
  const r = run(true, ['open', 'close', 'ask', 'close']);
  assert.deepEqual(r[2], {phase: 'trying', why: null, act: 'connect'});
  assert.deepEqual(r[3], {phase: 'waiting', why: 'failed', act: 'none'});        // not 'retry'
  assert.equal(K.waitText(r[3].why), 'Could not connect. Is the SSH tunnel running?');
  // A page load that cannot connect at all waits the same way.
  assert.deepEqual(run(true, ['close'])[0], {phase: 'waiting', why: 'failed', act: 'none'});
  // Taps after failures: each one attempt, never a retry.
  const many = run(true, ['close', 'ask', 'close', 'ask', 'close']);
  assert.ok(many.every(x => x.act !== 'retry'));
  assert.deepEqual(many.map(x => x.act), ['none', 'connect', 'none', 'connect', 'none']);
});

test('token mode: a tap, an open, then a drop waits again', () => {
  const r = run(true, ['close', 'ask', 'open', 'close']);
  assert.deepEqual(r[2], {phase: 'open', why: null, act: 'none'});
  assert.deepEqual(r[3], {phase: 'waiting', why: 'dropped', act: 'none'});
  // A late close while waiting changes nothing.
  assert.deepEqual(run(true, ['open', 'close', 'close'])[2], {phase: 'waiting', why: 'dropped', act: 'none'});
});

test('token mode: a first message that is not rweb\'s closes and waits', () => {
  const r = run(true, ['open', 'foreign', 'close']);
  assert.deepEqual(r[1], {phase: 'waiting', why: 'foreign', act: 'none'});
  assert.deepEqual(r[2], {phase: 'waiting', why: 'foreign', act: 'none'});
  assert.equal(K.waitText('foreign'), 'This does not look like rweb. Check the SSH tunnel.');
});

test('Tailscale mode reconnects by itself, as before', () => {
  for (const mode of [false, undefined, 'yes']) {
    const r = run(mode, ['open', 'close', 'close', 'open', 'close']);
    assert.deepEqual(r.map(x => x.act), ['none', 'retry', 'retry', 'none', 'retry']);
    assert.ok(r.every(x => x.phase !== 'waiting'));
  }
  assert.equal(run(false, ['ask'])[0].act, 'connect');                // the menu's Reconnect
  assert.equal(run(false, ['open', 'foreign'])[1].phase, 'open');      // the check is token mode's only
});

test('token mode: the first message must be a well-formed rweb mode message', () => {
  const ok = {t: 'mode', observe: false, locked: false, rex_up: true, download: false, upload: false, debug: false, auth: 'token'};
  assert.equal(K.looksLikeRweb(JSON.stringify(ok)), true);
  assert.equal(K.looksLikeRweb(JSON.stringify({...ok, auth: undefined})), false);      // a Tailscale-mode bridge
  assert.equal(K.looksLikeRweb(JSON.stringify({...ok, auth: 'tailscale'})), false);
  assert.equal(K.looksLikeRweb(JSON.stringify({...ok, t: 'tree'})), false);
  assert.equal(K.looksLikeRweb(JSON.stringify({...ok, rex_up: 'yes'})), false);
  assert.equal(K.looksLikeRweb(JSON.stringify({t: 'mode', auth: 'token'})), false);
  assert.equal(K.looksLikeRweb('HTTP/1.1 200 OK'), false);
  assert.equal(K.looksLikeRweb('[]'), false);
  assert.equal(K.looksLikeRweb('null'), false);
  assert.equal(K.looksLikeRweb(new ArrayBuffer(4)), false);
  assert.equal(K.looksLikeRweb(undefined), false);
});

test('token mode is known from the page address before any connection', () => {
  assert.equal(K.tokenModeFromPath('/s/AbC-_09/'), true);
  assert.equal(K.tokenModeFromPath('/s/AbC/ws'), true);
  assert.equal(K.tokenModeFromPath('/'), false);
  assert.equal(K.tokenModeFromPath('/secret/'), false);
  assert.equal(K.tokenModeFromPath('/x/s/abc/'), false);
});

test('token mode comes from the mode message and stays', () => {
  assert.equal(K.tokenModeFrom(false, {t: 'mode', auth: 'token'}), true);
  assert.equal(K.tokenModeFrom(false, {t: 'mode'}), false);
  assert.equal(K.tokenModeFrom(false, {t: 'mode', auth: 'tailscale'}), false);
  assert.equal(K.tokenModeFrom(false, null), false);
  // A later mode message without `auth` (whatever answered a reconnect) does not undo it.
  assert.equal(K.tokenModeFrom(true, {t: 'mode'}), true);
  assert.equal(K.tokenModeFrom(true, null), true);
});

// ---- P6: the token form ----
const L = createRequire(import.meta.url)('../../src/bridge/web/login.js');
const ORIGIN = 'http://127.0.0.1:7700';

test('the token form takes rweb tokens and trims a pasted one', () => {
  assert.deepEqual(L.cleanToken('  abcDEF0123-_xyz \n'), {token: 'abcDEF0123-_xyz'});
  assert.ok(L.cleanToken('').msg);
  assert.ok(L.cleanToken('   ').msg);
  assert.ok(L.cleanToken(undefined).msg);
  // Nothing a header could not carry, or that rweb never issues, is sent.
  for (const bad of ['a b', 'tok;en', 'tök', 'a\r\nX-Evil: 1', 'a/b', '🙂']) assert.ok(L.cleanToken(bad).msg, bad);
});

test('the token form follows only a redirect to this origin\'s page', () => {
  assert.deepEqual(L.loginResult(200, ORIGIN + '/s/abc123/', ORIGIN), {go: ORIGIN + '/s/abc123/'});
  assert.deepEqual(L.loginResult(200, ORIGIN + '/s/a-b_C/?x=1#y', ORIGIN), {go: ORIGIN + '/s/a-b_C/'});
  // Not the page: the login page again, another path, another origin, an unparsable address.
  for (const url of [ORIGIN + '/', ORIGIN + '/s/abc', ORIGIN + '/s/abc/ws', ORIGIN + '/s//', ORIGIN + '/x/s/abc/',
    'http://127.0.0.1:7701/s/abc/', 'https://127.0.0.1:7700/s/abc/', 'http://evil.example/s/abc/', '', 'not a url']) {
    const r = L.loginResult(200, url, ORIGIN);
    assert.equal(r.go, undefined, url);
    assert.ok(r.msg, url);
  }
});

test('the token form says why a token was refused', () => {
  assert.deepEqual(L.loginResult(403, ORIGIN + '/', ORIGIN), {msg: 'Wrong token'});
  assert.deepEqual(L.loginResult(429, ORIGIN + '/', ORIGIN), {msg: 'Too many attempts; wait a minute'});
  assert.match(L.loginResult(500, ORIGIN + '/', ORIGIN).msg, /HTTP 500/);
  assert.equal(L.loginResult(0, '', ORIGIN).go, undefined);
});

// The form itself, run as login.html runs it (a plain script), with a stand-in page and fetch.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const LOGIN_SRC = readFileSync(new URL('../../src/bridge/web/login.js', import.meta.url), 'utf8');
function loginPage(answer) {
  const els = {
    token: {value: '', focused: 0, focus() { this.focused++; }},
    'login-msg': {textContent: ''},
  };
  const button = {disabled: false};
  let onSubmit = null;
  els.login = {addEventListener(ev, f) { if (ev === 'submit') onSubmit = f; }, querySelector: () => button};
  const calls = [], replaced = [], logged = [];
  const ctx = {
    document: {getElementById: id => els[id] || null},
    location: {origin: ORIGIN, replace: u => replaced.push(u)},
    fetch: async (url, opts) => { calls.push({url, opts}); return answer(url, opts); },
    console: new Proxy({}, {get: () => (...a) => logged.push(a)}),
    URL,
  };
  ctx.window = ctx;
  vm.runInNewContext(LOGIN_SRC, ctx);
  return {els, button, calls, replaced, logged, ctx,
    async submit(value) { els.token.value = value; let prevented = false; await onSubmit({preventDefault() { prevented = true; }}); return prevented; }};
}

test('the token form sends the token once, in a header, and opens the page', async () => {
  const p = loginPage(async () => ({status: 200, url: ORIGIN + '/s/abc123/'}));
  assert.ok(await p.submit('tok-123_abcdefghijklmnop'));
  assert.equal(p.calls.length, 1);
  const {url, opts} = p.calls[0];
  assert.equal(url, '/');
  assert.deepEqual({...opts.headers}, {'rweb-token': 'tok-123_abcdefghijklmnop'});
  assert.equal(opts.redirect, 'follow');
  assert.equal(opts.credentials, 'same-origin');
  assert.equal(p.els.token.value, '');                       // cleared
  assert.deepEqual(p.replaced, [ORIGIN + '/s/abc123/']);     // no token in the address
  assert.deepEqual(p.logged, []);
  assert.ok(!JSON.stringify(p.replaced).includes('tok-123'));
});

test('the token form shows refusals and keeps no token', async () => {
  for (const [status, text] of [[403, 'Wrong token'], [429, 'Too many attempts; wait a minute']]) {
    const p = loginPage(async () => ({status, url: ORIGIN + '/'}));
    await p.submit('tok-123_abcdefghijklmnop');
    assert.equal(p.els['login-msg'].textContent, text);
    assert.equal(p.els.token.value, '');
    assert.equal(p.button.disabled, false);
    assert.deepEqual(p.replaced, []);
    assert.deepEqual(p.logged, []);
  }
  // A network failure, and a token rweb never issues (nothing sent).
  const down = loginPage(async () => { throw new TypeError('Failed to fetch'); });
  await down.submit('tok-123_abcdefghijklmnop');
  assert.equal(down.els['login-msg'].textContent, 'Could not reach rweb');
  assert.equal(down.button.disabled, false);
  const odd = loginPage(async () => { throw new Error('must not be called'); });
  await odd.submit('not a token');
  assert.equal(odd.calls.length, 0);
  assert.equal(odd.els.token.value, '');
  assert.match(odd.els['login-msg'].textContent, /Wrong token/);
});

test('what waits is held with the view it was asked in, and sent only if that view is still on screen', () => {
  const a = {session: 's1', block: 'b1'}, b = {session: 's1', block: 'b2'};
  assert.equal(K.holdView(null, 3), null);
  const held = K.holdView(a, 3);
  assert.deepEqual(held, {session: 's1', block: 'b1', gen: 3});
  assert.equal(K.stillView(held, a, 3), true);
  // Another terminal is on screen when the clipboard answers: not sent.
  assert.equal(K.stillView(held, b, 4), false);
  // Away and back to the same terminal is another view: what was asked before is not sent.
  assert.equal(K.stillView(held, a, 5), false);
  // No terminal on screen, or nothing held.
  assert.equal(K.stillView(held, null, 4), false);
  assert.equal(K.stillView(null, a, 3), false);
  // The held view is a copy: a later change to the page's own object does not move it.
  const cur = {session: 's1', block: 'b1'}, h2 = K.holdView(cur, 1);
  cur.block = 'b9';
  assert.equal(h2.block, 'b1');
});

test('a paste that fits still fits with its terminal named', () => {
  // The largest paste of the worst characters to encode that the limit lets through leaves room for
  // the two longest names.
  const d = '\x01'.repeat(10000);
  assert.equal(K.pasteRefusal(d), null);
  const msg = JSON.stringify({t: 'paste', d, force: true, session: 's'.repeat(200), block: 'b'.repeat(200)});
  assert.ok(K.utf8Length(msg) <= K.MESSAGE_MAX_BYTES);
  // With a target whose ids expand under JSON escaping, the exact message size is checked.
  const exact = '\x01'.repeat(10700);
  assert.equal(K.pasteRefusal(exact, {session: 's1', block: 'b1'}), null);
  assert.notEqual(K.pasteRefusal(exact, {session: '\x01'.repeat(200), block: '\x01'.repeat(200)}), null);
});

test('the logo keeps turning only while output keeps coming', () => {
  assert.equal(K.keepTurning(10_000, 10_000 - 100), true);
  assert.equal(K.keepTurning(10_000, 10_000 - K.LOGO_IDLE_MS + 1), true);
  assert.equal(K.keepTurning(10_000, 10_000 - K.LOGO_IDLE_MS), false);
  assert.equal(K.keepTurning(10_000, 0), false); // never any output
});

test('a newer release in the mode frame is a plain version, or nothing', () => {
  assert.equal(K.updateVersion({t: 'mode', update: '0.2.1'}), '0.2.1');
  assert.equal(K.updateVersion({t: 'mode'}), null);
  for (const bad of ['', 'v0.2.1', '0.2', '0.2.1-rc1', '0.2.1/../../x', '<b>1.0.0</b>', '01.0.0', 1, null, {}])
    assert.equal(K.updateVersion({t: 'mode', update: bad}), null);
  assert.equal(K.releaseUrl('https://github.com/lexlapax/rweb', '0.2.1'), 'https://github.com/lexlapax/rweb/releases/tag/v0.2.1');
});

test("this rweb's version in the mode frame is a plain version, or nothing", () => {
  assert.equal(K.pageVersion({t: 'mode', version: '0.3.1'}), '0.3.1');
  assert.equal(K.pageVersion({t: 'mode'}), null);
  assert.equal(K.pageVersion(null), null);
  for (const bad of ['', 'v0.3.1', '0.3', '0.3.1-dev', '0.3.1 ', '<i>0.3.1</i>', '00.3.1', 3, {}, []])
    assert.equal(K.pageVersion({t: 'mode', version: bad}), null);
});

test('file picker and breadcrumb paths handle both POSIX and Windows paths', () => {
  // Root detection.
  assert.equal(K.isRootPath('/'), true);
  assert.equal(K.isRootPath(''), true);
  assert.equal(K.isRootPath('C:\\'), true);
  assert.equal(K.isRootPath('c:/'), true);
  assert.equal(K.isRootPath('D:'), true);
  assert.equal(K.isRootPath('/tmp'), false);
  assert.equal(K.isRootPath('C:\\Users'), false);

  // Joining.
  assert.equal(K.joinPath('/', 'etc'), '/etc');
  assert.equal(K.joinPath('/home/me', 'notes.txt'), '/home/me/notes.txt');
  assert.equal(K.joinPath('/home/me/', 'notes.txt'), '/home/me/notes.txt');
  assert.equal(K.joinPath('C:\\', 'Users'), 'C:\\Users');
  assert.equal(K.joinPath('C:\\Users\\me', 'notes.txt'), 'C:\\Users\\me\\notes.txt');
  assert.equal(K.joinPath('C:/Users/me/', 'notes.txt'), 'C:/Users/me/notes.txt');

  // Parent directory.
  assert.equal(K.parentOf('/'), '/');
  assert.equal(K.parentOf('/home'), '/');
  assert.equal(K.parentOf('/home/me/work'), '/home/me');
  assert.equal(K.parentOf('C:\\'), 'C:\\');
  assert.equal(K.parentOf('C:\\Users'), 'C:\\');
  assert.equal(K.parentOf('C:\\Users\\me\\work'), 'C:\\Users\\me');
  assert.equal(K.parentOf('D:/a/b/'), 'D:/a');

  // Picker header shortening (boundary-safe home prefix, native separator).
  assert.equal(K.shortDirPath('/home/me/a/b', '/home/me'), '~/a/b');
  assert.equal(K.shortDirPath('/home/me2/a', '/home/me'), '/home/me2/a');
  assert.equal(K.shortDirPath('/home/me/a/b/c/d', '/home/me'), '\u2026/b/c/d');
  assert.equal(K.shortDirPath('C:\\Users\\me\\proj', 'C:\\Users\\me'), '~\\proj');
  assert.equal(K.shortDirPath('c:\\users\\me\\proj', 'C:\\Users\\me'), '~\\proj');
  assert.equal(K.shortDirPath('C:\\Users\\me2\\proj', 'C:\\Users\\me'), 'C:\\Users\\me2\\proj');
  assert.equal(K.shortDirPath('C:\\Users\\me\\a\\b\\c\\d', 'C:\\Users\\me'), '\u2026\\b\\c\\d');

  // Breadcrumb pwd shortening (including file:///C:/... URIs).
  assert.equal(K.shortPwd('file://host/Users/me/work'), '~/work');
  assert.equal(K.shortPwd('file://host/Users/me/a/b/c'), '\u2026/b/c');
  assert.equal(K.shortPwd('file:///C:/Users/me/work'), '~/work');
  assert.equal(K.shortPwd('C:\\Users\\me\\work'), '~\\work');
  assert.equal(K.shortPwd('C:\\Users\\me\\a\\b\\c'), '\u2026\\b\\c');

  // Filter-box path jumps.
  assert.equal(K.isJumpPath('/etc'), true);
  assert.equal(K.isJumpPath('~/Downloads'), true);
  assert.equal(K.isJumpPath('C:\\Users\\me'), true);
  assert.equal(K.isJumpPath('d:/projects'), true);
  assert.equal(K.isJumpPath('notes.txt'), false);
  assert.equal(K.isJumpPath('C:relative'), false);
});

test('terminal alerts: sanitization, summaries, cooldown, title and preferences', () => {
  assert.equal(K.cleanAlertText('  hello\x1b[31m\n\tworld\x7f\x9b  ', 160), 'hello [31m world');
  assert.equal(K.cleanAlertText('foo\u202ebar\u200b\ufeff\u2028baz\u061c', 160), 'foobar baz');
  assert.equal(K.cleanAlertText('abcdef', 4), 'abcd');
  assert.equal(K.cleanAlertText('\x00\x07  ', 10), '');
  assert.notEqual(K.alertKey('a|b', 'c'), K.alertKey('a', 'b|c'));

  const s1 = K.alertSummary({kind: 'blocked', detail: 'permission', app: 'claude', msg: 'Approve\ncommand?'}, {session: 'work', block: 'shell'});
  assert.equal(s1.title, 'work › shell (claude)');
  assert.equal(s1.body, 'Approve command?');
  assert.equal(s1.label, 'Permission needed');

  const s2 = K.alertSummary({kind: 'blocked', detail: 'question'}, {session: 'work', block: 'shell'});
  assert.equal(s2.body, 'Question waiting');

  const s3 = K.alertSummary({kind: 'blocked', detail: 'auth'}, {session: 'work', block: 'shell'});
  assert.equal(s3.body, 'Authentication needed');

  const s4 = K.alertSummary({kind: 'notify', title: 'Build', msg: 'Ready'}, {session: 'ci', block: 'runner'});
  assert.equal(s4.title, 'ci › runner: Build');
  assert.equal(s4.body, 'Ready');

  const s5 = K.alertSummary({kind: 'bell'}, {session: 'ops', block: 'sh'});
  assert.equal(s5.title, 'ops › sh');
  assert.equal(s5.body, 'Terminal bell');

  // Cooldown suppresses repeated alerts, allows at most one escalation per window, and bounds size.
  const m = new Map();
  assert.equal(K.alertCooldownOk(m, 's|b', 'bell', 1000, 2500), true);
  assert.equal(K.alertCooldownOk(m, 's|b', 'bell', 2000, 2500), false);
  assert.equal(K.alertCooldownOk(m, 's|b', 'notify', 2100, 2500), true);
  // Second escalation within the same window is blocked.
  assert.equal(K.alertCooldownOk(m, 's|b', 'blocked', 2200, 2500), false);
  assert.equal(K.alertCooldownOk(m, 's|b', 'blocked', 4700, 2500), true);
  for (let i = 0; i < 300; i++) K.alertCooldownOk(m, 'k' + i, 'bell', 10000 + i, 2500);
  assert.ok(m.size <= 256);

  assert.equal(K.pageTitle(null, 0), 'rweb');
  assert.equal(K.pageTitle(null, 2), '(2) rweb');
  assert.equal(K.pageTitle({session: 'work', block: 'dev'}, 0), 'work › dev · rweb');
  assert.equal(K.pageTitle({session: 'work', block: 'dev'}, 1), '(1) work › dev · rweb');

  assert.deepEqual(K.shouldFireAlert('blocked', {sound: true, notify: true}), {visual: true, sound: true, notify: true});
  assert.deepEqual(K.shouldFireAlert('bell', {sound: true, notify: false}), {visual: true, sound: true, notify: false});
  assert.deepEqual(K.shouldFireAlert('clear', {sound: true, notify: true}), {visual: false, sound: false, notify: false});
});

test('Rex theme presets and live chrome derivation', () => {
  assert.equal(K.normalizeThemeMode('rex'), 'rex');
  assert.equal(K.normalizeThemeMode('merino-light'), 'merino-light');
  assert.equal(K.normalizeThemeMode('garbage'), 'rex');
  assert.equal(K.nextThemeMode('rex'), 'merino-dark');
  assert.equal(K.nextThemeMode('merino-dark'), 'merino-light');
  assert.equal(K.nextThemeMode('merino-light'), 'charcoal-atelier');
  assert.equal(K.nextThemeMode('charcoal-atelier'), 'rex');

  // Fallback when no live theme has arrived yet.
  const fb = K.deriveRexChrome(null, 'merino-dark');
  assert.equal(fb.scheme, 'dark');
  assert.equal(fb.termBg, '#0e1117');
  assert.equal(fb.palette.length, 16);

  // Dark live Rex theme with chromatic cursor accent & custom ANSI colors.
  const dark = K.deriveRexChrome({
    scheme: 'dark',
    background: '161616',
    foreground: 'd5d2cd',
    cursor: 'dc6845',
    palette: ['1=d27053', '2=9dab86', '3=cbaf7c', '4=8ea0b2'],
  });
  assert.equal(dark.scheme, 'dark');
  assert.equal(dark.termBg, '#161616');
  assert.equal(dark.fg, '#d5d2cd');
  assert.equal(dark.accent, '#dc6845');
  assert.equal(dark.bad, '#d27053');
  assert.equal(dark.good, '#9dab86');
  assert.equal(dark.warn, '#cbaf7c');
  assert.equal(dark.palette[1], '#d27053');

  // Neutral gray cursor falls back to palette[4] (ANSI blue) for accent.
  const neutralCur = K.deriveRexChrome({
    background: '#0e1117',
    foreground: '#e7edf3',
    cursor: '#e7edf3',
    palette: ['4=66a4ff'],
  });
  assert.equal(neutralCur.scheme, 'dark');
  assert.equal(neutralCur.accent, '#66a4ff');

  // Light theme auto-detected from luminance even without explicit `scheme`.
  const light = K.deriveRexChrome({
    background: '#ffffff',
    foreground: '#202328',
    cursor: '#0b60ed',
    palette: ['1=c6242c', '2=14661e', '3=995c00', '4=0b60ed'],
  });
  assert.equal(light.scheme, 'light');
  assert.equal(light.termBg, '#ffffff');
  assert.equal(light.accent, '#0b60ed');
  assert.equal(light.accentOnSolid, '#ffffff');

  // Prototype property fallbackId and non-array palette do not throw or leak Object.prototype.
  const protoFb = K.deriveRexChrome(null, 'constructor');
  assert.equal(protoFb.scheme, 'dark');
  const badPal = K.deriveRexChrome({background: '#0e1117', foreground: '#e7edf3', palette: 'not-an-array'});
  assert.equal(badPal.palette.length, 16);
  // Unreadable low-contrast foreground falls back to legible foreground.
  const invisible = K.deriveRexChrome({background: '#111111', foreground: '#121212'});
  assert.notEqual(invisible.fg, '#121212');
});

test('key bar tap-vs-scroll slop and modifier chord merging', () => {
  assert.equal(K.isKeyTap(100, 800, 100, 800), true);
  assert.equal(K.isKeyTap(100, 800, 106, 804), true);
  assert.equal(K.isKeyTap(100, 800, 110, 800), false);
  assert.equal(K.isKeyTap(100, 800, 125, 800), false);
  assert.equal(K.isKeyTap(100, 800, 100, 815), false);
  assert.equal(K.isKeyTap(100, 800, 104, 800, 4), false);

  // Tap-to-latch Shift + Left arrow produces shift+arrow_left and marks latched used.
  const m1 = K.mergeKeyMods(null, {shift: true, ctrl: false, alt: false}, {shift: false, ctrl: false, alt: false});
  assert.deepEqual(m1.mods, {shift: true});
  assert.equal(m1.usedLatched, true);
  assert.equal(m1.usedHeld, false);
  assert.equal(K.keyObject('arrow_left', m1.mods, 'press', '').mods, 'shift');

  // Two-thumb chord: hold Shift while tapping Left arrow without latching.
  const m2 = K.mergeKeyMods(null, {shift: false}, {shift: true});
  assert.deepEqual(m2.mods, {shift: true});
  assert.equal(m2.usedLatched, false);
  assert.equal(m2.usedHeld, true);

  // Key-intrinsic mods (^C has ctrl: true) merge with held/latched Shift without dropping ctrl.
  const m3 = K.mergeKeyMods({ctrl: true}, {shift: true}, null);
  assert.deepEqual(m3.mods, {ctrl: true, shift: true});
  assert.equal(K.keyObject('key_c', m3.mods, 'press', '').mods, 'shift+ctrl');
});

test('the view follows the screen under Auto, and a chosen view wins', () => {
  assert.equal(K.viewMode('auto', 390, 844, true), 'phone');        // iPhone portrait
  assert.equal(K.viewMode('auto', 844, 390, true), 'phone');        // and landscape
  assert.equal(K.viewMode('auto', 932, 430, true), 'phone');        // a large phone in landscape
  assert.equal(K.viewMode('auto', 412, 915, true), 'phone');        // Android phone
  assert.equal(K.viewMode('auto', 820, 1180, true), 'tablet');      // iPad portrait
  assert.equal(K.viewMode('auto', 1180, 820, true), 'tablet');      // and landscape
  assert.equal(K.viewMode('auto', 744, 1133, true), 'tablet');      // iPad mini
  assert.equal(K.viewMode('auto', 1440, 900, false), 'desktop');
  assert.equal(K.viewMode('auto', 420, 800, false), 'phone');       // a desktop window squeezed narrow
  assert.equal(K.viewMode('auto', 1400, 480, false), 'desktop');    // a short, wide desktop window
  assert.equal(K.viewMode('auto', 0, 0, false), 'desktop');         // no size yet
  assert.equal(K.viewMode('desktop', 390, 844, true), 'desktop');
  assert.equal(K.viewMode('tablet', 1440, 900, false), 'tablet');
  assert.equal(K.viewMode('bogus', 1440, 900, false), 'desktop');
});

test('the View setting cycles through Auto, Phone, Tablet and Desktop', () => {
  assert.equal(K.nextViewSetting('auto'), 'phone');
  assert.equal(K.nextViewSetting('desktop'), 'auto');
  assert.equal(K.nextViewSetting(undefined), 'phone');
  assert.equal(K.normalizeViewSetting('x'), 'auto');
});

test('each view lays the list out its own way', () => {
  assert.deepEqual(K.viewLayout('phone', 1000), {view: 'phone', narrow: true, overlay: true});
  assert.deepEqual(K.viewLayout('tablet', 768), {view: 'tablet', narrow: true, overlay: false});
  assert.deepEqual(K.viewLayout('tablet', 1180), {view: 'tablet', narrow: false, overlay: false});
  assert.deepEqual(K.viewLayout('desktop', 1440), {view: 'desktop', narrow: false, overlay: false});
  assert.deepEqual(K.viewLayout('desktop', 800), {view: 'desktop', narrow: true, overlay: true});
  // the list at load
  assert.equal(K.listOpenAtStart(K.viewLayout('tablet', 768), null, null), true);
  assert.equal(K.listOpenAtStart(K.viewLayout('tablet', 768), false, null), true);
  assert.equal(K.listOpenAtStart(K.viewLayout('tablet', 768), true, false), false);
  assert.equal(K.listOpenAtStart(K.viewLayout('phone', 390), true, true), false);
  assert.equal(K.listOpenAtStart(K.viewLayout('desktop', 1440), null, null), true);
  assert.equal(K.listOpenAtStart(K.viewLayout('desktop', 1440), false, null), false);
  assert.equal(K.listOpenAtStart(K.viewLayout('desktop', 800), true, null), false);
});

test('the phone list has a row per tab, in Rex\'s order, opening Rex\'s focused pane', () => {
  const s = {id: 's', label: 'work', blocks: [
    {id: 'a', label: 'vim', window: 'w1'}, {id: 'b', label: 'zsh', window: 'w1'}, {id: 'c', label: 'htop', window: 'w2'},
  ], windows: [
    {id: 'w1', label: 'code', active: true, focused: 'b', panes: [{b: 'a', t: true}, {b: 'x', t: false}, {b: 'b', t: true}]},
    {id: 'w2', label: '', active: false, focused: 'gone', panes: [{b: 'c', t: true}]},
    {id: 'w3', label: 'files', active: false, focused: 'x', panes: [{b: 'x', t: false}]},
  ]};
  assert.deepEqual(K.phoneTabs(s), [
    {id: 'w1', label: 'code', blocks: ['a', 'b'], open: 'b', active: true},
    {id: 'w2', label: 'htop', blocks: ['c'], open: 'c', active: false},
  ]);
  // a terminal the view missed still gets a row
  const late = {...s, blocks: [...s.blocks, {id: 'd', label: 'new', window: 'w4'}]};
  assert.equal(K.phoneTabs(late).at(-1).open, 'd');
  // without the view, blocks are grouped by window in the tree's order
  assert.deepEqual(K.phoneTabs({blocks: s.blocks}).map(t => [t.id, t.blocks, t.open, t.label]),
    [['w1', ['a', 'b'], 'a', 'vim'], ['w2', ['c'], 'c', 'htop']]);
  assert.deepEqual(K.phoneTabs({blocks: [{id: 'z', label: 'z'}]}).map(t => t.id), ['z']);
  assert.deepEqual(K.phoneTabs({}), []);
  assert.equal(K.tabOf(K.phoneTabs(s), 'a').id, 'w1');
  assert.equal(K.tabOf(K.phoneTabs(s), 'q'), null);
});

test('tiles, the search and the host name', () => {
  assert.equal(K.tileLetter('vim'), 'V');
  assert.equal(K.tileLetter('  ~/code'), 'C');
  assert.equal(K.tileLetter('Élan'), 'É');
  assert.equal(K.tileLetter('---'), '•');
  assert.equal(K.matchesFilter('', 'x'), true);
  assert.equal(K.matchesFilter('Cod wo', 'code', 'work'), true);
  assert.equal(K.matchesFilter('codework', 'code', 'work'), false);
  assert.equal(K.hostLabel('linux-box.example.ts.net'), 'linux-box');
  assert.equal(K.hostLabel('127.0.0.1'), '');
  assert.equal(K.hostLabel('localhost'), '');
  assert.equal(K.hostLabel('::1'), '');
});

test('a swipe is quick, sideways, away from the edges and not a selection', () => {
  assert.equal(K.swipeDir(300, 400, 200, 410, 200, 390, false), 1);     // left: next
  assert.equal(K.swipeDir(100, 400, 200, 395, 200, 390, false), -1);    // right: previous
  assert.equal(K.swipeDir(300, 400, 250, 400, 200, 390, false), 0);     // too short
  assert.equal(K.swipeDir(300, 400, 200, 460, 200, 390, false), 0);     // too steep (a scroll)
  assert.equal(K.swipeDir(300, 400, 200, 400, 900, 390, false), 0);     // too slow (a drag)
  assert.equal(K.swipeDir(10, 400, 150, 400, 200, 390, false), 0);      // from the left edge
  assert.equal(K.swipeDir(380, 400, 250, 400, 200, 390, false), 0);     // from the right edge
  assert.equal(K.swipeDir(300, 400, 200, 400, 200, 390, true), 0);      // text selected
  assert.equal(K.swipeDir(300, 400, 200, 400, NaN, 390, false), 0);
});

test('the joystick presses the main direction past the dead zone', () => {
  assert.equal(K.joyDir(0, 0), null);
  assert.equal(K.joyDir(8, 8), null);              // inside the dead zone
  assert.equal(K.joyDir(20, 5), 'arrow_right');
  assert.equal(K.joyDir(-20, 5), 'arrow_left');
  assert.equal(K.joyDir(5, -20), 'arrow_up');
  assert.equal(K.joyDir(-5, 20), 'arrow_down');
  assert.equal(K.joyDir(NaN, 3), null);
});

test('the joystick repeats with Rex for iOS\'s timings', () => {
  assert.equal(K.JOY_DELAY_MS, 500);
  assert.equal(K.joyInterval('arrow_up'), 250);
  assert.equal(K.joyInterval('arrow_left'), 100);
  assert.equal(K.joyCount('arrow_up', 0), 1);       // the press
  assert.equal(K.joyCount('arrow_up', 499), 1);
  assert.equal(K.joyCount('arrow_up', 500), 2);     // first repeat
  assert.equal(K.joyCount('arrow_up', 1000), 4);    // 500, 750, 1000
  assert.equal(K.joyCount('arrow_right', 1000), 7); // 500, 600, ... 1000
  assert.equal(K.joyCount('arrow_right', -1), 0);
});

// ---- S4: the live split ----
const W2 = {id: 'window:1', panes: [
  {b: 'A', r: [0, 0, 0.5, 1], f: false, m: false, t: true, l: 'a'},
  {b: 'B', r: [0.5, 0, 0.5, 0.5], f: false, m: false, t: true, l: 'b'},
  {b: 'C', r: [0.5, 0.5, 0.5, 0.5], f: false, m: false, t: false, l: 'files'},
  {b: 'F', r: [0.2, 0.2, 0.4, 0.4], f: true, m: false, t: true, l: 'float'},
  {b: 'M', r: [0, 0, 1, 1], f: true, m: true, t: true, l: 'min'},
]};

test('a window\'s panes split into tiled, floating and minimized, in Rex\'s order', () => {
  const g = K.splitPanes(W2);
  assert.deepEqual(g.tiled.map(p => p.b), ['A', 'B', 'C']);
  assert.deepEqual(g.floating.map(p => p.b), ['F']);
  assert.deepEqual(g.minimized.map(p => p.b), ['M']);
  assert.deepEqual(K.splitPanes(null), {tiled: [], floating: [], minimized: []});
  assert.equal(K.windowOf({windows: [W2]}, 'B'), W2);
  assert.equal(K.windowOf({windows: [W2]}, 'Z'), null);
  assert.equal(K.windowOf({blocks: []}, 'A'), null);
});

test('a pane\'s box has a pixel of gutter and a header over its body', () => {
  const b = K.paneBox([0.5, 0, 0.5, 0.5], 1000, 600);
  assert.deepEqual([b.x, b.y, b.w, b.h], [501, 1, 498, 298]);
  assert.deepEqual([b.body.x, b.body.y, b.body.w, b.body.h], [501, 1 + K.SPLIT_HEADER_PX, 498, 298 - K.SPLIT_HEADER_PX]);
  assert.equal(K.fontFor(100, 30, 600, 360), 10);
  assert.equal(K.fontFor(0, 30, 600, 360), 0);
});

test('a split is live only where every terminal pane can be read', () => {
  const base = {w: W2, setting: 'auto', view: 'desktop', kindOk: true};
  // Rex's window is 160 x 48: pane A is 80 x 48. On 1600 x 1000 each pane gets 80 cols in 799 px: 16 px.
  const sizes = new Map([['A', {cols: 80, rows: 48}]]);
  const big = K.splitDecision({...base, W: 1600, H: 1000, sizes});
  assert.equal(big.live, true);
  assert.ok(big.px >= K.LEGIBLE_PX);
  // On 700 x 500: 80 cols in 349 px is 7.3 px: one pane at a time.
  assert.deepEqual(K.splitDecision({...base, W: 700, H: 500, sizes}).live, false);
  assert.equal(K.splitDecision({...base, W: 700, H: 500, sizes}).why, 'small');
  assert.equal(K.splitDecision({...base, view: 'phone', W: 1600, H: 1000, sizes}).why, 'phone');
  assert.equal(K.splitDecision({...base, setting: 'one', W: 1600, H: 1000, sizes}).why, 'setting');
  assert.equal(K.splitDecision({...base, kindOk: false, W: 1600, H: 1000, sizes}).why, 'terminal');
  assert.equal(K.splitDecision({...base, W: 1600, H: 1000, sizes: new Map()}).why, 'unknown');
  assert.equal(K.splitDecision({...base, w: {panes: [W2.panes[0]]}, W: 1600, H: 1000, sizes}).why, 'single');
  const many = {panes: Array.from({length: 9}, (_, i) => ({b: 'p' + i, r: [i / 9, 0, 1 / 9, 1], f: false, m: false, t: true}))};
  assert.equal(K.splitDecision({...base, w: many, W: 9000, H: 1000, sizes: new Map([['p0', {cols: 10, rows: 10}]])}).why, 'many');
  assert.equal(K.normalizeLayoutSetting('one'), 'one');
  assert.equal(K.normalizeLayoutSetting('x'), 'auto');
});

test('focus moves to the pane that lies in the direction asked', () => {
  const tiled = K.splitPanes(W2).tiled;
  assert.equal(K.paneToward(tiled, 'A', 'right'), 'B');   // overlaps across and nearest (top first)
  assert.equal(K.paneToward(tiled, 'B', 'down'), 'C');
  assert.equal(K.paneToward(tiled, 'C', 'up'), 'B');
  assert.equal(K.paneToward(tiled, 'C', 'left'), 'A');
  assert.equal(K.paneToward(tiled, 'A', 'left'), null);   // the edge
  assert.equal(K.paneToward(tiled, 'Z', 'left'), null);
  assert.equal(K.rexZoom({zoomed: 'B'}), 'B');
  assert.equal(K.rexZoom({tiled_zoomed: 'C'}), 'C');
  assert.equal(K.rexZoom({}), null);
});

// ---- S6: moving a border ----
test('a border names a pane on each side, and a drag gives a ratio inside the split', () => {
  const tiled = K.splitPanes(W2).tiled;   // A left; B over C on the right
  const outer = {id: 'split:h', v: false, ratio: 0.5, r: [0, 0, 1, 1]};
  const inner = {id: 'split:v', v: true, ratio: 0.5, r: [0.5, 0, 0.5, 1]};
  assert.deepEqual(K.splitSides(outer, tiled), {before: 'A', after: 'B'});
  assert.deepEqual(K.splitSides(inner, tiled), {before: 'B', after: 'C'});
  assert.equal(K.splitSides({v: false, ratio: 0.5, r: [0, 0, 0.1, 0.1]}, tiled), null);
  assert.deepEqual(K.borderBox(outer, 1000, 600), {x: 496, y: 0, w: 8, h: 600});
  assert.deepEqual(K.borderBox(inner, 1000, 600), {x: 500, y: 296, w: 500, h: 8});
  assert.equal(K.dragRatio(outer, 700, 1000, 600), 0.7);
  assert.equal(K.dragRatio(inner, 150, 1000, 600), 0.25);   // a top-and-bottom split: y 150 of 600
  assert.equal(K.dragRatio(outer, 5, 1000, 600), 0.05);
  assert.equal(K.dragRatio(outer, 999, 1000, 600), 0.95);
  assert.equal(K.dragRatio({v: false, ratio: 0.5, r: [0, 0, 0, 1]}, 10, 1000, 600), 0.5);
});

test('phone history: a reload that kept a term entry does not stack a second one', () => {
  assert.equal(K.phoneTermStep(undefined, false), 'push');
  assert.equal(K.phoneTermStep(undefined, true), 'push');
  assert.equal(K.phoneTermStep('list', false), 'push');
  assert.equal(K.phoneTermStep('list', true), 'push');
  assert.equal(K.phoneTermStep('term', true), 'show');
  assert.equal(K.phoneTermStep('term', false), 'replace-push');
});

test('after a split or a border drag, only the panes that moved are sized, at the old grid', () => {
  // Before: one pane of 120 x 40 filling the window.
  const before = {id: 'w', panes: [{b: 'A', r: [0, 0, 1, 1]}]};
  const grid = K.windowGrid(before, new Map([['A', {cols: 120, rows: 40}]]));
  assert.deepEqual(grid, {cols: 120, rows: 40});
  const rects = K.paneRects(before);
  // After a split right: A keeps the left 60 %, B is new.
  const after = {id: 'w', panes: [{b: 'A', r: [0, 0, 0.6, 1]}, {b: 'B', r: [0.6, 0, 0.4, 1]}]};
  assert.deepEqual(K.paneSizeRequests(rects, after, grid), [{b: 'A', cols: 72, rows: 40}, {b: 'B', cols: 48, rows: 40}]);
  // Nothing moved yet (the tree frame came before Rex changed the layout): nothing to ask.
  assert.deepEqual(K.paneSizeRequests(rects, before, grid), []);
  // A third pane that did not move is left alone; a pane that is not a terminal is never sized.
  const three = {id: 'w', panes: [{b: 'A', r: [0, 0, 0.5, 0.5]}, {b: 'B', r: [0.5, 0, 0.5, 1]}, {b: 'C', r: [0, 0.5, 0.5, 0.5], t: false}]};
  const moved = {id: 'w', panes: [{b: 'A', r: [0, 0, 0.3, 0.5]}, {b: 'B', r: [0.3, 0, 0.7, 1]}, {b: 'C', r: [0, 0.5, 0.3, 0.5], t: false}]};
  assert.deepEqual(K.paneSizeRequests(K.paneRects(three), moved, {cols: 100, rows: 30}).map(r => r.b), ['A', 'B']);
  // No known size: no grid, nothing asked. Sizes stay within the protocol's bounds.
  assert.equal(K.windowGrid(before, new Map()), null);
  assert.deepEqual(K.paneSizeRequests(rects, after, null), []);
  assert.deepEqual(K.paneSizeRequests({}, {panes: [{b: 'A', r: [0, 0, 0.001, 0.001]}]}, {cols: 100, rows: 30}), [{b: 'A', cols: 2, rows: 1}]);
  assert.deepEqual(K.paneSizeRequests({}, {panes: [{b: 'A', r: [0, 0, 1, 1]}]}, {cols: 5000, rows: 5000}), [{b: 'A', cols: 1000, rows: 1000}]);
  // Resizing a floating pane also requests a new terminal size for it, and windowGrid falls back to floating panes.
  const flBefore = {id: 'w', panes: [{b: 'T', r: [0, 0, 1, 1], f: false, m: false}, {b: 'F', r: [0.2, 0.2, 0.4, 0.4], f: true, m: false}]};
  const flAfter = {id: 'w', panes: [{b: 'T', r: [0, 0, 1, 1], f: false, m: false}, {b: 'F', r: [0.2, 0.2, 0.6, 0.5], f: true, m: false}]};
  assert.deepEqual(K.windowGrid(flBefore, new Map([['F', {cols: 40, rows: 16}]])), {cols: 100, rows: 40});
  assert.deepEqual(K.paneSizeRequests(K.paneRects(flBefore), flAfter, {cols: 100, rows: 40}), [{b: 'F', cols: 60, rows: 20}]);
});

// ---- 0.6.0 C1: floating layers ----
test('floating layers keep Rex stacking order, assign distinct z-levels, and separate minimized layers', () => {
  const w = {
    id: 'w1',
    layers: [
      {i: 1, b: [0.1, 0.1, 0.5, 0.5], m: true},
      {i: 2, b: [0.2, 0.2, 0.4, 0.4], m: false},
      {i: 3, b: [0.3, 0.3, 0.4, 0.4], m: false},
    ],
    panes: [
      {b: 'T', r: [0, 0, 1, 1], y: 0, f: false, m: false, t: true, l: 'tiled'},
      {b: 'F1', r: [0.2, 0.2, 0.4, 0.4], y: 2, f: true, m: false, t: true, l: 'lower'},
      {b: 'F2', r: [0.3, 0.3, 0.4, 0.4], y: 3, f: true, m: false, t: true, l: 'raised'},
      {b: 'M1', r: [0.1, 0.1, 0.5, 0.5], y: 1, f: true, m: true, t: true, l: 'min'},
    ],
  };
  const fl = K.floatingLayers(w);
  assert.equal(fl.visible.length, 2);
  assert.equal(fl.visible[0].i, 2);
  assert.equal(fl.visible[1].i, 3);
  assert.ok(fl.visible[1].z > fl.visible[0].z + 2);
  assert.deepEqual(fl.visible[0].panes.map(p => p.b), ['F1']);
  assert.deepEqual(fl.visible[1].panes.map(p => p.b), ['F2']);
  assert.equal(fl.minimized.length, 1);
  assert.equal(fl.minimized[0].i, 1);
  assert.deepEqual(fl.minimized[0].panes.map(p => p.b), ['M1']);

  // A window with one tiled pane and one visible floating pane renders live when legible.
  const oneAndFloat = {
    id: 'w2',
    layers: [{i: 1, b: [0.2, 0.2, 0.5, 0.5], m: false}],
    panes: [
      {b: 'T', r: [0, 0, 1, 1], y: 0, f: false, m: false, t: true},
      {b: 'F', r: [0.2, 0.2, 0.5, 0.5], y: 1, f: true, m: false, t: true},
    ],
  };
  const d = K.splitDecision({w: oneAndFloat, setting: 'auto', view: 'desktop', kindOk: true, W: 1600, H: 1000, sizes: new Map([['T', {cols: 120, rows: 40}]])});
  assert.equal(d.live, true);
});

// ---- 0.6.0 C2, C3, C4: pane/tab moves, floating layer bounds, and follow focus ----
test('dropZone maps edges to move sides and centre to swap, and tabReorderTarget computes before', () => {
  const box = {x: 100, y: 100, w: 400, h: 200};
  assert.equal(K.dropZone(300, 200, box), 'center');
  assert.equal(K.dropZone(120, 200, box), 'left');
  assert.equal(K.dropZone(480, 200, box), 'right');
  assert.equal(K.dropZone(300, 110, box), 'top');
  assert.equal(K.dropZone(300, 290, box), 'bottom');
  assert.equal(K.dropZone(50, 200, box), null);
  assert.deepEqual(K.dropHighlightBox(box, 'left'), {x: 100, y: 100, w: 200, h: 200});
  assert.deepEqual(K.dropHighlightBox(box, 'bottom'), {x: 100, y: 200, w: 400, h: 100});
  assert.deepEqual(K.dropHighlightBox(box, 'center'), box);

  const wins = ['w1', 'w2', 'w3'];
  assert.deepEqual(K.tabReorderTarget(wins, 'w3', 'w1', false), {window: 'w3', before: 'w1'});
  assert.deepEqual(K.tabReorderTarget(wins, 'w1', 'w3', true), {window: 'w1', before: null});
  assert.deepEqual(K.tabReorderTarget(wins, 'w1', 'w2', true), {window: 'w1', before: 'w3'});
  assert.equal(K.tabReorderTarget(wins, 'w1', 'w2', false), null); // already before w2
  assert.equal(K.tabReorderTarget(wins, 'w2', 'w1', true), null);  // already after w1
  assert.equal(K.tabReorderTarget(wins, 'w1', 'w1', false), null);
});

test('floating layer bounds clamp strictly inside [0, 1] for move and resize', () => {
  assert.deepEqual(K.clampLayerBounds([-0.2, -0.1, 0.5, 0.4]), [0, 0, 0.5, 0.4]);
  assert.deepEqual(K.clampLayerBounds([0.8, 0.8, 0.5, 0.5]), [0.5, 0.5, 0.5, 0.5]);
  assert.deepEqual(K.clampLayerBounds([0.2, 0.2, 0.01, 0.01]), [0.2, 0.2, 0.05, 0.05]);
  const moved = K.moveLayerBounds([0.2, 0.2, 0.4, 0.4], 0.5, -0.3);
  assert.deepEqual(moved, [0.6, 0, 0.4, 0.4]);
  assert.ok(moved[0] + moved[2] <= 1 && moved[1] + moved[3] <= 1);
  const grown = K.resizeLayerBounds([0.3, 0.3, 0.4, 0.4], 0.5, 0.5);
  assert.deepEqual(grown, [0.3, 0.3, 0.7, 0.7]);
  const shrunk = K.resizeLayerBounds([0.3, 0.3, 0.4, 0.4], -0.9, -0.9);
  assert.deepEqual(shrunk, [0.3, 0.3, 0.05, 0.05]);
});

test('followFocusDecision is opt-in, switches on external focus change, ignores own echo, and guards typing', () => {
  const mkTree = (focused, activeWin = 'w1') => [{
    id: 's1',
    blocks: [{id: 'b1', label: 'sh1'}, {id: 'b2', label: 'sh2'}],
    windows: [
      {id: 'w1', active: activeWin === 'w1', focused: activeWin === 'w1' ? focused : 'b1'},
      {id: 'w2', active: activeWin === 'w2', focused: activeWin === 'w2' ? focused : 'b2'},
    ],
  }];
  const cur = {session: 's1', block: 'b1'};
  const prev = mkTree('b1'), next = mkTree('b2');
  // Off by default: does nothing.
  assert.deepEqual(K.followFocusDecision({enabled: false, prevTree: prev, nextTree: next, current: cur, ownFocus: null, lastKeyMs: 0, nowMs: 5000}), {act: 'none'});
  // On and idle: switches without echoing focus.
  assert.deepEqual(K.followFocusDecision({enabled: true, prevTree: prev, nextTree: next, current: cur, ownFocus: null, lastKeyMs: 1000, nowMs: 5000}), {act: 'switch', session: 's1', block: 'b2'});
  // Unchanged focus on a routine tree refresh: does nothing.
  assert.deepEqual(K.followFocusDecision({enabled: true, prevTree: next, nextTree: next, current: cur, ownFocus: null, lastKeyMs: 0, nowMs: 5000}), {act: 'none'});
  // Echo of our own focus request: ignored and cleared.
  assert.deepEqual(K.followFocusDecision({enabled: true, prevTree: prev, nextTree: next, current: cur, ownFocus: {session: 's1', block: 'b2', at: 4500}, lastKeyMs: 0, nowMs: 5000}), {act: 'none', clearOwn: true});
  // Key sent within the last second: shows notice instead of switching.
  assert.deepEqual(K.followFocusDecision({enabled: true, prevTree: prev, nextTree: next, current: cur, ownFocus: null, lastKeyMs: 4500, nowMs: 5000}), {act: 'notice', session: 's1', block: 'b2'});
  // Active window change also triggers switch.
  assert.deepEqual(K.followFocusDecision({enabled: true, prevTree: mkTree('b1', 'w1'), nextTree: mkTree('b2', 'w2'), current: cur, ownFocus: null, lastKeyMs: 0, nowMs: 5000}), {act: 'switch', session: 's1', block: 'b2'});
});
