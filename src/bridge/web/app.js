'use strict';
// rweb page. No framework, no network access except this origin. Everything that comes from
// Rex (labels, ids, terminal text) is untrusted: it only ever reaches the page as textContent
// or as terminal input, never as HTML.

const $ = id => document.getElementById(id);
const K = window.RwebKeys;
const LS = {
  get(k, d) { try { const v = localStorage.getItem('rweb.' + k); return v === null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem('rweb.' + k, JSON.stringify(v)); } catch {} },
};
// Input diagnostics: asked for with ?dbg=1, and on only once the bridge's `mode` message says it
// was started to log them (see `setDebug`).
const dbgAsked = new URLSearchParams(location.search).get('dbg') === '1';
let dbgOn = false;

const state = {
  ws: null, retry: 500, observe: false, locked: false, rexUp: true,
  update: null,                           // a newer rweb the bridge found (keys.js `updateVersion`), or null
  version: null,                          // this rweb's version, from the mode frame (keys.js `pageVersion`), or null
  viewGen: 0,                             // raised each time the page shows another terminal, or none (keys.js `holdView`)
  tokenMode: K.tokenModeFromPath(location.pathname),   // SSH tunnel (page under /s/<id>/, or `auth: "token"`); see `dropped`
  link: K.LINK_START,                     // {phase, why} of keys.js `linkStep`; loading the page is the first request
  retryTimer: 0,                          // Tailscale mode's backoff before the next connection
  linkChecked: false,                     // this connection's first message passed keys.js `looksLikeRweb` (token mode)
  tree: [], current: null,               // {session, block}
  opened: false,                          // the bridge confirmed it shows `current` (see `ready`)
  openedFromAlert: false,                 // true when switched via an alert toast (wait for `opened`, no auto-focus)
  cols: 80, rows: 24, historyRows: 0,
  soft: false,                            // a soft keyboard is in use
  latched: {ctrl: false, alt: false, shift: false},
  heldMods: {ctrl: 0, alt: 0, shift: 0},  // multi-touch modifier holds on #keys
  fontSize: K.clampFont(LS.get('fontSize', K.FONT_DEFAULT)),
  exited: null, tried: false,             // tried: the remembered terminal has been looked for
  restore: null,                          // {attempt, timer}: `current` is being restored (see `openRetry`)
  alerts: new Map(),                      // alertKey(session, block) -> {session, block, kind, detail, title, body, at}
  alertLastFire: new Map(),               // alertKey(session, block) -> {kind, at} for client cooldown
  alertSound: LS.get('alertSound', true) !== false,
  alertNotify: LS.get('alertNotify', false) === true,
  followFocus: LS.get('followFocus', false) === true,
  lastKeyAt: 0,                           // C4: timestamp of last outgoing key/text/paste
  ownFocus: null,                         // C4: {session, block, at} of our own focus_block/focus_window
  themeMode: K.normalizeThemeMode(LS.get('themeMode', 'rex')),
  rexTheme: null,                         // latest live `theme` frame from Rex
};
const link = {lastRx: performance.now(), healthy: false};

// ---- the terminal ----
// Two terminals can draw the screen. xterm.js is the default. wterm (the one Ovis uses) draws
// ordinary text rows, so the phone's own long-press selection, handles and Copy work on it.
// The ⋯ menu's switch chooses, and the choice is remembered on this device; `?term=wterm` or
// `?term=xterm` chooses for that page load only (keys.js `pickTerm`).
async function main() {
// A test token in the address would stay in history and be sent on every request; the server has
// put it in a cookie by now, so the address bar and the socket use the cookie from here on.
if (new URLSearchParams(location.search).has('token')) {
  const q = new URLSearchParams(location.search); q.delete('token');
  history.replaceState(null, '', location.pathname + (q.toString() ? '?' + q : '') + location.hash);
}
const kind = K.pickTerm(new URLSearchParams(location.search).get('term'), LS.get('term', 'wterm'));
const loadScript = src => new Promise((ok, no) => { const s = document.createElement('script'); s.src = src; s.onload = ok; s.onerror = () => no(new Error('could not load ' + src)); document.head.append(s); });
let term = null, fitAddon = null, termKind = 'xterm', startupNote = null;
// The live split's state (see "S4" below); here because layout and the theme read it from the start.
const split = {live: false, win: null, enlarged: null, zoomSeen: new Set(), views: new Map(), sizes: new Map(), body: null, why: ''};
let wtermPaste = () => {};                // set to sendPaste once the page is ready
if (kind === 'wterm') {
  try {
    const l = document.createElement('link'); l.rel = 'stylesheet'; l.href = 'vendor/wterm.css'; document.head.append(l);
    await loadScript('vendor/wterm.js'); await loadScript('wterm-shim.js');
    term = await window.makeWtermTerminal($('term'), {fontSize: state.fontSize});
    // wterm sends every paste it sees (a paste event, or a paste arriving as an input event) through
    // its `sendPaste`, which would type it. The page takes those over (see "pastes" below); without
    // the hook, wterm is not used.
    const inp = term.wt && term.wt.input;
    if (!inp || typeof inp.sendPaste !== 'function') { try { term.wt.destroy(); } catch {} $('term').replaceChildren(); $('term').classList.remove('rweb-wterm'); throw new Error('wterm: cannot take over pastes on this build'); }
    inp.sendPaste = text => { try { if (inp.selectionActions) inp.selectionActions.clearSelection(); } catch {} wtermPaste(String(text)); };
    // wterm types text a keyboard commits (its `input` and `compositionend` handlers) straight through
    // onData, so a phone keyboard's clipboard chip or a long composition would be typed, line ends and
    // all. While either handler runs, what it commits is typed only if it looks like typing (keys.js
    // `commitIsPaste`); anything else, and any paste-type input, goes the paste way. Its handlers were
    // bound when it started, so the listeners are swapped for the wrapped ones (and `destroy` still
    // removes them). Without these hooks wterm is not used.
    const ta = inp.textarea;
    if (!ta || typeof inp.handleInput !== 'function' || typeof inp.handleCompositionEnd !== 'function' || typeof inp._onInput !== 'function' || typeof inp._onCompositionEnd !== 'function') {
      try { term.wt.destroy(); } catch {} $('term').replaceChildren(); $('term').classList.remove('rweb-wterm'); throw new Error('wterm: cannot take over committed text on this build');
    }
    const committing = orig => function (ev) {
      // A touch Backspace: wterm sends DEL (or the program's key encoding) through onData; not text.
      if (ev && ev.inputType === 'deleteContentBackward' && this.touchPrimary) return orig.call(this, ev);
      const typed = this.onData, asPaste = !!ev && K.isPasteInput(ev.inputType);
      this.onData = (d, ...rest) => {
        if (asPaste || K.commitIsPaste(d)) { try { if (this.selectionActions) this.selectionActions.clearSelection(); } catch {} wtermPaste(String(d)); }
        else typed.call(this, d, ...rest);
      };
      try { return orig.call(this, ev); } finally { this.onData = typed; }
    };
    ta.removeEventListener('input', inp._onInput); ta.removeEventListener('compositionend', inp._onCompositionEnd);
    inp.handleInput = committing(inp.handleInput); inp.handleCompositionEnd = committing(inp.handleCompositionEnd);
    inp._onInput = inp.handleInput.bind(inp); inp._onCompositionEnd = inp.handleCompositionEnd.bind(inp);
    ta.addEventListener('compositionend', inp._onCompositionEnd); ta.addEventListener('input', inp._onInput);
    fitAddon = {proposeDimensions: () => term.proposeDimensions($('stage').clientWidth, $('stage').clientHeight)};
    termKind = 'wterm';
  } catch (e) { console.warn('wterm did not start; using xterm.js', e); startupNote = 'wterm did not start: using the standard terminal'; term = null; }
}
let suppressXtermFocus = 0;
function openOsc8Link(raw) {
  let u;
  try { u = new URL(String(raw || '')); } catch { return; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return;
  const shown = u.href;
  confirmAction({title: 'Open link?', message: `A program in this terminal linked to:\n${shown}`, ok: 'Open'}).then(ok => {
    if (ok) window.open(shown, '_blank', 'noopener,noreferrer');
  });
}
$('term').addEventListener('click', e => {
  const a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
  if (!a) return;
  e.preventDefault(); e.stopPropagation();
  openOsc8Link(a.getAttribute('href'));
}, true);
if (!term) {
  term = new Terminal({
    cols: 80, rows: 24, scrollback: 10000, allowProposedApi: true,
    fontFamily: 'ui-monospace, Menlo, Consolas, monospace', fontSize: state.fontSize, cursorBlink: true,
    linkHandler: {
      activate(_ev, uri) { openOsc8Link(uri); },
    },
  });
  fitAddon = new FitAddon.FitAddon();
  term.loadAddon(fitAddon);
  term.open($('term'));
  // Rex's own terminal answers programs' queries; this one must not, or the reply would be typed.
  for (const id of [{final:'c'},{prefix:'>',final:'c'},{prefix:'=',final:'c'},{final:'n'},{prefix:'?',final:'n'},
    {intermediates:'$',final:'p'},{prefix:'?',intermediates:'$',final:'p'},{prefix:'>',final:'q'},{final:'t'},{prefix:'?',final:'u'}])
    term.parser.registerCsiHandler(id, () => true);
  // Enabling focus reporting (CSI ? 1004 h) makes xterm.js emit an immediate \x1b[I or \x1b[O
  // reply while output is being processed; drop that output-triggered reply while still allowing
  // xterm.js to toggle the mode (return false).
  term.parser.registerCsiHandler({prefix: '?', final: 'h'}, params => {
    for (let i = 0; i < params.length; i++) {
      if (params[i] === 1004) {
        suppressXtermFocus++;
        queueMicrotask(() => { suppressXtermFocus = Math.max(0, suppressXtermFocus - 1); });
        break;
      }
    }
    return false;
  });
  term.parser.registerDcsHandler({intermediates:'$', final:'q'}, () => true);
  for (const n of [4, 10, 11, 12]) term.parser.registerOscHandler(n, data => data.includes('?'));
}

// The logo turns, slowly, while the terminal on screen is printing: each turn ends upright, and it keeps
// turning only if output came during the last moments (keys.js `keepTurning`). With reduced motion asked
// for, the CSS has no turn, so this changes nothing to see.
let lastOutputAt = 0;
function logoTurns() {
  lastOutputAt = Date.now();
  for (const id of ['crumb-logo', 'list-logo']) {
    const logo = $(id);
    if (logo && !logo.classList.contains('turning')) logo.classList.add('turning');
  }
}
for (const id of ['crumb-logo', 'list-logo']) {
  const logo = $(id);
  if (logo) logo.addEventListener('animationiteration', e => {
    if (!K.keepTurning(Date.now(), lastOutputAt)) e.target.classList.remove('turning');
  });
}

// Nothing goes out on a token-mode connection before its first message showed it is rweb (`connect`).
function send(obj) { if (state.ws && state.ws.readyState === 1 && state.linkChecked) state.ws.send(JSON.stringify(obj)); }
// `opened`: the bridge has said it shows state.current (an `opened` for it arrived). Until then the
// bridge may still be on the terminal shown before, so nothing is typed and its output is not drawn.
function ready() { return !!state.current && state.opened; }
// Typing does not wait for `opened` on normal switches (the bridge preserves message order),
// except when a switch was initiated from a terminal alert toast (wait until `opened` confirms).
function canType() { return !!state.current && (!state.openedFromAlert || state.opened) && !state.observe && state.rexUp && link.healthy; }
// Why typing was refused, for the notice.
function whyNot() { return !link.healthy ? 'Not connected: not sent' : 'Typing is off'; }

function syncLatchButtons() {
  for (const b of document.querySelectorAll('#keys [data-latch]')) {
    const m = b.dataset.latch;
    b.setAttribute('aria-pressed', String(Boolean(state.latched[m] || state.heldMods[m] > 0)));
  }
}
function activeMods() {
  return {
    ctrl: Boolean(state.latched.ctrl || state.heldMods.ctrl > 0),
    alt: Boolean(state.latched.alt || state.heldMods.alt > 0),
    shift: Boolean(state.latched.shift || state.heldMods.shift > 0),
  };
}
function clearLatched() {
  state.latched = {ctrl: false, alt: false, shift: false};
  syncLatchButtons();
}

// Pastes, mouse reports and keys xterm.js encodes come through onData. On a touch device typed
// text does not (see the soft keyboard below).
const PASSIVE_INPUT_RE = /^(?:\x1b\[[IO]|\x1b\[<35;[0-9;]+[Mm])+$/;
term.onData(d => {
  if (suppressXtermFocus > 0 && (d === '\x1b[I' || d === '\x1b[O')) return;
  d = K.stripReplies(d);                    // never type a terminal's answer to a program's question
  if (!d) return;
  if (!canType()) { if (state.current && !link.healthy) notice(whyNot()); return; }
  if (d === '\r') softReset();                       // a new line starts: forget what was typed
  const r = K.applyLatched(activeMods(), d);
  if (r.used) { markHeldChordsUsed(); clearLatched(); }
  if (!PASSIVE_INPUT_RE.test(r.text)) { state.lastKeyAt = Date.now(); clearAlert(state.current.session, state.current.block); }
  send({t: 'in', d: r.text});
});
term.onBinary(d => { d = K.stripReplies(d); if (d && canType()) send({t: 'in', d}); });

// ---- pastes ----
// Every paste goes to Rex as a paste ({t: 'paste'}), never as typed input, and without ESC or C1
// controls (keys.js `cleanPaste`): a pasted text that carried its own "end of paste" would otherwise
// have the rest typed as commands. Neither terminal's own paste handling runs: these listeners sit on
// the terminal's container in the capture phase, so they see the events before anything inside it
// and stop them there. wterm's other way in (a paste arriving as an input event) comes here through
// the hook set up where wterm starts (`wtermPaste`).
// A paste over the bridge's limit is refused here with a notice: sent, it would close the connection.
// A paste with line ends into a program that has not turned on bracketed paste would run line by
// line: the bridge refuses it (`confirm_multiline`) and the page asks first (`askMultiline`). The text
// is kept for that question only until it is answered, the terminal changes, or a few seconds pass.
// A paste that had to wait (for the clipboard, for the Paste box) comes with the view it was asked in
// (`held`, from `holdView`) and is sent only if that is still the view on screen; every paste names
// its terminal, and the bridge refuses one that is not for the terminal it has open.
const multi = {pending: null, timer: 0};
function forgetPaste() { multi.pending = null; clearTimeout(multi.timer); }
function holdView() { return K.holdView(state.current, state.viewGen); }
function stillView(held) { return K.stillView(held, state.current, state.viewGen); }
const VIEW_CHANGED = 'Not sent: the terminal on screen changed';
function sendPaste(text, held) {
  const d = K.cleanPaste(text || '');
  if (!d) return;
  if (held !== undefined && !stillView(held)) { notice(VIEW_CHANGED); return; }
  if (!canType()) { if (state.current) notice(whyNot()); return; }
  const view = held || holdView();
  const tooLong = K.pasteRefusal(d, view);
  if (tooLong) { notice(tooLong); return; }
  if (soft.on) softReset();
  if (/[\r\n]/.test(d)) {
    forgetPaste();
    multi.pending = {d, view};
    multi.timer = setTimeout(forgetPaste, 15000);
  }
  state.lastKeyAt = Date.now();
  clearAlert(view.session, view.block);
  send({t: 'paste', d, session: view.session, block: view.block});
}
wtermPaste = sendPaste;
async function askMultiline(msg) {
  const p = multi.pending, dlg = $('mldlg'); forgetPaste();
  if (!p || !stillView(p.view)) { notice(msg || 'Paste not sent'); return; }
  if (dlg.open) { notice('Paste not sent: answer the open question first'); return; }
  const v = K.pastePreview(p.d);
  const r = await dialogResult(dlg, done => {
    $('ml-msg').textContent = `This text has ${v.lines} line${v.lines === 1 ? '' : 's'}. The program in this terminal has not turned on bracketed paste, so each line may run as soon as it arrives.`;
    $('ml-text').textContent = v.shown;
    $('ml-text').scrollTop = 0;
    $('ml-note').textContent = v.cut ? `Showing the first ${K.PREVIEW_MAX_CHARS.toLocaleString('en')} of ${v.chars.toLocaleString('en')} characters.` : '';
    $('ml-note').hidden = !v.cut;
    $('ml-cancel').onclick = () => done(null);
    dlg.querySelector('form').onsubmit = e => { e.preventDefault(); done('yes'); };
    setTimeout(() => $('ml-cancel').focus(), 0);     // the safe choice has the focus
  });
  if (r !== 'yes') return;
  if (!stillView(p.view)) { notice(VIEW_CHANGED); return; }
  if (!canType()) { notice(whyNot()); return; }
  send({t: 'paste', d: p.d, force: true, session: p.view.session, block: p.view.block});
}
$('term').addEventListener('paste', e => {
  e.preventDefault(); e.stopPropagation();
  sendPaste(e.clipboardData ? e.clipboardData.getData('text/plain') : '');
}, true);
// A soft keyboard's paste (and a drop) can come as an input event with no paste event before it.
// A replacement (a spelling suggestion) is left to the input event that follows: it replaces text
// already in the box, which only the soft-keyboard mirror and wterm's handler (both hooked) can see.
$('term').addEventListener('beforeinput', e => {
  if (!K.isPasteInput(e.inputType) || e.inputType === 'insertReplacementText') return;
  const text = e.data || (e.dataTransfer && e.dataTransfer.getData('text/plain')) || '';
  if (!text) return;            // nothing to take here: the input event that follows is a paste too
  e.preventDefault(); e.stopPropagation();
  sendPaste(text);
}, true);

// ---- soft keyboard ----
// Phone keyboards compose words, hold them back until you press space, and on Backspace re-open
// the word they already committed. xterm.js's overlay then shows text the shell no longer has.
// So on a touch device the page takes over: the hidden text box holds what has been typed since
// the last Enter, and every change to it is mirrored to the shell at once (delete what went,
// type what came). The shell's own echo is then the only display, as with a desktop keyboard.
const soft = {on: termKind === 'xterm' && matchMedia('(pointer: coarse)').matches, prev: '', composing: false};
function softReset() { soft.prev = ''; if (term.textarea && term.textarea.value !== '') term.textarea.value = ''; }
function softSync(pasted) {
  const ta = term.textarea, now = ta.value;
  const e = K.editsBetween(soft.prev, now);
  soft.prev = now;
  if (!e.deletes && !e.inserts) return;
  if (!canType()) { if (state.current) notice(whyNot()); return; }
  // A paste the beforeinput listener could not take, or text the keyboard committed that does not
  // look like typing (keys.js `commitIsPaste`: lines, ESC or C1, or long): it goes the paste way.
  if (pasted || K.commitIsPaste(e.inserts)) {
    if (e.deletes) send({t: 'in', d: '\x7f'.repeat(e.deletes)});
    return sendPaste(e.inserts);
  }
  // A soft keyboard cannot type ESC or C1 controls; any in the box came from somewhere else.
  let ins = K.cleanPaste(e.inserts);
  if (!e.deletes) { const r = K.applyLatched(activeMods(), ins); if (r.used) { markHeldChordsUsed(); clearLatched(); } ins = r.text; }
  state.lastKeyAt = Date.now();
  send({t: 'in', d: '\x7f'.repeat(e.deletes) + ins});
  if (!soft.composing && Array.from(now).length > 100) softReset();   // keep the text box short
}
(function installSoft() {
  if (termKind !== 'xterm') return;           // wterm does its own soft-keyboard input
  // Capture phase on the terminal's outer element: it runs before anything on the text box, so
  // xterm.js's own handlers (registered on the box earlier than we could) never see these events.
  const root = term.element;
  const only = (fn) => e => { if (e.target === term.textarea && soft.on) { e.stopPropagation(); fn(e); } };
  root.addEventListener('compositionstart', only(() => { soft.composing = true; }), true);
  root.addEventListener('compositionupdate', only(() => {}), true);
  root.addEventListener('compositionend', only(() => { soft.composing = false; }), true);
  root.addEventListener('beforeinput', only(() => {}), true);
  root.addEventListener('input', only(e => softSync(K.isPasteInput(e.inputType))), true);
})();

// Physical keys go to Rex, which encodes them for the program's keyboard mode. Keys with no usable
// code (phone keyboards, input methods) are the soft keyboard's business.
term.attachCustomKeyEventHandler(e => {
  if (e.type !== 'keydown' && e.type !== 'keyup') return false;
  const softKey = e.isComposing || e.keyCode === 229 || e.key === 'Unidentified' || !e.code;
  if (softKey) { state.soft = true; if (!e.code && termKind === 'xterm') soft.on = true; }
  if (soft.on && e.type === 'keydown') {
    // Backspace: with text in the box the input event does the deleting; with none, xterm sends DEL.
    if (e.key === 'Backspace') return term.textarea.value.length === 0;
    if (e.key === 'Enter') return true;               // xterm sends the line end, and the box is cleared
    if (softKey) return false;                          // everything else is the input event's job
  }
  if (softKey) return true;
  if (state.soft && (e.key === 'Enter' || e.key === 'Backspace')) return true;
  if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'v') return true;      // paste
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'c' && term.hasSelection()) return true; // copy
  // Ctrl+Alt+arrow moves focus; Ctrl+Alt+Shift+arrow swaps with the pane that way (0.6.0 C2).
  if (split.live && e.ctrlKey && e.altKey && !e.metaKey && /^Arrow/.test(e.key)) {
    if (e.type === 'keydown') {
      const dir = e.key.slice(5).toLowerCase();
      if (e.shiftKey) splitSwap(dir); else splitMove(dir);
    }
    e.preventDefault(); return false;
  }
  if (!canType()) { if (e.type === 'keydown' && state.current && !link.healthy) notice(whyNot()); return false; }
  const mods = {shift: e.shiftKey, ctrl: e.ctrlKey, alt: e.altKey, super: e.metaKey};
  const text = (e.key.length === 1 && !e.ctrlKey && !e.metaKey) ? e.key : '';
  if (e.type === 'keydown') { state.lastKeyAt = Date.now(); clearAlert(state.current.session, state.current.block); }
  send({t: 'key', key: K.keyObject(K.snake(e.code), mods, e.type === 'keyup' ? 'release' : (e.repeat ? 'repeat' : 'press'), text)});
  e.preventDefault();
  return false;
});

// ---- layout: draw at Rex's size and shrink to fit; Rex's size changes only when asked ----
// Like Ovis: on a touch screen the text keeps the size chosen with +/- and Rex's terminal is resized to
// fit the screen (it changes for everyone viewing it). Elsewhere, and when switched off in the menu,
// Rex's size is kept and wterm shrinks its text to fit instead.
const COARSE = matchMedia('(pointer: coarse)');
function autoFitOn() { return LS.get('autofit', COARSE.matches) === true && termKind === 'wterm'; }
let fitTimer = 0, lastFit = '';
function scheduleFit() {
  clearTimeout(fitTimer);
  fitTimer = setTimeout(() => {
    if (!autoFitOn() || split.live || !ready() || state.observe || !state.rexUp || document.visibilityState !== 'visible') return;
    const stage = $('stage'); if ($('pane').hidden) return;
    const d = term.proposeDimensions(stage.clientWidth - 2, stage.clientHeight);
    if (!d || (d.cols === state.cols && d.rows === state.rows)) return;
    const key = d.cols + 'x' + d.rows; if (key === lastFit) return;     // asked already; do not repeat
    lastFit = key; send({t: 'fit', cols: d.cols, rows: d.rows, session: state.current.session, block: state.current.block});
  }, 350);
}
function layout() {
  const stage = $('stage');
  if ($('pane').hidden) return;
  if (split.live && split.body) {
    // A pane of a live split: drawn at Rex's size, the font fitted to its box (never resized from here).
    term.fitFont(state.fontSize, split.body.w, split.body.h);
    for (const v of split.views.values()) fitPaneView(v);
    return;
  }
  if (autoFitOn()) { $('term').style.transform = ''; term.setFontPx(state.fontSize); scheduleFit(); return; }
  if (termKind === 'wterm') {
    // No CSS scaling for wterm (it would break its cell measuring and typing overlay): the font shrinks instead.
    $('term').style.transform = '';
    term.fitFont(state.fontSize, stage.clientWidth - 2, stage.clientHeight);
    return;
  }
  const screen = term.element && term.element.querySelector('.xterm-screen');
  if (!screen) return;
  const scale = K.fitScale(stage.clientWidth, screen.offsetWidth);
  $('term').style.transform = scale < 1 ? `scale(${scale})` : '';
}
new ResizeObserver(() => { renderSplit(); layout(); }).observe($('stage'));

// The visible height changes when a soft keyboard opens: follow it so the cursor stays in view.
function followViewport() {
  const vv = window.visualViewport;
  document.documentElement.style.setProperty('--vh', (vv ? Math.round(vv.height) : innerHeight) + 'px');
  if (vv) scrollTo(0, 0);
}
if (window.visualViewport) { visualViewport.addEventListener('resize', followViewport); visualViewport.addEventListener('scroll', followViewport); }
followViewport();

const PREFERS_LIGHT = matchMedia('(prefers-color-scheme: light)');
const XTERM_ANSI = ['black','red','green','yellow','blue','magenta','cyan','white','brightBlack','brightRed','brightGreen','brightYellow','brightBlue','brightMagenta','brightCyan','brightWhite'];
function applyChromePalette(p) {
  const r = document.documentElement;
  r.setAttribute('data-scheme', p.scheme);
  const vars = {
    '--canvas': p.canvas, '--panel': p.panel, '--panel-subtle': p.panelSubtle, '--raised': p.raised,
    '--term-bg': p.termBg, '--term-fg': p.termFg, '--term-cursor': p.termCursor,
    '--line-subtle': p.lineSubtle, '--line': p.line,
    '--control': p.control, '--control-hover': p.controlHover, '--control-active': p.controlActive,
    '--fg': p.fg, '--dim': p.dim, '--dim-2': p.dim2,
    '--accent': p.accent, '--accent-solid': p.accentSolid, '--accent-on-solid': p.accentOnSolid, '--accent-container': p.accentContainer,
    '--good': p.good, '--warn': p.warn, '--bad': p.bad,
    '--banner-bg': p.bannerBg, '--banner-fg': p.bannerFg, '--banner-line': p.bannerLine,
    '--bad-banner-bg': p.badBannerBg, '--bad-banner-fg': p.badBannerFg, '--bad-banner-line': p.badBannerLine,
    '--selection-bg': p.selectionBg,
  };
  for (const [k, v] of Object.entries(vars)) r.style.setProperty(k, v);
  $('theme-color').setAttribute('content', p.panelSubtle);
  if (termKind === 'wterm') {
    state.termTheme = {
      foreground: p.termFg, background: p.termBg, cursor: p.termCursor,
      palette: p.palette.map((c, i) => `${i}=${String(c).replace(/^#/, '')}`),
    };
    term.options.theme = state.termTheme;
    for (const v of split.views.values()) if (v.term) v.term.options.theme = state.termTheme;
  } else {
    const xt = {foreground: p.termFg, background: p.termBg, cursor: p.termCursor, selectionBackground: p.selectionBg};
    p.palette.forEach((c, i) => { if (XTERM_ANSI[i]) xt[XTERM_ANSI[i]] = c; });
    term.options.theme = xt;
  }
}
function applyActiveTheme() {
  const fallback = PREFERS_LIGHT.matches ? 'merino-light' : 'merino-dark';
  const p = state.themeMode === 'rex'
    ? K.deriveRexChrome(state.rexTheme, fallback)
    : K.REX_THEMES[state.themeMode] || K.REX_THEMES[fallback];
  applyChromePalette(p);
}
function applyTheme(t) {
  state.rexTheme = t;
  if (state.themeMode === 'rex') applyActiveTheme();
}
if (PREFERS_LIGHT.addEventListener) PREFERS_LIGHT.addEventListener('change', () => { if (state.themeMode === 'rex' && !state.rexTheme) applyActiveTheme(); });
applyActiveTheme();

function setFontSize(n) {
  state.fontSize = K.clampFont(n); LS.set('fontSize', state.fontSize);
  if (termKind === 'xterm') term.options.fontSize = state.fontSize;
  lastFit = '';
  requestAnimationFrame(layout);
  const el = $('font-now'); if (el) el.textContent = state.fontSize + ' px';
}

// ---- status and alerts ----
const ALERT_CLICK_GUARD_MS = 600;
function hideNotice() {
  const n = $('notice');
  n.hidden = true;
  n.classList.remove('alert-toast');
  n.replaceChildren();
  clearTimeout(notice.t);
}
function notice(text) {
  const n = $('notice');
  n.classList.remove('alert-toast');
  n.replaceChildren(document.createTextNode(text));
  n.hidden = false;
  clearTimeout(notice.t);
  notice.t = setTimeout(hideNotice, 4500);
}
// Distinct, rweb-framed toast for terminal alerts: top-anchored, explicit Open button, and ignores
// clicks for ALERT_CLICK_GUARD_MS after appearing or changing so background output cannot hijack a
// click into an attacker's terminal.
function alertNotice(summary, onOpen) {
  const n = $('notice');
  const shownAt = Date.now();
  n.classList.add('alert-toast');
  const body = el('div', 'alert-body');
  body.append(el('span', 'alert-head', `Terminal alert \u00b7 ${summary.where}`));
  body.append(el('span', 'alert-msg', summary.body));
  const btn = el('button', 'alert-open', 'Open');
  btn.type = 'button';
  btn.onclick = () => {
    if (Date.now() - shownAt < ALERT_CLICK_GUARD_MS) return;
    hideNotice();
    onOpen();
  };
  n.replaceChildren(body, btn);
  n.hidden = false;
  clearTimeout(notice.t);
  notice.t = setTimeout(hideNotice, 4500);
}

// Synthesized chime via Web Audio API: zero audio files, works under the page's strict CSP.
// Unlocked on the first user gesture or when Alert sound is toggled on.
let audioCtx = null;
function ensureAudio() {
  const AC = window.AudioContext || window.webkitAudioContext;
  if (!AC) return null;
  if (!audioCtx) { try { audioCtx = new AC(); } catch { return null; } }
  if (audioCtx.state === 'suspended') { try { audioCtx.resume().catch(() => {}); } catch {} }
  return audioCtx;
}
function unlockAudioOnce() { if (state.alertSound) ensureAudio(); }
document.addEventListener('pointerdown', unlockAudioOnce, {passive: true});
document.addEventListener('keydown', unlockAudioOnce, {passive: true});

function playAlertChime(kind) {
  const ctx = ensureAudio();
  if (!ctx || ctx.state !== 'running') return;
  try {
    const now = ctx.currentTime;
    const notes = kind === 'error' ? [[440, 0, 0.14], [329.63, 0.12, 0.16]]
      : kind === 'bell' ? [[493.88, 0, 0.18]]
      : [[523.25, 0, 0.13], [659.25, 0.11, 0.18]];
    const peak = kind === 'bell' ? 0.11 : 0.14;
    for (const [freq, off, dur] of notes) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(freq, now + off);
      gain.gain.setValueAtTime(0.0001, now + off);
      gain.gain.linearRampToValueAtTime(peak, now + off + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + off + dur);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + off);
      osc.stop(now + off + dur + 0.02);
    }
  } catch {}
}

function termLabels(session, block) {
  for (const s of state.tree) if (s.id === session) {
    const b = s.blocks.find(x => x.id === block);
    return {session: s.label, block: b ? b.label : ''};
  }
  return {session: '', block: ''};
}

function updateTitleAndAlertDots() {
  const info = currentInfo();
  const names = info ? {session: info.s.label, block: info.b.label} : null;
  document.title = K.pageTitle(names, state.alerts.size);
  let otherAlert = false;
  for (const a of state.alerts.values()) {
    if (!sameTerm(a, state.current)) { otherAlert = true; break; }
  }
  const menu = $('menu');
  if (menu) {
    menu.classList.toggle('has-alert', otherAlert);
    menu.setAttribute('aria-label', otherAlert ? 'Sessions and terminals (waiting for input)' : 'Sessions and terminals');
  }
}

let alertRenderRaf = 0;
function scheduleAlertRender() {
  if (alertRenderRaf) return;
  alertRenderRaf = requestAnimationFrame(() => {
    alertRenderRaf = 0;
    renderTree(); renderCrumb(); updateTitleAndAlertDots();
  });
}

function clearAlert(session, block) {
  const key = K.alertKey(session, block);
  if (!state.alerts.delete(key)) return;
  scheduleAlertRender();
}

function clearAllAlerts() {
  if (!state.alerts.size) return;
  state.alerts.clear();
  scheduleAlertRender();
}

function knownInTree(session, block) {
  return state.tree.some(s => s.id === session && s.blocks.some(b => b.id === block));
}

function pruneAlerts() {
  if (!state.alerts.size) return;
  let changed = false;
  for (const [key, a] of state.alerts) {
    if (!knownInTree(a.session, a.block)) { state.alerts.delete(key); changed = true; }
  }
  if (changed) updateTitleAndAlertDots();
}

function fireDesktopNotification(a, summary) {
  if (!state.alertNotify || typeof Notification === 'undefined' || Notification.permission !== 'granted') return;
  try {
    const n = new Notification(summary.title, {
      body: summary.body,
      tag: 'rweb:' + K.alertKey(a.session, a.block),
      renotify: true,
      silent: state.alertSound,
    });
    n.onclick = () => {
      try { window.focus(); } catch {}
      openBlock(a.session, a.block, false, true);
      try { n.close(); } catch {}
    };
  } catch {}
}

function onAlert(m) {
  if (!m) return;
  if (m.kind === 'reset') { clearAllAlerts(); return; }
  if (!m.session || !m.block) return;
  const key = K.alertKey(m.session, m.block);
  if (m.kind === 'clear') { clearAlert(m.session, m.block); return; }
  if (state.tree.length > 0 && !knownInTree(m.session, m.block)) return;
  const fire = K.shouldFireAlert(m.kind, {sound: state.alertSound, notify: state.alertNotify});
  if (!fire.visual) return;
  const now = Date.now();
  const allowed = K.alertCooldownOk(state.alertLastFire, key, m.kind, now);
  if (!allowed && state.alerts.has(key)) return;
  const summary = K.alertSummary(m, termLabels(m.session, m.block));
  state.alerts.set(key, {
    session: m.session, block: m.block, kind: m.kind, detail: m.detail || null,
    title: summary.title, body: summary.body, at: now,
  });
  scheduleAlertRender();
  if (!allowed) return;
  if (!sameTerm(m, state.current)) {
    alertNotice(summary, () => openBlock(m.session, m.block, false, true));
  }
  if (fire.sound) playAlertChime(m.kind);
  if (fire.notify) fireDesktopNotification(m, summary);
}

async function toggleDesktopNotify() {
  if (state.alertNotify) {
    state.alertNotify = false; LS.set('alertNotify', false);
    notice('Browser notifications off');
    return;
  }
  if (typeof Notification === 'undefined') {
    notice('This browser does not support notifications.');
    return;
  }
  let perm = Notification.permission;
  if (perm === 'default') {
    try { perm = await Promise.resolve(Notification.requestPermission()); } catch { perm = 'denied'; }
  }
  if (perm === 'granted') {
    state.alertNotify = true; LS.set('alertNotify', true);
    notice('Browser notifications on');
  } else {
    state.alertNotify = false; LS.set('alertNotify', false);
    notice('Notifications are blocked in your browser settings.');
  }
}
function renderStatus() {
  const dot = $('dot');
  let cls = 'good', label = 'connected', banner = null, bad = false;
  const waiting = state.link.phase === 'waiting';
  if (waiting) { cls = 'bad'; label = 'disconnected'; banner = K.waitText(state.link.why); bad = true; }
  else if (!state.ws || state.ws.readyState !== 1) { cls = 'warn'; label = 'reconnecting'; banner = 'Reconnecting…'; }
  else if (!link.healthy) { cls = 'warn'; label = 'connection stalled'; banner = 'Connection stalled: typing is paused until it recovers.'; }
  else if (!state.rexUp) { cls = 'bad'; label = 'Rex unreachable'; banner = 'Rex is not reachable. This page will reconnect when it is back.'; bad = true; }
  else if (state.observe) { banner = state.locked ? 'View only (locked by the server): nothing you do here changes anything.' : 'View only: typing and changes are off.'; }
  else if (state.exited !== null) { banner = `The program in this terminal exited (${state.exited}).`; }
  dot.className = 'dot ' + cls; dot.setAttribute('aria-label', label); dot.title = label;
  const b = $('banner'); b.hidden = banner === null; $('banner-text').textContent = banner || ''; b.className = bad ? 'bad' : '';
  $('banner-act').hidden = !waiting;
  requestAnimationFrame(layout);
}

// ---- connection ----
// A phone's connection through Tailscale Serve can go silently dead. So: ask for a reply every
// 3 s, and if nothing has come back for 8 s give the socket up and open a new one at once. Typing
// is refused until something arrives, so no keystroke is sent into a dead connection.
// In token mode (an SSH tunnel) each request (loading the page, a tap on Reconnect) makes one
// connection attempt and nothing reconnects by itself: whatever answers on this origin once the
// tunnel is down may not be rweb, and would get the page's cookie (E4, M2: keys.js `linkStep`). The
// page says why it stopped and reconnects when the person taps Reconnect.
function step(ev) { const r = K.linkStep(state.link, ev, state.tokenMode); state.link = {phase: r.phase, why: r.why}; return r.act; }
function stopRetry() { clearTimeout(state.retryTimer); state.retryTimer = 0; }
function dropped(delay) {
  stopRetry();
  if (step('close') !== 'retry') { state.ws = null; link.healthy = false; renderStatus(); return; }
  if (delay > 0) {
    const ws = state.ws;
    state.retryTimer = setTimeout(() => {
      state.retryTimer = 0;
      if (state.ws !== ws) return;
      // Token mode became known meanwhile: never a connection from a timer then.
      if (state.tokenMode) { dropped(0); return; }
      connect();
    }, delay);
    state.retry = Math.min(state.retry * 2, 4000);
  } else { state.retry = 500; connect(); }
}
// The person asked for a new connection (the banner's button, the menu's Reconnect): one attempt in
// token mode; in Tailscale mode the usual backoff follows if it fails.
function reconnectNow() {
  stopRetry(); step('ask'); state.retry = 500;
  if (state.ws) { const w = state.ws; state.ws = null; try { w.close(); } catch {} }
  connect();
}
$('banner-act').onclick = reconnectNow;
// Its first message was not rweb's (token mode): close it and show nothing it sent.
function notRweb(ws) {
  stopRetry();
  state.ws = null; try { ws.close(); } catch {}
  step('foreign'); link.healthy = false; renderStatus();
}
function connect() {
  stopRetry();
  const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}${location.pathname.replace(/[^/]*$/, '')}ws${location.search}`);
  state.ws = ws; ws.binaryType = 'arraybuffer';
  // A new connection invalidates anything that was waiting on the previous one (paste, dialogs,
  // copy/clip replies, pending terminal creation, alerts, downloads and unstarted uploads).
  // An upload PUT already in flight (`xf.xhr`) stays running so the bridge can finish saving it.
  state.opened = false; state.openedFromAlert = false; state.viewGen++; state.pendingNew = null;
  forgetPaste(); copyPendingView = null; if (!xf.xhr) xf.current = null; xf.dlPending = 0; clearAllAlerts();
  const mine = () => state.ws === ws;          // a socket we abandoned must not act
  // Token mode: nothing is sent (see `send`) and nothing received is used until the first message
  // passed keys.js `looksLikeRweb`.
  state.linkChecked = !state.tokenMode;
  const restore = () => { if (state.current) { startRestore(); send({t: 'open', session: state.current.session, block: state.current.block}); } };
  link.lastRx = performance.now(); link.healthy = false; renderStatus();
  ws.onopen = () => {
    if (!mine()) return;
    state.retry = 500; link.lastRx = performance.now();
    step('open');
    if (state.linkChecked) restore();
    renderStatus();
  };
  ws.onclose = () => {
    if (!mine()) return;
    link.healthy = false; handleUploadSocketClose(); renderStatus();
    dropped(state.retry);
  };
  ws.onmessage = ev => {
    if (!mine()) return;
    if (!state.linkChecked) {
      if (!state.tokenMode || K.looksLikeRweb(ev.data)) { state.linkChecked = true; restore(); }
      else { notRweb(ws); return; }
    }
    link.lastRx = performance.now();
    if (!link.healthy) { link.healthy = true; renderStatus(); }
    // Output is drawn only once the bridge has said it shows this page's terminal (see `ready`).
    if (typeof ev.data !== 'string') { if (ready()) { term.write(new Uint8Array(ev.data)); logoTurns(); } return; }
    let m; try { m = JSON.parse(ev.data); } catch { return; }
    try { handleMessage(m); } catch (e) { if (dbgOn) dbgSend({ev: 'handler-threw', mt: m.t, msg: String(e && e.stack || e).slice(0, 300)}); }
  };
}
setInterval(() => send({t: 'ping'}), 3000);
setInterval(() => {
  const ws = state.ws;
  if (!ws || ws.readyState !== 1) return;
  const quiet = performance.now() - link.lastRx;
  if (quiet > 5000 && link.healthy) { link.healthy = false; renderStatus(); }
  if (quiet > 8000) {
    state.ws = null; try { ws.close(); } catch {}
    dropped(0);
  }
}, 1000);

function handleMessage(m) {
  switch (m.t) {
    case 'mode': state.tokenMode = K.tokenModeFrom(state.tokenMode, m); setDebug(K.debugOn(dbgAsked, m)); state.canDownload = !!m.download; state.canUpload = !!m.upload; state.observe = m.observe; state.locked = m.locked; state.rexUp = m.rex_up; state.update = K.updateVersion(m); state.version = K.pageVersion(m); renderUpdate(); updateControls(); renderStatus(); renderSplit(); break;
    case 'rex': state.rexUp = m.up; if (!m.up) clearAllAlerts(); renderStatus(); if (m.up) retryOpenNow(); break;
    case 'tree': {
      const prevTree = state.tree;
      state.tree = m.sessions; pruneAlerts(); renderAll(); maybeRestore();
      // Thumbnails and pane sizes of terminals that are gone are dropped, so neither grows without bound.
      for (const k of [...peeks.keys()]) { let sb = null; try { sb = JSON.parse(k); } catch {} if (!Array.isArray(sb) || !knownInTree(sb[0], sb[1])) peeks.delete(k); }
      for (const b of [...split.sizes.keys()]) if (!state.tree.some(x => x.blocks.some(y => y.id === b))) split.sizes.delete(b);
      sizeChangedPanes();
      const pn = state.pendingNew;                               // a terminal was just added with +: switch to it
      if (pn) {
        if (Date.now() - pn.at > 5000 || pn.viewGen !== state.viewGen) {
          state.pendingNew = null;
        } else {
          const s = state.tree.find(x => x.id === pn.session);
          if (s && s.blocks.length > pn.count) {
            state.pendingNew = null;
            // A split: the pane Rex focused, which is the new one; otherwise the last terminal.
            const w = pn.anchor ? K.windowOf(s, pn.anchor) : null;
            const fresh = w && w.focused && w.focused !== pn.anchor && s.blocks.some(b => b.id === w.focused) ? w.focused : s.blocks[s.blocks.length - 1].id;
            openBlock(s.id, fresh);
          }
        }
      } else {
        followRexFocus(prevTree);
      }
      break;
    }
    case 'opened':
      // Another terminal's (the bridge had not switched yet, or has left this one): not drawn here, and
      // nothing is typed until this terminal's own `opened` arrives.
      if (!sameTerm(m, state.current)) { state.opened = false; break; }
      const fromAlert = state.openedFromAlert;
      state.opened = true; state.openedFromAlert = false; stopRestore();
      state.info = null; renderInfo(); pollInfo();
      state.cols = m.cols; state.rows = m.rows; state.historyRows = m.history_rows;
      state.exited = (m.exited !== undefined && m.exited !== null) ? m.exited : null;
      $('empty').hidden = true; $('pane').hidden = false; $('keys').hidden = false;
      renderPhoneChrome();
      term.resize(m.cols, m.rows); split.sizes.set(m.block, {cols: m.cols, rows: m.rows}); renderSplit(); layout(); updateControls(); renderStatus();
      if (focusOnOpen() && !fromAlert) term.focus();
      pumpUploads();
      break;
    case 'peek': if (typeof m.session === 'string' && typeof m.block === 'string') showPeek(m); break;
    case 'theme': if (ready()) applyTheme(m); break;
    case 'info':
      if (ready()) {
        state.info = m;
        // Reconcile any stale blocked/error alert badge for the active terminal against live info.
        const curKey = K.alertKey(state.current.session, state.current.block);
        const curAlert = state.alerts.get(curKey);
        if (curAlert && (curAlert.kind === 'blocked' || curAlert.kind === 'error') && m.state !== 'blocked' && m.state !== 'error') {
          clearAlert(state.current.session, state.current.block);
        }
        renderInfo();
      }
      break;
    case 'alert': onAlert(m); break;
    case 'exited': if (ready()) { state.exited = m.code; renderStatus(); } break;
    // A late `closed` for a terminal the page has left since is not about the one it shows (H3).
    case 'closed': if (K.aboutTerm(m, state.current)) showEmpty('That terminal was closed.'); break;
    case 'notice': notice(m.msg); break;
    case 'error': onError(m); break;
    case 'text': {
      const v = copyPendingView; copyPendingView = null;
      if (ready() && stillView(v)) openCopy(m.text, m.truncated);
      break;
    }
    case 'clip': {
      const v = copyPendingView; copyPendingView = null;
      if (!ready() || !stillView(v)) break;
      // A program chose this text: shown and copied without control characters, and labelled as its.
      const t = typeof m.text === 'string' ? K.cleanClip(m.text) : '';
      if (t) openCopy(t, false, true); else notice('Nothing has been copied by a program in this terminal yet.');
      break;
    }
    case 'ls': if (ready() && stillView(xf.view)) renderDir(m); break;
    case 'xfer': onXfer(m); break;
    case 'pong': break;
  }
}

// A refusal names the message it refuses (`for`); a rate refusal also says `rate: true`. An older
// bridge said `for: 'rate'` without naming the message. Whatever was waiting on the refused message is
// let go here, so nothing waits for an answer that will not come.
function onError(m) {
  const f = m.for, msg = String(m.msg || 'refused');
  // A refused open names the terminal it asked for; one for a terminal the page has left since is
  // ignored (H3). An old bridge's unnamed rate refusal while a terminal is opening is taken as that
  // open's: it is the only message sent then.
  // A thumbnail that could not be read stays blank: nothing to tell the person.
  if (f === 'peek') return;
  if (f === 'open') { openRefused(m, msg); return; }
  if (f === 'rate' && state.current && !state.opened) { openRefused({for: 'open', rate: true}, msg); return; }
  if (f === 'paste' && m.code === 'confirm_multiline') { askMultiline(msg); return; }
  // The bridge closes the connection after this one; the page reconnects as usual (in token mode,
  // on a tap: see `dropped`).
  if (f === 'message') { notice(`Not sent: the message was ${msg}`); return; }
  switch (f) {
    case 'rate':                                     // an older bridge: it could be any of these
      ulRefused(msg, true); state.pendingNew = null; xf.dlPending = 0; lastFit = ''; $('xf-list').setAttribute('aria-busy', 'false');
      notice(`Refused: ${msg}`); return;
    case 'ls':
      $('xf-list').setAttribute('aria-busy', 'false');
      if (m.code === 'stale' || m.code === 'reload') { if ($('xferdlg').open) $('xferdlg').close(); break; }
      xfNote(`Cannot list that folder: ${msg}`); return;
    case 'dl':
      xf.dlPending = Math.max(0, xf.dlPending - 1);
      if (m.code === 'stale' || m.code === 'reload') { if ($('xferdlg').open) $('xferdlg').close(); break; }
      xfNote(`Cannot download: ${msg}`); notice(`Cannot download: ${msg}`); return;
    case 'ul': ulRefused(m.code === 'stale' ? 'the terminal on screen changed' : msg, m.rate === true); return;
    case 'new_terminal': case 'manage': state.pendingNew = null; break;
    case 'fit': lastFit = ''; break;                 // the next layout may ask again
    case 'info': return;                             // a background poll: the next one tries again
    case 'paste': forgetPaste(); break;
  }
  // The bridge has another terminal open for this page than the one the message named, or the page
  // is one an earlier rweb served (it names none).
  if (m.code === 'stale') { notice(VIEW_CHANGED); return; }
  if (m.code === 'reload') { notice('This page is from an earlier rweb: reload it'); return; }
  switch (f) {
    case 'manage': case 'input': notice(msg); return;
  }
  notice(`${f}: ${msg}`);
}
// The bridge left the terminal it was on, so the page shows none, unless the refusal is for another
// terminal (ignored) or one that may pass while the terminal is restored after a (re)connect (retried,
// keeping the terminal and the one this device remembers: H4).
function openRefused(m, msg) {
  const what = K.openRefusal(m, state.current, !!state.restore);
  if (what === 'ignore') return;
  if (what === 'retry') { openRetry(m); return; }
  forgetLast(state.current);
  clearView('Pick a terminal from the list.');
  notice(`Cannot open that terminal: ${msg}`);
}
// Restoring `current` after a (re)connect: a transient or rate refusal of its open is retried with
// backoff (keys.js `openRetryDelay`) while the socket is up. It stops on success (`opened`), on a
// refusal that will not pass, when the person picks a terminal, or when the view is cleared.
function startRestore() { stopRestore(); state.restore = {attempt: 0, timer: 0}; }
function stopRestore() { if (state.restore) clearTimeout(state.restore.timer); state.restore = null; }
function openRetry(m) {
  const r = state.restore; clearTimeout(r.timer);
  const text = m.transient !== true && m.rate === true ? 'Too many requests; retrying…' : 'Rex is not answering; retrying…';
  notice(text);
  if ($('pane').hidden) $('empty').textContent = text;
  r.timer = setTimeout(() => { r.timer = 0; retryOpen(r); }, K.openRetryDelay(r.attempt++));
}
function retryOpen(r) {
  if (state.restore !== r || !state.current || state.opened) return;
  if (!state.ws || state.ws.readyState !== 1) return;     // the next connection opens it again
  send({t: 'open', session: state.current.session, block: state.current.block});
}
// Rex is back: a waiting retry goes now.
function retryOpenNow() { const r = state.restore; if (r && r.timer) { clearTimeout(r.timer); r.timer = 0; retryOpen(r); } }
function sameTerm(a, b) { return K.sameTerm(a, b); }
// The terminal this device reopens on load is forgotten when it is `t`.
function forgetLast(t) { if (t && sameTerm(LS.get('last', null), t)) LS.set('last', null); }

function showEmpty(text) { forgetLast(state.current); clearView(text); }
function clearView(text) {
  state.info = null; renderInfo(); forgetPaste(); stopRestore(); copyPendingView = null;
  state.pendingNew = null; state.current = null; state.opened = false; state.openedFromAlert = false; state.exited = null; state.viewGen++;
  dropForeignUploads();
  $('pane').hidden = true; $('keys').hidden = true; $('empty').hidden = false; $('empty').textContent = text;
  $('pill').hidden = true;
  renderAll(); updateControls(); renderStatus();
}

// ---- the tree, tabs and controls ----
function currentInfo() {
  if (!state.current) return null;
  for (const s of state.tree) for (const b of s.blocks) if (b.id === state.current.block) return {s, b};
  return null;
}
function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }
function iconButton(text, label, on) { const b = el('button', 'small', text); b.setAttribute('aria-label', label); b.title = label; b.onclick = on; b.disabled = state.observe; return b; }

function renderAll() { renderTree(); renderCrumb(); updateControls(); updateTitleAndAlertDots(); }

// What the terminal reports about itself (title, folder, program, listening ports), shown dim under
// the workspace name and as port chips by the tabs.
function shortPath(p) { return K.shortPwd(p); }
function renderInfo() {
  const i = state.current ? state.info : null, sub = $('crumb-sub'), ports = $('ports');
  sub.replaceChildren(); ports.replaceChildren();
  if (!i) return;
  const bits = [];
  const statusMsg = K.cleanAlertText(i.status_msg, 160);
  if (i.state && i.state !== 'idle') { const d = el('span', 'sdot ' + i.state); d.title = statusMsg || (i.state === 'blocked' ? K.detailLabel(i.status_kind) : i.state); sub.append(d); }
  if (statusMsg) bits.push(statusMsg + (Number.isInteger(i.progress) ? ` ${i.progress}%` : ''));
  else if (i.state === 'blocked') bits.push(K.detailLabel(i.status_kind));
  const what = !statusMsg && K.cleanAlertText(i.program || i.title, 120);
  if (what) bits.push(what);
  const where = K.cleanAlertText(shortPath(i.pwd), 160); if (where) bits.push(where);
  sub.append(bits.join(' · '));
  if (i.exit_code) { const x = el('span', 'bad', ` exit ${i.exit_code}`); sub.append(x); }
  for (const p of i.ports || []) { const c = el('span', 'chip', ':' + p); c.title = 'Listening on port ' + p; ports.append(c); }
}
let infoTimer = 0;
function pollInfo() {
  clearTimeout(infoTimer);
  if (ready() && link.healthy && document.visibilityState === 'visible') send({t: 'info'});
  infoTimer = setTimeout(pollInfo, 4000);
}
function renderCrumb() {
  const info = currentInfo();
  $('crumb-session').textContent = info ? info.s.label : 'rweb';
  $('crumb-term').textContent = info ? info.b.label : '';
  $('crumb-sep').hidden = !info;
  const tabs = $('tabs'); tabs.replaceChildren();
  $('tabsel').hidden = true;
  $('tabrow').hidden = !info;
  if (info) {
    const n = info.s.blocks.length, i = info.s.blocks.findIndex(b => b.id === state.current.block) + 1;
    $('crumb-count').textContent = n > 1 ? ` ${i}/${n}` : '';
    let prevWin = null;
    info.s.blocks.forEach(b => {
      const a = state.alerts.get(K.alertKey(info.s.id, b.id));
      const t = el('button', '', '');
      if (a) {
        t.classList.add('needs-input');
        const dot = el('span', 'sdot ' + (a.kind === 'error' ? 'error' : 'blocked'));
        dot.setAttribute('aria-hidden', 'true');
        t.append(dot);
        t.title = a.body;
      }
      t.append(document.createTextNode(b.label));
      t.dataset.win = b.window || '';
      t.dataset.block = b.id;
      if (prevWin !== null && b.window !== prevWin) t.classList.add('newwin');   // a different Rex window starts here
      prevWin = b.window;
      if (b.id === state.current.block) t.setAttribute('aria-current', 'true');
      t.onclick = () => { if (suppressTabClick) return; openBlock(info.s.id, b.id); };
      tabs.append(t);
    });
    $('tab-add').disabled = state.observe;
    $('tab-add').onclick = () => { state.pendingNew = {session: info.s.id, count: info.s.blocks.length, viewGen: state.viewGen, at: Date.now()}; send({t: 'new_terminal', session: info.s.id}); };
  }
  renderPhoneChrome(); renderSwitcher(); renderSplit();
  requestAnimationFrame(layout);
}

function renderTree() {
  const root = $('tree'); root.replaceChildren();
  if (isPhone()) { renderPhoneTree(root); return; }
  for (const s of state.tree) {
    const box = el('div', 'session');
    const name = el('div', 'name');
    name.append(el('span', 'label', s.label));
    name.append(iconButton('+', `New terminal in ${s.label}`, () => send({t: 'new_terminal', session: s.id})));
    name.append(iconButton('✎', `Rename session ${s.label}`, async () => {
      const l = await ask({title: 'Rename session', label: 'Name', value: s.label, ok: 'Rename'});
      if (l) send({t: 'rename_session', session: s.id, label: l});
    }));
    name.append(iconButton('✕', `Close session ${s.label}`, async () => {
      if (await confirmAction({title: 'Close session?', message: `"${s.label}" and every terminal in it will end, and the programs running in them.`, ok: 'Close session'}))
        send({t: 'destroy_session', session: s.id});
    }));
    box.append(name);
    for (const b of s.blocks) {
      const cur = state.current && state.current.block === b.id;
      const a = state.alerts.get(K.alertKey(s.id, b.id));
      const row = el('div', 'block' + (cur ? ' current' : '') + (a ? ' needs-input' : ''));
      const open = el('button', 'label', '');
      if (a) {
        const dot = el('span', 'sdot ' + (a.kind === 'error' ? 'error' : 'blocked'));
        dot.setAttribute('aria-hidden', 'true');
        open.append(dot);
      }
      open.append(document.createTextNode(b.label + (b.owner ? ' •' : '')));
      if (cur) open.setAttribute('aria-current', 'true');
      open.title = a ? a.body : (b.owner ? `A desktop or another client is using this terminal's size` : '');
      open.onclick = () => openBlock(s.id, b.id);
      row.append(open);
      row.append(iconButton('✎', `Rename terminal ${b.label}`, async () => {
        const l = await ask({title: 'Rename terminal', label: 'Name', value: b.label, ok: 'Rename'});
        if (l) send({t: 'rename_block', session: s.id, block: b.id, label: l});
      }));
      row.append(iconButton('✕', `Close terminal ${b.label}`, async () => {
        if (await confirmAction({title: 'Close terminal?', message: `The program running in "${b.label}" will end.`, ok: 'Close terminal'}))
          send({t: 'close_block', session: s.id, block: b.id});
      }));
      box.append(row);
    }
    root.append(box);
  }
  if (!state.tree.length) root.append(el('div', 'dim', 'No sessions yet.'));
}

// The phone's session list, in Rex for iOS's shape: per session a small grey name that folds it, with
// new-terminal and session buttons; under it one row per tab (Rex window) in an inset card. A row opens
// the tab's focused terminal (keys.js `phoneTabs`). The search keeps the tabs whose names match.
function renderPhoneTree(root) {
  const q = $('list-search').value.trim();
  const folded = new Set(LS.get('folded', []));
  let any = false;
  for (const s of state.tree) {
    const labels = new Map(s.blocks.map(b => [b.id, b.label]));
    const tabs = K.phoneTabs(s).filter(t => K.matchesFilter(q, t.label, s.label, ...t.blocks.map(id => labels.get(id))));
    if (q && !tabs.length) continue;
    any = true;
    const open = !!q || !folded.has(s.id);
    const box = el('section', 'psession'), head = el('div', 'phead');
    const fold = el('button', 'pfold', '');
    fold.append(el('span', 'plabel', s.label), el('span', 'pchev', '›'));
    fold.setAttribute('aria-expanded', String(open));
    fold.setAttribute('aria-label', `${s.label}, ${tabs.length} ${tabs.length === 1 ? 'tab' : 'tabs'}`);
    fold.onclick = () => {
      const f = new Set(LS.get('folded', []));
      if (f.has(s.id)) f.delete(s.id); else f.add(s.id);
      LS.set('folded', [...f].filter(id => state.tree.some(x => x.id === id))); renderTree();
    };
    head.append(fold, el('span', 'spacer'));
    head.append(iconButton('+', `New terminal in ${s.label}`, () => send({t: 'new_terminal', session: s.id})));
    const more = iconButton('⋯', `Session ${s.label}`, () => openPop(more, pop => sessionMenu(pop, s)));
    more.disabled = false; more.setAttribute('aria-haspopup', 'menu');
    head.append(more);
    box.append(head);
    if (open) {
      const card = el('div', 'pcard');
      for (const t of tabs) {
        const cur = !!state.current && state.current.session === s.id && t.blocks.includes(state.current.block);
        const alerts = t.blocks.map(b => state.alerts.get(K.alertKey(s.id, b))).filter(Boolean);
        const row = el('button', 'prow' + (alerts.length ? ' needs-input' : ''));
        const tile = el('span', 'tile' + (t.blocks.length > 1 ? ' stack' : ''), K.tileLetter(labels.get(t.open)));
        tile.setAttribute('aria-hidden', 'true');
        const text = el('span', 'ptext');
        text.append(el('span', 'pname', t.label));
        const sub = t.blocks.length > 1 ? `${t.blocks.length} panes · ${t.blocks.map(id => labels.get(id)).join(' · ')}` : (labels.get(t.open) !== t.label ? labels.get(t.open) : '');
        if (sub) text.append(el('span', 'psub', sub));
        row.append(tile, text);
        if (alerts.length) {
          const dot = el('span', 'sdot ' + (alerts.some(a => a.kind === 'error') ? 'error' : 'blocked'));
          dot.setAttribute('aria-hidden', 'true'); row.append(dot); row.title = alerts[0].body;
        }
        row.append(el('span', 'pchev', '›'));
        if (cur) row.setAttribute('aria-current', 'true');
        row.onclick = () => openBlock(s.id, t.open);
        card.append(row);
      }
      box.append(card);
    }
    root.append(box);
  }
  if (!any) root.append(el('div', 'dim pempty', q ? 'Nothing matches.' : 'No sessions yet.'));
}
function sessionMenu(pop, s) {
  item(pop, 'New terminal', () => { closePop(); send({t: 'new_terminal', session: s.id}); }).disabled = state.observe;
  item(pop, 'Rename session…', async () => {
    closePop();
    const l = await ask({title: 'Rename session', label: 'Name', value: s.label, ok: 'Rename'});
    if (l) send({t: 'rename_session', session: s.id, label: l});
  }).disabled = state.observe;
  const close = item(pop, 'Close session…', async () => {
    closePop();
    if (await confirmAction({title: 'Close session?', message: `"${s.label}" and every terminal in it will end, and the programs running in them.`, ok: 'Close session'}))
      send({t: 'destroy_session', session: s.id});
  });
  close.disabled = state.observe; close.classList.add('danger');
}

// ---- the phone's terminal screen: header, pane pill, switcher, ⋯ menu, swipes (V3) ----
// What Rex for iOS does, as observed (docs/split-layout.md "Observed in the app"): the pill steps
// through the panes of the tab on screen and moves Rex's focus to the one picked
// (`session.focus_block`); the switcher steps through the session's tabs and makes the one picked Rex's
// active window (`session.focus_window`); the page dots are the sessions. Opening from the list moves
// nothing, and focus moved elsewhere does not move this page. In View only nothing is moved.
function currentTab() {
  const info = currentInfo(); if (!info) return null;
  const tabs = K.phoneTabs(info.s);
  return {info, tabs, tab: K.tabOf(tabs, info.b.id)};
}
function currentPaneInWindow(s, bid) {
  const w = K.windowOf(s, bid);
  if (!w) return {w: null, p: null};
  return {w, p: (w.panes || []).find(x => x.b === bid) || null};
}
function raiseIfFloating(sid, bid) {
  if (state.observe) return;
  const s = state.tree.find(x => x.id === sid);
  const {w, p} = s ? currentPaneInWindow(s, bid) : {w: null, p: null};
  if (!w || !p || !p.f || p.m) return;
  const vis = K.floatingLayers(w).visible;
  const top = vis.length ? vis[vis.length - 1] : null;
  if (!top || top.i !== p.y) send({t: 'layer', session: sid, block: bid, action: 'raise'});
}
function pickPane(sid, bid) {
  raiseIfFloating(sid, bid);
  if (state.current && state.current.session === sid && state.current.block === bid) return;
  openBlock(sid, bid);
  if (!state.observe) {
    state.ownFocus = {session: sid, block: bid, at: Date.now()};
    send({t: 'focus_block', session: sid, block: bid});
  }
}
function pickTab(sid, tab) {
  openBlock(sid, tab.open);
  if (!state.observe && String(tab.id).startsWith('window:')) {
    state.ownFocus = {session: sid, block: tab.open, at: Date.now()};
    send({t: 'focus_window', session: sid, window: tab.id});
  }
}
function followRexFocus(prevTree) {
  const d = K.followFocusDecision({
    enabled: state.followFocus,
    prevTree,
    nextTree: state.tree,
    current: state.current,
    ownFocus: state.ownFocus,
    lastKeyMs: state.lastKeyAt,
    nowMs: Date.now(),
  });
  if (d.clearOwn) state.ownFocus = null;
  if (d.act === 'switch') {
    openBlock(d.session, d.block);
  } else if (d.act === 'notice') {
    const s = state.tree.find(x => x.id === d.session);
    const name = s ? (blockLabel(s, d.block) || 'another pane') : 'another pane';
    notice(`Rex focused "${name}" (staying here while you type)`);
  }
}
function blockLabel(s, id) { const b = s.blocks.find(x => x.id === id); return b ? b.label : ''; }
function renderPhoneChrome() {
  const ct = isPhone() ? currentTab() : null;
  $('pill').hidden = !ct || $('pane').hidden;
  if (!ct || !ct.tab) { $('ph-tab').textContent = ''; $('ph-ses').textContent = ''; $('ph-tile').textContent = ''; return; }
  const {info, tab} = ct;
  $('ph-tile').textContent = K.tileLetter(info.b.label);
  $('ph-tile').classList.toggle('stack', tab.blocks.length > 1);
  $('ph-tab').textContent = tab.label;
  $('ph-ses').textContent = info.s.label;
  const marks = $('pill-marks'); marks.replaceChildren();
  marks.hidden = tab.blocks.length < 2;
  tab.blocks.forEach((id, i) => {
    const label = blockLabel(info.s, id), a = state.alerts.get(K.alertKey(info.s.id, id));
    const m = el('button', 'mark' + (a ? ' needs-input ' + (a.kind === 'error' ? 'error' : 'blocked') : ''), K.tileLetter(label));
    m.type = 'button';
    m.setAttribute('aria-label', `Pane ${i + 1} of ${tab.blocks.length}: ${label}`);
    if (id === info.b.id) m.setAttribute('aria-current', 'true');
    m.onclick = () => pickPane(info.s.id, id);
    marks.append(m);
  });
  $('pill-add').disabled = state.observe;
}
// `+` splits the pane on screen and starts a shell on its right, as Rex for iOS's does.
$('pill-add').onclick = () => splitPane(false);
// After a split or a border moved from this page, the panes it touched are sized to their new rects
// (owner, 2026-12-05; keys.js `paneSizeRequests`). Rex applies a size only when no other client owns
// the terminal, so a layout Rex.app shows keeps Rex.app's sizes.
function notePaneChange(ses, w) {
  if (!ses || !w || state.observe) { state.pendingSize = null; return; }
  const sizes = new Map(split.sizes);
  if (state.current && state.current.session === ses.id && state.cols > 0 && state.rows > 0) sizes.set(state.current.block, {cols: state.cols, rows: state.rows});
  const grid = K.windowGrid(w, sizes);
  state.pendingSize = grid ? {session: ses.id, win: w.id, rects: K.paneRects(w), grid, at: Date.now()} : null;
}
function sizeChangedPanes() {
  const ps = state.pendingSize; if (!ps) return;
  if (Date.now() - ps.at > 5000 || state.observe) { state.pendingSize = null; return; }
  const ses = state.tree.find(x => x.id === ps.session);
  const w = ses && (ses.windows || []).find(x => x.id === ps.win);
  if (!w) return;
  const reqs = K.paneSizeRequests(ps.rects, w, ps.grid);
  if (!reqs.length) return;                                  // Rex has not changed the layout yet
  state.pendingSize = null;
  // The sizes known for these panes are from before the change: dropped, so the split is judged from the
  // panes that report a size (the open one does at once) until each pane's own view says it.
  for (const r of reqs) { split.sizes.delete(r.b); send({t: 'size_pane', session: ps.session, block: r.b, cols: r.cols, rows: r.rows}); }
}
function splitPane(below) {
  const info = currentInfo(); if (!info || state.observe) return;
  state.pendingNew = {session: info.s.id, count: info.s.blocks.length, viewGen: state.viewGen, at: Date.now(), anchor: info.b.id};
  notePaneChange(info.s, K.windowOf(info.s, info.b.id));
  send({t: 'split', session: info.s.id, block: info.b.id, below: !!below});
}
function newTab() {
  const info = currentInfo(); if (!info || state.observe) return;
  state.pendingNew = {session: info.s.id, count: info.s.blocks.length, viewGen: state.viewGen, at: Date.now()};
  send({t: 'new_terminal', session: info.s.id});
}

// The switcher: the session's tabs in a two-column grid, the current one outlined; under it the
// session's name and a dot per session. Choosing a dot (or swiping the grid) shows that session's tabs.
const sw = {session: null};
function openSwitcher() {
  const info = currentInfo(); if (!info) return;
  closePop();
  sw.session = info.s.id;
  try { term.blur(); } catch {}
  $('switcher').hidden = false;
  renderSwitcher();
  const cur = $('sw-grid').querySelector('[aria-current="true"]') || $('sw-close'); cur.focus();
}
function closeSwitcher() { if ($('switcher').hidden) return; $('switcher').hidden = true; clearTimeout(peekTimer); $('ph-title').focus(); }
function renderSwitcher() {
  if ($('switcher').hidden) return;
  const s = state.tree.find(x => x.id === sw.session);
  if (!s) { closeSwitcher(); return; }
  const grid = $('sw-grid'); grid.replaceChildren();
  for (const t of K.phoneTabs(s)) {
    const cur = !!state.current && state.current.session === s.id && t.blocks.includes(state.current.block);
    const card = el('button', 'swcard'); card.type = 'button';
    const peek = el('div', 'peek'); peek.dataset.session = s.id; peek.dataset.block = t.open; peek.append(el('div', 'ptxt'));
    const cap = el('div', 'swcap');
    const tile = el('span', 'tile' + (t.blocks.length > 1 ? ' stack' : ''), K.tileLetter(blockLabel(s, t.open)));
    tile.setAttribute('aria-hidden', 'true');
    const text = el('span', 'ptext'); text.append(el('span', 'pname', t.label));
    if (t.blocks.length > 1) text.append(el('span', 'psub', `${t.blocks.length} panes`));
    cap.append(tile, text);
    card.append(peek, cap);
    if (t.blocks.some(b => state.alerts.has(K.alertKey(s.id, b)))) card.classList.add('needs-input');
    if (cur) card.setAttribute('aria-current', 'true');
    card.onclick = () => { closeSwitcher(); pickTab(s.id, t); };
    grid.append(card);
  }
  $('sw-session').textContent = s.label;
  const dots = $('sw-dots'); dots.replaceChildren();
  state.tree.forEach((x, i) => {
    const d = el('button', 'swdot'); d.type = 'button'; d.setAttribute('role', 'tab');
    d.setAttribute('aria-label', `${x.label} (session ${i + 1} of ${state.tree.length})`);
    d.setAttribute('aria-selected', String(x.id === s.id));
    d.onclick = () => { sw.session = x.id; renderSwitcher(); };
    dots.append(d);
  });
  requestPeeks();
}
function switcherStep(dir) {
  const i = state.tree.findIndex(x => x.id === sw.session), n = state.tree[i + dir];
  if (n) { sw.session = n.id; renderSwitcher(); }
}
// Thumbnails: the last lines of each card's terminal (`peek`), asked for when the switcher shows them
// and again every few seconds while it stays open, each card at most once in PEEK_EVERY_MS.
const PEEK_EVERY_MS = 3000, PEEK_MAX = 12;
const peeks = new Map();                 // alertKey(session, block) -> {text, at}
let peekTimer = 0;
function requestPeeks() {
  clearTimeout(peekTimer);
  if ($('switcher').hidden || !link.healthy) return;
  const now = Date.now();
  // At most PEEK_MAX cards a round: a session with many tabs costs no more than a few reads a second.
  for (const p of [...$('sw-grid').querySelectorAll('.peek')].slice(0, PEEK_MAX)) {
    const key = K.alertKey(p.dataset.session, p.dataset.block), got = peeks.get(key);
    if (got) peekText(p, got.text);
    if (!got || now - got.at >= PEEK_EVERY_MS) { peeks.set(key, {text: got ? got.text : '', at: now}); send({t: 'peek', session: p.dataset.session, block: p.dataset.block}); }
  }
  peekTimer = setTimeout(requestPeeks, PEEK_EVERY_MS);
}
function showPeek(m) {
  const key = K.alertKey(m.session, m.block);
  peeks.set(key, {text: String(m.text || ''), at: (peeks.get(key) || {at: Date.now()}).at});
  for (const p of $('sw-grid').querySelectorAll('.peek')) if (p.dataset.session === m.session && p.dataset.block === m.block) peekText(p, m.text || '');
}
// The text sits in a block pinned to the card's bottom: a bare text node in a bottom-justified flex box
// drew nothing in Mobile Safari (iPhone simulator, 2026-12-05).
function peekText(p, text) { const t = p.querySelector('.ptxt'); if (t) t.textContent = text; }
$('ph-title').onclick = () => openSwitcher();
$('sw-close').onclick = () => closeSwitcher();
document.addEventListener('keydown', e => { if (e.key === 'Escape' && !$('switcher').hidden) { e.preventDefault(); closeSwitcher(); } });

// The phone's ⋯ menu, grouped as Rex for iOS groups it: the pane, the tab, the terminal's text and
// files, settings, the session.
function dockPane(s, w, bid) {
  if (!s || !w || state.observe) return;
  const anchor = K.splitPanes(w).tiled[0];
  if (!anchor || anchor.b === bid) return;
  notePaneChange(s, w);
  send({t: 'move_pane', session: s.id, block: bid, anchor: anchor.b, side: 'right'});
}
function newFloatingPane(s, w) {
  if (!s || state.observe) return;
  state.pendingNew = {session: s.id, count: s.blocks.length, viewGen: state.viewGen, at: Date.now()};
  notePaneChange(s, w);
  send({t: 'float_new', session: s.id, ...(w ? {window: w.id} : {})});
}
function buildMovePaneMenu(pop, s, b) {
  const w = K.windowOf(s, b.id);
  const others = s.blocks.filter(x => x.id !== b.id);
  if (!others.length) { pop.append(el('div', 'dim', 'No other panes in this session.')); return; }
  for (const o of others) {
    item(pop, `Swap with ${o.label}`, () => {
      closePop(); notePaneChange(s, w);
      send({t: 'swap_panes', session: s.id, block: b.id, other: o.id});
    }).disabled = state.observe;
    item(pop, `Move right of ${o.label}`, () => {
      closePop(); notePaneChange(s, w);
      send({t: 'move_pane', session: s.id, block: b.id, anchor: o.id, side: 'right'});
    }).disabled = state.observe;
    item(pop, `Move below ${o.label}`, () => {
      closePop(); notePaneChange(s, w);
      send({t: 'move_pane', session: s.id, block: b.id, anchor: o.id, side: 'bottom'});
    }).disabled = state.observe;
  }
}
function phoneMore(pop) {
  const ct = currentTab(), info = ct && ct.info;
  const rule = () => pop.append(el('div', 'pop-rule'));
  if (info) {
    const {s, b} = info;
    const {w, p} = currentPaneInWindow(s, b.id);
    const fl = w ? K.floatingLayers(w) : {visible: [], minimized: []};
    item(pop, 'Close pane…', async () => { closePop(); if (await confirmAction({title: 'Close this pane?', message: `The program running in "${b.label}" will end.`, ok: 'Close pane'})) send({t: 'close_block', session: s.id, block: b.id}); }).disabled = state.observe;
    item(pop, 'Rename pane…', async () => { closePop(); const l = await ask({title: 'Rename pane', label: 'Name', value: b.label, ok: 'Rename'}); if (l) send({t: 'rename_block', session: s.id, block: b.id, label: l}); }).disabled = state.observe;
    if (s.blocks.length > 1) item(pop, 'Move pane…', () => { closePop(); openPop($('more'), p2 => buildMovePaneMenu(p2, s, b), 'Move pane'); }).disabled = state.observe;
    if (p && p.f) {
      if (w && K.splitPanes(w).tiled.length > 0) item(pop, 'Dock pane', () => { closePop(); dockPane(s, w, b.id); }).disabled = state.observe;
      item(pop, p.m ? 'Restore floating pane' : 'Minimize floating pane', () => {
        closePop(); send({t: 'layer', session: s.id, block: b.id, action: p.m ? 'restore' : 'minimize'});
      }).disabled = state.observe;
    } else if (p) {
      item(pop, 'Float pane', () => { closePop(); notePaneChange(s, w); send({t: 'float', session: s.id, block: b.id}); }).disabled = state.observe;
    }
    for (const ml of fl.minimized) {
      const first = ml.panes.find(x => x.t !== false) || ml.panes[0];
      if (!first || first.b === b.id) continue;
      const name = first.l || blockLabel(s, first.b) || 'floating pane';
      item(pop, `Restore ${name}`, () => {
        closePop(); send({t: 'layer', session: s.id, block: first.b, action: 'restore'}); openBlock(s.id, first.b);
      }).disabled = state.observe;
    }
    rule();
    item(pop, 'Split right', () => { closePop(); splitPane(false); }).disabled = state.observe;
    item(pop, 'Split below', () => { closePop(); splitPane(true); }).disabled = state.observe;
    item(pop, 'New floating pane', () => { closePop(); newFloatingPane(s, w); }).disabled = state.observe;
    item(pop, 'New tab', () => { closePop(); newTab(); }).disabled = state.observe;
    rule();
  }
  buildActions(pop);
  rule();
  item(pop, 'Settings…', () => { closePop(); openPop($('more'), buildSettings, 'Settings'); }, 'pop-settings');
  if (info) {
    rule();
    item(pop, 'Rename session…', async () => { closePop(); const l = await ask({title: 'Rename session', label: 'Name', value: info.s.label, ok: 'Rename'}); if (l) send({t: 'rename_session', session: info.s.id, label: l}); }).disabled = state.observe;
    const cs = item(pop, 'Close session…', async () => { closePop(); if (await confirmAction({title: 'Close session?', message: `"${info.s.label}" and every terminal in it will end, and the programs running in them.`, ok: 'Close session'})) send({t: 'destroy_session', session: info.s.id}); });
    cs.disabled = state.observe; cs.classList.add('danger');
  }
  updateControls();
}

// Swipes, as Rex for iOS takes them: across the terminal to the next or previous pane of the tab,
// across the header to the next or previous tab; across the switcher's grid to another session.
// Only a quick, clearly sideways, one-finger stroke counts (keys.js `swipeDir`), not one from the
// screen's edge (the browser's back gesture) and not while text is selected. A swipe on past the tab's
// last pane splits it to the right, as `+` does (Rex for iOS, the owner's phone, 2026-12-05); otherwise
// it moves no further than the first or last.
function onSwipe(elm, step) {
  let t0 = null;
  elm.addEventListener('touchstart', e => {
    t0 = e.touches.length === 1 && isPhone() ? {x: e.touches[0].clientX, y: e.touches[0].clientY, at: performance.now()} : null;
  }, {passive: true});
  elm.addEventListener('touchmove', e => { if (e.touches.length !== 1) t0 = null; }, {passive: true});
  elm.addEventListener('touchcancel', () => { t0 = null; }, {passive: true});
  elm.addEventListener('touchend', e => {
    if (!t0 || e.changedTouches.length !== 1) { t0 = null; return; }
    const c = e.changedTouches[0], sel = String(window.getSelection ? window.getSelection() : '');
    const dir = K.swipeDir(t0.x, t0.y, c.clientX, c.clientY, performance.now() - t0.at, innerWidth, sel.length > 0);
    t0 = null;
    if (dir) step(dir);
  }, {passive: true});
}
onSwipe($('stage'), dir => {
  const ct = currentTab(); if (!ct || !ct.tab) return;
  const i = ct.tab.blocks.indexOf(ct.info.b.id), n = ct.tab.blocks[i + dir];
  if (n) pickPane(ct.info.s.id, n);
  else if (dir > 0) splitPane(false);
});
onSwipe($('bar'), dir => {
  const ct = currentTab(); if (!ct || !ct.tab) return;
  const i = ct.tabs.indexOf(ct.tab), n = ct.tabs[i + dir];
  if (n) pickTab(ct.info.s.id, n);
});
onSwipe($('sw-grid'), dir => switcherStep(dir));

function updateControls() {
  $('new-session').disabled = state.observe;
  { const eye = $('list-eye'); eye.setAttribute('aria-pressed', String(state.observe)); eye.disabled = state.locked; eye.title = state.locked ? 'View only (locked by the server)' : 'View only'; }
  $('menu').setAttribute('aria-expanded', String($('list').classList.contains('open')));
  const fit = $('pop-fit'); if (fit) fit.disabled = !ready() || state.observe;
  const ro = $('pop-ro'); if (ro) { ro.setAttribute('aria-pressed', String(state.observe)); ro.disabled = state.locked; ro.textContent = state.locked ? 'View only (locked by the server)' : 'View only'; }
  const hi = $('pop-hist'); if (hi) hi.disabled = !ready() || state.historyRows === 0;
}

// `restoring`: reopening the terminal this device had open (see `openRetry`), not the person's choice.
// `fromAlert`: switched from an alert toast; do not auto-focus and wait for `opened` before typing.
function openBlock(session, block, restoring, fromAlert) {
  lastFit = '';
  if (restoring) startRestore(); else stopRestore();
  state.pendingNew = null;
  state.current = {session, block}; state.opened = false; state.openedFromAlert = !!fromAlert; state.exited = null; state.viewGen++; LS.set('last', state.current);
  const existingAlert = state.alerts.get(K.alertKey(session, block));
  if (existingAlert && (existingAlert.kind === 'bell' || existingAlert.kind === 'notify')) state.alerts.delete(K.alertKey(session, block));
  forgetPaste(); copyPendingView = null;
  dropForeignUploads();
  term.reset(); clearLatched(); softReset();
  send({t: 'open', session, block});
  // On a wide screen typing goes to the terminal at once (on a phone this would pop up the keyboard):
  // what is typed right after a switch reaches the terminal just opened, as the bridge keeps the order.
  if (focusOnOpen() && !restoring && !fromAlert) term.focus();
  if (isPhone()) phoneToTerm(restoring); else closeListIfNarrow();
  closePop();
  renderAll(); renderStatus();
}
// Reopen the terminal this device had open last, once the tree says it still exists.
function maybeRestore() {
  if (state.tried) return;
  state.tried = true;
  const last = LS.get('last', null);
  if (!last || state.current) return;
  const exists = state.tree.some(s => s.id === last.session && s.blocks.some(b => b.id === last.block));
  if (exists) openBlock(last.session, last.block, true);
}

// ---- S4: the live split on tablet and desktop (keys.js `splitDecision`, docs/split-layout.md) ----
// A window with several panes is drawn as Rex lays it out where every pane can be read: the focused
// pane is the page's own terminal (typing, selection and the key bar work as before), each other
// terminal pane is a view on its own pane socket (`{t:'pane'}`: output only; the bridge refuses
// anything else on it), a pane that is not a terminal is a labelled placeholder, floating panes are
// drawn above at their rects. Clicking a pane focuses it (and Rex's focus, as `pickPane` does);
// Ctrl+Alt+arrow moves by direction; a header's ⤢ or a double-click enlarges a pane to today's
// single-terminal view. Panes are drawn at Rex's sizes: nothing here resizes Rex.
function layoutSetting() { return K.normalizeLayoutSetting(LS.get('layout', 'auto')); }
function splitWindow() { const info = currentInfo(); return info ? {info, w: K.windowOf(info.s, info.b.id)} : null; }
function splitEnlarge(bid) {
  split.enlarged = bid;
  if (bid && state.current && bid !== state.current.block) pickPane(state.current.session, bid);
  renderSplit(); layout();
}
function splitMove(dir) {
  const sw = splitWindow(); if (!sw || !sw.w) return;
  const {tiled} = K.splitPanes(sw.w);
  const to = K.paneToward(tiled.filter(p => p.t !== false), state.current.block, dir);
  if (to) pickPane(sw.info.s.id, to);
}
function splitSwap(dir) {
  if (state.observe) return;
  const sw = splitWindow(); if (!sw || !sw.w) return;
  const {tiled} = K.splitPanes(sw.w);
  const to = K.paneToward(tiled.filter(p => p.t !== false), state.current.block, dir);
  if (!to) return;
  notePaneChange(sw.info.s, sw.w);
  send({t: 'swap_panes', session: sw.info.s.id, block: state.current.block, other: to});
}
let suppressHdrClick = false, suppressTabClick = false;
function renderSplit() {
  const stage = $('stage');
  const sw = (views.now && !isPhone()) ? splitWindow() : null;
  const w = sw && sw.w;
  // While a pane of the same window opens, the split stays as drawn (its view keeps showing it).
  if (!ready() && split.live && w && w.id === split.win && !split.enlarged) return;
  let live = false;
  if (w) {
    if (split.win !== w.id) {
      split.win = w.id; split.enlarged = null;
      // Rex's own zoom is where the page starts, once per window.
      const z = K.rexZoom(w);
      if (z && !split.zoomSeen.has(w.id)) { split.zoomSeen.add(w.id); split.enlarged = z; if (z !== sw.info.b.id && w.panes.some(p => p.b === z && p.t !== false)) { pickPane(sw.info.s.id, z); return; } }
    }
    if (split.enlarged && !w.panes.some(p => p.b === split.enlarged)) split.enlarged = null;
    const d = K.splitDecision({w, setting: layoutSetting(), view: views.now.view, kindOk: termKind === 'wterm', W: stage.clientWidth, H: stage.clientHeight, sizes: split.sizes});
    split.why = d.why;
    live = d.live && !split.enlarged && ready();
  } else split.win = null;
  split.live = live;
  document.documentElement.toggleAttribute('data-split', live);
  // Why a split window is shown one pane at a time (keys.js `splitDecision`), for tests and diagnostics.
  if (w && !live) document.documentElement.dataset.splitWhy = split.enlarged ? 'enlarged' : split.why; else delete document.documentElement.dataset.splitWhy;
  const sp = w ? K.splitPanes(w) : null;
  const fl = w ? K.floatingLayers(w) : {visible: [], minimized: []};
  $('tab-split').hidden = !(w && split.enlarged && (sp.tiled.length + sp.floating.length) > 1 && !isPhone());
  const keep = new Set();
  if (live) {
    const W = stage.clientWidth, H = stage.clientHeight, sid = sw.info.s.id, cur = sw.info.b.id;
    const {tiled} = sp;
    const drawPane = (p, z, layer) => {
      const box = K.paneBox(p.r, W, H);
      keep.add(p.b);
      const hdr = splitPart(stage, 'phdr', p.b, () => {
        const h = el('div', 'phdr');
        const minb = el('button', 'pbtn pmin', '—');
        minb.type = 'button'; minb.setAttribute('aria-label', 'Minimize floating pane'); minb.title = 'Minimize';
        const dockb = el('button', 'pbtn pdock', '⬓');
        dockb.type = 'button'; dockb.setAttribute('aria-label', 'Dock pane into tiled layout'); dockb.title = 'Dock';
        const big = el('button', 'pbig', '⤢');
        big.type = 'button'; big.setAttribute('aria-label', 'Enlarge this pane'); big.title = 'Enlarge (double-click a header)';
        h.append(el('span', 'plabel'), minb, dockb, big);
        return h;
      });
      hdr._pane = p; hdr._sid = sid; hdr._layer = layer || null; hdr._box = box;
      hdr.querySelector('.plabel').textContent = p.l || blockLabel(sw.info.s, p.b) || 'pane';
      const minb = hdr.querySelector('.pmin'), dockb = hdr.querySelector('.pdock');
      minb.hidden = !p.f || state.observe;
      minb.onclick = e => { e.stopPropagation(); send({t: 'layer', session: sid, block: p.b, action: 'minimize'}); };
      dockb.hidden = !p.f || state.observe || tiled.length === 0;
      dockb.onclick = e => { e.stopPropagation(); dockPane(sw.info.s, w, p.b); };
      hdr.querySelector('.pbig').onclick = e => { e.stopPropagation(); splitEnlarge(p.b); };
      hdr.onclick = () => { if (suppressHdrClick) return; if (p.t !== false) pickPane(sid, p.b); };
      hdr.ondblclick = () => { if (p.t !== false) splitEnlarge(p.b); };
      hdr.classList.toggle('focused', p.b === cur);
      hdr.classList.toggle('floating', !!p.f);
      place(hdr, {x: box.x, y: box.y, w: box.w, h: K.SPLIT_HEADER_PX}, z + 1);
      if (p.b === cur) { split.body = box.body; place($('term'), box.body, z); $('term').classList.add('in-split'); }
      else if (p.t === false) {
        const ph = splitPart(stage, 'pholder', p.b, () => el('div', 'pholder'));
        ph.textContent = `${p.l || 'pane'}: not a terminal (shown in Rex)`;
        place(ph, box.body, z);
      } else {
        const v = ensurePaneView(sid, p.b);
        v.body = box.body; place(v.host, box.body, z); fitPaneView(v);
      }
    };
    for (const p of tiled) drawPane(p, 1, null);
    for (const layer of fl.visible) {
      const lx = Math.round(layer.b[0] * W), ly = Math.round(layer.b[1] * H);
      const lw = Math.round((layer.b[0] + layer.b[2]) * W) - lx, lh = Math.round((layer.b[1] + layer.b[3]) * H) - ly;
      const fkey = 'flayer:' + layer.i;
      keep.add(fkey);
      const frame = splitPart(stage, 'flayer', fkey, () => el('div', 'flayer'));
      frame.classList.toggle('focused', layer.panes.some(p => p.b === cur));
      place(frame, {x: lx, y: ly, w: Math.max(0, lw), h: Math.max(0, lh)}, layer.z);
      for (const p of layer.panes) drawPane(p, layer.z + 1, layer);
      if (!state.observe && layer.panes.length) {
        const rkey = 'fresize:' + layer.i;
        keep.add(rkey);
        const rz = splitPart(stage, 'fresize', rkey, () => el('div', 'fresize'));
        rz.title = 'Drag to resize floating pane';
        rz._layer = layer; rz._sid = sid; rz._frame = frame;
        if (!rz.dataset.dragging) place(rz, {x: lx + Math.max(0, lw) - 14, y: ly + Math.max(0, lh) - 14, w: 14, h: 14}, layer.z + 3);
      }
    }
    // The tiled layer's borders, to drag (S6). Not in observe mode.
    if (!state.observe) for (const spItem of w.splits || []) {
      if (spItem.layer) continue;
      const sides = K.splitSides(spItem, tiled); if (!sides) continue;
      const key = 'border:' + spItem.id;
      keep.add(key);
      const bd = splitPart(stage, 'pborder', key, () => el('div', 'pborder'));
      bd.classList.toggle('v', !!spItem.v);
      bd.setAttribute('role', 'separator'); bd.setAttribute('aria-orientation', spItem.v ? 'horizontal' : 'vertical');
      bd.title = 'Drag to move the border';
      bd._sp = spItem; bd._sides = sides; bd._sid = sid;
      if (!bd.dataset.dragging) place(bd, K.borderBox(spItem, W, H), 5);
    }
  } else {
    split.body = null;
    $('term').classList.remove('in-split'); for (const k of ['left', 'top', 'width', 'height', 'z-index']) $('term').style.removeProperty(k);
  }
  // Minimized floating layers: shown as chips at the bottom-left of the stage on desktop/tablet.
  if (w && !isPhone() && fl.minimized.length) {
    keep.add('fchips');
    const bar = splitPart(stage, 'fchips', 'fchips', () => el('div', 'fchips'));
    bar.replaceChildren();
    for (const layer of fl.minimized) {
      const first = layer.panes.find(p => p.t !== false) || layer.panes[0];
      const names = layer.panes.map(p => p.l || blockLabel(sw.info.s, p.b) || 'pane').join(' · ');
      const chip = el('button', 'fchip', names);
      chip.type = 'button';
      chip.title = `Restore floating pane: ${names}`;
      chip.onclick = () => {
        if (!first) return;
        if (!state.observe) {
          notePaneChange(sw.info.s, w);
          send({t: 'layer', session: sw.info.s.id, block: first.b, action: 'restore'});
        }
        if (first.t !== false) openBlock(sw.info.s.id, first.b);
      };
      bar.append(chip);
    }
  }
  for (const n of [...stage.querySelectorAll('.phdr, .pholder, .pborder, .flayer, .fresize, .fchips, .dropzone')]) if (!keep.has(n.dataset.b)) n.remove();
  for (const [bid, v] of split.views) if (!keep.has(bid) || bid === (sw && sw.info.b.id) || (sw && v.sid !== sw.info.s.id)) closePaneView(v);
}
function splitPart(stage, cls, bid, make) {
  let n = [...stage.getElementsByClassName(cls)].find(x => x.dataset.b === bid);
  if (!n) { n = make(); n.dataset.b = bid; stage.append(n); }
  return n;
}
// Important: the page's terminal has a full-stage size in the style sheet outside a split.
function place(n, b, z) {
  for (const [k, v] of [['left', b.x + 'px'], ['top', b.y + 'px'], ['width', b.w + 'px'], ['height', b.h + 'px'], ['z-index', String(z)]]) n.style.setProperty(k, v, 'important');
}
// ---- pane views: one pane socket and one wterm each ----
function ensurePaneView(sid, bid) {
  const had = split.views.get(bid);
  if (had && had.sid === sid) return had;
  if (had) closePaneView(had);
  const host = el('div', 'pview'), body = el('div', 'pterm'), cover = el('div', 'pcover');
  host.dataset.b = bid; host.append(body, cover); $('stage').append(host);
  cover.title = 'Click to type here';
  // The cover goes away with this view as the pane becomes the page's own: keep the keyboard on it.
  // On a touch screen the keyboard stays up when it was up (iPad simulator, 2026-12-05: a tap on another
  // pane used to drop it): the page's input box is focused again inside the tap, which iOS requires.
  let typing = false;
  cover.addEventListener('pointerdown', () => { typing = !!term.textarea && document.activeElement === term.textarea; });
  cover.onclick = () => {
    pickPane(sid, bid);
    if (focusOnOpen()) requestAnimationFrame(() => term.focus());
    else if (typing) term.focus();
  };
  cover.ondblclick = () => splitEnlarge(bid);
  const v = {sid, bid, host, body: null, el: body, term: null, ws: null, opened: false, retry: 0, timer: 0, closed: false};
  split.views.set(bid, v);
  // wterm takes the keyboard as it starts, before its promise settles: give it back to the focused pane,
  // and never take it. On a touch screen it is given back only when the page's input box is what lost
  // it, so a tap on another pane keeps the keyboard up (iPad simulator, 2026-12-05).
  host.addEventListener('focusin', e => {
    const back = focusOnOpen() || (!!term.textarea && e.relatedTarget === term.textarea);
    try { e.target.blur(); } catch {}
    if (split.live && back) term.focus();
  });
  window.makeWtermTerminal(body, {fontSize: state.fontSize}).then(t => {
    if (v.closed) { try { t.wt.destroy(); } catch {} return; }
    v.term = t; t.onData(() => {});                      // nothing typed here: typing goes to the focused pane
    if (t.textarea) { t.textarea.tabIndex = -1; t.textarea.readOnly = true; }
    if (state.termTheme) t.options.theme = state.termTheme;
    paneConnect(v);
  }).catch(e => { console.warn('pane view', e); });
  return v;
}
function paneConnect(v) {
  clearTimeout(v.timer); v.timer = 0;
  if (v.closed) return;
  const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}${location.pathname.replace(/[^/]*$/, '')}ws${location.search}`);
  ws.binaryType = 'arraybuffer'; v.ws = ws; v.opened = false;
  let first = true;
  ws.onmessage = ev => {
    if (v.ws !== ws || v.closed) return;
    if (first) {
      first = false;
      if (state.tokenMode && !K.looksLikeRweb(ev.data)) { try { ws.close(); } catch {} return; }
      ws.send(JSON.stringify({t: 'pane'})); ws.send(JSON.stringify({t: 'open', session: v.sid, block: v.bid}));
    }
    if (typeof ev.data !== 'string') { if (v.opened) v.term.write(new Uint8Array(ev.data)); return; }
    let m; try { m = JSON.parse(ev.data); } catch { return; }
    if (m.t === 'opened' && m.session === v.sid && m.block === v.bid) {
      v.opened = true; v.retry = 0;
      split.sizes.set(v.bid, {cols: m.cols, rows: m.rows});
      v.term.resize(m.cols, m.rows); fitPaneView(v);
    }
  };
  ws.onclose = () => {
    if (v.ws !== ws || v.closed) return;
    v.opened = false; v.retry = Math.min(8000, (v.retry || 250) * 2);
    v.timer = setTimeout(() => paneConnect(v), v.retry);
  };
}
function fitPaneView(v) { if (v.term && v.body) v.term.fitFont(state.fontSize, v.body.w, v.body.h); }
function closePaneView(v) {
  v.closed = true; clearTimeout(v.timer);
  if (v.ws) { const ws = v.ws; v.ws = null; try { ws.close(); } catch {} }
  if (v.term) { try { v.term.wt.destroy(); } catch {} }
  v.host.remove();
  if (split.views.get(v.bid) === v) split.views.delete(v.bid);
}
setInterval(() => { for (const v of split.views.values()) if (v.ws && v.ws.readyState === 1) v.ws.send('{"t":"ping"}'); }, 3000);
$('tab-split').onclick = () => splitEnlarge(null);
// Dragging a border: the handle follows the pointer and the ratio goes to Rex on release
// (`resize_split`, `session.resize_pane`); the next tree draws the panes at their new rects.
$('stage').addEventListener('pointerdown', e => {
  const bd = e.target.closest && e.target.closest('.pborder'); if (!bd || state.observe) return;
  e.preventDefault();
  const sp = bd._sp, stage = $('stage'), rect = stage.getBoundingClientRect();
  const W = stage.clientWidth, H = stage.clientHeight, id = e.pointerId;
  try { bd.setPointerCapture(id); } catch {}
  bd.dataset.dragging = '1';
  let ratio = sp.ratio;
  const move = ev => {
    if (ev.pointerId !== id) return;
    const pos = sp.v ? ev.clientY - rect.top : ev.clientX - rect.left;
    ratio = K.dragRatio(sp, pos, W, H);
    place(bd, K.borderBox({...sp, ratio}, W, H), 5);
  };
  const end = ev => {
    if (ev.pointerId !== id) return;
    bd.removeEventListener('pointermove', move); bd.removeEventListener('pointerup', end); bd.removeEventListener('pointercancel', end);
    delete bd.dataset.dragging;
    if (ev.type === 'pointerup' && Math.abs(ratio - sp.ratio) >= 0.005) {
      const ses = state.tree.find(x => x.id === bd._sid);
      notePaneChange(ses, ses && K.windowOf(ses, bd._sides.before));
      send({t: 'resize_split', session: bd._sid, before: bd._sides.before, after: bd._sides.after, v: !!sp.v, ratio});
    } else place(bd, K.borderBox(sp, W, H), 5);
  };
  bd.addEventListener('pointermove', move); bd.addEventListener('pointerup', end); bd.addEventListener('pointercancel', end);
});

// C3: dragging a floating layer's corner handle resizes the layer (`place_layer`).
$('stage').addEventListener('pointerdown', e => {
  const rz = e.target.closest && e.target.closest('.fresize'); if (!rz || state.observe) return;
  e.preventDefault();
  const layer = rz._layer, frame = rz._frame, sid = rz._sid;
  const stage = $('stage'), W = stage.clientWidth, H = stage.clientHeight, id = e.pointerId;
  if (!(W > 0 && H > 0) || !layer || !layer.panes.length) return;
  try { rz.setPointerCapture(id); } catch {}
  rz.dataset.dragging = '1';
  const x0 = e.clientX, y0 = e.clientY;
  let bounds = layer.b;
  const move = ev => {
    if (ev.pointerId !== id) return;
    bounds = K.resizeLayerBounds(layer.b, (ev.clientX - x0) / W, (ev.clientY - y0) / H);
    const lx = Math.round(bounds[0] * W), ly = Math.round(bounds[1] * H);
    const lw = Math.round(bounds[2] * W), lh = Math.round(bounds[3] * H);
    place(frame, {x: lx, y: ly, w: lw, h: lh}, layer.z);
    place(rz, {x: lx + lw - 14, y: ly + lh - 14, w: 14, h: 14}, layer.z + 3);
  };
  const end = ev => {
    if (ev.pointerId !== id) return;
    rz.removeEventListener('pointermove', move); rz.removeEventListener('pointerup', end); rz.removeEventListener('pointercancel', end);
    delete rz.dataset.dragging;
    if (ev.type === 'pointerup' && bounds.some((v, i) => Math.abs(v - layer.b[i]) >= 0.005)) {
      const ses = state.tree.find(x => x.id === sid);
      notePaneChange(ses, ses && K.windowOf(ses, layer.panes[0].b));
      send({t: 'place_layer', session: sid, block: layer.panes[0].b, bounds});
    } else renderSplit();
  };
  rz.addEventListener('pointermove', move); rz.addEventListener('pointerup', end); rz.addEventListener('pointercancel', end);
});

// C2 & C3: dragging a pane header. Floating headers move the floating layer (`place_layer`);
// tiled headers move or swap panes (`move_pane` / `swap_panes`) when dropped on another pane or tab.
$('stage').addEventListener('pointerdown', e => {
  if (e.button && e.button !== 0) return;
  if (e.target.closest && e.target.closest('.phdr button')) return;
  const hdr = e.target.closest && e.target.closest('.phdr'); if (!hdr || state.observe || !hdr._pane) return;
  const p = hdr._pane, sid = hdr._sid, layer = hdr._layer;
  const stage = $('stage'), rect = stage.getBoundingClientRect();
  const W = stage.clientWidth, H = stage.clientHeight, id = e.pointerId;
  if (!(W > 0 && H > 0)) return;
  const x0 = e.clientX, y0 = e.clientY;
  let started = false, dropEl = null, hitPane = null, hitTab = null, nextBounds = layer ? layer.b : null;
  const clearTabMarks = () => { for (const b of $('tabs').querySelectorAll('button.drop-onto')) b.classList.remove('drop-onto'); };
  const move = ev => {
    if (ev.pointerId !== id) return;
    const dx = ev.clientX - x0, dy = ev.clientY - y0;
    if (!started) {
      if (Math.hypot(dx, dy) < 8) return;
      started = true;
      try { hdr.setPointerCapture(id); } catch {}
      hdr.classList.add('dragging');
      if (layer) raiseIfFloating(sid, p.b);
    }
    if (layer) {
      nextBounds = K.moveLayerBounds(layer.b, dx / W, dy / H);
      const frame = [...stage.getElementsByClassName('flayer')].find(n => n.dataset.b === 'flayer:' + layer.i);
      if (frame) place(frame, {x: Math.round(nextBounds[0] * W), y: Math.round(nextBounds[1] * H), w: Math.round(nextBounds[2] * W), h: Math.round(nextBounds[3] * H)}, layer.z);
      return;
    }
    clearTabMarks();
    hitPane = null; hitTab = null;
    const sw = splitWindow();
    const px = ev.clientX - rect.left, py = ev.clientY - rect.top;
    if (sw && sw.w && px >= 0 && px <= W && py >= 0 && py <= H) {
      for (const cand of K.splitPanes(sw.w).tiled) {
        if (cand.b === p.b) continue;
        const box = K.paneBox(cand.r, W, H);
        const zone = K.dropZone(px, py, box);
        if (zone) { hitPane = {anchor: cand.b, zone, box}; break; }
      }
    }
    if (hitPane) {
      if (!dropEl) { dropEl = el('div', 'dropzone'); dropEl.dataset.b = 'dropzone'; stage.append(dropEl); }
      place(dropEl, K.dropHighlightBox(hitPane.box, hitPane.zone), 95);
    } else {
      if (dropEl) { dropEl.remove(); dropEl = null; }
      const under = document.elementFromPoint(ev.clientX, ev.clientY);
      const tb = under && under.closest ? under.closest('#tabs button') : null;
      if (tb && tb.dataset.block && tb.dataset.block !== p.b && (!sw || !sw.w || tb.dataset.win !== sw.w.id)) {
        tb.classList.add('drop-onto');
        hitTab = {anchor: tb.dataset.block};
      }
    }
  };
  const end = ev => {
    if (ev.pointerId !== id) return;
    window.removeEventListener('pointermove', move); window.removeEventListener('pointerup', end); window.removeEventListener('pointercancel', end);
    hdr.classList.remove('dragging');
    if (dropEl) { dropEl.remove(); dropEl = null; }
    clearTabMarks();
    if (!started) return;
    suppressHdrClick = true; setTimeout(() => { suppressHdrClick = false; }, 50);
    if (ev.type !== 'pointerup') { renderSplit(); return; }
    if (layer) {
      if (nextBounds && nextBounds.some((v, i) => Math.abs(v - layer.b[i]) >= 0.005)) {
        send({t: 'place_layer', session: sid, block: p.b, bounds: nextBounds});
      } else renderSplit();
      return;
    }
    const ses = state.tree.find(x => x.id === sid);
    const w = ses && K.windowOf(ses, p.b);
    if (hitPane) {
      notePaneChange(ses, w);
      if (hitPane.zone === 'center') send({t: 'swap_panes', session: sid, block: p.b, other: hitPane.anchor});
      else send({t: 'move_pane', session: sid, block: p.b, anchor: hitPane.anchor, side: hitPane.zone});
    } else if (hitTab) {
      notePaneChange(ses, w);
      send({t: 'move_pane', session: sid, block: p.b, anchor: hitTab.anchor, side: 'right'});
    }
  };
  window.addEventListener('pointermove', move); window.addEventListener('pointerup', end); window.addEventListener('pointercancel', end);
});

// C2: dragging tabs in #tabs reorders Rex windows (`move_tab`).
$('tabs').addEventListener('pointerdown', e => {
  if (e.button && e.button !== 0) return;
  const btn = e.target.closest && e.target.closest('button'); if (!btn || state.observe || !btn.dataset.win) return;
  const info = currentInfo(); if (!info || !Array.isArray(info.s.windows) || info.s.windows.length < 2) return;
  const winIds = info.s.windows.map(w => w.id), draggedWin = btn.dataset.win, id = e.pointerId;
  const x0 = e.clientX, y0 = e.clientY;
  let started = false, target = null;
  const clearMarks = () => { for (const b of $('tabs').querySelectorAll('button')) b.classList.remove('drop-before', 'drop-after'); };
  const move = ev => {
    if (ev.pointerId !== id) return;
    if (!started) {
      if (Math.hypot(ev.clientX - x0, ev.clientY - y0) < 8) return;
      started = true;
    }
    clearMarks(); target = null;
    const under = document.elementFromPoint(ev.clientX, ev.clientY);
    const over = under && under.closest ? under.closest('#tabs button') : null;
    if (!over || !over.dataset.win || over.dataset.win === draggedWin) return;
    const r = over.getBoundingClientRect();
    const afterHalf = ev.clientX > r.left + r.width / 2;
    const t = K.tabReorderTarget(winIds, draggedWin, over.dataset.win, afterHalf);
    if (t) { target = t; over.classList.add(afterHalf ? 'drop-after' : 'drop-before'); }
  };
  const end = ev => {
    if (ev.pointerId !== id) return;
    window.removeEventListener('pointermove', move); window.removeEventListener('pointerup', end); window.removeEventListener('pointercancel', end);
    clearMarks();
    if (!started) return;
    suppressTabClick = true; setTimeout(() => { suppressTabClick = false; }, 50);
    if (ev.type === 'pointerup' && target) {
      send({t: 'move_tab', session: info.s.id, window: target.window, ...(target.before ? {before: target.before} : {})});
    }
  };
  window.addEventListener('pointermove', move); window.addEventListener('pointerup', end); window.addEventListener('pointercancel', end);
});

// ---- the three views: phone, tablet and desktop (keys.js `viewMode`, docs/split-layout.md) ----
// The View item in the ⋯ menu chooses, remembered on this device; `?view=phone|tablet|desktop|auto`
// chooses for that page load only. The root element carries `data-view`, and `data-narrow` /
// `data-overlay` for the compact sizing and the list drawn over the terminal (keys.js `viewLayout`).
const viewParam = new URLSearchParams(location.search).get('view');
const views = {setting: K.normalizeViewSetting(viewParam || LS.get('view', 'auto')), now: null};
function measureView() {
  // A touch screen is judged by the screen, not the window, so a soft keyboard that shortens the
  // window does not turn a tablet into a phone; a narrow window (Slide Over) still counts.
  const coarse = COARSE.matches, short = Math.min(screen.width || 0, screen.height || 0);
  const h = coarse && short ? Math.max(innerHeight, short) : innerHeight;
  return K.viewLayout(K.viewMode(views.setting, innerWidth, h, coarse), innerWidth);
}
function applyView(force) {
  const next = measureView(), prev = views.now;
  const root = document.documentElement;
  root.dataset.view = next.view;
  root.toggleAttribute('data-narrow', next.narrow);
  root.toggleAttribute('data-overlay', next.overlay);
  views.now = next;
  // A different view (or a desktop window crossing the narrow width) sets the list up as that view
  // starts it; anything else leaves the list as the person left it.
  const changed = force || !prev || prev.view !== next.view || prev.overlay !== next.overlay;
  const menu = $('menu'), phone = next.view === 'phone';
  menu.textContent = phone ? '‹' : '☰';
  menu.setAttribute('aria-label', phone ? 'Back to sessions' : 'Sessions and terminals');
  $('list-title').textContent = phone ? (K.hostLabel(location.hostname) || 'rweb') : 'Sessions';
  if (!phone) delete root.dataset.screen;
  if (changed) {
    if (phone) phoneShow(state.current && prev && prev.view === 'phone' ? phoneScreen() : (state.current ? 'term' : 'list'));
    else $('list').classList.toggle('open', K.listOpenAtStart(next, LS.get('list', null), LS.get('listTablet', null)));
    if (!prev || prev.view === 'phone' || phone) renderTree();
  }
  updateControls(); requestAnimationFrame(layout);
}
function focusOnOpen() { return views.now.view === 'desktop' && !views.now.overlay; }
function isPhone() { return !!views.now && views.now.view === 'phone'; }

// ---- the phone's two screens: the session list, and a terminal pushed over it ----
// Going to a terminal adds a history entry, so the browser's back (the phone's back gesture) returns to
// the list, and forward goes back to the terminal, which stays open behind the list.
function phoneShow(screen) {
  document.documentElement.dataset.screen = screen;
  $('list').classList.toggle('open', screen === 'list');
  if (screen === 'list') { closePop(); try { term.blur(); } catch {} renderTree(); }
  updateControls(); requestAnimationFrame(layout);
}
function phoneScreen() { return document.documentElement.dataset.screen || 'list'; }
function phoneToTerm(restoring) {
  if (phoneScreen() === 'term') return;
  // A reload keeps history.state, so the entry may already say 'term' (keys.js `phoneTermStep`).
  const rw = history.state && history.state.rweb;
  const step = K.phoneTermStep(rw, restoring);
  if (step === 'replace-push') history.replaceState({rweb: 'list'}, '');
  // Reopened at load: the list goes under it in the history, as if it had been picked from there.
  if (step === 'push' && restoring && !rw) history.replaceState({rweb: 'list'}, '');
  if (step !== 'show') history.pushState({rweb: 'term'}, '');
  phoneShow('term');
}
function phoneBack() {
  if (history.state && history.state.rweb === 'term') history.back();
  else { history.replaceState({rweb: 'list'}, ''); phoneShow('list'); }
}
addEventListener('popstate', e => {
  if (!isPhone()) return;
  phoneShow(e.state && e.state.rweb === 'term' && state.current ? 'term' : 'list');
});
function setViewSetting(v) {
  views.setting = K.normalizeViewSetting(v); LS.set('view', views.setting);
  if (viewParam) {                                       // a ?view= would override it on reload
    const q = new URLSearchParams(location.search); q.delete('view');
    history.replaceState(null, '', location.pathname + (q.toString() ? '?' + q : '') + location.hash);
  }
  applyView(true);
}
addEventListener('resize', () => applyView(false));
COARSE.addEventListener('change', () => applyView(false));

// ---- list drawer ----
function setList(open) {
  if (isPhone()) { if (open) phoneBack(); else if (state.current) phoneToTerm(false); return; }
  $('list').classList.toggle('open', open);
  const v = views.now;
  if (v.view === 'tablet') LS.set('listTablet', open); else if (!v.overlay) LS.set('list', open);
  updateControls(); requestAnimationFrame(layout);
}
function closeListIfNarrow() { if (views.now.overlay) setList(false); }
$('menu').onclick = () => setList(!$('list').classList.contains('open'));
$('scrim').onclick = () => setList(false);
$('new-session').onclick = async () => {
  const l = await ask({title: 'New session', label: 'Name (optional)', value: '', ok: 'Create', optional: true});
  if (l !== null) send({t: 'new_session', ...(l ? {label: l} : {})});
};

// ---- popovers: the ... menu and the terminal switcher ----
let popFor = null;
function closePop() { $('pop').hidden = true; if (popFor) popFor.setAttribute('aria-expanded', 'false'); popFor = null; }
// A dropdown from `anchor`, or with a `title` a sheet from the bottom of the screen (the phone's
// settings, as Rex for iOS shows them).
function openPop(anchor, build, title) {
  if (popFor === anchor) return closePop();
  closePop();
  const pop = $('pop'); pop.replaceChildren();
  const sheet = typeof title === 'string';
  pop.classList.toggle('sheet', sheet);
  if (sheet) {
    pop.style.top = ''; pop.style.left = '';
    const t = el('div', 'sheet-title');
    t.append(el('b', '', title));
    const done = el('button', 'sheet-done', 'Done'); done.onclick = closePop;
    t.append(done); pop.append(t);
  }
  build(pop);
  pop.hidden = false;
  if (!sheet) {
    const r = anchor.getBoundingClientRect(), h = pop.offsetHeight;
    // Below the button, or above it when it sits low (the phone list's bottom bar).
    const below = r.bottom + 4 + h <= innerHeight || r.top < innerHeight / 2;
    pop.style.top = Math.round(below ? r.bottom + 4 : Math.max(6, r.top - 4 - h)) + 'px';
    pop.style.left = Math.max(6, Math.min(innerWidth - pop.offsetWidth - 6, r.right - pop.offsetWidth)) + 'px';
  }
  anchor.setAttribute('aria-expanded', 'true'); popFor = anchor;
  const first = pop.querySelector('button:not(:disabled)'); if (first) first.focus();
}
document.addEventListener('pointerdown', e => { if (popFor && !$('pop').contains(e.target) && !popFor.contains(e.target)) closePop(); });
document.addEventListener('keydown', e => { if (e.key === 'Escape' && popFor) { const a = popFor; closePop(); a.focus(); } });
function item(pop, text, on, id) { const b = el('button', '', text); b.setAttribute('role', 'menuitem'); if (id) b.id = id; b.onclick = () => { on(b); }; pop.append(b); return b; }
// The view is set up once the popovers it may close exist.
applyView(true);

// A newer rweb: a dot on the ⋯ button, said in its label too; the menu has the item.
function renderUpdate() {
  const more = $('more');
  more.classList.toggle('has-update', !!state.update);
  more.setAttribute('aria-label', state.update ? `More (rweb ${state.update} is available)` : 'More');
}
$('more').onclick = () => openPop($('more'), isPhone() ? phoneMore : buildMore);
$('list-settings').onclick = () => openPop($('list-settings'), buildMore);
$('list-eye').onclick = () => { if (!state.locked) send({t: 'observe', on: !state.observe}); };
$('list-search').oninput = () => renderTree();
// The ⋯ menu: what can be done to the open terminal, then this page's settings. The phone's own ⋯
// menu (`phoneMore`) groups the actions as Rex for iOS does and puts the settings in a sheet.
function buildMore(pop) { buildActions(pop); buildSettings(pop); }
function buildActions(pop) {
  item(pop, 'Copy text…', () => { closePop(); requestCopy(); }, 'pop-copy').disabled = !ready();
  const clip = item(pop, 'Text copied in the terminal…', () => { closePop(); copyPendingView = holdView(); try { term.blur(); } catch {} send({t: 'clip'}); }, 'pop-clip');
  clip.disabled = !ready(); clip.title = 'Shows the last text a program such as vim or tmux copied inside the terminal, so you can copy it to your phone';
  clip.append(el('small', 'hint', 'What vim, tmux or similar last copied'));
  item(pop, 'Paste…', () => { closePop(); doPaste(); }, 'pop-paste').disabled = !ready() || state.observe;
  if (state.canDownload) item(pop, 'Download a file…', () => { closePop(); openFiles(); }, 'pop-dl').disabled = !ready() || state.observe;
  if (state.canUpload) item(pop, 'Upload files…', () => { closePop(); xf.pick = holdView(); $('upfile').click(); }, 'pop-ul').disabled = !ready() || state.observe;
  item(pop, 'Clear screen', () => { closePop(); if (ready()) send({t: 'term_action', action: 'clear', session: state.current.session, block: state.current.block}); }).disabled = !ready() || state.observe;
  item(pop, 'Reset terminal…', async () => {
    closePop();
    const held = holdView();                         // the terminal the question is about
    if (!await confirmAction({title: 'Reset the terminal?', message: 'It returns to its starting state and the screen and scrollback are cleared. Programs keep running.', ok: 'Reset'})) return;
    if (!stillView(held)) { notice(VIEW_CHANGED); return; }
    if (!canType() || !ready()) { notice(whyNot()); return; }
    send({t: 'term_action', action: 'reset', session: held.session, block: held.block});
  }).disabled = !ready() || state.observe;
  item(pop, 'Fit terminal to this window…', async () => {
    closePop();
    const d = fitAddon.proposeDimensions(), held = holdView();
    if (!d || !held || !await confirmAction({title: 'Resize the terminal?', message: `Resize it to ${d.cols} × ${d.rows}. It changes for everyone viewing it, including the desktop.`, ok: 'Resize'})) return;
    if (!stillView(held)) { notice(VIEW_CHANGED); return; }
    if (canType()) send({t: 'fit', cols: d.cols, rows: d.rows, session: held.session, block: held.block}); else notice(whyNot());
  }, 'pop-fit');
  item(pop, 'Load all scrollback', () => { closePop(); send({t: 'more_history'}); }, 'pop-hist');
}
function buildSettings(pop) {
  const sz = el('div', 'sizer'); sz.append(el('span', '', 'Text size'));
  const minus = el('button', '', '−'); minus.setAttribute('aria-label', 'Smaller text'); minus.onclick = () => setFontSize(state.fontSize - 1);
  const now = el('span', 'dim', state.fontSize + ' px'); now.id = 'font-now'; now.style.flex = '0 0 auto'; now.style.minWidth = '48px'; now.style.textAlign = 'center';
  const plus = el('button', '', '+'); plus.setAttribute('aria-label', 'Larger text'); plus.onclick = () => setFontSize(state.fontSize + 1);
  sz.append(minus, now, plus); pop.append(sz);
  const ro = item(pop, 'View only', () => send({t: 'observe', on: !state.observe}), 'pop-ro');
  ro.setAttribute('role', 'menuitemcheckbox');
  {
    const snd = item(pop, state.alertSound ? 'Alert sound: on' : 'Alert sound: off', () => {
      state.alertSound = !state.alertSound; LS.set('alertSound', state.alertSound);
      closePop();
      if (state.alertSound) { ensureAudio(); setTimeout(() => playAlertChime('blocked'), 20); notice('Alert sound on'); }
      else notice('Alert sound off');
    }, 'pop-sound');
    snd.setAttribute('role', 'menuitemcheckbox'); snd.setAttribute('aria-pressed', String(state.alertSound));
    const ntf = item(pop, state.alertNotify ? 'Browser notifications: on' : 'Browser notifications: off', () => {
      closePop(); toggleDesktopNotify();
    }, 'pop-notify');
    ntf.setAttribute('role', 'menuitemcheckbox'); ntf.setAttribute('aria-pressed', String(state.alertNotify));
  }
  if (termKind === 'wterm') { const af = item(pop, autoFitOn() ? 'Fit Rex to this screen: on' : 'Fit Rex to this screen: off', () => { LS.set('autofit', !autoFitOn()); lastFit = ''; closePop(); layout(); }); af.setAttribute('role', 'menuitemcheckbox'); af.setAttribute('aria-pressed', String(autoFitOn())); }
  {
    const tm = item(pop, `Theme: ${K.THEME_LABELS[state.themeMode] || 'Follow Rex'}`, () => {
      state.themeMode = K.nextThemeMode(state.themeMode);
      LS.set('themeMode', state.themeMode);
      applyActiveTheme();
      closePop();
      notice(`Theme: ${K.THEME_LABELS[state.themeMode]}`);
    }, 'pop-theme');
    tm.title = 'Cycle between Rex’s live theme and built-in Rex presets';
  }
  {
    const label = views.setting === 'auto' ? `View: Auto (${K.VIEW_LABELS[views.now.view]})` : `View: ${K.VIEW_LABELS[views.setting]}`;
    const vw = item(pop, label, () => { closePop(); setViewSetting(K.nextViewSetting(views.setting)); notice(`View: ${K.VIEW_LABELS[views.setting]}`); }, 'pop-view');
    vw.title = 'Phone, tablet or desktop layout; Auto picks from the screen';
  }
  if (!isPhone()) {
    const lay = layoutSetting();
    const it = item(pop, lay === 'one' ? 'Layout: one pane at a time' : 'Layout: Auto (split where it can be read)', () => {
      closePop(); LS.set('layout', lay === 'one' ? 'auto' : 'one'); split.enlarged = null; renderSplit(); layout();
      notice(layoutSetting() === 'one' ? 'Layout: one pane at a time' : 'Layout: Auto');
    }, 'pop-layout');
    it.title = 'Draw a split window as Rex does where every pane can be read, or always one pane';
  }
  {
    const ff = item(pop, state.followFocus ? 'Follow Rex focus: on' : 'Follow Rex focus: off', () => {
      state.followFocus = !state.followFocus; LS.set('followFocus', state.followFocus);
      closePop();
      notice(state.followFocus ? 'Following Rex focus from other clients' : 'Follow Rex focus off');
    }, 'pop-follow');
    ff.setAttribute('role', 'menuitemcheckbox'); ff.setAttribute('aria-pressed', String(state.followFocus));
    ff.title = 'Open the pane focused in another Rex client unless you are typing';
  }
  { const dg = LS.get('diag', false); const it = item(pop, dg ? 'Touch diagnostics: on' : 'Touch diagnostics: off', () => { LS.set('diag', !dg); location.reload(); }); it.setAttribute('role', 'menuitemcheckbox'); it.setAttribute('aria-pressed', String(dg)); }
  item(pop, termKind === 'wterm' ? 'Terminal: wterm (switch to the older xterm.js)' : 'Terminal: xterm.js (switch back to wterm)', () => {
    LS.set('term', termKind === 'wterm' ? 'xterm' : 'wterm');
    const q = new URLSearchParams(location.search); q.delete('term');      // a ?term= would override it
    history.replaceState(null, '', location.pathname + (q.toString() ? '?' + q : '') + location.hash);
    location.reload();
  });
  item(pop, 'Reconnect', () => { closePop(); reconnectNow(); });
  // A newer rweb, once the bridge has found one: its release notes, opened as About is.
  if (state.update) item(pop, `rweb ${state.update} is available`, () => { closePop(); window.open(K.releaseUrl($('crumb-home').href, state.update), '_blank', 'noopener,noreferrer'); }, 'pop-update');
  // rweb's own page, in a new tab or window, as the logo does. No referrer goes with it: this page's
  // address names the machine (and, through an SSH tunnel, the token's path).
  { const about = item(pop, 'About rweb', () => { closePop(); window.open($('crumb-home').href, '_blank', 'noopener,noreferrer'); }, 'pop-about');
    if (state.version) about.append(el('small', 'hint', `Version ${state.version}`)); }
  updateControls();
}
$('tab-menu').onclick = () => openPop($('tab-menu'), pop => {
  const info = currentInfo(); if (!info) return; const {s, b} = info;
  const {w, p} = currentPaneInWindow(s, b.id);
  item(pop, 'Split right', () => { closePop(); splitPane(false); }).disabled = state.observe;
  item(pop, 'Split below', () => { closePop(); splitPane(true); }).disabled = state.observe;
  if (p && p.f) {
    if (w && K.splitPanes(w).tiled.length > 0) item(pop, 'Dock pane', () => { closePop(); dockPane(s, w, b.id); }).disabled = state.observe;
    item(pop, p.m ? 'Restore floating pane' : 'Minimize floating pane', () => {
      closePop(); send({t: 'layer', session: s.id, block: b.id, action: p.m ? 'restore' : 'minimize'});
    }).disabled = state.observe;
  } else if (p) {
    item(pop, 'Float pane', () => { closePop(); notePaneChange(s, w); send({t: 'float', session: s.id, block: b.id}); }).disabled = state.observe;
  }
  item(pop, 'New floating pane', () => { closePop(); newFloatingPane(s, w); }).disabled = state.observe;
  if (split.live) item(pop, 'Enlarge this pane', () => { closePop(); splitEnlarge(b.id); });
  else if (split.enlarged) item(pop, 'Show the split', () => { closePop(); splitEnlarge(null); });
  item(pop, 'Rename terminal…', async () => { closePop(); const l = await ask({title: 'Rename terminal', label: 'Name', value: b.label, ok: 'Rename'}); if (l) send({t: 'rename_block', session: s.id, block: b.id, label: l}); }).disabled = state.observe;
  item(pop, 'New terminal', () => { closePop(); state.pendingNew = {session: s.id, count: s.blocks.length, viewGen: state.viewGen, at: Date.now()}; send({t: 'new_terminal', session: s.id}); }).disabled = state.observe;
  item(pop, 'Close terminal…', async () => { closePop(); if (await confirmAction({title: 'Close terminal?', message: `The program running in "${b.label}" will end.`, ok: 'Close terminal'})) send({t: 'close_block', session: s.id, block: b.id}); }).disabled = state.observe;
});
$('tabsel').onclick = () => openPop($('tabsel'), pop => {
  const info = currentInfo(); if (!info) return;
  info.s.blocks.forEach(b => { const x = item(pop, b.label, () => openBlock(info.s.id, b.id)); if (b.id === state.current.block) x.setAttribute('aria-current', 'true'); });
});

// ---- dialogs (in the page, so nothing depends on the browser's own pop-ups) ----
function dialogResult(dlg, setup) {
  if (dlg.open) return Promise.resolve(null);        // already showing another question
  return new Promise(resolve => {
    let value = null;
    const done = v => { value = v; if (dlg.open) dlg.close(); };
    setup(done);
    dlg.addEventListener('close', () => resolve(value), {once: true});
    dlg.showModal();
  });
}
function ask({title, label, value, ok, optional}) {
  const dlg = $('dlg'), inp = $('dlg-input');
  return dialogResult(dlg, done => {
    $('dlg-title').textContent = title; $('dlg-msg').textContent = ''; $('dlg-msg').hidden = true;
    $('dlg-label').textContent = label; $('dlg-label').hidden = false; inp.hidden = false; inp.value = value || '';
    const okb = $('dlg-ok'); okb.textContent = ok || 'OK'; okb.className = '';
    $('dlg-form').onsubmit = e => { e.preventDefault(); const v = inp.value.trim(); if (v || optional) done(v); };
    $('dlg-cancel').onclick = () => done(null);
    setTimeout(() => { inp.focus(); inp.select(); }, 0);
  });
}
async function confirmAction({title, message, ok}) {
  const dlg = $('dlg');
  const r = await dialogResult(dlg, done => {
    $('dlg-title').textContent = title; $('dlg-msg').textContent = message; $('dlg-msg').hidden = false;
    $('dlg-label').hidden = true; $('dlg-input').hidden = true;
    const okb = $('dlg-ok'); okb.textContent = ok || 'OK'; okb.className = 'danger';
    $('dlg-form').onsubmit = e => { e.preventDefault(); done('yes'); };
    $('dlg-cancel').onclick = () => done(null);
    setTimeout(() => $('dlg-cancel').focus(), 0);   // the safe choice has the focus
  });
  return r === 'yes';
}

// ---- copy and paste ----
let copyPendingView = null;
function requestCopy() { copyPendingView = holdView(); try { term.blur(); } catch {} send({t: 'text'}); }
let copyFull = '', copyLines = [], copySel = null, copyNative = false;
function copyToClipboard(text) {
  // The clipboard API needs a secure page and a user action; the old way is the fallback.
  const old = () => new Promise((ok, no) => {
    const ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.append(ta); ta.focus(); ta.select();
    let good = false; try { good = document.execCommand('copy'); } catch {}
    ta.remove(); good ? ok() : no(new Error('copy refused'));
  });
  return (navigator.clipboard && navigator.clipboard.writeText ? navigator.clipboard.writeText(text) : Promise.reject()).catch(old);
}
function renderCopySelection() {
  const r = K.selectedRange(copySel);
  const rows = $('copytext').children;
  for (let i = 0; i < rows.length; i++) {
    rows[i].classList.toggle('sel', !!r && i >= r.from && i <= r.to);
    rows[i].classList.toggle('mark', !!copySel && copySel.open && i === copySel.anchor);
  }
  const n = r ? r.to - r.from + 1 : 0;
  $('copy-sel').disabled = !n; $('copy-clear').disabled = !n;
  $('copy-sel').textContent = n ? `Copy ${n} line${n === 1 ? '' : 's'}` : 'Copy selected';
  $('copy-help').textContent = !copySel ? 'Tap a line to start a selection, then tap another line to select down (or up) to it.'
    : copySel.open ? 'Now tap the last line to select down (or up) to it.' : 'Tap Copy, or tap a line to start again.';
}
// `fromProgram`: the text a program put on the terminal's clipboard (already cleaned, keys.js
// `cleanClip`), labelled as such so it is not mistaken for the terminal's own text.
function openCopy(text, truncated, fromProgram) {
  const dlg = $('copydlg'), box = $('copytext');
  $('copy-title').textContent = fromProgram ? 'Text copied in the terminal' : 'Copy text';
  const view = K.copyView(text, truncated);           // a node per line: only the last COPY_MAX_LINES
  copyFull = text; copyLines = view.lines; copySel = null;
  const build = () => {
    box.replaceChildren();
    const frag = document.createDocumentFragment();
    copyLines.forEach((l, i) => { const d = document.createElement('div'); d.className = 'ln'; d.dataset.i = i; d.textContent = l === '' ? ' ' : l; frag.append(d); });
    box.append(frag);
    renderCopySelection();
  };
  build();
  // "Use handles": the text becomes editable but locked (no edits, no keyboard), because Chrome on
  // Android reliably shows its selection handles and toolbar on editable text and not always on plain text.
  const setNative = on => {
    copyNative = on; box.contentEditable = on ? 'true' : 'false'; box.classList.toggle('native', on);
    box.setAttribute('inputmode', 'none'); box.setAttribute('spellcheck', 'false'); box.setAttribute('autocapitalize', 'off'); box.setAttribute('autocorrect', 'off');
    $('copy-native').setAttribute('aria-pressed', String(on)); $('copy-native').textContent = on ? 'Tap lines instead' : 'Use handles';
    if (on) { copySel = null; renderCopySelection(); $('copy-help').textContent = 'Long-press a word, then drag the handles. Your device\u2019s own Copy button appears above the selection.'; }
  };
  // Locked: nothing can be typed, pasted, cut or dropped, and if anything gets through anyway the
  // original text is put back.
  box.onbeforeinput = e => e.preventDefault();
  box.onpaste = box.oncut = box.ondrop = e => e.preventDefault();
  box.oninput = () => { if (box.textContent !== copyLines.map(l => l === '' ? ' ' : l).join('')) { build(); if (copyNative) box.focus(); } };
  box.onkeydown = e => { if (copyNative && !(e.ctrlKey || e.metaKey) && e.key.length === 1) e.preventDefault(); };
  $('copy-native').onclick = () => setNative(!copyNative);
  setNative(false);
  box.onclick = e => { if (copyNative) return; const row = e.target.closest('.ln'); if (!row) return; copySel = K.tapLine(copySel, Number(row.dataset.i)); renderCopySelection(); };
  $('copy-note').textContent = fromProgram ? 'Set by a program in this terminal' + (view.note ? '. ' + view.note : '') : view.note;
  const done = what => () => notice(what), fail = () => notice('Could not copy: your browser refused');
  $('copy-all').onclick = () => copyToClipboard(copyFull).then(done('Copied everything'), fail);
  $('copy-last').onclick = () => copyToClipboard(K.lastLines(copyFull, 100)).then(done('Copied the last 100 lines'), fail);
  $('copy-sel').onclick = () => { const t = K.selectedText(copyLines, copySel); if (t) copyToClipboard(t).then(done('Copied the selected lines'), fail); };
  $('copy-clear').onclick = () => { copySel = null; renderCopySelection(); };
  const share = $('copy-share'); share.hidden = !navigator.share;
  share.onclick = () => navigator.share({text: copySel ? K.selectedText(copyLines, copySel) : copyFull}).catch(() => {});
  $('copy-close').onclick = () => dlg.close();
  renderCopySelection();
  // The terminal's hidden input box must not keep the focus (and the soft keyboard connection): on
  // Android that stops Chrome from offering selection handles on the text below. Give the text the focus.
  try { term.blur(); if (document.activeElement && document.activeElement !== document.body) document.activeElement.blur(); } catch {}
  if (!dlg.open) dlg.showModal();
  box.focus({preventScroll: true});
  box.scrollTop = box.scrollHeight;
}
// The clipboard can take a while (the browser may ask first), and so can the box: the text is for the
// terminal on screen when Paste was chosen, and goes there or nowhere.
async function doPaste() {
  if (!canType()) return;
  const held = holdView();
  let text = '';
  try { text = await navigator.clipboard.readText(); } catch { text = null; }
  if (!stillView(held)) { if (text) notice(VIEW_CHANGED); return; }
  if (text) return sendPaste(text, held);
  if (text === '') return notice('The clipboard is empty');
  const dlg = $('pastedlg'), ta = $('pastetext'); ta.value = '';
  const r = await dialogResult(dlg, done => {
    $('paste-cancel').onclick = () => done(null);
    dlg.querySelector('form').onsubmit = e => { e.preventDefault(); done(ta.value); };
    setTimeout(() => ta.focus(), 0);
  });
  if (r) sendPaste(r, held);
}

// ---- the key row ----
(function buildKeys() {
  const main = $('keys-main'), more = $('keys-more');
  const make = (k, parent) => {
    const b = el('button', '', k.label);
    if (k.label.length >= 5) b.dataset.w = 'wide';
    if (k.title) { b.title = k.title; b.setAttribute('aria-label', k.title); }
    if (k.latch) { b.dataset.latch = k.latch; b.setAttribute('aria-pressed', 'false'); }
    if (k.tone) b.dataset.tone = k.tone;
    if (k.key === 'enter') b.dataset.enter = '';
    if (k.po) { b.style.setProperty('--po', k.po); b.dataset.po = k.po; }
    if (k.sym) b.dataset.sym = k.sym;
    b._k = k; parent.append(b);
  };
  K.ROW_MAIN.forEach(k => make(k, main));
  const toggle = el('button', '', '⌃'); toggle.setAttribute('aria-label', 'More keys'); toggle.setAttribute('aria-expanded', 'false');
  toggle.dataset.sym = '⋯';
  const toggleKeys = () => {
    const open = $('keys-more').hidden;
    $('keys-more').hidden = !open;
    toggle.setAttribute('aria-expanded', String(open));
    toggle.textContent = open ? '⌄' : '⌃';
    toggle.dataset.sym = open ? '⌄' : '⋯';
    $('keys').classList.toggle('expanded', open);
    // Expanded, Home, End and Paste join the modifiers so the left block is an even 5 x 2 grid.
    const fill = [...$('keys').querySelectorAll('button')].filter(b => (b._k && (b._k.key === 'home' || b._k.key === 'end')) || b.dataset.keep === 'paste');
    const order = b => (b._k && b._k.key === 'home') ? 0 : (b._k && b._k.key === 'end') ? 1 : 2;
    fill.sort((a, b) => order(a) - order(b));
    if (open) $('keys-mods').append(...fill); else more.prepend(...fill.filter(b => b.dataset.keep !== 'paste')), more.append(...fill.filter(b => b.dataset.keep === 'paste'));
    requestAnimationFrame(layout);
  };
  let toggleDown = null;
  toggle.onpointerdown = e => { if (e.pointerType !== 'touch') e.preventDefault(); toggleDown = {id: e.pointerId, x: e.clientX, y: e.clientY}; };
  toggle.onpointercancel = () => { toggleDown = null; };
  toggle.onpointerup = e => {
    if (!toggleDown || toggleDown.id !== e.pointerId) return;
    const tap = K.isKeyTap(toggleDown.x, toggleDown.y, e.clientX, e.clientY);
    toggleDown = null;
    if (tap) { e.preventDefault(); toggleKeys(); }
  };
  // The arrows and the toggle sit in one pad: in a line when collapsed, an inverted T when expanded.
  const pad = el('div', 'pad'); pad.id = 'keys-pad';
  const pos = {'↑': 'up', '↓': 'down', '←': 'left', '→': 'right'};
  for (const b of [...main.querySelectorAll('button')]) if (pos[b.textContent]) { b.dataset.pos = pos[b.textContent]; pad.append(b); }
  toggle.dataset.pos = 'toggle'; pad.append(toggle);
  // The modifier keys get their own box so the expanded bar can put them beside the arrow pad.
  const mods = el('div', ''); mods.id = 'keys-mods'; mods.append(...main.querySelectorAll(':scope > button'));
  main.append(mods, pad);
  K.ROW_MORE.forEach(k => make(k, more));
  // Paste opens a dialog, so it acts on a completed tap that ends on it, not on a horizontal swipe.
  const paste = el('button', '', 'Paste'); paste.dataset.keep = 'paste';
  let pasteDown = null;
  paste.onpointerdown = e => { if (e.pointerType !== 'touch') e.preventDefault(); pasteDown = {id: e.pointerId, x: e.clientX, y: e.clientY}; };
  paste.onpointercancel = () => { pasteDown = null; };
  paste.onpointerup = e => {
    if (!pasteDown || pasteDown.id !== e.pointerId) return;
    const tap = K.isKeyTap(pasteDown.x, pasteDown.y, e.clientX, e.clientY);
    pasteDown = null;
    const on = document.elementFromPoint(e.clientX, e.clientY);
    if (tap && on && on.closest('button') === paste) doPaste();
  };
  more.append(paste);
  // The phone's right-hand group, as in Rex for iOS: the arrow joystick and a key that hides or shows
  // the keyboard, kept at the row's right end while the rest scrolls; hidden in the other views.
  const joy = el('button', 'joy'); joy.id = 'joy'; joy.type = 'button';
  joy.setAttribute('aria-label', 'Arrow keys: drag up, down, left or right; hold to repeat');
  joy.append(el('span', 'knob'));
  const kbd = el('button', ''); kbd.id = 'kbd-key'; kbd.type = 'button';
  // A keyboard with a down chevron, as Rex for iOS draws it (built node by node: the page sets no HTML).
  const NS = 'http://www.w3.org/2000/svg', svgEl = (tag, attrs) => { const n = document.createElementNS(NS, tag); for (const a in attrs) n.setAttribute(a, attrs[a]); return n; };
  const icon = svgEl('svg', {viewBox: '0 0 26 22', width: 26, height: 22, 'aria-hidden': 'true', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.6, 'stroke-linecap': 'round'});
  icon.append(svgEl('rect', {x: 1.5, y: 1.5, width: 23, height: 13, rx: 2.5}),
    svgEl('path', {d: 'M5.5 5.5h1M9.5 5.5h1M13.5 5.5h1M17.5 5.5h1M5.5 8.5h1M9.5 8.5h1M13.5 8.5h1M17.5 8.5h1M8 11.5h10M10 18l3 2.5 3-2.5'}));
  kbd.append(icon);
  kbd.setAttribute('aria-label', 'Hide or show the keyboard');
  // Pressing it must not move the focus itself: the tap decides from where the focus was.
  kbd.onpointerdown = e => e.preventDefault();
  kbd.onclick = () => {
    const t = $('term');
    if (t && t.contains(document.activeElement)) document.activeElement.blur();
    else if (term && canType()) term.focus();
  };
  const right = el('div', ''); right.id = 'keys-right'; right.append(joy, kbd);
  main.append(right);
})();

// ---- the arrow joystick (keys.js `joyDir`, `joyCount`) ----
// Drag from its centre: the arrow of the main direction is pressed, held it repeats with Rex for iOS's
// timings, and moving to another direction switches arrow. Latched or held Ctrl, Alt and Shift apply
// as on the other keys. A tap without a drag does nothing.
const joy = {id: null, x: 0, y: 0, p: null, timer: 0, iv: 0};
function joyStop(sendRelease) {
  clearTimeout(joy.timer); clearInterval(joy.iv); joy.timer = 0; joy.iv = 0;
  if (sendRelease && joy.p && joy.p.fired && canType()) send({t: 'key', key: K.keyObject(joy.p.k.key, joy.p.mods, 'release', '')});
  joy.p = null;
}
function joyPress(dir) {
  joyStop(true);
  const p = {k: {key: dir}, fired: false, mods: null, text: ''};
  if (!fireKeyPress(p)) return;
  joy.p = p;
  joy.timer = setTimeout(() => {
    const rep = () => { if (joy.p === p && canType()) send({t: 'key', key: K.keyObject(dir, p.mods, 'repeat', '')}); };
    rep();
    joy.iv = setInterval(rep, K.joyInterval(dir));
  }, K.JOY_DELAY_MS);
}
function joyKnob(dx, dy) {
  const r = Math.hypot(dx, dy), m = r > 12 ? 12 / r : 1;
  $('joy').firstChild.style.transform = r ? `translate(${Math.round(dx * m)}px, ${Math.round(dy * m)}px)` : '';
}
$('joy').addEventListener('pointerdown', e => {
  e.preventDefault();
  joyStop(true);
  joy.id = e.pointerId; joy.x = e.clientX; joy.y = e.clientY;
  try { $('joy').setPointerCapture(e.pointerId); } catch {}
  $('joy').classList.add('active');
});
$('joy').addEventListener('pointermove', e => {
  if (e.pointerId !== joy.id) return;
  const dx = e.clientX - joy.x, dy = e.clientY - joy.y, dir = K.joyDir(dx, dy);
  joyKnob(dx, dy);
  if (dir && (!joy.p || joy.p.k.key !== dir)) joyPress(dir);
  else if (!dir && joy.p) joyStop(true);
});
for (const type of ['pointerup', 'pointercancel', 'lostpointercapture']) $('joy').addEventListener(type, e => {
  if (e.pointerId !== joy.id) return;
  joy.id = null; joyStop(true); joyKnob(0, 0); $('joy').classList.remove('active');
});

// Per-pointer tracking on #keys: separates taps from horizontal swipes on the collapsed key bar
// (so swiping across Shift/Alt/Tab to reach ←/→ never fires accidental keys or drops a latched
// modifier) and supports both tap-to-latch and multi-touch hold-and-tap chords (hold Shift + tap ←).
const activeKeyPointers = new Map();
function markHeldChordsUsed() {
  for (const p of activeKeyPointers.values()) {
    if (p.k && p.k.latch && !p.moved) p.chordUsed = true;
  }
}
function fireKeyPress(p) {
  const k = p.k;
  if (!canType()) { notice(whyNot()); return false; }
  const held = {shift: state.heldMods.shift > 0, ctrl: state.heldMods.ctrl > 0, alt: state.heldMods.alt > 0};
  const merged = K.mergeKeyMods(k.mods, state.latched, held);
  const text = k.text && !merged.mods.ctrl && !merged.mods.alt ? k.text : '';
  p.mods = merged.mods;
  p.text = text;
  p.fired = true;
  state.lastKeyAt = Date.now();
  send({t: 'key', key: K.keyObject(k.key, merged.mods, 'press', text)});
  if (merged.usedHeld) markHeldChordsUsed();
  if (merged.usedLatched) clearLatched();
  return true;
}
function cancelKeyPointer(p, sendRelease) {
  clearTimeout(p.timer); clearInterval(p.iv); p.timer = 0; p.iv = 0;
  if (p.k.latch && p.holding) {
    p.holding = false;
    state.heldMods[p.k.latch] = Math.max(0, (state.heldMods[p.k.latch] || 1) - 1);
    syncLatchButtons();
  }
  if (sendRelease && p.fired && !p.k.latch && canType()) {
    send({t: 'key', key: K.keyObject(p.k.key, p.mods, 'release', p.text)});
  }
}
// Keep keyboard focus in the terminal on mouse clicks without blocking native touch pan-x scrolling.
$('keys').addEventListener('mousedown', e => { if (e.target.closest('button')) e.preventDefault(); });
$('keys').addEventListener('pointerdown', e => {
  const b = e.target.closest('button');
  if (!b || !b._k) return;
  if (e.pointerType !== 'touch') e.preventDefault();
  const prev = activeKeyPointers.get(e.pointerId);
  if (prev) { cancelKeyPointer(prev, true); activeKeyPointers.delete(e.pointerId); }
  const k = b._k;
  const p = {id: e.pointerId, btn: b, k, startX: e.clientX, startY: e.clientY, moved: false, fired: false, holding: false, chordUsed: false, mods: null, text: '', timer: 0, iv: 0};
  if (k.latch) {
    p.holding = true;
    state.heldMods[k.latch] = (state.heldMods[k.latch] || 0) + 1;
    syncLatchButtons();
  } else if (k.repeat) {
    // Wait for either a stationary hold (auto-repeat) or a clean tap-up so horizontal swipes never fire.
    p.timer = setTimeout(() => {
      if (p.moved || !activeKeyPointers.has(p.id)) return;
      if (!fireKeyPress(p)) return;
      p.iv = setInterval(() => {
        if (!p.moved && canType()) send({t: 'key', key: K.keyObject(k.key, p.mods, 'repeat', p.text)});
      }, 70);
    }, 420);
  }
  activeKeyPointers.set(e.pointerId, p);
});
$('keys').addEventListener('pointermove', e => {
  const p = activeKeyPointers.get(e.pointerId);
  if (!p || p.moved) return;
  if (!K.isKeyTap(p.startX, p.startY, e.clientX, e.clientY)) {
    p.moved = true;
    cancelKeyPointer(p, true);
  }
});
function endKeyPointer(e, canceled) {
  const p = activeKeyPointers.get(e.pointerId);
  if (!p) return;
  activeKeyPointers.delete(e.pointerId);
  const tap = !canceled && !p.moved && K.isKeyTap(p.startX, p.startY, e.clientX, e.clientY);
  if (p.k.latch) {
    const chord = p.chordUsed;
    cancelKeyPointer(p, false);
    if (tap && !chord) {
      e.preventDefault();
      state.latched[p.k.latch] = !state.latched[p.k.latch];
      syncLatchButtons();
    }
    return;
  }
  if (p.fired) {
    cancelKeyPointer(p, true);
    return;
  }
  cancelKeyPointer(p, false);
  if (tap) {
    e.preventDefault();
    if (fireKeyPress(p)) {
      send({t: 'key', key: K.keyObject(p.k.key, p.mods, 'release', p.text)});
    }
  }
}
$('keys').addEventListener('pointerup', e => endKeyPointer(e, false));
$('keys').addEventListener('pointercancel', e => endKeyPointer(e, true));
window.addEventListener('pointerup', e => { if (activeKeyPointers.has(e.pointerId)) endKeyPointer(e, false); });
window.addEventListener('pointercancel', e => { if (activeKeyPointers.has(e.pointerId)) endKeyPointer(e, true); });
window.addEventListener('blur', () => {
  for (const p of activeKeyPointers.values()) cancelKeyPointer(p, true);
  activeKeyPointers.clear();
  state.heldMods = {ctrl: 0, alt: 0, shift: 0};
  syncLatchButtons();
});

// ---- diagnostics: open with ?dbg=1 and start the bridge with --debug-input ----
// Nothing is sent unless the bridge's `mode` message allows it (`debug: true`).
function dbgSend(o) { if (dbgOn) send({ms: Math.round(performance.now()), ...o, t: 'dbg'}); }
let dbgStarted = false;
function setDebug(on) {
  dbgOn = on;
  if (!on || dbgStarted || !term.textarea) return;
  dbgStarted = true;
  setInterval(() => dbgSend({ev: 'hb', vis: document.visibilityState}), 1000);
  const ta = term.textarea;
  for (const ev of ['keydown', 'keyup']) ta.addEventListener(ev, e => dbgSend({ev, key: e.key, code: e.code, kc: e.keyCode, comp: e.isComposing}), true);
  for (const ev of ['beforeinput', 'input']) ta.addEventListener(ev, e => dbgSend({ev, it: e.inputType, data: e.data, comp: e.isComposing, val: ta.value}), true);
  for (const ev of ['compositionstart', 'compositionupdate', 'compositionend']) ta.addEventListener(ev, e => dbgSend({ev, data: e.data}), true);
  addEventListener('error', e => dbgSend({ev: 'jserror', msg: String(e.message), line: e.lineno, col: e.colno}));
}

// ---- file transfer state (declared before connect() runs) ----
const xf = {dir: '', home: '', entries: [], hidden: LS.get('showHidden', false), queue: [], current: null, xhr: null, pick: null, view: null, dlPending: 0};
function handleUploadSocketClose() {
  const act = K.uploadOnSocketClose({hasXhr: !!xf.xhr, hasCurrent: !!xf.current, queueLen: xf.queue.length});
  if (act.dropCurrent) xf.current = null;
  if (act.dropQueue) xf.queue = [];
  if (act.notice) notice(act.notice);
}
function dropForeignUploads() {
  if (!xf.queue.length) return false;
  const keep = [], drop = [];
  for (const u of xf.queue) (u && stillView(u.view) ? keep : drop).push(u);
  if (!drop.length) return false;
  xf.queue = keep;
  notice('Upload stopped: you switched terminals');
  return true;
}

// Test hooks: what the terminal shows, for automated checks.
window.rweb = {
  term, state, soft,
  kind: termKind,
  screen() { if (termKind === 'wterm') return term.screenRows(); const b = term.buffer.active, out = []; for (let i = 0; i < term.rows; i++) out.push(b.getLine(b.viewportY + i).translateToString(true)); return out; },
};
setFontSize(state.fontSize);
renderStatus();
connect();
if (startupNote) notice(startupNote);

// ---- file transfer ----
// Only offered when the bridge was started with it on. A download is asked for over the socket; the
// answer is a one-time address the page opens as an ordinary download. An upload sends the file in
// one request to a one-time address; the bridge saves it in its upload folder and pastes the path.
// Each queued upload is {file, term, view}: `view` is the view shown when the files were chosen
// (`pick`, set when Upload is chosen from the menu), and the file goes to that view or nowhere (H6).

function fmtSize(n) {
  if (!Number.isFinite(n)) return '';
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
  if (n < 1073741824) return (n / 1048576).toFixed(n < 10485760 ? 1 : 0) + ' MB';
  return (n / 1073741824).toFixed(1) + ' GB';
}
function joinPath(dir, name) { return K.joinPath(dir, name); }
function parentOf(dir) { return K.parentOf(dir); }
function xfNote(text) { $('xf-note').textContent = text || ''; }

// The picker is for the terminal on screen when it was opened (`xf.view`): it lists and downloads
// through that terminal, and is closed if another is on screen by the time something in it is asked.
function xfAsk(msg) {
  if (!stillView(xf.view)) { if ($('xferdlg').open) $('xferdlg').close(); notice(VIEW_CHANGED); return false; }
  send({...msg, session: xf.view.session, block: xf.view.block}); return true;
}
function openFiles() {
  xf.view = holdView(); if (!xf.view) return;
  $('xf-hidden').checked = xf.hidden; $('xf-filter').value = ''; xfNote('');
  $('xferdlg').showModal();
  listDir('');
}
function listDir(path) { if (xfAsk({t: 'ls', path})) $('xf-list').setAttribute('aria-busy', 'true'); }

function renderDir(m) {
  xf.dir = m.path || xf.dir; xf.home = m.home || xf.home; xf.entries = m.entries || [];
  $('xf-path').textContent = K.shortDirPath(xf.dir, xf.home);
  $('xf-up').disabled = K.isRootPath(xf.dir);
  $('xf-list').setAttribute('aria-busy', 'false');
  xfNote(m.status === 'ok' ? (m.truncated ? 'A long folder: type in the filter to find the rest.' : '')
    : m.status === 'denied' ? 'That folder cannot be read.' : m.status === 'missing' ? 'That folder is not there.' : 'That is not a folder.');
  drawDir();
}
function drawDir() {
  const list = $('xf-list'); list.replaceChildren();
  const q = $('xf-filter').value.trim().toLowerCase();
  const rows = xf.entries.filter(e => (xf.hidden || !e.n.startsWith('.')) && (!q || e.n.toLowerCase().includes(q)))
    .sort((a, b) => (b.d - a.d) || a.n.localeCompare(b.n, undefined, {sensitivity: 'base'}));
  for (const e of rows) {
    const b = el('button', 'xf-row' + (e.d ? ' dir' : ''));
    b.setAttribute('role', 'listitem');
    const shownName = K.cleanAlertText(e.n, 200) || e.n;
    b.append(el('span', 'xf-ico', e.d ? '\u{1F4C1}' : '\u{1F4C4}'), el('span', 'xf-name', shownName));
    b.onclick = () => {
      const full = joinPath(xf.dir, e.n);
      if (e.d) { $('xf-filter').value = ''; listDir(full); }
      else if (xfAsk({t: 'dl', path: full})) { xf.dlPending++; xfNote(`Asking for ${shownName}…`); }
    };
    list.append(b);
  }
  if (!rows.length) list.append(el('div', 'dim xf-empty', q ? 'No names match.' : 'Nothing here.'));
}
$('xf-close').onclick = () => $('xferdlg').close();
$('xferdlg').addEventListener('click', e => { if (e.target === $('xferdlg')) $('xferdlg').close(); });
$('xf-up').onclick = () => listDir(parentOf(xf.dir));
$('xf-home').onclick = () => listDir('~');
$('xf-filter').oninput = drawDir;
// A path typed in the filter box (starting with /, ~, or a Windows drive letter) and Enter goes there.
$('xf-filter').onkeydown = e => {
  const v = $('xf-filter').value.trim();
  if (e.key === 'Enter' && K.isJumpPath(v)) { e.preventDefault(); $('xf-filter').value = ''; listDir(v); }
};
$('xf-hidden').onchange = e => { xf.hidden = e.target.checked; LS.set('showHidden', xf.hidden); drawDir(); };

function onXfer(m) {
  if (!m || typeof m.token !== 'string' || !/^[0-9a-f]{32}$/.test(m.token)) return;
  if (m.kind === 'download') {
    if (xf.dlPending <= 0) return;
    xf.dlPending--;
    const a = document.createElement('a');
    a.href = 'xfer/' + m.token; a.download = K.cleanAlertText(m.name, 200) || 'download'; a.hidden = true;
    document.body.append(a); a.click(); a.remove();
    notice(`Downloading ${K.cleanAlertText(m.name, 200) || 'file'} (${fmtSize(m.size)})`);
    if ($('xferdlg').open) { $('xferdlg').close(); }
  } else if (m.kind === 'upload' && xf.current) {
    // The token is good only for the view of the terminal it was asked for; the page has switched since.
    if (!stillView(xf.current.view)) { xf.current = null; return pumpUploads(true); }
    putFile(xf.current.file, m.token);
  }
}

$('upfile').onchange = e => {
  const view = xf.pick || holdView();
  xf.pick = null;
  const files = [...e.target.files];
  e.target.value = '';
  if (!files.length) return;
  if (!stillView(view)) { notice(VIEW_CHANGED); return; }
  for (const file of files) xf.queue.push({file, term: {session: view.session, block: view.block}, view});
  pumpUploads();
};
// `stopped`: an upload was already dropped for another terminal (say so even if none is queued).
function pumpUploads(stopped) {
  if (xf.current) return;
  if (xf.queue.length) {
    const keep = [], drop = [];
    for (const u of xf.queue) (u && stillView(u.view) ? keep : drop).push(u);
    if (drop.length) { xf.queue = keep; stopped = true; }
  }
  if (stopped) notice('Upload stopped: you switched terminals');
  if (!xf.queue.length || !canType()) return;
  xf.current = xf.queue.shift();
  send({t: 'ul', name: xf.current.file.name, size: xf.current.file.size, session: xf.current.term.session, block: xf.current.term.block});
}
// The bridge refused the upload waiting for its token. Refused for the rate, the file goes back to the
// front of the queue and is asked for again a second later (three times at most); otherwise it is
// dropped. Either way the queue moves on.
function ulRefused(msg, rate) {
  const f = xf.current; xf.current = null;
  if (!f) return;
  const tries = (ulRefused.tries.get(f) || 0) + 1;
  if (rate && tries <= 3) { ulRefused.tries.set(f, tries); xf.queue.unshift(f); setTimeout(pumpUploads, 1100); return; }
  ulRefused.tries.delete(f);
  notice(`Cannot upload ${f.file.name}: ${msg}`);
  pumpUploads();
}
ulRefused.tries = new WeakMap();
function putFile(file, token) {
  const req = new XMLHttpRequest();
  xf.xhr = req;
  req.open('PUT', 'xfer/' + token);
  req.upload.onprogress = ev => { if (ev.lengthComputable) notice(`Uploading ${file.name} ${Math.round(100 * ev.loaded / ev.total)}%`); };
  const done = msg => { if (xf.xhr === req) xf.xhr = null; notice(msg); xf.current = null; pumpUploads(); };
  req.onload = () => {
    const out = K.uploadPutOutcome(req.status);
    if (out === 'retry') {
      if (xf.xhr === req) xf.xhr = null;
      return ulRefused(req.status === 429 ? 'too many transfers' : 'upload failed', true);
    }
    if (out !== 'ok') return done(`Upload of ${file.name} failed (${req.status})`);
    let name = file.name, pasted = true; try { const r = JSON.parse(req.responseText); name = r.name || name; pasted = r.pasted !== false; } catch {}
    done(pasted ? `Uploaded ${name}: its path is at the prompt` : `Uploaded ${name} to the upload folder; its path was not typed (this page no longer writes to that terminal)`);
  };
  req.onerror = () => {
    if (xf.xhr === req) xf.xhr = null;
    ulRefused('upload failed', true);
  };
  req.onabort = () => { if (xf.xhr === req) xf.xhr = null; };
  req.send(file);
}
}
main().catch(e => { console.error(e); const el = document.getElementById('empty'); if (el) el.textContent = 'The page failed to start: ' + e.message; });


