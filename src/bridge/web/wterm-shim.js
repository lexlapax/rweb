'use strict';
// Makes wterm (DOM text rows, native selection, libghostty core) look like the small part of
// xterm.js's API that app.js uses, so the page can run on either terminal.
//
// Differences from xterm.js that matter here:
// - wterm answers terminal queries itself ("host responses") and hands the replies to onData as
//   if typed. Rex's own terminal already answered the program, so every reply is dropped.
// - Soft-keyboard text, composition and Backspace on touch screens are wterm's own business
//   (it keeps a placeholder in its input box so Backspace works). Only physical keys are taken
//   over by the page, to be sent to Rex as key events.
window.makeWtermTerminal = async function (host, {fontSize}) {
  const {WTerm, GhosttyCore} = window.RwebWterm;
  const core = await GhosttyCore.load({wasmPath: 'vendor/ghostty-vt.wasm'});
  // No auto-sizing: the grid is Rex's, and changes only when Rex says so.
  const handlers = {data: () => {}};
  let writing = 0;
  const wt = new WTerm(host, {core, cols: 80, rows: 24, autoResize: false, cursorBlink: true, scrollbackLines: 10000, onData: d => { if (writing === 0) handlers.data(d); }, onBinary: () => {}});
  await wt.init();
  // Drop wterm's replies to terminal queries (see above), draining them so they cannot pile up.
  // This is a security rule, not a nicety: a program's query ("report the title") answered by the
  // browser and typed into the shell would let program output type commands. If the hook this
  // relies on is missing (a different wterm), refuse to run: the page then uses xterm.js.
  if (!wt.bridge || typeof wt.bridge.getResponse !== 'function') {
    try { wt.destroy && wt.destroy(); } catch {}
    throw new Error('wterm: cannot silence terminal replies on this build');
  }
  const orig = wt.bridge.getResponse.bind(wt.bridge);
  wt.bridge.getResponse = () => { while (orig() !== null) {} return null; };
  host.classList.add('rweb-wterm');

  // Touch drags over a full-screen program (feedback 2; the rules are in keys.js `dragMode`). Over the
  // terminal's own history nothing is done here and the browser scrolls natively. A drag is decided
  // once it has moved 8 px, so a tap still focuses the terminal and opens the keyboard.
  const K = window.RwebKeys;
  let drag = null;
  host.addEventListener('touchstart', e => {
    drag = e.touches.length === 1 ? {y: e.touches[0].clientY, startY: e.touches[0].clientY, acc: 0, mode: null} : null;
  }, {passive: true});
  host.addEventListener('touchmove', e => {
    if (!drag || e.touches.length !== 1) { drag = null; return; }
    const t = e.touches[0], b = wt.bridge;
    if (drag.mode === null) {
      if (Math.abs(t.clientY - drag.startY) < 8 || !b) return;
      drag.mode = K.dragMode({altScreen: b.usingAltScreen(), mouseTracking: b.mouseTracking() !== 0, scrollable: host.scrollHeight - host.clientHeight > 1});
    }
    if (drag.mode === 'native') return;
    e.preventDefault();
    const m = cell(), rh = (m && m.rowHeight) || 17;
    const {rows, rest} = K.dragRows(drag.acc + t.clientY - drag.y, rh);
    drag.acc = rest; drag.y = t.clientY;
    if (!rows) return;
    if (drag.mode === 'wheel') {
      // wterm turns a wheel event into the report the program asked for (its own mouse encoding). It
      // hands each report to onData on its own; they are gathered here and sent as one message, so a
      // fast flick is one message per touch move, not one per row (the bridge caps messages a second).
      const send = handlers.data;
      let reports = '';
      handlers.data = d => { reports += d; };
      try {
        for (let i = 0; i < Math.min(Math.abs(rows), 100); i++)
          host.dispatchEvent(new WheelEvent('wheel', {deltaY: rows > 0 ? -rh : rh, deltaMode: 0, clientX: t.clientX, clientY: t.clientY, bubbles: true, cancelable: true}));
      } finally { handlers.data = send; }
      if (reports) send(reports);
    } else handlers.data(K.scrollKeys(rows, b.cursorKeysApp()));
  }, {passive: false});
  for (const type of ['touchend', 'touchcancel']) host.addEventListener(type, () => { drag = null; }, {passive: true});

  // The font size the grid is drawn at now. The page asks for a preferred size; when the grid would
  // be wider than the screen the size is reduced to fit. wterm measures cells and places its typing
  // overlay from on-screen coordinates, so shrinking with a CSS scale would put text in the wrong
  // place: the font itself is made smaller instead.
  let applied = fontSize;
  const setFont = px => { applied = px; host.style.setProperty('--term-font-size', px + 'px'); host.style.setProperty('--term-row-height', Math.round(px * 1.2) + 'px'); try { wt._measureCharSize && wt._measureCharSize(); } catch {} };
  setFont(fontSize);
  const cell = () => { try { return wt._measureCharSize(); } catch { return null; } };

  const theme = {base: null, cur: null};
  const term = {
    kind: 'wterm', wt,
    element: host,
    get textarea() { return wt.input && wt.input.textarea; },
    get cols() { return wt.cols; }, get rows() { return wt.rows; },
    write(data) { writing++; try { wt.write(data); } finally { writing--; } },
    reset() { writing++; try { wt.write('\x1bc'); } finally { writing--; } },
    resize(c, r) { wt.resize(c, r); },
    focus() { wt.focus(); },
    blur() { const t = term.textarea; if (t) t.blur(); },
    onData(cb) { handlers.data = cb; },
    onBinary() {},
    hasSelection() { try { return (window.getSelection().toString() || '').length > 0 && host.contains(window.getSelection().anchorNode); } catch { return false; } },
    // xterm.js lets the page see a key first and say "not yours" by returning false. Same here:
    // a capture listener on the terminal element runs before wterm's own handler on its input box.
    attachCustomKeyEventHandler(fn) {
      for (const type of ['keydown', 'keyup']) host.addEventListener(type, e => { if (fn(e) === false) { e.stopImmediatePropagation(); e.stopPropagation(); } }, true);
    },
    options: {
      set fontSize(px) { setFont(px); },
      get fontSize() { return applied; },
      // Rex sends colours as "RRGGBB" or "#RRGGBB" and a palette as "index=RRGGBB" for the entries it
      // changed. wterm wants 24-bit numbers and all 16 palette entries, so fill in what Rex left out.
      set theme(t) {
        const num = v => { const m = /^#?([0-9a-fA-F]{6})$/.exec(String(v || '')); return m ? parseInt(m[1], 16) : null; };
        if (!theme.base) {
          const css = name => num(getComputedStyle(host).getPropertyValue(name).trim());
          theme.base = {foreground: css('--term-fg') ?? 0xd4d4d4, background: css('--term-bg') ?? 0x1e1e1e, cursor: css('--term-cursor') ?? 0xaeafad,
            palette: Array.from({length: 16}, (_, i) => css('--term-color-' + i) ?? 0)};
          theme.cur = {...theme.base, palette: theme.base.palette.slice()};
        }
        const c = theme.cur;
        if (num(t.foreground) !== null) c.foreground = num(t.foreground);
        if (num(t.background) !== null) c.background = num(t.background);
        if (num(t.cursor) !== null) c.cursor = num(t.cursor);
        for (const entry of Array.isArray(t.palette) ? t.palette : []) {
          const m = /^(\d+)=([0-9a-fA-F]{6})$/.exec(String(entry || ''));
          if (m && Number(m[1]) < 16) c.palette[Number(m[1])] = parseInt(m[2], 16);
        }
        try { wt.setThemeColors({foreground: c.foreground, background: c.background, cursor: c.cursor, palette: c.palette.slice()}); }
        catch (e) { console.warn('theme', e); }
      },
    },
    parser: {registerCsiHandler() {}, registerDcsHandler() {}, registerOscHandler() {}},
    loadAddon() {},
    // The grid that fits `width` x `height` pixels, for "fit terminal to this window".
    proposeDimensions(width, height) {
      const m = cell(); if (!m || !m.charWidth || !m.rowHeight) return null;
      return {cols: Math.max(2, Math.floor(width / m.charWidth)), rows: Math.max(1, Math.floor(height / m.rowHeight))};
    },
    // Draw at `preferred` px, or smaller so that all columns fit in `stageWidth` pixels (never below
    // 5 px). Returns the size used.
    fitFont(preferred, stageWidth, stageHeight) {
      const m = cell();
      const ratio = m && m.charWidth && applied ? m.charWidth / applied : 0.6;   // glyph width per px of font
      let px = Math.min(preferred, stageWidth / (ratio * wt.cols), stageHeight ? Math.floor(stageHeight / wt.rows) / 1.2 : Infinity);   // whole-pixel rows, which setFont rounds up
      px = Math.max(5, Math.floor(px * 10) / 10);
      if (stageHeight) while (px > 5 && Math.round(px * 1.2) * wt.rows > stageHeight) px = Math.round((px - 0.1) * 10) / 10;
      if (Math.abs(px - applied) > 0.05) setFont(px);
      return px;
    },
    // Draw at exactly px (no shrinking); the page then resizes Rex's terminal to fit.
    setFontPx(px) { if (Math.abs(px - applied) > 0.05) setFont(px); return px; },
    // Width in pixels of the whole grid, for shrink-to-fit.
    screenWidth() { const m = cell(); return m && m.charWidth ? Math.ceil(m.charWidth * wt.cols) : host.scrollWidth; },
    // Text of the visible rows, for tests.
    screenRows() { return [...host.querySelectorAll('.term-row:not(.term-scrollback-row)')].map(r => r.textContent.replace(/ /g, ' ').replace(/\s+$/, '')); },
    selectionText() { try { return wt.getSelectionText(); } catch { return ''; } },
  };
  return term;
};
