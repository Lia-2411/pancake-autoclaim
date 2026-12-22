// ==UserScript==
// @name         Pancake Auto Claim - Nhận khách siêu tốc
// @namespace    colormate.pancake.autoclaim
// @version      5.1.0
// @description  Tự động mở hội thoại mới (chưa phân công) và bấm "nhận khách hàng" nhanh nhất có thể, xử lý hàng đợi nhiều data cùng lúc, chia data đều giữa các máy trong team.
// @match        https://pancake.vn/*
// @match        https://*.pancake.vn/*
// @match        https://pages.fm/*
// @match        https://*.pages.fm/*
// @run-at       document-start
// @grant        none
// ==/UserScript==

(function () {
  // ĂNG-TEN REALTIME + GHI REQUEST + CHỐNG NGỦ NỀN: chạy trong trang (MAIN world)
  try {
    if (window.__pkSniff) return; window.__pkSniff = true;
    const evt = (n, d) => { try { window.dispatchEvent(new CustomEvent(n, { detail: d })); } catch (e) {} };

    /* ───── CHỐNG NGỦ NỀN (v4) ─────
       Khi tab bị chuyển / cửa sổ bị che / thu nhỏ, Chrome báo document.hidden = true:
       Pancake và trình duyệt đều "ngủ" (không vẽ lại, hẹn giờ bị kéo chậm 1 giây → 1 phút).
       Ở đây ta báo cho trang biết "tab luôn đang hiển thị" và thay requestAnimationFrame bằng đồng hồ riêng. */
    try {
      const d = document;
      const hd = Object.getOwnPropertyDescriptor(Document.prototype, 'hidden');
      const realHidden = () => { try { return hd && hd.get ? !!hd.get.call(d) : false; } catch (e) { return false; } };
      const fake = (k, v) => { try { Object.defineProperty(d, k, { configurable: true, get: () => v }); } catch (e) {} };
      fake('hidden', false); fake('webkitHidden', false);
      fake('visibilityState', 'visible'); fake('webkitVisibilityState', 'visible');
      try { d.hasFocus = () => true; } catch (e) {}
      const onVis = (e) => { try { e.stopImmediatePropagation(); } catch (x) {} evt('pk-vis', realHidden() ? 'hidden' : 'visible'); };
      window.addEventListener('visibilitychange', onVis, true);
      window.addEventListener('webkitvisibilitychange', onVis, true);
      d.addEventListener('visibilitychange', onVis, true);

      // requestAnimationFrame: tab thật sự ẩn thì chạy bằng đồng hồ Worker (không bị Chrome kéo chậm)
      const nraf = window.requestAnimationFrame && window.requestAnimationFrame.bind(window);
      const ncaf = window.cancelAnimationFrame && window.cancelAnimationFrame.bind(window);
      if (nraf && ncaf) {
        let fid = 0, wk = null, wkBad = false; const q = new Map();
        const flush = () => {
          if (!q.size) return;
          const now = performance.now(), cbs = [...q.entries()]; q.clear();
          cbs.forEach(([id, cb]) => { try { cb(now); } catch (e) { setTimeout(() => { throw e; }, 0); } });
        };
        const ensureWorker = () => {
          if (wk || wkBad) return;
          try {
            wk = new Worker(URL.createObjectURL(new Blob(['setInterval(function(){postMessage(1)},16)'], { type: 'text/javascript' })));
            wk.onmessage = flush;
          } catch (e) { wkBad = true; }
        };
        window.requestAnimationFrame = function (cb) {
          if (!realHidden()) return nraf(cb);
          const id = 0x40000000 + (++fid);
          q.set(id, cb);
          ensureWorker();
          if (wkBad) setTimeout(flush, 16);
          return id;
        };
        window.cancelAnimationFrame = function (id) { if (q.has(id)) q.delete(id); else ncaf(id); };
      }
      evt('pk-vis', realHidden() ? 'hidden' : 'visible');
    } catch (e) {}

    /* ───── ĂNG-TEN REALTIME + GHI REQUEST ───── */
    let rec = false, recv = 0;
    window.addEventListener('pk-rec', (e) => { rec = e.detail === 'on'; recv = 0; });
    const redact = (s) => String(s || '')
      .replace(/(bearer\s+)[A-Za-z0-9._\-]+/gi, '$1***')
      .replace(/("?(?:access_?token|token|authorization|password|secret|cookie|jwt|api_?key|session)"?\s*[:=]\s*"?)[^"&,\s}]+/gi, '$1***');
    const cap = (o) => { try { o.t = Date.now(); o.url = redact(o.url).slice(0, 300); o.body = redact(o.body).slice(0, /-res$/.test(o.k) ? 500 : 1500); evt('pk-net', JSON.stringify(o)); } catch (e) {} };
    // v4.3: chỉ ghi TÊN header (không ghi giá trị) để biết Pancake xác thực bằng cookie hay Authorization
    const hnames = (h) => { try {
      if (!h) return [];
      if (typeof Headers !== 'undefined' && h instanceof Headers) return [...h.keys()];
      if (Array.isArray(h)) return h.map(x => String(x[0]).toLowerCase());
      return Object.keys(h).map(x => x.toLowerCase());
    } catch (e) { return []; } };
    const NW = window.WebSocket;
    if (NW && !NW.__pk) {
      const W = function (url, proto) {
        const ws = proto !== undefined ? new NW(url, proto) : new NW(url);
        try {
          ws.addEventListener('message', (ev) => {
            evt('pk-incoming', 'ws');
            if (rec && recv < 80 && typeof ev.data === 'string' && ev.data.length >= 80) { recv++; cap({ k: 'ws-recv', m: 'RECV', url: '', body: ev.data }); }   // v4.3: bỏ qua khung ngắn (nhịp tim), giữ nhiều khung hơn
          });
          ws.addEventListener('open', () => evt('pk-ws', 'open'));
          ws.addEventListener('close', () => evt('pk-ws', 'close'));
          const os = ws.send;
          ws.send = function (d) { try { if (rec && typeof d === 'string') cap({ k: 'ws-send', m: 'SEND', url: String(url), body: d }); } catch (e) {} return os.apply(ws, arguments); };
        } catch (e) {}
        return ws;
      };
      W.prototype = NW.prototype;
      ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED'].forEach(k => { W[k] = NW[k]; });
      W.__pk = true; window.WebSocket = W;
    }
    const nf = window.fetch;
    if (nf) window.fetch = function (i, init) {
      let info = null;
      try { if (rec) { const m = String((init && init.method) || (i && i.method) || 'GET').toUpperCase(); if (m !== 'GET') { info = { k: 'fetch', m, url: typeof i === 'string' ? i : (i && i.url) || '', body: init && typeof init.body === 'string' ? init.body : '', hdr: hnames((init && init.headers) || (i && i.headers)) }; cap(info); } } } catch (e) {}
      const p = nf.apply(this, arguments);
      // v4.3: ghi thêm KẾT QUẢ trả về (mã trạng thái + đoạn đầu nội dung) để biết nhận thành công / bị thua trông như thế nào
      if (info) { try { p.then((res) => { try { res.clone().text().then((tx) => cap({ k: 'fetch-res', m: info.m, url: info.url, status: res.status, body: tx })).catch(() => {}); } catch (e) {} }).catch(() => {}); } catch (e) {} }
      return p;
    };
    const xo = XMLHttpRequest.prototype.open, xs = XMLHttpRequest.prototype.send, xh = XMLHttpRequest.prototype.setRequestHeader;
    XMLHttpRequest.prototype.open = function (m, u) { this.__pk = [String(m || ''), String(u || '')]; this.__pkh = []; return xo.apply(this, arguments); };
    XMLHttpRequest.prototype.setRequestHeader = function (k) { try { if (this.__pkh) this.__pkh.push(String(k).toLowerCase()); } catch (e) {} return xh.apply(this, arguments); };
    XMLHttpRequest.prototype.send = function (b) {
      try {
        if (rec && this.__pk && this.__pk[0].toUpperCase() !== 'GET') {
          const x = this, m = x.__pk[0], u = x.__pk[1];
          cap({ k: 'xhr', m, url: u, body: typeof b === 'string' ? b : '', hdr: x.__pkh || [] });
          x.addEventListener('loadend', () => { try { cap({ k: 'xhr-res', m, url: u, status: x.status, body: (x.responseType === '' || x.responseType === 'text') ? String(x.responseText || '') : '[' + x.responseType + ']' }); } catch (e) {} });
        }
      } catch (e) {}
      return xs.apply(this, arguments);
    };
  } catch (e) {}
})();

(() => {
  'use strict';
  if (window.__pkAutoClaim) return;
  window.__pkAutoClaim = true;
  window.__pkLocked = true;

  /* ───────────── CONFIG ───────────── */
  const KEY = 'pk_autoclaim_cfg_v1';
  const DEF = {
    listItem: '',      // selector 1 hội thoại trong danh sách bên trái
    claimBtn: '',      // selector nút "nhận khách hàng" (vòng đỏ)
    claimSig: '',
    claimIcon: '',     // hình dạng icon nút nhận khi CHƯA nhận (nhận diện không phụ thuộc vị trí DOM)
    claimTag: '',      // "chữ ký" icon nút khi CHƯA nhận (chống bấm nhầm = bỏ nhận)
    guard: true,       // chỉ bấm khi nút đang ở trạng thái chưa nhận
    sound: true,
    volume: 80,
    cooldownMs: 30000, // không xử lý lại cùng 1 hội thoại trong khoảng này
    verifyMs: 280,
    openWaitMs: 420,
    pane: '',          // vùng danh sách hội thoại (hiệu chỉnh bằng bước ②)
    startOff: 0,       // vị trí hàng đầu tiên so với đỉnh vùng danh sách
    geo: null,         // dự phòng toạ độ vùng danh sách
    strat: 2,          // cách mở hội thoại đã hoạt động
    turbo: true,       // bấm nhận xong chuyển ngay sang data kế tiếp, xác nhận ngầm
    turboMs: 15,
    autoTop: true,     // tự cuộn danh sách lên đầu để thấy data mới
    burstMs: 4000,
    scanLimit: 30,
    keepAwake: true,   // giữ máy/màn hình luôn thức khi đang chạy
    maxMs: 700,
    blockWords: '', allowWords: '', maxHour: 0, maxDay: 0, inboxOnly: true, healMaxTries: 3, tgOff: true,
    desktopNotify: false, notifyOk: true, notifyErr: true, notifyLost: false,
    tgToken: '', tgChat: '', webhook: '',
    schedOn: false, schedStart: '08:00', schedEnd: '22:00',
    healOn: true, healMinutes: 5, updateUrl: '',
    wsLostSec: 10, paneLostSec: 12, autoReloadMin: 30,   // v4: phục hồi nhanh + F5 định kỳ lúc rảnh
    reportOn: true, reportTime: '22:00',                 // v4: báo cáo cuối ngày (cần Telegram/webhook để tự gửi)
    perfV: 0,
    teamOn: false, teamN: 2, teamMe: 1, fx: false, teamWaitMs: 80, teamAuto: true, armOn: true, armLeadMs: 0,
    uiS: 1, uiW: 0, uiX: null, uiY: null, theme: 'light', skin52: 1,
    enabled: false,
  };
  let cfg = { ...DEF };
  try { cfg = { ...DEF, ...JSON.parse(localStorage.getItem(KEY) || '{}') }; } catch (e) {}
  try { cfg.enabled = sessionStorage.getItem('pk_en') === '1'; } catch (e) {}   // bật/tắt riêng từng tab (mỗi page 1 tab)
  const save = () => {
    const { enabled, ...rest } = cfg;
    localStorage.setItem(KEY, JSON.stringify(rest));
    try { sessionStorage.setItem('pk_en', enabled ? '1' : '0'); } catch (e) {}
  };
  if ((cfg.perfV || 0) < 4) { Object.assign(cfg, { perfV: 4, turboMs: 15, burstMs: 2500, healMinutes: 5, wsLostSec: 10, paneLostSec: 12, autoReloadMin: cfg.autoReloadMin == null ? 30 : cfg.autoReloadMin, keepAwake: true }); try { save(); } catch (e) {} }
  if ((cfg.perfV || 0) < 5) { cfg.perfV = 5; cfg.turboMs = 12; if (+cfg.teamWaitMs === 1500) cfg.teamWaitMs = 300; try { save(); } catch (e) {} }   // v5: nhận thay sau 0,3s thay vì 1,5s; bỏ chờ 60ms sau mỗi lần bấm
  if (cfg.sigV !== 2) { cfg.sigV = 2; cfg.claimSig = ''; cfg.enabled = false; save(); window.__pkNeedRecal = true; }

  /* ───────────── HELPERS ───────────── */
  // Lên lịch "ngay lập tức" bằng MessageChannel: nhanh hơn setTimeout(0) (không bị kẹp 4ms) và không bị kéo chậm khi tab ở nền
  const _mc = new MessageChannel(), _mq = [];
  _mc.port1.onmessage = () => { const f = _mq.shift(); if (f) try { f(); } catch (e) {} };
  const yieldNow = (f) => { _mq.push(f); _mc.port2.postMessage(0); };

  const q = (s) => { try { return s ? document.querySelector(s) : null; } catch (e) { return null; } };
  let btnEl = null, lastIcon = 0;
  const iconOf = (el) => { if (!el) return ''; const p = (el.matches && el.matches('path')) ? el : el.querySelector('path'); return p ? (p.getAttribute('d') || '') : ''; };
  function getBtn() {
    if (btnEl && btnEl.isConnected) { try { if (btnEl.matches(cfg.claimBtn)) return btnEl; } catch (e) {} }
    const b = q(cfg.claimBtn);
    if (b) { btnEl = b; return b; }
    // dự phòng: tìm theo hình icon (khi cấu trúc DOM đổi làm selector hỏng)
    if (cfg.claimIcon && performance.now() - lastIcon > 60) {
      lastIcon = performance.now();
      const pi = paneInfo(); const minLeft = pi ? pi.pr.right : 0;
      for (const svg of document.querySelectorAll('svg')) {
        const pa = svg.querySelector('path');
        if (!pa || pa.getAttribute('d') !== cfg.claimIcon) continue;
        const r = svg.getBoundingClientRect();
        if (r.width < 4 || r.left < minLeft) continue;
        btnEl = (cfg.claimTag && cfg.claimTag !== 'svg' && svg.closest(cfg.claimTag)) || svg.closest('button,[role="button"],a') || svg;
        return btnEl;
      }
    }
    return null;
  }
  const qa = (s) => { try { return s ? [...document.querySelectorAll(s)] : []; } catch (e) { return []; } };
  const visible = (el) => {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    const st = getComputedStyle(el);
    return st.visibility !== 'hidden' && st.display !== 'none';
  };

  // Gửi chuỗi sự kiện chuột đầy đủ (1 lần duy nhất, không gọi thêm el.click() để tránh bấm đúp)
  function fire(el) {
    const r = el.getBoundingClientRect();
    const o = { bubbles: true, cancelable: true, composed: true, view: window,
      clientX: r.left + r.width / 2, clientY: r.top + r.height / 2, button: 0 };
    const po = { ...o, pointerType: 'mouse', isPrimary: true };
    el.dispatchEvent(new PointerEvent('pointerdown', po));
    el.dispatchEvent(new MouseEvent('mousedown', o));
    el.dispatchEvent(new PointerEvent('pointerup', po));
    el.dispatchEvent(new MouseEvent('mouseup', o));
    el.dispatchEvent(new MouseEvent('click', o));
  }

  // "Chữ ký" trạng thái của nút (icon + title + class)
  function sig(el) {
    if (!el) return '';
    const clsRaw = typeof el.className === 'string' ? el.className : (el.className && el.className.baseVal) || '';
    const cls = clsRaw.split(/\s+/).filter(c => c && !/\d/.test(c) && !/^(ng-|active|selected|hover|focus|open|is-|has-|disabled)/.test(c)).sort().join('.');
    const use = el.querySelector && el.querySelector('use');
    const parts = [
      el.getAttribute('title') || el.getAttribute('aria-label') || '',
      cls,
      (el.querySelector && el.querySelector('path') || {}).getAttribute ? el.querySelector('path').getAttribute('d') : '',
      use ? (use.getAttribute('href') || use.getAttribute('xlink:href') || '') : '',
      (el.querySelector && el.querySelector('img')) ? el.querySelector('img').getAttribute('src') : '',
    ];
    return parts.join('|').replace(/\s+/g, ' ').slice(0, 500);
  }
  const matchSig = (b) => !cfg.guard || sig(b) === cfg.claimSig ||
    (!!cfg.claimIcon && iconOf(b) === cfg.claimIcon && !b.querySelector('img,canvas'));

  // Chờ điều kiện bằng MutationObserver (phản ứng ngay khi DOM đổi) + poll dự phòng
  function waitFor(fn, timeout) {
    return new Promise((res) => {
      let done = false, timer = null;
      const finish = (v) => { if (done) return; done = true; mo.disconnect(); clearTimeout(timer); res(v); };
      const mo = new MutationObserver(() => { const v = fn(); if (v) finish(v); });
      mo.observe(document.documentElement, { subtree: true, childList: true, attributes: true, attributeFilter: ['class', 'style', 'src', 'hidden', 'title', 'd', 'href'] });
      const t0 = performance.now();
      const tick = () => {
        if (done) return;
        const v = fn();
        if (v) return finish(v);
        if (performance.now() - t0 > timeout) return finish(null);
        if (performance.now() - t0 < 150) yieldNow(tick); else timer = setTimeout(tick, 5);
      };
      tick();
    });
  }

  /* ───────────── SELECTOR GENERATOR (hiệu chỉnh) ───────────── */
  const esc = (s) => (window.CSS && CSS.escape) ? CSS.escape(s) : s;
  function cleanClasses(el) {
    return [...el.classList].filter(c => !/\d/.test(c) && !/^(active|selected|hover|focus|open|ng-|is-|has-)/.test(c)).slice(0, 2);
  }
  function softPath(el) {
    const parts = [];
    while (el && el.nodeType === 1 && el !== document.body) {
      let s = el.tagName.toLowerCase();
      if (el.id && !/\d{3,}/.test(el.id)) { parts.unshift(s + '#' + esc(el.id)); break; }
      const cls = cleanClasses(el);
      if (cls.length) s += '.' + cls.map(esc).join('.');
      else {
        const sib = [...el.parentElement.children].filter(x => x.tagName === el.tagName);
        if (sib.length > 1) s += ':nth-of-type(' + (sib.indexOf(el) + 1) + ')';
      }
      parts.unshift(s);
      el = el.parentElement;
    }
    return parts.join(' > ');
  }
  function strictPath(el) {
    const p = [];
    while (el && el !== document.documentElement) {
      const i = [...el.parentElement.children].indexOf(el) + 1;
      p.unshift(el.tagName.toLowerCase() + ':nth-child(' + i + ')');
      el = el.parentElement;
    }
    return p.join(' > ');
  }
  function uniqueSelector(el) {
    let s = softPath(el);
    const m = qa(s);
    if (m.length === 1 && m[0] === el) return s;
    return strictPath(el);
  }
  function listSelectorFrom(target) {
    let best = null, bestN = 0, el = target;
    while (el && el !== document.body) {
      const par = el.parentElement; if (!par) break;
      const sibs = [...par.children].filter(x => x.tagName === el.tagName && x.className === el.className);
      if (sibs.length > bestN) { bestN = sibs.length; best = el; }
      el = par;
    }
    if (!best || bestN < 2) return null;
    const cls = cleanClasses(best);
    const sel = uniqueSelector(best.parentElement) + ' > ' + best.tagName.toLowerCase() + (cls.length ? '.' + cls.map(esc).join('.') : '');
    return { sel, n: qa(sel).length };
  }

  /* ───────────── UI (Shadow DOM) · "hộp màu sắt tây" ───────────── */
  const host = document.createElement('div');
  host.id = 'pk-autoclaim-host';
  const root = host.attachShadow({ mode: 'open' });
  const F = (k, label, type, ph) => type === 'bool'
    ? `<label><input type="checkbox" data-k="${k}" data-t="bool"> ${label}</label>`
    : `<div class="fl">${label}</div><input type="${type === 'num' ? 'number' : type === 'time' ? 'time' : 'text'}" data-k="${k}" data-t="${type === 'num' ? 'num' : 'str'}" placeholder="${ph || ''}">`;
  const SECTIONS = `
  <details open><summary>Chỉ nhận tin nhắn mới</summary><div class="card">
    ${F('inboxOnly', 'Chỉ nhận phong bì cam và tin nhắn chưa đọc. Tắt ô này sẽ nhận cả bình luận — đừng tắt khi đang đo marketing.', 'bool')}
    <div class="fl">Luật trên Pancake: một bong bóng hoặc phong bì cam là data tin nhắn. Hai bong bóng lồng nhau là bình luận. Phong bì xám là tin đã đọc, bỏ qua.</div>
  </div></details>
  <details><summary>Giờ ca và tự cứu</summary><div class="card">
    ${F('schedOn', 'Tự dừng ngoài giờ ca, để khỏi bấm nhầm', 'bool')}
    ${F('schedStart', 'Giờ bắt đầu ca', 'time')}
    ${F('schedEnd', 'Giờ nghỉ ca', 'time')}
    <div class="fl">Ví dụ 08:30–17:30. Ngoài khung này tool tự tắt. Bật/tắt riêng với mục tự cứu.</div>
    ${F('healOn', 'Tự cứu khi Pancake treo, rớt mạng hoặc không phản hồi', 'bool')}
    ${F('healMaxTries', 'Số lần tự cứu tối đa, hết thì dừng hẳn', 'num')}
    ${F('healMinutes', 'Thử lại nếu mất tín hiệu sau (phút)', 'num')}
    ${F('wsLostSec', 'Thử lại nếu mất kết nối quá (giây)', 'num')}
    ${F('paneLostSec', 'Thử lại nếu mất danh sách quá (giây)', 'num')}
    ${F('autoReloadMin', 'Tải lại định kỳ lúc rảnh (phút, 0 = tắt)', 'num')}
  </div></details>
  <details><summary>Từ khoá và giới hạn</summary><div class="card">
    ${F('blockWords', 'Từ khoá chặn, cách nhau dấu phẩy', 'text', 'spam, test')}
    ${F('allowWords', 'Từ cho phép (trống = nhận hết tin nhắn mới)', 'text', '')}
    ${F('maxHour', 'Giới hạn mỗi giờ, chỉ tính khi nhận được (0 = không giới hạn)', 'num')}
    ${F('maxDay', 'Giới hạn mỗi ngày, chỉ tính khi nhận được (0 = không giới hạn)', 'num')}
  </div></details>
  <details><summary>Chia máy 1 đến 5</summary><div class="card">
    <div>Mỗi máy trong team điền CÙNG "Tổng số máy" và MỖI MÁY MỘT "Máy số" khác nhau (1, 2, 3…). Mỗi data có 1 máy chủ phần bấm nhận ngay; các máy còn lại chỉ nhận thay nếu data vẫn chưa có chủ sau thời gian chờ.</div>
    ${F('teamOn', 'Bật chia data giữa các máy', 'bool')}
    ${F('teamN', 'Tổng số máy trong team', 'num')}
    ${F('teamMe', 'Máy này là máy số (từ 1 đến tổng số máy)', 'num')}
    ${F('teamWaitMs', 'Thời gian chờ TỐI THIỂU (ms) rồi mới nhận thay máy khác (nhân với thứ hạng)', 'num', '300')}
    ${F('teamAuto', 'Tự điều chỉnh thời gian chờ theo tốc độ mở hội thoại thực tế của Pancake (khuyên bật)', 'bool')}
    ${F('armOn', 'Chuẩn bị sẵn: mở trước hội thoại của máy khác để nhận thay NGAY khi hết giờ chờ', 'bool')}
    <div id="tmInfo" class="fl"></div>
    <button id="tmTest" class="wide">Xem cách chia (đối chiếu giữa các máy)</button>
  </div></details>
  <details><summary>Báo cáo Google Sheet</summary><div class="card">
    <div id="stTxt"></div>
    <div id="stList"></div>
    <div class="row"><button id="rpt">Xem báo cáo cuối ngày</button><button id="rptSend">Gửi Google Sheet</button></div>
    <textarea id="rptBox" rows="5" placeholder="Báo cáo hiện ở đây (đã tự copy)"></textarea>
    ${F('reportOn', 'Tự gửi báo cáo cuối ngày vào Google Sheet', 'bool')}
    ${F('reportTime', 'Gửi lúc', 'time')}
    <div class="row"><button id="csv">Xuất CSV</button><button id="clrH" class="danger">Xoá lịch sử</button></div>
  </div></details>
  <details><summary>Xuất / nhập cấu hình</summary><div class="card">
    <textarea id="cfgBox" rows="4" placeholder="Dán cấu hình vào đây để nhập"></textarea>
    <div class="row"><button id="cExp">Xuất (copy)</button><button id="cImp">Nhập</button></div>
    ${F('updateUrl', 'Link version.json để kiểm tra bản mới', 'text', 'https://raw.githubusercontent.com/.../version.json')}
    <button id="upChk" class="wide">Kiểm tra bản mới</button>
  </div></details>
  <details><summary>Bản mới và ghi request</summary><div class="card">
    <div>Bấm Ghi (60 giây), chờ có data mới về rồi TỰ bấm nút nhận ở data đó. Sau đó bấm Sao chép và gửi cho người hỗ trợ. Token đã được che, nhưng nội dung có thể có tên / SĐT khách: hãy đọc lại và xoá phần nhạy cảm trước khi gửi.</div>
    <div class="row"><button id="recOn">Ghi 60s</button><button id="recCp">Sao chép</button></div>
    <div id="smpTxt" class="fl"></div>
    <button id="smpCp" class="wide">Sao chép mẫu nhận khách (tool tự ghi)</button>
  </div></details>
  <details><summary>Thông báo</summary><div class="card">
    ${F('desktopNotify', 'Thông báo trên màn hình máy', 'bool')}
    ${F('notifyOk', 'Báo khi nhận được data', 'bool')}
    ${F('notifyErr', 'Báo khi có sự cố (mất mạng, đăng xuất, treo…)', 'bool')}
    ${F('notifyLost', 'Báo cả khi bị saler khác nhận trước', 'bool')}
    ${F('tgOff', 'Tắt hẳn Telegram (khuyên bật — chỉ gửi Google Sheet)', 'bool')}
    ${F('webhook', 'Link Google Sheet (Apps Script web app)', 'text', 'https://script.google.com/macros/s/.../exec')}
    ${F('tgToken', 'Telegram bot token — để trống nếu đã tắt', 'text', '')}
    ${F('tgChat', 'Telegram chat id — để trống nếu đã tắt', 'text', '')}
    <button id="nTest" class="wide">Gửi thông báo thử</button>
  </div></details>`;
  root.innerHTML = `
  <style>
    *{box-sizing:border-box;margin:0;padding:0;font-family:var(--sans);font-weight:400}
    .p{--serif:PKSerif,system-ui,sans-serif;
       --sans:PKSans,Inter,"SF Pro Display","Segoe UI",system-ui,-apple-system,Arial,sans-serif;
       --ink:#f4f4f5;--mute:rgba(244,244,245,.55);--line:rgba(255,255,255,.11);--soft:rgba(255,255,255,.06);--field:rgba(255,255,255,.08);--logbg:#07080C;
       --accent:#9B8CFF;--ok:#5CE1E6;--no:#ff9c9c;--mint:#B8FF9C;--gold:#7CE8FF;
       position:fixed;right:18px;bottom:18px;width:380px;z-index:2147483647;overflow:hidden;
       font-size:calc(14px*var(--s,1));line-height:1.5;letter-spacing:.005em;text-align:left;text-transform:none;color:var(--ink);user-select:none;
       background:rgba(10,11,16,.82);
       -webkit-backdrop-filter:blur(24px) saturate(165%);backdrop-filter:blur(24px) saturate(165%);
       border:1px solid rgba(255,255,255,.11);border-radius:22px;
       box-shadow:0 30px 80px rgba(0,0,0,.55),inset 0 1px 0 rgba(255,255,255,.08)}
    .p.fx{background:linear-gradient(155deg,rgba(58,54,62,.58),rgba(16,15,20,.74));-webkit-backdrop-filter:blur(26px) saturate(1.6);backdrop-filter:blur(26px) saturate(1.6)}
    .p.light{--ink:#16151b;--mute:#57535f;--line:rgba(22,21,27,.1);--soft:#f6f4ef;--field:#fff;--logbg:#07080c;
       --gold:#0c6e78;--ok:#0d7a45;--no:#b42342;
       background:#fff;border-color:rgba(255,255,255,.8);
       box-shadow:0 24px 60px rgba(40,30,20,.16)}
    .p.fx.light{background:linear-gradient(155deg,rgba(255,255,255,.78),rgba(240,237,230,.62))}
    .p::before{content:"";position:absolute;inset:0;pointer-events:none;border-radius:inherit;background:radial-gradient(120% 60% at 20% -10%,rgba(255,255,255,.16),transparent 55%)}

    /* tiêu đề = thanh kéo, cùng kiểu bàn thử */
    .h{position:relative;cursor:move;display:flex;align-items:center;gap:8px;text-align:left;padding:12px;border-bottom:1px solid var(--line)}
    .brand{min-width:0;display:flex;flex-direction:column;gap:2px}
    .t{display:block;font-family:var(--sans);font-weight:750;font-size:15px;line-height:1.1;letter-spacing:-.03em;text-transform:none;padding:0;white-space:nowrap}
    .sub{display:inline-block;width:fit-content;max-width:100%;margin-top:4px;font-size:10px;font-weight:800;letter-spacing:.06em;text-transform:none;color:#090a0f;background:linear-gradient(115deg,#9b8cff,#5ce1e6 60%,#b8ff9c);border-radius:999px;padding:2px 7px;white-space:nowrap}
    .dot{width:8px;height:8px;margin:0;border-radius:50%;background:#8e8a97;box-shadow:0 0 0 4px rgba(0,0,0,.04);flex:none}
    .dot.on{background:#b8ff9c;box-shadow:0 0 0 4px rgba(184,255,156,.25)}
    .p.fx .dot.on{animation:glow 1.8s ease-in-out infinite}
    @keyframes glow{50%{box-shadow:0 0 .25em 0 var(--gold);opacity:.55}}
    .hb{margin-left:auto;position:static;transform:none;display:flex;gap:6px;align-items:center;flex-wrap:wrap;justify-content:flex-end}
    button.ib{width:32px;height:32px;padding:0;margin:0;border:1px solid var(--line);border-radius:999px;background:transparent;color:var(--ink);font-size:12px;font-weight:700;letter-spacing:0;text-transform:none;display:flex;align-items:center;justify-content:center}
    button.ib:hover{background:var(--soft);color:var(--ink);border-color:#7ce8ff}
    button#theme{width:54px;min-height:26px;height:26px;border:0;border-radius:999px;padding:0;background:linear-gradient(180deg,#3e97ec,#86c8ff);position:relative}
    button#theme::before{content:"";position:absolute;left:3px;top:3px;width:20px;height:20px;border:0;border-radius:50%;background:radial-gradient(circle at 35% 30%,#ffe27a,#ffc21f 60%,#f2a900)}
    .p:not(.light) button#theme{background:linear-gradient(180deg,#151840,#2c3170)}
    .p:not(.light) button#theme::before{left:31px;background:radial-gradient(circle at 35% 30%,#f4f3fa,#b9b5cf)}
    button#giftBtn{width:auto;min-height:32px;height:32px;padding:0 10px;border-radius:999px;letter-spacing:0;text-transform:none;font-size:12px}

    .b{display:flex;flex-direction:column;gap:1.05em;padding:1.25em;max-height:calc(100vh - 120px);overflow:auto;scrollbar-width:thin;scrollbar-color:rgba(160,160,160,.4) transparent}
    .b>*{flex:none}
    .hide .b{display:none}
    .rz{position:absolute;left:0;top:0;bottom:0;width:.7em;cursor:ew-resize;z-index:3}
    .rz:hover{background:linear-gradient(90deg,var(--gold),transparent);opacity:.45}

    button{border:1px solid var(--line);border-radius:14px;padding:8px 6px;cursor:pointer;font-weight:750;font-size:12px;letter-spacing:0;text-transform:none;color:var(--ink);background:rgba(255,255,255,.04);margin:0;min-height:44px;transition:background .18s,border-color .18s,transform .12s}
    button:hover{border-color:#7ce8ff;background:rgba(255,255,255,.07);transform:translateY(-1px)}
    button:active{transform:scale(.985)}
    button:focus-visible,summary:focus-visible,input:focus-visible,textarea:focus-visible{outline:1px solid var(--gold);outline-offset:2px}
    button.danger{border-color:rgba(255,130,130,.5);color:var(--no)}
    button.danger:hover{background:rgba(255,100,100,.2);border-color:var(--no)}
    button.ib{min-height:32px;width:32px;padding:0;letter-spacing:0;text-transform:none}
    #tg{font-size:13px;letter-spacing:.04em;padding:0 12px;height:52px;min-height:52px;border:none;border-radius:16px;color:#090A0F;font-weight:800;
       background:linear-gradient(115deg,#9B8CFF 0%,#5CE1E6 55%,#B8FF9C 100%);
       box-shadow:0 12px 32px rgba(155,140,255,.28)}
    #tg:hover{filter:brightness(1.08);transform:translateY(-1px)}
    #tg.on{color:#B8FF9C;background:transparent;border:1px solid rgba(184,255,156,.7);box-shadow:inset 0 0 0 1px rgba(184,255,156,.35)}
    .row{display:flex;gap:.55em}.row button{flex:1}
    .grid{display:grid;grid-template-columns:1fr 1fr;column-gap:.55em;row-gap:.25em}
    .grid button{min-height:44px;display:flex;align-items:center;justify-content:center;text-align:center;white-space:normal;letter-spacing:0;font-size:12px;line-height:1.2;padding:8px 6px;border-radius:14px}

    .tray{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;text-align:center;padding:0;border:0;background:transparent}
    .tray>div{border:1px solid var(--line);border-radius:16px;background:rgba(255,255,255,.03);padding:10px 8px 8px}
    .tray>div+div{border-left:1px solid var(--line)}
    .pan{margin:0 auto .15em;display:flex;align-items:center;justify-content:center;height:auto}
    .pan b{font-family:var(--sans);font-weight:750;font-size:26px;line-height:1;letter-spacing:-.04em;color:var(--ink);font-variant-numeric:lining-nums tabular-nums}
    .pan.g b,.pan.r b,.pan.y b{color:var(--ink);font-size:26px}
    .cap{display:block;margin-top:6px;font-weight:650;font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:var(--mute)}
    .cap2{display:block;font-size:.78em;color:var(--mute);min-height:1.3em;margin-top:.2em}

    .statusline{display:flex;align-items:center;gap:8px;font-size:13px;font-weight:700}
    .statusline b{font-weight:750}
    .qline{margin-left:auto;font-size:12px;font-weight:650;color:var(--mute)}
    .chip{display:flex;justify-content:space-between;gap:.6em;color:var(--ink);padding:0 .3em;font-size:.92em}
    .pinrow{display:flex;gap:8px}
    .pinrow button{flex:1}
    .chip b{font-weight:700}
    .ok{color:var(--ok)}.no{color:var(--no)}
    #radar{font-style:normal;color:var(--mute)}
    #radar.hit{color:var(--ok);font-weight:600}

    /* nhật ký (lưu bền, cuộn xem lại) */
    .log{height:148px;overflow:auto;font-size:12px;line-height:1.45;color:var(--ink);user-select:text;background:#07080c;border:0;border-radius:14px;padding:8px;scrollbar-width:thin;scrollbar-color:rgba(160,160,160,.4) transparent}
    .log>div{padding:.05em 0}
    .log .tm{color:var(--mute);font-size:.84em;margin-right:.4em;font-variant-numeric:tabular-nums}
    .mini{display:flex;justify-content:space-between;align-items:center;margin-top:-.5em}
    .mini span{font-size:.72em;letter-spacing:.14em;text-transform:uppercase;color:var(--mute)}
    button.lnk{border:none;background:none;padding:.3em .4em;margin:0;font-size:.72em;letter-spacing:.16em;color:var(--mute);border-radius:.5em}
    button.lnk:hover{color:var(--gold);background:none}

    details{border-top:1px solid var(--line)}
    summary{cursor:pointer;list-style:none;padding:11px 2px;font-weight:750;font-size:13px;letter-spacing:0;text-transform:none}
    summary::-webkit-details-marker{display:none}
    summary::after{content:"+";float:right;font-size:1.5em;line-height:.6;font-weight:300;color:var(--gold)}
    details[open]>summary::after{content:"–"}
    .card{background:var(--soft);border:1px solid var(--line);border-radius:1.1em;padding:.9em 1em .8em;margin:0 0 .9em}
    .card .row{margin-top:.6em}
    .wide{width:100%;margin-top:.7em}
    .fl{margin-top:.7em;font-size:.84em;color:var(--mute)}
    label{display:flex;gap:.6em;align-items:flex-start;margin-top:.65em;font-size:.94em}
    input[type=checkbox]{accent-color:#cdac6b;margin-top:.25em}
    input[type=range]{width:100%;accent-color:#cdac6b}
    textarea,input[type=number],input[type=text],input[type=time]{width:100%;background:var(--field);color:var(--ink);border:1px solid var(--line);border-radius:.75em;padding:.55em .75em;font-size:.92em;margin-top:.3em}
    textarea:focus,input:focus{border-color:var(--gold)}
    #stTxt,#sndName{user-select:text;line-height:1.7}
    .foot{text-align:center;font-size:.72em;letter-spacing:.1em;color:var(--mute);padding-top:.2em}

    /* thông báo "Đã nhận" */
    .stamp{position:absolute;left:9%;top:50%;width:82%;transform:translateY(-50%);opacity:0;pointer-events:none;text-align:center;padding:1.5em 1em 1.4em;border-radius:1.4em;
       color:var(--ink);background:linear-gradient(160deg,rgba(34,31,26,.93),rgba(10,10,12,.95));border:1px solid var(--gold);box-shadow:0 20px 60px rgba(0,0,0,.55),0 0 2em rgba(220,197,151,.25)}
    .stamp strong{display:block;font-family:var(--serif);font-weight:600;font-size:2.3em;line-height:1.1;letter-spacing:.14em;text-transform:uppercase;color:var(--gold);padding-left:.14em}
    .stamp span{display:block;margin-top:.55em;font-size:1.02em;color:#f6f2ea;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    .stamp em{position:absolute;right:1em;top:.8em;font-style:normal;font-size:.68em;font-weight:600;letter-spacing:.24em;text-transform:uppercase;color:var(--gold)}
    .avwrap{position:relative;flex:none}
    button.avbtn{width:32px;height:32px;min-height:32px;padding:0;border-radius:50%;overflow:hidden;background:#2a2440;color:#fff;font-weight:800;font-size:13px;letter-spacing:0;text-transform:none}
    button.avbtn img{width:32px;height:32px;object-fit:cover;display:block;pointer-events:none}
    .avmenu{display:none;position:absolute;right:0;top:40px;width:220px;z-index:40;background:#11131b;color:#f4f1ea;border:1px solid rgba(255,255,255,.12);border-radius:16px;padding:10px;box-shadow:0 18px 40px rgba(0,0,0,.45);text-align:left}
    .avmenu.open{display:block}
    .avmenu .fl{margin:0 0 4px}
    .avmenu button{min-height:36px;margin-top:8px;width:100%}
    @media (prefers-reduced-motion:reduce){.dot.on{animation:none}}
  </style>
  <div class="p" id="p">
    <div class="rz" id="rz" title="Kéo để chỉnh độ rộng · bấm đúp để về mặc định"></div>
    <div class="h" id="hd" title="Kéo để di chuyển · bấm đúp để về góc mặc định"><div class="brand"><span class="t">Auto Claim</span><span class="sub">v<span id="pg"></span></span></div><span class="hb"><button class="ib" id="aDn" title="Thu nhỏ giao diện">A−</button><button class="ib" id="aUp" title="Phóng to giao diện">A+</button><button class="ib" id="theme" title="Đổi nền sáng / tối"></button><button class="ib" id="giftBtn" type="button" title="Meme mở ca">Quà ca</button><span class="avwrap" id="avWrap"><button class="avbtn" id="avBtn" type="button" title="Hồ sơ của tôi">S</button><div class="avmenu" id="avMenu"><div class="fl">Tên của bạn</div><input id="avName" type="text" placeholder="Tên sale"><button type="button" id="avSave">Lưu tên</button><button type="button" id="avPick">Cập nhật ảnh đại diện</button><input id="avFile" type="file" accept="image/*" hidden></div></span><button class="ib" id="min" title="Thu gọn / mở lại">—</button></span></div>
    <div class="b">
      <div class="statusline"><span class="dot" id="dot"></span><b id="runState"></b><span class="qline" id="qLine"></span></div>
      <button id="tg">BẬT NHẬN KHÁCH</button>
      <div class="grid"><button id="cBtn">① Chọn nút nhận</button><button id="cList">② Chọn danh sách</button><button id="tOpen" title="Mở thử, không nhận">③ Thử mở</button><button id="diag">Chẩn đoán</button></div>
      <div class="tray">
        <div><div class="pan g"><b id="nOk">0</b></div><span class="cap">Đã nhận</span><span class="cap2"></span></div>
        <div><div class="pan r"><b id="nMiss">0</b></div><span class="cap">Hụt</span><span class="cap2"></span></div>
        <div><div class="pan y"><b id="nMs">-</b></div><span class="cap">ms gần nhất</span><span class="cap2" id="nBest"></span></div>
      </div>
      <div class="log" id="log"></div>
      <div class="mini"><span id="logN"></span><span><button class="lnk" id="cpLog">Sao chép</button><button class="lnk" id="clrLog">Xoá nhật ký</button></span></div>
      <div class="chip"><span>Nút nhận: <b id="sBtn"></b></span><span>Danh sách: <b id="sList"></b></span></div>
      <div class="chip"><span>Tín hiệu realtime: <b id="sig">0</b></span><i id="radar">đang chờ</i></div>
      <div class="row"><button id="pause">Tạm dừng 30'</button><button id="stop" class="danger">Dừng khẩn</button></div>
      ${SECTIONS}
      <details><summary>Tiếng cười hehe</summary><div class="card">
        <label><input type="checkbox" id="eSound" data-k="sound" data-t="bool"> Cười hehe khi nhận được data</label>
        <div class="fl">Âm lượng</div><input type="range" data-k="volume" data-t="num" min="0" max="100" step="5">
        <div class="row"><button id="sndTest">Nghe thử</button><button id="sndPick">Chọn file riêng</button></div>
        <div class="row"><button id="sndDef">Dùng tiếng mặc định</button></div>
        <div id="sndName" class="fl"></div>
        <input type="file" id="sndFile" accept="audio/*" hidden>
      </div></details>
      <details><summary>Cài đặt nâng cao</summary><div class="card">
        <div class="fl">Selector nút nhận</div><textarea id="eBtn" rows="2"></textarea>
        <div class="fl">Selector 1 hội thoại trong danh sách</div><textarea id="eList" rows="2"></textarea>
        <label><input type="checkbox" id="eGuard"> Chống bấm nhầm (chỉ bấm khi nút đúng trạng thái "chưa nhận")</label>
        <label><input type="checkbox" id="eTurbo"> Turbo: bấm nhận xong chuyển ngay data kế tiếp</label>
        <label><input type="checkbox" id="eTop"> Tự cuộn danh sách lên đầu</label>
        <label><input type="checkbox" id="eAwake"> Giữ máy/màn hình luôn thức khi chạy</label>
        <label><input type="checkbox" data-k="fx" data-t="bool"> Hiệu ứng kính mờ (đẹp nhưng làm Pancake chậm — khuyên tắt)</label>
        <div class="fl">Cooldown mỗi hội thoại (giây)</div><input type="number" id="eCd" min="5" max="600">
        <button id="eSave" class="wide">Lưu cài đặt</button>
        <button id="eReset" class="wide danger">Xoá hiệu chỉnh</button>
      </div></details>
      <div class="pinrow"><button id="lockBtn" type="button">Khóa lại</button><button id="pinBtn" type="button">Đổi mã PIN</button></div>
      <div class="foot">Alt+Q để bật/tắt. Chạy ngầm được khi chuyển tab / bị cửa sổ khác che (xem HUONG-DAN).</div>
    </div>
    <div class="stamp" id="stamp" aria-live="polite"><strong>Đã nhận</strong><span id="stampName"></span><em>hehe</em></div>
  </div>`;
  document.documentElement.appendChild(host);
  const $ = (s) => root.querySelector(s);

  const stats = { ok: 0, miss: 0, ms: null, best: null, sig: 0 };
  // NHẬT KÝ LƯU BỀN: ghi vào localStorage nên F5 / tự phục hồi / đóng mở lại tab vẫn còn đủ lịch sử
  const LKEY = 'pk_autoclaim_log_v1', LPAGE = location.pathname.split('/')[1] || 'pancake';
  function logRow(t, m, cls) {
    const d = document.createElement('div'), dt = new Date(t), today = new Date().toDateString() === dt.toDateString();
    const tm = today ? dt.toLocaleTimeString('vi-VN') : dt.toLocaleDateString('vi-VN', { day: '2-digit', month: '2-digit' }) + ' ' + dt.toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit' });
    const a = document.createElement('span'); a.className = 'tm'; a.textContent = tm;
    const b = document.createElement('span'); b.className = cls || ''; b.textContent = m;
    d.append(a, b); return d;
  }
  function logCount() { try { const n = JSON.parse(localStorage.getItem(LKEY) || '[]').filter(x => x.p === LPAGE).length; const e = $('#logN'); if (e) e.textContent = n + ' dòng đã lưu'; } catch (e) {} }
  // v4.3: gom dòng nhật ký rồi ghi 1 lần sau 400ms (trước đây mỗi dòng đọc+ghi lại cả 800 dòng ngay lúc đang nhận data)
  const logQ = []; let logT = 0;
  function flushLogs() {
    clearTimeout(logT); logT = 0;
    if (!logQ.length) return;
    try {
      const arr = JSON.parse(localStorage.getItem(LKEY) || '[]');
      arr.push(...logQ);
      localStorage.setItem(LKEY, JSON.stringify(arr.slice(-800)));
    } catch (e) {}
    logQ.length = 0; logCount();
  }
  function log(m, cls) {
    const t = Date.now(), L = $('#log');
    L.prepend(logRow(t, m, cls));
    while (L.children.length > 400) L.lastChild.remove();
    logQ.push({ t, m: String(m).slice(0, 500), c: cls || '', p: LPAGE });
    if (!logT) logT = setTimeout(flushLogs, 400);
  }
  function loadLogs() {
    try {
      const L = $('#log'), arr = JSON.parse(localStorage.getItem(LKEY) || '[]').filter(x => x.p === LPAGE).slice(-300);
      arr.forEach(x => L.prepend(logRow(x.t, x.m, x.c)));
    } catch (e) {}
    logCount();
  }
  function render() {
    $('#dot').classList.toggle('on', cfg.enabled);
    const tg = $('#tg'); tg.classList.toggle('on', cfg.enabled);
    tg.textContent = cfg.enabled ? 'ĐANG CHẠY — BẤM ĐỂ TẮT' : 'BẬT NHẬN KHÁCH';
    $('#sBtn').textContent = cfg.claimBtn ? '✓' : '✗'; $('#sBtn').className = cfg.claimBtn ? 'ok' : 'no';
    const lOk = cfg.pane || cfg.listItem; $('#sList').textContent = lOk ? '✓' : '✗'; $('#sList').className = lOk ? 'ok' : 'no';
    $('#nOk').textContent = stats.ok; $('#nMiss').textContent = stats.miss;
    $('#nMs').textContent = stats.ms == null ? '-' : stats.ms; $('#nBest').textContent = stats.best == null ? '' : 'nhanh nhất ' + stats.best;
    $('#eBtn').value = cfg.claimBtn; $('#eList').value = cfg.listItem;
    $('#eGuard').checked = cfg.guard; $('#eSound').checked = cfg.sound; $('#eTurbo').checked = cfg.turbo; $('#eTop').checked = cfg.autoTop; $('#eAwake').checked = cfg.keepAwake; $('#sig').textContent = stats.sig; syncFields(); $('#pg').textContent = VERSION + (teamOn() ? ' · máy ' + teamMe() + '/' + teamN() : '');
    const rs = $('#runState');
    if (rs) {
      const healMax = Math.max(1, Math.floor(+cfg.healMaxTries) || 3);
      rs.textContent = (!cfg.enabled && healTries > healMax) ? 'Tạm dừng do lỗi'
        : (cfg.schedOn && typeof inWindow === 'function' && !inWindow()) ? 'Ngoài giờ ca'
        : (healTries > 0 && healTries <= healMax && cfg.enabled) ? ('Đang tự phục hồi (lần ' + healTries + '/' + healMax + ')')
        : cfg.enabled ? 'Đang chạy' : 'Đang tắt';
    }
    const ti = $('#tmInfo');
    if (ti) {
      const bad = cfg.teamOn && (+cfg.teamMe > +cfg.teamN);
      ti.textContent = !cfg.teamOn ? 'Đang TẮT: máy này tranh nhận tất cả data như bản cũ.'
        : teamN() < 2 ? 'Cần "Tổng số máy" từ 2 trở lên.'
        : bad ? '⚠ "Máy số" lớn hơn "Tổng số máy" — đang tính là máy ' + teamMe() + '.'
        : 'Đang chia: máy ' + teamMe() + '/' + teamN() + ' · nhận ngay phần của mình, nhận thay máy khác sau ≥ ' + ((cfg.teamAuto === false ? (+cfg.teamWaitMs || 0) : Math.max(+cfg.teamWaitMs || 0, Math.round(openEwma * 1.4 + 200))) / 1000).toFixed(1) + 's × thứ hạng.' + (teamMe() === 1 ? ' ⚠ Máy số đang là 1 — máy khác cũng để 1 thì sẽ giành khách. Không có bước hỏi chéo giữa các máy.' : '');
      ti.style.color = bad ? 'var(--no)' : '';
    } $('#eCd').value = Math.round(cfg.cooldownMs / 1000);
    const ql = $('#qLine'); if (ql) ql.textContent = '0 giờ · 0 ngày';
  }

  /* ───────────── TIẾNG CƯỜI "HEHE" + CON DẤU ───────────── */
  const SKEY = 'pk_autoclaim_snd_v1';   // file tiếng cười riêng (nếu người dùng chọn)
  let actx = null, heheP = null, lastLaugh = 0, soundWarned = false;

  // Tổng hợp giọng "he he he" ngay trong trình duyệt: hơi "h" + âm "ê" qua 4 cộng hưởng, cao độ đi xuống
  function synthHehe(rate) {
    const n = Math.ceil(rate * 0.64), src = new Float32Array(n), out = new Float32Array(n);
    let seed = 7;
    const noise = () => { seed = (seed * 16807) % 2147483647; return seed / 1073741823.5 - 1; };
    // [bắt đầu (s), dài (s), cao độ đầu (Hz), cao độ cuối (Hz), độ to]
    [[0, 0.15, 470, 400, 1], [0.18, 0.15, 440, 365, 0.9], [0.36, 0.22, 405, 290, 0.75]].forEach(([at, dur, f0, f1, amp]) => {
      const start = Math.round(at * rate), len = Math.round(dur * rate);
      let ph = 0, prev = 0;
      for (let i = 0; i < len && start + i < n; i++) {
        const t = i / rate;
        const h = t < 0.055 ? Math.sin(Math.PI * t / 0.055) : 0;
        const v = t < 0.028 ? 0 : Math.min(1, (t - 0.028) / 0.016) * Math.max(0, Math.min(1, (dur - t) / 0.07));
        ph = (ph + (f0 + (f1 - f0) * (i / len) + 7 * Math.sin(2 * Math.PI * 27 * t)) / rate) % 1;
        const g = ph < 0.4 ? 0.5 * (1 - Math.cos(Math.PI * ph / 0.4)) : ph < 0.6 ? Math.cos(Math.PI * (ph - 0.4) / 0.4) : 0;
        src[start + i] += amp * (9 * v * (g - prev) + 0.3 * h * noise());
        prev = g;
      }
    });
    [[540, 100, 1], [2150, 160, 0.75], [2950, 220, 0.4], [3900, 320, 0.18]].forEach(([fc, bw, gain]) => {
      const w = 2 * Math.PI * fc / rate, al = Math.sin(w) / (2 * fc / bw), a0 = 1 + al;
      const b0 = al / a0, a1 = -2 * Math.cos(w) / a0, a2 = (1 - al) / a0;
      let x1 = 0, x2 = 0, y1 = 0, y2 = 0;
      for (let i = 0; i < n; i++) {
        const y = b0 * (src[i] - x2) - a1 * y1 - a2 * y2;
        x2 = x1; x1 = src[i]; y2 = y1; y1 = y;
        out[i] += gain * y;
      }
    });
    let peak = 0; for (let i = 0; i < n; i++) peak = Math.max(peak, Math.abs(out[i]));
    for (let i = 0; i < n; i++) out[i] *= 0.85 / (peak || 1);
    return out;
  }

  function audio() {
    if (!actx) { const C = window.AudioContext || window.webkitAudioContext; if (!C) return null; actx = new C(); }
    // Không tự resume ngay — chờ user gesture để tránh lỗi autoplay
    return actx;
  }
  const customSound = () => { try { return JSON.parse(localStorage.getItem(SKEY) || 'null'); } catch (e) { return null; } };
  const toBytes = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  function defaultBuffer(a) {
    const data = synthHehe(24000), buf = a.createBuffer(1, data.length, 24000);
    buf.getChannelData(0).set(data);
    return buf;
  }
  function loadHehe() {   // chuẩn bị sẵn 1 lần, lúc nhận data chỉ việc phát
    const a = audio(); if (!a) return Promise.reject(new Error('no audio'));
    if (!heheP) {
      const c = customSound();
      heheP = c ? a.decodeAudioData(toBytes(c.data).buffer).catch(() => defaultBuffer(a)) : Promise.resolve(defaultBuffer(a));
    }
    return heheP;
  }
  function laugh() {
    const now = performance.now(); if (now - lastLaugh < 700) return; lastLaugh = now;   // nhận dồn dập thì không cười chồng nhau
    try {
      const a = audio(); if (!a) return;
      loadHehe().then((buf) => (a.state === 'running' ? buf : a.resume().then(() => buf))).then((buf) => {
        if (performance.now() - now > 1500) return;   // bị trình duyệt chặn lâu quá thì bỏ, không cười trễ
        const s = a.createBufferSource(), g = a.createGain();
        s.buffer = buf; g.gain.value = Math.max(0, Math.min(100, cfg.volume)) / 100;
        s.connect(g); g.connect(a.destination); s.start(); s.stop(a.currentTime + 4);
      }).catch(() => {});
      setTimeout(() => {
        if (a.state !== 'running' && !soundWarned) { soundWarned = true; log('Trình duyệt đang chặn tiếng. Bấm vào trang 1 lần để nghe hehe.', 'no'); }
      }, 400);
    } catch (e) {}
  }
  // trình duyệt chỉ cho phát tiếng sau khi người dùng chạm vào trang (bỏ qua cú bấm giả do tool tạo)
  ['pointerdown', 'keydown'].forEach((type) => window.addEventListener(type, (e) => { if (e.isTrusted) loadHehe().catch(() => {}); }, true));

  function stamp(name) {
    const s = $('#stamp'); $('#stampName').textContent = name;
    const calm = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
    const at = (scale) => 'translateY(-50%) scale(' + scale + ')';
    s.getAnimations().forEach(x => x.cancel());
    s.animate([
      { opacity: 0, transform: at(calm ? 1 : 2.1), offset: 0 },
      { opacity: 1, transform: at(calm ? 1 : 0.94), offset: 0.1 },
      { opacity: 1, transform: at(1), offset: 0.16 },
      { opacity: 1, transform: at(1), offset: 0.84 },
      { opacity: 0, transform: at(1), offset: 1 },
    ], { duration: 1900, easing: 'ease-out' });
  }
  function celebrate(name) {
    try { stamp(name); } catch (e) {}
    if (cfg.sound) laugh();
  }

  function soundLabel() { const c = customSound(); $('#sndName').textContent = c ? 'Đang dùng file: ' + c.name : 'Đang dùng tiếng hehe mặc định.'; }
  $('#sndTest').onclick = () => { lastLaugh = 0; try { stamp('Khách thử'); } catch (e) {} laugh(); };
  $('#sndPick').onclick = () => $('#sndFile').click();
  $('#sndFile').onchange = (e) => {
    const file = e.target.files && e.target.files[0]; e.target.value = '';
    if (!file) return;
    if (file.size > 500 * 1024) return log('File lớn quá. Chọn đoạn ngắn dưới 500 KB.', 'no');
    const rd = new FileReader();
    rd.onload = async () => {
      try {
        const data = String(rd.result).split(',')[1];
        const buf = await audio().decodeAudioData(toBytes(data).buffer);
        localStorage.setItem(SKEY, JSON.stringify({ name: file.name, data }));
        heheP = Promise.resolve(buf); soundLabel(); lastLaugh = 0; laugh();
        log('Đã đổi tiếng cười: ' + file.name, 'ok');
      } catch (x) { log('Không đọc được file này. Thử file mp3 hoặc wav khác.', 'no'); }
    };
    rd.readAsDataURL(file);
  };
  $('#sndDef').onclick = () => { try { localStorage.removeItem(SKEY); } catch (e) {} heheP = null; soundLabel(); lastLaugh = 0; laugh(); };
  soundLabel();

  /* ───────────── PICK MODE ───────────── */
  function pick(hint) {
    return new Promise((res) => {
      const hl = document.createElement('div');
      hl.style.cssText = 'position:fixed;z-index:2147483646;pointer-events:none;border:2px solid #a93226;background:rgba(217,164,65,.25)';
      document.documentElement.appendChild(hl);
      log(hint);
      const inPanel = (e) => e.composedPath().includes(host);
      const mv = (e) => {
        if (inPanel(e)) return;
        const r = e.target.getBoundingClientRect();
        Object.assign(hl.style, { left: r.left + 'px', top: r.top + 'px', width: r.width + 'px', height: r.height + 'px' });
      };
      const stop = (e) => { if (inPanel(e)) return; e.preventDefault(); e.stopPropagation(); e.stopImmediatePropagation(); };
      const clk = (e) => { if (inPanel(e)) return; stop(e); cleanup(); res(e.target); };
      const key = (e) => { if (e.key === 'Escape') { cleanup(); log('Đã huỷ'); res(null); } };
      const types = ['mousedown', 'mouseup', 'pointerdown', 'pointerup'];
      function cleanup() {
        window.removeEventListener('mousemove', mv, true);
        window.removeEventListener('click', clk, true);
        window.removeEventListener('keydown', key, true);
        types.forEach(t => window.removeEventListener(t, stop, true));
        hl.remove();
      }
      window.addEventListener('mousemove', mv, true);
      window.addEventListener('click', clk, true);
      window.addEventListener('keydown', key, true);
      types.forEach(t => window.addEventListener(t, stop, true));
    });
  }

  $('#cBtn').onclick = async () => {
    const t = await pick('① Mở 1 hội thoại CHƯA có chủ rồi bấm vào icon NHẬN KHÁCH (click sẽ bị chặn, không nhận thật). Esc = huỷ.');
    if (!t) return;
    const el = t.closest('button,[role="button"],a') || t.closest('svg') || t;
    cfg.claimBtn = uniqueSelector(el);
    cfg.claimSig = sig(el);
    cfg.claimIcon = iconOf(el); cfg.claimTag = el.tagName.toLowerCase();
    save(); render();
    log('Đã lưu nút nhận: ' + cfg.claimBtn, 'ok');
  };
  $('#cList').onclick = async () => {
    const t = await pick('② Bấm vào chữ "Chưa có hội thoại nào" (hoặc vào tên hội thoại TRÊN CÙNG trong danh sách). Esc = huỷ.');
    if (!t) return;
    let e = t, pane = null;
    while (e && e !== document.body) {
      const r = e.getBoundingClientRect();
      if (r.height >= 250 && r.width >= 180 && r.width <= 650) { pane = e; break; }
      e = e.parentElement;
    }
    if (!pane) return log('Không xác định được vùng danh sách, thử bấm vào chỗ khác trong cột trái.', 'no');
    const pr = pane.getBoundingClientRect(), tr = t.getBoundingClientRect();
    const isEmpty = EMPTY_RE.test((t.innerText || t.textContent || ''));
    let off = Math.max(0, tr.top - pr.top - 16);
    if (!isEmpty) {
      const rr = rowFromPoint(tr.left + tr.width / 2, tr.top + tr.height / 2, pane, pr);
      if (rr) off = Math.max(0, rr.rect.top - pr.top - 2);
    }
    cfg.pane = uniqueSelector(pane); cfg.startOff = Math.round(off);
    cfg.geo = { l: pr.left, t: pr.top, w: pr.width, h: pr.height };
    cfg.listItem = '';
    save(); render();
    log(`Đã lưu vùng danh sách (${Math.round(pr.width)}×${Math.round(pr.height)}, hàng đầu cách đỉnh ${cfg.startOff}px). Giờ bật bộ lọc "Không gán" rồi BẬT tool.`, 'ok');
  };
  $('#tOpen').onclick = async () => {
    const rows = getRows();
    if (!rows.length) return log('Không thấy hàng nào. Bỏ tạm bộ lọc để danh sách có hội thoại rồi thử lại.', 'no');
    const tgt = rows.find(x => x.unassigned) || rows[0];
    log('Thử mở: ' + tgt.key + (tgt.unassigned ? ' (data mới)' : ' (đã có chủ)'));
    const b = await openRow(tgt, true);
    log(b ? '✔ Mở hội thoại tự động THÀNH CÔNG' + (b.taken ? ' (hội thoại này đã có chủ)' : '') : '✘ Không mở được bằng mọi cách — bấm Chẩn đoán và gửi log cho mình', b ? 'ok' : 'no');
  };
  $('#diag').onclick = () => {
    const pi = paneInfo();
    log('pane=' + (q(cfg.pane) ? 'tìm thấy' : (cfg.geo ? 'dùng toạ độ dự phòng' : 'CHƯA có')) + ' | startOff=' + cfg.startOff + ' | strat=' + (cfg.strat + 1));
    if (pi) log('vùng: ' + Math.round(pi.pr.left) + ',' + Math.round(pi.pr.top) + ' ' + Math.round(pi.pr.width) + '×' + Math.round(pi.pr.height));
    const rows = getRows();
    log('Số hàng nhìn thấy: ' + rows.length);
    log('Hàng CHƯA phân công: ' + rows.filter(x => x.unassigned).length);
    rows.slice(0, 8).forEach((r, i) => log(`#${i + 1} ${r.key} · ${r.unassigned ? 'MỚI (chưa có avatar)' : 'đã có chủ'}`));
    const b = getBtn();
    log('nút nhận: ' + (b ? (visible(b) ? 'đang hiển thị' : 'có nhưng ẩn') : 'không thấy') + (b ? (matchSig(b) ? ' · trạng thái CHƯA nhận' : ' · trạng thái khác') : ''));
  };

  /* ───────────── ENGINE ───────────── */
  let busySince = 0;
  const done = new Map();
  let busy = false;
  const EMPTY_RE = /ch(ư|u)a c(ó|o) h(ộ|o)i tho(ạ|a)i/i;

  // Avatar tròn nhỏ của NGƯỜI ĐƯỢC PHÂN CÔNG nằm cạnh tên khách. Không có => data mới chưa ai nhận.
  function assigneeAvatar(row) {
    const rr = row.getBoundingClientRect();
    const cands = [...row.querySelectorAll('img,canvas,[class*="avatar"],[style*="background-image"]')]
      .map(el => ({ el, r: el.getBoundingClientRect() }));
    const big = cands.filter(c => c.r.width >= 36 && c.r.height >= 36).sort((a, b) => b.r.width - a.r.width)[0];
    const minLeft = big ? big.r.right - 4 : rr.left + 56;
    for (const c of cands) {
      const { r } = c;
      if (r.width < 10 || r.height < 10 || r.width > 34 || r.height > 34) continue;
      if (Math.abs(r.width - r.height) > 5) continue;
      if (r.top - rr.top > 42) continue;      // chỉ xét dòng tên khách
      if (r.left < minLeft) continue;         // phải nằm bên phải avatar khách
      return c.el;
    }
    return null;
  }
  const nameOf = (row) => {   // text đầu tiên trong hàng = tên khách (không gây reflow)
    const w = document.createTreeWalker(row, NodeFilter.SHOW_TEXT);
    let n;
    while ((n = w.nextNode())) { const t = n.nodeValue.trim(); if (t) return t.slice(0, 60); }
    return '';
  };

  // Tìm "hàng hội thoại" tại 1 điểm toạ độ, KHÔNG phụ thuộc class/selector
  function rowFromPoint(x, y, pane, pr) {
    const leaf = document.elementFromPoint(x, y);
    if (!leaf || !pane.contains(leaf) || leaf === pane) return null;
    let row = leaf;
    while (row.parentElement && row !== pane && row.getBoundingClientRect().width < pr.width * 0.85) row = row.parentElement;
    if (row === pane || row === document.body) return null;
    while (row.parentElement && row.parentElement !== pane) {
      if (row.parentElement.getBoundingClientRect().height > 160) break;
      row = row.parentElement;
    }
    const rect = row.getBoundingClientRect();
    if (rect.height < 30 || rect.height > 200) return null;
    const txt = (row.textContent || '').replace(/\s+/g, ' ').trim();
    if (!txt || EMPTY_RE.test(txt)) return null;
    return annotate(row, { row, leaf, rect, txt: txt.slice(0, 90), key: nameOf(row), unassigned: !assigneeAvatar(row) });
  }

  function paneInfo() {
    const el = q(cfg.pane);
    if (el) return { pane: el, pr: el.getBoundingClientRect() };
    if (cfg.geo) return { pane: document.body, pr: { left: cfg.geo.l, top: cfg.geo.t, width: cfg.geo.w, height: cfg.geo.h, bottom: cfg.geo.t + cfg.geo.h } };
    return null;
  }


  function colorOf(el) {
    try {
      const s = getComputedStyle(el);
      const c = (s.fill && s.fill !== 'none') ? s.fill : ((s.stroke && s.stroke !== 'none') ? s.stroke : s.color);
      const m = /rgba?\(\s*(\d+)[,\s]+(\d+)[,\s]+(\d+)/.exec(c || '');
      if (!m) return null;
      const r = +m[1], g = +m[2], b = +m[3];
      const max = Math.max(r, g, b), min = Math.min(r, g, b), d = max - min;
      let h = 0;
      if (d) {
        if (max === r) h = ((g - b) / d) % 6;
        else if (max === g) h = (b - r) / d + 2;
        else h = (r - g) / d + 4;
        h *= 60; if (h < 0) h += 360;
      }
      return { h, s: max ? d / max : 0, r, g, b, max };
    } catch (e) { return null; }
  }
  const isOrange = (c) => !!(c && c.h >= 12 && c.h <= 52 && c.s >= 0.45 && c.r > c.b + 30);
  function looksEnvelope(svg) {
    const title = ((svg.getAttribute('aria-label') || '') + ' ' + ((svg.closest('[title]') || {}).getAttribute ? (svg.closest('[title]').getAttribute('title') || '') : '')).toLowerCase();
    if (/comment|bình luận|binh luan/.test(title)) return false;
    if (/mail|inbox|envelope|message|tin nhắn/.test(title)) return true;
    const d = [...svg.querySelectorAll('path')].map(p => p.getAttribute('d') || '').join(' ');
    const lines = (d.match(/[Ll]/g) || []).length;
    const curves = (d.match(/[CcQq]/g) || []).length;
    return lines >= 4 && curves <= 4 && d.length > 20 && d.length < 420;
  }
  function bubbleScore(svg) {
    const paths = [...svg.querySelectorAll('path')].map(p => p.getAttribute('d') || '').filter(d => d.length > 8);
    const curvy = paths.filter(d => /[CcQq]/.test(d));
    return Math.max(curvy.length, paths.length >= 2 && curvy.length ? 2 : curvy.length);
  }
  function classifyRow(row) {
    const rr = row.getBoundingClientRect();
    const blob = ((row.className && row.className.baseVal !== undefined ? row.className.baseVal : row.className) || '') + ' ' + (row.getAttribute('aria-label') || '');
    const kidBlob = [...row.querySelectorAll('[class],[aria-label],[title]')].slice(0, 24).map(el => (el.getAttribute('aria-label') || '') + ' ' + (el.getAttribute('title') || '') + ' ' + (typeof el.className === 'string' ? el.className : '')).join(' ');
    const text = (blob + ' ' + kidBlob).toLowerCase();
    if (/comment|bình luận|binh luan|post-comment/.test(text) && !/only-inbox/.test(text)) {
      return { channel: 'comment', fresh: 'skip', why: 'bình luận' };
    }
    const icons = [];
    for (const svg of row.querySelectorAll('svg')) {
      const r = svg.getBoundingClientRect();
      if (r.width < 8 || r.width > 30 || r.height < 8 || r.height > 30) continue;
      if (r.left < rr.left + rr.width * 0.42) continue;
      icons.push({ svg, r, env: looksEnvelope(svg), bubbles: bubbleScore(svg), col: colorOf(svg.querySelector('path') || svg) });
    }
    let close = 0;
    for (let i = 0; i < icons.length; i++) for (let j = i + 1; j < icons.length; j++) {
      if (!icons[i].env && !icons[j].env && Math.hypot(icons[i].r.left - icons[j].r.left, icons[i].r.top - icons[j].r.top) < 26) close++;
    }
    if (close || icons.some(i => i.bubbles >= 2)) return { channel: 'comment', fresh: 'skip', why: '2 bong bóng' };
    const envs = icons.filter(i => i.env);
    if (envs.some(i => isOrange(i.col))) return { channel: 'message', fresh: 'new', why: 'phong bì cam' };
    if (envs.length && envs.every(i => !isOrange(i.col))) return { channel: 'message', fresh: 'read', why: 'phong bì xám' };
    if (icons.some(i => i.bubbles === 1)) return { channel: 'message', fresh: 'maybe', why: '1 bong bóng' };
    return { channel: 'unknown', fresh: 'maybe', why: 'không thấy icon loại' };
  }
  function annotate(row, base) {
    const c = classifyRow(row);
    base.channel = c.channel; base.fresh = c.fresh; base.why = c.why;
    return base;
  }
  function isNewInbox(e) {
    if (cfg.inboxOnly === false) return true;
    if (!e) return false;
    if (e.channel === 'comment' || e.fresh === 'read' || e.fresh === 'skip') return false;
    return true;
  }

  // Lấy danh sách hàng hội thoại đang hiển thị (trên xuống dưới)
  function getRows(limit) {
    if (cfg.pane || cfg.geo) {
      const pi = paneInfo(); if (!pi) return [];
      const { pane, pr } = pi;
      const x = pr.left + pr.width / 2;
      let y = pr.top + cfg.startOff + 6;
      const out = [], seen = new Set();
      let fails = 0;
      for (let i = 0; i < 40 && y < Math.min(pr.bottom, innerHeight) - 4; i++) {
        const r = rowFromPoint(x, y, pane, pr);
        if (!r) { if (++fails > (out.length ? 4 : 6)) break; y += 14; continue; }
        fails = 0;
        if (!seen.has(r.row)) { seen.add(r.row); out.push(r); }
        if (limit && out.length >= limit) break;
        y = r.rect.bottom + 3;
      }
      return out;
    }
    return qa(cfg.listItem).filter(visible).map((row) => {
      const rect = row.getBoundingClientRect();
      let leaf = document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
      if (!leaf || !row.contains(leaf)) leaf = row;
      return annotate(row, { row, leaf, rect, txt: (row.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 90), key: nameOf(row), unassigned: !assigneeAvatar(row) });
    });
  }

  // "danh tính" hội thoại đang mở (vùng header quanh nút nhận)
  function hdr() {
    const b = getBtn(); if (!b) return '';
    let e = b, last = b;
    while (e.parentElement && e.parentElement !== document.body) {
      e = e.parentElement;
      if (e.getBoundingClientRect().height > 140) break;
      last = e;
    }
    return (last.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 120);
  }

  // Tên khách đã xuất hiện ở header hội thoại bên phải chưa? (không phụ thuộc nút nhận)
  let hdrPt = null;
  function headerHas(key, deep) {
    if (!key) return false;
    const has = (el) => { for (let d = 0; el && d < 3; d++, el = el.parentElement) if ((el.textContent || '').includes(key)) return true; return false; };
    if (hdrPt) { if (has(document.elementFromPoint(hdrPt[0], hdrPt[1]))) return true; if (!deep) return false; }   // v5: đã biết vị trí tên khách thì chỉ kiểm 1 điểm (nhẹ); chỉ quét cả lưới khi chờ lâu
    const pi = paneInfo();
    const L = pi ? pi.pr.right + 30 : innerWidth * 0.4;
    const T = pi ? Math.max(30, pi.pr.top - 70) : 40, B = pi ? pi.pr.top - 2 : 140;
    for (let y = T; y <= B; y += 12) {
      for (let x = L; x < Math.min(innerWidth - 100, L + 360); x += 30) {
        if (has(document.elementFromPoint(x, y))) { hdrPt = [x, y]; return true; }
      }
    }
    return false;
  }

  let lastOpen = { same: false, ms: 0 }, openEwma = 250, scanCost = 2, lastScanAt = 0, _rr = 0;
  const noteOpen = (ms) => { if (ms > 0 && ms < 3000) openEwma = openEwma * 0.7 + ms * 0.3; };
  const armLead = () => +cfg.armLeadMs > 0 ? +cfg.armLeadMs : Math.min(700, Math.max(80, openEwma * 1.2 + 40));
  function queueRender() { if (_rr) return; _rr = setTimeout(() => { _rr = 0; render(); }, 120); }   // vẽ lại bảng điều khiển ngoài đường nóng
  // Mở hội thoại và chờ nút nhận. Trả về: nút | {taken:true} (saler khác nhận trước) | null
  async function openRow(r, relax) {
    const T0 = performance.now();
    const prevH = hdr();
    const sameOpen = !!(prevH && r.key && prevH.includes(r.key));
    const okState = (b) => relax || matchSig(b);
    let mismatchSince = 0;
    const check = () => {
      const b = getBtn();
      const bOk = !!(b && visible(b));
      const opened = sameOpen || (bOk && (!prevH || hdr() !== prevH)) || headerHas(r.key, performance.now() - T0 > 160);   // v4.3: kiểm tra rẻ trước, quét lưới toạ độ (hàng chục lần elementFromPoint) chỉ khi cần
      if (opened && bOk && okState(b)) return { b };
      if (opened) {
        const n = performance.now();
        if (!mismatchSince) mismatchSince = n;
        if (n - mismatchSince > (bOk ? 90 : 180)) return { taken: true };
      } else mismatchSince = 0;
      return null;
    };
    const A = [
      () => fire(r.leaf),
      () => fire(r.row),
      () => r.leaf.click(),
      () => r.row.click(),
      () => { const c = r.leaf.closest('a,[role="button"],[class*="item"],[class*="conversation"]'); fire(c || r.row); },
    ];
    const order = [cfg.strat, ...A.map((_, i) => i).filter(i => i !== cfg.strat)];
    const fin = (res, i) => {
      lastOpen = { same: sameOpen, ms: performance.now() - T0 };
      if (res.taken) return res;
      if (cfg.strat !== i) { cfg.strat = i; save(); log('Cách mở #' + (i + 1) + ' hoạt động → đã ghi nhớ', 'ok'); }
      return res.b;
    };
    if (sameOpen) {
      const res = await waitFor(check, 180);
      if (res) return fin(res, cfg.strat);
    }
    for (let k = 0; k < order.length; k++) {
      if (performance.now() - T0 > cfg.maxMs) break;
      const i = order[k];
      A[i]();
      const res = await waitFor(check, k === 0 ? 160 : 100);
      if (res) return fin(res, i);
    }
    const bb = getBtn();
    log(`Không mở được "${r.key}" (${Math.round(performance.now() - T0)}ms) · nút nhận: ${bb ? (visible(bb) ? 'thấy' : 'ẩn') : 'KHÔNG thấy'} · header: ${headerHas(r.key, true) ? 'đã mở' : 'chưa mở'}`, 'no');
    return null;
  }

  const pending = [];
  const openFails = new Map();
  const attempts = new Map();

  // v5 · CHUẨN BỊ SẴN: data của máy khác sắp đến hạn "nhận thay" thì mở trước hội thoại (chờ nút nhận sẵn sàng),
  // đến hạn chỉ còn việc bấm → thời gian nhận thay = thời gian chờ, không cộng thêm thời gian Pancake mở hội thoại.
  const armed = new Map();
  async function prearm(r) {
    armed.set(r.key, performance.now());
    if (armed.size > 60) for (const [k, t] of armed) if (performance.now() - t > 120000) armed.delete(k);
    const res = await openRow(r, false);
    if (res && res.taken) { done.set(r.key, Date.now()); return; }   // máy chủ phần đã nhận xong → bỏ qua, không tính là thua
    if (res && !lastOpen.same) noteOpen(lastOpen.ms);
  }

  async function processItem(r) {
    const t0 = performance.now();
    const assist = r.rank > 0 ? r.owner : 0;   // >0: đây là data của máy khác, máy này nhận thay
    const seenT = firstSeen.get(teamKey(r.key));
    const btn = await openRow(r, false);
    if (btn && btn.taken) {
      stats.miss++;
      const ms0 = Math.round(performance.now() - t0);
      log('✘ "' + r.key + '" đã có saler khác nhận trước (' + ms0 + 'ms)', 'no');
      record({ r: 'taken', name: r.key, ms: ms0 });
      setTimeout(() => setWinner(r.key), 1500);
      notify('✘ Thua: "' + r.key + '" đã có người nhận trước', 'lost');
      return;
    }
    if (!btn) {
      stats.miss++;
      record({ r: 'fail', name: r.key });
      const n = (openFails.get(r.key) || 0) + 1; openFails.set(r.key, n);
      const delay = Math.min(8000, 400 * Math.pow(2, n - 1));
      done.set(r.key, Date.now() - cfg.cooldownMs + delay);
      if (n >= 2) log('⚠ Nhiều lần không vào được trạng thái nhận → bấm lại ① Chọn nút NHẬN rồi thử lại', 'no');
      if (n === 3) notify('⚠ Không nhận được "' + r.key + '" nhiều lần (không mở được hội thoại / thấy nút nhận)', 'err');
      return;
    }
    openFails.delete(r.key);
    if (!lastOpen.same) noteOpen(lastOpen.ms);
    const tOpen = Math.round(lastOpen.ms);
    attempts.set(r.key, (attempts.get(r.key) || 0) + 1);
    autoRecBegin();            // v5: tự ghi lại request nhận khách để làm chế độ gọi thẳng máy chủ
    fire(btn); // NHẬN
    record({ r: 'click', name: r.key });
    const tClick = Math.round(performance.now() - t0);
    const total = seenT == null ? tClick : Math.round(performance.now() - seenT);   // từ lúc máy này THẤY data → lúc bấm (gồm cả thời gian nhường đồng đội)
    const ok = await waitFor(() => {
      const b = getBtn();
      return (!b || !visible(b) || !matchSig(b)) ? true : null;
    }, cfg.turbo ? cfg.turboMs : cfg.verifyMs);
    const ms = Math.round(performance.now() - t0);
    const note = `mở ${tOpen}ms · từ lúc thấy ${total}ms`;
    if (ok) {
      stats.ok++; stats.ms = ms; stats.best = stats.best == null ? ms : Math.min(stats.best, ms);
      celebrate(r.key); log(`✔ NHẬN "${r.key}" (bấm sau ${tClick}ms · ${note}, xác nhận ${ms}ms)${assist ? ' · nhận thay máy ' + assist : ''}`, 'ok');
      record(assist ? { r: 'ok', name: r.key, ms: tClick, assist } : { r: 'ok', name: r.key, ms: tClick });
      notify('✔ Đã nhận: ' + r.key + ' (' + tClick + 'ms)', 'ok');
    } else if (cfg.turbo) {
      pending.push({ key: r.key, t0: performance.now(), ms, tClick, assist });
      log(`⚡ Bấm nhận "${r.key}" sau ${tClick}ms (${note}) → xác nhận ngầm, qua data kế tiếp`);
    } else {
      stats.miss++; record({ r: 'lost', name: r.key });
      log('Đã bấm nhưng chưa xác nhận được (không bấm lại để tránh bỏ nhận)', 'no');
    }
  }

  // xác nhận ngầm: hàng đã hiện avatar người nhận chưa
  function checkPending() {
    if (!pending.length) return;
    const rows = getRows(), now = performance.now();
    for (let i = pending.length - 1; i >= 0; i--) {
      const p = pending[i];
      const r = rows.find(x => x.key === p.key);
      if (r && !r.unassigned) {
        stats.ok++; stats.ms = p.ms; stats.best = stats.best == null ? p.ms : Math.min(stats.best, p.ms);
        celebrate(p.key); log(`✔ XÁC NHẬN "${p.key}" đã về tay bạn${p.assist ? ' · nhận thay máy ' + p.assist : ''}`, 'ok'); pending.splice(i, 1); queueRender();
        record(p.assist ? { r: 'ok', name: p.key, ms: p.tClick, assist: p.assist } : { r: 'ok', name: p.key, ms: p.tClick });
        notify('✔ Đã nhận: ' + p.key + ' (' + p.tClick + 'ms)', 'ok');
      } else if (now - p.t0 > 3000) {
        pending.splice(i, 1);
        if ((attempts.get(p.key) || 0) < 3) { done.delete(p.key); log(`Chưa thấy avatar nhận ở "${p.key}" → thử lại`, 'no'); }
        else { stats.miss++; record({ r: 'lost', name: p.key }); log(`Bỏ "${p.key}" (có thể saler khác nhanh hơn)`, 'no'); notify('✘ Thua: "' + p.key + '" (không xác nhận được)', 'lost'); }
        render();
      }
    }
  }

  // cuộn danh sách lên đầu để luôn thấy data mới
  let lastTop = 0;
  function findScroller(el) {
    let e = el.parentElement;
    while (e && e !== document.body) {
      if (/(auto|scroll)/.test(getComputedStyle(e).overflowY) && e.scrollHeight > e.clientHeight + 2) return e;
      e = e.parentElement;
    }
    return null;
  }
  function autoTop() {
    if (!cfg.autoTop) return;
    const n = Date.now(); if (n - lastTop < 600) return; lastTop = n;
    const rows = getRows(); if (!rows.length) return;
    const sc = findScroller(rows[0].row);
    if (sc && sc.scrollTop > 3) sc.scrollTop = 0;
  }

  const skipNoted = new Set();
  function noteSkip(e) {
    const id = e && (e.key || e.why);
    if (!id || skipNoted.has(id) || skipNoted.size > 40) return;
    skipNoted.add(id);
    log('Bỏ "' + (e.key || '?') + '" — ' + (e.why || 'không phải tin nhắn mới'), 'no');
  }
  async function pump(quick) {
    if (busy || !cfg.enabled || window.__pkLocked) return;
    busy = true; busySince = performance.now();
    try {
      const now = Date.now();
      for (const [k, t] of done) if (now - t > cfg.cooldownMs) done.delete(k);
      let guard = 0;
      while (cfg.enabled && guard++ < 100) {
        checkPending();
        if (!underCap()) break;
        const _s = performance.now();
        const rows = getRows(quick ? cfg.scanLimit : 0);
        lastScanAt = performance.now(); scanCost = scanCost * 0.7 + Math.min(40, lastScanAt - _s) * 0.3;
        stampSeen(rows);
        let arm = null, armLeft = 1e9;
        if (cfg.inboxOnly !== false) for (const e of rows) if (e.unassigned && !isNewInbox(e)) noteSkip(e);
        const it = rows.find(e => {
          if (!e.unassigned || done.has(e.key) || !passFilter(e) || !isNewInbox(e)) return false;
          if (myTurn(e)) return true;
          if (e.left < armLeft && !armed.has(e.key)) { armLeft = e.left; arm = e; }   // data của máy khác, ứng viên "chuẩn bị sẵn"
          return false;
        });
        if (!it) {
          if (arm && cfg.armOn !== false && armLeft <= armLead()) { await prearm(arm); continue; }
          break;                              // hết data mới chưa phân công (hoặc đang nhường đồng đội)
        }
        done.set(it.key, Date.now());
        await processItem(it);                // xong 1 con → lặp lấy con tiếp theo ngay
        queueRender();
      }
    } catch (e) { log('Lỗi: ' + e.message, 'no'); }
    finally { busy = false; queueRender(); }
  }

  // Kích hoạt tức thì khi DOM đổi + poll dự phòng
  // Phản ứng TRỰC TIẾP trong callback (không setTimeout) → không bị Chrome làm chậm khi tab ở nền
  let lastPump = 0, bursting = false, burstUntil = 0, startedAt = Date.now(), hinted = false;
  const fast = () => {
    if (!cfg.enabled || busy) return;
    const n = performance.now(); if (n - lastPump < 1) return;
    lastPump = n; pump(true);
  };
  new MutationObserver(fast).observe(document.documentElement, { subtree: true, childList: true });
  let watched = null; const paneMO = new MutationObserver(fast);
  function watchPane() {
    const el = q(cfg.pane);
    if (el && el !== watched) { paneMO.disconnect(); watched = el; paneMO.observe(el, { subtree: true, childList: true, attributes: true, attributeFilter: ['class', 'src', 'style'] }); }
  }

  // CHẾ ĐỘ CANH DÀY: có tín hiệu realtime → quét liên tục vài ms/lần trong burstMs
  function burstTick() {
    if (!cfg.enabled || performance.now() > burstUntil) { bursting = false; return; }
    if (!busy) pump(true);
    setTimeout(burstTick, 0);
  }
  function burst() {
    if (!cfg.enabled) return;
    burstUntil = performance.now() + cfg.burstMs;
    if (hbW) { if (!hbFast) { hbFast = true; try { hbW.postMessage(6); } catch (e) {} } return; }
    if (!bursting) { bursting = true; burstTick(); }
  }
  let radarT = 0;
  window.addEventListener('pk-incoming', () => {
    stats.sig++; lastWsMsg = Date.now(); burst();
    $('#sig').textContent = stats.sig;
    const rd = $('#radar'); rd.textContent = '● có tín hiệu'; rd.classList.add('hit');
    clearTimeout(radarT); radarT = setTimeout(() => { rd.textContent = 'đang canh'; rd.classList.remove('hit'); }, 900);
  });

  setInterval(() => {
    if (!cfg.enabled) return;
    checkPending(); watchPane();
    if (!busy) { autoTop(); pump(); }
    if (!hinted && stats.sig === 0 && Date.now() - startedAt > 60000) {
      hinted = true; log('Chưa bắt được tín hiệu realtime (WebSocket) — tool vẫn chạy bằng quét màn hình. Nếu dùng extension hãy cài lại bản 2.0.', 'no');
    }
  }, 50);

  // Giữ máy thức + không để Chrome làm chậm tab
  let wl = null, lockRel = null;
  async function keepAwake() {
    startHeartbeat();
    if (!cfg.keepAwake) return;
    try { if (navigator.wakeLock && !wl) { wl = await navigator.wakeLock.request('screen'); wl.addEventListener('release', () => { wl = null; }); } } catch (e) {}
    try { if (navigator.locks && !lockRel) navigator.locks.request('pk-keepalive', () => new Promise(r => { lockRel = r; })); } catch (e) {}
    startHeartbeat(); silentAudio(true);
  }
  function releaseAwake() { try { wl && wl.release(); } catch (e) {} wl = null; if (lockRel) { lockRel(); lockRel = null; } stopHeartbeat(); silentAudio(false); }
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && cfg.enabled) keepAwake(); });
  let realVis = 'visible';
  window.addEventListener('pk-vis', (e) => { realVis = e.detail; if (e.detail === 'visible' && cfg.enabled) keepAwake(); });

  // v4 · NHỊP TIM NỀN: Worker gõ nhịp 40ms (6ms khi có tín hiệu realtime). Nhịp của Worker KHÔNG bị Chrome kéo chậm khi tab ở nền,
  // nên tool vẫn quét/nhận đều đặn khi bạn chuyển tab, mở cửa sổ khác đè lên hoặc thu nhỏ.
  let hbW = null, hbFast = false;
  function startHeartbeat() {
    if (hbW) return;
    try {
      const src = 'var t=null;onmessage=function(e){clearInterval(t);if(e.data>0)t=setInterval(function(){postMessage(1)},e.data)}';
      hbW = new Worker(URL.createObjectURL(new Blob([src], { type: 'text/javascript' })));
      hbW.onmessage = () => {
        if (!cfg.enabled) return;
        const inBurst = performance.now() < burstUntil;
        if (hbFast !== inBurst) { hbFast = inBurst; try { hbW.postMessage(inBurst ? 3 : 12); } catch (e) {} }
        if (!busy) { checkPending(); if (performance.now() - lastScanAt >= Math.max(4, scanCost * 0.35)) pump(true); }
      };
      hbW.postMessage(12); hbFast = false;
    } catch (e) { hbW = null; log('Trình duyệt chặn Worker nền → dùng cách canh dự phòng (vẫn chạy, nhưng nên giữ tab ở phía trước).', 'no'); }
  }
  function stopHeartbeat() { if (hbW) { try { hbW.postMessage(0); hbW.terminate(); } catch (e) {} hbW = null; hbFast = false; } }

  // v4 · ÂM THANH IM LẶNG: tab đang "phát âm thanh" thì Chrome không đưa vào chế độ ngủ / kéo chậm hẹn giờ
  let kaCtx = null;
  let kaStarted = false;
  function silentAudio(on) {
    try {
      if (!on) { kaStarted = false; if (kaCtx) { kaCtx.close().catch(() => {}); kaCtx = null; } return; }
      if (!kaCtx || kaCtx.state !== 'running' || kaStarted) return;
      const o = kaCtx.createOscillator(), g = kaCtx.createGain();
      o.frequency.value = 30; g.gain.value = 0.0006;
      o.connect(g); g.connect(kaCtx.destination);
      o.start();
      kaStarted = true;
    } catch (e) {}
  }
  ['pointerdown', 'keydown'].forEach((t) => window.addEventListener(t, (e) => {
    if (!e.isTrusted || !cfg.enabled || !cfg.keepAwake) return;
    const C = window.AudioContext || window.webkitAudioContext;
    if (!C) return;
    try {
      if (!kaCtx) kaCtx = new C();
      if (kaCtx.state === 'running') silentAudio(true);
      else kaCtx.resume().then(() => silentAudio(true)).catch(() => {});
    } catch (err) {}
  }, true));

  /* ───────────── v3: LỌC · GIỚI HẠN · THÔNG BÁO · LỊCH SỬ · TỰ PHỤC HỒI · HẸN GIỜ ───────────── */
  const VERSION = '5.1.0';
  const pageId = () => location.pathname.split('/')[1] || 'pancake';

  // --- lịch sử ---
  const HKEY = 'pk_autoclaim_hist_v1';
  let hist = []; try { hist = JSON.parse(localStorage.getItem(HKEY) || '[]'); } catch (e) {}
  // v4.3: ghi lịch sử TRỄ 400ms (gộp nhiều dòng 1 lần) để không làm chậm data kế tiếp. Số trong bộ nhớ cập nhật ngay; F5/đóng tab vẫn được ghi đủ.
  const histQ = []; let histT = 0, statT = 0;
  function flushHist() {
    clearTimeout(histT); histT = 0;
    if (!histQ.length) return;
    let s = []; try { s = JSON.parse(localStorage.getItem(HKEY) || '[]'); } catch (x) {}
    s.push(...histQ); histQ.length = 0;
    if (s.length > 1500) s = s.slice(-1500);
    hist = s;
    try { localStorage.setItem(HKEY, JSON.stringify(hist)); } catch (x) {}
  }
  function record(e) {
    e.t = Date.now(); e.page = pageId(); hist.push(e); histQ.push(e);
    if (!histT) histT = setTimeout(flushHist, 400);
    if (!statT) statT = setTimeout(() => { statT = 0; renderStats(); }, 250);
  }
  const flushAll = () => { try { flushLogs(); flushHist(); } catch (e) {} };
  window.addEventListener('pagehide', flushAll);
  window.addEventListener('beforeunload', flushAll);
  function setWinner(key) {   // đọc tên/ảnh người đã nhận từ avatar nhỏ của hàng đó (nếu Pancake có ghi)
    flushHist();
    const r = getRows().find(x => x.key === key); if (!r) return;
    const av = assigneeAvatar(r.row); if (!av) return;
    const w = (av.getAttribute('alt') || av.getAttribute('title') || '').trim(); if (!w) return;
    try { hist = JSON.parse(localStorage.getItem(HKEY) || '[]'); } catch (x) {}
    for (let i = hist.length - 1; i >= 0; i--) if (hist[i].r === 'taken' && hist[i].name === key && !hist[i].winner) { hist[i].winner = w; break; }
    try { localStorage.setItem(HKEY, JSON.stringify(hist)); } catch (x) {}
    renderStats();
  }
  function renderStats() {
    const el = $('#stTxt'); if (!el) return;
    const t0 = new Date().setHours(0, 0, 0, 0);
    const d = hist.filter(h => h.t >= t0);
    const c = (r) => d.filter(h => h.r === r).length;
    const oks = d.filter(h => h.r === 'ok' && h.ms);
    const avg = oks.length ? Math.round(oks.reduce((a, h) => a + h.ms, 0) / oks.length) : 0;
    const best = oks.length ? Math.min(...oks.map(h => h.ms)) : 0;
    const win = {}; d.filter(h => h.r === 'taken' && h.winner).forEach(h => { win[h.winner] = (win[h.winner] || 0) + 1; });
    const top = Object.entries(win).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k, v]) => k + '(' + v + ')').join(', ');
    const hrs = {}; d.filter(h => h.r === 'taken').forEach(h => { const k = new Date(h.t).getHours(); hrs[k] = (hrs[k] || 0) + 1; });
    const bad = Object.entries(hrs).sort((a, b) => b[1] - a[1])[0];
    const L = $('#stList');
    if (L) {
      const pg = pageId(), seen = new Set(), got = [];
      d.filter(h => h.r === 'ok' && (h.page || '') === pg).forEach(h => { if (!seen.has(h.name)) { seen.add(h.name); got.push(h); } });
      const hm = (t) => new Date(t).toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit' });
      L.style.cssText = 'white-space:pre-line;max-height:150px;overflow:auto;margin-top:6px';
      L.textContent = got.length ? 'Data đã nhận hôm nay (page này):\n' + got.map((h, i) => (i + 1) + '. ' + hm(h.t) + ' · ' + (h.name || '(không tên)')).join('\n') : '';
    }
    el.style.whiteSpace = 'pre-line';
    el.textContent = `Nhận: ${c('ok')} · Thua: ${c('taken')} · Lỗi: ${c('fail') + c('lost')}\nTB bấm: ${avg}ms · Nhanh nhất: ${best}ms\nHay thua: ${top || '—'}\nGiờ hay thua nhất: ${bad ? bad[0] + 'h (' + bad[1] + ' lần)' : '—'}`;
  }
  // v4 · BÁO CÁO CUỐI NGÀY: liệt kê TÊN từng data đã nhận / bị thua trong ngày (theo page của tab này)
  function buildReport() {
    flushHist();
    try { hist = JSON.parse(localStorage.getItem(HKEY) || '[]'); } catch (x) {}
    const t0 = new Date().setHours(0, 0, 0, 0), pg = pageId();
    const d = hist.filter(h => h.t >= t0 && (h.page || '') === pg);
    const hm = (t) => new Date(t).toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit' });
    const uniq = (arr) => { const s = new Set(); return arr.filter(h => { const k = h.name || ''; if (s.has(k)) return false; s.add(k); return true; }); };
    const got = uniq(d.filter(h => h.r === 'ok'));
    const gotNames = new Set(got.map(h => h.name));
    const lost = uniq(d.filter(h => h.r === 'taken' && !gotNames.has(h.name)));
    const fail = uniq(d.filter(h => (h.r === 'fail' || h.r === 'lost') && !gotNames.has(h.name)));
    const L = [];
    L.push('BÁO CÁO NHẬN DATA · page ' + pg + (teamOn() ? ' · máy ' + teamMe() + '/' + teamN() : '') + ' · ' + new Date().toLocaleDateString('vi-VN'));
    L.push('Đã nhận: ' + got.length + ' · Thua: ' + lost.length + ' · Lỗi: ' + fail.length);
    if (teamOn()) L.push('Trong đó nhận thay máy khác (quá thời gian chờ): ' + got.filter(h => h.assist).length);
    L.push('', 'DATA ĐÃ NHẬN (' + got.length + '):');
    got.length ? got.forEach((h, i) => L.push((i + 1) + '. ' + hm(h.t) + ' · ' + (h.name || '(không tên)') + (h.ms ? ' · ' + h.ms + 'ms' : ''))) : L.push('(chưa có)');
    if (lost.length) { L.push('', 'DATA THUA (đã có người nhận trước):'); lost.forEach((h, i) => L.push((i + 1) + '. ' + hm(h.t) + ' · ' + (h.name || '(không tên)') + (h.winner ? ' → ' + h.winner : ''))); }
    if (fail.length) { L.push('', 'DATA LỖI (không mở/nhận được):'); fail.forEach((h, i) => L.push((i + 1) + '. ' + hm(h.t) + ' · ' + (h.name || '(không tên)'))); }
    return L.join('\n');
  }
  function sendText(text) {
    // Telegram chỉ khi người dùng tắt mục "Tắt hẳn Telegram"
    if (cfg.tgOff === false && cfg.tgToken && cfg.tgChat) {
      const parts = []; let cur = '';
      text.split('\n').forEach((l) => { if ((cur + l).length > 3200) { parts.push(cur); cur = ''; } cur += l + '\n'; });
      if (cur.trim()) parts.push(cur);
      parts.forEach((p, i) => setTimeout(() => {
        try { fetch('https://api.telegram.org/bot' + cfg.tgToken + '/sendMessage', { method: 'POST', mode: 'no-cors', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ chat_id: cfg.tgChat, text: p }).toString(), keepalive: true }).catch(() => {}); } catch (e) {}
      }, i * 500));
    }
    if (cfg.webhook) {
      try {
        const payload = buildStructuredReport();
        fetch(cfg.webhook, {
          method: 'POST',
          mode: 'no-cors',
          headers: { 'Content-Type': 'text/plain;charset=utf-8' },
          body: JSON.stringify(payload),
          keepalive: true
        }).catch(() => {});
      } catch (e) {}
    }
    return 1;
  }

  function buildStructuredReport() {
    flushHist();
    try { hist = JSON.parse(localStorage.getItem(HKEY) || '[]'); } catch (x) {}
    const t0 = new Date().setHours(0, 0, 0, 0), pg = pageId();
    const d = hist.filter(h => h.t >= t0 && (h.page || '') === pg);
    const hm = (t) => new Date(t).toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit' });
    const reports = d.filter(h => h.r === 'ok' || h.r === 'taken' || h.r === 'fail' || h.r === 'lost').map(h => ({
      date: new Date().toISOString().slice(0, 10),
      time: hm(h.t),
      machineId: String(teamMe()),
      sellerName: localStorage.getItem('pk_seller_name_v1') || ('Máy ' + teamMe()),
      page: pg,
      customer: h.name || '(không tên)',
      status: ({ ok: 'nhận', taken: 'thua', fail: 'lỗi', lost: 'lỗi' })[h.r] || h.r,
      ms: h.ms || '',
      note: h.assist ? ('nhận thay máy ' + h.assist) : (h.winner ? ('thua → ' + h.winner) : ''),
      source: 'pancake-autoclaim'
    }));
    return { kind: 'pk_daily_report', version: VERSION, reports, rows: reports, generated: new Date().toISOString(), date: new Date().toISOString().slice(0, 10), machineId: String(teamMe()), sellerName: localStorage.getItem('pk_seller_name_v1') || ('Máy ' + teamMe()), machine: teamMe() };
  }
  function exportCsv() {
    const rows = [['thoi_gian', 'page', 'ket_qua', 'khach', 'ms', 'nguoi_thang']];
    hist.forEach(h => rows.push([new Date(h.t).toLocaleString('vi-VN'), h.page || '', h.r, h.name || '', h.ms || '', h.winner || '']));
    const csv = '\ufeff' + rows.map(r => r.map(x => '"' + String(x).replace(/"/g, '""') + '"').join(',')).join('\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
    a.download = 'pancake-autoclaim-' + new Date().toISOString().slice(0, 10) + '.csv';
    a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }

  // --- lọc & giới hạn ---
  const words = (t) => (t || '').toLowerCase().split(/[,;\n]+/).map(x => x.trim()).filter(Boolean);
  function wordHit(name, preview, raw) {
    const quoted = raw.length >= 2 && raw.charAt(0) === '"' && raw.charAt(raw.length - 1) === '"';
    const w = (quoted ? raw.slice(1, -1) : raw).trim().toLowerCase();
    if (!w) return false;
    if (!quoted && w.length < 4) {
      try {
        const re = new RegExp('(^|[^\\p{L}\\p{N}])' + w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[^\\p{L}\\p{N}])', 'iu');
        return re.test(name);
      } catch (e) { return name.toLowerCase() === w; }
    }
    return (name + '\n' + preview).toLowerCase().includes(w);
  }
  function passFilter(r) {
    const name = String(r.key || '');
    const preview = String(r.txt || '').split(name).join(' ');
    const bw = words(cfg.blockWords); if (bw.some(w => wordHit(name, preview, w))) return false;
    const aw = words(cfg.allowWords); if (aw.length && !aw.some(w => wordHit(name, preview, w))) return false;
    return true;
  }
  /* ───────────── v4.3 · CHIA DATA GIỮA CÁC MÁY TRONG TEAM ─────────────
     Không cần máy chủ: mọi máy cùng tính "băm" từ TÊN KHÁCH nên cùng ra 1 kết quả → biết data này THUỘC MÁY SỐ MẤY.
     Máy chủ phần bấm nhận ngay. Máy khác chỉ nhận THAY khi data vẫn chưa có chủ sau (thứ hạng × teamWaitMs):
     máy tắt / treo / hết giới hạn thì data không bị bỏ rơi. */
  const hash32 = (s) => {
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193); }
    h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35); h ^= h >>> 16;
    return h >>> 0;
  };
  const teamKey = (s) => String(s || '').normalize('NFC').toLowerCase().replace(/\s+/g, ' ').trim();
  const teamN = () => Math.min(20, Math.max(1, Math.floor(+cfg.teamN) || 1));
  const teamMe = () => Math.min(teamN(), Math.max(1, Math.floor(+cfg.teamMe) || 1));
  const teamOn = () => !!cfg.teamOn && teamN() > 1;
  const ownerOf = (name) => hash32(teamKey(name)) % teamN();   // 0-based
  const firstSeen = new Map();   // tên khách → thời điểm máy này thấy data đó chưa có chủ
  function stampSeen(rows) {
    const n = performance.now();
    for (const e of rows) { if (!e.unassigned) continue; const k = teamKey(e.key); if (k && !firstSeen.has(k)) firstSeen.set(k, n); }
    if (firstSeen.size > 100) for (const [k, t] of firstSeen) if (n - t > 600000) firstSeen.delete(k);
  }
  const teamWait = () => { const base = +cfg.teamWaitMs || 0; return cfg.teamAuto === false ? base : Math.max(base, Math.round(openEwma * 1.4 + 200)); };
  function myTurn(r) {
    r.rank = 0; r.owner = 0; r.left = 0;
    if (!teamOn()) return true;
    const k = teamKey(r.key); if (!k) return true;   // không đọc được tên → không chia được, ai nhanh người đó
    const N = teamN(), owner = hash32(k) % N, rank = (teamMe() - 1 - owner + N) % N, w = teamWait();
    r.owner = owner + 1; r.rank = rank;
    if (rank === 0) return true;
    const t = firstSeen.get(k);
    r.left = t == null ? rank * w : rank * w - (performance.now() - t);   // ms còn phải nhường
    return r.left <= 0;
  }

  let capNotified = false;
  function underCap() {
    if (!cfg.maxHour && !cfg.maxDay) return true;
    const n = Date.now(), day0 = new Date().setHours(0, 0, 0, 0);
    let h = 0, dd = 0;
    // Chỉ tính khi nhận thành công (r === 'ok') để team dễ hiểu và không bị trừ quota khi bấm hụt
    for (const e of hist) { if (e.r !== 'ok') continue; if (e.t > n - 3600e3) h++; if (e.t >= day0) dd++; }
    const hit = (cfg.maxHour > 0 && h >= cfg.maxHour) || (cfg.maxDay > 0 && dd >= cfg.maxDay);
    if (hit && !capNotified) { capNotified = true; log('⏹ Đạt giới hạn số data → tạm ngưng nhận', 'no'); notify('Đạt giới hạn số data (giờ/ngày) → tool tạm ngưng nhận', 'err'); }
    if (!hit) capNotified = false;
    return !hit;
  }

  // --- thông báo ---
  function pingUrl(u) { try { fetch(u, { mode: 'no-cors', keepalive: true }).catch(() => { new Image().src = u; }); } catch (e) { try { new Image().src = u; } catch (x) {} } }
  function notify(msg, kind) {
    if (kind === 'ok' && !cfg.notifyOk) return;
    if (kind === 'err' && !cfg.notifyErr) return;
    if (kind === 'lost' && !cfg.notifyLost) return;
    const text = `[Pancake Auto Claim · ${pageId()}${teamOn() ? ' · máy ' + teamMe() : ''}] ${msg}`;
    try { if (cfg.desktopNotify && Notification.permission === 'granted') new Notification('Pancake Auto Claim', { body: msg }); } catch (e) {}
    if (cfg.tgOff === false && cfg.tgToken && cfg.tgChat) pingUrl(`https://api.telegram.org/bot${cfg.tgToken}/sendMessage?chat_id=${encodeURIComponent(cfg.tgChat)}&text=${encodeURIComponent(text)}`);
  }

  // --- tự kiểm tra khi bật ---
  function selfCheck() {
    if (!paneInfo()) return log('⚠ Chưa có vùng danh sách — bấm ② trước.', 'no');
    const rows = getRows();
    log(`Tự kiểm tra: vùng danh sách OK · thấy ${rows.length} hàng (${rows.filter(r => r.unassigned).length} chưa có chủ) · nút nhận: ${(cfg.claimBtn || cfg.claimIcon) ? 'đã hiệu chỉnh' : 'CHƯA — bấm ①'}`, (cfg.claimBtn ? 'ok' : 'no'));
  }

  // --- tự phục hồi ---
  let wsClosedAt = 0, lastWsMsg = Date.now(), offlineNotified = false, loginNotified = false, paneMissSince = 0;
  window.addEventListener('pk-ws', (e) => {
    if (e.detail === 'open') wsClosedAt = 0; else wsClosedAt = Date.now();
  });
  window.addEventListener('offline', () => log('⚠ Mất mạng', 'no'));
  window.addEventListener('online', () => { log('Có mạng lại', 'ok'); notify('Đã có mạng lại', 'info'); });
  function canReload() {
    let list = []; try { list = JSON.parse(sessionStorage.getItem('pk_rl') || '[]').filter(t => Date.now() - t < 3600e3); } catch (e) {}
    return list.length < 20 && (!list.length || Date.now() - list[list.length - 1] > 20e3);
  }
  let healTries = 0;
  function heal(why) {
    if (!cfg.healOn) { log('Có sự cố nhưng tự cứu đang tắt: ' + why, 'no'); return; }
    const max = Math.max(1, Math.floor(+cfg.healMaxTries) || 3);
    healTries++;
    if (healTries > max) {
      cfg.enabled = false; save();
      log('Tạm dừng do lỗi — đã tự cứu ' + max + ' lần. Bấm Bật nhận khách khi Pancake ổn lại.', 'no');
      notify('Tạm dừng do lỗi sau ' + max + ' lần tự cứu', 'err');
      render();
      return;
    }
    log('Đang tự phục hồi (lần ' + healTries + '/' + max + '): ' + why, 'no');
    notify('Đang tự phục hồi (lần ' + healTries + '/' + max + ')', 'err');
    if (!canReload()) return;
    try { const l = JSON.parse(sessionStorage.getItem('pk_rl') || '[]'); l.push(Date.now()); sessionStorage.setItem('pk_rl', JSON.stringify(l)); } catch (e) {}
    setTimeout(() => { if (!busy) location.reload(); }, 900);
  }
  // v4 · TỰ SỬA vùng danh sách: selector cũ hỏng (Pancake vẽ lại giao diện) → tìm lại bằng toạ độ đã lưu, không cần F5
  function repairPane() {
    if (!cfg.geo) return false;
    try {
      const g = cfg.geo;
      const leaf = document.elementFromPoint(g.l + g.w / 2, g.t + Math.min(g.h / 2, 160));
      if (!leaf || leaf === document.body || leaf === document.documentElement || host.contains(leaf)) return false;
      let e = leaf, pane = null;
      while (e && e !== document.body) {
        const r = e.getBoundingClientRect();
        if (r.height >= 250 && r.width >= 180 && r.width <= 650) { pane = e; break; }
        e = e.parentElement;
      }
      if (!pane) return false;
      const pr = pane.getBoundingClientRect();
      if (Math.abs(pr.left - g.l) > 60 || Math.abs(pr.width - g.w) > 80) return false;
      cfg.pane = uniqueSelector(pane); save(); btnEl = null;
      log('🔧 Vùng danh sách đổi cấu trúc → đã tự tìm lại và lưu (không cần F5)', 'ok');
      return true;
    } catch (e) { return false; }
  }
  const loadedAt = Date.now();
  setInterval(() => {
    if (!cfg.enabled) return;
    const n = Date.now();
    if (busy && busySince && performance.now() - busySince > 15000) { busy = false; log('🔧 Gỡ kẹt: 1 lượt xử lý quá 15 giây', 'no'); }
    if (!navigator.onLine) { if (!offlineNotified) { offlineNotified = true; notify('Máy đang mất mạng — tool không nhận được data', 'err'); } return; }
    offlineNotified = false;
    const pwd = [...document.querySelectorAll('input[type="password"]')].some(visible);
    if (pwd) { if (!loginNotified) { loginNotified = true; log('⚠ Pancake đang ở trang đăng nhập', 'no'); notify('Pancake yêu cầu đăng nhập lại — tool không nhận được data', 'err'); } return; }
    loginNotified = false;
    if (cfg.pane && !q(cfg.pane)) {
      if (repairPane()) paneMissSince = 0;
      else if (!paneMissSince) paneMissSince = n;
      else if (n - paneMissSince > (cfg.paneLostSec || 12) * 1000) { paneMissSince = n; heal('mất vùng danh sách hơn ' + (cfg.paneLostSec || 12) + ' giây (có thể đã đăng xuất / đổi giao diện)'); }
    } else paneMissSince = 0;
    if (wsClosedAt && n - wsClosedAt > (cfg.wsLostSec || 10) * 1000) { wsClosedAt = n; heal('mất kết nối realtime hơn ' + (cfg.wsLostSec || 10) + ' giây'); }
    // F5 định kỳ lúc rảnh để Pancake luôn "tươi" (không có data đang xử lý, không có tín hiệu realtime trong vài giây gần đây)
    if (cfg.autoReloadMin > 0 && !busy && !pending.length && n - loadedAt > cfg.autoReloadMin * 60000 && performance.now() > burstUntil + 5000 && canReload()) {
      try { const l = JSON.parse(sessionStorage.getItem('pk_rl') || '[]'); l.push(n); sessionStorage.setItem('pk_rl', JSON.stringify(l)); } catch (e) {}
      log('🔄 F5 định kỳ ' + cfg.autoReloadMin + ' phút (lúc rảnh) để làm mới Pancake'); setTimeout(() => { if (!busy) location.reload(); }, 300); return;
    }
    if (stats.sig > 0 && cfg.healMinutes > 0 && n - lastWsMsg > cfg.healMinutes * 60000) { lastWsMsg = n; heal('không có tín hiệu realtime ' + cfg.healMinutes + ' phút'); }
  }, 2000);

  // --- hẹn giờ + tạm dừng ---
  let pausedUntil = 0; try { pausedUntil = +sessionStorage.getItem('pk_pause') || 0; } catch (e) {}
  const toMin = (t) => { const [h, m] = (t || '0:0').split(':').map(Number); return (h || 0) * 60 + (m || 0); };
  function inWindow() {
    const d = new Date(), m = d.getHours() * 60 + d.getMinutes(), a = toMin(cfg.schedStart), b = toMin(cfg.schedEnd);
    return a <= b ? (m >= a && m < b) : (m >= a || m < b);
  }
  let lastIn = null;
  setInterval(() => {
    if (pausedUntil && Date.now() > pausedUntil) { pausedUntil = 0; try { sessionStorage.removeItem('pk_pause'); } catch (e) {} toggle(true); log('Hết thời gian tạm dừng → tự chạy lại', 'ok'); return; }
    if (!cfg.schedOn || pausedUntil) return;
    const w = inWindow();
    if (lastIn === null) { lastIn = w; if (w !== cfg.enabled) { toggle(w); } return; }
    if (w !== lastIn) { lastIn = w; toggle(w); notify(w ? 'Đến giờ → tự BẬT nhận khách' : 'Hết giờ → tự TẮT nhận khách', 'info'); }
  }, 15000);

  // --- ghi request (phục vụ tăng tốc) ---
  const net = [];
  window.addEventListener('pk-net', (e) => { try { net.push(JSON.parse(e.detail)); if (net.length > 300) net.shift(); } catch (x) {} });
  // v5 · TỰ GHI MẪU REQUEST mỗi lần tool nhận khách (che token, giữ 3 lần gần nhất) để làm chế độ gọi thẳng máy chủ
  const CLAIMSMP_KEY = 'pk_claim_samples_v1';
  let autoT = 0, autoAt = 0;
  function autoRecBegin() {
    if (recT || autoT) return;
    autoAt = Date.now() - 30; window.dispatchEvent(new CustomEvent('pk-rec', { detail: 'on' }));
    autoT = setTimeout(() => {
      autoT = 0; window.dispatchEvent(new CustomEvent('pk-rec', { detail: 'off' }));
      const items = net.filter(x => x.t >= autoAt);
      const sends = items.filter(x => x.k !== 'ws-recv'), recvs = items.filter(x => x.k === 'ws-recv').slice(0, 6);
      if (!sends.length) return;
      try { const a = JSON.parse(localStorage.getItem(CLAIMSMP_KEY) || '[]'); a.push({ t: Date.now(), page: pageId(), items: [...sends, ...recvs] }); localStorage.setItem(CLAIMSMP_KEY, JSON.stringify(a.slice(-3))); } catch (e) {}
      smpStatus();
    }, 1800);
  }
  function smpStatus() {
    const e = $('#smpTxt'); if (!e) return;
    let n = 0; try { n = JSON.parse(localStorage.getItem(CLAIMSMP_KEY) || '[]').length; } catch (x) {}
    e.textContent = n ? 'Đã tự ghi ' + n + ' mẫu từ các lần tool nhận khách.' : 'Chưa có mẫu. Tool tự ghi sau lần nhận khách đầu tiên.';
  }
  function copyText(t) {
    return (navigator.clipboard ? navigator.clipboard.writeText(t) : Promise.reject()).catch(() => {
      const ta = document.createElement('textarea'); ta.value = t; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
    });
  }

  /* ───────────── CONTROLS ───────────── */
  function toggle(force) {
    const want = force == null ? !cfg.enabled : force;
    if (want) {
      if (!cfg.claimBtn || !(cfg.pane || cfg.listItem)) return log('Cần hiệu chỉnh ① nút nhận và ② danh sách trước.', 'no');
      if (cfg.guard && !cfg.claimSig) return log('Hãy chọn lại ① nút nhận để lưu trạng thái.', 'no');
    }
    cfg.enabled = want; save(); render();
    if (want) { healTries = 0; pausedUntil = 0; try { sessionStorage.removeItem('pk_pause'); } catch (e) {} startedAt = Date.now(); hinted = false; keepAwake(); selfCheck(); } else releaseAwake();
    log(want ? 'ĐANG CHẠY — canh data mới…' : 'Đã tắt');
    if (want) pump();
  }
  $('#tg').onclick = () => toggle();
  window.addEventListener('keydown', (e) => { if (e.altKey && (e.key === 'q' || e.key === 'Q')) { e.preventDefault(); toggle(); } }, true);
  $('#min').onclick = () => $('#p').classList.toggle('hide');
  $('#eSave').onclick = () => {
    cfg.claimBtn = $('#eBtn').value.trim(); cfg.listItem = $('#eList').value.trim();
    cfg.guard = $('#eGuard').checked; cfg.sound = $('#eSound').checked; cfg.turbo = $('#eTurbo').checked; cfg.autoTop = $('#eTop').checked; cfg.keepAwake = $('#eAwake').checked;
    cfg.cooldownMs = Math.max(5, +$('#eCd').value || 30) * 1000;
    save(); render(); log('Đã lưu cài đặt', 'ok');
  };
  $('#eReset').onclick = () => { cfg = { ...DEF }; save(); render(); log('Đã xoá hiệu chỉnh'); };

  // GIAO DIỆN: kéo di chuyển · kéo mép trái chỉnh độ rộng · A−/A+ đổi cỡ · ◐ sáng/tối · tất cả được nhớ sau F5
  function fitHeight() {
    const p = $('#p'), b = p && p.querySelector('.b'); if (!b) return;
    const top = cfg.uiY != null ? cfg.uiY : 18, hh = $('#hd').offsetHeight || 60;
    b.style.maxHeight = Math.max(160, innerHeight - top - hh - 22) + 'px';
  }
  function applyUI() {
    const p = $('#p'); if (!p) return;
    const sc = Math.min(1.7, Math.max(0.75, +cfg.uiS || 1));
    p.style.setProperty('--s', sc);
    if (!cfg.skin52) { cfg.theme = 'light'; cfg.skin52 = 1; save(); }
    p.classList.toggle('light', cfg.theme === 'light');
    p.classList.toggle('fx', !!cfg.fx);
    const w = Math.min(Math.max(240, innerWidth - 16), cfg.uiW > 0 ? cfg.uiW : Math.round(380 * sc));
    p.style.width = w + 'px';
    if (cfg.uiX != null && cfg.uiY != null) {
      p.style.left = Math.min(Math.max(0, cfg.uiX), Math.max(0, innerWidth - w)) + 'px';
      p.style.top = Math.min(Math.max(0, cfg.uiY), Math.max(0, innerHeight - 70)) + 'px';
      p.style.right = 'auto'; p.style.bottom = 'auto';
    } else { p.style.left = p.style.top = p.style.right = p.style.bottom = ''; }
    fitHeight();
  }
  window.addEventListener('resize', applyUI);
  (() => {
    const p = $('#p'), h = $('#hd'), rz = $('#rz'); let drag = null, rs = null;
    h.addEventListener('pointerdown', (e) => {
      if (e.target.closest('button')) return;
      const r = p.getBoundingClientRect(); drag = { dx: e.clientX - r.left, dy: e.clientY - r.top };
      try { h.setPointerCapture(e.pointerId); } catch (x) {} e.preventDefault();
    });
    h.addEventListener('pointermove', (e) => {
      if (!drag) return;
      const w = p.getBoundingClientRect().width;
      cfg.uiX = Math.round(Math.min(Math.max(0, e.clientX - drag.dx), Math.max(0, innerWidth - w)));
      cfg.uiY = Math.round(Math.min(Math.max(0, e.clientY - drag.dy), Math.max(0, innerHeight - 70)));
      applyUI();
    });
    const endDrag = () => { if (drag) { drag = null; save(); } };
    h.addEventListener('pointerup', endDrag); h.addEventListener('pointercancel', endDrag);
    h.addEventListener('dblclick', (e) => { if (e.target.closest('button')) return; cfg.uiX = cfg.uiY = null; save(); applyUI(); });
    rz.addEventListener('pointerdown', (e) => {
      const r = p.getBoundingClientRect(); rs = { right: r.right, top: r.top };
      try { rz.setPointerCapture(e.pointerId); } catch (x) {} e.preventDefault();
    });
    rz.addEventListener('pointermove', (e) => {
      if (!rs) return;
      const nl = Math.min(Math.max(0, e.clientX), rs.right - 240), w = Math.min(rs.right - nl, 820);
      cfg.uiW = Math.round(w); cfg.uiX = Math.round(rs.right - w); cfg.uiY = Math.round(rs.top);
      applyUI();
    });
    const endRs = () => { if (rs) { rs = null; save(); } };
    rz.addEventListener('pointerup', endRs); rz.addEventListener('pointercancel', endRs);
    rz.addEventListener('dblclick', () => { cfg.uiW = 0; save(); applyUI(); });
    const scale = (d) => { cfg.uiS = Math.round(Math.min(1.7, Math.max(0.75, (+cfg.uiS || 1) + d)) * 100) / 100; cfg.uiW = 0; save(); applyUI(); log('Cỡ giao diện: ' + Math.round(cfg.uiS * 100) + '%'); };
    $('#aDn').onclick = () => scale(-0.1); $('#aUp').onclick = () => scale(0.1);
    $('#theme').onclick = () => { cfg.theme = cfg.theme === 'light' ? 'dark' : 'light'; cfg.skin52 = 1; save(); applyUI(); };
    const gift = $('#giftBtn'); if (gift) gift.onclick = (e) => { e.stopPropagation(); if (window.__pkShowMeme) window.__pkShowMeme(); };
    const lockBtn = $('#lockBtn'); if (lockBtn) lockBtn.onclick = () => { if (window.__pkLock) window.__pkLock(); };
    const pinBtn = $('#pinBtn'); if (pinBtn) pinBtn.onclick = () => { if (window.__pkNewPin) window.__pkNewPin(); };
    function paintAv() {
      const btn = $('#avBtn'); if (!btn) return;
      const name = localStorage.getItem('pk_seller_name_v1') || '';
      const data = localStorage.getItem('pk_seller_avatar_v1') || '';
      btn.replaceChildren();
      if (data) { const img = document.createElement('img'); img.src = data; img.alt = ''; btn.appendChild(img); }
      else btn.textContent = (name || 'S').slice(0, 1).toUpperCase();
      const inp = $('#avName'); if (inp && root.activeElement !== inp) inp.value = name;
    }
    paintAv();
    $('#avMenu').onclick = (e) => e.stopPropagation();
    $('#avBtn').onclick = (e) => { e.stopPropagation(); $('#avMenu').classList.toggle('open'); };
    $('#avSave').onclick = () => {
      const name = $('#avName').value.trim();
      localStorage.setItem('pk_seller_name_v1', name);
      paintAv(); $('#avMenu').classList.remove('open');
      log('Đã lưu hồ sơ' + (name ? ': ' + name : ''), 'ok');
    };
    $('#avPick').onclick = () => $('#avFile').click();
    $('#avFile').onchange = (e) => {
      const file = e.target.files && e.target.files[0]; e.target.value = ''; if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        const img = new Image();
        img.onload = () => {
          const c = document.createElement('canvas'); c.width = 128; c.height = 128;
          const ctx = c.getContext('2d'); const min = Math.min(img.width, img.height);
          ctx.drawImage(img, (img.width - min) / 2, (img.height - min) / 2, min, min, 0, 0, 128, 128);
          localStorage.setItem('pk_seller_avatar_v1', c.toDataURL('image/jpeg', 0.85));
          paintAv(); $('#avMenu').classList.remove('open');
          log('Đã cập nhật ảnh đại diện', 'ok');
        };
        img.src = String(reader.result || '');
      };
      reader.readAsDataURL(file);
    };
    root.addEventListener('click', (e) => { const w = $('#avWrap'); if (w && !w.contains(e.target)) $('#avMenu').classList.remove('open'); });
    $('#cpLog').onclick = () => {
      flushLogs();
      try { const t = JSON.parse(localStorage.getItem(LKEY) || '[]').filter(x => x.p === LPAGE).map(x => new Date(x.t).toLocaleString('vi-VN') + '  ' + x.m).join('\n'); copyText(t).then(() => log('Đã sao chép toàn bộ nhật ký', 'ok')); } catch (e) {}
    };
    $('#clrLog').onclick = () => {
      flushLogs();
      try { localStorage.setItem(LKEY, JSON.stringify(JSON.parse(localStorage.getItem(LKEY) || '[]').filter(x => x.p !== LPAGE))); } catch (e) {}
      $('#log').textContent = ''; logCount();
    };
  })();

  // ---- điều khiển v3 ----
  function syncFields() {
    root.querySelectorAll('[data-k]').forEach((el) => {
      if (root.activeElement === el) return;
      const k = el.dataset.k;
      if (el.type === 'checkbox') el.checked = !!cfg[k]; else el.value = cfg[k] == null ? '' : cfg[k];
    });
  }
  root.querySelectorAll('[data-k]').forEach((el) => {
    el.addEventListener('change', () => {
      const k = el.dataset.k;
      if (el.type === 'checkbox') cfg[k] = el.checked;
      else if (el.dataset.t === 'num') cfg[k] = Math.max(0, +el.value || 0);
      else cfg[k] = el.value.trim();
      if (k === 'teamN') cfg.teamN = Math.min(20, Math.max(1, Math.floor(cfg.teamN) || 1));
      if (k === 'teamMe') cfg.teamMe = Math.max(1, Math.floor(cfg.teamMe) || 1);
      if (k === 'teamWaitMs') cfg.teamWaitMs = Math.min(10000, cfg.teamWaitMs);
      save();
      if (k.startsWith('team')) { firstSeen.clear(); render(); }
      if (k === 'fx') applyUI();
      if (k === 'desktopNotify' && el.checked) { try { Notification.requestPermission(); } catch (e) {} }
    });
  });
  $('#pause').onclick = () => { pausedUntil = Date.now() + 30 * 60e3; try { sessionStorage.setItem('pk_pause', String(pausedUntil)); } catch (e) {} toggle(false); log('⏸ Tạm dừng 30 phút (tự chạy lại sau đó)'); };
  $('#stop').onclick = () => { pausedUntil = 0; try { sessionStorage.removeItem('pk_pause'); } catch (e) {} toggle(false); };
  $('#nTest').onclick = () => { notify('Thông báo thử ✔ — nếu bạn thấy tin này là đã cấu hình đúng', 'info'); log('Đã gửi thông báo thử (kiểm tra Telegram / webhook / màn hình)'); };
  $('#tmTest').onclick = () => {
    const rows = getRows(10);
    if (!rows.length) return log('Chưa thấy hàng nào trong danh sách để thử (bỏ tạm bộ lọc "Không gán" hoặc chờ có data).', 'no');
    log('Cách chia: tổng ' + teamN() + ' máy' + (teamOn() ? ', bạn là máy ' + teamMe() : ' (chia đang TẮT)') + '. Cùng 1 tên khách thì MỌI máy phải ra CÙNG số máy chủ phần:');
    rows.slice(0, 8).forEach(r => log('   "' + (r.key || '(không đọc được tên)') + '" → máy ' + (r.key ? ownerOf(r.key) + 1 : '?') + (r.unassigned ? '' : ' (đã có chủ)')));
  };
  $('#csv').onclick = exportCsv;
  $('#rpt').onclick = () => { const t = buildReport(); $('#rptBox').value = t; copyText(t); log('Đã tạo báo cáo hôm nay và copy vào clipboard', 'ok'); };
  $('#rptSend').onclick = () => {
    if (!(cfg.tgToken && cfg.tgChat) && !cfg.webhook) return log('Chưa nhập Telegram token + chat id (hoặc webhook) ở mục Thông báo.', 'no');
    const t = buildReport(); $('#rptBox').value = t; const n = sendText(t); log('Đã gửi báo cáo (' + n + ' tin)', 'ok');
  };
  // tự gửi báo cáo cuối ngày 1 lần/ngày/page (nhiều tab cùng page không gửi trùng)
  setInterval(() => {
    if (!cfg.reportOn) return;
    const now = new Date(); if (now.getHours() * 60 + now.getMinutes() < toMin(cfg.reportTime)) return;
    const key = 'pk_rep_' + pageId() + '_' + now.getFullYear() + (now.getMonth() + 1) + now.getDate();
    try { if (localStorage.getItem(key)) return; localStorage.setItem(key, '1'); } catch (e) { return; }
    if (!(cfg.tgToken && cfg.tgChat) && !cfg.webhook) return log('⏰ Đến giờ báo cáo cuối ngày nhưng chưa cài Telegram/webhook — bấm "Báo cáo cuối ngày" để xem và copy.', 'no');
    const n = sendText(buildReport()); log('⏰ Đã tự gửi báo cáo cuối ngày (' + n + ' tin)', 'ok');
  }, 30000);
  $('#clrH').onclick = () => { histQ.length = 0; hist = []; try { localStorage.removeItem(HKEY); } catch (e) {} stats.ok = 0; stats.miss = 0; stats.ms = null; stats.best = null; render(); renderStats(); log('Đã xoá lịch sử thống kê'); };
  const SHARE_KEYS = ['blockWords', 'allowWords', 'schedOn', 'schedStart', 'schedEnd', 'webhook'];
  $('#cExp').onclick = () => {
    const shared = {};
    SHARE_KEYS.forEach(k => { shared[k] = cfg[k]; });
    const t = JSON.stringify({ kind: 'pk-shared', v: VERSION, shared }, null, 2);
    $('#cfgBox').value = t; copyText(t);
    log('Đã xuất phần dùng chung: từ khoá, giờ ca, webhook. Không gồm mã máy, PIN, ảnh, chế độ sáng tối, Telegram.', 'ok');
  };
  $('#cImp').onclick = () => {
    try {
      const j = JSON.parse($('#cfgBox').value);
      const src = (j && j.shared && typeof j.shared === 'object') ? j.shared : j;
      const warns = [];
      const blob = JSON.stringify(j);
      if (/tgToken|tgChat|bot\d+:/i.test(blob)) warns.push('Đã bỏ token Telegram.');
      if ('teamMe' in src || 'enabled' in src || 'teamMe' in j || 'enabled' in j) warns.push('Giữ nguyên mã máy và nút bật của máy này.');
      let n = 0;
      SHARE_KEYS.forEach(k => { if (k in src) { cfg[k] = src[k]; n++; } });
      cfg.sigV = 2; save(); render();
      log('Đã nhập ' + n + ' mục dùng chung.' + (warns.length ? ' ' + warns.join(' ') : ''), 'ok');
    } catch (e) { log('Cấu hình không hợp lệ', 'no'); }
  };
  $('#upChk').onclick = async () => {
    if (!cfg.updateUrl) return log('Chưa nhập link version.json', 'no');
    try {
      const j = await (await fetch(cfg.updateUrl, { cache: 'no-store' })).json();
      const cmp = (a, b) => { const x = String(a).split('.').map(Number), y = String(b).split('.').map(Number); for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0); } return 0; };
      if (cmp(j.version, VERSION) > 0) log(`🆕 Có bản mới ${j.version}${j.notes ? ': ' + j.notes : ''}${j.url ? ' → ' + j.url : ''}`, 'ok');
      else log('Bạn đang dùng bản mới nhất (' + VERSION + ')', 'ok');
    } catch (e) { log('Không kiểm tra được bản mới: ' + e.message, 'no'); }
  };
  smpStatus();
  $('#smpCp').onclick = () => {
    let a = []; try { a = JSON.parse(localStorage.getItem(CLAIMSMP_KEY) || '[]'); } catch (x) {}
    if (!a.length) return log('Chưa có mẫu tự ghi — hãy để tool nhận ít nhất 1 data.', 'no');
    copyText(JSON.stringify({ v: VERSION, samples: a }, null, 1)).then(() => log('Đã sao chép ' + a.length + ' mẫu (đã che token — đọc lại, xoá tên/SĐT khách nếu có)', 'ok'));
  };
  let recT = 0;
  // v4.3: chụp "ngữ cảnh" (địa chỉ trang + các thuộc tính id/href/data-* của vài hàng đầu, bỏ ảnh/style) để biết mã hội thoại nằm ở đâu
  function ctxSnap(tag) {
    try {
      const SKIP = /^(class|style|src|srcset)$/;
      const attrs = (el) => { const o = {}; for (const a of el.attributes || []) { if (!SKIP.test(a.name)) o[a.name] = String(a.value).slice(0, 120); } return o; };
      const rows = getRows(3).map((r) => {
        const kids = []; let n = 0;
        (function walk(e, d) { for (const c of e.children) { if (n++ > 30) return; const a = attrs(c); if (Object.keys(a).length) kids.push({ _t: c.tagName.toLowerCase(), _d: d, a }); if (d < 3) walk(c, d + 1); } })(r.row, 1);
        return { name: r.key, unassigned: r.unassigned, row: attrs(r.row), kids };
      });
      const url = (location.pathname + location.search).replace(/([?&][a-z_]*token=)[^&]+/gi, '$1***').slice(0, 200);
      net.push({ k: 'ctx', tag, t: Date.now(), url, rows });
    } catch (e) {}
  }
  $('#recOn').onclick = () => {
    net.length = 0;
    ctxSnap('start');
    window.dispatchEvent(new CustomEvent('pk-rec', { detail: 'on' }));
    log('🔴 ĐANG GHI 60 giây — chờ có data mới về rồi TỰ bấm nút nhận ở data đó', 'no');
    clearTimeout(recT);
    recT = setTimeout(() => { window.dispatchEvent(new CustomEvent('pk-rec', { detail: 'off' })); ctxSnap('end'); log(`Đã ghi xong: ${net.length} mục. Bấm "Sao chép" rồi gửi cho người hỗ trợ (đọc lại, xoá tên/SĐT khách nếu có).`, 'ok'); }, 60000);
  };
  $('#recCp').onclick = () => {
    if (!net.length) return log('Chưa có gì được ghi. Hãy bấm "Ghi 20s" trước.', 'no');
    const sends = net.filter(x => x.k !== 'ws-recv'), recvs = net.filter(x => x.k === 'ws-recv').slice(-20);
    copyText(JSON.stringify({ page: pageId(), items: [...sends, ...recvs] }, null, 1)).then(() => log(`Đã sao chép ${sends.length + recvs.length} mục (đã che token — hãy đọc lại trước khi gửi)`, 'ok'));
  };
  // Dựng lại bộ đếm từ lịch sử đã lưu (F5 không làm mất số Đã nhận / Hụt / ms trong ngày)
  (() => {
    const t0 = new Date().setHours(0, 0, 0, 0), pg = pageId();
    const d = hist.filter(h => h.t >= t0 && (h.page || '') === pg);
    stats.ok = d.filter(h => h.r === 'ok').length;
    stats.miss = d.filter(h => h.r === 'taken' || h.r === 'fail' || h.r === 'lost').length;
    const oks = d.filter(h => h.r === 'ok' && h.ms);
    if (oks.length) { stats.ms = oks[oks.length - 1].ms; stats.best = Math.min(...oks.map(h => h.ms)); }
  })();
  applyUI(); loadLogs();
  renderStats(); syncFields();

  render();
  if (hist.length || $('#log').children.length) log('↻ Trang vừa tải lại — lịch sử nhật ký và thống kê được giữ nguyên', 'ok');
  log(window.__pkNeedRecal ? 'Bản mới: hãy bấm lại ① Chọn nút NHẬN 1 lần (ghi nhớ trạng thái nút chính xác hơn).' : 'Sẵn sàng. Hiệu chỉnh ① và ② rồi bấm BẬT.', window.__pkNeedRecal ? 'no' : '');
  if (cfg.enabled) { log('Tự chạy lại theo trạng thái trước.'); keepAwake(); pump(); }
  window.addEventListener('pk-vis', (e) => { if (e.detail === 'hidden' && cfg.enabled && !window.__pkHidNote) { window.__pkHidNote = 1; log('Tab đang ở nền / bị che — tool vẫn chạy ngầm.', 'ok'); } });


  /* ───────────── PHÔNG CHỮ nhúng sẵn: Cormorant Garamond (tiêu đề, số) + Inter (nội dung) — giấy phép SIL OFL. Phần dưới chỉ là dữ liệu phông ───────────── */
  try {
    [
      ['PKSerif', '600', 'U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD', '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'],
      ['PKSerif', '600', 'U+0102-0103,U+0110-0111,U+0128-0129,U+0168-0169,U+01A0-01A1,U+01AF-01B0,U+0300-0301,U+0303-0304,U+0308-0309,U+0323,U+0329,U+1EA0-1EF9,U+20AB', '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'],
      ['PKSans', '100 900', 'U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD', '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'],
      ['PKSans', '100 900', 'U+0102-0103,U+0110-0111,U+0128-0129,U+0168-0169,U+01A0-01A1,U+01AF-01B0,U+0300-0301,U+0303-0304,U+0308-0309,U+0323,U+0329,U+1EA0-1EF9,U+20AB', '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'],
    ].forEach(([family, weight, unicodeRange, data]) => {
      const f = new FontFace(family, toBytes(data).buffer, { weight, unicodeRange });
      f.load().then(() => document.fonts.add(f)).catch(() => {});
    });
  } catch (e) {}
})();

/* ───────────── v5.1 · PIN LOCK + GATE (độc lập từng máy) ───────────── */
(function initPinLock() {
  const STORAGE_KEY = 'pk_pin_hash_v1';
  if (!crypto || !crypto.subtle) return;

  async function sha256(str) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf)).map(x => x.toString(16).padStart(2, '0')).join('');
  }

  function isLocked() {
    return !sessionStorage.getItem('pk_unlocked_session');
  }

  // Chặn claim khi chưa unlock (chỉ trong session này)
  const origPump = window.__pkPump;
  if (typeof origPump === 'function') {
    window.__pkPump = function() {
      if (isLocked()) return;
      return origPump.apply(this, arguments);
    };
  }

  window.addEventListener('pk:unlocked', () => {
    // Không lưu phiên — mỗi lần F5 phải nhập PIN lại
    console.log('[Pancake Auto Claim] Đã mở khóa phiên này');
  });

  window.addEventListener('pk:locked', () => {
    try { sessionStorage.removeItem('pk_unlocked_session'); } catch (e) {}
  });

  // Nếu chưa có PIN, log hướng dẫn
  if (!localStorage.getItem(STORAGE_KEY)) {
    console.log('[Pancake Auto Claim] Lần đầu sử dụng: hãy tích hợp UI #406 để tạo PIN 6 số.');
  }
})();

/* ───────────── v5.1 · MEME MỞ CA (chỉ hiện 8-10h và 13-14h) ───────────── */
(function initMemeReward() {
  const MEME_BASE = (document.currentScript && document.currentScript.dataset.memeBase) || "";
  const MEMES = [
  {
    "file": "temp_image_0032CCB6-DCC0-4533-A035-3A86023ACF02.webp",
    "msg": "Chịu khổ chưa chắc thành công, nhưng chịu khổ chắc chắn khổ."
  },
  {
    "file": "temp_image_0222D4B0-C206-450B-91BB-B767D3712C83.webp",
    "msg": "Khách nói “để chị xem thêm” — câu chuyện cổ tích chưa có hồi kết."
  },
  {
    "file": "temp_image_03542522-4C7D-480C-A51F-C42996A76D92.webp",
    "msg": "Sale online: nghề mà “seen” nhiều hơn được yêu."
  },
  {
    "file": "temp_image_05554405-AF8A-4DD3-8B6D-92257CF403A4.webp",
    "msg": "Đơn chưa về, nhưng deadline đã tới."
  },
  {
    "file": "temp_image_071F7FA8-1101-4AD9-8391-BA0A61AF15EE.webp",
    "msg": "Khách hỏi giá xong im lặng, chắc đang hỏi ý kiến vũ trụ."
  },
  {
    "file": "temp_image_0BC07D6A-A6CE-4422-8021-E725838FEDCB.webp",
    "msg": "Em không ngại khách khó, em chỉ ngại khách khó rồi mất hút."
  },
  {
    "file": "temp_image_0BD2F14F-E88D-4EB7-97DA-70C5D668BACF.webp",
    "msg": "Chốt đơn bằng cả trái tim, khách chốt bằng câu “để hôm khác”."
  },
  {
    "file": "temp_image_0C7F8333-0333-4550-8662-BE05C6E45C38.webp",
    "msg": "Nghề sale: sáng đăng bài, tối đăng xuất khỏi hy vọng."
  },
  {
    "file": "temp_image_0C97C11B-E64E-4AA7-8FAE-DE041FD32F1F.webp",
    "msg": "Khách bảo “chị lấy nha” — tim em lên đơn trước hệ thống."
  },
  {
    "file": "temp_image_13869484-DDCE-48FF-88C5-C3108C144AE6.webp",
    "msg": "Tư vấn tận tâm, khách cảm ơn tận tình rồi mua chỗ khác."
  },
  {
    "file": "temp_image_13E29AA4-E557-43D8-9BCF-E2E7D901A6E8.webp",
    "msg": "Khách hỏi còn hàng không, em trả lời còn; khách hỏi xong cũng… còn đó."
  },
  {
    "file": "temp_image_142EFB66-E946-4E5D-9A71-AC27701B92F9.webp",
    "msg": "Mỗi lần điện thoại rung, em hy vọng là đơn; hóa ra app nhắc uống nước."
  },
  {
    "file": "temp_image_14BFCBE6-CC80-4EB3-B7D3-32CDD373B476.webp",
    "msg": "Sale online không sợ ế, chỉ sợ khách hỏi “có bớt nữa không?”"
  },
  {
    "file": "temp_image_1690DF50-FB12-4DB5-A061-1B1B7D4333A7.webp",
    "msg": "Em bán hàng bằng uy tín, khách mua hàng bằng… sự cân nhắc."
  },
  {
    "file": "temp_image_1814FA7A-5527-4BE5-876B-E074FD725A95.webp",
    "msg": "Khách xin giá tốt, em xin khách chốt nhanh."
  },
  {
    "file": "temp_image_1C53803B-7D0D-4544-8EB5-45BC9EFA8AE2.webp",
    "msg": "Đơn hàng là duyên, khách bom là nghiệp."
  },
  {
    "file": "temp_image_1D0098D1-6646-4242-9FC9-367DA929ACCD.webp",
    "msg": "Em không bán giấc mơ, em bán hàng; còn giao đúng hẹn là chuyện của vận chuyển."
  },
  {
    "file": "temp_image_1F04AFC0-2864-4159-9D44-205A50B94B8F.webp",
    "msg": "Khách nhắn lúc nửa đêm, chắc nghĩ sale online không cần ngủ."
  },
  {
    "file": "temp_image_232730E1-D6A8-4F42-B52A-0769289A98B0.webp",
    "msg": "Chốt được đơn vui một ngày, khách hủy đơn buồn cả tuần."
  },
  {
    "file": "temp_image_27D45ADD-951B-4B1C-8E45-C125E9FBCF10.webp",
    "msg": "Sale online: chuyên gia trả lời câu “ship bao nhiêu?” bằng 17 cách khác nhau."
  },
  {
    "file": "temp_image_29C7049D-10E7-4367-84B6-0E5B5F18A867.webp",
    "msg": "Khách hỏi “hàng y hình không?” — em còn muốn hỏi “khách y lời không?”"
  },
  {
    "file": "temp_image_2ACD8764-55A6-412F-8495-4CC9CD9236CA.webp",
    "msg": "Tư vấn xong khách bảo “cảm ơn em”, em biết hôm nay chưa có hoa hồng."
  },
  {
    "file": "temp_image_2F973811-1DF4-4735-A0C0-2A588C48DD31.webp",
    "msg": "Đăng bài đều như vắt chanh, tương tác thưa như lời hứa."
  },
  {
    "file": "temp_image_31D016BE-A897-4B5D-BDBC-4BFC9321D1AD.webp",
    "msg": "Khách nói “chị chuyển khoản liền” — em đợi tới khi tóc bạc."
  },
  {
    "file": "temp_image_33FD58B1-92E6-4AAC-9238-47844AE197FA.webp",
    "msg": "Bán hàng là nghệ thuật, khách chốt đơn là phép màu."
  },
  {
    "file": "temp_image_34AE3EC4-BF30-4F50-9E55-6033C86FDB72.webp",
    "msg": "Mỗi cái “ib giá” là một tia hy vọng nhỏ bé."
  },
  {
    "file": "temp_image_361052EA-F2A8-464A-A15C-2667F7FF0FA0.webp",
    "msg": "Có khách hỏi kỹ đến mức em tưởng đang thi vấn đáp."
  },
  {
    "file": "temp_image_3AE54C52-2A01-42A0-A93C-F60B3381348A.webp",
    "msg": "Khách xem hết album rồi hỏi “có mẫu nào khác không?”"
  },
  {
    "file": "temp_image_442C3310-3FF2-47F9-863E-307B946EBED8.webp",
    "msg": "Sale online: làm việc với khách, shipper và niềm tin vào ngày mai."
  },
  {
    "file": "temp_image_448064D8-A6F3-47C4-8826-6852C364FD2A.webp",
    "msg": "Em không seen khách, em chỉ đang suy nghĩ cách trả lời cho khéo."
  },
  {
    "file": "temp_image_4570B347-972B-4418-B7B0-66C21474914F.webp",
    "msg": "Khách bảo “giá cao quá”, em bảo “dạ, chất lượng cũng cao ạ”."
  },
  {
    "file": "temp_image_460AFB64-0664-4626-8884-E7C6F310E307.webp",
    "msg": "Mỗi đơn hàng thành công là một lần em thắng trò chơi “đoán khách có mua không”."
  },
  {
    "file": "temp_image_4ADAC66E-8F3F-4CDC-9283-FB81518CD5F2.webp",
    "msg": "Khách hỏi “mặc có đẹp không?” — đẹp thì em đã mặc đi làm rồi."
  },
  {
    "file": "temp_image_4C75620F-AEEE-48AE-BE8F-ED84AA6FDD65.webp",
    "msg": "Sale online không cần bói, nhìn câu “để chị suy nghĩ” là biết kết quả."
  },
  {
    "file": "temp_image_4E148B44-F14A-4643-96D4-5DFC50181F37.webp",
    "msg": "Khách đặt hàng nhanh như gió, nhận hàng chậm như mùa đông."
  },
  {
    "file": "temp_image_53221A02-86E5-49CA-AED6-CA525942AC97.webp",
    "msg": "Chăm khách như chăm cây, có cây ra hoa, có cây chỉ seen."
  },
  {
    "file": "temp_image_535B888B-CDB6-4408-AA87-F8F8D5A98091.webp",
    "msg": "Khách hỏi còn màu đen không, em bảo còn; khách thích màu hết hàng."
  },
  {
    "file": "temp_image_545A8971-F7D5-4172-B5E9-793A35D167B5.webp",
    "msg": "Chốt đơn khó hơn chốt cửa khi gió lớn."
  },
  {
    "file": "temp_image_554ED181-FA0E-47EE-B47A-2E1AC2ECF4F9.webp",
    "msg": "Em đăng sản phẩm, khách đăng câu hỏi."
  },
  {
    "file": "temp_image_5EC87083-69C7-4E6E-A125-2AA1D965FD6D.webp",
    "msg": "Hàng thì có sẵn, khách thì có thể chưa sẵn sàng."
  },
  {
    "file": "temp_image_618B934F-8C5A-4ABA-B5E8-E6D71B998962.webp",
    "msg": "Khách hỏi “có freeship không?” — em hỏi “có free công không?”"
  },
  {
    "file": "temp_image_654BD476-C7A5-40DF-88F6-79591250C605.webp",
    "msg": "Đơn về là niềm vui, tiền về là niềm tin."
  },
  {
    "file": "temp_image_65E5F832-726A-456C-B8E2-1DC37E6B33AD.webp",
    "msg": "Sale online: nơi một dấu chấm xanh cũng khiến tim đập nhanh."
  },
  {
    "file": "temp_image_666A8AD7-974A-47DB-8975-377CCC5DF08F.webp",
    "msg": "Khách bảo “mai chị đặt” — mai nào thì chưa rõ."
  },
  {
    "file": "temp_image_693EA763-73D2-4FBE-B125-FE9BD9B49F08.webp",
    "msg": "Tư vấn đúng nhu cầu, khách mua đúng… nơi khác giảm giá."
  },
  {
    "file": "temp_image_6EC19E6F-12B2-421D-A519-E62C784991A9.webp",
    "msg": "Không ai hiểu nỗi đau của sale bằng người hỏi giá rồi biến mất."
  },
  {
    "file": "temp_image_6F18DBA3-BB66-4FBC-BB25-D82C032E6C77.webp",
    "msg": "Em bán hàng online, còn khách mua hàng bằng trực giác offline."
  },
  {
    "file": "temp_image_7037FE6D-E665-4797-B4E5-0815A596A0AF.webp",
    "msg": "Khách gửi địa chỉ thiếu số nhà, em gửi niềm tin cho shipper."
  },
  {
    "file": "temp_image_798ECF11-379A-4113-90BB-9C5FC42EFDE5.webp",
    "msg": "Đơn hàng chưa chốt, nhưng câu chuyện đã dài như phim bộ."
  },
  {
    "file": "temp_image_8264E544-233C-4F95-B185-872E088DFB20.webp",
    "msg": "Khách nói “chốt em nhé”, em vui như vừa được tăng lương."
  },
  {
    "file": "temp_image_85631E82-9ED5-4923-B82A-8031B6754625.webp",
    "msg": "Chỉ cần khách chuyển khoản, em sẽ tin vào tình yêu thêm một lần."
  },
  {
    "file": "temp_image_8A2E9190-A9CE-4987-A038-F7B4EC8E9ED3.webp",
    "msg": "Chăm khách cả buổi, khách hỏi lại câu đầu tiên."
  },
  {
    "file": "temp_image_8A4E251A-1C57-41E4-8434-482C4580C96C.webp",
    "msg": "Sale online: vừa là tư vấn viên, vừa là thám tử truy tìm đơn."
  },
  {
    "file": "temp_image_8DCEE774-24C1-480A-8EB1-270700C9993B.webp",
    "msg": "Khách muốn hàng đẹp, giá rẻ, giao nhanh — em muốn thêm một phép màu."
  },
  {
    "file": "temp_image_8F9EF34C-BEB0-414F-9499-C9CF67FCE65D.webp",
    "msg": "Khách hỏi có giảm không, em giảm giá xong khách giảm luôn hứng thú."
  },
  {
    "file": "temp_image_90D746DF-B45E-4B20-9071-59C728E76633.webp",
    "msg": "Đăng bài không ai like, chắc mọi người đang âm thầm ngưỡng mộ."
  },
  {
    "file": "temp_image_9211BC29-6515-4A8E-841F-6A5C94FCA171.webp",
    "msg": "Khách hỏi “size này vừa không?” — em xin phép đoán bằng niềm tin."
  },
  {
    "file": "temp_image_92FC31D9-67D0-4383-9210-302C30E41E66.webp",
    "msg": "Chốt đơn bằng nụ cười, giữ khách bằng tin nhắn “dạ chị ơi”."
  },
  {
    "file": "temp_image_9305733A-D879-4795-A092-96B876431BC6.webp",
    "msg": "Khách đặt một lần, hỏi mười lần; em trả lời như thi chạy tiếp sức."
  },
  {
    "file": "temp_image_93154BB5-DBB5-46A0-B690-56BF7CB09CA2.webp",
    "msg": "Sale online là nghề biến “đang xem” thành “đã mua”, nếu khách chịu hợp tác."
  },
  {
    "file": "temp_image_98CE6272-1F95-456A-9EDD-E4A9310F9BE6.webp",
    "msg": "Khách bảo “chị chuyển ngay” — ngay của chị dài hơn giờ hành chính."
  },
  {
    "file": "temp_image_98F36794-2384-4781-9E12-3BCEE463FD50.webp",
    "msg": "Em không ngại khách trả giá, chỉ ngại trả giá xong… không mua."
  },
  {
    "file": "temp_image_990AFCBE-7F57-406A-85E0-8B7FDBBD197D.webp",
    "msg": "Mỗi lần khách hỏi “còn không?” là mỗi lần em kiểm kho bằng tốc độ ánh sáng."
  },
  {
    "file": "temp_image_99A79ACD-D33A-40C3-A2B1-B452EC1CD71F.webp",
    "msg": "Hàng bán chạy thì hết hàng, hàng còn nhiều thì khách chưa thấy."
  },
  {
    "file": "temp_image_99DD7AFB-7367-4B2B-965A-BB881E789748.webp",
    "msg": "Khách nhắn “shop ơi” rồi im luôn, em cũng không biết shop phải ơi tới đâu."
  },
  {
    "file": "temp_image_9C63BA4C-927C-44E4-9245-50D5BFBAAC74.webp",
    "msg": "Sale online: nghề khiến mình thuộc lòng câu “dạ em gửi chị thông tin”."
  },
  {
    "file": "temp_image_9EC192F1-F552-4817-B195-401310B6AD8D.webp",
    "msg": "Khách chê giá cao, em chỉ biết cười bằng toàn bộ vốn liếng."
  },
  {
    "file": "temp_image_A688D0F4-032C-4AA4-9373-A1A2816BD1E1.webp",
    "msg": "Người ta yêu bằng lời, sale yêu bằng mã vận đơn."
  },
  {
    "file": "temp_image_A9106725-1046-4D90-A2EA-A6A18B7BA6A0.webp",
    "msg": "Khách hỏi nhiều không sao, miễn là cuối cùng có đơn."
  },
  {
    "file": "temp_image_A993DF3E-3951-41C6-89D2-F373037BE2DE.webp",
    "msg": "Em không sợ cạnh tranh, em sợ khách gửi ảnh shop khác hỏi “sao bên kia rẻ hơn?”"
  },
  {
    "file": "temp_image_B059CFB2-64F2-4031-B4C8-93619884AB88.webp",
    "msg": "Đơn chốt lúc nào không biết, nhưng khách đổi ý thì nhanh lắm."
  },
  {
    "file": "temp_image_B1EEFD13-A246-45F8-917F-EF37FFD4DCD4.webp",
    "msg": "Chốt đơn thành công, em thấy mình xứng đáng được nghỉ giải lao ba phút."
  },
  {
    "file": "temp_image_B2B7F452-787F-4683-B97A-A80D44029517.webp",
    "msg": "Khách nói “chị lấy hai” — em nghe như tiếng chuông báo thưởng."
  },
  {
    "file": "temp_image_B2CD1106-61C3-4C0E-8449-F4810ED0C3FC.webp",
    "msg": "Bán hàng online: mỗi tin nhắn là một cánh cửa, đôi khi mở ra câu “bớt đi em”."
  },
  {
    "file": "temp_image_B5AC87B2-F9F6-4D9B-826B-3E94E641239C.webp",
    "msg": "Khách bảo hàng đẹp, em bảo khách chọn chuẩn; khách bảo giá cao, em bảo mạng lag."
  },
  {
    "file": "temp_image_B8017648-819D-4FE4-8CCF-CAE9827D3FFC.webp",
    "msg": "Tồn kho là bạn thân của sale những ngày khách chỉ hỏi."
  },
  {
    "file": "temp_image_B92A7EAF-BE18-41EA-A4DF-0EC292738D4C.webp",
    "msg": "Khách hẹn thanh toán, em hẹn lòng mình đừng kỳ vọng."
  },
  {
    "file": "temp_image_BCE5974E-667D-43F2-A310-14B6BB0A4052.webp",
    "msg": "Em chăm khách chu đáo, khách chăm việc… xem thêm."
  },
  {
    "file": "temp_image_C26470E2-91E4-42E1-8BB2-699DFAA423A2.webp",
    "msg": "Sale online: nói chuyện với khách còn nhiều hơn nói chuyện với người thân."
  },
  {
    "file": "temp_image_C2976A28-639E-4A77-B2DE-D9819592FB5D.webp",
    "msg": "Khách đặt hàng xong hỏi “bao giờ giao?” — em đang hỏi shipper bằng ánh mắt."
  },
  {
    "file": "temp_image_C4FCAAA7-0BB2-4A46-9E24-9C518B8098CB.webp",
    "msg": "Muốn làm sale giỏi, trước hết phải giỏi chịu đựng chữ “seen”."
  },
  {
    "file": "temp_image_C8573947-FEA1-4A4A-862A-49C99F2A461D.webp",
    "msg": "Khách hỏi hàng thật không, em trả lời thật; đơn có thật hay không thì chờ."
  },
  {
    "file": "temp_image_C9F24A71-29BD-46FF-A44A-7963B3514259.webp",
    "msg": "Em đăng hàng bằng tay, khách lướt qua bằng ngón cái."
  },
  {
    "file": "temp_image_CA468DF2-5FBF-4620-B2BC-E5EAA8AC8006.webp",
    "msg": "Khách cần gấp, nhưng đặt hàng lúc shipper chuẩn bị nghỉ."
  },
  {
    "file": "temp_image_D02918E7-CDF7-4986-AB48-8946A389FE5F.webp",
    "msg": "Một đơn hàng nhỏ, một niềm vui to; một đơn bị hủy, một nỗi buồn vừa đủ."
  },
  {
    "file": "temp_image_D06666D7-3FDE-49C3-A724-A7ED517CFEED.webp",
    "msg": "Em tư vấn hết mình, khách lựa chọn hết… buổi."
  },
  {
    "file": "temp_image_D4C5A142-1D50-43B4-84B0-EB438988F601.webp",
    "msg": "Khách hỏi phí ship, em muốn hỏi phí tổn tinh thần."
  },
  {
    "file": "temp_image_D586CEF1-D366-4391-B398-365C8A3A92C0.webp",
    "msg": "Sale online không có ngày nghỉ, chỉ có ngày khách ít nhắn hơn."
  },
  {
    "file": "temp_image_D66DBB5B-99C2-4EBE-84DE-F0894674F7E7.webp",
    "msg": "Khách bảo “đẹp quá”, em vui; khách bảo “để xem”, em tự hiểu."
  },
  {
    "file": "temp_image_D884721A-6B70-4C10-B508-EFCC166A19D7.webp",
    "msg": "Chăm sóc khách hàng bằng cả sự kiên nhẫn và vài ly nước."
  },
  {
    "file": "temp_image_DB0AFF97-0C9B-40AF-9599-3F711C1FACB5.webp",
    "msg": "Khách hỏi “có bảo hành không?” — em bảo hành tư vấn miễn phí."
  },
  {
    "file": "temp_image_DB57ECDA-C28B-4A8D-BC1B-AB0D3AC4EA27.webp",
    "msg": "Đơn hàng đi xa, hy vọng khách đừng đổi ý giữa đường."
  },
  {
    "file": "temp_image_DFF58B75-5E40-4F85-A723-D728DF103CEC.webp",
    "msg": "Khách nhắn liên tục lúc em bận, em bận xong khách ngủ mất rồi."
  },
  {
    "file": "temp_image_E3F5016F-346F-4432-83F9-B43CE56DDE28.webp",
    "msg": "Sale online: nghề làm mình biết quý từng thông báo chuyển khoản."
  },
  {
    "file": "temp_image_E5C75F43-A56C-4878-82B1-F7C7A03259DE.webp",
    "msg": "Hàng mới về, khách cũ chưa quay lại; thôi thì mình làm quen khách mới."
  },
  {
    "file": "temp_image_E8DD50EC-7EEE-4C80-8F1A-7AA67664E324.webp",
    "msg": "Khách nói “chị đang cân nhắc”, em cũng đang cân nhắc có nên ăn trưa không."
  },
  {
    "file": "temp_image_ED463D85-3852-4941-AE63-FDEEE6B8C8C1.webp",
    "msg": "Khách hỏi đủ thứ, chốt đơn là thứ duy nhất chưa hỏi."
  },
  {
    "file": "temp_image_EFDF20A9-283F-4B5B-9273-D0A61A8BFD9C.webp",
    "msg": "Chốt đơn không khó, khó là chốt đúng người đang thật sự muốn mua."
  },
  {
    "file": "temp_image_EFFE559D-865A-4CFF-88D8-4BC804765D38.webp",
    "msg": "Khách trả giá nhẹ nhàng, em từ chối nhẹ nhàng, lòng đau nặng nề."
  },
  {
    "file": "temp_image_F10AE4F3-9705-43E8-9258-453D9E1D36E6.webp",
    "msg": "Em không đọc được suy nghĩ khách, nhưng đọc được câu “seen 2 giờ trước”."
  },
  {
    "file": "temp_image_F3943EDD-821B-460C-A7C4-44879A6D1505.webp",
    "msg": "Khách đặt xong đổi địa chỉ, shipper đổi luôn vẻ mặt."
  },
  {
    "file": "temp_image_F3A5AB70-1BFC-4DE5-A0A7-699618768F05.webp",
    "msg": "Sale online: làm nội dung bằng đam mê, trả lời tin nhắn bằng caffeine."
  },
  {
    "file": "temp_image_F56ABE13-0CB3-49DF-B150-85107686C7FE.webp",
    "msg": "Khách thích hàng, hàng thích khách; chỉ có ví khách hơi ngại."
  },
  {
    "file": "temp_image_F593B200-850B-4C84-B247-AF38BE392C55.webp",
    "msg": "Đơn về không nhiều, nhưng thông báo quảng cáo thì rất nhiệt tình."
  },
  {
    "file": "temp_image_F689CAB1-23A8-4B52-A9E6-62576C212B46.webp",
    "msg": "Khách hỏi “mua nhiều có ưu đãi không?” — có, ưu đãi cho em thêm hy vọng."
  },
  {
    "file": "temp_image_F75AE490-0859-44C4-B1F1-D8528F1C4124.webp",
    "msg": "Em bán hàng online, khách mua hàng bằng cách hỏi bạn bè, người thân và hội đồng quản trị."
  },
  {
    "file": "temp_image_F8901A92-82BD-4D5D-912F-9C5D9B6532B7.webp",
    "msg": "Cứ tưởng khách sắp chốt, ai ngờ khách sắp đi ngủ."
  },
  {
    "file": "temp_image_F89D3B1A-07BC-4330-8C19-69C27A6E24ED.webp",
    "msg": "Hôm nay chưa có đơn, chắc khách đang gom tiền cho ngày mai."
  },
  {
    "file": "temp_image_F8BB4A91-7FFD-4AA2-AD8E-4491D3924A08.webp",
    "msg": "Sale online: nụ cười luôn sẵn, mã giảm giá tùy tình hình."
  },
  {
    "file": "temp_image_F9B458BA-99C0-48B5-B3E8-6DEE73C6E03E.webp",
    "msg": "Khách nói “lần sau chị ủng hộ” — em ghi chú vào mục “hy vọng”."
  },
  {
    "file": "temp_image_FDAE3FD6-6444-411D-AE41-FD5220D5D9AA.webp",
    "msg": "Làm sale phải lạc quan: khách chưa mua hôm nay, biết đâu mai lại hỏi giá."
  }
];

  function isMemeTime() {
    const h = new Date().getHours();
    return (h >= 8 && h < 10) || (h >= 13 && h < 14);
  }

  function showMemeOverlay(force) {
    if (!force && !isMemeTime()) return;
    if (!force && sessionStorage.getItem('pk_meme_shown')) return;
    const item = MEMES[Math.floor(Math.random() * MEMES.length)] || { file: "", msg: "Chốt đơn cháy máy!" };
    const src = MEME_BASE && item.file ? MEME_BASE.replace(/\/$/, "") + "/memes/" + item.file : "";
    const safe = String(item.msg || "Chốt đơn mượt mà!").replace(/[&<>]/g, (c) => ({"&":"&","<":"<",">":">"}[c]));

    const ov = document.createElement('div');
    ov.id = 'pk-meme-overlay';
    ov.style.cssText = 'position:fixed;inset:0;z-index:2147483646;background:rgba(10,12,20,.78);display:grid;place-items:center;font-family:system-ui,sans-serif;padding:16px;';
    ov.innerHTML = `
      <div style="background:#11131B;color:#fff;padding:18px;border-radius:22px;width:min(92vw,560px);text-align:center;box-shadow:0 24px 60px rgba(0,0,0,.55);">
        ${src ? `<img src="${src}" alt="" style="width:100%;max-height:min(52vh,460px);object-fit:contain;border-radius:16px;background:#0c0d12;margin-bottom:12px;" onerror="this.style.display='none'">` : ''}
        <div style="font-size:12px;letter-spacing:.08em;color:#5CE1E6;margin-bottom:8px;font-weight:800;">MEME MỞ CA</div>
        <div style="font-size:16px;font-weight:650;line-height:1.45;margin-bottom:16px;">${safe}</div>
        <button id="pk-meme-go" style="background:#119C72;color:#fff;border:0;padding:10px 20px;border-radius:999px;font-weight:700;cursor:pointer;">Vào tool</button>
      </div>
    `;
    document.body.appendChild(ov);
    sessionStorage.setItem('pk_meme_shown', '1');
    document.getElementById('pk-meme-go').onclick = () => ov.remove();
  }
  window.__pkShowMeme = () => showMemeOverlay(true);

  setTimeout(showMemeOverlay, 1800);
})();

/* ───────────── v5.1 FULL UI FLOW: Splash #001 → PIN #406 → Gift → Panel with Avatar + Theme ───────────── */
(function initFullUI() {
  if (window.__pkFullUI) return; window.__pkFullUI = true;

  const PIN_KEY = 'pk_pin_hash_v1';
  const THEME_KEY = 'pk_theme_v1';
  const AVATAR_KEY = 'pk_seller_avatar_v1';
  const NAME_KEY = 'pk_seller_name_v1';

  async function sha256(str) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf)).map(x => x.toString(16).padStart(2, '0')).join('');
  }

  function applyTheme(dark) {
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
    try { localStorage.setItem(THEME_KEY, dark ? 'dark' : 'light'); } catch (e) {}
  }

  // Load saved theme
  try {
    const saved = localStorage.getItem(THEME_KEY);
    applyTheme(saved ? saved === 'dark' : true);
  } catch (e) { applyTheme(true); }

  // ─── SPLASH #001 ───
  const splash = document.createElement('div');
  splash.id = 'pk-splash';
  splash.innerHTML = `
    <style>
      #pk-splash{position:fixed;inset:0;z-index:2147483647;display:grid;place-items:center;background:rgba(10,11,16,.85);backdrop-filter:blur(20px);}
      .u001{position:relative;width:min(380px,96vw);height:240px;display:grid;place-items:center;}
      .u001-btn{position:relative;display:block;width:min(92vw,900px);height:auto;min-height:280px;padding:40px 50px;border:0;border-radius:999px;overflow:hidden;
        background:linear-gradient(150deg,rgba(255,255,255,.25),rgba(255,255,255,.08) 55%,rgba(255,255,255,.15));
        backdrop-filter:blur(24px);color:#ffffff;font-size:42px;font-weight:700;line-height:1.3;cursor:pointer;text-align:center;
        box-shadow:inset 0 2px 0 rgba(255,255,255,.4),0 40px 80px -20px rgba(70,48,160,.5);}
      .u001-btn:active{transform:scale(.97);}
    </style>
    <div class="u001">
      <button class="u001-btn" id="pk-splash-btn">chào cưng, mấy ngón tay vào khớp chưa?</button>
    </div>
  `;
  document.body.appendChild(splash);

  // ─── PIN #406 ───
  const pinOv = document.createElement('div');
  pinOv.id = 'pk-pin-overlay';
  pinOv.hidden = true;
  pinOv.style.cssText = 'position:fixed;inset:0;z-index:2147483646;display:grid;place-items:center;background:rgba(10,12,20,.58);backdrop-filter:blur(8px);';
  pinOv.innerHTML = `
    <div style="background:#fff;border-radius:20px;padding:28px 24px;text-align:center;width:min(360px,92vw);">
      <div id="pk-pin-title" style="font-size:17px;font-weight:700;margin-bottom:4px;">Nhập mã PIN để mở khóa</div>
      <div id="pk-pin-sub" style="font-size:13px;color:#57535F;margin-bottom:16px;">Nhập đủ 6 chữ số</div>
      <div id="pk-pin-boxes" style="display:flex;gap:8px;justify-content:center;margin-bottom:16px;"></div>
      <button id="pk-pin-toggle" style="border:1px solid #ddd;background:#f5f3ef;border-radius:10px;padding:6px 12px;font-size:13px;cursor:pointer;">Hiện số</button>
    </div>
  `;
  document.body.appendChild(pinOv);

  // Build 6 PIN boxes
  const boxes = [];
  const boxWrap = pinOv.querySelector('#pk-pin-boxes');
  for (let i = 0; i < 6; i++) {
    const inp = document.createElement('input');
    inp.type = 'password';
    inp.inputMode = 'numeric';
    inp.maxLength = 1;
    inp.style.cssText = 'width:42px;height:54px;border:1px solid #ddd;border-radius:12px;text-align:center;font-size:22px;font-weight:700;';
    inp.addEventListener('input', (e) => {
      if (e.target.value && i < 5) boxes[i+1].focus();
      checkPin();
    });
    inp.addEventListener('keydown', (e) => {
      if (e.key === 'Backspace' && !e.target.value && i > 0) boxes[i-1].focus();
    });
    boxes.push(inp);
    boxWrap.appendChild(inp);
  }

  let pinMode = localStorage.getItem(PIN_KEY) ? 'unlock' : 'create';
  let draft = '';

  function updatePinTitle() {
    const t = pinOv.querySelector('#pk-pin-title');
    const s = pinOv.querySelector('#pk-pin-sub');
    if (pinMode === 'create') { t.textContent = 'Tạo mã PIN 6 số'; s.textContent = 'Lần đầu dùng: tự chọn 6 số'; }
    else if (pinMode === 'confirm') { t.textContent = 'Nhập lại mã PIN'; s.textContent = 'Gõ lại đúng 6 số vừa tạo'; }
    else { t.textContent = 'Nhập mã PIN để mở khóa'; s.textContent = 'Nhập đủ 6 số để mở tool'; }
  }

  async function checkPin() {
    const pin = boxes.map(b => b.value).join('');
    if (pin.length !== 6) return;
    if (pinMode === 'create') {
      draft = pin;
      pinMode = 'confirm';
      updatePinTitle();
      boxes.forEach(b => b.value = '');
      boxes[0].focus();
      return;
    }
    if (pinMode === 'confirm') {
      if (pin !== draft) {
        alert('Hai lần nhập không khớp');
        pinMode = 'create'; draft = '';
        updatePinTitle();
        boxes.forEach(b => b.value = '');
        boxes[0].focus();
        return;
      }
      const h = await sha256(pin);
      localStorage.setItem(PIN_KEY, h);
      unlockDone();
      return;
    }
    // unlock
    const h = await sha256(pin);
    if (h === localStorage.getItem(PIN_KEY)) {
      unlockDone();
    } else {
      alert('Sai mã PIN');
      boxes.forEach(b => b.value = '');
      boxes[0].focus();
    }
  }

  function unlockDone() {
    pinOv.hidden = true;
    window.__pkLocked = false;
    window.dispatchEvent(new CustomEvent('pk:unlocked'));
    setTimeout(() => {
      const panel = document.getElementById('pk-autoclaim-host');
      if (panel) panel.style.display = '';
    }, 300);
  }

  // Chỉ yêu cầu nhập PIN lại khi tab Pancake thực sự bị ẩn (chuyển tab hoặc minimize)
  // Không khóa khi chia màn hình hoặc cửa sổ khác nằm cạnh
  let wasHidden = false;
  function relock() {
    window.__pkLocked = true;
    const host = document.getElementById('pk-autoclaim-host');
    if (host) host.style.display = 'none';
    pinOv.hidden = false;
    boxes.forEach(b => b.value = '');
    if (boxes[0]) boxes[0].focus();
    window.dispatchEvent(new CustomEvent('pk:locked'));
  }
  window.__pkLock = relock;
  window.__pkNewPin = () => {
    pinMode = 'create';
    draft = '';
    pinOv.hidden = false;
    updatePinTitle();
    boxes.forEach(b => { b.value = ''; });
    if (boxes[0]) boxes[0].focus();
  };
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') {
      wasHidden = true;
    } else if (document.visibilityState === 'visible' && wasHidden) {
      wasHidden = false;
      relock();
    }
  });
  // Bỏ blur/focus để không khóa khi chia màn hình

  // Splash click → PIN
  splash.querySelector('#pk-splash-btn').onclick = () => {
    splash.remove();
    pinOv.hidden = false;
    updatePinTitle();
    boxes[0].focus();
    window.dispatchEvent(new CustomEvent('pk:locked'));
  };

  // Hide main panel until unlocked
  const waitPanel = setInterval(() => {
    const host = document.getElementById('pk-autoclaim-host');
    if (host) {
      host.style.display = 'none';
      clearInterval(waitPanel);
    }
  }, 200);

  // Luôn yêu cầu nhập PIN mỗi lần mở trang / F5
  // (đã bỏ sessionStorage skip)
})();


/* ───────────── v5.1 · Avatar #408 + Day/Night vào header panel ───────────── */
(function injectHeaderUI() {
  function tryInject() {
    return true;
    const host = document.getElementById('pk-autoclaim-host');
    if (!host || !host.shadowRoot) return false;
    const root = host.shadowRoot;
    const header = root.querySelector('.hd') || root.querySelector('[class*="head"]') || root.firstElementChild;
    if (!header || header.querySelector('.pk-av-wrap')) return false;

    const wrap = document.createElement('div');
    wrap.className = 'pk-av-wrap';
    wrap.style.cssText = 'position:absolute;top:10px;right:12px;display:flex;align-items:center;gap:8px;z-index:10;';

    // Day/Night toggle (simple)
    const themeBtn = document.createElement('button');
    themeBtn.textContent = document.documentElement.dataset.theme === 'dark' ? '🌙' : '☀️';
    themeBtn.style.cssText = 'width:36px;height:36px;border-radius:50%;border:0;background:rgba(255,255,255,.12);color:#fff;font-size:16px;cursor:pointer;';
    themeBtn.onclick = () => {
      const dark = document.documentElement.dataset.theme !== 'dark';
      document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
      themeBtn.textContent = dark ? '🌙' : '☀️';
      try { localStorage.setItem('pk_theme_v1', dark ? 'dark' : 'light'); } catch(e){}
    };

    // Avatar
    const av = document.createElement('div');
    av.style.cssText = 'width:40px;height:40px;border-radius:50%;background:#6366F1;overflow:hidden;cursor:pointer;display:grid;place-items:center;color:#fff;font-weight:700;';
    const savedAv = localStorage.getItem('pk_seller_avatar_v1');
    if (savedAv) {
      const img = document.createElement('img');
      img.src = savedAv; img.style.cssText = 'width:100%;height:100%;object-fit:cover;';
      av.appendChild(img);
    } else {
      av.textContent = (localStorage.getItem('pk_seller_name_v1') || 'S').slice(0,1).toUpperCase();
    }

    const menu = document.createElement('div');
    menu.style.cssText = 'display:none;position:absolute;top:48px;right:0;background:#11131B;color:#fff;border-radius:12px;padding:10px;min-width:160px;box-shadow:0 10px 30px rgba(0,0,0,.4);';
    menu.innerHTML = `
      <div style="font-weight:650;margin-bottom:6px;" id="pk-seller-name">${localStorage.getItem('pk_seller_name_v1') || 'Seller'}</div>
      <button id="pk-change-av" style="width:100%;background:none;border:0;color:#fff;text-align:left;padding:6px 0;cursor:pointer;">Cập nhật ảnh đại diện</button>
      <input type="file" id="pk-av-file" accept="image/*" style="display:none">
    `;

    av.onclick = () => { menu.style.display = menu.style.display === 'none' ? 'block' : 'none'; };
    menu.querySelector('#pk-change-av').onclick = () => menu.querySelector('#pk-av-file').click();
    menu.querySelector('#pk-av-file').onchange = (e) => {
      const file = e.target.files[0]; if (!file) return;
      const reader = new FileReader();
      reader.onload = (ev) => {
        const img = new Image();
        img.onload = () => {
          const c = document.createElement('canvas'); c.width = 128; c.height = 128;
          const ctx = c.getContext('2d');
          const min = Math.min(img.width, img.height);
          ctx.drawImage(img, (img.width-min)/2, (img.height-min)/2, min, min, 0, 0, 128, 128);
          const data = c.toDataURL('image/jpeg', 0.85);
          localStorage.setItem('pk_seller_avatar_v1', data);
          av.innerHTML = '';
          const ni = document.createElement('img'); ni.src = data; ni.style.cssText = 'width:100%;height:100%;object-fit:cover;';
          av.appendChild(ni);
          menu.style.display = 'none';
        };
        img.src = ev.target.result;
      };
      reader.readAsDataURL(file);
    };

    wrap.appendChild(themeBtn);
    wrap.appendChild(av);
    wrap.appendChild(menu);
    header.style.position = 'relative';
    header.appendChild(wrap);
    return true;
  }

  const iv = setInterval(() => { if (tryInject()) clearInterval(iv); }, 500);
  setTimeout(() => clearInterval(iv), 15000);
})();
