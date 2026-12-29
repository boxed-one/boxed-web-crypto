/**
 * The page of a link to several picked things, on top of js/folder-link-landing.js: a gallery when everything is a photo
 * or video (a list with small pictures otherwise), Select to download some of them, and a viewer.
 *
 * Every picture is made in this browser from the file itself, decrypted and checked like a download: the server has no
 * pictures for a link. So they're drawn only as they come near the screen, a few at a time, and a big file keeps a plain
 * tile until it's opened. On a link with a download limit nothing is drawn until this visit has been counted, which
 * opening one does. Nothing is kept once the page is closed.
 */
(function () {
  'use strict';

  const L = () => window.BoxedFolderLinkLanding;
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const MB = 1048576;
  const DRAWN = { photo: 40 * MB, video: 30 * MB }; // up to this size a tile gets its picture by itself
  const OPENED = 400 * MB; // up to this size the viewer opens it
  const AT_ONCE = 3;
  const SIDE = 480; // px, a tile's picture
  const TYPES = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', avif: 'image/avif', bmp: 'image/bmp', heic: 'image/heic', heif: 'image/heif', mp4: 'video/mp4', m4v: 'video/mp4', mov: 'video/quicktime', webm: 'video/webm' };
  const typeOf = (name) => TYPES[String(name).split('.').pop().toLowerCase()] || 'application/octet-stream';
  const clock = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`;

  /** Whether a tile's picture may be made by itself: not on a limited link before the visit counts, and not from a big file */
  function mayDraw(view, item) {
    const kind = L().looks(item);
    return !!kind && item.state === 'ok' && item.size > 0 && item.size <= DRAWN[kind] && (!view.limited || view.counted);
  }

  async function blobOf(view, item, signal) {
    return new Blob([await L().readFile(view, item, { signal, look: !view.limited })], { type: typeOf(item.name) });
  }
  async function bitmapOf(blob) {
    if (window.BoxedHeic && await window.BoxedHeic.isHeic(blob)) {
      try { return await createImageBitmap(blob); } catch (e) { return window.BoxedHeic.decode(blob); } // Safari opens HEIC itself
    }
    return createImageBitmap(blob);
  }
  /** A square JPEG of the middle of a picture */
  function square(source, width, height) {
    const from = Math.min(width, height), side = Math.min(SIDE, from);
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = side;
    canvas.getContext('2d').drawImage(source, (width - from) / 2, (height - from) / 2, from, from, 0, 0, side, side);
    return new Promise((resolve, reject) => canvas.toBlob((b) => { canvas.width = canvas.height = 0; if (b) resolve(b); else reject(new Error('no picture')); }, 'image/jpeg', 0.82));
  }
  function frameOf(blob) {
    return new Promise((resolve, reject) => {
      const video = document.createElement('video'), url = URL.createObjectURL(blob);
      const end = (fn, value) => { clearTimeout(timer); video.removeAttribute('src'); video.load(); URL.revokeObjectURL(url); fn(value); };
      const timer = setTimeout(() => end(reject, new Error('no picture')), 15000);
      video.muted = true; video.playsInline = true; video.preload = 'auto';
      video.onerror = () => end(reject, new Error('no picture'));
      video.onloadeddata = () => { video.currentTime = Math.min(0.1, (video.duration || 0) / 2); };
      video.onseeked = async () => {
        const seconds = Number.isFinite(video.duration) ? video.duration : 0;
        try { const picture = await square(video, video.videoWidth, video.videoHeight); end(resolve, { picture, seconds }); } catch (e) { end(reject, e); }
      };
      video.src = url;
    });
  }
  async function draw(view, item) {
    const blob = await blobOf(view, item);
    if (L().looks(item) === 'video') return frameOf(blob);
    const bitmap = await bitmapOf(blob);
    try { return { picture: await square(bitmap, bitmap.width, bitmap.height) }; } finally { bitmap.close(); }
  }

  function start(view, ui) {
    const { root, list, crumbs, allBtn, say } = ui;
    const pickBtn = document.getElementById('fl-pick');
    const dialog = document.getElementById('fl-viewer');
    const allText = allBtn.querySelector('span');
    const drawn = new Map(); // id → { url, seconds } | 'failed'
    const waiting = [];
    const asked = new Set();
    let busy = 0;
    let picked = null; // a Set of ids while choosing
    let here = [];
    let folder = view.tree.root.id;

    // ---------------------------------------------------------------------------------------- pictures
    const seen = new IntersectionObserver((entries) => entries.forEach((e) => {
      const id = e.target.getAttribute('data-pic');
      const at = waiting.indexOf(id);
      if (e.isIntersecting && at === -1 && !asked.has(id)) waiting.push(id);
      else if (!e.isIntersecting && at !== -1) waiting.splice(at, 1); // scrolled past before its turn
      if (e.isIntersecting) next();
    }), { rootMargin: '300px' });
    function paint(id) {
      const pic = drawn.get(id);
      if (!pic || pic === 'failed') return;
      list.querySelectorAll(`[data-pic="${id}"]`).forEach((tile) => {
        if (tile.querySelector('img')) return;
        const img = document.createElement('img');
        img.src = pic.url;
        img.alt = '';
        tile.appendChild(img);
        tile.classList.add('has-pic');
        const time = tile.querySelector('.fl-time');
        if (time && pic.seconds) time.textContent = clock(pic.seconds);
      });
    }
    async function next() {
      while (busy < AT_ONCE && waiting.length) {
        const id = waiting.shift(), item = view.tree.byId.get(id);
        if (!item || asked.has(id) || !mayDraw(view, item)) continue;
        asked.add(id);
        busy++;
        draw(view, item).then(({ picture, seconds }) => { drawn.set(id, { url: URL.createObjectURL(picture), seconds }); paint(id); })
          .catch(() => drawn.set(id, 'failed')).finally(() => { busy--; next(); });
      }
    }
    function watch() {
      seen.disconnect();
      waiting.length = 0;
      list.querySelectorAll('[data-pic]').forEach((tile) => {
        const id = tile.getAttribute('data-pic');
        if (drawn.has(id)) paint(id); else seen.observe(tile);
      });
    }

    // ---------------------------------------------------------------------------------------- the gallery and the list
    const pick = (item) => (picked ? `<input type="checkbox" class="fl-check" data-pick="${esc(item.id)}"${picked.has(item.id) ? ' checked' : ''}${item.state !== 'ok' ? ' disabled' : ''} aria-label="Select ${esc(item.name)}">` : '');
    function gallery(folderId, items) {
      if (folder !== folderId) { folder = folderId; if (picked) choose(false, true); }
      const all = items.length > 0 && items.every((i) => L().looks(i));
      list.classList.toggle('is-gallery', all);
      if (!all) return false;
      list.innerHTML = items.map((i) => {
        const video = L().looks(i) === 'video';
        return `<li class="fl-tile">${pick(i)}<button type="button" data-view="${esc(i.id)}" data-pic="${esc(i.id)}" title="${esc(i.name)}" aria-label="${picked ? 'Select' : 'Open'} ${esc(i.name)}"><i class="fa-solid ${video ? 'fa-film' : 'fa-file-image'}" aria-hidden="true"></i>${video ? '<span class="fl-time">Video</span>' : ''}</button></li>`;
      }).join('');
      drawnList(items);
      return true;
    }
    function drawnList(items) {
      here = items;
      pickBtn.hidden = !picked && items.length < 2;
      watch();
    }
    function choose(on, quiet) {
      picked = on ? new Set() : null;
      root.classList.toggle('is-picking', on);
      pickBtn.textContent = on ? 'Cancel' : 'Select';
      buttons();
      if (!quiet) ui.show(folder);
    }
    function buttons() {
      allText.textContent = picked ? (picked.size ? `Download ${picked.size.toLocaleString()}` : 'Download') : 'Download all';
      allBtn.disabled = !!picked && !picked.size;
    }
    function toggle(id) {
      const item = view.tree.byId.get(id);
      if (!item || item.state !== 'ok') return;
      if (picked.has(id)) picked.delete(id); else picked.add(id);
      list.querySelectorAll(`[data-pick="${id}"]`).forEach((c) => { c.checked = picked.has(id); });
      buttons();
    }
    pickBtn.addEventListener('click', () => choose(!picked));
    // Before the page's own listeners: while choosing, a press on a row or a tile chooses it
    root.addEventListener('click', (e) => {
      if (picked && e.target.closest('#fl-all')) {
        e.stopPropagation();
        const ids = new Set(picked), one = ids.size === 1 ? view.tree.byId.get([...ids][0]) : null;
        if (!ids.size) return;
        choose(false);
        if (one && one.kind === 'file') ui.getOne(one, allBtn).then(watch); else ui.getAll(ids).then(watch);
        return;
      }
      if (picked && e.target.closest('.fl-list')) {
        const box = e.target.closest('.fl-row, .fl-tile');
        const check = box && box.querySelector('[data-pick]');
        if (!check) return;
        e.stopPropagation();
        if (e.target === check) setTimeout(() => toggle(check.dataset.pick)); // after the browser's own tick
        else toggle(check.dataset.pick);
        return;
      }
      const open = e.target.closest('[data-view]');
      if (open) see(open.getAttribute('data-view'));
    }, true);

    // ---------------------------------------------------------------------------------------- the viewer
    let turn = 0;
    let shown = null;
    let stop = null;
    let url = null;
    const media = () => here.filter((i) => L().looks(i) && i.state === 'ok');
    function empty() {
      if (stop) stop.abort();
      stop = null;
      if (url) URL.revokeObjectURL(url);
      url = null;
    }
    async function see(id) {
      const all = media(), at = all.findIndex((i) => i.id === id), item = all[at];
      if (!item) return;
      const mine = ++turn;
      empty();
      shown = item;
      dialog.innerHTML = `<header><p><b>${esc(item.name)}</b><span>${at + 1} of ${all.length.toLocaleString()}, ${esc(L().formatBytes(item.size))}</span></p>
          <button type="button" class="fl-btn" data-v="get" aria-label="Download ${esc(item.name)}"><i class="fa-solid fa-download" aria-hidden="true"></i></button>
          <button type="button" class="fl-btn" data-v="close" aria-label="Close"><i class="fa-solid fa-xmark" aria-hidden="true"></i></button></header>
        <div class="fl-stage"><p class="fl-wait" role="status">Opening…</p></div>
        ${all.length > 1 ? '<button type="button" class="fl-turn is-back" data-v="back" aria-label="The one before"><i class="fa-solid fa-arrow-down" aria-hidden="true"></i></button><button type="button" class="fl-turn is-on" data-v="on" aria-label="The next one"><i class="fa-solid fa-arrow-down" aria-hidden="true"></i></button>' : ''}`;
      if (!dialog.open) dialog.showModal();
      const stage = dialog.querySelector('.fl-stage');
      const tell = (text) => { stage.innerHTML = `<p class="fl-wait" role="status">${esc(text)}</p>`; };
      if (item.size > OPENED) { tell('This one is too big to open here. Download it instead.'); return; }
      const mineStop = stop = new AbortController();
      try {
        const counted = view.counted;
        if (view.limited) await L().count(view);
        let blob = await blobOf(view, item, mineStop.signal);
        if (mine !== turn) return;
        const video = L().looks(item) === 'video';
        if (!video && window.BoxedHeic && await window.BoxedHeic.isHeic(blob) && !(await createImageBitmap(blob).then((b) => { b.close(); return true; }, () => false))) blob = await window.BoxedHeic.toJpeg(blob);
        if (mine !== turn) return;
        url = URL.createObjectURL(blob);
        const el = document.createElement(video ? 'video' : 'img');
        if (video) { el.controls = true; el.playsInline = true; el.autoplay = true; } else el.alt = item.name;
        el.onerror = () => { if (mine === turn) tell(`This browser can't show this ${video ? 'video' : 'photo'}. Download it instead.`); };
        el.src = url;
        stage.replaceChildren(el);
        if (!counted && view.counted) watch(); // the visit counts now, so the pictures may be drawn
      } catch (error) {
        if (mine === turn) tell(error.message || 'This couldn\'t be opened. Try again.');
      }
    }
    function step(by) {
      const all = media(), at = all.findIndex((i) => shown && i.id === shown.id);
      if (all.length > 1) see(all[(at + by + all.length) % all.length].id);
    }
    dialog.addEventListener('click', (e) => {
      const b = e.target.closest('[data-v]');
      if (!b) { if (e.target.classList.contains('fl-stage')) dialog.close(); return; }
      const what = b.dataset.v;
      if (what === 'close') dialog.close();
      else if (what === 'back') step(-1);
      else if (what === 'on') step(1);
      else if (what === 'get') {
        const line = dialog.querySelector('header span'), was = line.textContent;
        line.textContent = 'Downloading…';
        ui.getOne(shown, b).then(() => {
          const said = document.getElementById('fl-status');
          line.textContent = said.classList.contains('is-error') ? said.textContent : was;
          if (view.counted) watch();
        });
      }
    });
    dialog.addEventListener('keydown', (e) => {
      if (e.target.tagName === 'VIDEO') return; // its own arrows
      if (e.key === 'ArrowLeft') { e.preventDefault(); step(-1); }
      if (e.key === 'ArrowRight') { e.preventDefault(); step(1); }
    });
    let touch = null;
    dialog.addEventListener('touchstart', (e) => { touch = e.touches.length === 1 ? e.touches[0].clientX : null; }, { passive: true });
    dialog.addEventListener('touchend', (e) => {
      if (touch === null) return;
      const by = e.changedTouches[0].clientX - touch;
      touch = null;
      if (Math.abs(by) > 60) step(by > 0 ? -1 : 1);
    });
    dialog.addEventListener('close', () => {
      turn++;
      empty();
      const was = shown;
      shown = null;
      dialog.innerHTML = '';
      const tile = was && list.querySelector(`[data-view="${was.id}"]`);
      if (tile) tile.focus();
    });
    window.addEventListener('pagehide', () => drawn.forEach((p) => p.url && URL.revokeObjectURL(p.url)));

    return { gallery, pick, drawn: drawnList };
  }

  window.BoxedSetPage = { start, mayDraw, clock, typeOf };
})();
