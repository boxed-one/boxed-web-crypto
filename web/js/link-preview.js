/**
 * The preview on a download link's page (share.php?t=…#k=…): the document fills the page, with Download in a slim
 * bar at the top. The file is decrypted in this browser by js/share-link-landing.js, which hands the bytes over.
 *
 * Word, spreadsheets, PowerPoint, ePub, RTF and OpenDocument files are drawn by preview-sandbox.php inside
 * <iframe sandbox="allow-scripts">: an opaque origin with no network and no access to this page, its cookies or
 * the link's key. The decrypted file goes in once, by postMessage, to a frame made for it alone. Pictures and PDFs
 * are shown from a blob: address of their own bytes, with a fixed type; text is shown as text, never as markup.
 *
 * Opening the page must not use up a download (mail scanners open links too): a link with no download limit shows
 * its preview straight away without counting; a link with a limit shows it on a click, which counts like Download.
 */
(function () {
  'use strict';

  const KINDS = {
    docx: 'doc', docm: 'doc', dotx: 'doc', dotm: 'doc', doc: 'worddoc', dot: 'worddoc',
    xlsx: 'sheet', xlsm: 'sheet', xlsb: 'sheet', xls: 'sheet', ods: 'sheet',
    pptx: 'slides', pptm: 'slides', ppsx: 'slides', ppsm: 'slides', potx: 'slides', potm: 'slides',
    epub: 'book', rtf: 'rtf', odt: 'odt', ott: 'odt', odp: 'odp', otp: 'odp',
    pdf: 'pdf',
    jpg: 'image', jpeg: 'image', png: 'image', gif: 'image', webp: 'image', avif: 'image', bmp: 'image',
  };
  // Markdown has its own "Read the note here" view on this page, so it isn't listed
  const TEXT = new Set(['txt', 'text', 'csv', 'tsv', 'log', 'json', 'xml', 'yaml', 'yml', 'ini', 'conf', 'toml', 'sql', 'html', 'htm', 'css',
    'js', 'mjs', 'ts', 'py', 'rb', 'go', 'rs', 'java', 'kt', 'swift', 'c', 'h', 'cpp', 'hpp', 'cs', 'php', 'sh', 'zsh', 'bat', 'ps1']);
  const IMAGE_TYPES = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', avif: 'image/avif', bmp: 'image/bmp' };
  const LABELS = { doc: 'Word document', worddoc: 'Word document', sheet: 'Spreadsheet', slides: 'Presentation', book: 'Book', rtf: 'Document',
    odt: 'Document', odp: 'Presentation', pdf: 'PDF', image: 'Picture', text: 'Text' };
  const ICONS = { doc: 'fa-file-word', worddoc: 'fa-file-word', sheet: 'fa-file-excel', slides: 'fa-file-powerpoint', book: 'fa-book',
    rtf: 'fa-file-lines', odt: 'fa-file-lines', odp: 'fa-file-powerpoint', pdf: 'fa-file-pdf', image: 'fa-file-image', text: 'fa-file-lines' };
  const MAX = 50 * 1048576;
  const MAX_TEXT = 2 * 1048576;

  // What the sandbox may say went wrong (js/preview-sandbox.js, js/preview-rich.js, js/preview-more.js); anything
  // else is shown as a plain failure, so nothing a file does inside the sandbox can put its own words on this page
  const MESSAGES = new Set([
    "This spreadsheet couldn't be opened here.", "This document couldn't be opened here.", "This file couldn't be opened here.",
    'This file is damaged.', "This doesn't look like a PowerPoint file.", 'This presentation has no slides to show.',
    "This doesn't look like an ePub book.", 'This ePub book is damaged.', 'This ePub book has nothing to show.',
    'This book is copy-protected (DRM), so it can only be read in the app it was bought for.',
    "This doesn't look like an RTF file.", 'This RTF file is damaged.', 'This RTF file has no text to show.',
    "This doesn't look like a Word document.", "This doesn't look like an OpenDocument file.",
    'This Word document has no text to show.', 'This Word document is damaged.', 'This document has nothing to show.',
    'This document is password-protected. Download it to open it.',
    'This document was made with Word 95 or earlier, which this preview can’t read. Download it to open it.',
    'This is a newer Word document saved with a .doc name. Download it, or rename it to .docx.',
  ]);
  const FAILED = "This file couldn't be previewed.";

  function ext(name) {
    const s = String(name || '');
    const dot = s.lastIndexOf('.');
    return dot > 0 ? s.slice(dot + 1).toLowerCase() : '';
  }

  function kindFor(name) {
    const e = ext(name);
    if (!e) return null;
    if (KINDS[e]) return KINDS[e];
    return TEXT.has(e) ? 'text' : null;
  }

  function tooBig(name, size) {
    return Number(size) > (kindFor(name) === 'text' ? MAX_TEXT : MAX);
  }

  function safeMessage(message) {
    return MESSAGES.has(message) ? message : FAILED;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  function icon(name) {
    const i = el('i', 'fa-solid ' + name);
    i.setAttribute('aria-hidden', 'true');
    return i;
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return n + ' B';
    const units = ['KB', 'MB', 'GB', 'TB'];
    let v = n / 1024, i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return (v >= 10 ? Math.round(v) : Math.round(v * 10) / 10) + ' ' + units[i];
  }

  // A link clicked inside a document is only opened, in a new tab without a referrer, after the visitor agrees
  function openLink(href) {
    let url;
    try { url = new URL(String(href || '')); } catch (e) { return; }
    if (!/^(https?:|mailto:)$/.test(url.protocol)) return;
    if (window.confirm('This link in the file goes to ' + (url.protocol === 'mailto:' ? url.pathname : url.hostname) +
      '. Only open it if you trust the file.\n\n' + url.href.slice(0, 300))) window.open(url.href, '_blank', 'noopener,noreferrer');
  }

  /**
   * Turns the page into the preview layout. opts: { name, size, free, getBytes: () => Promise<ArrayBuffer>,
   * downloadButton, saveButton (optional), statusEl, errorEl }. Returns false when this file gets no preview.
   */
  function mount(opts) {
    const kind = kindFor(opts.name);
    const shell = document.getElementById('preview-shell');
    if (!kind || !shell || tooBig(opts.name, opts.size)) return false;

    shell.querySelector('#pv-icon').replaceChildren(icon(ICONS[kind] || 'fa-file'));
    shell.querySelector('#pv-name').textContent = opts.name;
    const facts = shell.querySelector('#pv-facts');
    const baseFacts = formatBytes(opts.size) + ', ' + LABELS[kind];
    facts.textContent = baseFacts;
    const stage = shell.querySelector('#pv-stage');
    const foot = shell.querySelector('#pv-count');

    // The bar's buttons work the page's own Download and Save, so the counting, saving and messages stay in one place
    const dl = shell.querySelector('#pv-download');
    const label = dl.querySelector('span');
    const mirror = () => {
      const b = opts.downloadButton;
      dl.disabled = !!b.disabled;
      const text = (b.textContent || '').trim();
      label.textContent = /again/i.test(text) ? 'Download again' : (b.disabled && text ? text : 'Download');
    };
    new MutationObserver(mirror).observe(opts.downloadButton, { attributes: true, childList: true, subtree: true, characterData: true });
    mirror();
    dl.addEventListener('click', () => opts.downloadButton.click());

    const save = shell.querySelector('#pv-save');
    if (opts.saveButton) {
      const panel = opts.saveButton.closest('#save-panel');
      const show = () => { save.hidden = !panel || panel.classList.contains('hidden'); };
      if (panel) new MutationObserver(show).observe(panel, { attributes: true, attributeFilter: ['class'] });
      show();
      save.addEventListener('click', () => opts.saveButton.click());
    }

    const line = shell.querySelector('#pv-status');
    const watch = (source, isError) => {
      if (!source) return;
      const copy = () => {
        const text = source.classList.contains('hidden') ? '' : (source.textContent || '').trim();
        if (isError) { line.dataset.error = text ? '1' : ''; if (text) line.textContent = text; }
        else if (!line.dataset.error && /Downloading|Download complete|cancelled/i.test(text)) line.textContent = text;
      };
      new MutationObserver(copy).observe(source, { attributes: true, childList: true, subtree: true, characterData: true });
    };
    watch(opts.statusEl, false);
    watch(opts.errorEl, true);

    document.body.classList.add('bx-pv-on');
    shell.hidden = false;
    const card = document.getElementById('link-view-root');
    const page = card && card.closest('.visit-page');
    if (page) page.hidden = true;

    const show = async () => {
      stage.replaceChildren(waiting());
      let bytes;
      try {
        bytes = await opts.getBytes();
      } catch (e) {
        if (e && e.message === 'limit_reached') return failed('This link has reached its download limit.');
        return failed(e && e.permanent && !e.isIntegrity ? e.message : FAILED); // a paused link, say
      }
      draw(kind, bytes);
    };

    function waiting() {
      const box = el('div', 'pv-wait');
      box.append(icon('fa-spinner fa-spin'), el('span', '', 'Decrypting in your browser…'));
      return box;
    }

    function failed(message) {
      const box = el('div', 'pv-message');
      box.append(icon('fa-file-circle-exclamation'), el('p', 'pv-message-title', message), el('p', 'pv-message-text', 'Download it to open it on your device.'));
      stage.replaceChildren(box);
    }

    function draw(k, bytes) {
      if (k === 'image' || k === 'pdf') {
        const type = k === 'pdf' ? 'application/pdf' : IMAGE_TYPES[ext(opts.name)];
        const url = URL.createObjectURL(new Blob([bytes], { type }));
        let node;
        if (k === 'image') {
          node = el('img', 'pv-image');
          node.alt = opts.name;
          node.addEventListener('error', () => failed(FAILED));
        } else {
          node = el('iframe', 'pv-pdf');
          node.title = opts.name;
          node.setAttribute('referrerpolicy', 'no-referrer');
        }
        node.src = url;
        const page = el('div', k === 'image' ? 'pv-picture' : 'pv-page pv-page-full');
        page.append(node);
        stage.replaceChildren(page);
        return;
      }
      if (k === 'text') {
        const page = el('div', 'pv-page');
        page.append(el('pre', 'pv-text', new TextDecoder('utf-8', { fatal: false }).decode(bytes)));
        stage.replaceChildren(page);
        return;
      }
      sandbox(k, bytes);
    }

    function sandbox(k, bytes) {
      // Word and OpenDocument files draw their own pages, so they sit straight on the stage
      const page = el('div', 'pv-page pv-page-full' + (k === 'sheet' ? ' is-sheet' : '') + (['doc', 'worddoc', 'odt', 'rtf'].includes(k) ? ' is-paper' : ''));
      const frame = document.createElement('iframe');
      frame.className = 'pv-frame';
      frame.setAttribute('sandbox', 'allow-scripts');
      frame.setAttribute('referrerpolicy', 'no-referrer');
      frame.setAttribute('allow', "camera 'none'; microphone 'none'; geolocation 'none'; clipboard-read 'none'; clipboard-write 'none'; fullscreen 'none'; payment 'none'");
      frame.title = opts.name;
      frame.src = 'preview-sandbox.php?kind=' + (k === 'sheet' ? 'sheet' : k === 'doc' ? 'doc' : 'rich');
      page.append(frame);
      stage.replaceChildren(page, waiting());
      let sent = false, finished = false;
      const onMessage = (event) => {
        const data = event.data;
        if (event.source !== frame.contentWindow || !data || data.type !== 'bx-office') return;
        if (data.event === 'ready' && !sent) {
          sent = true;
          const buffer = bytes instanceof ArrayBuffer ? bytes : bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
          frame.contentWindow.postMessage({ type: 'bx-office-render', format: k, bytes: buffer }, '*', [buffer]);
          bytes = null;
        } else if (data.event === 'done' && sent) {
          finished = true;
          const wait = stage.querySelector('.pv-wait');
          if (wait) wait.remove();
          const f = data.facts || {};
          const n = [['pages', 'page'], ['slides', 'slide'], ['sheets', 'sheet'], ['chapters', 'chapter']]
            .map(([key, word]) => (Number.isInteger(f[key]) && f[key] > 0 && f[key] < 1e6 ? f[key] + ' ' + word + (f[key] === 1 ? '' : 's') : null))
            .find(Boolean);
          if (n) foot.textContent = n + '. ';
        } else if (data.event === 'error' && !finished) {
          finished = true;
          window.removeEventListener('message', onMessage);
          failed(safeMessage(data.message));
        } else if (data.event === 'link' && sent) {
          openLink(data.href);
        }
      };
      window.addEventListener('message', onMessage);
      // A sandbox that never says it's ready (blocked, offline) shouldn't spin forever
      setTimeout(() => { if (!sent && frame.isConnected) { window.removeEventListener('message', onMessage); failed("This preview couldn't be loaded."); } }, 20000);
    }

    if (opts.free) {
      show();
    } else {
      // A link with a download limit: one click, and the preview counts like Download
      const box = el('div', 'pv-message');
      const button = el('button', 'btn');
      button.type = 'button';
      button.append(icon('fa-eye'), el('span', '', 'Show preview'));
      button.addEventListener('click', show);
      box.append(icon(ICONS[kind] || 'fa-file'), el('p', 'pv-message-title', opts.name),
        el('p', 'pv-message-text', 'This link has a download limit. Showing the preview uses one download, the same as Download.'), button);
      stage.replaceChildren(box);
    }
    return true;
  }

  window.BoxedLinkPreview = { kindFor, tooBig, safeMessage, mount };
})();
