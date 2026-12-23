// Runs inside the preview sandbox page: draws one document, picture or other file the viewer hands over, and nothing else.
// See that file for the walls around it. This script takes exactly one file, from the page that framed it, and
// only reports back: ready, done (with facts for the Details panel), error, or a link the person clicked.
(function () {
    'use strict';
    const kind = ['sheet', 'picture', 'rich'].includes(document.documentElement.dataset.kind) ? document.documentElement.dataset.kind : 'doc';
    const status = document.getElementById('status');
    const parentWindow = window.parent;
    let taken = false;
    if (kind === 'picture') status.textContent = ''; // the viewer shows its own spinner

    const tell = (message) => { try { parentWindow.postMessage(message, '*'); } catch (error) { /* the viewer closed */ } };
    const fail = (text) => {
        status.textContent = text;
        status.hidden = false;
        tell({ type: 'bx-office', event: 'error', message: text });
    };

    // Links never navigate here: the viewer is told, and asks before opening them in a new tab
    document.addEventListener('click', (event) => {
        const link = event.target.closest && event.target.closest('a[href]');
        if (!link) return;
        event.preventDefault();
        const href = link.getAttribute('href') || '';
        if (href.startsWith('#')) {
            const id = decodeURIComponent(href.slice(1));
            const target = id && (document.getElementById(id) || document.querySelector(`[name="${CSS.escape(id)}"]`));
            if (target) target.scrollIntoView({ block: 'start' });
            return;
        }
        tell({ type: 'bx-office', event: 'link', href: href.slice(0, 2048) });
    }, true);
    document.addEventListener('submit', (event) => event.preventDefault(), true);

    window.addEventListener('message', (event) => {
        // One file, once, from the page that framed this one
        if (taken || event.source !== parentWindow) return;
        const data = event.data;
        if (!data || data.type !== 'bx-office-render' || !(data.bytes instanceof ArrayBuffer)) return;
        taken = true;
        const bytes = data.bytes;
        if (kind === 'rich') {
            renderRich(String(data.format || ''), bytes).catch((error) => fail(error && error.richMessage ? error.richMessage : "This file couldn't be opened here."));
            return;
        }
        if (kind === 'picture') {
            renderPicture(String(data.picture || ''), bytes).catch((error) => fail(error && error.pictureMessage ? error.pictureMessage : "This file couldn't be shown here."));
            return;
        }
        (kind === 'sheet' ? renderSheet(bytes) : renderDoc(bytes)).catch((error) => {
            fail(error && error.richMessage ? error.richMessage : kind === 'sheet' ? "This spreadsheet couldn't be opened here." : "This document couldn't be opened here.");
        });
    });

    // MARK: Word
    async function renderDoc(bytes) {
        if (!window.docx || !window.JSZip) throw new Error('missing library');
        await window.bxCheckZip(await window.JSZip.loadAsync(bytes));
        const host = document.getElementById('doc');
        const styles = document.createElement('div');
        document.head.appendChild(styles);
        await window.docx.renderAsync(bytes, host, styles, {
            className: 'docx',
            inWrapper: true,
            ignoreWidth: false,
            ignoreHeight: false,
            ignoreFonts: false,
            breakPages: true,
            ignoreLastRenderedPageBreak: true,
            experimental: false,
            trimXmlDeclaration: true,
            useBase64URL: true,          // pictures and fonts as data: URLs from the file itself
            renderChanges: false,
            renderHeaders: true,
            renderFooters: true,
            renderFootnotes: true,
            renderEndnotes: true,
            renderComments: false,
            renderAltChunks: false,      // embedded HTML pages are never shown
            debug: false,
        });
        status.hidden = true;
        host.hidden = false;
        const fit = () => {
            const page = host.querySelector('section.docx');
            const wrapper = host.querySelector('.docx-wrapper');
            if (!page || !wrapper) return;
            wrapper.style.zoom = '';
            const width = page.offsetWidth + 24;
            const room = document.documentElement.clientWidth;
            wrapper.style.zoom = width > room ? String(Math.max(0.3, room / width)) : '';
        };
        fit();
        window.addEventListener('resize', fit);
        tell({ type: 'bx-office', event: 'done', facts: { pages: host.querySelectorAll('section.docx').length } });
    }

    // MARK: Excel
    const MAX_ROWS = 5000, MAX_COLS = 200;
    const colName = (index) => {
        let name = '';
        for (let n = index + 1; n > 0; n = Math.floor((n - 1) / 26)) name = String.fromCharCode(65 + ((n - 1) % 26)) + name;
        return name;
    };

    async function renderSheet(bytes) {
        if (!window.XLSX || !window.JSZip) throw new Error('missing library');
        const head = new Uint8Array(bytes, 0, Math.min(2, bytes.byteLength));
        if (head[0] === 0x50 && head[1] === 0x4b) await window.bxCheckZip(await window.JSZip.loadAsync(bytes)); // older .xls and .csv aren't ZIPs
        const book = window.XLSX.read(new Uint8Array(bytes), {
            type: 'array',
            sheetRows: MAX_ROWS + 1,   // never parses more rows than are shown
            cellFormula: false,
            cellHTML: false,
            cellStyles: false,
            bookVBA: false,            // macros are never read, let alone run
            bookFiles: false,
            WTF: false,
        });
        const root = document.getElementById('sheet');
        const grid = document.createElement('div');
        grid.className = 'grid';
        const note = document.createElement('p');
        note.className = 'note';
        note.hidden = true;
        const tabs = document.createElement('div');
        tabs.className = 'tabs';
        tabs.setAttribute('role', 'tablist');
        const names = book.SheetNames || [];
        const hidden = (book.Workbook && book.Workbook.Sheets) || [];
        const show = (index) => {
            [...tabs.children].forEach((button, i) => {
                button.classList.toggle('on', i === index);
                button.setAttribute('aria-selected', i === index ? 'true' : 'false');
            });
            const sheet = book.Sheets[names[index]];
            grid.replaceChildren();
            grid.scrollTop = 0;
            grid.scrollLeft = 0;
            note.hidden = true;
            const ref = sheet && sheet['!ref'];
            if (!ref) {
                const empty = document.createElement('div');
                empty.className = 'empty';
                empty.textContent = 'This sheet is empty.';
                grid.appendChild(empty);
                return;
            }
            const range = window.XLSX.utils.decode_range(ref);
            const fullRange = sheet['!fullref'] ? window.XLSX.utils.decode_range(sheet['!fullref']) : range;
            const lastCol = Math.min(range.e.c, range.s.c + MAX_COLS - 1);
            const lastRow = Math.min(range.e.r, range.s.r + MAX_ROWS - 1);
            const table = document.createElement('table');
            const head = document.createElement('thead');
            const headRow = document.createElement('tr');
            const corner = document.createElement('th');
            corner.className = 'rn';
            headRow.appendChild(corner);
            for (let c = range.s.c; c <= lastCol; c++) {
                const th = document.createElement('th');
                th.textContent = colName(c);
                headRow.appendChild(th);
            }
            head.appendChild(headRow);
            table.appendChild(head);
            const body = document.createElement('tbody');
            for (let r = range.s.r; r <= lastRow; r++) {
                const tr = document.createElement('tr');
                const rn = document.createElement('td');
                rn.className = 'rn';
                rn.textContent = String(r + 1);
                tr.appendChild(rn);
                for (let c = range.s.c; c <= lastCol; c++) {
                    const td = document.createElement('td');
                    const cell = sheet[window.XLSX.utils.encode_cell({ r, c })];
                    if (cell) {
                        let text = '';
                        try { text = window.XLSX.utils.format_cell(cell); } catch (error) { text = cell.v == null ? '' : String(cell.v); }
                        td.textContent = text;
                        if (cell.t === 'n') td.className = 'num';
                    }
                    tr.appendChild(td);
                }
                body.appendChild(tr);
            }
            table.appendChild(body);
            grid.appendChild(table);
            const moreRows = fullRange.e.r > lastRow, moreCols = range.e.c > lastCol;
            if (moreRows || moreCols) {
                note.textContent = `Showing the first ${moreRows ? `${MAX_ROWS.toLocaleString()} rows` : ''}${moreRows && moreCols ? ' and ' : ''}${moreCols ? `${MAX_COLS} columns` : ''}. Download the file to see all of it.`;
                note.hidden = false;
            }
        };
        names.forEach((name, i) => {
            const button = document.createElement('button');
            button.type = 'button';
            button.setAttribute('role', 'tab');
            button.textContent = name;
            if (hidden[i] && hidden[i].Hidden) { button.classList.add('hidden-sheet'); button.title = 'Hidden sheet'; }
            button.addEventListener('click', () => show(i));
            tabs.appendChild(button);
        });
        root.append(grid, note, tabs);
        if (names.length < 2) tabs.hidden = true;
        status.hidden = true;
        root.hidden = false;
        const first = hidden.findIndex((s) => !s || !s.Hidden);
        show(names.length ? Math.max(0, first) : 0);
        tell({ type: 'bx-office', event: 'done', facts: { sheets: names.length } });
    }

    // MARK: PowerPoint, ePub, RTF (js/preview-rich.js) and the formats in js/preview-more.js
    async function renderRich(format, bytes) {
        if (!['slides', 'book', 'rtf', 'calendar', 'contacts', 'email', 'notebook', 'odt', 'odp', 'font', 'worddoc'].includes(format) || typeof window.bxRenderRich !== 'function') throw new Error('unknown');
        const host = document.getElementById('rich');
        const facts = await window.bxRenderRich(format, bytes, host);
        status.hidden = true;
        host.hidden = false;
        tell({ type: 'bx-office', event: 'done', facts: facts || {} });
    }

    // MARK: Pictures (decoded by js/preview-pictures.js)
    // The viewer lets taps and swipes pass through this frame (pointer-events: none), so it is told where the picture
    // sits, to know a tap on the space around it from a tap on it
    async function renderPicture(type, bytes) {
        if (!['svg', 'tiff', 'raw', 'psd', 'image'].includes(type) || typeof window.bxDrawPicture !== 'function') throw new Error('unknown');
        const picture = await window.bxDrawPicture(type, new Uint8Array(bytes));
        const canvas = picture.canvas;
        canvas.setAttribute('aria-hidden', 'true');
        if (picture.alpha) canvas.classList.add('alpha');
        const host = document.getElementById('picture');
        host.replaceChildren(canvas);
        status.hidden = true;
        host.hidden = false;
        const where = () => {
            const r = canvas.getBoundingClientRect();
            tell({ type: 'bx-office', event: 'rect', rect: { x: r.left, y: r.top, w: r.width, h: r.height } });
        };
        const facts = {};
        if (type === 'tiff' || type === 'raw' || type === 'psd') {
            facts.width = picture.width || canvas.width;
            facts.height = picture.height || canvas.height;
        }
        tell({ type: 'bx-office', event: 'done', facts });
        where();
        window.addEventListener('resize', where);
    }

    tell({ type: 'bx-office', event: 'ready' });
})();
