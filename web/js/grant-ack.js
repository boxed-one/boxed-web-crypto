// The question Boxed asks before it opens one of your own files it can't prove you (or your senders) added.
//
//   window.BoxedGrantAck.ask({ fileId, name, linkTitle, key }) -> Promise<boolean>   (true: open it)
//     key: what is being asked about, "file:<id>" or "version:<id>" (each asks on its own); the file if left out.
//
//   window.BoxedGrantAck.legacy(accountTag) -> Promise<'trust' | 'ask' | null>
//     The one-time question about files from before Boxed kept track of where files came from, asked after an unlock
//     (js/keys.js). null: not asked (already answered, nothing that old, or it couldn't be saved).
//
// One dialog at a time. Others that come in meanwhile wait ("2 more waiting"), and a box lets one answer cover
// everything waiting at that moment. Escape and clicks outside do nothing: the question has to be answered.
// The look follows the other dialogs (fade and rise, a sheet from the bottom on phones, reduced motion fades only);
// it brings its own styles and focus handling so it works on every page that loads keys.js.
(function () {
    'use strict';

    const GENERAL = {
        title: "Boxed can't confirm you added this file",
        body: "It may have come from a device that was locked, someone you share with, or a change Boxed didn't expect. Open it only if you expected it."
    };
    const FROM_LINK_BODY = "Boxed can't confirm it was sent from that page. Open it only if you expected it.";

    /** The words for one request. A link title is only used when there is one; otherwise the general wording. */
    function copy(req) {
        const title = req && typeof req.linkTitle === 'string' && req.linkTitle !== '' ? req.linkTitle : null;
        if (title === null) return { title: GENERAL.title, body: GENERAL.body };
        return { title: 'This file came through your request link “' + title + '”', body: FROM_LINK_BODY };
    }

    /**
     * What a key press does inside the dialog: 'none' (let it be) or move focus to the 'first' or 'last' control.
     * Escape is deliberately none. index is where focus is now in the dialog's controls (-1: outside them).
     */
    function keyAction(event, index, count) {
        if (!event || event.key !== 'Tab' || count < 1) return 'none';
        if (index < 0) return 'first';
        if (event.shiftKey && index === 0) return 'last';
        if (!event.shiftKey && index === count - 1) return 'first';
        return 'none';
    }

    /**
     * The queue, apart from the page. present(req) shows one question and resolves to { open, others }; onWaiting(n)
     * hears how many are waiting behind the one shown. A file already waiting or shown asks only once. req.key says
     * what the question is about ("file:<id>" or "version:<id>", from js/keys.js), so a file and each of its older
     * versions are separate questions; without one it is the file.
     */
    function makeQueue(present, onWaiting) {
        const pending = []; // { req, resolvers: [] } waiting behind the one shown
        let current = null; // { req, resolvers }
        let running = false;
        const notify = () => { if (typeof onWaiting === 'function') onWaiting(pending.length); };

        async function run() {
            if (running) return;
            running = true;
            while (pending.length) {
                current = pending.shift();
                notify();
                let answer;
                try { answer = await present(current.req); } catch (e) { answer = { open: false, others: false }; }
                const open = !!(answer && answer.open);
                const batch = [current];
                // Only what is waiting right now; anything asked after this is asked on its own
                if (answer && answer.others) batch.push(...pending.splice(0, pending.length));
                current = null;
                for (const item of batch) for (const resolve of item.resolvers) resolve(open);
                notify();
            }
            running = false;
        }

        function ask(req) {
            return new Promise((resolve) => {
                const keyOf = (r) => (typeof r.key === 'string' && r.key !== '' ? r.key : 'file:' + String(r.fileId));
                const key = keyOf(req);
                const same = (current && keyOf(current.req) === key && current) || pending.find((p) => keyOf(p.req) === key);
                if (same) same.resolvers.push(resolve);
                else pending.push({ req, resolvers: [resolve] });
                notify();
                // After the caller's current turn, so asks made together are counted together
                Promise.resolve().then(run);
            });
        }

        return { ask, waiting: () => pending.length, idle: () => !running };
    }

    const CSS = `
.bx-ack{position:fixed;inset:0;z-index:160;display:flex;align-items:center;justify-content:center;padding:16px;background:rgba(9,11,15,.42);backdrop-filter:blur(3px);-webkit-backdrop-filter:blur(3px);animation:bx-ack-fade .18s ease-out both}
.bx-ack.is-out{animation:bx-ack-fade-out .16s ease-in both;pointer-events:none}
.bx-ack-panel{width:100%;max-width:440px;max-height:calc(100vh - 32px);overflow-y:auto;background:var(--bx-panel,#fff);color:var(--bx-ink,#1f2328);border:1px solid var(--bx-line,#e6e7ea);border-radius:18px;padding:22px 22px 20px;box-shadow:0 1px 2px rgba(15,23,42,.06),0 24px 64px -12px rgba(15,23,42,.28);animation:bx-ack-rise .26s cubic-bezier(.16,1,.3,1) both;font-family:inherit}
.bx-ack.is-out .bx-ack-panel{animation:bx-ack-sink .16s ease-in both}
.bx-ack-panel:focus{outline:none}
.bx-ack-head{display:flex;gap:14px;align-items:flex-start}
.bx-ack-icon{flex:none;width:40px;height:40px;border-radius:12px;display:flex;align-items:center;justify-content:center;background:oklch(0.95 0.04 165);color:oklch(0.42 0.09 165);font-size:17px}
.bx-ack-text{min-width:0}
.bx-ack-title{margin:2px 0 6px;font-size:17px;line-height:1.3;font-weight:600;letter-spacing:-.005em;color:var(--bx-ink,#1f2328);overflow-wrap:anywhere}
.bx-ack-name{margin:0 0 8px;font-size:13px;line-height:1.4;color:var(--bx-muted,#6b7079);overflow-wrap:anywhere}
.bx-ack-name:empty{display:none}
.bx-ack-body{margin:0;font-size:14px;line-height:1.55;color:var(--bx-soft,#4b5058)}
.bx-ack-more{margin:14px 0 0;padding:10px 12px;border-radius:10px;background:var(--bx-raise,#f6f7f8);font-size:13px;color:var(--bx-soft,#4b5058)}
.bx-ack-more[hidden]{display:none}
.bx-ack-more label{display:flex;gap:8px;align-items:center;margin-top:8px;cursor:pointer;color:var(--bx-ink,#1f2328)}
.bx-ack-more label[hidden]{display:none}
.bx-ack-more input{width:16px;height:16px;margin:0;accent-color:oklch(0.62 0.11 165)}
.bx-ack-row{display:flex;justify-content:flex-end;gap:8px;margin-top:20px}
.bx-ack-btn{display:inline-flex;align-items:center;justify-content:center;min-height:38px;padding:0 16px;border-radius:10px;font:inherit;font-size:14px;font-weight:600;line-height:1;cursor:pointer;white-space:nowrap;transition:background .12s,filter .12s}
.bx-ack-btn:focus-visible,.bx-ack-more input:focus-visible{outline:2px solid oklch(0.62 0.11 165);outline-offset:2px}
.bx-ack-btn.is-ghost{background:transparent;color:var(--bx-ink,#1f2328);border:1px solid var(--bx-line-2,#dcdfe4)}
.bx-ack-btn.is-ghost:hover{background:var(--bx-raise,#f2f3f5)}
.bx-ack-btn.is-primary{background:oklch(0.82 0.11 165);color:oklch(0.25 0.05 165);border:1px solid transparent;box-shadow:0 1px 2px rgba(15,23,42,.12)}
.bx-ack-btn.is-primary:hover{filter:brightness(.95)}
html.bx-ack-open{overflow:hidden}
@keyframes bx-ack-fade{from{opacity:0}to{opacity:1}}
@keyframes bx-ack-fade-out{from{opacity:1}to{opacity:0}}
@keyframes bx-ack-rise{from{opacity:0;transform:translateY(10px) scale(.975)}to{opacity:1;transform:none}}
@keyframes bx-ack-sink{from{opacity:1;transform:none}to{opacity:0;transform:translateY(6px) scale(.985)}}
@keyframes bx-ack-up{from{transform:translateY(100%)}to{transform:none}}
@keyframes bx-ack-down{from{transform:none}to{transform:translateY(100%)}}
@media (max-width:520px){
 .bx-ack{align-items:flex-end;padding:0}
 .bx-ack-panel{max-width:none;border-radius:20px 20px 0 0;padding-bottom:calc(20px + env(safe-area-inset-bottom));animation-name:bx-ack-up;animation-duration:.3s}
 .bx-ack.is-out .bx-ack-panel{animation-name:bx-ack-down}
 .bx-ack-row{flex-direction:column-reverse}
 .bx-ack-btn{width:100%}
}
@media (prefers-reduced-motion:reduce){
 .bx-ack-panel{animation-name:bx-ack-fade}
 .bx-ack.is-out .bx-ack-panel{animation-name:bx-ack-fade-out}
}`;

    let ui = null; // the open dialog's parts, or null
    let legacyUp = null; // while the one-time question is on screen: a promise that settles when it's answered
    let returnTo = null;

    function addStyles() {
        if (document.getElementById('bx-ack-css')) return;
        const style = document.createElement('style');
        style.id = 'bx-ack-css';
        style.textContent = CSS;
        (document.head || document.documentElement).appendChild(style);
    }

    function el(tag, className, attrs) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (attrs) for (const k of Object.keys(attrs)) node.setAttribute(k, attrs[k]);
        return node;
    }

    function controls() {
        return ui ? [...ui.panel.querySelectorAll('input:not([hidden]),button')].filter((n) => !n.closest('[hidden]')) : [];
    }

    function onKey(event) {
        if (!ui) return;
        if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); return; } // must be answered
        if (event.key !== 'Tab') return;
        const list = controls();
        const action = keyAction(event, list.indexOf(document.activeElement), list.length);
        if (action === 'none') return;
        event.preventDefault();
        (action === 'first' ? list[0] : list[list.length - 1]).focus();
    }

    function build() {
        addStyles();
        const id = 'bx-ack-' + Math.random().toString(36).slice(2, 8);
        const overlay = el('div', 'bx-ack');
        const panel = el('div', 'bx-ack-panel', { role: 'alertdialog', 'aria-modal': 'true', 'aria-labelledby': id + '-t', 'aria-describedby': id + '-d', tabindex: '-1' });
        const head = el('div', 'bx-ack-head');
        const icon = el('div', 'bx-ack-icon', { 'aria-hidden': 'true' });
        icon.innerHTML = '<i class="fa-solid fa-shield-halved"></i>';
        const text = el('div', 'bx-ack-text');
        const title = el('h3', 'bx-ack-title', { id: id + '-t' });
        const name = el('p', 'bx-ack-name');
        const body = el('p', 'bx-ack-body', { id: id + '-d' });
        text.append(title, name, body);
        head.append(icon, text);
        const more = el('div', 'bx-ack-more', { 'aria-live': 'polite' });
        const moreText = el('span');
        const label = el('label');
        const box = el('input', '', { type: 'checkbox' });
        label.append(box, document.createTextNode('Do the same for the others waiting'));
        more.append(moreText, label);
        const row = el('div', 'bx-ack-row');
        const no = el('button', 'bx-ack-btn is-ghost', { type: 'button' });
        no.textContent = "Don't open";
        const yes = el('button', 'bx-ack-btn is-primary', { type: 'button' });
        yes.textContent = 'Open it';
        row.append(no, yes);
        panel.append(head, more, row);
        overlay.append(panel);
        // Clicks outside do nothing (the question has to be answered)
        overlay.addEventListener('mousedown', (e) => { if (e.target === overlay) e.preventDefault(); });
        document.body.appendChild(overlay);
        document.documentElement.classList.add('bx-ack-open');
        document.addEventListener('keydown', onKey, true);
        ui = { overlay, panel, title, name, body, more, moreText, label, box, yes, no };
    }

    function updateWaiting(n) {
        if (!ui) return;
        ui.more.hidden = n < 1;
        ui.moreText.textContent = n + ' more waiting';
        ui.label.hidden = n < 1;
        if (n < 1) ui.box.checked = false;
    }

    function close() {
        if (!ui) return;
        const gone = ui;
        ui = null;
        document.removeEventListener('keydown', onKey, true);
        document.documentElement.classList.remove('bx-ack-open');
        gone.overlay.classList.add('is-out');
        setTimeout(() => gone.overlay.remove(), 180);
        const back = returnTo;
        returnTo = null;
        if (back && back.isConnected) { try { back.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }
    }

    // Shows one request in the dialog (made if need be) and resolves to the answer
    async function present(req) {
        // One question on screen at a time: a file opened while the one-time question is up waits for its answer
        while (legacyUp) await legacyUp;
        if (!ui) {
            const active = document.activeElement;
            returnTo = active && active !== document.body ? active : null;
            build();
        }
        const parts = ui;
        const words = copy(req);
        parts.title.textContent = words.title;
        parts.body.textContent = words.body;
        parts.name.textContent = req && typeof req.name === 'string' ? req.name : '';
        parts.box.checked = false;
        updateWaiting(queue.waiting());
        return new Promise((resolve) => {
            let done = false;
            const answer = (open) => {
                if (done) return;
                done = true;
                const others = !parts.label.hidden && parts.box.checked;
                parts.yes.onclick = parts.no.onclick = null;
                resolve({ open, others });
            };
            parts.yes.onclick = () => answer(true);
            parts.no.onclick = () => answer(false);
            // The safe choice has focus
            setTimeout(() => { if (ui === parts) try { parts.no.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }, 0);
        }).then((result) => {
            // Another is next? The dialog stays up and is refilled. Nothing left: it closes.
            setTimeout(() => { if (queue.idle()) close(); }, 0);
            return result;
        });
    }

    const queue = makeQueue(present, updateWaiting);

    // ---- The one-time question: files from before Boxed kept track of where files came from ----------------------

    const LEGACY_SLOT = 'boxedLegacyOrigins-'; // + the account's tag: this browser knows the account has answered

    function legacyCopy(count) {
        const n = Number(count);
        return {
            title: n.toLocaleString('en-US') + (n === 1 ? ' file' : ' files') + ' from before Boxed kept track of where files came from',
            body: "Boxed can't prove where these came from. Trust them all if you added them yourself.",
            trust: 'Trust them all',
            ask: 'Ask me for each'
        };
    }

    /** The dialog itself: resolves to 'trust' or 'ask'. Escape and clicks outside do nothing; it has to be answered. */
    async function showLegacy(count) {
        // Not on top of a file's question: after it (and any waiting behind it) is answered
        while (ui || !queue.idle()) await new Promise((resolve) => setTimeout(resolve, 250));
        let release;
        legacyUp = new Promise((resolve) => { release = resolve; });
        try {
            return await new Promise((resolve) => {
                addStyles();
                const words = legacyCopy(count);
                const id = 'bx-ack-' + Math.random().toString(36).slice(2, 8);
                const active = document.activeElement;
                const back = active && active !== document.body ? active : null;
                const overlay = el('div', 'bx-ack');
                const panel = el('div', 'bx-ack-panel', { role: 'alertdialog', 'aria-modal': 'true', 'aria-labelledby': id + '-t', 'aria-describedby': id + '-d', tabindex: '-1' });
                const head = el('div', 'bx-ack-head');
                const icon = el('div', 'bx-ack-icon', { 'aria-hidden': 'true' });
                icon.innerHTML = '<i class="fa-solid fa-clock-rotate-left"></i>';
                const text = el('div', 'bx-ack-text');
                const title = el('h3', 'bx-ack-title', { id: id + '-t' });
                title.textContent = words.title;
                const body = el('p', 'bx-ack-body', { id: id + '-d' });
                body.textContent = words.body;
                text.append(title, body);
                head.append(icon, text);
                const row = el('div', 'bx-ack-row');
                const ask = el('button', 'bx-ack-btn is-ghost', { type: 'button' });
                ask.textContent = words.ask;
                const trust = el('button', 'bx-ack-btn is-primary', { type: 'button' });
                trust.textContent = words.trust;
                row.append(ask, trust);
                panel.append(head, row);
                overlay.append(panel);
                overlay.addEventListener('mousedown', (e) => { if (e.target === overlay) e.preventDefault(); });
                const buttons = [ask, trust];
                const onLegacyKey = (event) => {
                    if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); return; } // must be answered
                    if (event.key !== 'Tab') return;
                    const action = keyAction(event, buttons.indexOf(document.activeElement), buttons.length);
                    if (action === 'none') return;
                    event.preventDefault();
                    (action === 'first' ? buttons[0] : buttons[buttons.length - 1]).focus();
                };
                let done = false;
                const answer = (choice) => {
                    if (done) return;
                    done = true;
                    document.removeEventListener('keydown', onLegacyKey, true);
                    document.documentElement.classList.remove('bx-ack-open');
                    overlay.classList.add('is-out');
                    setTimeout(() => overlay.remove(), 180);
                    if (back && back.isConnected) { try { back.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }
                    resolve(choice);
                };
                ask.onclick = () => answer('ask');
                trust.onclick = () => answer('trust');
                document.body.appendChild(overlay);
                document.documentElement.classList.add('bx-ack-open');
                document.addEventListener('keydown', onLegacyKey, true);
                // The choice that changes nothing has focus
                setTimeout(() => { try { ask.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }, 0);
            });
        } finally {
            legacyUp = null;
            release();
        }
    }

    let legacyRunning = false;

    // "Trust them all" stamps in the background and can be cut short (the tab closes, the account locks, the
    // connection drops). So this browser keeps a note for the account: how many of the number the person was shown
    // are still allowed. It is written before anything is stamped, lowered before each batch is sent, and removed
    // when the work is done. While it is there, the next unlock here carries on without asking again. Only ever
    // written after the person chose "Trust them all", and the server lists only files that were already there when
    // the account answered, so finishing later trusts nothing the person didn't agree to.
    const TRUST_SLOT = 'boxedLegacyTrust-'; // + the account's tag
    let trusting = false;

    function trustLeft(tag) {
        try {
            const value = typeof tag === 'string' && tag !== '' ? window.localStorage.getItem(TRUST_SLOT + tag) : null;
            return typeof value === 'string' && /^[1-9]\d{0,8}$/.test(value) ? Number(value) : 0;
        } catch (e) { return 0; /* private mode: nothing kept, what's left asks when opened */ }
    }

    function trustInBackground(tag, limit) {
        if (trusting || !window.BoxedKeys || typeof window.BoxedKeys.trustLegacy !== 'function') return;
        const slot = typeof tag === 'string' && tag !== '' ? TRUST_SLOT + tag : null;
        const keep = (left, done) => {
            try {
                if (!slot) return;
                if (done || !(left > 0)) window.localStorage.removeItem(slot);
                else window.localStorage.setItem(slot, String(left));
            } catch (e) { /* private mode */ }
        };
        keep(limit, false);
        trusting = true;
        const work = () => window.BoxedKeys.trustLegacy(limit, keep);
        // One tab at a time, where the browser can say so: two tabs each working through the count could together
        // stamp more than the number shown
        const locks = window.navigator && window.navigator.locks;
        const run = () => (locks && typeof locks.request === 'function'
            ? locks.request('boxed-legacy-trust-' + (tag || ''), { ifAvailable: true }, (lock) => (lock ? work() : null))
            : work());
        // In the background: the page is never held up, and anything it doesn't reach asks when opened
        Promise.resolve().then(run).catch(() => {}).then(() => { trusting = false; });
    }

    /**
     * The whole one-time flow. Asked only when the server says the account hasn't answered and counts at least one
     * such file. Either answer is saved for the account first (so no other device asks), then remembered here;
     * "Trust them all" then stamps those files in the background (BoxedKeys.trustLegacy), never more than the number
     * shown. If that was cut short, the next unlock in this browser finishes it without asking again (the note
     * above). If the answer can't be saved, nothing is stamped and it asks again another time.
     * show(count) is the dialog (a stand-in under test).
     */
    async function legacy(tag, show) {
        if (legacyRunning) return null;
        legacyRunning = true;
        try {
            const slot = typeof tag === 'string' && tag !== '' ? LEGACY_SLOT + tag : null;
            const remember = () => { try { if (slot) window.localStorage.setItem(slot, '1'); } catch (e) { /* private mode */ } };
            // "Trust them all" was chosen here and didn't finish: carry on, with what is left of the number shown
            const unfinished = trustLeft(tag);
            if (unfinished > 0) { trustInBackground(tag, unfinished); return null; }
            try { if (slot && window.localStorage.getItem(slot) === '1') return null; } catch (e) { /* ask the server */ }
            const info = await (await fetch('includes/grants_api.php?action=legacy_count', { credentials: 'same-origin' })).json();
            if (!info || !info.success) return null;
            const count = Number(info.count);
            // Answered on another device, or nothing that old (and there never will be: every new file has an origin)
            if (info.answered || !Number.isSafeInteger(count) || count < 1) { remember(); return null; }
            const choice = (await (show || showLegacy)(count)) === 'trust' ? 'trust' : 'ask';
            let saved = false;
            try {
                const response = await window.csrfFetch('includes/grants_api.php?action=legacy_answer', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ answer: choice }) });
                saved = !!(await response.json()).success;
            } catch (e) { saved = false; }
            if (!saved) {
                if (typeof window.showToast === 'function') window.showToast("Boxed couldn't save your answer. It'll ask again next time.", 'error');
                return null;
            }
            remember();
            if (choice === 'trust') trustInBackground(tag, count);
            return choice;
        } catch (error) {
            return null;
        } finally {
            legacyRunning = false;
        }
    }

    window.BoxedGrantAck = {
        ask: (req) => queue.ask({ fileId: req.fileId, name: req.name == null ? null : req.name, linkTitle: req.linkTitle == null ? null : req.linkTitle, key: typeof req.key === 'string' ? req.key : null }),
        legacy: (tag) => legacy(tag),
        // For tests
        _legacy: legacy,
        _legacyCopy: legacyCopy,
        _makeQueue: makeQueue,
        _keyAction: keyAction,
        _copy: copy
    };
})();
