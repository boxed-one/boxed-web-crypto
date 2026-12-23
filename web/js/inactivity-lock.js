// PIN boxes are text boxes shown as dots, so browsers don't offer to save the PIN as a password. A browser that
// can't draw the dots gets a password box instead (set on focus, before anything is typed).
if (!window.__bxPinMask) {
    window.__bxPinMask = true;
    document.addEventListener('focusin', (event) => {
        const el = event.target;
        if (el && el.matches && el.matches('[data-bx-pin]') && !(window.CSS && CSS.supports('-webkit-text-security', 'disc'))) el.type = 'password';
    }, true);
}
// Inactivity Lock System for Boxed file storage

// Big uploads and downloads (holdForTransfer): from this size the page asks, once, whether to stay unlocked until
// they finish. Staying unlocked lasts only while data is moving, and never longer than HOLD_MAX_MS.
const HOLD_ASK_BYTES = 100 * 1024 * 1024;
const HOLD_MAX_MS = 8 * 60 * 60 * 1000;
const HOLD_STALL_MIN_MS = 2 * 60 * 1000;
const HOLD_RECHECK_MS = 10 * 1000;

// Kept in this browser while the server hasn't confirmed a lock yet. A dashboard opened meanwhile starts locked because
// of it (dashboard_view_v2.php), whatever the server says; the sign-in page removes it (js/signed-out-cleanup.js).
const LOCK_NOTE = 'boxed-lock-pending';
const LOCK_ANSWER_MS = 10 * 1000;
const LOCK_RETRY_MS = 10 * 1000;

class InactivityLock {
    constructor() {
        this.settings = {
            auto_lock_enabled: false,
            auto_lock_timeout: 60, // Default to 60 seconds
            is_pin_set: false
        };
        this.idleTimer = null;
        this.isLocked = false;
        this.lastActivity = Date.now();
        this.heartbeatIntervalMs = 60000; // Heartbeat every 60s while there is activity
        this.lastHeartbeat = 0;
        this.heartbeatTimer = null;
        // Transfers running on this page, and what the person chose for big ones: null (not asked), 'keep' or 'lock'
        this.transfers = new Set();
        this.holdChoice = null;
        this.lockDue = false;
        this.recheckTimer = null;
        this.graceUntil = 0; // a moment after a transfer ends, for the last of it to be saved or the next one to start
        this.holdAsking = null; // the open question, while it's open: { close() }
        // A lock the server hasn't confirmed, possibly from before this page loaded
        this.lockPending = window.bxLockPending === true;
        this.lockRetryTimer = null;
        // The other open tabs hear of a lock at once and drop their keys too
        this.channel = null;
        try {
            this.channel = new BroadcastChannel('boxed-lock');
            this.channel.onmessage = (event) => { if (event.data === 'locked') this.lockWithOthers(); };
        } catch (error) { /* an old browser: each tab finds out from the server */ }
 
        this.init();
    }

    async init() {
        await this.loadSettings();
        if (this.lockPending) {
            this.showLockScreen();
            this.confirmLock();
        } else {
            await this.checkLockStatus();
        }
        this.startWatching();
    }

    startWatching() {
        if (this.settings.auto_lock_enabled && !this.isLocked) {
            this.startTimer();
            if (!this.watchingActivity) {
                this.watchingActivity = true;
                this.lastActivity = Date.now();
                this.setupActivityListeners();
            }
            this.startHeartbeatLoop();
        }
    }

    async loadSettings() {
        try {
            const response = await fetch('includes/inactivity_handler.php?action=get_settings');
            const data = await response.json();
            if (data.success) {
                this.settings = data.settings;
            }
        } catch (error) {
            console.error('Error loading inactivity settings:', error);
        }
    }

    startTimer() {
        if (this.idleTimer) {
            clearTimeout(this.idleTimer);
        }

        const timeoutMilliseconds = this.settings.auto_lock_timeout * 1000;

        this.idleTimer = setTimeout(() => this.idleTimeUp(), timeoutMilliseconds);
    }

    resetTimer() {
        if (this.lockIfOverdue()) return;
        this.lastActivity = Date.now();
        this.lockDue = false;
        clearTimeout(this.recheckTimer);
        if (!this.isLocked) {
            this.startTimer();
        }
        this.renderHoldBar();
    }

    // Timers may not count the time a computer sleeps, so the clock is compared too: past the lock time the page locks,
    // unless a transfer still puts that off. True if it locked just now.
    lockIfOverdue() {
        if (this.isLocked || !this.watchingActivity || !this.settings.auto_lock_enabled) return false;
        const now = Date.now();
        if (now - this.lastActivity < this.settings.auto_lock_timeout * 1000) return false;
        if (now < this.graceUntil || this.holdActive()) return false;
        this.lockSession();
        return true;
    }

    // The lock time has passed with no one using the page. A transfer the person chose to keep unlocked for puts
    // the lock off, checked again every few seconds; as soon as none is moving any more, the page locks.
    idleTimeUp() {
        if (this.isLocked) return;
        if (this.holdActive()) {
            this.lockDue = true;
            clearTimeout(this.recheckTimer);
            this.recheckTimer = setTimeout(() => { if (this.lockDue) this.idleTimeUp(); }, HOLD_RECHECK_MS);
            this.renderHoldBar();
            return;
        }
        this.lockDue = false;
        this.lockSession();
    }

    // This page's answer, else the saved one (Settings, or "Don't ask again"): 'keep', 'lock', or null to ask
    currentChoice() {
        if (this.holdChoice) return this.holdChoice;
        const saved = this.settings.transfer_unlock;
        return saved === 'keep' || saved === 'lock' ? saved : null;
    }

    isHeld(transfer) {
        const choice = this.currentChoice();
        return choice === 'keep' || (choice !== 'lock' && !transfer.large);
    }

    // Held only while it moves: no progress for the lock time (2 minutes at least) or 8 hours in all ends it
    holdActive() {
        const now = Date.now();
        const stall = Math.max(HOLD_STALL_MIN_MS, (Number(this.settings.auto_lock_timeout) || 0) * 1000);
        for (const t of this.transfers) {
            if (this.isHeld(t) && now - t.lastProgress < stall && now - t.started < HOLD_MAX_MS) return true;
        }
        return false;
    }

    /**
     * Uploads and downloads say they're running: { kind: 'upload'|'download', bytes }. Returns { progress(), end() }:
     * progress() each time data moves, end() once it's finished, failed or stopped. Transfers don't count as someone
     * using the page; a small one puts the lock off while it moves, and a big one asks first (once per page).
     */
    holdForTransfer({ kind, bytes } = {}) {
        // Checked first here and in progress(): data moving again after a sleep doesn't bring back a hold that ran out
        this.lockIfOverdue();
        const now = Date.now();
        const t = { kind: kind === 'download' ? 'download' : 'upload', bytes: Number(bytes) || 0, started: now, lastProgress: now };
        t.large = t.bytes >= HOLD_ASK_BYTES;
        this.transfers.add(t);
        if (t.large && this.settings.auto_lock_enabled && !this.isLocked) {
            const choice = this.currentChoice();
            if (choice === null) this.askToHold(t);
            // Kept unlocked by the saved choice: still noted in security activity, once per page
            else if (choice === 'keep' && !this.keptNoted) {
                this.keptNoted = true;
                this.logKeptUnlocked(t.kind);
            }
        }
        this.renderHoldBar();
        return {
            progress: () => { if (!this.lockIfOverdue()) t.lastProgress = Date.now(); },
            end: () => {
                const held = this.holdActive();
                if (!this.transfers.delete(t)) return;
                if (held) this.graceUntil = Date.now() + HOLD_RECHECK_MS;
                // Nothing big left to ask about: the question goes, and the next big transfer asks again
                if (this.holdAsking && ![...this.transfers].some((other) => other.large)) this.holdAsking.close();
                this.renderHoldBar();
                // Was only waiting for this: lock shortly (a moment for the last of it to be saved)
                if (this.lockDue) {
                    clearTimeout(this.recheckTimer);
                    this.recheckTimer = setTimeout(() => { if (this.lockDue) this.idleTimeUp(); }, HOLD_RECHECK_MS);
                }
            }
        };
    }

    askToHold(t) {
        if (document.getElementById('bx-hold-dialog')) return;
        this.injectHoldStyle();
        const minutes = Math.max(1, Math.round((Number(this.settings.auto_lock_timeout) || 60) / 60));
        const lockText = minutes === 1 ? '1 minute' : `${minutes} minutes`;
        const size = t.bytes >= 1024 ** 3 ? `${(t.bytes / 1024 ** 3).toFixed(1)} GB` : `${Math.round(t.bytes / 1024 ** 2)} MB`;
        const noun = t.kind === 'download' ? 'download' : 'upload';
        const make = (tag, props = {}, children = []) => {
            const node = document.createElement(tag);
            Object.entries(props).forEach(([k, v]) => (k === 'text' ? (node.textContent = v) : node.setAttribute(k, v)));
            children.forEach((child) => node.appendChild(child));
            return node;
        };
        const keep = make('button', { type: 'button', class: 'bx-hold-btn is-primary', text: 'Keep unlocked until it\'s done' });
        const remember = make('input', { type: 'checkbox', id: 'bx-hold-remember' });
        const lock = make('button', { type: 'button', class: 'bx-hold-btn', text: 'Lock as usual' });
        const box = make('div', { class: 'bx-hold-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'bx-hold-title' }, [
            make('h3', { id: 'bx-hold-title', text: `Keep Boxed unlocked for this ${noun}?` }),
            make('p', { class: 'bx-hold-lead', text: `This ${size} ${noun} may take longer than your auto-lock time (${lockText}). Locking part-way would interrupt it.` }),
            make('ul', { class: 'bx-hold-points' }, [
                make('li', { text: `Boxed stays unlocked only while the ${noun} is moving. When it finishes, fails, or stalls for ${HOLD_STALL_MIN_MS / 60000} minutes, your normal auto-lock comes straight back.` }),
                make('li', { text: 'Never longer than 8 hours, and you can lock any time from the bar at the bottom of the page.' }),
                make('li', { text: 'Your choice is noted in Security activity.' })
            ]),
            make('label', { class: 'bx-hold-remember' }, [remember, make('span', { text: 'Don\'t ask again. Remember my choice for future uploads and downloads (you can change it in Settings).' })]),
            make('div', { class: 'bx-hold-actions' }, [lock, keep])
        ]);
        const overlay = make('div', { id: 'bx-hold-dialog', class: 'bx-hold-overlay' }, [box]);
        const close = () => {
            overlay.remove();
            document.removeEventListener('keydown', onKey, true);
            this.holdAsking = null;
        };
        const choose = (choice) => {
            close();
            if (this.isLocked) return;
            this.holdChoice = choice;
            if (choice === 'keep') {
                this.keptNoted = true;
                this.logKeptUnlocked(t.kind);
            }
            if (remember.checked) this.saveTransferChoice(choice);
            this.renderHoldBar();
            this.resetTimer(); // answering is activity
        };
        // Escape is "Lock as usual" for this page only, never saved
        const onKey = (event) => { if (event.key === 'Escape') { event.preventDefault(); remember.checked = false; choose('lock'); } };
        keep.addEventListener('click', () => choose('keep'));
        lock.addEventListener('click', () => choose('lock'));
        document.addEventListener('keydown', onKey, true);
        document.body.appendChild(overlay);
        this.holdAsking = { close };
        keep.focus();
    }

    // While the page is staying unlocked for transfers: what for, and a way to lock now
    renderHoldBar() {
        const held = [...this.transfers].filter((t) => t.large && this.isHeld(t));
        let bar = document.getElementById('bx-hold-bar');
        if (this.isLocked || this.currentChoice() !== 'keep' || !held.length) {
            if (bar) bar.remove();
            return;
        }
        this.injectHoldStyle();
        if (!bar) {
            bar = document.createElement('div');
            bar.id = 'bx-hold-bar';
            bar.className = 'bx-hold-bar';
            bar.setAttribute('role', 'status');
            const icon = document.createElement('i');
            icon.className = 'fa-solid fa-lock-open';
            icon.setAttribute('aria-hidden', 'true');
            const text = document.createElement('span');
            text.className = 'bx-hold-text';
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'bx-hold-btn';
            button.textContent = 'Lock now';
            button.addEventListener('click', () => this.lockSession());
            bar.append(icon, text, button);
            document.body.appendChild(bar);
        }
        const uploads = held.filter((t) => t.kind === 'upload').length;
        const downloads = held.length - uploads;
        const what = [uploads && (uploads === 1 ? 'an upload' : `${uploads} uploads`), downloads && (downloads === 1 ? 'a download' : `${downloads} downloads`)].filter(Boolean).join(' and ');
        bar.querySelector('.bx-hold-text').textContent = `Staying unlocked while ${what} finish${held.length === 1 ? 'es' : ''}`;
    }

    // "Don't ask again": saved on the account, like the choice in Settings
    async saveTransferChoice(choice) {
        try {
            const response = await csrfFetch('includes/inactivity_handler.php?action=save_settings', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ transfer_unlock: choice })
            });
            const data = await response.json();
            if (data && data.success) this.settings.transfer_unlock = choice;
        } catch (error) {
            console.warn('Could not save the choice:', error);
        }
    }

    async logKeptUnlocked(kind) {
        try {
            await csrfFetch('includes/security.php?action=log_event', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ event_type: 'kept_unlocked', details: { kind } })
            });
        } catch (error) {
            console.warn('Could not note the choice in Security activity:', error);
        }
    }

    injectHoldStyle() {
        if (document.getElementById('bx-hold-style')) return;
        const style = document.createElement('style');
        style.id = 'bx-hold-style';
        style.textContent = `
            .bx-hold-overlay { position: fixed; inset: 0; z-index: 95; display: flex; align-items: center; justify-content: center; padding: 16px; background: rgb(0 0 0 / .5); }
            .bx-hold-dialog { width: 100%; max-width: 460px; border-radius: 16px; padding: 22px; background: var(--bx-panel, #fff); color: var(--bx-ink, #111827); border: 1px solid var(--bx-line, #e5e7eb); box-shadow: 0 30px 80px rgb(0 0 0 / .35); }
            .bx-hold-dialog h3 { margin: 0 0 8px; font-size: 17px; font-weight: 600; }
            .bx-hold-lead { margin: 0 0 12px; font-size: 14px; color: var(--bx-soft, #374151); }
            .bx-hold-points { margin: 0; padding: 10px 12px 10px 28px; list-style: disc; font-size: 13px; line-height: 1.45; color: var(--bx-soft, #374151); background: var(--bx-raise, #f3f4f6); border-radius: 10px; display: grid; gap: 6px; }
            .bx-hold-actions { display: flex; gap: 8px; justify-content: flex-end; margin-top: 16px; flex-wrap: wrap; }
            .bx-hold-btn { padding: 7px 14px; border-radius: 9px; font-size: 13px; font-weight: 500; border: 1px solid var(--bx-line, #e5e7eb); background: var(--bx-raise, #f3f4f6); color: var(--bx-ink, #111827); cursor: pointer; }
            .bx-hold-btn:hover { filter: brightness(1.05); }
            .bx-hold-btn.is-primary { background: var(--bx-accent, oklch(0.62 0.11 165)); color: var(--bx-accent-ink, #fff); border-color: transparent; }
            .bx-hold-remember { display: flex; gap: 8px; align-items: flex-start; margin-top: 12px; font-size: 13px; color: var(--bx-soft, #374151); cursor: pointer; }
            .bx-hold-remember input { margin-top: 2px; accent-color: var(--bx-accent, oklch(0.62 0.11 165)); }
            body:has(.bx-dl-panel) .bx-hold-bar { right: 380px; }
            .bx-hold-bar { position: fixed; right: 68px; bottom: 20px; z-index: 64; display: flex; align-items: center; gap: 10px; max-width: min(440px, calc(100vw - 40px)); padding: 8px 8px 8px 14px; border-radius: 12px; font-size: 13px; background: var(--bx-panel, #fff); color: var(--bx-ink, #111827); border: 1px solid var(--bx-line, #e5e7eb); box-shadow: 0 12px 36px rgb(0 0 0 / .25); }
            .bx-hold-bar i { color: var(--bx-accent, oklch(0.62 0.11 165)); }
            /* Narrow screens: above the progress pill in the middle, which would otherwise run into it */
            @media (max-width: 1100px) { .bx-hold-bar, body:has(.bx-dl-panel) .bx-hold-bar { right: 16px; bottom: 80px; } }
        `;
        document.head.appendChild(style);
    }

    /**
     * Clear all in-memory and sessionStorage-based encryption keys on this page.
     * - For v2: calls BoxedKeys.clearInMemoryKeys() if available.
     * - For v1: removes the legacy AES key from sessionStorage.
     */
    clearCryptoKeys() {
        try {
            if (window.BoxedKeys && typeof window.BoxedKeys.clearInMemoryKeys === 'function') {
                window.BoxedKeys.clearInMemoryKeys();
            }
            // The Stay Unlocked copy in this browser stays: the server won't release its half while the session is
            // locked, so it only opens again after the PIN or password unlocks the session
            // File and folder names lock with the files
            if (window.BoxedNames && typeof window.BoxedNames.lockNames === 'function') {
                window.BoxedNames.lockNames();
            }
            // Last-seen copies of pages show file names, so they go too
            if (window.navigationManager && typeof window.navigationManager.forgetPageCopies === 'function') {
                window.navigationManager.forgetPageCopies();
            }
            // So do opened photo thumbnails
            if (window.BoxedPhotos && typeof window.BoxedPhotos.forget === 'function') {
                window.BoxedPhotos.forget();
            }
            // An open preview closes, and streamed previews forget their keys and decrypted pieces
            if (typeof window.bxClosePreviews === 'function') {
                window.bxClosePreviews();
            } else if (window.BoxedStream) {
                window.BoxedStream.closeAll();
            }
            // Single-file downloads stop; nothing keeps decrypting behind the lock screen
            if (typeof window.bxStopSingleDownloads === 'function') {
                window.bxStopSingleDownloads();
            }
            // A folder download stops fetching and drops what it was decrypting; it carries on after unlocking
            if (window.BoxedBulkDownload && typeof window.BoxedBulkDownload.pauseForLock === 'function') {
                window.BoxedBulkDownload.pauseForLock();
            }
        } catch (e) {
            console.warn('Error clearing v2 in-memory keys during inactivity lock:', e);
        }

        try {
            if (typeof window !== 'undefined' && window.sessionStorage) {
                window.sessionStorage.removeItem('boxed_enc_key_v1');
            }
        } catch (e) {
            console.warn('Error clearing v1 sessionStorage key during inactivity lock:', e);
        }
    }

    setupActivityListeners() {
        const activityEvents = ['mousemove', 'keydown', 'mousedown', 'touchstart', 'scroll'];
        activityEvents.forEach(event => {
            window.addEventListener(event, () => this.resetTimer(), { passive: true });
        });
        // Waking up or coming back to the page isn't activity, only a moment to check. Not every browser says when the
        // computer wakes, so the clock is also compared every second.
        ['pageshow', 'focus'].forEach(event => window.addEventListener(event, () => this.lockIfOverdue()));
        document.addEventListener('visibilitychange', () => this.lockIfOverdue());
        setInterval(() => this.lockIfOverdue(), 1000);
        // While locked, these keys don't reach what's hidden behind the lock screen: Escape would close the comments
        // and lose one being typed, and an open dialog would keep Tab for itself
        window.addEventListener('keydown', (event) => {
            if (this.isLocked && (event.key === 'Escape' || event.key === 'Tab')) event.stopPropagation();
        }, true);
    }

    startHeartbeatLoop() {
        if (this.heartbeatTimer) {
            clearInterval(this.heartbeatTimer);
        }
 
        const interval = this.heartbeatIntervalMs;
 
        this.heartbeatTimer = setInterval(() => {
            // Do not send heartbeats while locked or if auto-lock is disabled
            if (this.isLocked || !this.settings.auto_lock_enabled) {
                return;
            }

            // Always send a heartbeat on the interval so the backend can:
            //  - Keep last_activity_at warm, and
            //  - Detect revoked sessions even if the user is idle on the page.
            this.sendHeartbeat();
        }, interval);
    }
 
    async sendHeartbeat() {
        try {
            this.lastHeartbeat = Date.now();
            const response = await csrfFetch('includes/inactivity_handler.php?action=heartbeat', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({})
            });
            const data = await response.json();
            // The server locked the session (too long since the last heartbeat), so the page locks too
            if (data && data.locked) this.lockSession();
        } catch (error) {
            console.error('Error sending inactivity heartbeat:', error);
        }
    }

    async checkLockStatus() {
        try {
            const response = await fetch('includes/inactivity_handler.php?action=check_lock_status');
            const data = await response.json();
            if (data.success && data.locked) {
                this.isLocked = true;
                this.showLockScreen();
            }
        } catch (error) {
            console.error('Error checking lock status:', error);
        }
    }

    // Another tab locked, and tells the server: the same here, without asking again
    lockWithOthers() {
        if (this.isLocked) return;
        this.clearCryptoKeys();
        this.clearPageForLock();
        this.showLockScreen();
    }

    async lockSession() {
        if (this.isLocked) return;

        // Noted before asking, so the next page starts locked even if the server never hears of it
        this.setLockPending(true);
        if (this.channel) this.channel.postMessage('locked');

        // Clear all client-side cryptographic key material on explicit lock.
        this.clearCryptoKeys();

        // Out of sight before the server is asked: just after waking up, the network can take a while. The lock screen
        // also unlocks with the encryption password, with or without a PIN (a PIN is set in Settings).
        this.clearPageForLock();
        this.showLockScreen();
        await this.confirmLock();
    }

    // Asks the server to lock until it says it has, or the person unlocks. Only then does the page reload: before that
    // a reload could come back unlocked, so the page stays, covered.
    async confirmLock() {
        clearTimeout(this.lockRetryTimer);
        if (!this.lockPending) return;
        const confirmed = await this.askServerToLock();
        if (!this.isLocked) {
            // Unlocked while this was on its way: the server may have locked after that
            if (confirmed) this.checkLockStatus();
            return;
        }
        if (!confirmed) {
            this.lockRetryTimer = setTimeout(() => this.confirmLock(), LOCK_RETRY_MS);
            return;
        }
        this.setLockPending(false);
        // A page that opened locked has nothing to drop. A folder download is paused, waiting to carry on after
        // unlocking, so that page stays: everything it showed is gone or hidden, and comes back after unlocking.
        if (window.bxStartLocked || (window.BoxedBulkDownload && window.BoxedBulkDownload.isBusy())) return;
        // Reload the page so everything is in a clean state; init() shows the lock screen on top. The browser may ask
        // first if something isn't saved; if the person stays, this lock screen stays too.
        location.reload();
    }

    // True only when the server answered, in time, that the session is locked
    async askServerToLock() {
        const controller = new AbortController();
        let timer;
        const tooLate = new Promise((resolve) => {
            timer = setTimeout(() => { controller.abort(); resolve(false); }, LOCK_ANSWER_MS);
        });
        const ask = async () => {
            try {
                const response = await csrfFetch('includes/inactivity_handler.php?action=lock_session', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({}),
                    signal: controller.signal
                });
                return response.ok && (await response.json()).success === true;
            } catch (error) {
                console.error('Error locking session:', error);
                return false;
            }
        };
        const confirmed = await Promise.race([ask(), tooLate]);
        clearTimeout(timer);
        return confirmed;
    }

    // Kept on this page and as a note for the next one
    setLockPending(pending) {
        this.lockPending = pending;
        try {
            if (pending) localStorage.setItem(LOCK_NOTE, '1');
            else localStorage.removeItem(LOCK_NOTE);
        } catch (error) {
            // This browser doesn't allow storage: only this page knows
        }
    }

    // What a reload would have cleared: the page, the sidebar's lists, search results and any open preview.
    // Everything else on the page (an open document, the text editor, comments, dialogs) is hidden, not removed, until
    // unlocking (unlockSession), so nothing typed there is lost. It keeps its size, so documents don't lay out again.
    clearPageForLock() {
        try {
            if (!document.getElementById('bx-lock-cover')) {
                const cover = document.createElement('style');
                cover.id = 'bx-lock-cover';
                cover.textContent = 'body > :not(#lock-screen-overlay), body > :not(#lock-screen-overlay) * { visibility: hidden !important; }';
                document.head.appendChild(cover);
            }
            ['content-area', 'favorites-list', 'mobile-favorites-list', 'recent-uploads-list', 'mobile-recent-uploads-list', 'search-results-content']
                .forEach((id) => {
                    const node = document.getElementById(id);
                    if (node) node.replaceChildren();
                });
            const search = document.getElementById('global-search-input');
            if (search) search.value = '';
            document.getElementById('search-results-dropdown')?.classList.add('hidden');
            ['file-viewer-modal', 'file-actions-tooltip', 'bx-dl-dialog'].forEach((id) => document.getElementById(id)?.remove());
            document.querySelectorAll('.bx-ph-viewer').forEach((node) => node.remove());
            if (window.BoxedTransfers) window.BoxedTransfers.cover(true);
        } catch (error) {
            console.warn('Could not clear the page for the lock screen:', error);
        }
    }

    showLockScreen() {
        this.isLocked = true;
        clearTimeout(this.idleTimer);
        clearTimeout(this.recheckTimer);
        this.lockDue = false;
        if (this.holdAsking) this.holdAsking.close();
        this.renderHoldBar();
        // Already showing (the load-time check and the server's lock status can both get here): a second overlay
        // would sit under the first, keep its own fields, and stay after unlocking
        if (document.getElementById('lock-screen-overlay')) return;

        // As a defense-in-depth measure, ensure keys are cleared whenever
        // a lock screen is rendered (in case the page was reloaded while locked).
        this.clearCryptoKeys();

        window.securityMonitor.startMonitoring();

        const lockScreenHTML = `
            <div id="lock-screen-overlay" class="fixed inset-0 bg-gray-900 bg-opacity-90 flex items-center justify-center z-[1000]">
                <div class="bg-white rounded-lg shadow-xl p-8 max-w-sm w-full text-center">
                    <i class="fas fa-lock text-5xl text-orange-500 mb-4"></i>
                    <h2 class="text-2xl font-bold text-gray-800 mb-2">Session Locked</h2>
                    <p class="text-gray-600 mb-6">Enter your PIN to unlock this session. Your files will ask for your encryption password, unless Stay Unlocked is on in Settings.</p>
                    <div id="pin-input-container" class="flex justify-center mb-4">
                        <input type="text" style="-webkit-text-security:disc" data-bx-pin data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other" spellcheck="false" autocapitalize="off" id="pin-field" maxlength="8" inputmode="numeric" pattern="[0-9]*" autocomplete="off" aria-label="PIN, 4 to 8 digits" placeholder="PIN"
                               class="pin-input w-48 h-14 text-center text-3xl font-bold tracking-[0.4em] border-2 border-gray-300 rounded-lg focus:outline-none focus:border-orange-500">
                    </div>
                    <!-- Mobile numeric keypad -->
                    <div id="pin-keypad" class="grid grid-cols-3 gap-3 mt-4 md:hidden select-none">
                        <button type="button" data-key="1" class="py-3 rounded-lg bg-gray-100 text-xl font-semibold text-gray-800 shadow-sm hover:bg-gray-200 active:bg-gray-300">1</button>
                        <button type="button" data-key="2" class="py-3 rounded-lg bg-gray-100 text-xl font-semibold text-gray-800 shadow-sm hover:bg-gray-200 active:bg-gray-300">2</button>
                        <button type="button" data-key="3" class="py-3 rounded-lg bg-gray-100 text-xl font-semibold text-gray-800 shadow-sm hover:bg-gray-200 active:bg-gray-300">3</button>
                        <button type="button" data-key="4" class="py-3 rounded-lg bg-gray-100 text-xl font-semibold text-gray-800 shadow-sm hover:bg-gray-200 active:bg-gray-300">4</button>
                        <button type="button" data-key="5" class="py-3 rounded-lg bg-gray-100 text-xl font-semibold text-gray-800 shadow-sm hover:bg-gray-200 active:bg-gray-300">5</button>
                        <button type="button" data-key="6" class="py-3 rounded-lg bg-gray-100 text-xl font-semibold text-gray-800 shadow-sm hover:bg-gray-200 active:bg-gray-300">6</button>
                        <button type="button" data-key="7" class="py-3 rounded-lg bg-gray-100 text-xl font-semibold text-gray-800 shadow-sm hover:bg-gray-200 active:bg-gray-300">7</button>
                        <button type="button" data-key="8" class="py-3 rounded-lg bg-gray-100 text-xl font-semibold text-gray-800 shadow-sm hover:bg-gray-200 active:bg-gray-300">8</button>
                        <button type="button" data-key="9" class="py-3 rounded-lg bg-gray-100 text-xl font-semibold text-gray-800 shadow-sm hover:bg-gray-200 active:bg-gray-300">9</button>
                        <button type="button" data-key="clear" class="py-3 rounded-lg bg-gray-100 text-sm font-semibold text-gray-800 shadow-sm hover:bg-gray-200 active:bg-gray-300">Clear</button>
                        <button type="button" data-key="0" class="py-3 rounded-lg bg-gray-100 text-xl font-semibold text-gray-800 shadow-sm hover:bg-gray-200 active:bg-gray-300">0</button>
                        <button type="button" data-key="backspace" class="py-3 rounded-lg bg-gray-100 text-xl font-semibold text-gray-800 shadow-sm hover:bg-gray-200 active:bg-gray-300">
                            <i class="fas fa-backspace"></i>
                        </button>
                    </div>
                    <p id="pin-error" class="text-red-500 text-sm mb-4 h-5 mt-4"></p>
                    <button id="unlock-btn" class="w-full bg-orange-500 text-white font-bold py-3 rounded-lg hover:bg-orange-600 transition-colors">Unlock</button>
                    <div class="mt-4">
                        <a href="#" id="unlock-with-password" class="text-sm text-gray-500 hover:text-gray-700">Unlock with encryption password</a>
                    </div>
                    <div class="mt-2">
                        <a href="#" id="lock-logout" class="text-xs text-gray-400 hover:text-gray-600">Log out instead</a>
                    </div>
                </div>
            </div>
        `;

        document.body.insertAdjacentHTML('beforeend', lockScreenHTML);
        this.setupLockScreenEvents();
        // Which unlock comes first: the password unlocks the session and the files in one go, so it's first unless
        // this browser holds a Stay Unlocked copy, in which case the PIN brings the files back too and is first.
        this.pinViewHTML = document.querySelector('#lock-screen-overlay > div').innerHTML;
        this.showPasswordUnlock();
        if (this.settings.is_pin_set && window.BoxedKeys && typeof window.BoxedKeys.hasRememberedCopy === 'function') {
            window.BoxedKeys.hasRememberedCopy().then((has) => {
                const input = document.getElementById('password-unlock-input');
                // Not if the person has already started typing the password
                if (has && this.isLocked && input && !input.value) this.showPinUnlock();
            }).catch(() => {});
        }
    }
    
    setupLockScreenEvents() {
        const overlay = document.getElementById('lock-screen-overlay');
        const pinInputs = overlay.querySelectorAll('.pin-input');
        const unlockBtn = document.getElementById('unlock-btn');
        const keypad = document.getElementById('pin-keypad');

        // Detect mobile / small-screen devices
        const isMobile = /Mobi|Android|iPhone|iPad|iPod/i.test(navigator.userAgent) || window.matchMedia('(max-width: 768px)').matches;

        // On mobile, prevent the OS keyboard from opening and rely on the custom keypad instead
        if (isMobile) {
            pinInputs.forEach((input) => {
                input.setAttribute('inputmode', 'none');
                input.setAttribute('readonly', 'readonly');
            });
        }

        // One field for a PIN of 4 to 8 digits; Enter or Unlock sends it (its length isn't known, so nothing auto-sends)
        pinInputs.forEach((input) => {
            input.addEventListener('input', () => { input.value = input.value.replace(/[^0-9]/g, '').slice(0, 8); });
            input.addEventListener('keydown', (e) => {
                if (e.key === 'Enter') { e.preventDefault(); this.attemptUnlock(pinInputs); }
            });
        });

        // Custom numeric keypad for mobile
        if (keypad) {
            keypad.addEventListener('click', (event) => {
                const keyBtn = event.target.closest('[data-key]');
                if (!keyBtn) return;

                const key = keyBtn.getAttribute('data-key');

                const field = pinInputs[0];
                if (key === 'backspace') {
                    field.value = field.value.slice(0, -1);
                    return;
                }

                if (key === 'clear') {
                    // Clear all digits
                    pinInputs.forEach((input) => {
                        input.value = '';
                    });
                    pinInputs[0].focus();
                    return;
                }

                // Numeric key (0-9)
                if (/^[0-9]$/.test(key) && field.value.length < 8) {
                    field.value += key;
                }
            });
        }

        unlockBtn.addEventListener('click', async () => {
            this.attemptUnlock(pinInputs);
        });

        const passwordLink = document.getElementById('unlock-with-password');
        if (passwordLink) {
            passwordLink.addEventListener('click', (e) => {
                e.preventDefault();
                this.showPasswordUnlock();
            });
        }

        const logoutLink = document.getElementById('lock-logout');
        if (logoutLink) {
            logoutLink.addEventListener('click', async (e) => {
                e.preventDefault();
                try {
                    await csrfFetch('logout.php', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({})
                    });
                    // Backend will destroy the session; go to login
                    window.location.href = 'login.php';
                } catch (error) {
                    console.error('Error logging out from lock screen:', error);
                    // Fallback: the page's own sign-out form (a plain visit to the sign-out address doesn't sign out)
                    const form = document.querySelector('form.bx-logout');
                    if (form) form.submit(); else window.location.href = 'login.php';
                }
            });
        }
    }

    async attemptUnlock(pinInputs) {
        const pin = Array.from(pinInputs).map(i => i.value).join('');
        if (!/^[0-9]{4,8}$/.test(pin)) {
            document.getElementById('pin-error').textContent = 'Your PIN is 4 to 8 digits.';
            return;
        }
        {
            const result = await this.verifyPin(pin);
            if (result.success) {
                this.unlockSession();
            } else if (result.logged_out) {
                // User has been logged out due to too many failed attempts
                document.getElementById('pin-error').textContent = result.message;
                setTimeout(() => {
                    window.location.href = 'login.php'; // The server already ended the session
                }, 2000); // Give user time to read the message
            } else {
                document.getElementById('pin-error').textContent = result.message;
                pinInputs.forEach(i => i.value = '');
                pinInputs[0].focus();

                // Handle lockout
                if (result.lockout_remaining > 0) {
                    this.handleLockout(pinInputs, result.lockout_remaining);
                }
            }
        }
    }

    handleLockout(pinInputs, remainingSeconds) {
        const unlockBtn = document.getElementById('unlock-btn');
        const errorEl = document.getElementById('pin-error');

        // Disable inputs and button
        pinInputs.forEach(input => input.disabled = true);
        unlockBtn.disabled = true;

        const countdown = () => {
            if (remainingSeconds > 0) {
                errorEl.textContent = `Too many failed attempts. Try again in ${remainingSeconds} seconds.`;
                remainingSeconds--;
                setTimeout(countdown, 1000);
            } else {
                // Re-enable inputs
                pinInputs.forEach(input => input.disabled = false);
                unlockBtn.disabled = false;
                errorEl.textContent = '';
                pinInputs[0].focus();
            }
        };

        countdown();
    }

    async verifyPin(pin) {
        try {
            const response = await csrfFetch('includes/inactivity_handler.php?action=verify_pin', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ pin })
            });
            const data = await response.json();
            return data;
        } catch (error) {
            console.error('Error verifying PIN:', error);
            return { success: false, message: 'Network error. Please try again.' };
        }
    }

    // The server has already unlocked the session by the time this runs, after checking the PIN or password.
    // The page carries on instead of reloading: a reload would lock it again, and lose the keys just opened.
    unlockSession() {
        this.isLocked = false;
        this.lastActivity = Date.now();
        this.setLockPending(false);
        clearTimeout(this.lockRetryTimer);
        window.securityMonitor.stopMonitoring();
        const overlay = document.getElementById('lock-screen-overlay');
        if (overlay) {
            overlay.remove();
        }
        document.getElementById('bx-lock-cover')?.remove();
        const release = window.bxUnlocked;
        window.bxUnlocked = null;
        window.bxStartLocked = false;

        // After a PIN unlock the file key isn't in memory. Before the page reloads its content, a Stay Unlocked copy
        // gets its chance, and anything the page gave up on while it was locked (file names) is asked again.
        let hasKey = false;
        try { hasKey = !!(window.BoxedKeys && window.BoxedKeys.getCurrentUserPrivateKeyOrThrow()); } catch (error) { hasKey = false; }
        if (!hasKey && window.BoxedNames && typeof window.BoxedNames.lockNames === 'function') {
            window.BoxedNames.lockNames();
        }
        const restoring = !hasKey && window.BoxedKeys && typeof window.BoxedKeys.restoreRemembered === 'function'
            ? window.BoxedKeys.restoreRemembered().catch(() => false)
            : Promise.resolve(false);

        restoring.then((restored) => {
            if (restored && window.navigationManager && typeof window.navigationManager.setVaultLocked === 'function') {
                window.navigationManager.setVaultLocked(false);
            }
            if (release) {
                release();
            } else if (window.navigationManager) {
                window.navigationManager.refreshAfterUnlock();
            }
            this.startWatching();
            // Lets a password prompt opened while locked try the Stay Unlocked copy, and close if it opens
            window.dispatchEvent(new Event('bx-session-unlocked'));
        });
    }

    showPinUnlock() {
        const container = document.querySelector('#lock-screen-overlay > div');
        if (!container || !this.pinViewHTML) return;
        // Swapped in place: taking the overlay away would count as tampering
        container.innerHTML = this.pinViewHTML;
        this.setupLockScreenEvents();
        const firstPin = container.querySelector('.pin-input');
        if (firstPin) firstPin.focus();
    }

    showPasswordUnlock(useLogin = false) {
        const container = document.querySelector('#lock-screen-overlay > div');
        // The encryption password opens the files here and proves it to the server without being sent
        // The login password, which the server checks, is the way in when that can't
        // work: a browser without Ed25519, or an account whose signing key isn't published yet.
        const canUseKey = !!(window.BoxedKeys && typeof window.BoxedKeys.unlockLockedSession === 'function');
        const loginMode = useLogin || !canUseKey;
        const which = loginMode ? 'login password' : 'encryption password';
        container.innerHTML = `
            <form id="password-unlock-form" novalidate>
            <i class="fas fa-lock text-5xl text-orange-500 mb-4"></i>
            <h2 class="text-2xl font-bold text-gray-800 mb-2">Boxed is locked</h2>
            <p class="text-gray-600 mb-6">${loginMode
                ? 'Enter your login password to unlock this session. Your files may then ask for your encryption password.'
                : 'Enter your encryption password to unlock this session and your files. It never leaves this browser.'}</p>
            ${loginMode ? '' : `<div id="passkey-unlock-wrap" class="bx-pk-unlock-row" hidden>
                <button type="button" id="passkey-unlock-btn" class="bx-pk-unlock-btn"><i class="fa-solid fa-fingerprint" aria-hidden="true"></i> Unlock with passkey</button>
                <p class="bx-pk-unlock-or">or use your encryption password</p></div>`}
            <input type="email" autocomplete="username" class="hidden" tabindex="-1" aria-hidden="true" value="${window.bxEscapeHtml ? window.bxEscapeHtml(window.boxedUserEmail || '') : ''}">
            <input type="password" id="password-unlock-input" autocomplete="${loginMode ? 'current-password' : 'off'}" class="w-full px-3 py-2 border border-gray-300 rounded-lg mb-4" placeholder="Your ${which}">
            <p id="password-error" class="text-red-500 text-sm mb-4 h-5"></p>
            <button type="submit" id="password-unlock-btn" class="w-full bg-orange-500 text-white font-bold py-3 rounded-lg hover:bg-orange-600 transition-colors">Unlock</button>
            </form>
            <div class="mt-4 ${this.settings.is_pin_set ? '' : 'hidden'}">
                <a href="#" id="unlock-with-pin" class="text-sm text-gray-500 hover:text-gray-700">Unlock with PIN instead</a>
            </div>
            <div class="mt-2 ${canUseKey ? '' : 'hidden'}">
                <a href="#" id="unlock-switch-password" class="text-sm text-gray-500 hover:text-gray-700">${loginMode ? 'Use my encryption password instead' : 'Use my login password instead'}</a>
            </div>
            <div class="mt-2">
                <a href="#" id="password-logout" class="text-xs text-gray-400 hover:text-gray-600">Log out instead</a>
            </div>
        `;

        const passwordInput = document.getElementById('password-unlock-input');
        setTimeout(() => passwordInput.focus(), 0);

        // Passkey unlock (js/passkey-unlock.js): the account's passkey opens the key and unlocks the session in one go
        const passkeyWrap = document.getElementById('passkey-unlock-wrap');
        if (passkeyWrap && window.BoxedPasskeyUnlock) {
            window.BoxedPasskeyUnlock.offered(0).then((yes) => { passkeyWrap.hidden = !yes; }).catch(() => {});
            document.getElementById('passkey-unlock-btn').addEventListener('click', async () => {
                const button = document.getElementById('passkey-unlock-btn');
                const errorEl = document.getElementById('password-error');
                if (button.disabled) return;
                button.disabled = true;
                errorEl.textContent = '';
                let outcome;
                try {
                    outcome = await window.BoxedPasskeyUnlock.unlockSession();
                } catch (error) {
                    button.disabled = false;
                    if (!error.cancelled) errorEl.textContent = error.message || "That passkey didn't unlock your files.";
                    if (error.code === 'none') passkeyWrap.hidden = true;
                    return;
                }
                if (outcome.unlocked) {
                    if (window.navigationManager && typeof window.navigationManager.setVaultLocked === 'function') {
                        window.navigationManager.setVaultLocked(false);
                    }
                    this.unlockSession();
                    return;
                }
                button.disabled = false;
                if (outcome.loggedOut) {
                    reportResult({ logged_out: true, message: outcome.message });
                    return;
                }
                this.showPasswordUnlock(true);
                const note = document.getElementById('password-error');
                if (note) note.textContent = outcome.message || 'Enter your login password to finish unlocking.';
            });
        }

        document.getElementById('unlock-with-pin').addEventListener('click', (e) => {
            e.preventDefault();
            this.showPinUnlock();
        });
        document.getElementById('unlock-switch-password').addEventListener('click', (e) => {
            e.preventDefault();
            this.showPasswordUnlock(!loginMode);
        });

        const reportResult = (result) => {
            if (result.logged_out) {
                document.getElementById('password-error').textContent = result.message;
                setTimeout(() => {
                    window.location.href = 'login.php'; // The server already ended the session
                }, 2000); // Give user time to read the message
            } else {
                document.getElementById('password-error').textContent = result.message || 'Incorrect password.';
            }
        };

        document.getElementById('password-unlock-form').addEventListener('submit', async (e) => {
            e.preventDefault();
            const button = document.getElementById('password-unlock-btn');
            const errorEl = document.getElementById('password-error');
            const password = passwordInput.value;
            if (!password) {
                errorEl.textContent = `Enter your ${which}.`;
                return;
            }
            if (button.disabled) return;
            button.disabled = true;
            button.textContent = 'Unlocking…';
            errorEl.textContent = '';

            if (!loginMode) {
                let outcome;
                try {
                    outcome = await window.BoxedKeys.unlockLockedSession(password);
                } catch (error) {
                    console.error('Encryption password unlock failed:', error);
                    outcome = { fallback: true, message: 'Network error. Please try again.' };
                }
                if (outcome.unlocked) {
                    this.wrongEncryption = 0;
                    passwordInput.value = '';
                    if (window.navigationManager && typeof window.navigationManager.setVaultLocked === 'function') {
                        window.navigationManager.setVaultLocked(false);
                    }
                    this.unlockSession();
                    return;
                }
                button.disabled = false;
                button.textContent = 'Unlock';
                if (outcome.wrongPassword) {
                    // The server never sees this password, so wrong tries are counted here, with the same limit
                    this.wrongEncryption = (this.wrongEncryption || 0) + 1;
                    if (this.wrongEncryption >= 5) {
                        errorEl.textContent = 'Too many failed attempts. You have been logged out.';
                        setTimeout(() => this.signOut(), 1500);
                        return;
                    }
                    errorEl.textContent = "That encryption password didn't unlock your files.";
                    return;
                }
                if (outcome.loggedOut) {
                    reportResult({ logged_out: true, message: outcome.message });
                    return;
                }
                // The password was right (the files are open here), but the session needs the login password
                this.showPasswordUnlock(true);
                const note = document.getElementById('password-error');
                if (note) note.textContent = outcome.message || 'Enter your login password to finish unlocking.';
                return;
            }

            let result;
            try {
                const response = await csrfFetch('includes/inactivity_handler.php?action=verify_password', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ password: await window.BoxedKeys.sessionSecret(password) })
                });
                result = await response.json();
            } catch (error) {
                result = { success: false, message: 'Network error. Please try again.' };
            }

            if (result.success) {
                // The login password never opens the files: without a key here, they ask for the encryption password
                let hasKey = false;
                try { hasKey = !!window.BoxedKeys.getCurrentUserPrivateKeyOrThrow(); } catch (error) { hasKey = false; }
                if (hasKey && window.navigationManager && typeof window.navigationManager.setVaultLocked === 'function') window.navigationManager.setVaultLocked(false);
                passwordInput.value = '';
                this.unlockSession();
                return;
            }
            button.disabled = false;
            button.textContent = 'Unlock';
            reportResult(result);
        });

        const passwordLogout = document.getElementById('password-logout');
        if (passwordLogout) {
            passwordLogout.addEventListener('click', async (e) => {
                e.preventDefault();
                try {
                    await csrfFetch('logout.php', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({})
                    });
                    window.location.href = 'login.php';
                } catch (error) {
                    console.error('Error logging out from password screen:', error);
                    // The page's own sign-out form (a plain visit to the sign-out address doesn't sign out)
                    const form = document.querySelector('form.bx-logout');
                    if (form) form.submit(); else window.location.href = 'login.php';
                }
            });
        }
    }

    // Signs out with a POST and the CSRF token (what the sign-out needs), then shows the sign-in page.
    // If that request fails, the page's own sign-out form is submitted instead.
    async signOut() {
        if (this.signingOut) return;
        this.signingOut = true;
        try {
            if (window.BoxedKeys && typeof window.BoxedKeys.forgetRemembered === 'function') {
                await window.BoxedKeys.forgetRemembered({ localOnly: true });
            }
        } catch (error) { /* the server deletes its half at sign-out anyway */ }
        try {
            // A successful sign-out is answered with a redirect to the sign-in page; not following it keeps the
            // answer readable here (an "opaque redirect" means it worked)
            const response = await csrfFetch('logout.php', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({}),
                redirect: 'manual'
            });
            if (response.type === 'opaqueredirect' || response.ok) {
                window.location.href = 'login.php';
                return;
            }
        } catch (error) {
            console.error('Sign-out request failed:', error);
        }
        const form = document.querySelector('form.bx-logout');
        if (form) {
            form.submit();
        } else {
            window.location.href = 'login.php';
        }
    }

    async saveSettings(settings) {
        try {
            const response = await csrfFetch('includes/inactivity_handler.php?action=save_settings', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(settings)
            });
            const data = await response.json();
            return data.success;
        } catch (error) {
            console.error('Error saving settings:', error);
            return false;
        }
    }
}

document.addEventListener('DOMContentLoaded', () => {
    window.inactivityLock = new InactivityLock();
    window.securityMonitor = new SecurityMonitor();
});

class SecurityMonitor {
    constructor() {
        this.observer = null;
        this.isLocked = false;
    }

    startMonitoring() {
        this.isLocked = true;
        const targetNode = document.body;
        const config = { childList: true, subtree: true };

        const callback = (mutationsList, observer) => {
            for(const mutation of mutationsList) {
                if (mutation.type === 'childList') {
                    let lockScreenRemoved = false;
                    mutation.removedNodes.forEach(node => {
                        if (node.id === 'lock-screen-overlay') {
                            lockScreenRemoved = true;
                        }
                    });

                    if (lockScreenRemoved && this.isLocked) {
                        if (window.inactivityLock.settings.harden_security) {
                            // Signs out for real: the sign-out only acts on a POST with the CSRF token, so going to it
                            // (as this used to) just sent the page back to the dashboard, still signed in and locked
                            this.logTamperAttempt('logout').finally(() => window.inactivityLock.signOut());
                            alert('Tampering detected. You will be logged out.');
                        } else {
                            // Re-create the lock screen immediately
                            window.inactivityLock.showLockScreen();
                            // Log the tamper attempt
                            this.logTamperAttempt('re-lock');
                        }
                    }
                }
            }
        };

        this.observer = new MutationObserver(callback);
        this.observer.observe(targetNode, config);
    }

    stopMonitoring() {
        this.isLocked = false;
        if (this.observer) {
            this.observer.disconnect();
            this.observer = null;
        }
    }

    async logTamperAttempt(action) {
        try {
            await csrfFetch('includes/security.php?action=log_event', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    event_type: 'tamper_attempt',
                    details: {
                        description: 'Lock screen overlay was removed from the DOM.',
                        action_taken: action
                    }
                })
            });
        } catch (error) {
            console.error('Error logging tamper attempt:', error);
        }
    }
}