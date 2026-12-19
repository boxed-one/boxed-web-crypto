// Runs on the sign-in page, which is where every sign-out and expired session ends up (the sign-in page sends a signed-in
// browser straight to the dashboard, so reaching it means no session is open here). Whatever this browser kept for
// the last session is removed, so nothing of it stays on this device:
//   - decrypted copies of large downloads waiting in the site's private disk area (js/chunked-crypto.js)
//   - a folder download's saved progress (js/bulk-download.js; sealed, but of no use once signed out)
//   - the Stay Unlocked copy (js/keys.js; the server already forgot its half, so it can't open anyway)
// js/names.js removes the sign-in hand-offs on this page itself. Left alone on purpose: the security pins
// (password strength floor, name key and share owner fingerprints, contact versions), which must outlast a
// session so a server can't quietly swap keys, and display preferences.
// The code step of sign-in is skipped: it still needs what the password step made.
(function () {
    'use strict';
    if (document.querySelector('input[name="2fa_code"]')) return;

    async function clearPrivateDisk() {
        if (!navigator.storage || typeof navigator.storage.getDirectory !== 'function') return;
        const directory = await navigator.storage.getDirectory();
        const names = [];
        for await (const [name] of directory.entries()) {
            if (name.startsWith('boxed-download-')) names.push(name);
        }
        await Promise.all(names.map((name) => directory.removeEntry(name).catch(() => {})));
    }

    // Deleting the whole database (not opening it) so nothing is created where there was none
    function dropDatabase(name) {
        return new Promise((resolve) => {
            if (!window.indexedDB) { resolve(); return; }
            const request = indexedDB.deleteDatabase(name);
            request.onsuccess = request.onerror = request.onblocked = () => resolve();
        });
    }

    clearPrivateDisk().catch(() => {});
    dropDatabase('boxed-bulk-download');
    dropDatabase('boxed-stay-unlocked');
})();
