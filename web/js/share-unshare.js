// Full unshare, in the owner's browser. After Stop sharing, a share is "stopping": nobody is in it any more, but the
// names of items that were in it (and of items moved out of it since) are still locked with its key. This moves each
// of those names back to the owner's own name key, then asks the server to delete the share and everything that hangs
// off it. It can stop at any point (a closed tab) and pick up again on the next visit; two tabs can run it at once.
(function () {
    'use strict';

    const WAIT_LIMIT_MS = 10 * 60 * 1000; // another tab holding the walk: wait this long at most, then leave it to that tab
    const ROUNDS = 10000;

    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

    /** The name given to an item whose name can't be opened any more: "Unnamed file.pdf", "Unnamed folder" */
    function recoveredName(kind, type) {
        if (kind === 'd') return 'Unnamed folder';
        const ext = extensionFor(type);
        return ext ? `Unnamed file.${ext}` : 'Unnamed file';
    }

    const EXTENSIONS = {
        'application/pdf': 'pdf', 'image/jpeg': 'jpg', 'image/png': 'png', 'image/gif': 'gif', 'image/webp': 'webp', 'image/heic': 'heic',
        'video/mp4': 'mp4', 'video/quicktime': 'mov', 'audio/mpeg': 'mp3', 'text/plain': 'txt', 'application/zip': 'zip',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document': 'docx',
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': 'xlsx',
        'application/vnd.openxmlformats-officedocument.presentationml.presentation': 'pptx',
    };
    function extensionFor(type) {
        return typeof type === 'string' ? (EXTENSIONS[type.toLowerCase()] || null) : null;
    }

    /**
     * Opens a name locked with share `share`'s key, or returns null when it can never be opened: locked with a key
     * version the share no longer has, or damaged. Anything else (no connection, a key that doesn't check out) throws,
     * so a name is never given up on because of a passing problem.
     */
    async function openLocked(share, sealed) {
        const S = window.BoxedShares;
        const match = /^n1\.[fd]\.s(\d+)v(\d+)\./.exec(String(sealed));
        if (!match || Number(match[1]) !== share.id) return null;
        const version = Number(match[2]);
        const kept = version === Number(share.key_version) || (share.prev_key_version !== null && share.prev_key_version !== undefined && version === Number(share.prev_key_version));
        if (!kept) return null;
        if (String(sealed).includes('~')) {
            // An Uploader's name, sealed to the share's key pair for that version
            let privateKey;
            try { privateKey = await S.sharePrivateKey(share.id, version); } catch (e) {
                if (/No key pair/.test(e && e.message)) return null;
                throw e;
            }
            try { return await window.BoxedNames.openFromRecipient(sealed, privateKey); } catch (e) { return null; }
        }
        const { nameKey } = await S.keysFor(share.id, version);
        try { return await window.BoxedNames.open(nameKey, sealed); } catch (e) { return null; }
    }

    async function stillStopping(id) {
        const all = await window.BoxedShares.mine(true);
        return (all.owned || []).some((s) => s.id === id && s.state === 'stopping');
    }

    /**
     * Finishes unsharing share `shareId` (one of this account's, in this space, being stopped). onProgress(left) as it
     * goes. Returns { done, recovered, unchecked }: done false when another tab is doing it; recovered, how many names
     * couldn't be opened and are now "Unnamed…"; unchecked, how many files people added couldn't be confirmed and will
     * ask before opening.
     */
    async function finish(shareId, { onProgress } = {}) {
        const S = window.BoxedShares;
        const id = Number(shareId);
        const all = await S.mine(true);
        const share = (all.owned || []).find((s) => s.id === id);
        if (!share) throw new Error('Please refresh the page and try again.');
        if (share.state !== 'stopping') return { done: false, recovered: 0, unchecked: 0 };
        const ownKey = await window.BoxedNames.accountNameKey();
        if (!ownKey) throw Object.assign(new Error('Unlock Boxed to finish stopping this share.'), { needsKey: true });
        // Files people or computers added are checked while their proofs still exist (finish deletes them)
        if (window.BoxedKeys && typeof window.BoxedKeys.confirmShareGrants === 'function') {
            try { await window.BoxedKeys.confirmShareGrants(id); } catch (e) { console.warn('Could not confirm files before unsharing:', e && e.message); }
        }
        let recovered = 0;
        const started = Date.now();
        for (let round = 0; round < ROUNDS; round++) {
            let todo;
            try {
                todo = await S.api('unshare_pending', null, `&share=${id}`);
            } catch (e) {
                // Another tab finished it meanwhile
                if (e.status === 404 && !(await stillStopping(id))) { await S.forgetShare(id); return { done: true, recovered, unchecked: 0 }; }
                throw e;
            }
            if (todo.busy) {
                if (Date.now() - started > WAIT_LIMIT_MS) return { done: false, recovered, unchecked: 0 };
                await sleep(Math.max(1, Number(todo.retry_after) || 5) * 1000);
                continue;
            }
            if (onProgress) onProgress(todo.remaining);
            if (!todo.remaining) break;
            const keys = { id, key_version: todo.share.key_version, prev_key_version: todo.share.prev_key_version };
            const items = [];
            for (const [list, kind] of [[todo.files, 'f'], [todo.folders, 'd']]) {
                for (const row of list) {
                    const opened = await openLocked(keys, row.name);
                    const name = opened ? opened.name : recoveredName(kind, row.mime_type);
                    if (!opened) recovered++;
                    const type = opened ? opened.type : (kind === 'f' && extensionFor(row.mime_type) ? row.mime_type : null);
                    const sealed = await window.BoxedNames.seal(ownKey, '1', kind, name, kind === 'f' && type ? type : undefined);
                    // A name this account gave stays its own under the account's key
                    const proof = opened && window.BoxedPlaces ? await window.BoxedPlaces.carryName(kind === 'f' ? 'file' : 'folder', { encrypted_name: row.name, proof: row.proof }, sealed) : null;
                    items.push({ id: row.id, kind, old: row.name, new: sealed, ...(proof ? { proof } : {}) });
                }
            }
            if (items.length) await S.api('unshare_names', { share: id, items });
        }
        let done;
        try {
            done = await S.api('unshare_finish', { share: id });
        } catch (e) {
            // Another tab finished it first
            if (e.status === 404 && !(await stillStopping(id))) { await S.forgetShare(id); return { done: true, recovered, unchecked: 0 }; }
            throw e;
        }
        await S.forgetShare(id);
        return { done: true, recovered, unchecked: Number(done.unconfirmed) || 0 };
    }

    window.BoxedUnshare = { finish, recoveredName };
})();
