// Chunked file encryption (metadata version 3). Each chunk is stored as IV + AES-GCM ciphertext + tag.
// The additional data ties a chunk to its position and the file's size, so a missing, reordered or
// altered chunk fails to decrypt instead of producing a corrupted file.
(function () {
    'use strict';

    const VERSION = 3;
    const MODEL = 'chunked-per-file-key';
    const CHUNK_SIZE = 16 * 1024 * 1024;
    const IV_BYTES = 12;
    const OVERHEAD = IV_BYTES + 16; // IV + GCM tag
    const SAVE_PICKER_MIN_BYTES = 500 * 1024 * 1024;
    // A piece is fetched in this many parts at once (each at least PART_MIN), since one connection far from storage is slow
    // however fast the line is. The server signs them all in one answer (includes/PieceLink.php). The same in every app.
    const PARTS = 4;
    const PART_MIN = 1024 * 1024;
    // Browsers open at most 6 connections to one address. Counted for the whole page, so a link never waits in the
    // browser's own queue until it has run out
    const PER_HOST = 6;
    // A link works for 10 seconds (includes/PieceLink.php). One that waited this long is asked for again
    const LINK_FRESH_MS = 7000;
    // The link that came with a file's details, when a password or a question may have come in between
    const FIRST_FRESH_MS = 5000;
    // Pieces that may wait, decrypted, beyond the one being written, on top of those downloading
    const EXTRA_CHUNKS_AHEAD = 4;
    // Seconds to wait before each retry, about 90 in total, so a short outage doesn't lose the download
    const RETRY_DELAYS = [1, 2, 4, 8, 15, 30, 30];

    const encoder = new TextEncoder();

    function isChunked(metadata) {
        return !!metadata && Number(metadata.version) === VERSION && metadata.model === MODEL;
    }

    function integrityError() {
        return Object.assign(new Error('This file failed its integrity check. It may be damaged or may have been tampered with.'), { isIntegrity: true });
    }

    // The details come from the server and are only proven by the pieces they're sealed into. With no pieces nothing
    // would be, so numbers that don't add up stop here.
    function checkMetadata(metadata) {
        const { chunkSize, chunkCount, originalSize } = metadata || {};
        if (!Number.isSafeInteger(chunkSize) || chunkSize < 1 || !Number.isSafeInteger(originalSize) || originalSize < 0 || chunkCount !== Math.max(1, Math.ceil(originalSize / chunkSize))) throw integrityError();
    }

    function chunkCountFor(size) {
        return Math.max(1, Math.ceil(size / CHUNK_SIZE));
    }

    function encryptedSizeFor(size) {
        return size + chunkCountFor(size) * OVERHEAD;
    }

    function createMetadata(file) {
        return {
            version: VERSION,
            algorithm: 'AES-GCM',
            model: MODEL,
            chunkSize: CHUNK_SIZE,
            chunkCount: chunkCountFor(file.size),
            originalName: file.name,
            originalType: file.type || 'application/octet-stream',
            originalSize: file.size
        };
    }

    function additionalData(metadata, index) {
        return encoder.encode(`boxed-chunked-v3|${index}|${metadata.chunkCount}|${metadata.chunkSize}|${metadata.originalSize}`);
    }

    function plainChunkSize(metadata, index) {
        return Math.min(metadata.chunkSize, metadata.originalSize - index * metadata.chunkSize);
    }

    function encryptedChunkSize(metadata, index) {
        return plainChunkSize(metadata, index) + OVERHEAD;
    }

    function encryptedPartSize(metadata) {
        return metadata.chunkSize + OVERHEAD;
    }

    // A fresh random IV every time, so retrying or resuming a chunk never reuses an IV under this key
    async function encryptChunk(key, metadata, index, plainBuffer) {
        const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
        const cipher = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv, additionalData: additionalData(metadata, index) },
            key,
            plainBuffer
        );
        const out = new Uint8Array(IV_BYTES + cipher.byteLength);
        out.set(iv, 0);
        out.set(new Uint8Array(cipher), IV_BYTES);
        return out;
    }

    async function decryptChunk(key, metadata, index, stored) {
        return crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: stored.subarray(0, IV_BYTES), additionalData: additionalData(metadata, index) },
            key,
            stored.subarray(IV_BYTES)
        );
    }

    function readChunk(file, metadata, index) {
        const start = index * metadata.chunkSize;
        return file.slice(start, start + plainChunkSize(metadata, index)).arrayBuffer();
    }

    // For flows that send one encrypted file in a single request (public inbox)
    async function encryptToBlob(key, file, metadata) {
        const parts = [];
        for (let index = 0; index < metadata.chunkCount; index++) {
            parts.push(new Blob([await encryptChunk(key, metadata, index, await readChunk(file, metadata, index))]));
        }
        return new Blob(parts, { type: 'application/octet-stream' });
    }

    function waitForConnection() {
        if (navigator.onLine !== false) return Promise.resolve();
        return new Promise((resolve) => window.addEventListener('online', resolve, { once: true }));
    }

    // A link provider may answer with just the address, or { url, host: 'a'|'b', hosts: 1|2 } when the server can sign
    // for the storage host's second address
    function linkOf(answer) {
        return typeof answer === 'string' ? { url: answer, host: 'a', hosts: 1, parts: null }
            : { url: answer.url, host: answer.host === 'b' ? 'b' : 'a', hosts: answer.hosts === 2 ? 2 : 1, parts: answer.parts };
    }

    /** The parts to fetch for from..to: the server's, if together they are exactly those bytes, else one (an older server) */
    function partsOf(link, from, to) {
        const parts = Array.isArray(link.parts) ? link.parts.map((p) => ({ url: p.url, from: Number(p.from), to: Number(p.to) })) : [];
        const whole = parts.length > 1 && parts[0].from === from && parts[parts.length - 1].to === to
            && parts.every((p, i) => typeof p.url === 'string' && p.to >= p.from && (i === 0 || p.from === parts[i - 1].to + 1));
        return whole ? parts : [{ url: link.url, from, to }];
    }

    // Connections open to each storage address, for every download on the page
    const open = new Map();
    const waitingForRoom = new Set();
    const originOf = (url) => { try { return new URL(url).origin; } catch (e) { return ''; } };
    const hasRoom = (origin) => (open.get(origin) || 0) < PER_HOST;
    const enter = (origin) => open.set(origin, (open.get(origin) || 0) + 1);
    const leave = (origin) => { open.set(origin, open.get(origin) - 1); [...waitingForRoom].forEach((look) => look()); };

    /**
     * The getUrl every download here takes: a new link for each piece, since a link lasts seconds and works for exactly the
     * bytes it was made for (includes/PieceLink.php). ask(host, from, to, parts) gets one from the server, with the same bytes
     * in up to `parts` parts. first: the answer that came with the file's details, used once if it's for the piece that's
     * wanted and still fresh (first.asked: when it was asked for, or else it counts from now).
     */
    function linkSource(first, ask) {
        let next = first && first.url ? first : null;
        const since = (next && Number(next.asked)) || Date.now();
        return async (host, from, to, parts) => {
            const ready = next;
            next = null;
            return ready && Date.now() - since < FIRST_FRESH_MS && Number(ready.from) === from && Number(ready.to) === to ? ready : ask(host, from, to, parts);
        };
    }

    /** The server said no to a link. permanent: asking again in the next minute or two won't change it (a pause, a changed file) */
    function noLink(answer, fallback) {
        const a = answer || {};
        const permanent = ['downloads_paused', 'update_needed', 'bad_range'].includes(a.error) || Number(a.retry_after) > 90;
        return Object.assign(new Error(a.message || fallback), { permanent });
    }

    async function fetchRange(url, metadata, start, size, signal, onBytes) {
        let response;
        try {
            response = await fetch(url, { signal, headers: { Range: `bytes=${start}-${start + size - 1}` } });
        } catch (error) {
            if (error.name !== 'AbortError') error.status = 0;
            throw error;
        }
        // A single-chunk file may legitimately come back whole
        if (response.status !== 206 && !(response.status === 200 && start === 0 && size === encryptedSize(metadata))) {
            throw Object.assign(new Error(`Storage responded ${response.status}`), { status: response.status });
        }

        const stored = new Uint8Array(size);
        const reader = response.body.getReader();
        let position = 0;
        for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            if (position + value.length > size) {
                reader.cancel().catch(() => {});
                throw new Error('Storage sent more data than expected');
            }
            stored.set(value, position);
            position += value.length;
            onBytes(value.length);
        }
        if (position !== size) throw new Error('Connection ended early');
        return stored;
    }

    const encryptedSize = (metadata) => metadata.originalSize + metadata.chunkCount * OVERHEAD;

    /** The stored bytes of one piece: [first, last] */
    function storedRange(metadata, index) {
        const from = index * encryptedPartSize(metadata);
        return [from, from + encryptedChunkSize(metadata, index) - 1];
    }

    // Only asks for parts where there's enough in them
    const partsWanted = (from, to) => Math.max(1, Math.min(PARTS, Math.floor((to - from + 1) / PART_MIN)));

    /** One piece as it's stored, its parts fetched together */
    async function fetchStoredChunk(getUrl, metadata, index, signal) {
        const [from, to] = storedRange(metadata, index);
        const parts = partsOf(linkOf(await getUrl('a', from, to, partsWanted(from, to))), from, to);
        const stored = new Uint8Array(to - from + 1);
        const stop = new AbortController();
        const end = () => stop.abort();
        if (signal) { if (signal.aborted) end(); else signal.addEventListener('abort', end, { once: true }); }
        try {
            await Promise.all(parts.map(async (part) => stored.set(await fetchRange(part.url, metadata, part.from, part.to - part.from + 1, stop.signal, () => {}), part.from - from)));
        } catch (error) {
            end(); // the other parts are no use without this one
            throw error;
        } finally {
            if (signal) signal.removeEventListener('abort', end);
        }
        return stored;
    }

    async function decryptChecked(key, metadata, index, stored) {
        try {
            return await decryptChunk(key, metadata, index, stored);
        } catch (error) {
            throw integrityError();
        }
    }

    // One decrypted chunk, for previewing text
    async function fetchDecryptedChunk(getUrl, key, metadata, index, signal) {
        checkMetadata(metadata);
        return decryptChecked(key, metadata, index, await fetchStoredChunk(getUrl, metadata, index, signal));
    }

    /**
     * Downloads several pieces at once, each in parts, decrypts each piece when all of it is here and hands them to onChunk
     * strictly in order. getUrl(host, from, to, parts) returns fresh links for those bytes (linkSource above).
     * stillEncrypted: hand over each piece as it's stored, not opened (My Files, "Download encrypted copy").
     */
    async function decryptStream({ getUrl, key, metadata, onChunk, onProgress, signal, stillEncrypted = false }) {
        checkMetadata(metadata);
        const count = metadata.chunkCount;
        const controller = new AbortController();
        // Every connection from the start: unlike an upload, nothing has to be read or encrypted first. Storage saying
        // "slow down" or a dropped connection halves it (js/upload-pace.js)
        const Pace = window.BoxedUploadPace;
        const pace = Pace ? new Pace.UploadPace({ start: PER_HOST, max: PER_HOST })
            : { limit: PER_HOST, max: PER_HOST, note() {}, done() {}, slowDown() { this.limit = Math.max(1, this.limit >> 1); } };
        const isSlowDown = (error) => (Pace ? Pace.isSlowDown(error) : [0, 429, 503].includes(error.status));
        let hosts = 1;
        let slowed = false;
        const load = { a: 0, b: 0 };   // parts waiting or moving at each address
        const queue = [];              // parts with a link, in order
        const ready = new Map();       // decrypted pieces waiting for their turn
        let nextToAsk = 0;
        let nextToWrite = 0;
        let asking = 0;
        let active = 0;
        let received = 0;
        let partTook = 0;              // how long the last part took
        let writing = false;

        return new Promise((resolve, reject) => {
            let over = false;
            const finish = (error) => {
                if (over) return;
                over = true;
                waitingForRoom.delete(look);
                if (signal) signal.removeEventListener('abort', stopped);
                if (error) { controller.abort(); reject(error); } else resolve();
            };
            const stopped = () => finish(new DOMException('Stopped', 'AbortError'));
            const arrived = (bytes) => {
                received += bytes;
                if (onProgress) onProgress(Math.min(metadata.originalSize, received));
            };
            const wait = (attempt) => new Promise((done) => setTimeout(done, RETRY_DELAYS[attempt] * 1000));

            const drain = async () => {
                if (writing) return;
                writing = true;
                while (!over && ready.has(nextToWrite)) {
                    const plain = ready.get(nextToWrite);
                    ready.delete(nextToWrite);
                    await onChunk(plain, nextToWrite);
                    nextToWrite++;
                    look();
                }
                writing = false;
                if (nextToWrite >= count) finish(); else look();
            };

            // Links for one whole piece. They come back as parts for the queue
            const askFor = async (index) => {
                const [from, to] = storedRange(metadata, index);
                const host = hosts > 1 && load.b < load.a ? 'b' : 'a';
                const expected = partsWanted(from, to);
                asking++;
                load[host] += expected;
                for (let attempt = 0; ; attempt++) {
                    try {
                        await waitForConnection();
                        const link = linkOf(await getUrl(host, from, to, expected));
                        if (over) return;
                        if (link.hosts !== hosts) {
                            hosts = link.hosts;
                            pace.max = PER_HOST * hosts;
                            pace.limit = slowed ? Math.min(pace.limit, pace.max) : pace.max;
                        }
                        const parts = partsOf(link, from, to);
                        const piece = { index, from, left: parts.length, stored: null, size: to - from + 1 };
                        load[host] -= expected;
                        load[link.host] += parts.length;
                        queue.push(...parts.map((part) => ({ ...part, piece, host: link.host, since: Date.now() })));
                        queue.sort((x, y) => x.from - y.from);
                        asking--;
                        return look();
                    } catch (error) {
                        if (over) return;
                        if (error.permanent || attempt >= RETRY_DELAYS.length || error.name === 'AbortError') return finish(error);
                        if (isSlowDown(error)) { slowed = true; pace.slowDown(); }
                        await wait(attempt);
                    }
                }
            };

            const fetchPart = async (part) => {
                const { piece } = part;
                const size = part.to - part.from + 1;
                active++;
                let origin = originOf(part.url);
                enter(origin);
                let inside = true;
                const out = () => { if (inside) { inside = false; leave(origin); } };
                try {
                    for (let attempt = 0; ; attempt++) {
                        let got = 0;
                        try {
                            if (Date.now() - part.since > LINK_FRESH_MS) {
                                await waitForConnection();
                                part.url = linkOf(await getUrl(part.host, part.from, part.to)).url;
                                part.since = Date.now();
                            }
                            const began = Date.now();
                            const bytes = await fetchRange(part.url, metadata, part.from, size, controller.signal, (n) => { got += n; if (!over) arrived(n); });
                            if (over) return;
                            partTook = Date.now() - began;
                            if (size === piece.size) piece.stored = bytes;
                            else {
                                piece.stored = piece.stored || new Uint8Array(piece.size);
                                piece.stored.set(bytes, part.from - piece.from);
                            }
                            break;
                        } catch (error) {
                            if (over) return;
                            if (error.permanent || attempt >= RETRY_DELAYS.length) throw error;
                            if (got) arrived(-got);
                            part.since = 0; // whatever went wrong, the next try has a link of its own
                            if (error.status === 403 && attempt === 0) continue; // it ran out on the way
                            // Storage throttling or a dropped connection: fewer at once from here
                            if (isSlowDown(error)) { slowed = true; pace.slowDown(); }
                            await wait(attempt);
                            if (over) return;
                        }
                    }
                } catch (error) {
                    return finish(error);
                } finally {
                    active--;
                    load[part.host]--;
                    out();
                }
                pace.done(size);
                look();
                if (--piece.left) return;
                try {
                    const stored = piece.stored;
                    piece.stored = null;
                    const plain = stillEncrypted ? stored : await decryptChecked(key, metadata, piece.index, stored);
                    if (over) return;
                    ready.set(piece.index, plain);
                    await drain();
                } catch (error) {
                    finish(error);
                }
            };

            // Starts what there's room for, and asks for the next links before the connections run dry
            const look = () => {
                if (over) return;
                for (let i = 0; i < queue.length && active < pace.limit;) {
                    if (hasRoom(originOf(queue[i].url))) fetchPart(queue.splice(i, 1)[0]); else i++;
                }
                // On a slow line a link asked for early would only run out
                const ahead = partTook > 0 && partTook < LINK_FRESH_MS / 2 ? PARTS : 0;
                while (nextToAsk < count && (active + queue.length + asking * PARTS < pace.limit + ahead
                    // parts waiting for a full address don't keep the other one idle
                    || (active < pace.limit && Math.min(load.a, hosts > 1 ? load.b : load.a) < PER_HOST))
                    // and close to what's been written, so a slow part can't make decrypted pieces pile up in memory
                    && nextToAsk < nextToWrite + Math.ceil(pace.limit / PARTS) + EXTRA_CHUNKS_AHEAD) askFor(nextToAsk++);
                pace.note(active, count - nextToAsk + queue.length);
            };

            waitingForRoom.add(look);
            if (signal) {
                if (signal.aborted) return stopped();
                signal.addEventListener('abort', stopped, { once: true });
            }
            look();
        });
    }

    function saveBlob(blob, name) {
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = name;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        setTimeout(() => URL.revokeObjectURL(url), 60000);
    }

    function saveDialogSink(writable) {
        return {
            write: (buffer) => writable.write(buffer),
            finish: () => writable.close(),
            abort: () => writable.abort().catch(() => {})
        };
    }

    // The site's private disk area, for large files where a save dialog isn't available. The file there is the
    // decrypted file, so it's kept only as long as the browser's downloader needs to copy it out: removed on a timer
    // after the handover, and any left behind (tab closed first) are swept on the next Boxed page and on sign-out.
    const TEMP_PREFIX = 'boxed-download-';
    async function sweepTempFiles(olderThanMs = 0) {
        if (!navigator.storage || typeof navigator.storage.getDirectory !== 'function') return;
        const directory = await navigator.storage.getDirectory();
        const cutoff = Date.now() - olderThanMs;
        const stale = [];
        for await (const [name] of directory.entries()) {
            const match = /^boxed-download-(\d+)-/.exec(name);
            if (match && Number(match[1]) <= cutoff) stale.push(name);
        }
        await Promise.all(stale.map((name) => directory.removeEntry(name).catch(() => {})));
    }

    // Long enough for the downloader to copy even a large file out (at ~20 MB/s), at most half an hour
    const handoverTime = (bytes) => Math.min(30 * 60 * 1000, 2 * 60 * 1000 + Math.ceil(bytes / (20 * 1024 * 1024)) * 1000);
    const SWEEP_AGE = 30 * 60 * 1000;

    async function privateDiskSink(name) {
        const directory = await navigator.storage.getDirectory();
        await sweepTempFiles(SWEEP_AGE).catch(() => {});
        const tempName = `${TEMP_PREFIX}${Date.now()}-${crypto.getRandomValues(new Uint32Array(1))[0]}`;
        const handle = await directory.getFileHandle(tempName, { create: true });
        const writable = await handle.createWritable();
        return {
            write: (buffer) => writable.write(buffer),
            finish: async () => {
                await writable.close();
                const file = await handle.getFile();
                saveBlob(file, name);
                setTimeout(() => directory.removeEntry(tempName).catch(() => {}), handoverTime(file.size));
            },
            abort: async () => {
                await writable.abort().catch(() => {});
                await directory.removeEntry(tempName).catch(() => {});
            }
        };
    }

    // Left over from a download whose tab closed before its timer ran
    setTimeout(() => sweepTempFiles(SWEEP_AGE).catch(() => {}), 3000);

    function blobSink(name, type) {
        const parts = [];
        return {
            write: async (buffer) => { parts.push(new Blob([buffer])); },
            finish: async () => {
                const blob = new Blob(parts, { type });
                // Browsers can fail to hold very large blobs. Better a clear error than a broken download.
                if (blob.size > 0) {
                    try {
                        await blob.slice(blob.size - 1).arrayBuffer();
                    } catch (error) {
                        const tooLarge = new Error('This file is too large to download in this browser. Please try the latest Chrome, Edge or Firefox.');
                        tooLarge.isIntegrity = true;
                        throw tooLarge;
                    }
                }
                saveBlob(blob, name);
            },
            abort: async () => { parts.length = 0; }
        };
    }

    // Large files go to disk as they arrive: a save dialog if the browser offers one, otherwise the site's
    // private disk area. Small ones are held as blobs. Returns null if the person cancels the save dialog.
    async function openDownload(name, type, size) {
        if (size >= SAVE_PICKER_MIN_BYTES) {
            if (typeof window.showSaveFilePicker === 'function') {
                try {
                    const handle = await window.showSaveFilePicker({ suggestedName: name });
                    return saveDialogSink(await handle.createWritable());
                } catch (error) {
                    if (error.name === 'AbortError') return null;
                    // The dialog needs a recent click; carry on to the next option
                }
            }
            if (navigator.storage && typeof navigator.storage.getDirectory === 'function') {
                try {
                    return await privateDiskSink(name);
                } catch (error) {
                    // Not available here (some browsers lack writable private files); use blobs
                }
            }
        }
        return blobSink(name, type);
    }

    // Returns false if the person cancelled, true once the file is saved. Partial files are never kept.
    async function downloadFile({ getUrl, key, metadata, fallbackName, type: knownType, onProgress, signal, stillEncrypted = false }) {
        // The name from the file list is the current one, as a rename doesn't update the metadata
        const name = fallbackName || metadata.originalName || 'download';
        const type = knownType || metadata.originalType || 'application/octet-stream';
        const sink = await openDownload(name, type, metadata.originalSize);
        if (!sink) return false;
        try {
            await decryptStream({
                getUrl,
                key,
                metadata,
                onProgress,
                signal,
                stillEncrypted,
                onChunk: async (plain) => {
                    try {
                        await sink.write(plain);
                    } catch (error) {
                        error.isSinkError = true;
                        throw error;
                    }
                }
            });
            await sink.finish();
            return true;
        } catch (error) {
            await sink.abort();
            throw error;
        }
    }

    // Whole file as a Blob, for previews
    async function decryptToBlob({ getUrl, key, metadata, onProgress, signal, type }) {
        const parts = [];
        await decryptStream({
            getUrl,
            key,
            metadata,
            onProgress,
            signal,
            onChunk: async (plain) => { parts.push(new Blob([plain])); }
        });
        return new Blob(parts, { type: type || metadata.originalType || 'application/octet-stream' });
    }

    window.BoxedChunked = {
        PARTS,
        linkSource,
        noLink,
        sweepTempFiles,
        isChunked,
        createMetadata,
        encryptedSizeFor,
        plainChunkSize,
        encryptedChunkSize,
        encryptedPartSize,
        encryptChunk,
        readChunk,
        fetchDecryptedChunk,
        encryptToBlob,
        downloadFile,
        decryptToBlob,
        // Folder downloads write each decrypted chunk themselves
        decryptStream
    };
})();
