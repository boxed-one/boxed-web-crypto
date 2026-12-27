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
    // How many pieces download at once: found as the download runs by js/upload-pace.js where the page has it (4 to
    // start, up to 6 per storage address), otherwise a steady 4
    const PARALLEL_DOWNLOADS = 4;
    // Decrypted pieces that may wait beyond the one being written, on top of those downloading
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
        return typeof answer === 'string' ? { url: answer, host: 'a', hosts: 1 } : { url: answer.url, host: answer.host === 'b' ? 'b' : 'a', hosts: answer.hosts === 2 ? 2 : 1 };
    }

    /**
     * The getUrl every download here takes: a new link for each piece, since a link lasts seconds and works for exactly the
     * bytes it was made for (includes/PieceLink.php). ask(host, from, to) gets one from the server. first: the answer that
     * came with the file's details, used once if it's for the piece that's wanted.
     */
    function linkSource(first, ask) {
        let next = first && first.url ? first : null;
        return async (host, from, to) => {
            const ready = next;
            next = null;
            return ready && Number(ready.from) === from && Number(ready.to) === to ? ready : ask(host, from, to);
        };
    }

    /** The server said no to a link. permanent: asking again in the next minute or two won't change it (a pause, a changed file) */
    function noLink(answer, fallback) {
        const a = answer || {};
        const permanent = ['downloads_paused', 'update_needed', 'bad_range'].includes(a.error) || Number(a.retry_after) > 90;
        return Object.assign(new Error(a.message || fallback), { permanent });
    }

    async function fetchRange(getUrl, metadata, start, size, signal, onBytes, link) {
        const url = (link || linkOf(await getUrl('a', start, start + size - 1))).url;
        let response;
        try {
            response = await fetch(url, { signal, headers: { Range: `bytes=${start}-${start + size - 1}` } });
        } catch (error) {
            if (error.name !== 'AbortError') error.status = 0;
            throw error;
        }
        // A single-chunk file may legitimately come back whole
        if (response.status !== 206 && !(response.status === 200 && metadata.chunkCount === 1)) {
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
            onBytes(position);
        }
        if (position !== size) throw new Error('Connection ended early');
        return stored;
    }

    function fetchStoredChunk(getUrl, metadata, index, signal, onBytes, link) {
        return fetchRange(getUrl, metadata, index * encryptedPartSize(metadata), encryptedChunkSize(metadata, index), signal, onBytes, link);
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
        return decryptChecked(key, metadata, index, await fetchStoredChunk(getUrl, metadata, index, signal, () => {}));
    }

    /**
     * stillEncrypted: hand over each piece as it's stored, not opened (My Files, "Download encrypted copy").
     * Downloads several chunks at once, decrypts each as it arrives and hands them to onChunk strictly in order.
     * getUrl(host, from, to) returns a fresh link for those bytes (linkSource above).
     */
    async function decryptStream({ getUrl, key, metadata, onChunk, onProgress, signal, stillEncrypted = false }) {
        checkMetadata(metadata);
        const count = metadata.chunkCount;
        const controller = new AbortController();
        const received = new Array(count).fill(0);
        const ready = new Map();
        let nextToFetch = 0;
        let nextToWrite = 0;
        let writing = false;
        let failure = null;
        let waiting = [];

        const wake = () => {
            const resolvers = waiting;
            waiting = [];
            resolvers.forEach((resolve) => resolve());
        };
        const nextChange = () => new Promise((resolve) => waiting.push(resolve));
        const fail = (error) => {
            if (!failure) failure = error;
            controller.abort();
            wake();
        };
        if (signal) {
            signal.addEventListener('abort', () => fail(new DOMException('Stopped', 'AbortError')), { once: true });
        }
        const report = () => {
            if (!onProgress) return;
            const bytes = received.reduce((sum, value) => sum + value, 0);
            onProgress(Math.min(metadata.originalSize, bytes));
        };

        const drain = async () => {
            if (writing) return;
            writing = true;
            try {
                while (!failure && ready.has(nextToWrite)) {
                    const plain = ready.get(nextToWrite);
                    ready.delete(nextToWrite);
                    await onChunk(plain, nextToWrite);
                    nextToWrite++;
                    wake();
                }
            } catch (error) {
                fail(error);
            } finally {
                writing = false;
            }
        };

        // How many at once (js/upload-pace.js where loaded), and which storage address each piece comes from: a
        // browser opens at most 6 connections per host, so with two addresses up to 12 pieces can come at once
        const Pace = window.BoxedUploadPace;
        let hosts = 1;
        const pace = Pace ? new Pace.UploadPace({ max: Pace.WEB_MAX })
            : { limit: PARALLEL_DOWNLOADS, max: PARALLEL_DOWNLOADS, note() {}, done() {}, slowDown() {} };
        const perHost = Pace ? Pace.WEB_MAX : PARALLEL_DOWNLOADS;
        const load = { a: 0, b: 0 };
        let active = 0;

        const downloadChunk = async (index) => {
            for (let attempt = 0; ; attempt++) {
                let link = null;
                try {
                    await waitForConnection();
                    received[index] = 0;
                    const wanted = hosts > 1 && load.b < load.a ? 'b' : 'a';
                    const from = index * encryptedPartSize(metadata);
                    link = linkOf(await getUrl(wanted, from, from + encryptedChunkSize(metadata, index) - 1));
                    load[link.host]++;
                    if (link.hosts !== hosts && Pace) {
                        hosts = link.hosts;
                        pace.max = Pace.WEB_MAX * hosts;
                        pace.limit = Math.min(pace.limit, pace.max);
                    }
                    const stored = await fetchStoredChunk(getUrl, metadata, index, controller.signal, (bytes) => {
                        received[index] = bytes;
                        report();
                    }, link);
                    load[link.host]--;
                    link = null;
                    pace.done(stored.length);
                    return stillEncrypted ? stored : await decryptChecked(key, metadata, index, stored);
                } catch (error) {
                    if (link) load[link.host]--;
                    if (failure || error.isIntegrity || error.permanent || attempt >= RETRY_DELAYS.length) throw error;
                    // Storage throttling or a dropped connection: fewer at once from here
                    if (Pace && Pace.isSlowDown(error)) pace.slowDown();
                    received[index] = 0;
                    report();
                    await new Promise((resolve) => setTimeout(resolve, RETRY_DELAYS[attempt] * 1000));
                }
            }
        };

        const worker = async () => {
            while (!failure && nextToFetch < count) {
                // Only as many at once as the pace allows; and stay close to what's been written, so a slow chunk
                // can't make decrypted data pile up in memory
                if (active >= pace.limit || nextToFetch >= nextToWrite + pace.limit + EXTRA_CHUNKS_AHEAD) {
                    await nextChange();
                    continue;
                }
                const index = nextToFetch++;
                active++;
                pace.note(active, count - nextToFetch);
                try {
                    const plain = await downloadChunk(index);
                    if (failure) return;
                    ready.set(index, plain);
                } catch (error) {
                    fail(error);
                    return;
                } finally {
                    active--;
                    pace.note(active, count - nextToFetch);
                    wake();
                }
                await drain();
            }
        };

        // Enough workers for the most the pace could allow; the ones over its limit wait their turn
        await Promise.all(Array.from({ length: Math.min(perHost * 2, count) }, worker));
        while (!failure && nextToWrite < count) {
            await drain();
            if (nextToWrite < count && !failure) await nextChange();
        }
        if (failure) throw failure;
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
