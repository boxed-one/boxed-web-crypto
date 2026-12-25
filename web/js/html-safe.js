// Shared helpers for building HTML strings from untrusted values (file and folder
// names, share data, server messages). Named bx* to avoid colliding with the existing
// escapeHtml function in trash.js and the escapeHtml methods elsewhere.
(function () {
    const HTML_ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

    // For HTML text and for quoted attribute values, including data-* attributes.
    // Reading the value back through textContent or dataset gives the original string.
    function bxEscapeHtml(str) {
        if (str === null || str === undefined) return '';
        return String(str).replace(/[&<>"']/g, ch => HTML_ENTITIES[ch]);
    }

    // For a value inside a single-quoted JS string inside a double-quoted HTML attribute:
    //   onclick="openThing(1, '${bxJsArg(name)}')"
    // JS-escapes first, then HTML-escapes, because the browser decodes the attribute
    // before parsing its value as JavaScript. Do not use for HTML text.
    function bxJsArg(str) {
        if (str === null || str === undefined) return '';
        const js = String(str)
            .replace(/\\/g, '\\\\')
            .replace(/'/g, "\\'")
            .replace(/"/g, '\\"')
            .replace(/\n/g, '\\n')
            .replace(/\r/g, '\\r')
            .replace(/\u2028/g, '\\u2028')
            .replace(/\u2029/g, '\\u2029')
            .replace(/</g, '\\x3C')
            .replace(/>/g, '\\x3E');
        return bxEscapeHtml(js);
    }

    // Inline event handlers aren't allowed by the site's script rules, so templates write
    // ${bxOn('click', 'openThing', [id, name])} instead. Only the functions listed here can be
    // called this way, so a value that gets into the page can't reach anything else.
    // '$event' and '$this' in the arguments stand for the event and the element.
    const BX_ACTIONS = new Set(["bxHideItem", "bxShowHidden", "bxReloadList", "bxLeaveHidden", "bxOpenFileOnDoubleClick", "bxQuickAction", "bxDocsRowAction", "bxPhotosAction", "bxCreateFolderLink", "bxManageFolderLink", "bxLinkItemAdd", "bxLinkItemRemove", "bxLinkItemMenu", "bxCheckHeld", "bxOpenMemberDrive", "bxShareWithPeople", "bxOpenSharedFolder", "bxOpenSharedFile", "bxDownloadFolder", "bxToggleFavorite", "bxClipboardSet", "bxPaste", "bxRequestFiles", "bxNewFolderHere", "bxNewFileMenu", "bxCreateMenu", "bxNewNoteHere", "bxNewTextFile", "bxEditTextFile", "bxOpenInDocuments", "bxOpenComments", "bxUploadNewVersion", "bxCompress", "bxMoveToSpace", "bxExtract", "bxManageLink", "bxSelectionAction", "showMoreFileRows", "confirmDeleteFile", "confirmDeleteFolder", "downloadEncryptedRaw", "downloadFile", "handleDragEnter", "handleDragLeave", "handleDragOver", "handleDragStart", "handleDrop", "handleFolderDragStart", "handleItemClick", "inboxPage.acceptBatch", "inboxPage.acceptFile", "inboxPage.deleteBatch", "inboxPage.copyToClipboard", "inboxPage.deleteFile", "inboxPage.deleteQuestion", "inboxPage.switchTab", "loadRecentActivity", "moveFolderToFolder", "navigateToBreadcrumb", "navigateToRoot", "navigationManager.removeFavorite", "openFolder", "revokeLink", "shareFile", "showFileActionsTooltip", "showFolderActionsTooltip", "showMoveFileModal", "showMoveFolderModal", "showRenameFileInput", "showRenameFolderInput", "showVersionHistory", "viewFile"]);
    const BX_EVENTS = ['click', 'dblclick', 'contextmenu', 'dragstart', 'dragenter', 'dragleave', 'dragover', 'dragend', 'drop'];

    function bxOn(type, fn, args, options) {
        const action = Object.assign({ fn, args: args || [] }, options || {});
        return `data-bx-${type}="${bxEscapeHtml(JSON.stringify(action))}"`;
    }

    function bxRun(action, event, element) {
        if (action.prevent) event.preventDefault();
        if (action.stop) event.stopPropagation();
        if (!action.fn) return;
        if (!BX_ACTIONS.has(action.fn)) {
            console.error('Blocked a page action that is not on the approved list');
            return;
        }
        const path = action.fn.split('.');
        const method = path.pop();
        const owner = path.reduce((object, key) => object && object[key], window);
        if (!owner || typeof owner[method] !== 'function') return;
        const args = action.args.map(arg => (arg === '$event' ? event : arg === '$this' ? element : arg));
        return owner[method](...args);
    }

    // Each element gets its own listener, so events behave as they did with inline handlers
    const bound = new WeakMap();
    function bxBind(element) {
        BX_EVENTS.forEach(type => {
            const text = element.getAttribute(`data-bx-${type}`);
            if (text === null) return;
            const done = bound.get(element) || new Set();
            if (done.has(type)) return;
            done.add(type);
            bound.set(element, done);
            element.addEventListener(type, event => bxRun(JSON.parse(text), event, element));
        });
    }

    const BX_SELECTOR = BX_EVENTS.map(type => `[data-bx-${type}]`).join(',');
    function bxBindTree(node) {
        if (node.nodeType !== 1) return;
        if (node.matches(BX_SELECTOR)) bxBind(node);
        node.querySelectorAll(BX_SELECTOR).forEach(bxBind);
    }

    new MutationObserver(records => {
        records.forEach(record => record.addedNodes.forEach(bxBindTree));
    }).observe(document.documentElement, { childList: true, subtree: true });

    window.bxEscapeHtml = bxEscapeHtml;
    window.bxJsArg = bxJsArg;
    window.bxOn = bxOn;
})();
