// "Confirm it's you": the password and two-factor dialog of Settings (js/pages/settings.js), shared with the device
// approval page (device.php). Needs js/html-safe.js (bxEscapeHtml), js/keys.js (BoxedKeys.sessionSecret) and the
// .bx-tk / .bx-ci styles in dashboard-v2.css.
(function () {
    'use strict';

    /**
     * "Confirm it's you", in one dialog that looks like the API token one: any extra fields first (a passkey's name,
     * typing DELETE), then the login password, and a two-factor code box that only appears when the server asks for
     * one. run({ password, code, values, busy }) does the step: password is the session secret (BoxedKeys.sessionSecret),
     * never the typed text; values holds the extra fields as typed; busy(text) changes the button's waiting words.
     * It returns the server's answer: needs_code shows the code box, success false shows the message (and selects the
     * extra field named by answer.field, if any) and keeps the dialog open to try again, success true closes it. A throw closes it and rejects. Resolves to the answer, or null
     * if cancelled. askCode: words for the code box, shown from the start (the server already asked for a code).
     */
    function confirmItsYou({ title, intro = '', icon = 'fa-shield-halved', fields = [], askPassword = true, askCode = '', confirmLabel = 'Confirm', busyLabel = 'Checking…', danger = false, run }) {
        const esc = (s) => bxEscapeHtml(String(s ?? ''));
        return new Promise((resolve, reject) => {
            const overlay = document.createElement('div');
            overlay.className = 'bx-tk-overlay';
            // Above any dialog it was opened from (Space settings sits at 140); the lock screen (1000) stays on top
            overlay.style.zIndex = '160';
            const extra = fields.map((f, i) => `
                <label class="bx-tk-field"><span>${esc(f.label)}</span>
                    <input name="f${i}" type="${f.type === 'password' ? 'password' : 'text'}" autocomplete="${esc(f.autocomplete || 'off')}" placeholder="${esc(f.placeholder || '')}" maxlength="${Number(f.maxLength) || 200}"${f.value ? ` value="${esc(f.value)}"` : ''}${f.spellcheck === false ? ' spellcheck="false"' : ''}>
                    ${f.hint ? `<small>${esc(f.hint)}</small>` : ''}</label>`).join('');
            overlay.innerHTML = `
                <div class="bx-tk bx-ci${danger ? ' is-danger' : ''}" role="dialog" aria-modal="true" aria-labelledby="bx-ci-title">
                    <div class="bx-tk-head">
                        <div class="bx-ci-head">
                            <span class="bx-ci-icon" aria-hidden="true"><i class="fa-solid ${esc(icon)}"></i></span>
                            <div><h3 id="bx-ci-title">${esc(title)}</h3>${intro ? `<p class="bx-ci-intro">${esc(intro)}</p>` : ''}</div>
                        </div>
                        <button type="button" class="bx-tk-x" data-cancel aria-label="Close"><i class="fa-solid fa-xmark"></i></button>
                    </div>
                    <form class="bx-tk-body" novalidate>
                        ${extra}
                        ${askPassword ? `<label class="bx-tk-field"><span>Login password</span>
                            <input name="password" type="password" autocomplete="current-password" placeholder="The password you sign in with"></label>` : ''}
                        <label class="bx-tk-field" data-code${askCode ? '' : ' hidden'}><span>Two-factor code</span>
                            <input name="code" type="text" inputmode="text" autocomplete="one-time-code" placeholder="123456 or a recovery code" maxlength="64" spellcheck="false">
                            <small data-code-note>${esc(askCode)}</small></label>
                        <p class="bx-tk-error" data-error role="alert"></p>
                        <div class="bx-tk-foot">
                            <button type="button" class="bx-tk-btn bx-tk-ghost" data-cancel>Cancel</button>
                            <button type="submit" class="bx-tk-btn ${danger ? 'bx-tk-danger' : 'bx-tk-primary'}" data-go>${esc(confirmLabel)}</button>
                        </div>
                    </form>
                </div>`;
            document.body.appendChild(overlay);
            const form = overlay.querySelector('form');
            const go = form.querySelector('[data-go]');
            const codeField = form.querySelector('[data-code]');
            const errorEl = form.querySelector('[data-error]');
            const inputs = fields.map((f, i) => form.querySelector(`[name="f${i}"]`));
            let working = false;
            const finish = (value, failed) => {
                overlay.remove();
                document.removeEventListener('keydown', onKey, true);
                if (form.password) form.password.value = '';
                failed ? reject(value) : resolve(value);
            };
            const onKey = (e) => { if (e.key === 'Escape' && !working) { e.stopPropagation(); finish(null); } };
            document.addEventListener('keydown', onKey, true);
            overlay.querySelectorAll('[data-cancel]').forEach((b) => b.addEventListener('click', () => { if (!working) finish(null); }));
            const say = (message, field) => {
                errorEl.textContent = message || '';
                if (field) { field.focus(); field.select(); }
            };
            const busy = (text) => { go.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> ${esc(text)}`; };
            form.addEventListener('submit', async (event) => {
                event.preventDefault();
                if (working) return;
                const values = {};
                for (let i = 0; i < fields.length; i++) {
                    const f = fields[i];
                    const value = inputs[i].value;
                    if (f.required !== false && !value.trim()) return say(f.missing || `Enter ${f.label.toLowerCase()}.`, inputs[i]);
                    const problem = f.check ? f.check(value) : null;
                    if (problem) return say(problem, inputs[i]);
                    values[f.name] = value;
                }
                if (askPassword && !form.password.value) return say('Enter your login password.', form.password);
                const codeShown = !codeField.hidden;
                if (codeShown && !form.code.value.trim()) return say('Enter the code.', form.code);
                say('');
                working = true;
                go.disabled = true;
                busy(busyLabel);
                try {
                    const password = askPassword ? await window.BoxedKeys.sessionSecret(form.password.value) : null;
                    const answer = await run({ password, code: codeShown ? form.code.value.trim() : '', values, busy });
                    if (answer && answer.success) { working = false; return finish(answer); }
                    if (answer && answer.needs_code) {
                        const first = codeField.hidden;
                        codeField.hidden = false;
                        form.querySelector('[data-code-note]').textContent = first ? (answer.message || 'Enter a code from your authenticator app, or a recovery code.') : '';
                        form.code.value = '';
                        say(first ? '' : (answer.message || "That code isn't right."), form.code);
                        return;
                    }
                    const message = (answer && answer.message) || 'That didn\'t work. Please try again.';
                    const named = answer && answer.field ? inputs[fields.findIndex((f) => f.name === answer.field)] : null;
                    const field = named || (askPassword && /password/i.test(message) && !/encryption/i.test(message) ? form.password : (codeShown && /code/i.test(message) ? form.code : null));
                    say(message, field);
                } catch (error) {
                    working = false;
                    finish(error, true);
                } finally {
                    working = false;
                    go.disabled = false;
                    go.textContent = confirmLabel;
                }
            });
            (inputs[0] || form.password || (askCode ? form.code : go)).focus();
        });
    }

    window.BoxedConfirm = { confirmItsYou };
})();
