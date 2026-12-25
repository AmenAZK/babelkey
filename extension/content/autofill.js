/**
 * BabelKey Content Script — Adaptive Password-Field Autofill
 *
 * Uses an isolated Shadow DOM overlay so host website CSS never interferes
 * with the floating generator popover, and BabelKey CSS never leaks onto pages.
 * Stateless by design: never stores or transmits any password.
 */
(function () {
  'use strict';

  if (window.__BABELKEY_CONTENT_LOADED__) return;
  window.__BABELKEY_CONTENT_LOADED__ = true;

  const Engine = window.BabelKey;
  if (!Engine) return;

  const DEFAULT_PREFS = {
    profile: 'polyglot_max',
    length: 20,
    scripts: Engine.PROFILES.polyglot_max.scripts.slice(),
    respectBcryptLimit: false,
    uniformOnly: false,
    onlyEvenDigits: false,
    inlineBadgeEnabled: true,
  };

  let prefs = { ...DEFAULT_PREFS };
  let activeInput = null;
  let lastFocusedEditable = null;
  let currentResult = null;
  let popoverOpen = false;
  let hostEl = null;
  let shadow = null;
  let triggerBtn = null;
  let popoverEl = null;

  // Load saved preferences (settings only, never passwords)
  function loadPrefs() {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get(['babelkeyPrefs'], (res) => {
        if (chrome.runtime && chrome.runtime.lastError) return;
        if (res && res.babelkeyPrefs) {
          prefs = { ...DEFAULT_PREFS, ...res.babelkeyPrefs };
        }
      });
    }
  }

  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === 'local' && changes.babelkeyPrefs && changes.babelkeyPrefs.newValue) {
        prefs = { ...DEFAULT_PREFS, ...changes.babelkeyPrefs.newValue };
      }
    });
  }

  loadPrefs();

  /**
   * React / Vue / Angular compatible value setter so modern SPA signup forms
   * immediately validate and register autofilled passwords.
   */
  function setNativeInputValue(input, value) {
    const proto = Object.getPrototypeOf(input);
    const descriptor =
      Object.getOwnPropertyDescriptor(proto, 'value') ||
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');

    if (descriptor && typeof descriptor.set === 'function') {
      descriptor.set.call(input, value);
    } else {
      input.value = value;
    }

    input.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
    input.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
  }

  function isVisibleInput(el) {
    if (!el || !el.isConnected) return false;
    if (el.disabled || el.readOnly) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width >= 40 && rect.height >= 16;
  }

  function isPasswordInput(el) {
    if (!el || el.tagName !== 'INPUT') return false;
    const type = (el.getAttribute('type') || el.type || '').toLowerCase();
    if (type === 'password') return true;
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    return ac === 'new-password';
  }

  function findAllPasswordInputs() {
    return Array.from(document.querySelectorAll('input')).filter(
      (el) => isPasswordInput(el) && isVisibleInput(el)
    );
  }

  /**
   * Detect whether an input looks like a signup/new-password field (vs pure login),
   * and find any sibling "Confirm Password" input in the same form/container.
   */
  function findRelatedPasswordFields(primaryInput) {
    const form = primaryInput.form || primaryInput.closest('form') || document.body;
    const allInScope = Array.from(form.querySelectorAll('input')).filter(
      (el) => isPasswordInput(el) && isVisibleInput(el)
    );

    if (allInScope.length <= 1) return [primaryInput];

    const targets = [primaryInput];
    const primaryIndex = allInScope.indexOf(primaryInput);

    for (let i = 0; i < allInScope.length; i++) {
      const candidate = allInScope[i];
      if (candidate === primaryInput) continue;
      const hint = [
        candidate.name,
        candidate.id,
        candidate.placeholder,
        candidate.getAttribute('aria-label'),
        candidate.getAttribute('autocomplete'),
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();

      // Skip "current password" fields when changing password
      if (/current|old/.test(hint)) continue;

      if (
        /confirm|repeat|retype|verify|again|match|new-password|password2|pw2/.test(hint) ||
        (allInScope.length === 2 && i === primaryIndex + 1)
      ) {
        targets.push(candidate);
      }
    }

    return targets;
  }

  function readInputConstraints(input) {
    if (!input) return {};
    const maxLenAttr = input.getAttribute('maxlength');
    const minLenAttr = input.getAttribute('minlength');
    const pattern = input.getAttribute('pattern') || null;
    const maxLength = maxLenAttr !== null ? parseInt(maxLenAttr, 10) : null;
    const minLength = minLenAttr !== null ? parseInt(minLenAttr, 10) : null;

    return {
      maxLength: Number.isFinite(maxLength) && maxLength > 0 ? maxLength : null,
      minLength: Number.isFinite(minLength) && minLength > 0 ? minLength : null,
      pattern,
    };
  }

  function ensureShadowUI() {
    if (hostEl && hostEl.isConnected) return;

    hostEl = document.createElement('div');
    hostEl.id = 'babelkey-overlay-host';
    hostEl.style.cssText =
      'position:fixed;top:0;left:0;width:0;height:0;z-index:2147483647;pointer-events:none;';
    shadow = hostEl.attachShadow({ mode: 'open' });

    const style = document.createElement('style');
    style.textContent = `
      * { box-sizing: border-box; font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
      .bk-trigger {
        position: fixed;
        pointer-events: auto;
        display: none;
        align-items: center;
        gap: 5px;
        height: 24px;
        padding: 0 8px;
        border-radius: 999px;
        border: 1px solid rgba(56, 189, 248, 0.55);
        background: linear-gradient(135deg, rgba(15, 23, 42, 0.96), rgba(30, 27, 75, 0.96));
        color: #e0f2fe;
        font-size: 11px;
        font-weight: 600;
        letter-spacing: 0.02em;
        cursor: pointer;
        box-shadow: 0 4px 14px rgba(2, 6, 23, 0.45), 0 0 0 1px rgba(56, 189, 248, 0.15);
        transition: transform 0.12s ease, border-color 0.15s ease, box-shadow 0.15s ease;
        user-select: none;
      }
      .bk-trigger:hover {
        transform: translateY(-1px);
        border-color: #38bdf8;
        box-shadow: 0 6px 18px rgba(56, 189, 248, 0.25);
      }
      .bk-dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: linear-gradient(135deg, #38bdf8, #c084fc);
        box-shadow: 0 0 8px rgba(56, 189, 248, 0.8);
      }
      .bk-popover {
        position: fixed;
        pointer-events: auto;
        display: none;
        width: 348px;
        max-width: calc(100vw - 16px);
        border-radius: 14px;
        border: 1px solid rgba(148, 163, 184, 0.25);
        background: rgba(10, 15, 30, 0.97);
        backdrop-filter: blur(14px);
        color: #f1f5f9;
        padding: 12px;
        box-shadow: 0 20px 50px rgba(2, 6, 23, 0.72), 0 0 0 1px rgba(56, 189, 248, 0.16);
      }
      .bk-head {
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin-bottom: 8px;
      }
      .bk-brand {
        display: flex;
        align-items: center;
        gap: 6px;
        font-size: 12px;
        font-weight: 700;
        color: #f8fafc;
      }
      .bk-tag {
        font-size: 10px;
        font-weight: 600;
        padding: 2px 6px;
        border-radius: 999px;
        background: rgba(56, 189, 248, 0.16);
        color: #7dd3fc;
      }
      .bk-close {
        background: transparent;
        border: none;
        color: #94a3b8;
        font-size: 16px;
        line-height: 1;
        cursor: pointer;
        padding: 2px 6px;
        border-radius: 6px;
      }
      .bk-close:hover { background: rgba(148, 163, 184, 0.15); color: #f8fafc; }
      .bk-profiles {
        display: grid;
        grid-template-columns: repeat(4, 1fr);
        gap: 4px;
        margin-bottom: 8px;
      }
      .bk-profile-btn {
        border: 1px solid rgba(148, 163, 184, 0.22);
        background: rgba(30, 41, 59, 0.65);
        color: #cbd5e1;
        font-size: 10.5px;
        font-weight: 600;
        padding: 5px 4px;
        border-radius: 8px;
        cursor: pointer;
        transition: all 0.12s ease;
      }
      .bk-profile-btn:hover { border-color: rgba(56, 189, 248, 0.5); color: #f8fafc; }
      .bk-profile-btn.active {
        background: linear-gradient(135deg, rgba(14, 165, 233, 0.25), rgba(168, 85, 247, 0.25));
        border-color: #38bdf8;
        color: #f0f9ff;
      }
      .bk-preview {
        background: rgba(2, 6, 23, 0.85);
        border: 1px solid rgba(148, 163, 184, 0.2);
        border-radius: 10px;
        padding: 9px 10px;
        margin-bottom: 8px;
        display: flex;
        flex-wrap: wrap;
        gap: 2px;
        min-height: 44px;
        align-items: center;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 14px;
        line-height: 1.4;
      }
      .bk-tok {
        display: inline-block;
        padding: 1px 3px;
        border-radius: 4px;
        background: rgba(255, 255, 255, 0.05);
        unicode-bidi: isolate;
        direction: ltr;
      }
      .bk-metrics {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 5px;
        margin-bottom: 8px;
      }
      .bk-metric {
        background: rgba(30, 41, 59, 0.5);
        border: 1px solid rgba(148, 163, 184, 0.14);
        border-radius: 8px;
        padding: 5px 7px;
      }
      .bk-metric-label { font-size: 9px; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; }
      .bk-metric-val { font-size: 12px; font-weight: 700; color: #f8fafc; margin-top: 2px; }
      .bk-metric-val.ok { color: #34d399; }
      .bk-metric-val.warn { color: #fbbf24; }
      .bk-note {
        font-size: 11px;
        color: #7dd3fc;
        background: rgba(14, 165, 233, 0.12);
        border: 1px solid rgba(56, 189, 248, 0.24);
        border-radius: 8px;
        padding: 5px 8px;
        margin-bottom: 8px;
        display: none;
      }
      .bk-controls {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        margin-bottom: 9px;
        font-size: 11px;
        color: #cbd5e1;
      }
      .bk-controls input[type="range"] { flex: 1; accent-color: #38bdf8; cursor: pointer; }
      .bk-actions {
        display: flex;
        gap: 6px;
      }
      .bk-btn {
        border: 1px solid rgba(148, 163, 184, 0.25);
        background: rgba(30, 41, 59, 0.85);
        color: #f1f5f9;
        font-size: 12px;
        font-weight: 600;
        padding: 7px 10px;
        border-radius: 9px;
        cursor: pointer;
        transition: all 0.12s ease;
      }
      .bk-btn:hover { background: rgba(51, 65, 85, 0.95); }
      .bk-btn-primary {
        flex: 1;
        border-color: rgba(56, 189, 248, 0.65);
        background: linear-gradient(135deg, #0284c7, #7c3aed);
        color: #ffffff;
      }
      .bk-btn-primary:hover { filter: brightness(1.1); }
      .bk-footer {
        margin-top: 7px;
        font-size: 10px;
        color: #64748b;
        display: flex;
        justify-content: space-between;
      }
    `;

    triggerBtn = document.createElement('button');
    triggerBtn.type = 'button';
    triggerBtn.className = 'bk-trigger';
    triggerBtn.innerHTML = '<span class="bk-dot"></span><span>BabelKey</span>';
    triggerBtn.title = 'Generate polyglot quantum-safe password';

    popoverEl = document.createElement('div');
    popoverEl.className = 'bk-popover';
    popoverEl.innerHTML = `
      <div class="bk-head">
        <div class="bk-brand">
          <span class="bk-dot"></span>
          <span>BabelKey Autofill</span>
          <span class="bk-tag" data-role="tier">Post-Quantum</span>
        </div>
        <button type="button" class="bk-close" data-action="close" aria-label="Close">×</button>
      </div>
      <div class="bk-profiles">
        <button type="button" class="bk-profile-btn" data-profile="auto_max" title="Auto-maximize entropy for this exact field">Auto Max</button>
        <button type="button" class="bk-profile-btn" data-profile="polyglot_max">World Max</button>
        <button type="button" class="bk-profile-btn" data-profile="bcrypt_safe_polyglot">2-Byte</button>
        <button type="button" class="bk-profile-btn" data-profile="quantum_ascii">ASCII</button>
      </div>
      <div class="bk-note" data-role="note"></div>
      <div class="bk-preview" data-role="preview"></div>
      <div class="bk-metrics">
        <div class="bk-metric">
          <div class="bk-metric-label">Classical</div>
          <div class="bk-metric-val" data-role="classical">—</div>
        </div>
        <div class="bk-metric">
          <div class="bk-metric-label">Grover (Q)</div>
          <div class="bk-metric-val ok" data-role="quantum">—</div>
        </div>
        <div class="bk-metric">
          <div class="bk-metric-label">UTF-8 / 72B</div>
          <div class="bk-metric-val" data-role="bytes">—</div>
        </div>
      </div>
      <div class="bk-controls">
        <span>Length: <strong data-role="len-label">20</strong></span>
        <input type="range" min="8" max="64" value="20" data-role="len-slider">
      </div>
      <div class="bk-actions">
        <button type="button" class="bk-btn" data-action="regen" title="Regenerate">↻</button>
        <button type="button" class="bk-btn" data-action="copy">Copy</button>
        <button type="button" class="bk-btn bk-btn-primary" data-action="fill">Autofill Password</button>
      </div>
      <div class="bk-footer">
        <span data-role="pool-info">17 scripts</span>
        <span>Stateless • Zero storage</span>
      </div>
    `;

    shadow.appendChild(style);
    shadow.appendChild(triggerBtn);
    shadow.appendChild(popoverEl);
    (document.documentElement || document.body).appendChild(hostEl);

    triggerBtn.addEventListener('mousedown', (e) => {
      e.preventDefault();
      e.stopPropagation();
    });
    triggerBtn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (popoverOpen) {
        closePopover();
      } else {
        openPopoverFor(activeInput);
      }
    });

    popoverEl.addEventListener('mousedown', (e) => {
      e.stopPropagation();
    });

    popoverEl.addEventListener('click', (e) => {
      const profileBtn = e.target.closest('[data-profile]');
      if (profileBtn) {
        const chosen = profileBtn.getAttribute('data-profile');
        if (chosen === 'auto_max') {
          regenerateInPopover(true);
          return;
        }
        const profileObj = Engine.PROFILES[chosen];
        if (profileObj) {
          prefs.profile = chosen;
          prefs.length = profileObj.defaultLength;
          prefs.scripts = profileObj.scripts.slice();
          regenerateInPopover(false);
        }
        return;
      }

      const actionBtn = e.target.closest('[data-action]');
      if (!actionBtn) return;
      const action = actionBtn.getAttribute('data-action');
      if (action === 'close') {
        closePopover();
      } else if (action === 'regen') {
        regenerateInPopover(false);
      } else if (action === 'copy' && currentResult) {
        copyText(currentResult.password, actionBtn);
      } else if (action === 'fill' && currentResult && activeInput) {
        fillTargetAndConfirm(activeInput, currentResult.password);
        closePopover();
      }
    });

    const slider = popoverEl.querySelector('[data-role="len-slider"]');
    slider.addEventListener('input', () => {
      prefs.length = parseInt(slider.value, 10);
      regenerateInPopover(false);
    });
  }

  function copyText(text, btn) {
    const done = () => {
      if (!btn) return;
      const orig = btn.textContent;
      btn.textContent = 'Copied!';
      setTimeout(() => {
        btn.textContent = orig;
      }, 1200);
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, cb) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.cssText = 'position:fixed;top:-9999px;left:-9999px;opacity:0;';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
    } catch (_e) {}
    ta.remove();
    if (cb) cb();
  }

  function fillTargetAndConfirm(input, password) {
    const targets = findRelatedPasswordFields(input);
    for (const field of targets) {
      setNativeInputValue(field, password);
    }
    input.focus();
  }

  function positionTrigger(input) {
    if (!triggerBtn || !input || !isVisibleInput(input)) {
      if (triggerBtn) triggerBtn.style.display = 'none';
      return;
    }
    const rect = input.getBoundingClientRect();
    const btnWidth = 84;
    const btnHeight = 24;
    const top = Math.max(4, Math.min(window.innerHeight - btnHeight - 4, rect.top + (rect.height - btnHeight) / 2));
    // Place just inside the right edge, leaving a little room for built-in show-password eye icons
    const left = Math.max(4, Math.min(window.innerWidth - btnWidth - 4, rect.right - btnWidth - 32));
    triggerBtn.style.top = `${Math.round(top)}px`;
    triggerBtn.style.left = `${Math.round(left)}px`;
    triggerBtn.style.display = 'inline-flex';
  }

  function positionPopover(input) {
    if (!popoverEl || !input) return;
    const rect = input.getBoundingClientRect();
    const popWidth = 348;
    const popHeight = 315;
    let top = rect.bottom + 8;
    if (top + popHeight > window.innerHeight - 8) {
      top = Math.max(8, rect.top - popHeight - 8);
    }
    let left = rect.left;
    if (left + popWidth > window.innerWidth - 8) {
      left = Math.max(8, window.innerWidth - popWidth - 8);
    }
    popoverEl.style.top = `${Math.round(top)}px`;
    popoverEl.style.left = `${Math.round(left)}px`;
  }

  function renderPopover() {
    if (!popoverEl || !currentResult) return;
    const a = currentResult.analysis;

    popoverEl.querySelectorAll('[data-profile]').forEach((btn) => {
      const id = btn.getAttribute('data-profile');
      const isAuto = Boolean(currentResult.optimizerChoice && currentResult.optimizerChoice !== 'preferred_profile');
      btn.classList.toggle('active', id === 'auto_max' ? isAuto : !isAuto && id === currentResult.profileId);
    });

    const preview = popoverEl.querySelector('[data-role="preview"]');
    preview.innerHTML = '';
    for (const tok of a.tokens) {
      const span = document.createElement('span');
      span.className = 'bk-tok';
      span.style.color = tok.color;
      span.textContent = tok.char;
      span.title = `${tok.scriptName} (${tok.codePoint}) • ${tok.utf8Bytes}B UTF-8`;
      preview.appendChild(span);
    }

    popoverEl.querySelector('[data-role="tier"]').textContent = a.securityTier.label;
    popoverEl.querySelector('[data-role="classical"]').textContent = `${a.classicalBits} b`;

    const qEl = popoverEl.querySelector('[data-role="quantum"]');
    qEl.textContent = `${a.quantumGroverBits} b`;
    qEl.className = 'bk-metric-val ' + (a.quantumGroverBits >= 128 ? 'ok' : 'warn');

    const bEl = popoverEl.querySelector('[data-role="bytes"]');
    bEl.textContent = `${a.utf8Bytes}B${a.exceedsBcryptLimit ? ' ⚠' : ''}`;
    bEl.className = 'bk-metric-val ' + (a.exceedsBcryptLimit ? 'warn' : 'ok');

    const slider = popoverEl.querySelector('[data-role="len-slider"]');
    slider.value = String(a.length);
    popoverEl.querySelector('[data-role="len-label"]').textContent = String(a.length);

    const noteEl = popoverEl.querySelector('[data-role="note"]');
    const notes = [];
    if (currentResult.adaptationNotes && currentResult.adaptationNotes.length) {
      notes.push(...currentResult.adaptationNotes);
    }
    if (a.exceedsBcryptLimit) {
      notes.push(`Exceeds bcrypt 72B limit (${a.charsWithinBcrypt} chars hashed). Try "2-Byte Safe" or shorter length.`);
    }
    if (notes.length > 0) {
      noteEl.textContent = notes.join(' ');
      noteEl.style.display = 'block';
    } else {
      noteEl.style.display = 'none';
    }

    const related = activeInput ? findRelatedPasswordFields(activeInput) : [];
    const fillBtn = popoverEl.querySelector('[data-action="fill"]');
    fillBtn.textContent = related.length > 1 ? `Autofill (${related.length} fields)` : 'Autofill Password';

    popoverEl.querySelector('[data-role="pool-info"]').textContent =
      `Pool: ${a.poolSize.toLocaleString()} chars (${a.bitsPerChar} b/ch)`;
  }

  function regenerateInPopover(adaptToField) {
    const constraints = activeInput ? readInputConstraints(activeInput) : {};
    if (adaptToField) {
      currentResult = Engine.generateAdaptive(constraints, {
        profile: prefs.profile,
        length: prefs.length,
        scripts: prefs.profile === 'custom' ? prefs.scripts : undefined,
        respectBcryptLimit: prefs.respectBcryptLimit,
        uniformOnly: prefs.uniformOnly,
        onlyEvenDigits: prefs.onlyEvenDigits,
        maximize: true,
      });
    } else {
      const effectiveLength =
        constraints.maxLength && prefs.length > constraints.maxLength
          ? constraints.maxLength
          : prefs.length;
      currentResult = Engine.generatePassword({
        profile: prefs.profile,
        scripts: prefs.profile === 'custom' ? prefs.scripts : undefined,
        length: effectiveLength,
        maxBytes: prefs.respectBcryptLimit ? Engine.BCRYPT_BYTE_LIMIT : null,
        uniformOnly: prefs.uniformOnly,
        onlyEvenDigits: prefs.onlyEvenDigits,
      });
      currentResult.optimizerChoice = 'preferred_profile';
      currentResult.adaptationNotes = [];
    }
    renderPopover();
  }

  function openPopoverFor(input) {
    if (!input) return;
    activeInput = input;
    ensureShadowUI();
    regenerateInPopover(true);
    positionPopover(input);
    popoverEl.style.display = 'block';
    popoverOpen = true;
  }

  function closePopover() {
    if (popoverEl) popoverEl.style.display = 'none';
    popoverOpen = false;
  }

  function handleFocusIn(e) {
    const target = e.target;
    if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA')) {
      lastFocusedEditable = target;
    }
    if (!prefs.inlineBadgeEnabled) return;
    if (isPasswordInput(target) && isVisibleInput(target)) {
      activeInput = target;
      ensureShadowUI();
      positionTrigger(target);
    }
  }

  function handleGlobalPointerDown(e) {
    if (hostEl && (e.target === hostEl || hostEl.contains(e.target))) return;
    if (activeInput && e.target === activeInput) return;
    closePopover();
    if (triggerBtn && (!e.target || !isPasswordInput(e.target))) {
      triggerBtn.style.display = 'none';
    }
  }

  function handleScrollOrResize() {
    if (activeInput && isVisibleInput(activeInput)) {
      if (triggerBtn && triggerBtn.style.display !== 'none') positionTrigger(activeInput);
      if (popoverOpen) positionPopover(activeInput);
    } else {
      closePopover();
      if (triggerBtn) triggerBtn.style.display = 'none';
    }
  }

  document.addEventListener('focusin', handleFocusIn, true);
  document.addEventListener('mousedown', handleGlobalPointerDown, true);
  window.addEventListener('scroll', handleScrollOrResize, true);
  window.addEventListener('resize', handleScrollOrResize, true);

  // Listen to messages from extension popup and background service worker
  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
      if (!msg || !msg.type) return;

      if (msg.type === 'BABELKEY_GET_PAGE_INFO') {
        const fields = findAllPasswordInputs();
        const primary = activeInput && fields.includes(activeInput) ? activeInput : fields[0] || null;
        sendResponse({
          passwordFieldCount: fields.length,
          constraints: primary ? readInputConstraints(primary) : null,
        });
        return;
      }

      if (msg.type === 'BABELKEY_FILL_FROM_POPUP' && typeof msg.password === 'string') {
        const fields = findAllPasswordInputs();
        const target =
          (activeInput && isVisibleInput(activeInput) ? activeInput : null) ||
          fields[0] ||
          (lastFocusedEditable && isVisibleInput(lastFocusedEditable) ? lastFocusedEditable : null);

        if (!target) {
          sendResponse({ ok: false, reason: 'No visible password field found on this page.' });
          return;
        }
        const filled = isPasswordInput(target) ? findRelatedPasswordFields(target) : [target];
        for (const f of filled) {
          setNativeInputValue(f, msg.password);
        }
        target.focus();
        sendResponse({ ok: true, filledCount: filled.length });
        return;
      }

      if (msg.type === 'BABELKEY_CONTEXT_AUTOFILL') {
        const target =
          (document.activeElement &&
            (document.activeElement.tagName === 'INPUT' || document.activeElement.tagName === 'TEXTAREA')
            ? document.activeElement
            : null) ||
          lastFocusedEditable ||
          findAllPasswordInputs()[0];

        if (target) {
          openPopoverFor(target);
        }
        sendResponse({ ok: Boolean(target) });
      }
    });
  }
})();
