(function () {
  'use strict';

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
  let currentResult = null;
  let masked = false;
  let activeTabId = null;

  const els = {
    pageStatus: document.getElementById('pageStatus'),
    autofillPageBtn: document.getElementById('autofillPageBtn'),
    tierPill: document.getElementById('tierPill'),
    toggleRevealBtn: document.getElementById('toggleRevealBtn'),
    regenBtn: document.getElementById('regenBtn'),
    copyBtn: document.getElementById('copyBtn'),
    passwordTokens: document.getElementById('passwordTokens'),
    tokenInspector: document.getElementById('tokenInspector'),
    profilesBar: document.getElementById('profilesBar'),
    classicalBits: document.getElementById('classicalBits'),
    bitsPerChar: document.getElementById('bitsPerChar'),
    quantumBits: document.getElementById('quantumBits'),
    utf8Bytes: document.getElementById('utf8Bytes'),
    bcryptSub: document.getElementById('bcryptSub'),
    asciiCompare: document.getElementById('asciiCompare'),
    lengthSlider: document.getElementById('lengthSlider'),
    lengthVal: document.getElementById('lengthVal'),
    bcryptCapToggle: document.getElementById('bcryptCapToggle'),
    uniformToggle: document.getElementById('uniformToggle'),
    inlineBadgeToggle: document.getElementById('inlineBadgeToggle'),
    evenDigitsToggle: document.getElementById('evenDigitsToggle'),
    scriptsGrid: document.getElementById('scriptsGrid'),
    scriptCountMeta: document.getElementById('scriptCountMeta'),
    selectAllScripts: document.getElementById('selectAllScripts'),
    select2ByteScripts: document.getElementById('select2ByteScripts'),
    selectAsciiScripts: document.getElementById('selectAsciiScripts'),
  };

  function savePrefs() {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      chrome.storage.local.set({ babelkeyPrefs: prefs });
    }
  }

  function renderScriptsGrid() {
    els.scriptsGrid.innerHTML = '';
    const activeSet = new Set(prefs.scripts);
    for (const s of Engine.SCRIPTS) {
      const label = document.createElement('label');
      label.className = 'script-item';

      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = activeSet.has(s.id);
      cb.addEventListener('change', () => {
        const next = new Set(prefs.scripts);
        if (cb.checked) next.add(s.id);
        else if (next.size > 1) next.delete(s.id);
        else {
          cb.checked = true;
          return;
        }
        prefs.scripts = Array.from(next);
        prefs.profile = 'custom';
        savePrefs();
        syncControlsUI();
        regenerate();
      });

      const nativeSpan = document.createElement('span');
      nativeSpan.className = 'script-native';
      nativeSpan.style.color = s.color;
      nativeSpan.textContent = s.native;

      const meta = document.createElement('span');
      meta.className = 'script-meta';
      meta.innerHTML = `<span class="script-name">${s.name}</span><span class="script-count">${s.chars.length.toLocaleString()} ch • ${s.utf8Bytes}B</span>`;

      label.appendChild(cb);
      label.appendChild(nativeSpan);
      label.appendChild(meta);
      els.scriptsGrid.appendChild(label);
    }
    els.scriptCountMeta.textContent = `${prefs.scripts.length} active`;
  }

  function syncControlsUI() {
    els.lengthSlider.value = String(prefs.length);
    els.lengthVal.textContent = String(prefs.length);
    els.bcryptCapToggle.checked = Boolean(prefs.respectBcryptLimit);
    els.uniformToggle.checked = Boolean(prefs.uniformOnly);
    els.inlineBadgeToggle.checked = Boolean(prefs.inlineBadgeEnabled);
    els.evenDigitsToggle.checked = Boolean(prefs.onlyEvenDigits);

    els.profilesBar.querySelectorAll('[data-profile]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-profile') === prefs.profile);
    });
    renderScriptsGrid();
  }

  function renderPasswordResult() {
    if (!currentResult) return;
    const a = currentResult.analysis;

    els.tierPill.textContent = a.securityTier.label;
    els.tierPill.className =
      'tier-pill ' +
      (a.securityTier.id === 'post_quantum'
        ? 'strong'
        : a.securityTier.id === 'moderate'
        ? 'warn'
        : '');

    els.passwordTokens.innerHTML = '';
    for (const tok of a.tokens) {
      const span = document.createElement('span');
      span.className = 'tok';
      span.style.color = masked ? '#64748b' : tok.color;
      span.textContent = masked ? '•' : tok.char;
      span.addEventListener('mouseenter', () => {
        els.tokenInspector.textContent = masked
          ? 'Hidden — click Show to inspect individual scripts.'
          : `${tok.scriptName}  •  ${tok.codePoint}  •  ${tok.utf8Bytes} byte${tok.utf8Bytes > 1 ? 's' : ''} UTF-8`;
      });
      els.passwordTokens.appendChild(span);
    }

    els.classicalBits.textContent = `${a.classicalBits} bits`;
    els.bitsPerChar.textContent = `${a.bitsPerChar} b/ch (${a.poolSize.toLocaleString()})`;

    els.quantumBits.textContent = `${a.quantumGroverBits} bits`;
    els.quantumBits.className = 'metric-value ' + (a.quantumGroverBits >= 128 ? 'ok' : 'warn');

    els.utf8Bytes.textContent = `${a.utf8Bytes} B`;
    els.utf8Bytes.className = 'metric-value ' + (a.exceedsBcryptLimit ? 'warn' : 'ok');
    els.bcryptSub.textContent = a.exceedsBcryptLimit
      ? `Over 72B (${a.charsWithinBcrypt}/${a.length} hashed)`
      : 'Fits 72B bcrypt';

    if (a.entropyMultiplierVsAscii > 1.05) {
      els.asciiCompare.textContent = `vs. ASCII at ${a.length} chars: ${a.asciiAtSameLengthBits} bits → ${a.classicalBits} bits (${a.entropyMultiplierVsAscii}× denser • equals ${a.equivalentAsciiLength}-char ASCII).`;
    } else {
      els.asciiCompare.textContent = `Pure ASCII mode: 1 byte/char, universally accepted across all websites (${a.quantumGroverBits}-bit Grover security).`;
    }
  }

  function regenerate() {
    currentResult = Engine.generatePassword({
      profile: prefs.profile === 'custom' ? undefined : prefs.profile,
      scripts: prefs.scripts,
      length: prefs.length,
      maxBytes: prefs.respectBcryptLimit ? Engine.BCRYPT_BYTE_LIMIT : null,
      uniformOnly: prefs.uniformOnly,
      onlyEvenDigits: prefs.onlyEvenDigits,
    });
    renderPasswordResult();
  }

  function queryActiveTab() {
    if (typeof chrome === 'undefined' || !chrome.tabs) {
      els.pageStatus.textContent = 'Extension preview mode';
      return;
    }
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tab = tabs && tabs[0];
      if (!tab || !tab.id) {
        els.pageStatus.textContent = 'No active tab';
        return;
      }
      activeTabId = tab.id;
      chrome.tabs.sendMessage(tab.id, { type: 'BABELKEY_GET_PAGE_INFO' }, (res) => {
        if (chrome.runtime.lastError || !res) {
          els.pageStatus.textContent = 'Open any http(s) signup page to autofill';
          els.autofillPageBtn.disabled = true;
          return;
        }
        if (res.passwordFieldCount > 0) {
          const maxInfo =
            res.constraints && res.constraints.maxLength
              ? ` (max ${res.constraints.maxLength} chars)`
              : '';
          els.pageStatus.textContent = `${res.passwordFieldCount} password field${res.passwordFieldCount > 1 ? 's' : ''} detected${maxInfo}`;
          els.autofillPageBtn.disabled = false;
        } else {
          els.pageStatus.textContent = 'No password field visible (right-click any input)';
          els.autofillPageBtn.disabled = true;
        }
      });
    });
  }

  // Event wiring
  els.profilesBar.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-profile]');
    if (!btn) return;
    const id = btn.getAttribute('data-profile');
    const profile = Engine.PROFILES[id];
    if (!profile) return;
    prefs.profile = id;
    prefs.length = profile.defaultLength;
    prefs.scripts = profile.scripts.slice();
    if (id === 'bcrypt_safe_polyglot') prefs.respectBcryptLimit = true;
    savePrefs();
    syncControlsUI();
    regenerate();
  });

  els.lengthSlider.addEventListener('input', () => {
    prefs.length = parseInt(els.lengthSlider.value, 10);
    els.lengthVal.textContent = String(prefs.length);
    savePrefs();
    regenerate();
  });

  els.bcryptCapToggle.addEventListener('change', () => {
    prefs.respectBcryptLimit = els.bcryptCapToggle.checked;
    savePrefs();
    regenerate();
  });

  els.uniformToggle.addEventListener('change', () => {
    prefs.uniformOnly = els.uniformToggle.checked;
    savePrefs();
    regenerate();
  });

  els.inlineBadgeToggle.addEventListener('change', () => {
    prefs.inlineBadgeEnabled = els.inlineBadgeToggle.checked;
    savePrefs();
  });

  els.evenDigitsToggle.addEventListener('change', () => {
    prefs.onlyEvenDigits = els.evenDigitsToggle.checked;
    savePrefs();
    regenerate();
  });

  els.regenBtn.addEventListener('click', regenerate);

  els.toggleRevealBtn.addEventListener('click', () => {
    masked = !masked;
    els.toggleRevealBtn.textContent = masked ? 'Show' : 'Hide';
    renderPasswordResult();
  });

  els.copyBtn.addEventListener('click', () => {
    if (!currentResult) return;
    navigator.clipboard.writeText(currentResult.password).then(() => {
      els.copyBtn.textContent = 'Copied!';
      setTimeout(() => {
        els.copyBtn.textContent = 'Copy';
      }, 1200);
    });
  });

  els.autofillPageBtn.addEventListener('click', () => {
    if (!activeTabId || !currentResult) return;
    chrome.tabs.sendMessage(
      activeTabId,
      { type: 'BABELKEY_FILL_FROM_POPUP', password: currentResult.password },
      (res) => {
        if (chrome.runtime.lastError || !res || !res.ok) {
          els.pageStatus.textContent = (res && res.reason) || 'Could not autofill this page.';
          return;
        }
        els.autofillPageBtn.textContent = `Filled ${res.filledCount}!`;
        setTimeout(() => {
          els.autofillPageBtn.textContent = 'Autofill Page';
        }, 1400);
      }
    );
  });

  els.selectAllScripts.addEventListener('click', () => {
    prefs.scripts = Engine.SCRIPTS.map((s) => s.id);
    prefs.profile = 'polyglot_max';
    savePrefs();
    syncControlsUI();
    regenerate();
  });

  els.select2ByteScripts.addEventListener('click', () => {
    prefs.scripts = Engine.PROFILES.bcrypt_safe_polyglot.scripts.slice();
    prefs.profile = 'bcrypt_safe_polyglot';
    savePrefs();
    syncControlsUI();
    regenerate();
  });

  els.selectAsciiScripts.addEventListener('click', () => {
    prefs.scripts = Engine.PROFILES.quantum_ascii.scripts.slice();
    prefs.profile = 'quantum_ascii';
    prefs.length = 40;
    savePrefs();
    syncControlsUI();
    regenerate();
  });

  // Boot
  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
    chrome.storage.local.get(['babelkeyPrefs'], (res) => {
      if (res && res.babelkeyPrefs) {
        prefs = { ...DEFAULT_PREFS, ...res.babelkeyPrefs };
      }
      syncControlsUI();
      regenerate();
      queryActiveTab();
    });
  } else {
    syncControlsUI();
    regenerate();
    queryActiveTab();
  }
})();
