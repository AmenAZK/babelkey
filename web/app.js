(function () {
  'use strict';

  const Engine = window.BabelKey;
  if (!Engine) return;

  const state = {
    profile: 'polyglot_max',
    length: 20,
    scripts: Engine.PROFILES.polyglot_max.scripts.slice(),
    respectBcryptLimit: false,
    uniformOnly: false,
    onlyEvenDigits: false,
    masked: false,
    result: null,
  };

  const els = {
    profilesBar: document.getElementById('profilesBar'),
    tierBadge: document.getElementById('tierBadge'),
    revealBtn: document.getElementById('revealBtn'),
    regenBtn: document.getElementById('regenBtn'),
    copyBtn: document.getElementById('copyBtn'),
    tokenStage: document.getElementById('tokenStage'),
    inspectorBar: document.getElementById('inspectorBar'),
    lengthSlider: document.getElementById('lengthSlider'),
    lengthValue: document.getElementById('lengthValue'),
    bcryptCapToggle: document.getElementById('bcryptCapToggle'),
    uniformToggle: document.getElementById('uniformToggle'),
    evenDigitsToggle: document.getElementById('evenDigitsToggle'),
    classicalStat: document.getElementById('classicalStat'),
    poolMeta: document.getElementById('poolMeta'),
    quantumStat: document.getElementById('quantumStat'),
    barLenA: document.getElementById('barLenA'),
    barLenB: document.getElementById('barLenB'),
    barBabelVal: document.getElementById('barBabelVal'),
    barBabelFill: document.getElementById('barBabelFill'),
    barAsciiVal: document.getElementById('barAsciiVal'),
    barAsciiFill: document.getElementById('barAsciiFill'),
    asciiEquivNote: document.getElementById('asciiEquivNote'),
    bytesStat: document.getElementById('bytesStat'),
    bcryptQuantumStat: document.getElementById('bcryptQuantumStat'),
    bcryptCharsMeta: document.getElementById('bcryptCharsMeta'),
    byteFraction: document.getElementById('byteFraction'),
    byteSegments: document.getElementById('byteSegments'),
    bcryptAdvice: document.getElementById('bcryptAdvice'),
    atlasGrid: document.getElementById('atlasGrid'),
    activeScriptCount: document.getElementById('activeScriptCount'),
    btnAllScripts: document.getElementById('btnAllScripts'),
    btn2ByteOnly: document.getElementById('btn2ByteOnly'),
    btnAsciiOnly: document.getElementById('btnAsciiOnly'),
  };

  function renderAtlas() {
    const activeSet = new Set(state.scripts);
    els.atlasGrid.innerHTML = '';

    for (const s of Engine.SCRIPTS) {
      const label = document.createElement('label');
      label.className = 'atlas-chip' + (activeSet.has(s.id) ? ' active' : '');

      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = activeSet.has(s.id);
      cb.addEventListener('change', () => {
        const next = new Set(state.scripts);
        if (cb.checked) next.add(s.id);
        else if (next.size > 1) next.delete(s.id);
        else {
          cb.checked = true;
          return;
        }
        state.scripts = Array.from(next);
        state.profile = 'custom';
        syncUI();
        regenerate();
      });

      const glyph = document.createElement('span');
      glyph.className = 'atlas-glyph';
      glyph.style.color = s.color;
      glyph.textContent = s.native;

      const info = document.createElement('span');
      info.className = 'atlas-info';
      info.innerHTML = `<span class="atlas-name">${s.name}</span><span class="atlas-meta">${s.chars.length.toLocaleString()} chars • ${s.utf8Bytes}B UTF-8 • ${s.region}</span>`;

      label.appendChild(cb);
      label.appendChild(glyph);
      label.appendChild(info);
      els.atlasGrid.appendChild(label);
    }

    els.activeScriptCount.textContent = String(state.scripts.length);
  }

  function syncUI() {
    els.lengthSlider.value = String(state.length);
    els.lengthValue.textContent = String(state.length);
    els.bcryptCapToggle.checked = state.respectBcryptLimit;
    els.uniformToggle.checked = state.uniformOnly;
    els.evenDigitsToggle.checked = state.onlyEvenDigits;

    els.profilesBar.querySelectorAll('[data-profile]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-profile') === state.profile);
    });
    renderAtlas();
  }

  function renderResult() {
    if (!state.result) return;
    const a = state.result.analysis;

    els.tierBadge.textContent = `${a.securityTier.label} (${a.quantumGroverBits}b Quantum)`;
    els.tierBadge.className = 'tier-badge' + (a.quantumGroverBits < 128 ? ' warn' : '');

    els.tokenStage.innerHTML = '';
    let byteCursor = 0;
    for (const tok of a.tokens) {
      byteCursor += tok.utf8Bytes;
      const isTruncatedByBcrypt = byteCursor > Engine.BCRYPT_BYTE_LIMIT;

      const pill = document.createElement('span');
      pill.className = 'token-pill' + (isTruncatedByBcrypt ? ' truncated' : '');
      pill.style.color = state.masked ? '#64748b' : tok.color;
      pill.textContent = state.masked ? '•' : tok.char;

      const inspect = () => {
        if (state.masked) {
          els.inspectorBar.textContent = 'Password hidden — click Show to inspect characters.';
          return;
        }
        const truncNote = isTruncatedByBcrypt ? '  •  ⚠ Beyond bcrypt 72-byte ceiling' : '';
        els.inspectorBar.innerHTML = `<strong style="color:${tok.color}">${tok.char}</strong> — <strong>${tok.scriptName}</strong> (${tok.codePoint}) • ${tok.utf8Bytes} byte${tok.utf8Bytes > 1 ? 's' : ''} UTF-8${truncNote}`;
      };
      pill.addEventListener('mouseenter', inspect);
      pill.addEventListener('click', inspect);
      els.tokenStage.appendChild(pill);
    }

    els.classicalStat.textContent = `${a.classicalBits} bits`;
    els.poolMeta.textContent = `Pool: ${a.poolSize.toLocaleString()} chars (${a.bitsPerChar} bits/char)`;

    els.quantumStat.textContent = `${a.quantumGroverBits} bits`;
    els.quantumStat.className = 'stat-big ' + (a.quantumGroverBits >= 128 ? 'accent-green' : 'accent-warn');

    // Scale bars out of 200 quantum bits so the 128-bit target sits clearly at 64%
    const maxScale = 200;
    els.barLenA.textContent = String(a.length);
    els.barLenB.textContent = String(a.length);
    els.barBabelVal.textContent = `${a.quantumGroverBits} bits`;
    els.barAsciiVal.textContent = `${a.asciiAtSameLengthQuantumBits} bits`;
    els.barBabelFill.style.width = `${Math.min(100, (a.quantumGroverBits / maxScale) * 100)}%`;
    els.barAsciiFill.style.width = `${Math.min(100, (a.asciiAtSameLengthQuantumBits / maxScale) * 100)}%`;

    if (a.entropyMultiplierVsAscii > 1.05) {
      const evenHint = state.onlyEvenDigits
        ? ' (Note: even-only ASCII digits slightly shrinks the pool compared to 0–9.)'
        : '';
      els.asciiEquivNote.textContent = `At ${a.length} characters, BabelKey packs ${a.entropyMultiplierVsAscii}× more entropy per character than ASCII — equivalent to a ${a.equivalentAsciiLength}-character ASCII password.${evenHint}`;
    } else {
      els.asciiEquivNote.textContent = `Pure ASCII mode (6.55 bits/char). At ${a.length} characters you get ${a.quantumGroverBits}-bit Grover post-quantum security with 100% legacy site compatibility.`;
    }

    // Bcrypt 72-byte visualizer
    els.bytesStat.textContent = `${a.utf8Bytes} bytes`;
    els.bytesStat.className = 'stat-big ' + (a.exceedsBcryptLimit ? 'accent-warn' : 'accent-green');
    els.bcryptQuantumStat.textContent = `${a.effectiveBcryptQuantumBits} bits`;
    els.bcryptQuantumStat.className = 'stat-big ' + (a.effectiveBcryptQuantumBits >= 128 ? 'accent-green' : 'accent-warn');
    els.bcryptCharsMeta.textContent = `${a.charsWithinBcrypt} of ${a.length} chars fit in first 72 bytes`;
    els.byteFraction.textContent = `${a.utf8Bytes} / ${a.bcryptByteLimit} B`;

    els.byteSegments.innerHTML = '';
    const denom = Math.max(Engine.BCRYPT_BYTE_LIMIT, a.utf8Bytes);
    let runningBytes = 0;
    for (const tok of a.tokens) {
      runningBytes += tok.utf8Bytes;
      const seg = document.createElement('div');
      seg.className = 'byte-seg';
      seg.style.width = `${(tok.utf8Bytes / denom) * 100}%`;
      seg.style.background = runningBytes > Engine.BCRYPT_BYTE_LIMIT ? '#ef4444' : tok.color;
      seg.title = `${tok.scriptName}: ${tok.utf8Bytes}B`;
      els.byteSegments.appendChild(seg);
    }

    if (a.exceedsBcryptLimit) {
      els.bcryptAdvice.textContent = `⚠ Exceeds bcrypt's 72-byte ceiling by ${a.utf8Bytes - 72}B (dashed chars would be ignored by bcrypt). Switch to "2-Byte Safe" or enable the 72B cap.`;
    } else {
      els.bcryptAdvice.textContent = `✓ Fits cleanly inside bcrypt's 72-byte limit (${72 - a.utf8Bytes} bytes spare). Every character is hashed.`;
    }
  }

  function regenerate() {
    state.result = Engine.generatePassword({
      profile: state.profile === 'custom' ? undefined : state.profile,
      scripts: state.scripts,
      length: state.length,
      maxBytes: state.respectBcryptLimit ? Engine.BCRYPT_BYTE_LIMIT : null,
      uniformOnly: state.uniformOnly,
      onlyEvenDigits: state.onlyEvenDigits,
    });
    renderResult();
  }

  // Event listeners
  els.profilesBar.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-profile]');
    if (!btn) return;
    const id = btn.getAttribute('data-profile');
    const profile = Engine.PROFILES[id];
    if (!profile) return;
    state.profile = id;
    state.length = profile.defaultLength;
    state.scripts = profile.scripts.slice();
    state.respectBcryptLimit = id === 'bcrypt_safe_polyglot';
    syncUI();
    regenerate();
  });

  els.lengthSlider.addEventListener('input', () => {
    state.length = parseInt(els.lengthSlider.value, 10);
    els.lengthValue.textContent = String(state.length);
    regenerate();
  });

  els.bcryptCapToggle.addEventListener('change', () => {
    state.respectBcryptLimit = els.bcryptCapToggle.checked;
    regenerate();
  });

  els.uniformToggle.addEventListener('change', () => {
    state.uniformOnly = els.uniformToggle.checked;
    regenerate();
  });

  els.evenDigitsToggle.addEventListener('change', () => {
    state.onlyEvenDigits = els.evenDigitsToggle.checked;
    regenerate();
  });

  els.regenBtn.addEventListener('click', regenerate);

  els.revealBtn.addEventListener('click', () => {
    state.masked = !state.masked;
    els.revealBtn.textContent = state.masked ? 'Show' : 'Hide';
    renderResult();
  });

  els.copyBtn.addEventListener('click', () => {
    if (!state.result) return;
    navigator.clipboard.writeText(state.result.password).then(() => {
      els.copyBtn.textContent = 'Copied!';
      setTimeout(() => {
        els.copyBtn.textContent = 'Copy Password';
      }, 1300);
    });
  });

  els.btnAllScripts.addEventListener('click', () => {
    state.scripts = Engine.SCRIPTS.map((s) => s.id);
    state.profile = 'polyglot_max';
    syncUI();
    regenerate();
  });

  els.btn2ByteOnly.addEventListener('click', () => {
    state.scripts = Engine.PROFILES.bcrypt_safe_polyglot.scripts.slice();
    state.profile = 'bcrypt_safe_polyglot';
    state.respectBcryptLimit = true;
    syncUI();
    regenerate();
  });

  els.btnAsciiOnly.addEventListener('click', () => {
    state.scripts = Engine.PROFILES.quantum_ascii.scripts.slice();
    state.profile = 'quantum_ascii';
    state.length = 40;
    state.respectBcryptLimit = false;
    syncUI();
    regenerate();
  });

  // Live Signup Lab wiring
  function evaluateLabForm(form) {
    const labType = form.getAttribute('data-lab');
    const pwInputs = form.querySelectorAll('input[name="new-password"], input[name="confirm-password"]');
    const primary = pwInputs[0];
    const confirm = pwInputs[1];
    const feedback = form.querySelector('[data-feedback]');
    const val = primary.value;

    if (!val) {
      feedback.className = 'lab-feedback';
      feedback.textContent = 'Waiting for password…';
      return;
    }

    const bytes = Engine.utf8ByteLength(val);
    const match = !confirm || confirm.value === val;

    if (labType === 'ascii-bank') {
      const pattern = primary.getAttribute('pattern');
      const re = new RegExp('^(?:' + pattern + ')$');
      if (!re.test(val)) {
        feedback.className = 'lab-feedback fail';
        feedback.textContent = `✗ Rejected by bank regex! Contains non-ASCII or disallowed symbols (${val.length} chars, ${bytes}B).`;
        return;
      }
      feedback.className = 'lab-feedback pass';
      feedback.textContent = `✓ Accepted by strict bank validator! ${val.length} ASCII chars (${bytes}B) • Match: ${match ? 'Yes' : 'No'}.`;
      return;
    }

    if (labType === 'bcrypt-site') {
      if (bytes > 72) {
        feedback.className = 'lab-feedback warn';
        feedback.textContent = `⚠ Accepted on signup, but bcrypt silently truncated ${bytes - 72} bytes! Only first 72B hashed.`;
        return;
      }
      feedback.className = 'lab-feedback pass';
      feedback.textContent = `✓ Accepted & 100% hashed by bcrypt! ${val.length} chars = ${bytes}/72 bytes • Match: ${match ? 'Yes' : 'No'}.`;
      return;
    }

    // Modern Unicode short-cap site
    if (val.length > 20) {
      feedback.className = 'lab-feedback fail';
      feedback.textContent = `✗ Exceeds 20-character maximum (${val.length} chars).`;
      return;
    }
    const analysis = Engine.analyzePassword(val, Engine.buildPool(state.scripts).pool.length);
    feedback.className = 'lab-feedback pass';
    feedback.textContent = `✓ Accepted! ${val.length}/20 chars (${bytes}B UTF-8) • Est. ~${analysis.quantumGroverBits}b Grover quantum security • Match: ${match ? 'Yes' : 'No'}.`;
  }

  document.querySelectorAll('.lab-form').forEach((form) => {
    const labType = form.getAttribute('data-lab');
    const pwInputs = Array.from(form.querySelectorAll('input[type="password"]'));
    const primary = pwInputs[0];
    const fillBtn = form.querySelector('.lab-fill-btn');
    const peekBtn = form.querySelector('.lab-peek-btn');

    pwInputs.forEach((inp) => {
      inp.addEventListener('input', () => evaluateLabForm(form));
    });

    fillBtn.addEventListener('click', () => {
      const maxLenAttr = primary.getAttribute('maxlength');
      const minLenAttr = primary.getAttribute('minlength');
      const constraints = {
        maxLength: maxLenAttr ? parseInt(maxLenAttr, 10) : null,
        minLength: minLenAttr ? parseInt(minLenAttr, 10) : null,
        pattern: primary.getAttribute('pattern') || null,
      };
      const res = Engine.generateAdaptive(constraints, {
        profile: labType === 'bcrypt-site' ? 'bcrypt_safe_polyglot' : state.profile === 'custom' ? 'polyglot_max' : state.profile,
        respectBcryptLimit: labType === 'bcrypt-site',
        maximize: true,
      });
      pwInputs.forEach((inp) => {
        inp.value = res.password;
      });
      evaluateLabForm(form);
      if (res.adaptationNotes && res.adaptationNotes.length) {
        const fb = form.querySelector('[data-feedback]');
        fb.textContent += ' — ' + res.adaptationNotes.join(' ');
      }
    });

    peekBtn.addEventListener('click', () => {
      const showing = primary.type === 'text';
      pwInputs.forEach((inp) => {
        inp.type = showing ? 'password' : 'text';
      });
      peekBtn.textContent = showing ? 'Peek' : 'Mask';
    });

    evaluateLabForm(form);
  });

  // Offline PWA registration & mobile install helper
  let deferredInstallPrompt = null;
  const installBtn = document.getElementById('installPwaBtn');

  if ('serviceWorker' in navigator && /^https?:$/.test(window.location.protocol)) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }

  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    deferredInstallPrompt = e;
    if (installBtn) installBtn.textContent = 'Install App';
  });

  if (installBtn) {
    installBtn.addEventListener('click', async () => {
      if (deferredInstallPrompt) {
        deferredInstallPrompt.prompt();
        await deferredInstallPrompt.userChoice;
        deferredInstallPrompt = null;
        return;
      }
      const isIOS = /iPhone|iPad|iPod/i.test(navigator.userAgent);
      alert(
        isIOS
          ? 'To install BabelKey on iPhone/iPad: tap the Share button in Safari, then tap "Add to Home Screen". Works 100% offline!'
          : 'To install BabelKey as an offline app: use your browser menu → "Install BabelKey" or "Add to Home Screen".'
      );
    });
  }

  // Boot
  syncUI();
  regenerate();
})();
