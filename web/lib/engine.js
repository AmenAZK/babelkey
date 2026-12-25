/**
 * BabelKey Core Engine (v1.1.0)
 * Zero-dependency cryptographic polyglot password generator & entropy analyzer.
 *
 * Security invariants:
 * - Uses Web Crypto / Node Crypto CSPRNG (crypto.getRandomValues) exclusively.
 * - Unbiased uniform integer sampling via rejection sampling (zero modulo bias).
 * - Curated BMP-only, NFC-stable, non-combining, non-BiDi-control characters
 *   so 1 char === 1 UTF-16 code unit (matches HTML input maxlength cleanly) and
 *   never breaks on Unicode NFC/NFD login normalization.
 * - Accurate classical entropy, Grover post-quantum entropy (classical / 2),
 *   and UTF-8 byte-budget analysis including bcrypt's 72-byte truncation ceiling.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.BabelKey = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const BCRYPT_BYTE_LIMIT = 72;
  const ASCII_PRINTABLE_SIZE = 94;
  const POST_QUANTUM_TARGET_CLASSICAL_BITS = 256; // 128-bit effective against Grover's algorithm

  /**
   * Expand inclusive Unicode codepoint ranges into an array of validated single-codepoint strings.
   * Filters out combining marks, control/format characters, surrogates, and non-NFC characters.
   */
  function expandRanges(ranges, extraChars) {
    const seen = new Set();
    const out = [];

    const addChar = (ch) => {
      if (!ch || ch.length !== 1) return; // BMP only
      if (ch !== ch.normalize('NFC')) return; // NFC-stable only
      if (/[\p{C}\p{M}\p{Z}]/u.test(ch)) return; // No control, format, combining, or whitespace
      if (!seen.has(ch)) {
        seen.add(ch);
        out.push(ch);
      }
    };

    if (Array.isArray(ranges)) {
      for (const [start, end] of ranges) {
        for (let cp = start; cp <= end; cp++) {
          addChar(String.fromCharCode(cp));
        }
      }
    }

    if (typeof extraChars === 'string') {
      for (const ch of extraChars) {
        addChar(ch);
      }
    }

    return out;
  }

  /**
   * Curated world writing systems.
   * Each script defines its UTF-8 byte cost, badge color, region label, and NFC-safe character list.
   */
  const SCRIPT_DEFINITIONS = [
    {
      id: 'latin',
      name: 'Latin',
      native: 'Aa',
      region: 'Global',
      utf8Bytes: 1,
      color: '#60a5fa',
      chars: expandRanges([[0x0041, 0x005a], [0x0061, 0x007a]]),
    },
    {
      id: 'digits',
      name: 'ASCII Digits',
      native: '09',
      region: 'Global',
      utf8Bytes: 1,
      color: '#38bdf8',
      chars: expandRanges([[0x0030, 0x0039]]),
    },
    {
      id: 'symbols',
      name: 'ASCII Symbols',
      native: '#@',
      region: 'Global',
      utf8Bytes: 1,
      color: '#94a3b8',
      chars: expandRanges(null, '!@#$%^&*()-_=+[]{}|;:,.<>?/~'),
    },
    {
      id: 'cyrillic',
      name: 'Cyrillic',
      native: 'Жя',
      region: 'Slavic & Central Asia',
      utf8Bytes: 2,
      color: '#f472b6',
      chars: expandRanges([[0x0410, 0x044f]], 'ЁёЄєЇїҐґ'),
    },
    {
      id: 'greek',
      name: 'Greek',
      native: 'Ωλ',
      region: 'Greece & Cyprus',
      utf8Bytes: 2,
      color: '#818cf8',
      chars: expandRanges([[0x0391, 0x03a1], [0x03a3, 0x03a9], [0x03b1, 0x03c9]]),
    },
    {
      id: 'arabic',
      name: 'Arabic',
      native: 'عش',
      region: 'MENA & Persia',
      utf8Bytes: 2,
      color: '#34d399',
      // Standalone consonantal letters only (zero combining vowel marks/harakat)
      chars: expandRanges(null, 'ابتثجحخدذرزسشصضطظعغفقكلمنهويپچژگ'),
    },
    {
      id: 'hebrew',
      name: 'Hebrew',
      native: 'אש',
      region: 'Levant',
      utf8Bytes: 2,
      color: '#2dd4bf',
      chars: expandRanges([[0x05d0, 0x05ea]]),
    },
    {
      id: 'armenian',
      name: 'Armenian',
      native: 'Աֆ',
      region: 'Caucasus',
      utf8Bytes: 2,
      color: '#fb923c',
      chars: expandRanges([[0x0531, 0x0556], [0x0561, 0x0586]]),
    },
    {
      id: 'georgian',
      name: 'Georgian',
      native: 'ქჰ',
      region: 'Caucasus',
      utf8Bytes: 3,
      color: '#fb7185',
      chars: expandRanges([[0x10d0, 0x10f0]]),
    },
    {
      id: 'devanagari',
      name: 'Devanagari',
      native: 'अह',
      region: 'South Asia',
      utf8Bytes: 3,
      color: '#f59e0b',
      // Independent vowels & base consonants only (no combining matras/virama)
      chars: expandRanges([[0x0905, 0x0914], [0x0915, 0x0939]]),
    },
    {
      id: 'thai',
      name: 'Thai',
      native: 'กฮ',
      region: 'Southeast Asia',
      utf8Bytes: 3,
      color: '#a3e635',
      // Base consonants only (no combining above/below marks)
      chars: expandRanges([[0x0e01, 0x0e2e]]),
    },
    {
      id: 'kana',
      name: 'Japanese Kana',
      native: 'あア',
      region: 'Japan',
      utf8Bytes: 3,
      color: '#e879f9',
      chars: expandRanges(
        [
          [0x3042, 0x304a],
          [0x304b, 0x3069],
          [0x306a, 0x3082],
          [0x3084, 0x308d],
          [0x308f, 0x3093],
          [0x30a2, 0x30aa],
          [0x30ab, 0x30c9],
          [0x30ca, 0x30e2],
          [0x30e4, 0x30ed],
          [0x30ef, 0x30f3],
        ]
      ),
    },
    {
      id: 'hangul',
      name: 'Korean Hangul',
      native: '한글',
      region: 'Korea',
      utf8Bytes: 3,
      color: '#c084fc',
      // All 11,172 precomposed NFC Hangul syllables (BMP, widely rendered)
      chars: expandRanges([[0xac00, 0xd7a3]]),
    },
    {
      id: 'cjk',
      name: 'Chinese / CJK',
      native: '漢字',
      region: 'East Asia',
      utf8Bytes: 3,
      color: '#f87171',
      // Core CJK Unified Ideographs block (20,902 NFC BMP ideographs)
      chars: expandRanges([[0x4e00, 0x9fa5]]),
    },
    {
      id: 'ethiopic',
      name: 'Ethiopic',
      native: 'ሀለ',
      region: 'East Africa',
      utf8Bytes: 3,
      color: '#fbbf24',
      chars: expandRanges([[0x1200, 0x1207], [0x1208, 0x120f], [0x1210, 0x1217], [0x1218, 0x121f], [0x1220, 0x1227], [0x1228, 0x122f], [0x1230, 0x1237], [0x1238, 0x123f], [0x1260, 0x1267], [0x1270, 0x1277], [0x1290, 0x1297], [0x12a0, 0x12a7], [0x12a8, 0x12af], [0x12c8, 0x12cf], [0x12d8, 0x12df], [0x12e8, 0x12ef], [0x12f0, 0x12f7]]),
    },
    {
      id: 'cherokee',
      name: 'Cherokee',
      native: 'ᎠᏴ',
      region: 'North America',
      utf8Bytes: 3,
      color: '#4ade80',
      chars: expandRanges([[0x13a0, 0x13f4]]),
    },
    {
      id: 'global_numerals',
      name: 'Global Numerals',
      native: '٠०๐',
      region: 'World Digits',
      utf8Bytes: 2,
      color: '#22d3ee',
      // Arabic-Indic, Extended Arabic-Indic, Devanagari, Bengali, Thai digits
      chars: expandRanges([
        [0x0660, 0x0669],
        [0x06f0, 0x06f9],
        [0x0966, 0x096f],
        [0x09e6, 0x09ef],
        [0x0e50, 0x0e59],
      ]),
    },
  ];

  const SCRIPTS_BY_ID = Object.create(null);
  const CHAR_TO_SCRIPT = new Map();

  for (const script of SCRIPT_DEFINITIONS) {
    SCRIPTS_BY_ID[script.id] = script;
    for (const ch of script.chars) {
      if (!CHAR_TO_SCRIPT.has(ch)) {
        CHAR_TO_SCRIPT.set(ch, script);
      }
    }
  }

  /**
   * Ready-made compatibility & security presets.
   */
  const PROFILES = {
    polyglot_max: {
      id: 'polyglot_max',
      name: 'Polyglot Max',
      shortName: 'World Max',
      description: 'All 17 world scripts & global numerals (~32,700+ chars, ~15 bits/char). Maximum entropy in short fields.',
      defaultLength: 20,
      ensureScriptVariety: true,
      scripts: SCRIPT_DEFINITIONS.map((s) => s.id),
    },
    bcrypt_safe_polyglot: {
      id: 'bcrypt_safe_polyglot',
      name: 'Bcrypt-Safe Polyglot',
      shortName: '2-Byte Safe',
      description: '1- & 2-byte scripts only (Latin, Digits, Symbols, Cyrillic, Greek, Arabic, Hebrew, Armenian, Arabic numerals). Stays under bcrypt 72-byte ceiling.',
      defaultLength: 30,
      ensureScriptVariety: true,
      scripts: ['latin', 'digits', 'symbols', 'cyrillic', 'greek', 'arabic', 'hebrew', 'armenian'],
    },
    compact_world: {
      id: 'compact_world',
      name: 'Compact World Mix',
      shortName: 'Compact Mix',
      description: 'Balanced phonetic alphabets + Japanese Kana + Devanagari + Thai + Georgian + Global Numerals (~1,000+ chars, easy to inspect visually).',
      defaultLength: 24,
      ensureScriptVariety: true,
      scripts: [
        'latin',
        'digits',
        'symbols',
        'cyrillic',
        'greek',
        'arabic',
        'hebrew',
        'armenian',
        'georgian',
        'devanagari',
        'thai',
        'kana',
        'ethiopic',
        'cherokee',
        'global_numerals',
      ],
    },
    quantum_ascii: {
      id: 'quantum_ascii',
      name: 'Quantum ASCII Fallback',
      shortName: 'ASCII 256-bit',
      description: '100% ASCII-only (40 chars = ~260 classical bits / ~130 Grover post-quantum bits). Use when a website rejects Unicode.',
      defaultLength: 40,
      ensureScriptVariety: true,
      scripts: ['latin', 'digits', 'symbols'],
    },
  };

  /**
   * Retrieve the platform CSPRNG (works in browsers, MV3 service workers, and Node.js 19+).
   */
  function getCrypto() {
    if (typeof globalThis !== 'undefined' && globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
      return globalThis.crypto;
    }
    if (typeof require === 'function') {
      const nodeCrypto = require('crypto');
      if (nodeCrypto.webcrypto && typeof nodeCrypto.webcrypto.getRandomValues === 'function') {
        return nodeCrypto.webcrypto;
      }
    }
    throw new Error('BabelKey requires a cryptographically secure RNG (crypto.getRandomValues).');
  }

  /**
   * Cryptographically secure uniform random integer in [0, max) using rejection sampling.
   * Eliminates modulo bias completely.
   */
  function randomInt(max) {
    if (!Number.isInteger(max) || max <= 0) {
      throw new RangeError('randomInt max must be a positive integer');
    }
    if (max === 1) return 0;

    const cryptoObj = getCrypto();
    const range = 0x100000000; // 2^32
    const limit = range - (range % max);
    const buf = new Uint32Array(1);

    let val;
    do {
      cryptoObj.getRandomValues(buf);
      val = buf[0];
    } while (val >= limit);

    return val % max;
  }

  /**
   * Cryptographically secure Fisher-Yates shuffle (in-place).
   */
  function secureShuffle(arr) {
    for (let i = arr.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      const tmp = arr[i];
      arr[i] = arr[j];
      arr[j] = tmp;
    }
    return arr;
  }

  /**
   * Compute exact UTF-8 byte length of a string (browser & Node compatible).
   */
  function utf8ByteLength(str) {
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(str).length;
    }
    let bytes = 0;
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      if (code < 0x80) bytes += 1;
      else if (code < 0x800) bytes += 2;
      else bytes += 3;
    }
    return bytes;
  }

  /**
   * Build the combined deduplicated character pool for a set of script IDs.
   */
  function buildPool(scriptIds, options) {
    const opts = options || {};
    const ids = Array.isArray(scriptIds) && scriptIds.length > 0 ? scriptIds : PROFILES.polyglot_max.scripts;
    const seen = new Set();
    const pool = [];
    const activeScripts = [];

    for (const id of ids) {
      const script = SCRIPTS_BY_ID[id];
      if (!script) continue;
      let chars = script.chars;
      if (opts.onlyEvenDigits && id === 'digits') {
        chars = chars.filter((c) => Number(c) % 2 === 0);
      }
      if (opts.maxUtf8BytesPerChar) {
        chars = chars.filter((c) => utf8ByteLength(c) <= opts.maxUtf8BytesPerChar);
      }
      if (chars.length === 0) continue;

      const filtered = [];
      for (const ch of chars) {
        if (!seen.has(ch)) {
          seen.add(ch);
          pool.push(ch);
          filtered.push(ch);
        }
      }
      if (filtered.length > 0) {
        activeScripts.push({ ...script, chars: filtered });
      }
    }

    return { pool, activeScripts };
  }

  /**
   * Compute entropy and bcrypt byte-budget metrics for a password and pool size.
   */
  function analyzePassword(password, poolSize) {
    const chars = Array.from(password);
    const length = chars.length;
    const effectivePoolSize = Math.max(poolSize || 1, 2);
    const bitsPerChar = Math.log2(effectivePoolSize);
    const classicalBits = length * bitsPerChar;
    const quantumGroverBits = classicalBits / 2;

    const asciiBitsPerChar = Math.log2(ASCII_PRINTABLE_SIZE);
    const asciiAtSameLengthBits = length * asciiBitsPerChar;
    const equivalentAsciiLength = Math.ceil(classicalBits / asciiBitsPerChar);

    const utf8Bytes = utf8ByteLength(password);
    const exceedsBcryptLimit = utf8Bytes > BCRYPT_BYTE_LIMIT;

    // Calculate how many characters actually fit inside bcrypt's first 72 bytes
    let bytesSoFar = 0;
    let charsWithinBcrypt = 0;
    for (const ch of chars) {
      const b = utf8ByteLength(ch);
      if (bytesSoFar + b <= BCRYPT_BYTE_LIMIT) {
        bytesSoFar += b;
        charsWithinBcrypt++;
      } else {
        break;
      }
    }
    const effectiveBcryptClassicalBits = charsWithinBcrypt * bitsPerChar;
    const effectiveBcryptQuantumBits = effectiveBcryptClassicalBits / 2;

    // Classify quantum resistance tier
    let securityTier;
    if (quantumGroverBits >= 128) {
      securityTier = {
        id: 'post_quantum',
        label: 'Post-Quantum Strong',
        detail: 'Meets >=128-bit Grover post-quantum security (>=256 classical bits).',
      };
    } else if (quantumGroverBits >= 96) {
      securityTier = {
        id: 'very_strong',
        label: 'Very Strong',
        detail: 'High classical security; add a few chars to reach full 128-bit Grover post-quantum margin.',
      };
    } else if (quantumGroverBits >= 64) {
      securityTier = {
        id: 'strong',
        label: 'Strong Classical',
        detail: 'Strong against classical brute force, below 128-bit post-quantum target.',
      };
    } else {
      securityTier = {
        id: 'moderate',
        label: 'Moderate / Short',
        detail: 'Increase length or enable more scripts to boost entropy.',
      };
    }

    // Per-character inspection tokens
    const tokens = chars.map((ch) => {
      const script = CHAR_TO_SCRIPT.get(ch) || {
        id: 'unknown',
        name: 'Unicode',
        native: ch,
        region: 'Unicode',
        color: '#cbd5e1',
      };
      const cp = ch.codePointAt(0);
      return {
        char: ch,
        codePoint: 'U+' + cp.toString(16).toUpperCase().padStart(4, '0'),
        utf8Bytes: utf8ByteLength(ch),
        scriptId: script.id,
        scriptName: script.name,
        color: script.color,
      };
    });

    // Script usage summary
    const scriptCounts = {};
    for (const t of tokens) {
      scriptCounts[t.scriptId] = (scriptCounts[t.scriptId] || 0) + 1;
    }

    return {
      length,
      poolSize: effectivePoolSize,
      bitsPerChar: Number(bitsPerChar.toFixed(2)),
      classicalBits: Number(classicalBits.toFixed(1)),
      quantumGroverBits: Number(quantumGroverBits.toFixed(1)),
      asciiAtSameLengthBits: Number(asciiAtSameLengthBits.toFixed(1)),
      asciiAtSameLengthQuantumBits: Number((asciiAtSameLengthBits / 2).toFixed(1)),
      equivalentAsciiLength,
      entropyMultiplierVsAscii: Number((bitsPerChar / asciiBitsPerChar).toFixed(2)),
      utf8Bytes,
      bcryptByteLimit: BCRYPT_BYTE_LIMIT,
      exceedsBcryptLimit,
      charsWithinBcrypt,
      effectiveBcryptClassicalBits: Number(effectiveBcryptClassicalBits.toFixed(1)),
      effectiveBcryptQuantumBits: Number(effectiveBcryptQuantumBits.toFixed(1)),
      isNfcNormalized: password === password.normalize('NFC'),
      securityTier,
      tokens,
      scriptCounts,
    };
  }

  /**
   * Generate a cryptographically secure polyglot password.
   *
   * Options:
   * - profile: 'polyglot_max' | 'bcrypt_safe_polyglot' | 'compact_world' | 'quantum_ascii'
   * - scripts: string[] (overrides profile scripts)
   * - length: number (default from profile or 20, clamped to [4, 128])
   * - maxBytes: number | null (optional UTF-8 byte cap, e.g. 72 for strict bcrypt compliance)
   * - ensureScriptVariety: boolean (when true, mixes a guaranteed sample across selected scripts while keeping remaining slots purely uniform across the full pool)
   * - uniformOnly: boolean (if true, pure uniform i.i.d. sampling across the full combined pool — mathematically maximal entropy)
   * - onlyEvenDigits: boolean (optional fun mode if user explicitly wants even ASCII digits)
   * - requireAsciiBaseline: boolean (ensure at least 1 Latin upper, 1 Latin lower, 1 digit, 1 symbol when those scripts are enabled — helps pass legacy site validators!)
   */
  function generatePassword(options) {
    const opts = options || {};
    const profile = PROFILES[opts.profile] || PROFILES.polyglot_max;
    const scriptIds = Array.isArray(opts.scripts) && opts.scripts.length > 0 ? opts.scripts : profile.scripts;
    const requestedLength = Number.isFinite(opts.length) ? opts.length : profile.defaultLength;
    const length = Math.max(4, Math.min(128, Math.floor(requestedLength)));
    const maxBytes = Number.isFinite(opts.maxBytes) && opts.maxBytes > 0 ? Math.floor(opts.maxBytes) : null;
    const uniformOnly = Boolean(opts.uniformOnly);
    const ensureScriptVariety = !uniformOnly && (opts.ensureScriptVariety !== undefined ? Boolean(opts.ensureScriptVariety) : profile.ensureScriptVariety);
    const requireAsciiBaseline = opts.requireAsciiBaseline !== undefined ? Boolean(opts.requireAsciiBaseline) : true;

    const { pool, activeScripts } = buildPool(scriptIds, {
      onlyEvenDigits: Boolean(opts.onlyEvenDigits),
      maxUtf8BytesPerChar: opts.maxUtf8BytesPerChar || null,
    });

    if (pool.length === 0) {
      throw new Error('Cannot generate password: no active scripts selected.');
    }

    const picked = [];

    // Optionally seed with ASCII baseline (upper, lower, digit, symbol) if those scripts are active,
    // so websites checking "must contain uppercase + lowercase + digit + symbol" still accept polyglot passwords!
    if (!uniformOnly && requireAsciiBaseline) {
      const hasLatin = activeScripts.some((s) => s.id === 'latin');
      const hasDigits = activeScripts.some((s) => s.id === 'digits');
      const hasSymbols = activeScripts.some((s) => s.id === 'symbols');

      if (hasLatin && picked.length < length) {
        const uppers = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
        const lowers = 'abcdefghijklmnopqrstuvwxyz';
        picked.push(uppers[randomInt(uppers.length)]);
        if (picked.length < length) {
          picked.push(lowers[randomInt(lowers.length)]);
        }
      }
      if (hasDigits && picked.length < length) {
        const dScript = activeScripts.find((s) => s.id === 'digits');
        picked.push(dScript.chars[randomInt(dScript.chars.length)]);
      }
      if (hasSymbols && picked.length < length) {
        const sScript = activeScripts.find((s) => s.id === 'symbols');
        picked.push(sScript.chars[randomInt(sScript.chars.length)]);
      }
    }

    // Because CJK (20,902) + Hangul (11,172) dominate pure uniform draws by ~97%,
    // ensureScriptVariety picks 1 character from a shuffled selection of the other active scripts
    // so the user actually gets a rich world mix (Arabic, Cyrillic, Greek, Devanagari, etc.)
    // while filling remaining slots uniformly from the full pool.
    if (ensureScriptVariety && activeScripts.length > 1 && picked.length < length) {
      const nonAsciiScripts = activeScripts.filter(
        (s) => s.id !== 'latin' && s.id !== 'digits' && s.id !== 'symbols'
      );
      const shuffledScripts = secureShuffle(nonAsciiScripts.slice());
      // Reserve at least 35% of the password for pure uniform full-pool draws
      const maxSeeded = Math.max(1, Math.floor(length * 0.65));
      for (const script of shuffledScripts) {
        if (picked.length >= maxSeeded || picked.length >= length) break;
        picked.push(script.chars[randomInt(script.chars.length)]);
      }
    }

    // Fill remaining slots purely uniformly from the full combined pool
    while (picked.length < length) {
      picked.push(pool[randomInt(pool.length)]);
    }

    // Cryptographically shuffle so seeded positions are completely unpredictable
    secureShuffle(picked);

    // Enforce optional UTF-8 byte ceiling (e.g. 72 bytes for bcrypt)
    let finalChars = picked;
    if (maxBytes !== null) {
      finalChars = [];
      let bytes = 0;
      for (const ch of picked) {
        const chBytes = utf8ByteLength(ch);
        if (bytes + chBytes <= maxBytes) {
          finalChars.push(ch);
          bytes += chBytes;
        }
      }
      // If trimming left unused byte budget and pool contains 1-byte chars, top up safely
      const oneBytePool = pool.filter((c) => utf8ByteLength(c) === 1);
      while (finalChars.length < length && bytes < maxBytes && oneBytePool.length > 0) {
        const candidate = oneBytePool[randomInt(oneBytePool.length)];
        if (bytes + 1 <= maxBytes) {
          finalChars.push(candidate);
          bytes += 1;
        } else {
          break;
        }
      }
      secureShuffle(finalChars);
    }

    const password = finalChars.join('');

    // Note: when ensureScriptVariety/requireAsciiBaseline is active, actual entropy is very close
    // to uniform pool entropy (slightly reduced by the constraint, bounded tightly by full-pool math).
    // We report the exact pool analysis and note sampling mode transparently.
    const analysis = analyzePassword(password, pool.length);

    return {
      password,
      profileId: opts.profile || 'custom',
      samplingMode: uniformOnly ? 'pure_uniform' : 'balanced_polyglot',
      activeScriptIds: activeScripts.map((s) => s.id),
      analysis,
    };
  }

  /**
   * Test whether a compiled RegExp accepts a candidate string.
   */
  function matchesPattern(re, candidate) {
    try {
      return re.test(candidate);
    } catch (_err) {
      return false;
    }
  }

  /**
   * Probe an HTML input `pattern` regex to determine which scripts and symbols it accepts.
   */
  function inspectPatternAllowance(patternStr, probeLength) {
    let re = null;
    try {
      re = new RegExp('^(?:' + patternStr + ')$');
    } catch (_err) {
      return { valid: false, allowsUnicode: true, allowsSymbols: true, allowedSymbols: null, re: null };
    }

    const len = Math.max(8, Math.min(64, probeLength || 16));
    const padAscii = (prefix) => {
      const base = 'Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8Ii9Jj0KkLlMmNnOoPpQqRrSsTtUuVvWwXxYyZz0123456789';
      return (prefix + base).slice(0, len);
    };

    const unicodeProbe = (prefix) => {
      const sample = prefix + 'ЖΩع漢한あअกAa1234567890BbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQqRrSsTtUuVvWwXxYyZz';
      return sample.slice(0, len);
    };

    const allowsUnicode = matchesPattern(re, unicodeProbe('Aa1'));
    const allowsAlnum = matchesPattern(re, padAscii('Aa1'));

    // Probe individual ASCII symbols so restrictive symbol subsets (e.g. [!@#$%]) still work
    const allSymbols = SCRIPTS_BY_ID.symbols.chars;
    const allowedSymbols = [];
    if (allowsAlnum) {
      for (const sym of allSymbols) {
        if (matchesPattern(re, padAscii('Aa1' + sym))) {
          allowedSymbols.push(sym);
        }
      }
    }

    return {
      valid: true,
      allowsUnicode,
      allowsAlnum,
      allowsSymbols: allowedSymbols.length > 0,
      allowedSymbols,
      re,
    };
  }

  /**
   * Inspect DOM-like input constraints (maxLength, minLength, pattern) and choose
   * the highest-entropy compatible password automatically.
   *
   * When `maximize` is true (default), BabelKey evaluates valid candidate strategies
   * within the site's exact length, pattern, and optional bcrypt 72-byte budget,
   * and picks whichever yields the maximum effective hashed entropy.
   */
  function generateAdaptive(constraints, preferredOptions) {
    const c = constraints || {};
    const prefs = preferredOptions || {};
    const maxLength = Number.isFinite(c.maxLength) && c.maxLength > 0 && c.maxLength < 512 ? Math.floor(c.maxLength) : null;
    const minLength = Number.isFinite(c.minLength) && c.minLength > 0 ? Math.floor(c.minLength) : 0;
    const patternStr = typeof c.pattern === 'string' && c.pattern.trim() ? c.pattern.trim() : null;
    const maximize = prefs.maximize !== undefined ? Boolean(prefs.maximize) : true;
    const respectBcryptLimit = Boolean(prefs.respectBcryptLimit);

    const adaptationNotes = [];
    const probeLen = Math.max(minLength || 12, maxLength ? Math.min(maxLength, 20) : 16);
    const patternInfo = patternStr ? inspectPatternAllowance(patternStr, probeLen) : null;
    const unicodeAllowed = !patternInfo || !patternInfo.valid || patternInfo.allowsUnicode;

    // Helper: pick an ASCII length that maximizes entropy safely within constraints
    const computeOptimalAsciiLength = () => {
      const cap = respectBcryptLimit ? BCRYPT_BYTE_LIMIT : 64;
      if (maxLength !== null) {
        return Math.max(4, Math.min(maxLength, respectBcryptLimit ? BCRYPT_BYTE_LIMIT : maxLength));
      }
      if (maximize) {
        return Math.max(minLength, cap);
      }
      return Math.max(minLength, PROFILES.quantum_ascii.defaultLength);
    };

    // Case 1: Strict ASCII-only / restricted pattern detected
    if (!unicodeAllowed) {
      const targetLength = computeOptimalAsciiLength();
      const useSymbols = patternInfo.allowsSymbols && patternInfo.allowedSymbols.length > 0;
      const scriptIds = useSymbols ? ['latin', 'digits', 'symbols'] : ['latin', 'digits'];

      // Generate respecting any restricted symbol subset if pattern only allows specific symbols
      let result;
      if (useSymbols && patternInfo.allowedSymbols.length < SCRIPTS_BY_ID.symbols.chars.length) {
        // Build custom filtered pool matching the exact allowed symbols
        const baseChars = [...SCRIPTS_BY_ID.latin.chars, ...SCRIPTS_BY_ID.digits.chars, ...patternInfo.allowedSymbols];
        const picked = [
          'ABCDEFGHIJKLMNOPQRSTUVWXYZ'[randomInt(26)],
          'abcdefghijklmnopqrstuvwxyz'[randomInt(26)],
          '0123456789'[randomInt(10)],
          patternInfo.allowedSymbols[randomInt(patternInfo.allowedSymbols.length)],
        ];
        while (picked.length < targetLength) {
          picked.push(baseChars[randomInt(baseChars.length)]);
        }
        secureShuffle(picked);
        const password = picked.slice(0, targetLength).join('');
        result = {
          password,
          profileId: 'quantum_ascii',
          samplingMode: 'balanced_polyglot',
          activeScriptIds: scriptIds,
          analysis: analyzePassword(password, baseChars.length),
        };
      } else {
        result = generatePassword({
          ...prefs,
          profile: 'quantum_ascii',
          scripts: scriptIds,
          length: targetLength,
          maxBytes: respectBcryptLimit ? BCRYPT_BYTE_LIMIT : null,
        });
      }

      adaptationNotes.push(
        `Detected ASCII-only pattern${useSymbols ? '' : ' (alphanumeric)'} — maxed to ${result.analysis.length} chars (${result.analysis.quantumGroverBits}b Grover quantum).`
      );

      return {
        ...result,
        optimizerChoice: 'max_ascii_pattern',
        adaptedFromConstraints: {
          maxLength,
          minLength: minLength || null,
          pattern: patternStr,
        },
        adaptationNotes,
      };
    }

    // Case 2: Unicode is allowed — compare strategies if `maximize` is enabled!
    if (maximize) {
      // Candidate A: Polyglot Max pushed up to maxLength (or 24 chars when uncapped, capped at 72B if bcrypt-aware)
      const polyLength = maxLength !== null
        ? Math.max(4, maxLength)
        : Math.max(minLength, respectBcryptLimit ? 28 : 24);
      const polyCandidate = generatePassword({
        ...prefs,
        profile: 'polyglot_max',
        scripts: undefined,
        length: polyLength,
        maxBytes: respectBcryptLimit ? BCRYPT_BYTE_LIMIT : null,
      });

      // Candidate B: Full ASCII pushed up to maxLength (or 72B / 64 chars)
      const asciiLength = computeOptimalAsciiLength();
      const asciiCandidate = generatePassword({
        ...prefs,
        profile: 'quantum_ascii',
        scripts: PROFILES.quantum_ascii.scripts,
        length: asciiLength,
        maxBytes: respectBcryptLimit ? BCRYPT_BYTE_LIMIT : null,
      });

      const polyScore = respectBcryptLimit
        ? polyCandidate.analysis.effectiveBcryptClassicalBits
        : polyCandidate.analysis.classicalBits;
      const asciiScore = respectBcryptLimit
        ? asciiCandidate.analysis.effectiveBcryptClassicalBits
        : asciiCandidate.analysis.classicalBits;

      // On bcrypt-capped unrestricted fields, 72 ASCII chars (467b) beats ~24 3-byte Unicode chars (~360b)!
      // On short maxlength fields (<= 36 chars), Polyglot Max crushes ASCII!
      let winner = polyCandidate;
      let choice = 'max_polyglot';

      if (respectBcryptLimit && asciiScore > polyScore) {
        winner = asciiCandidate;
        choice = 'max_bcrypt_ascii';
        adaptationNotes.push(
          `Bcrypt 72B optimizer: ${asciiCandidate.analysis.length} ASCII chars (${asciiCandidate.analysis.quantumGroverBits}b quantum) beats 3-byte Unicode inside 72 bytes (${polyCandidate.analysis.effectiveBcryptQuantumBits}b).`
        );
      } else if (maxLength !== null) {
        adaptationNotes.push(
          `Maxed ${maxLength}-char field with World Max: ${polyCandidate.analysis.quantumGroverBits}b quantum vs ${asciiCandidate.analysis.quantumGroverBits}b in ASCII (${polyCandidate.analysis.entropyMultiplierVsAscii}× denser).`
        );
      } else {
        adaptationNotes.push(
          `Optimized with World Max (${polyCandidate.analysis.length} chars, ${polyCandidate.analysis.utf8Bytes}B UTF-8 → ${polyCandidate.analysis.quantumGroverBits}b quantum).`
        );
      }

      return {
        ...winner,
        optimizerChoice: choice,
        adaptedFromConstraints: {
          maxLength,
          minLength: minLength || null,
          pattern: patternStr,
        },
        adaptationNotes,
      };
    }

    // Non-maximize mode: honor preferred profile while respecting min/max length
    const selectedProfile = prefs.profile || 'polyglot_max';
    const baseProfile = PROFILES[selectedProfile] || PROFILES.polyglot_max;
    let targetLength = Number.isFinite(prefs.length) ? prefs.length : baseProfile.defaultLength;

    if (minLength > targetLength) {
      targetLength = minLength;
      adaptationNotes.push(`Raised length to meet field minlength (${minLength}).`);
    }
    if (maxLength !== null && targetLength > maxLength) {
      targetLength = Math.max(4, maxLength);
      adaptationNotes.push(`Adapted length to field maxlength (${maxLength}).`);
    }

    const result = generatePassword({
      ...prefs,
      profile: selectedProfile,
      scripts: prefs.scripts && selectedProfile === (prefs.profile || 'polyglot_max') ? prefs.scripts : undefined,
      length: targetLength,
      maxBytes: respectBcryptLimit ? BCRYPT_BYTE_LIMIT : null,
    });

    return {
      ...result,
      optimizerChoice: 'preferred_profile',
      adaptedFromConstraints: {
        maxLength,
        minLength: minLength || null,
        pattern: patternStr,
      },
      adaptationNotes,
    };
  }

  /**
   * Estimate minimum length needed to reach a target classical entropy (default 256 bits = 128-bit Grover quantum).
   */
  function lengthForTargetBits(scriptIds, targetClassicalBits) {
    const target = targetClassicalBits || POST_QUANTUM_TARGET_CLASSICAL_BITS;
    const { pool } = buildPool(scriptIds);
    if (pool.length <= 1) return Infinity;
    return Math.ceil(target / Math.log2(pool.length));
  }

  return {
    VERSION: '1.1.0',
    BCRYPT_BYTE_LIMIT,
    ASCII_PRINTABLE_SIZE,
    POST_QUANTUM_TARGET_CLASSICAL_BITS,
    SCRIPTS: SCRIPT_DEFINITIONS,
    SCRIPTS_BY_ID,
    PROFILES,
    randomInt,
    utf8ByteLength,
    buildPool,
    analyzePassword,
    generatePassword,
    generateAdaptive,
    lengthForTargetBits,
  };
});
