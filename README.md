<p align="center">
  <img src="web/assets/logo.svg" width="76" height="76" alt="BabelKey Logo">
</p>

<h1 align="center">BabelKey</h1>

<p align="center">
  <strong>Every alphabet on Earth, packed into one password.</strong><br>
  A stateless Chrome / Edge / Brave autofill extension + web studio mixing <strong>17 world writing systems</strong> (~33,000 characters) with live <strong>Grover post-quantum</strong> &amp; <strong>bcrypt 72-byte</strong> checks.
</p>

---

## What It Does

Standard passwords use ~94 ASCII characters (`6.55 bits/char`). On sites with short character limits (16–20 chars), that caps your entropy fast.

**BabelKey** mixes **17 curated world alphabets & global numerals** (Latin, Cyrillic, Arabic, Greek, Hebrew, Devanagari, Thai, Japanese Kana, Korean Hangul, Chinese CJK, Armenian, Georgian, Ethiopic, Cherokee & world digits) using your browser's built-in cryptographic RNG (`crypto.getRandomValues`, zero modulo bias).

| Mode | Pool Size | Bits / Char | Length for 256-bit (128-bit Quantum) | Best For |
| :--- | ---: | ---: | :---: | :--- |
| **World Max** | 32,983 | **15.01** | **18 chars** | Modern sites & short `maxlength` caps |
| **2-Byte Safe** | 346 | 8.43 | 31 chars | Sites hashing with `bcrypt` (72-byte limit) |
| **ASCII 256-bit** | 90 | 6.49 | 40 chars | Strict ASCII-only sites (1-click fallback) |

**Built around real-world gotchas (not hype):**
- **Grover's Algorithm:** Quantum computers halve effective password entropy ($2^N \rightarrow 2^{N/2}$), so BabelKey targets **256 classical bits (128-bit quantum)**.
- **`bcrypt` 72-Byte Trap:** Multi-byte UTF-8 characters take 2–3 bytes each, and `bcrypt` silently drops bytes past 72. BabelKey tracks exact UTF-8 bytes and lets you cap at 72B.
- **No Login Lockouts:** Every character is pre-filtered to single-codepoint, **NFC-normalized BMP** glyphs (zero combining marks, zero invisible BiDi overrides).
- **Auto-Max Adaptive Autofill:** Reads each field's `maxlength` & `pattern` and automatically picks the highest-entropy compatible password (e.g., maxing a strict 64-char ASCII bank to ~208 quantum bits, maxing a 20-char Unicode cap to ~150 quantum bits, or optimizing inside 72B `bcrypt`). Fills **Password + Confirm Password** together.
- **100% Private & Stateless:** Zero network requests, zero tracking, zero passwords stored — lets your hardware-backed password manager (Apple Passwords, 1Password, Bitwarden, Chrome) store them safely. See [PRIVACY.md](PRIVACY.md).

---

## Setup (30 Seconds)

### Load in Chrome, Edge, or Brave
1. Download or clone this repo.
2. Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`).
3. Enable **Developer mode** (top right) → click **Load unpacked** → select the **`extension/`** folder.
4. Click any password field on a signup page to see the **BabelKey** autofill pill (or right-click any input → **Generate & Autofill BabelKey Password**).

### Run the Web Playground Locally
```bash
npm run preview
```
Open `http://127.0.0.1:4173` to explore the 17-script generator, byte visualizer, and built-in **Live Signup Lab**.

### Mobile (iOS & Android), Firefox & Safari
- **Phone (Offline PWA):** Open the web studio (`web/`) on iPhone or Android and tap **Add to Home Screen** — works 100% offline.
- **Firefox (Desktop & Android):** Run `npm run zip` and load `dist/babelkey-firefox-v1.1.0.zip` via `about:debugging` or Mozilla Add-ons.
- **Safari (macOS & iOS):** Run Apple's converter on `extension/`:
  ```bash
  xcrun safari-web-extension-converter extension/
  ```

---

## Development & Store Packaging

Zero dependencies — only Node.js 20+ needed for scripts & tests.

```bash
npm test       # Run cryptographic, NFC, Auto-Max, bcrypt & manifest tests
npm run sync   # Sync core/engine.js -> extension/lib & web/lib
npm run zip    # Build Chrome Web Store & Firefox MV3 zip packages in dist/
```

## License

[MIT](LICENSE)
