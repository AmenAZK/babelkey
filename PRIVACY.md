# BabelKey Privacy Policy

**Last updated:** December 2026

BabelKey is designed to be **100% local, offline, and stateless**.

## Data Collection
- **We collect zero personal data.**
- **We never store, log, sync, or transmit any generated password.** Passwords exist strictly in transient memory inside your browser tab/popup until you autofill or copy them.
- **Zero analytics, telemetry, tracking pixels, or third-party servers.** BabelKey makes **zero** network requests.

## Browser Permissions Explained
- **`storage` (`chrome.storage.local`):** Used *exclusively* to remember your local generator preferences (chosen profile, password length, active alphabets, and toggle switches). No passwords or site URLs are ever stored.
- **`contextMenus`:** Adds the right-click menu item *"Generate & Autofill BabelKey Password"* on editable fields.
- **`activeTab` & content scripts:** Detects visible password inputs on the page you interact with so BabelKey can show the inline autofill popover and insert your generated password when you click **Autofill**.

## Open Source Verification
All source code is publicly auditable in this repository under the MIT License.
