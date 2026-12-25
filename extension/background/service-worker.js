/**
 * BabelKey MV3 Service Worker
 * Stateless helper for right-click context menu autofill.
 * Never logs, transmits, or persists any generated password.
 */

const MENU_ID = 'babelkey-autofill-field';

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_ID,
      title: 'Generate & Autofill BabelKey Password',
      contexts: ['editable'],
    });
  });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId !== MENU_ID || !tab || !tab.id) return;
  chrome.tabs.sendMessage(
    tab.id,
    { type: 'BABELKEY_CONTEXT_AUTOFILL' },
    { frameId: info.frameId },
    () => {
      // Ignore pages where content scripts cannot run (chrome://, Web Store, etc.)
      void chrome.runtime.lastError;
    }
  );
});
