// Tauri handles drag and double-click for data-tauri-drag-region.
(() => {
  if (isMac) return; // the native title bar handles all three buttons
  const appWindow = window.__TAURI__?.window?.getCurrentWindow();
  if (typeof appWindow?.isMaximized !== 'function') return;

  const minimize = document.getElementById('windowMinimize');
  const maximize = document.getElementById('windowMaximize');
  const close = document.getElementById('windowClose');
  const report = error => console.error('Window control failed', error);
  async function syncMaximize() {
    const maximized = await appWindow.isMaximized();
    const label = maximized ? 'Восстановить' : 'Развернуть';
    maximize.toggleAttribute('data-maximized', maximized);
    maximize.title = label;
    maximize.setAttribute('aria-label', label);
  }

  minimize.onclick = () => appWindow.minimize().catch(report);
  maximize.onclick = () => appWindow.toggleMaximize().then(syncMaximize).catch(report);
  close.onclick = () => appWindow.close().catch(report);
  window.addEventListener('resize', () => syncMaximize().catch(report));
  syncMaximize().catch(report);
})();
