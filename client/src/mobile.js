// Pairing codes are short-lived login credentials. Keep them only on the active page.
(() => {
  const view = $('view-phone'), create = $('mobileCreate'), pair = $('mobilePair');
  const code = $('mobileCode'), qr = $('mobileQr'), status = $('mobileStatus');
  let revision = 0, timer, expires = 0;

  function clear(message = '') {
    ++revision;
    clearInterval(timer);
    expires = 0;
    qr.removeAttribute('src');
    code.textContent = $('mobileTime').textContent = '';
    pair.hidden = true;
    create.hidden = create.disabled = false;
    status.textContent = message;
  }

  function tick() {
    const seconds = Math.ceil((expires - Date.now()) / 1000);
    if (seconds <= 0) {
      clear('Срок действия кода истёк. Получи новый QR-код для входа.');
      return;
    }
    $('mobileTime').textContent = Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0');
  }

  create.onclick = async () => {
    if (!acct.logged_in || view.hidden || create.disabled || !pair.hidden) return;
    const request = ++revision;
    create.disabled = true;
    status.textContent = 'Готовлю QR-код…';
    try {
      const result = await invoke('mobile_qr_create');
      if (request !== revision || view.hidden || !acct.logged_in) return;
      if (!result?.code || !result.qr_svg || !Number.isFinite(result.expires_in) || result.expires_in <= 0) {
        throw new Error('Не удалось получить код для входа. Попробуй ещё раз.');
      }
      // An image keeps the SVG isolated from the webview DOM.
      qr.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(result.qr_svg);
      code.textContent = result.code;
      expires = Date.now() + result.expires_in * 1000;
      status.textContent = '';
      create.hidden = true;
      pair.hidden = false;
      timer = setInterval(tick, 1000);
      tick();
    } catch (error) {
      if (request === revision) clear(launchErrorMessage(error));
    }
  };

  $('mobileCopy').onclick = async () => {
    if (pair.hidden) return;
    if (Date.now() >= expires) return tick();
    const request = revision;
    try {
      await navigator.clipboard.writeText(code.textContent);
      if (request === revision) status.textContent = 'Код скопирован.';
    } catch {
      if (request === revision) status.textContent = 'Выдели код и скопируй его вручную.';
    }
  };

  $('mobileDownload').onclick = async () => {
    const download = $('mobileDownload'), note = $('mobileDownloadStatus');
    if (download.disabled) return;
    download.disabled = true;
    note.textContent = 'Открываю страницу загрузки…';
    try {
      await invoke('open_link', { url: 'https://antidex.ru/mobile', id: current?.id || null });
      note.textContent = 'Страница загрузки открыта в браузере Antidex.';
    } catch (error) {
      note.textContent = launchErrorMessage(error);
    } finally { download.disabled = false; }
  };

  function syncAccount() {
    $('sidePhone').hidden = $('settingsPhoneRow').hidden = !acct.logged_in;
    if (!acct.logged_in) {
      clear();
      if (!view.hidden) showTab('profile');
    }
  }
  $('settingsPhone').onclick = () => {
    showTab('phone');
    return create.onclick();
  };
  document.addEventListener('app:account-reset', () => clear());
  document.addEventListener('app:account-changed', syncAccount);
  document.addEventListener('app:tab-changed', e => {
    if (e.detail !== 'phone') clear();
    else $('phoneHeading').focus({ preventScroll: true });
  });
  document.addEventListener('visibilitychange', () => { if (expires) tick(); });
  syncAccount();
})();
