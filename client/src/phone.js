// «Телефон» (the smartphone button beside the theme switch): T3 Code on this computer, the link through Antidex, a
// pairing QR code and the paired phones. The dot on the button lights when the link is up.
(() => {
  const PAGE = 'phone';
  const LINK_UP = 'Работает: телефон доходит до компьютера через сервер Antidex, тот видит только шифрованный трафик';
  let state = null, busy = null, linkBusy = null, resumed = false, poll = 0, waits = 0, stopFailed = '';
  let qrTimer = 0, codeId = '', qrSession = null, pairSeq = 0;
  const profileId = () => current && (typeof gateNeeded !== 'function' || !gateNeeded()) ? current.id : null;
  let selected = profileId(), session = 0, readSeq = 0;
  // Returning to the same profile does not revive work started before a switch.
  function operation() {
    const id = profileId(), token = session;
    return { id, valid: () => token === session && id === profileId() };
  }
  // Keep only revocation IDs. A second close retries failures without duplicating an in-flight call.
  const pendingDrops = new Map();
  function dropCode(pairing) {
    if (pendingDrops.get(pairing)) return;
    pendingDrops.set(pairing, true);
    invoke('phone_drop_code', { pairing }).then(
      () => pendingDrops.delete(pairing),
      () => pendingDrops.set(pairing, false),
    );
  }
  const clearQr = () => {
    clearTimeout(qrTimer);
    qrSession = null;
    codeId = '';
    $('phoneQr').hidden = true;
    $('phoneQrCode').replaceChildren();
  };
  // Closing the page, expiry and loss of pairing access cancel pending requests too.
  const hideQr = () => {
    pairSeq++;
    const pairing = codeId;
    clearQr();
    for (const id of pendingDrops.keys()) dropCode(id);
    if (pairing) dropCode(pairing);
  };
  const staleQr = () => {
    // The tunnel revokes its codes before reconnecting. A new QR may already be in flight.
    clearQr();
    $('phoneLink').textContent = 'Соединение обновилось — создай новый QR-код';
  };
  const ago = when => {
    const t = Date.parse(when);
    if (!t) return '';
    const min = Math.round((Date.now() - t) / 60000);
    return min < 2 ? 'только что' : min < 60 ? `${min} мин назад` : min < 1440 ? `${Math.round(min / 60)} ч назад` : `${Math.round(min / 1440)} дн назад`;
  };
  // the paired phones as phone_state gives them (the desktop app's own session already left out)
  const devices = v => (Array.isArray(v) ? v : []).filter(d => d.id).map(d => ({ ...d, name: d.name || 'Телефон' }));
  // Listing sessions can fail simply because the desktop listener is closed.
  const cliBroken = s => s.cli && !!s.problem && (s.t3_running || /^T3 CLI\b/.test(s.problem));

  function paint() {
    const supported = !isMac && state?.supported !== false;
    $('sidePhone').hidden = !supported;
    $('sidePhone').classList.toggle('live', supported && !!state?.link);
    if (!state || busy) return;
    if (!supported) {
      $('phoneApp').textContent = 'Связь с телефоном пока доступна только в Windows';
      $('phoneLink').textContent = 'На macOS T3 Code можно поставить и запускать со страницы «Программы»';
      $('phoneInstall').hidden = true;
      $('phoneLinkToggle').hidden = true;
      $('phonePair').hidden = true;
      $('phoneDevicesGroup').hidden = true;
      hideQr();
      return;
    }
    const broken = cliBroken(state);
    const ready = state.app && state.cli && !broken;
    $('phoneApp').textContent = broken ? `Установлен · ${state.problem}: нажми «Поставить», Antidex поставит его заново`
      : state.app ? (!state.cli ? 'Установлен · Antidex ещё поставит к нему T3 CLI для привязки'
        : state.t3_running ? 'Запущен: телефон работает с ним, пока он открыт' : state.problem || 'Установлен · открой его из «Программ», он пойдёт через прокси')
      : 'Не установлен · Antidex поставит его через прокси';
    $('phoneInstall').hidden = ready;
    if (!linkBusy) {
      if (state.on || !state.wanted) stopFailed = '';
      const unsavedOff = !state.on && !!state.wanted && !!stopFailed;
      $('phoneLink').textContent = state.up ? LINK_UP
        : state.on ? `Включаю · ${state.linkProblem || 'подключаюсь'}. В первый раз это до минуты`
        : unsavedOff ? stopFailed
        : state.linkProblem ? state.linkProblem
        : state.pairable ? 'Тестовый адрес отладочной сборки' : 'Выключена · телефон будет подключаться к компьютеру через сервер Antidex';
      $('phoneLinkToggle').hidden = false;
      $('phoneLinkToggle').textContent = state.on ? 'Выключить' : unsavedOff ? 'Повторить выключение' : 'Включить';
    }
    $('phonePair').hidden = !(state.pairable && state.t3_running && ready);
    // while it comes up, look again every few seconds; once up, every half minute
    clearTimeout(poll);
    if (state.on && document.documentElement.dataset.section === PAGE) poll = setTimeout(refresh, state.up ? 30000 : 4000);
    if (qrSession && state.session !== qrSession) staleQr();
    if ($('phonePair').hidden) hideQr();
    const list = broken ? [] : devices(state.devices);
    $('phoneDevicesGroup').hidden = !list.length;
    $('phoneDevices').replaceChildren(...list.map(d => {
        const row = document.createElement('div');
        row.className = 's-row';
        row.innerHTML = '<span class="row-icon"><svg class="icon" aria-hidden="true"><use href="#i-smartphone"/></svg></span><div class="s-copy"><div class="s-title"></div><div class="s-sub"></div></div><button type="button" class="btn ghost">Отвязать</button>';
        row.querySelector('.s-title').textContent = d.os ? `${d.name} · ${d.os}` : d.name;
        row.querySelector('.s-sub').textContent = d.connected ? 'На связи сейчас' : d.seen ? `Был на связи ${ago(d.seen)}` : '';
        row.querySelector('button').onclick = async event => {
          const op = operation(), button = event.currentTarget;
          button.disabled = true;
          let failed = '';
          try { await invoke('phone_revoke', { session: d.id }); }
          catch (e) { failed = String(e); }
          if (!op.valid()) return;
          await refresh();
          if (!op.valid()) return;
          button.disabled = false; // A failed refresh leaves the original row in place.
          if (failed && devices(state?.devices).some(device => device.id === d.id)) {
            $('phoneLink').textContent = failed;
          }
        };
        return row;
      }));
  }
  async function refresh() {
    const op = operation(), request = ++readSeq;
    const next = await invoke('phone_state').catch(() => null);
    if (!op.valid() || request !== readSeq) return;
    if (!next) {
      if (!linkBusy) {
        $('phoneLink').textContent = 'Не удалось проверить связь. Повторяю проверку…';
        $('phoneLinkToggle').hidden = true;
      }
      clearTimeout(poll);
      if (document.documentElement.dataset.section === PAGE) poll = setTimeout(refresh, 4000);
      return;
    }
    state = next;
    paint();
    // switched on before: it comes back with Antidex, once the proxy is connected
    if (state?.wanted && !state.on && !state.linkProblem && !stopFailed && !resumed && !linkBusy) {
      if (op.id) startLink();
      else if (waits++ < 12) poll = setTimeout(refresh, 5000);   // the profile is still loading: a minute at most
    }
  }

  // Caddy owns the phone's certificate. The tunnel itself runs inside Antidex.
  async function startLink() {
    const op = operation();
    if (!op.id) { $('phoneLink').textContent = 'Сначала подключи прокси на странице «Прокси»: связь идёт только через него'; return; }
    linkBusy = op;
    resumed = true;
    $('phoneLinkToggle').hidden = true;
    let failed = '';
    try {
      if (!state?.tools) {
        $('phoneLink').textContent = 'Устанавливаю Caddy для защищённой связи с телефоном…';
        await invoke('install_program', { id: op.id, program: 'caddy' });
        if (!op.valid()) return;
      }
      $('phoneLink').textContent = 'Включаю · подключаюсь к серверу Antidex';
      await invoke('phone_link_start', { id: op.id });
    } catch (e) {
      failed = typeof launchErrorMessage === 'function' ? launchErrorMessage(e) : String(e);
    } finally {
      linkBusy = null;
      // The tunnel belongs to the app. Read it in the current session, even after a profile switch.
      await refresh();
    }
    if (op.valid() && failed && !state?.on) $('phoneLink').textContent = failed;
  }
  listen('install-step', ({ payload: p }) => {
    if (p?.program !== 'caddy' || !linkBusy?.valid()) return;
    $('phoneLink').textContent = `Caddy · ${p.label}${p.text ? ' — ' + p.text : ''}`;
  }).catch(() => {});
  $('phoneLinkToggle').onclick = async () => {
    if (linkBusy || !state) return;
    const retryStop = !state.on && !!state.wanted && !!stopFailed;
    if (state.on || retryStop) {
      const op = operation();
      linkBusy = op;
      resumed = true;
      hideQr();
      $('phoneLinkToggle').hidden = true;
      let errText = '';
      try {
        await invoke('phone_link_stop');
        stopFailed = '';
      } catch (e) {
        const raw = typeof launchErrorMessage === 'function' ? launchErrorMessage(e) : String(e?.message || e || '');
        errText = /выключение не сохранено/i.test(raw)
          ? raw
          : `Выключение не сохранено${raw ? `: ${raw}` : ''}`;
        stopFailed = errText;
      } finally {
        linkBusy = null;
        await refresh();
      }
      if (op.valid() && errText && !state?.on && !state?.wanted) {
        $('phoneLink').textContent = errText;
      }
    } else return startLink();
  };

  // what is missing goes on in order: T3 Code itself, then its CLI; each step shows in the line under it
  listen('install-step', ({ payload: p }) => {
    if (!busy?.valid() || (p?.program !== 't3code' && p?.program !== 't3-cli')) return;
    $('phoneApp').textContent = `${p.program === 't3-cli' ? 'T3 CLI' : 'T3 Code'} · ${p.label}${p.text ? ' — ' + p.text : ''}`;
  }).catch(() => {});
  $('phoneInstall').onclick = async event => {
    if (busy || !state) return;
    const op = operation();
    if (!op.id) { $('phoneApp').textContent = 'Сначала подключи прокси на странице «Прокси»: T3 Code скачивается только через него'; return; }
    busy = op;
    const button = event.currentTarget;
    button.hidden = true;   // the steps show in the line beside it until it is done
    let failed = '';
    try {
      if (!state.app) {
        await invoke('install_program', { id: op.id, program: 't3code' });
        if (!op.valid()) return;
      }
      if (!state.cli || cliBroken(state)) await invoke('install_program', { id: op.id, program: 't3-cli' });
    } catch (e) {
      failed = typeof launchErrorMessage === 'function' ? launchErrorMessage(e) : String(e);
    } finally {
      busy = null;
      await refresh();
    }
    if (op.valid() && failed) { $('phoneApp').textContent = failed; $('phoneInstall').hidden = false; }
  };
  $('phonePair').onclick = async event => {
    const button = event.currentTarget;
    button.disabled = true;
    const op = operation(), seq = ++pairSeq;
    try {
      const code = await invoke('phone_pair');
      // User left the Phone tab or restarted pairing while the RPC was in flight: revoke immediately.
      if (!op.valid() || seq !== pairSeq || document.documentElement.dataset.section !== PAGE) {
        if (code?.id) dropCode(code.id);
        return;
      }
      // A newer registration may already have reached the UI while the reply was in flight.
      if (code.session && state?.session > code.session) return staleQr();
      hideQr();
      pairSeq = seq;
      codeId = code.id || '';
      qrSession = code.session ?? state?.session ?? null;
      if (state?.up && !linkBusy) $('phoneLink').textContent = LINK_UP;
      $('phoneQrCode').innerHTML = code.qr;   // our own SVG: squares only
      $('phoneQr').hidden = false;
      qrTimer = setTimeout(() => { hideQr(); refresh(); }, 10 * 60 * 1000);
    } catch (e) { if (op.valid() && seq === pairSeq) $('phoneLink').textContent = String(e); }
    finally { button.disabled = false; }
  };
  $('sidePhone').onclick = () => showTab(PAGE);
  function resetProfile() {
    ++session;
    selected = profileId();
    clearTimeout(poll);
    hideQr();
    state = null;
    $('phoneDevices').replaceChildren();
    $('phoneDevicesGroup').hidden = $('phonePair').hidden = true;
    $('phoneInstall').hidden = $('phoneLinkToggle').hidden = true;
    $('phoneApp').textContent = $('phoneLink').textContent = 'Проверяю…';
    paint();
    refresh();
  }
  document.addEventListener('app:account-reset', resetProfile);
  document.addEventListener('app:profile-changed', () => { if (selected !== profileId()) resetProfile(); });
  document.addEventListener('app:tab-changed', event => { if (event.detail === PAGE) refresh(); else hideQr(); });
  refresh();
})();
