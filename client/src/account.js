// Account status and actions over the desktop account commands.
(() => {
  const panel = $('accountPanel');
  const trigger = $('acct');
  const sidebarAvatar = trigger.querySelector('.plan-icon');
  panel.innerHTML = `
    <header class="account-heading">
      <button type="button" class="btn ghost icon-btn" id="accountBack" aria-label="Назад" title="Назад" hidden>${uiIcon('chevron-right')}</button>
      <h2 class="account-copy" id="accountTitle">Аккаунт</h2>
      <button type="button" class="btn ghost icon-btn" id="accountClose" aria-label="Закрыть" title="Закрыть" autofocus>${uiIcon('x')}</button>
    </header>
    <div class="account-scroll">
      <div id="accountOverview">
        <div class="account-who" id="accountWho" hidden>
          <span class="plan-icon" id="accountAvatar" aria-hidden="true"></span>
          <div class="account-copy">
            <b class="account-name" id="accountName"></b>
            <p class="muted small" id="accountUsername" hidden></p>
          </div>
        </div>
        <section class="account-section account-plan" id="accountSubscription" aria-label="Подписка" hidden>
          <h3 class="s-title account-copy account-plan-line"><span id="accountPlanName"></span><span class="account-plan-until" id="accountPlanUntil"></span></h3>
          <progress id="accountRemaining" hidden></progress>
          <p class="muted small" id="accountPlanStatus"></p>
          <div class="account-actions">
            <button type="button" class="btn primary" id="accountRenew" hidden>Продлить</button>
            <button type="button" class="btn ghost" id="accountChangePlan" hidden>Сменить тариф</button>
          </div>
        </section>
        <section class="account-section account-row" id="accountProxy" aria-label="Прокси" hidden></section>
        <section class="account-section" id="accountTeam" aria-label="Команда" hidden></section>
        <section class="account-section account-row" id="accountDevices" aria-label="Компьютеры" hidden>
          <span class="account-row-icon" aria-hidden="true">${uiIcon('laptop')}</span>
          <span class="account-copy" id="accountDeviceCount"></span>
          <button type="button" class="btn ghost" id="accountLogoutOthers" data-account-write>Выйти на остальных</button>
        </section>
        <div class="account-section account-row" id="accountConnection" hidden>
          <div class="account-guest" id="accountGuest" hidden>
            <span class="account-guest-mark" aria-hidden="true">${uiIcon('send')}</span>
            <p class="muted">Вход и подписка через нашего Telegram-бота. Откроется Telegram: нажми «Старт», и приложение войдёт само.</p>
          </div>
          <p class="muted small account-copy" id="accountConnectionNote" hidden></p>
          <button type="button" class="btn" id="accountRetry" hidden>Повторить</button>
          <button type="button" class="btn primary" id="accountLogin" hidden>${uiIcon('send')}<span>Войти через Telegram</span></button>
        </div>
      </div>
      <div class="account-section" id="accountPlans" hidden>
        <form id="accountPayForm" hidden>
          <fieldset id="accountOffers" aria-label="Тарифы"></fieldset>
          <label class="account-purchase-country" id="accountPurchaseCountryRow" hidden>
            <span class="muted small">Страна, из которой ты заходишь в Claude и ChatGPT</span>
            <span class="account-proxy-copy">
              <span class="p-flag" id="accountPurchaseFlag" aria-hidden="true" hidden></span>
              <select id="accountPurchaseCountry" required disabled></select>
            </span>
          </label>
          <p class="muted small account-waitlist" id="accountPurchaseWaitlist" hidden></p>
          <div class="account-row account-checkout">
            <label id="accountProxyQuantity" hidden>Количество прокси
              <input type="number" id="accountProxyCount" min="1" max="20" step="1" value="1" required disabled title="От 1 до 20 прокси">
            </label>
            <button type="submit" class="btn primary" id="accountPay" data-account-write disabled>Оплатить</button>
          </div>
        </form>
        <div id="accountPaymentLink"></div>
        <button type="button" class="btn" id="accountOpenBot" data-account-write hidden>Открыть бота</button>
      </div>
      <div class="account-section" id="accountCountry" hidden>
        <div class="countries account-country-list" id="accountCountryList"></div>
      </div>
    </div>
    <div class="msg" id="accountMessage" role="status"></div>
    <footer class="account-footer" id="accountFooter">
      <button type="button" class="btn ghost" id="accountSupport">${uiIcon('headphones')}<span>Поддержка</span>${uiIcon('chevron-right')}</button>
      <button type="button" class="btn ghost" id="accountRules" hidden>${uiIcon('file-text')}<span>Правила пользования</span>${uiIcon('chevron-right')}</button>
      <button type="button" class="btn ghost danger" id="accountLogout" data-account-write hidden>${uiIcon('log-out')}<span>Выйти</span></button>
    </footer>`;

  const screens = ['Overview', 'Plans', 'Country'];
  const dayMs = 86_400_000;
  const graceDays = 3;
  const plural = new Intl.PluralRules('ru');
  const dateFormat = new Intl.DateTimeFormat('ru-RU', { day: '2-digit', month: '2-digit' });
  const longDate = new Intl.DateTimeFormat('ru-RU', { day: 'numeric', month: 'long' });
  const numberFormat = new Intl.NumberFormat('ru-RU');
  const planKinds = { start: 'shared', pro: 'shared', individual: 'individual', team: 'team' };
  const daysText = n => `${n} ${{ one: 'день', few: 'дня' }[plural.select(n)] || 'дней'}`;
  const say = (text, kind) => msg('accountMessage', text, kind);
  const invites = new Map();
  let screen = 'Overview', viewRequest = 0, returnFocus = '';
  let busy = false, offers = [];

  function element(tag, classes, text = '') {
    const node = document.createElement(tag);
    node.className = classes;
    node.textContent = text;
    return node;
  }

  function action(text, onclick) {
    const button = element('button', 'btn ghost', text);
    button.type = 'button';
    button.dataset.accountWrite = '';
    button.onclick = onclick;
    return button;
  }

  function setText(node, text) {
    node.textContent = text;
    node.hidden = !text;
  }

  function syncAvatar() {
    const avatar = $('accountAvatar');
    avatar.classList.toggle('photo', sidebarAvatar.classList.contains('photo'));
    avatar.replaceChildren(...Array.from(sidebarAvatar.childNodes, node => node.cloneNode(true)));
  }

  function showScreen(next, title) {
    screen = next;
    viewRequest++;
    const home = next === 'Overview';
    for (const name of screens) $('account' + name).hidden = name !== next;
    $('accountBack').hidden = home;
    $('accountFooter').hidden = !home;
    $('accountTitle').textContent = title;
    panel.querySelector('.account-scroll').scrollTop = 0;
    say('');
    if (!home) $('accountBack').focus();
  }

  function markBusy() {
    panel.querySelectorAll('[data-account-write], #accountCountryList button').forEach(button => {
      button.ariaDisabled = busy ? 'true' : null;
    });
  }

  async function run(progress, work) {
    if (busy) return;
    const request = viewRequest;
    const visible = () => panel.open && request === viewRequest;
    busy = true;
    markBusy();
    say(progress);
    try { await work(visible); }
    catch (e) { if (visible()) say(e?.message || String(e), 'err'); }
    finally { busy = false; markBusy(); }
  }

  function renderSubscription(me) {
    const plan = me?.plan;
    const active = plan?.active ?? me?.active;
    const grace = plan?.grace === true;
    const until = plan?.until > 0 ? plan.until : me?.until;
    const end = new Date(until * 1000 + (grace ? graceDays * dayMs : 0));
    const date = until > 0 && Number.isFinite(end.getTime()) ? dateFormat.format(end) : '';
    const days = Math.max(0, Math.ceil((end.getTime() - Date.now()) / dayMs));
    const activeLabel = plan?.name ? 'активен' : 'активна';
    const long = date ? longDate.format(end) : '';
    const untilText = grace ? '' : active ? (long ? `${activeLabel} до ${long}` : activeLabel) : `не ${activeLabel}`;
    const status = grace ? (date ? `продли до ${date}` : 'продли подписку')
      : active && date ? `Осталось ${daysText(days)}` : '';

    $('accountSubscription').hidden = !me;
    $('accountPlanName').textContent = plan?.name || 'Подписка';
    setText($('accountPlanUntil'), untilText);
    const note = $('accountPlanStatus');
    setText(note, status);
    note.classList.toggle('account-grace', grace);
    const bar = $('accountRemaining');
    const total = grace ? graceDays : plan?.days || Math.max(30, days);
    bar.hidden = !(date && total > 0 && (active || grace));
    if (!bar.hidden) {
      bar.max = total;
      bar.value = days;
      bar.setAttribute('aria-label', `Осталось ${daysText(days)}`);
    }
    bar.classList.toggle('account-grace', grace);

    const canPay = !!(plan || me?.subscribe_url || me?.proxy || me?.team || Number.isInteger(me?.devices));
    $('accountRenew').hidden = !canPay;
    $('accountRenew').textContent = (plan || active) ? 'Продлить' : 'Оформить подписку';
    $('accountChangePlan').hidden = !plan?.id;
  }

  function proxyIdentity(country, ip, kind = '') {
    const code = isoCountry(country);
    const group = element('div', 'account-proxy-copy account-copy');
    if (code) {
      const flagBox = element('span', 'p-flag');
      flagBox.setAttribute('aria-hidden', 'true');
      setFlag(flagBox, code);
      group.append(flagBox);
    }
    const copy = element('div', 'account-copy');
    copy.append(element('div', 's-title', countryName(code) || code || kind || 'Прокси'));
    const detail = element('div', 'muted small');
    if (kind && code) detail.append(kind);
    if (ip) {
      if (detail.hasChildNodes()) detail.append(' · ');
      detail.append(element('span', 'mono', ip));
    }
    copy.append(detail);
    group.append(copy);
    return group;
  }

  function renderProxy(me) {
    const row = $('accountProxy');
    const waiting = proxyWaitingText(me);
    if (waiting) {
      row.hidden = false;
      row.replaceChildren(element('p', 'muted small', waiting));
      return;
    }
    const country = subscriptionCountry(me);
    const ip = isAdmin() ? me?.proxy?.exit_ip || me?.exit_ip : '';   // the exit address only in the team build
    const kind = { shared: 'Общий', individual: 'Личный', team: 'Командный' }[me?.proxy?.kind];
    // the admin moves people between proxies (the bot); the person only picks a country while they have none
    const canChoose = me?.active && (isAdmin() ? country || me.countries?.length : !country && me.countries?.length);
    row.hidden = !(country || ip || kind || canChoose);
    row.replaceChildren();
    if (row.hidden) return;
    row.append(proxyIdentity(country, ip, kind));
    if (canChoose) {
      const change = action(country ? 'Сменить страну' : 'Выбрать страну', showCountries);
      change.id = 'accountChangeCountry';
      row.append(change);
    }
  }

  const handle = user => user?.username ? '@' + user.username : '';

  async function copyLink(input, visible) {
    try {
      await navigator.clipboard.writeText(input.value);
      if (visible()) say('Ссылка скопирована');
    } catch (_) {
      if (!visible()) return;
      input.focus();
      input.select();
      say('Скопируй ссылку вручную.', 'err');
    }
  }

  function linkRow(url, label) {
    const row = element('div', 'account-link');
    const input = element('input', 'mono');
    input.readOnly = true;
    input.value = url;
    input.title = url;
    input.setAttribute('aria-label', label);
    const copy = element('button', 'btn ghost icon-btn');
    copy.type = 'button';
    copy.innerHTML = uiIcon('copy');
    copy.title = 'Копировать ссылку';
    copy.setAttribute('aria-label', copy.title);
    copy.onclick = () => copyLink(input, () => panel.open && input.isConnected);
    row.append(input, copy);
    return row;
  }

  function renderTeam(me) {
    const team = $('accountTeam');
    team.replaceChildren();
    team.hidden = true;
    if (me?.team?.role === 'member') {
      const owner = handle(me.team.owner) || me.team.owner?.name;
      team.append(element('p', '', owner ? `Ты в команде ${owner}` : 'Ты в команде'));
    } else if (me?.team?.role === 'owner') {
      const proxies = me.team.proxies || [];
      if (!proxies.length) return;
      team.append(element('h3', 's-title', 'Команда'));
      for (const proxy of proxies) team.append(teamProxy(proxy, me.tg_id));
    } else return;
    team.hidden = false;
  }

  function teamProxy(proxy, ownId) {
    const card = element('div', 'account-team-proxy');
    const head = element('div', 'account-row');
    head.append(proxyIdentity(proxy.country, isAdmin() ? proxy.exit_ip : ''));
    card.append(head);
    const seats = proxy.seats;
    if (!Array.isArray(seats)) return card;
    const occupied = seats.filter(seat => seat !== null);
    const free = Math.max(seats.length, proxy.capacity ?? 0) - occupied.length;
    if (free > 0 && Number.isSafeInteger(proxy.id)) {
      head.append(action('Пригласить', () => run('Создаю приглашение…', async visible => {
        const url = await invoke('account_team_invite', { proxyId: proxy.id });
        if (!visible()) return;
        invites.set(proxy.id, url);
        const slot = panel.querySelector(`[data-account-invite="${proxy.id}"]`);
        if (slot) {
          const row = linkRow(url, 'Ссылка-приглашение');
          slot.replaceChildren(row);
          await copyLink(row.querySelector('input'), visible);
        }
      })));
    }
    for (const seat of occupied) {
      const row = element('div', 'account-row account-seat');
      const caption = element('span', 'account-copy', seat.name || handle(seat) || 'Участник');
      if (seat.name && seat.username) caption.append(element('span', 'muted small', ` ${handle(seat)}`));
      row.append(caption);
      if (!seat.you && seat.tg_id !== ownId && Number.isSafeInteger(seat.tg_id)) {
        const revoke = action('Забрать доступ', () => {
          if (busy || !confirm(`Забрать доступ у ${caption.textContent}?`)) return;
          run('Обновляю команду…', async visible => {
            await invoke('account_team_revoke', { tgId: seat.tg_id });
            await refreshAccount();
            if (visible()) say('Доступ закрыт');
          });
        });
        row.append(revoke);
      }
      card.append(row);
    }
    if (free > 0) {
      const forms = { one: 'свободное место', few: 'свободных места' };
      card.append(element('p', 'muted small account-vacancies', `${free} ${forms[plural.select(free)] || 'свободных мест'}`));
    }
    const slot = element('div', 'account-invite');
    if (Number.isSafeInteger(proxy.id)) {
      slot.dataset.accountInvite = proxy.id;
      if (invites.has(proxy.id)) slot.append(linkRow(invites.get(proxy.id), 'Ссылка-приглашение'));
    }
    card.append(slot);
    return card;
  }

  function renderOverview() {
    const me = acct.me;
    const name = me?.name?.trim();
    const username = handle(me);
    const guest = !acct.logged_in && !me;
    panel.classList.toggle('is-guest', guest);
    $('accountGuest').hidden = !guest;
    $('accountTitle').textContent = guest ? 'Вход в Antidex' : 'Аккаунт';
    setText($('accountName'), name || username || '');
    setText($('accountUsername'), name ? username : '');
    $('accountWho').hidden = guest || !(name || username);
    syncAvatar();
    renderSubscription(me);
    renderProxy(me);
    renderTeam(me);

    const devices = me?.devices;
    $('accountDevices').hidden = !Number.isInteger(devices);
    $('accountDeviceCount').textContent = Number.isInteger(devices)
      ? `Вход на ${devices} ${plural.select(devices) === 'one' ? 'компьютере' : 'компьютерах'}` : '';
    $('accountLogoutOthers').hidden = !(devices > 1);
    $('accountLogout').hidden = !acct.logged_in;
    $('accountRules').hidden = typeof window.openRulesMemo !== 'function';
    $('accountConnection').hidden = !!me;
    $('accountLogin').hidden = acct.logged_in;
    $('accountRetry').hidden = !acct.logged_in;
    setText($('accountConnectionNote'), acct.error || (acct.logged_in ? 'Нет связи с сервером' : ''));
    if (guest) showLoginStatus();
    else if (/^(Жду подтверждения|Открываю Telegram)/.test($('accountMessage').textContent)) say('Вход выполнен', 'ok');
    markBusy();
  }

  function showOverview(restoreFocus = false) {
    showScreen('Overview', 'Аккаунт');
    renderOverview();
    if (restoreFocus) {
      const button = $(returnFocus);
      (button && !button.hidden ? button : $('accountClose')).focus();
    }
  }

  function showCountries() {
    if (busy) return;
    returnFocus = 'accountChangeCountry';
    showScreen('Country', 'Выбери страну прокси');
    const count = renderCountryChoices($('accountCountryList'), country => run('Выдаю прокси…', async visible => {
      await chooseCountry(country);
      if (visible()) showOverview(true);
    }), subscriptionCountry(acct.me));
    if (!count) say('Свободных мест пока нет.');
  }

  function selectedOffer() {
    const checked = $('accountOffers').querySelector(':checked');
    return offers.find(offer => offer.id === checked?.value);
  }

  function renderPurchaseCountry(offer, proxies, refreshOptions) {
    const me = acct.me;
    const waiting = proxyWaitingText(me);
    setText($('accountPurchaseWaitlist'), waiting);
    const picker = $('accountPurchaseCountry');
    const choices = offer?.countries;
    const row = $('accountPurchaseCountryRow');
    row.hidden = !!waiting || !Array.isArray(choices);
    if (row.hidden) {
      picker.disabled = true;
      return true;
    }
    const owned = offer.id === 'team' ? me?.team?.proxies || [] : [];
    const current = subscriptionCountry(me) || isoCountry(owned[0]?.country);
    const sticky = me?.proxy?.kind === planKinds[offer.id] && me?.team?.role !== 'member';
    const locked = owned.length > 0;
    picker.disabled = locked;
    if (refreshOptions) {
      const selected = picker.value;
      const options = choices.filter(entry => !locked || isoCountry(entry.country) === current);
      if (current && sticky && !options.some(entry => isoCountry(entry.country) === current)) {
        options.unshift({ country: current, free: 0, instant: false });
      }
      const placeholder = new Option('Выбери страну', '');
      placeholder.disabled = true;
      picker.replaceChildren(placeholder);
      for (const entry of options) {
        const code = isoCountry(entry.country);
        if (!code) continue;
        const retained = code === current && sticky;
        const needed = offer.id === 'team' ? proxies - (code === current ? owned.length : 0) : 1;
        const instant = (retained && (offer.id !== 'team' || needed <= 0)) || (entry.instant && entry.free >= needed);
        const status = instant ? 'есть место' : 'подберём за 20–60 мин';
        picker.add(new Option(`${countryName(code) || code} · ${status}`, code));
      }
      picker.value = [selected, current].find(code => code && options.some(entry => isoCountry(entry.country) === code)) || '';
    }
    const flag = $('accountPurchaseFlag');
    flag.hidden = !picker.value;
    if (flag.dataset.flag !== picker.value) setFlag(flag, picker.value);
    picker.title = picker.selectedOptions[0]?.textContent || '';
    return !!picker.value;
  }

  function updatePayment(refreshOptions = true) {
    const offer = selectedOffer();
    const team = offer?.id === 'team';
    const count = $('accountProxyCount');
    $('accountProxyQuantity').hidden = count.disabled = !team;
    const proxies = team ? count.valueAsNumber : 1;
    const valid = Number.isSafeInteger(proxies) && proxies >= 1 && proxies <= 20;
    const total = valid && proxies > 1 ? offer.price_rub * proxies : 0;
    const countryReady = renderPurchaseCountry(offer || offers[0], proxies, refreshOptions);
    const pay = $('accountPay');
    pay.disabled = !offer || !valid || !countryReady;
    pay.textContent = total ? `Оплатить · ${numberFormat.format(total)} ₽` : 'Оплатить';
    pay.title = team && !valid ? 'Число прокси — от 1 до 20' : '';
  }

  function renderOffers(selected) {
    const list = $('accountOffers');
    list.replaceChildren();
    for (const offer of offers) {
      const row = element('label', 'account-offer');
      const choice = document.createElement('input');
      choice.type = 'radio';
      choice.name = 'account-plan';
      choice.value = offer.id;
      choice.checked = offer.id === selected;
      row.append(choice, element('span', 's-title', offer.name), element('span', 'muted small', daysText(offer.days)),
        element('span', 'account-price', `${numberFormat.format(offer.price_rub)} ₽${offer.id === 'team' ? ' / прокси' : ''}`));
      list.append(row);
    }
    $('accountPayForm').hidden = !offers.length;
    updatePayment();
  }

  let renewMode = false;
  let proxyCountEdited = false;

  async function showPlans(button, renew = false, title = button.textContent) {
    if (busy) return;
    const me = acct.me;
    renewMode = renew;
    proxyCountEdited = false;
    returnFocus = button.id;
    showScreen('Plans', title);
    const request = viewRequest;
    const visible = () => panel.open && request === viewRequest;
    $('accountPayForm').hidden = true;
    $('accountOpenBot').hidden = true;
    $('accountPaymentLink').replaceChildren();
    $('accountPurchaseCountry').replaceChildren();
    $('accountProxyCount').value = me?.team_proxies || me?.team?.proxies?.length || 1;
    say('Загружаю тарифы…');
    try {
      const list = await invoke('account_plans');
      if (!visible()) return;
      if (list === null && me?.subscribe_url) {
        $('accountOpenBot').hidden = false;
        say('');
        return;
      }
      offers = (list || []).filter(offer => offer.id === 'start' ? offer.available === true : offer.available !== false);
      const id = renew ? me?.plan?.id : null;
      renderOffers(id === 'start' && !offers.some(offer => offer.id === 'start') ? 'pro' : id);
      say(offers.length ? '' : 'Нет доступных тарифов.');
    } catch (e) { if (visible()) say(e?.message || String(e), 'err'); }
  }

  $('accountRenew').onclick = event => showPlans(event.currentTarget, true);
  $('accountChangePlan').onclick = event => showPlans(event.currentTarget);
  $('accountPayForm').oninput = event => {
    if (event.target === $('accountProxyCount')) proxyCountEdited = true;
    updatePayment(event.target !== $('accountPurchaseCountry'));
  };
  $('accountPayForm').onsubmit = event => {
    event.preventDefault();
    const offer = selectedOffer();
    const rawProxies = offer?.id === 'team' ? $('accountProxyCount').valueAsNumber : 1;
    if ($('accountPay').disabled || !offer || !Number.isSafeInteger(rawProxies) || rawProxies < 1) return;
    // On Team renewal without explicit edit, omit `proxies` so the server preserves paid quota (#224).
    const proxies = offer.id === 'team' && renewMode && !proxyCountEdited ? null : rawProxies;
    const selected = $('accountPurchaseCountry').value;
    const country = isoCountry(acct.me?.waitlist?.country)
      || (offer.countries?.some(entry => isoCountry(entry.country) === selected) ? selected : null);
    run('Готовлю ссылку на оплату…', async visible => {
      let url;
      try { url = await invoke('account_pay', { plan: offer.id, proxies, country }); }
      catch (e) {
        const code = String(e?.message || e);
        if (code === 'consent_required') {
          if (visible()) {
            if (acct.me?.subscribe_url) $('accountOpenBot').hidden = false;
            say('Перед оплатой нужно принять условия сервиса в Telegram-боте.', 'err');
          }
          return;
        }
        if (code === 'team_has_members') {
          if (visible()) say('На прокси, которые хочешь убрать, сидят люди. Сначала забери у них доступ.', 'err');
          return;
        }
        const countryError = {
          country_required: 'Выбери страну.',
          bad_country: 'Эта страна сейчас недоступна.',
          team_country: 'При продлении страна команды сохраняется.',
        }[code];
        if (countryError) {
          if (visible()) say(countryError, 'err');
          return;
        }
        if (code !== 'start_used') throw e;
        if (!visible()) return;
        offers = offers.filter(plan => plan.id !== 'start');
        renderOffers();
        say('Тариф Start уже использован.', 'err');
        return;
      }
      if (!visible()) return;
      if (url) {
        $('accountPayForm').hidden = true;
        const row = linkRow(url, 'Ссылка на оплату');
        $('accountPaymentLink').replaceChildren(row);
        row.querySelector('button').focus();
        say('Не удалось открыть браузер. Скопируй ссылку.', 'err');
      } else panel.close();
    });
  };

  $('accountOpenBot').onclick = () => run('Открываю оплату…', async visible => {
    await invoke('open_subscribe');
    if (visible()) panel.close();
  });
  $('accountLogoutOthers').onclick = () => {
    if (busy || !confirm('Выйти из аккаунта на остальных компьютерах?')) return;
    run('Завершаю сеансы…', async visible => {
      await invoke('account_logout_others');
      await refreshAccount();
      if (visible()) say('На остальных компьютерах выполнен выход');
    });
  };
  $('accountLogout').onclick = () => {
    if (busy || !confirm('Выйти из аккаунта Antidex на этом компьютере?')) return;
    run('Выхожу…', async visible => {
      await logoutAccount();
      if (visible()) panel.close();
    });
  };
  // the dialog stays open while Telegram confirms: it shows the status and turns into the account when signed in
  function showLoginStatus() {
    const waiting = loginWaiting();
    say(loginNote, loginKind);
    $('accountLogin').querySelector('span').textContent = waiting ? 'Открыть Telegram ещё раз' : 'Войти через Telegram';
  }
  $('accountLogin').onclick = () => startLogin();
  document.addEventListener('app:login-status', () => { if (panel.open && panel.classList.contains('is-guest')) showLoginStatus(); });
  $('accountRetry').onclick = refreshAccount;
  $('accountSupport').onclick = () => { panel.close(); openSupport(current?.id); };
  $('accountRules').onclick = () => { panel.close(); window.openRulesMemo?.(); };
  $('accountBack').onclick = () => showOverview(true);
  $('accountClose').onclick = () => panel.close();

  // App-wide chat shortcuts and attachment paste handlers should not see account input.
  panel.addEventListener('keydown', event => event.stopPropagation());
  panel.addEventListener('paste', event => event.stopPropagation());

  function openAccount() {
    invites.clear();
    showOverview();
    panel.showModal();
  }
  trigger.onclick = () => {
    openAccount();
    if (acct.logged_in) refreshAccount();
  };
  window.openAccountSetup = async () => {
    openAccount();
    const request = viewRequest;
    await refreshAccount();
    if (!panel.open || request !== viewRequest || !acct.me) return;
    if (!acct.me.active) showPlans($('accountRenew'), false, 'Выбрать тариф');
    else if (!acct.me.waitlist && !subscriptionCountry(acct.me)) showCountries();
  };
  panel.addEventListener('close', () => {
    if (panel.open) return;
    if (document.activeElement === document.body || panel.contains(document.activeElement)) trigger.focus({ preventScroll: true });
    invites.clear();
    $('accountTeam').replaceChildren();
    $('accountPaymentLink').replaceChildren();
  });
  sidebarAvatar.addEventListener('app:account-avatar', () => { if (panel.open) syncAvatar(); });
  document.addEventListener('app:account-changed', () => {
    if (!panel.open) return;
    if (screen === 'Overview') renderOverview();
    else if (!acct.logged_in || (screen === 'Country' && acct.me?.waitlist)) showOverview();
    else if (screen === 'Plans' && !$('accountPayForm').hidden) updatePayment();
  });
})();
