// «Краткий экскурс»: three short steps after the first sign-in (after the rules), and again from Settings or the
// home screen. The main point: accounts live in the Antidex browser, programs go through the proxy with strict mode.
(() => {
  const SEEN = 'tourSeen';
  const STEPS = [
    { icon: 'globe', title: 'Аккаунты — только через браузер Antidex',
      text: 'Claude, ChatGPT, Google и почту открывай в браузере Antidex. У него свой отпечаток, IP и часовой пояс профиля, поэтому сервис каждый раз видит один и тот же компьютер из одной страны. Обычный Chrome выдаёт твой настоящий компьютер.' },
    { icon: 'layout-grid', title: 'Программы — через прокси и строгий режим',
      text: 'Cursor, VS Code, Claude Desktop и терминал запускай из раздела «Программы». Включи «Строгий режим»: без Antidex у программы не будет сети, а значит и утечек твоего адреса.' },
    { icon: 'shield-check', title: 'Antidex работает в трее',
      text: 'На главном экране сразу видно, всё ли в порядке. Крестик прячет окно в трей, защита остаётся. В меню трея есть «Открыть браузер» и «Проверить IP».' },
  ];
  let step = 0;
  const modal = $('tourModal');

  function show(i) {
    step = Math.max(0, Math.min(STEPS.length - 1, i));
    const s = STEPS[step];
    $('tourIcon').innerHTML = uiIcon(s.icon);
    $('tourTitle').textContent = s.title;
    $('tourText').textContent = s.text;
    [...$('tourDots').children].forEach((dot, k) => dot.classList.toggle('on', k === step));
    $('tourBack').hidden = step === 0;
    const last = step === STEPS.length - 1;
    $('tourNext').textContent = last ? 'Открыть браузер Antidex' : 'Дальше';
    $('tourSkip').textContent = last ? 'Готово' : 'Пропустить';
  }
  function open() {
    show(0);
    modal.hidden = false;
    localStorage.setItem(SEEN, '1');
  }
  function close() { modal.hidden = true; }

  $('tourNext').onclick = () => {
    if (step < STEPS.length - 1) { show(step + 1); $('tourNext').focus(); return; }
    close();
    showTab('profile');
    $('homeBrowser').click();
  };
  $('tourBack').onclick = () => { show(step - 1); (step ? $('tourBack') : $('tourNext')).focus(); };
  $('tourSkip').onclick = close;
  modal.addEventListener('keydown', event => {
    if (event.key === 'ArrowRight' && step < STEPS.length - 1) { event.preventDefault(); show(step + 1); }
    else if (event.key === 'ArrowLeft' && step > 0) { event.preventDefault(); show(step - 1); }
  });
  document.querySelectorAll('[data-tour-open]').forEach(button => button.onclick = open);
  $('homeTour').onclick = open;

  // once, after the first sign-in: when the rules memo (it comes first) is closed and nothing else is open
  function maybeOpen() {
    if (localStorage.getItem(SEEN) || !acct.logged_in || openOverlay() || document.querySelector('dialog:modal')) return;
    if (!localStorage.getItem('rulesMemoSeen')) return;
    open();
  }
  document.addEventListener('app:account-changed', () => setTimeout(maybeOpen, 300));
  new MutationObserver(() => { if ($('rulesMemo').hidden) setTimeout(maybeOpen, 300); })
    .observe($('rulesMemo'), { attributes: true, attributeFilter: ['hidden'] });
  setTimeout(maybeOpen, 800);   // the account may have loaded before this script ran
  window.antidexTour = { open };
})();
