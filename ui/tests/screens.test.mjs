import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createOfflineSsrServer } from './offlineSsr.mjs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

let vite, store, sample;
before(async () => {
  vite = await createOfflineSsrServer();
  const { api } = await vite.ssrLoadModule('/src/api.ts');
  sample = await api.getState();
  store = (await vite.ssrLoadModule('/src/store.ts')).useZhubStore;
});
after(async () => { await vite?.close(); });

async function render(name, lang, state, props = {}) {
  // React's server renderer reads Zustand's initial snapshot.
  Object.assign(store.getInitialState(), {state, lang, loading: false});
  const mod = await vite.ssrLoadModule(`/src/pages/${name}Page.tsx`);
  return renderToStaticMarkup(createElement(mod[name + 'Page'], props));
}

for (const lang of ['ru', 'en']) {
  for (const name of ['Home', 'Apps', 'Games', 'Services', 'Strategies', 'Settings',
                      'Telegram', 'Vpn', 'ZapretConfig', 'History']) {
    test(`${name} screen renders in ${lang}`, async () => {
      const state = structuredClone(sample);
      state.ui_prefs.language = lang;
      const html = await render(name, lang, state);
      assert.ok(html.length > 100, 'screen was empty');
      assert.doesNotMatch(html, />undefined<|>NaN</);
    });
  }
  test(`${lang} VPN component notices disappear after installation`, async () => {
    const state = structuredClone(sample);
    state.mode = 'off';
    state.profiles = [
      {kind: 'amneziawg', id: '0', name: 'Lab 0', server: 'example.org', port: 443, ping: null, native_only: true},
      {kind: 'amneziawg', id: '1', name: 'Lab 1', server: 'example.org', port: 443, ping: null, native_only: false},
      {kind: 'wireguard', id: '2', name: 'Lab 2', server: 'example.org', port: 443, ping: null},
    ];
    const caps = state.capabilities;
    Object.assign(caps, {amneziawg_found:false, singbox_found:true});
    const html = await render('Vpn',lang,state,{defaultExpanded:true});
    assert.equal(html.match(/role="status"/g)?.length, 1);
    assert.match(html, /status-warn/);
    const prefix = lang === 'ru' ? 'Требуется' : 'Requires';
    assert.ok(html.includes(prefix + ' AmneziaWG'));
    Object.assign(caps, {amneziawg_found:true});
    const ready = await render('Vpn',lang,state,{defaultExpanded:true});
    assert.ok(!ready.includes('role="status"'));
    assert.ok(!ready.includes(prefix + ' AmneziaWG'));
  });
}

for (const platform of ['windows', 'linux']) {
  for (const lang of ['ru', 'en']) {
    test(platform + ' merged network controls in ' + lang, async () => {
      const state = structuredClone(sample);
      state.platform = platform;
      state.ui_prefs.language = lang;
      state.domain_rules = [{domain_suffix: 'shop.example.org', route: 'vpn', source: 'auto_fix'}];
      state.watchlist = [];
      state.custom_domains = ['youtube.com'];
      state.site_fix_decisions = [{watch_id: 'catalog:' + state.catalog[0].id, domain: state.catalog[0].domains[0],
        status: 'cooldown', reason: 'Auto-fix rolled back by user', manual_pin: true}];
      state.combined_pending = true;
      state.mode = 'combined';
      const services = await render('Services', lang, state);
      assert.ok(services.includes(lang === 'ru' ? 'Каталог' : 'Catalog'));
      assert.ok(services.includes(lang === 'ru' ? 'Проверка адреса' : 'Quick check'));
      assert.ok(services.includes(lang === 'ru' ? 'Наблюдение' : 'Monitoring'));
      assert.ok(!services.includes('Site Doctor'));
      assert.ok(!services.includes('class="net-custom-domains"'));
      assert.ok(services.includes((lang==='ru'?'Подробности ':'Details for ') + state.catalog[0].name));
      assert.ok(services.includes(lang === 'ru' ? 'Вы отменили последнее исправление' : 'You rolled back the last fix'));
      const apps = await render('Apps', lang, state);
      assert.ok(apps.includes('shop.example.org'));
      assert.ok(apps.includes(lang === 'ru' ? 'Автофикс' : 'Auto-fix'));
      const settings = await render('Settings', lang, state);
      assert.ok(settings.includes(lang === 'ru' ? 'Восстановить сеть' : 'Recover network'));
      const home = await render('Home', lang, state);
      assert.ok(home.includes(lang === 'ru' ? 'Прокси Telegram' : 'Telegram Proxy') || home.includes('Telegram'));
      assert.ok(!home.includes(lang === 'ru' ? 'Что запускать автоматически' : 'Auto-start components'));
      assert.ok((await render('Telegram', lang, state)).includes('TeleDrive'));
    });
  }
}

for (const lang of ['ru', 'en']) {
  test('Phone sharing uses a LAN address in ' + lang, async () => {
    const state = structuredClone(sample);
    Object.assign(state.tg_proxy, {
      running: true, host: '0.0.0.0', lan_ip: '192.168.1.8',
      lan_tme_link: 'https://t.me/proxy?server=192.168.1.8&port=1443'
    });
    const screen = await render('Telegram', lang, state);
    assert.ok(screen.includes(lang === 'ru' ? 'Ссылка для телефона' : 'Phone link'));
    assert.ok(screen.includes('192.168.1.8'));
    assert.ok(screen.includes('iPhone'));
  });

  test('TeleDrive shows an actionable collapsed bridge without leaking the config in ' + lang, async () => {
    const state = structuredClone(sample);
    const tg = state.tg_proxy;
    tg.running = false;
    tg.settings.tele2drive_bridge = true;
    tg.tele2drive = {state:'off', detail:'TG WS Proxy is disabled', config_path:'/private/test.json', listener_ok:false};
    const screen = await render('Telegram', lang, state);
    assert.ok(screen.includes('aria-controls="drive-settings"'));
    assert.ok(screen.includes(lang === 'ru' ? 'Прокси выключен' : 'Proxy off'));
    assert.ok(!screen.includes('/private/test.json'));
    tg.running = true;
    tg.tele2drive.state = 'conflict';
    const conflict = await render('Telegram', lang, state);
    assert.ok(conflict.includes(lang === 'ru' ? 'Конфликт настроек' : 'Config conflict'));
    tg.tele2drive.state = 'published';
    tg.tele2drive.listener_ok = true;
    const ready = await render('Telegram', lang, state);
    assert.ok(ready.includes(lang === 'ru' ? 'Мост готов' : 'Bridge ready'));
  });
}

test('Boot status lives in History independently from current Zapret', async () => {
  const state = structuredClone(sample);
  state.boot_report = {mode:'off',zapret_raised:false,created_at:1700000000,detail:'Zapret suppressed by manual off this boot',vpn_domains:[],monitored_total:12,monitored_ok:12,auto_fixes:0};
  state.mode = 'off';
  state.zapret_active = false;
  const history = await render('History', 'ru', state);
  assert.ok(history.includes('Отчёт последнего запуска'));
  assert.ok(history.includes('Zapret выключили вручную'));
});

test('startup settings distinguish VPN-only from combined mode', async () => {
  const state = structuredClone(sample);
  state.startup_vpn_profile = state.profiles[0].id;
  state.zapret_on_boot = false;
  const vpn = await render('Settings', 'ru', state);
  assert.ok(vpn.includes('Автозапуск VPN') && vpn.includes('Профиль для автозапуска'));
  assert.ok(vpn.includes('>VPN<'));
  state.zapret_on_boot = true;
  const both = await render('Settings', 'ru', state);
  assert.ok(both.includes('>Zapret + VPN<'));
  const services = await render('Services', 'ru', state);
  assert.ok(!services.includes('id="watch-help"'));
});

test('custom sites have a single catalog row and share probe results with its details', async () => {
  const state = structuredClone(sample);
  const item = {id:'user-virustotal.com', name:'VirusTotal', source:'user-site',
    domains:['virustotal.com','www.virustotal.com'], checks:['https://virustotal.com/','https://www.virustotal.com/']};
  state.custom_domains = [item.domains[0]];
  state.catalog.push(item);
  const probes = state.results[item.id] = item.checks.map((url,i)=>({url,ok:true,ms:402+i,status:i?200:302}));
  const html = await render('Services','ru',state);
  assert.equal(html.split('>VirusTotal<').length-1,1);
  // The catalog summarizes the slowest successful endpoint.
  assert.ok(html.includes('403 мс') && !html.includes('domain-row'));
  const {ServiceDetails,CustomDomains} = await vite.ssrLoadModule('/src/pages/CustomDomains.tsx');
  const form = renderToStaticMarkup(createElement(CustomDomains,{onAdded:()=>{}}));
  assert.ok(!form.includes('virustotal.com') && !form.includes('Проверить все'));
  const details = renderToStaticMarkup(createElement(ServiceDetails,{item,probes}));
  assert.ok(details.includes('HTTP 302') && details.includes('402 мс') && details.includes('403 мс'));
  assert.ok(details.includes('www.virustotal.com') && details.includes('Удалить сайт'));
});

test('adding a checked site reuses diagnostics and deleting it needs one save', async () => {
  const {api} = await vite.ssrLoadModule('/src/api.ts');
  const {addSite} = await vite.ssrLoadModule('/src/pages/CustomDomains.tsx');
  const previous = store.getState();
  const saved = [api.runCheck, api.diagnoseSite];
  let probes = 0;
  api.runCheck = api.diagnoseSite = async () => { probes++; throw Error('unexpected probe'); };
  try {
    store.setState({state:await api.getState(), loading:false, lang:'ru', showToast:()=>{}});
    const host = 'review.example';
    await addSite(host, true, {url:'https://review.example/', related:[{url:'https://api.review.example/'}]});
    const state = store.getState().state;
    assert.ok(state.catalog.some(c=>c.domains.includes('api.review.example')));
    assert.ok(state.watchlist.some(e=>e.catalog_id==='user-'+host));
    await addSite(host,true);
    assert.equal(probes,0);
    const next = await api.saveWatchlist(state.watchlist.filter(e=>e.catalog_id!=='user-'+host),[host]);
    assert.ok(!next.custom_domains.includes(host));
    assert.ok(!next.catalog.some(c=>c.id==='user-'+host));
  } finally { store.setState(previous); [api.runCheck,api.diagnoseSite] = saved; }
});

test('update bubble identifies the release and offers an in-app update in settings', async () => {
  const state = structuredClone(sample);
  state.updates.zhub_latest = 'v1.2.4';
  state.updates.zhub_installable_tag = 'v1.2.4';
  state.updates.zhub_update_available = true;
  const settings = await render('Settings','ru',state);
  const {UpdateBubble} = await vite.ssrLoadModule('/src/components/UpdateBubble.tsx');
  const bubble = () => renderToStaticMarkup(createElement(UpdateBubble));
  assert.ok(settings.includes('Обновить ZHub'));
  assert.ok(bubble().includes('v1.2') && bubble().includes('проверяем файл'));
  state.updates.zhub_update_available = false;
  assert.equal(bubble(),'');
});

test('discovery without a verified matching installer never offers installation', async () => {
  const {UpdateBubble} = await vite.ssrLoadModule('/src/components/UpdateBubble.tsx');
  for (const verified of [undefined, null, 'v1.2.3']) {
    const state = structuredClone(sample);
    Object.assign(state.updates, {zhub_latest: 'v1.2.4', zhub_update_available: true});
    if (verified === undefined) delete state.updates.zhub_installable_tag;
    else state.updates.zhub_installable_tag = verified;
    const settings = await render('Settings', 'en', state);
    assert.ok(settings.includes('v1.2.4'), 'keep the release notice');
    assert.ok(!settings.includes('Update ZHub'), 'do not promise installation');
    assert.ok(settings.includes('Open release'), 'allow access to the official release page');
    assert.equal(renderToStaticMarkup(createElement(UpdateBubble)), '', 'do not prepare a package');
  }
});

test('Fixes is a standalone Beta page and preserves the Zapret tab', async () => {
  const { Sidebar } = await vite.ssrLoadModule('/src/components/Sidebar.tsx');
  const previous = store.getState();
  const initial = { ...store.getInitialState() };
  try {
    previous.setZapretTab('config');
    store.getState().setPage('games');
    assert.equal(store.getState().activePage, 'games');
    assert.equal(store.getState().zapretTab, 'config');
    for (const [lang, routing, fixes] of [['ru', 'Маршрутизация', 'Фиксы'], ['en', 'Routing', 'Fixes']]) {
      Object.assign(store.getInitialState(), { state: sample, lang, activePage: 'games', loading: false });
      const html = renderToStaticMarkup(createElement(Sidebar));
      const buttons = html.match(/<button[^>]*>.*?<\/button>/gs) ?? [];
      const active = buttons.filter(b => b.includes('aria-current="page"'));
      assert.equal(active.length, 1);
      assert.ok(active[0].includes(fixes) && active[0].includes('Beta'));
      assert.ok(buttons[buttons.indexOf(active[0]) - 1]?.includes(routing));
    }
    store.getState().syncPageFromHistory('strategies');
    store.getState().syncPageFromHistory('games');
    assert.equal(store.getState().zapretTab, 'strategies');
  } finally {
    Object.assign(store.getInitialState(), initial);
    store.setState(previous, true);
  }
});

test('ZapretHubPage and AddressCheck render cleanly in ru and en', async () => {
  for (const lang of ['ru', 'en']) {
    const state = structuredClone(sample);
    state.ui_prefs.language = lang;
    Object.assign(store.getInitialState(), { state, lang, loading: false, zapretTab: 'strategies' });
    const hub = await vite.ssrLoadModule('/src/pages/ZapretHubPage.tsx');
    const hubHtml = renderToStaticMarkup(createElement(hub.ZapretHubPage, {}));
    assert.doesNotMatch(hubHtml, />(Фиксы|Fixes)</);
    assert.ok(hubHtml.length > 100);
    assert.doesNotMatch(hubHtml, />undefined<|>NaN</);

    const addr = await vite.ssrLoadModule('/src/pages/AddressCheck.tsx');
    const addrHtml = renderToStaticMarkup(
      createElement(addr.AddressCheck, { ru: lang === 'ru', onOpenServices: () => {} }),
    );
    assert.ok(addrHtml.length > 50);
    assert.doesNotMatch(addrHtml, />undefined<|>NaN</);
  }
});

test('CustomDomains renders safely when related probe URL is malformed', async () => {
  const state = structuredClone(sample);
  state.ui_prefs.language = 'ru';
  Object.assign(store.getInitialState(), { state, lang: 'ru', loading: false });
  const mod = await vite.ssrLoadModule('/src/pages/CustomDomains.tsx');
  const html = renderToStaticMarkup(createElement(mod.CustomDomains, { onClose: () => {} }));
  assert.ok(html.length > 50);
  assert.doesNotMatch(html, />undefined<|>NaN</);
});

test('GamesPage renders Twitch 1080p hybrid modes cleanly in ru and en', async () => {
  for (const lang of ['ru', 'en']) {
    for (const mode of ['off', 'vpn', 'sni_proxy']) {
      const state = structuredClone(sample);
      state.ui_prefs.language = lang;
      state.game_settings.twitch_1080p_mode = mode;
      state.game_settings.geo_services = mode === 'off' ? [] : ['twitch_1080p'];
      state.game_settings.twitch_sni_active_ip = mode === 'sni_proxy' ? '143.20.64.192' : null;
      state.game_settings.twitch_sni_last_ms = mode === 'sni_proxy' ? 94 : null;
      state.mode = 'combined';
      const html = await render('Games', lang, state);
      assert.ok(html.includes(lang === 'ru' ? '>Проверка доступности<' : '>Connectivity test<'));
      assert.ok(html.includes(lang === 'ru' ? '>Проверить сейчас<' : '>Test now<'));
      assert.ok(html.includes('>Beta<'));
      assert.ok(html.includes('>Zapret 2<'));
      const dependency = mode === 'off' ? (lang === 'ru' ? 'VPN или SNI' : 'VPN or SNI')
        : mode === 'vpn' ? 'VPN + Zapret' : (lang === 'ru' ? 'VPN не требуется' : 'No VPN required');
      assert.ok(html.includes('>' + dependency + '<'), dependency);
      assert.ok(html.includes('Twitch 1080p'));
      if (mode === 'sni_proxy') {
        assert.ok(html.includes('143.20.64.192'));
        assert.ok(html.includes(lang === 'ru' ? 'Настройки SNI-прокси' : 'SNI proxy settings'));
        assert.ok(
          !html.includes(
            lang === 'ru'
              ? 'Автоподбор (или свой IPv4 / IPv6)'
              : 'Auto-select (or custom IPv4 / IPv6)',
          ),
          'SNI proxy input should be collapsed by default',
        );
      }
      assert.doesNotMatch(html, />undefined<|>NaN</);
    }

    for (const mode of ['vpn', 'sni_proxy']) {
      const state = structuredClone(sample);
      state.ui_prefs.language = lang;
      state.game_settings.twitch_1080p_mode = mode;
      state.game_settings.geo_services = [];
      state.game_settings.twitch_sni_active_ip = null;
      state.game_settings.twitch_sni_last_ms = null;
      const html = await render('Games', lang, state);
      assert.ok(html.includes(lang === 'ru' ? 'Выберите сервисы' : 'Select services'));
      assert.match(html, /aria-pressed="false"[^>]*>[\s\S]{0,260}Twitch 1080p/);
      assert.doesNotMatch(html, />undefined<|>NaN</);
    }
  }
});

test('auto-check and auto-strategy disclosure moved from Services to Strategies', async () => {
  for (const lang of ['ru', 'en']) {
    const state = structuredClone(sample);
    state.ui_prefs.language = lang;
    const strategies = await render('Strategies', lang, state);
    const services = await render('Services', lang, state);
    const title = lang === 'ru' ? 'Автопроверка и автоподбор стратегии' : 'Auto-check &amp; auto-strategy';
    assert.ok(strategies.includes(title), `Strategies missing ${title}`);
    assert.ok(!services.includes(title), `Services should not contain ${title}`);
    assert.ok(strategies.includes(lang === 'ru' ? 'Точечный тест' : 'Targeted scan'));
    assert.ok(strategies.includes(lang === 'ru' ? 'Копировать отчёт' : 'Copy report'));
  }
});

test('GamesPage renders geo-bypass bundles and YouTube CDN button cleanly in ru and en', async () => {
  for (const lang of ['ru', 'en']) {
    const state = structuredClone(sample);
    state.ui_prefs.language = lang;
    state.game_settings.geo_services = ['ai_bundle'];
    state.game_settings.game_profile = 'gv2';
    const html = await render('Games', lang, state);
    assert.ok(html.includes('Twitch 1080p'));
    assert.ok(html.includes(lang === 'ru' ? 'AI-сервисы' : 'AI services'));
    assert.ok(html.includes('Spotify'));
    assert.ok(html.includes('Xbox Live'));
    assert.ok(html.includes(lang === 'ru' ? 'Тест YouTube CDN' : 'Test YouTube CDN'));
    assert.doesNotMatch(html, />undefined<|>NaN</);
    // Also verify empty geo_services (Twitch unchecked) renders cleanly
    state.game_settings.geo_services = [];
    const emptyHtml = await render('Games', lang, state);
    assert.ok(emptyHtml.includes(lang === 'ru' ? 'Обход геоблокировок' : 'Geo-bypass'));
    assert.doesNotMatch(emptyHtml, />undefined<|>NaN</);
  }
});

test('StrategiesPage renders safely with null state before hydrating', async () => {
  const empty = await render('Strategies', 'ru', null);
  assert.equal(empty, '');
  const state = structuredClone(sample);
  state.ui_prefs.language = 'ru';
  const full = await render('Strategies', 'ru', state);
  assert.ok(full.includes('Автопроверка и автоподбор стратегии'));
});

test('VpnPage renders single WARP Generator button without free labels in ru and en', async () => {
  for (const lang of ['ru', 'en']) {
    const state = structuredClone(sample);
    state.ui_prefs.language = lang;
    const html = await render('Vpn', lang, state);
    assert.ok(html.includes(lang === 'ru' ? 'Генератор WARP' : 'WARP Generator'));
    assert.ok(!html.includes('>WARP<'));
    assert.ok(!html.includes('бесплатно'));
    assert.ok(!html.includes('Create free WARP'));
    assert.doesNotMatch(html, />undefined<|>NaN</);
  }
});

test('AppsPage renders app name and path in separate stacked rows', async () => {
  const state = structuredClone(sample);
  state.ui_prefs.language = 'ru';
  state.combined_rules = [{ process: 'PioneerGame.exe', route: 'direct' }];
  const html = await render('Apps', 'ru', state);
  assert.ok(html.includes('flex-col gap-0.5'));
  assert.ok(html.includes('PioneerGame.exe'));
  assert.doesNotMatch(html, />undefined<|>NaN</);
});

test('WARP reports ICMP and engine state separately from tunnel verification', async () => {
  const state = structuredClone(sample);
  state.capabilities.singbox_found = true;
  state.profiles = [{id:'warp-awg-fixture', kind:'wireguard', name:'WARP test',
    server:'192.0.2.1', port:1234, ping:{ok:true, ms:10, error:'', tested_at:0}}];
  for (const lang of ['en', 'ru']) {
    state.mode = 'off';
    state.active_profile = null;
    const idle = await render('Vpn', lang, state, {defaultExpanded: true});
    assert.ok(idle.includes('ICMP'));
    const unverified = lang === 'ru' ? '\u0422\u0443\u043d\u043d\u0435\u043b\u044c WARP \u043d\u0435 \u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d' : 'WARP tunnel not verified';
    assert.ok(!idle.includes(unverified));
    state.mode = 'vpn';
    state.active_profile = state.profiles[0].id;
    const active = await render('Vpn', lang, state, {defaultExpanded: true});
    assert.ok(active.includes(unverified));
    assert.ok((await render('Home', lang, state)).includes(unverified));
    state.profiles[0].ping = null;
    assert.ok((await render('Vpn', lang, state, {defaultExpanded: true})).includes(unverified));
    state.profiles[0].ping = {ok:true, ms:10, error:'', tested_at:0};
  }
});

test('WARP store reports creation prerequisites and does not claim a handshake', async (ctx) => {
  const { api } = await vite.ssrLoadModule('/src/api.ts');
  const state = structuredClone(sample);
  state.ui_prefs.language = 'en';
  state.capabilities.singbox_found = false;
  state.mode = 'off';
  state.active_profile = null;
  const previous = store.getState();
  const notices = [];
  ctx.mock.method(api, 'generateWarpProfile', async () => state);
  ctx.mock.method(api, 'connectVpn', async () => ({ ...state, mode: 'vpn', active_profile: 'warp-fixture' }));
  try {
    store.setState({ state, lang: 'en', showToast: (text) => notices.push(text) });
    assert.equal(await store.getState().generateWarpProfile(), true);
    assert.match(notices.at(-1), /created.*install sing-box/);
    state.capabilities.singbox_found = true;
    await store.getState().generateWarpProfile();
    assert.doesNotMatch(notices.at(-1), /install/);
    await store.getState().connectVpn('warp-fixture');
    assert.match(notices.at(-1), /Client started.*WARP tunnel not verified/);
  } finally {
    store.setState(previous, true);
  }
});
test('MASQUE separates verified transport from reconnecting and ordinary WireGuard', async () => {
  const state = structuredClone(sample);
  state.capabilities.singbox_found = true;
  state.profiles = [{id:'warp-masque-test',kind:'masque',name:'WARP',server:'162.159.197.2',port:443,ping:null}];
  state.mode = 'vpn';
  state.active_profile = state.profiles[0].id;
  for (const [status, label] of [['h3','HTTP/3'],['h2','HTTP/2'],['reconnecting','Reconnecting WARP']]) {
    state.masque_status = status;
    for (const page of ['Vpn','Home']) {
      const html = await render(page,'en',state, page === 'Vpn' ? {defaultExpanded:true} : {});
      assert.ok(html.includes(label), page + ' ' + label);
      assert.equal(html.includes('Tunnel verified'), status !== 'reconnecting');
    }
  }
});

test('Zapret builder includes game ports only when selected and normalizes custom targets', async () => {
  const { buildZapret1Config, buildZapret1Import, buildZapret2Preset } = await vite.ssrLoadModule('/src/pages/ZapretConfigPage.tsx');
  for (const games of [false, true]) {
    const options = {
      targets: { youtube: true, discord: true, general: true, games, custom: true },
      method: 'multisplit_seqovl', fooling: 'none', fakePacket: 'tls_google',
      customDomainsRaw: 'https://Example.org/path,example.org,not-a-domain',
    };
    const first = buildZapret1Config(options);
    const second = buildZapret2Preset(options);
    assert.match(buildZapret1Import(first), /\/opt\/zapret\/files\/fake\//);
    assert.equal(first.nfqws_ports_udp.includes('1024-65535'), games);
    assert.equal(second.includes('%GameFilterTCP%'), games);
    assert.equal(second.includes('%GameFilterUDP%'), games);
    assert.equal(second.includes('ipset-all.txt'), games);
    assert.ok(first.rules.some(rule => rule.hostlist_domains === 'example.org'));
    assert.match(second, /--hostlist-domains=example\.org /);
    assert.doesNotMatch(second, /not-a-domain/);
  }
});
test('native updater honors the local Linux installation method before offering a download', async () => {
  const {UpdateBubble} = await vite.ssrLoadModule('/src/components/UpdateBubble.tsx');
  for (const [platform, method, note, native] of [
    ['linux','package_manager','Use your package manager to update this installation.',false],
    ['linux','manual','Update this copy manually.',false],
    ['linux','missing_pkexec','Install pkexec to enable in-app updates.',false],
    ['linux',undefined,'Update this copy manually.',false],
    ['linux','future_value','Update this copy manually.',false],
    ['linux','native','',true],
    ['windows','native','',true],
    ['windows',undefined,'',true],
    ['unknown','native','Update this copy manually.',false],
  ]) {
    const state = structuredClone(sample);
    state.platform = platform;
    Object.assign(state.updates, {zhub_latest:'v1.2.4', zhub_installable_tag:'v1.2.4', zhub_update_available:true});
    if (method === undefined) delete state.capabilities.app_update_method;
    else state.capabilities.app_update_method = method;
    const settings = await render('Settings','en',state);
    const bubble = renderToStaticMarkup(createElement(UpdateBubble));
    assert.equal(settings.includes('Update ZHub'),native, platform + ': ' + method);
    assert.equal(bubble.includes('v1.2.4'),native, 'never mount the downloader for ' + method);
    if (!native) {
      assert.ok(settings.includes(note),method);
      assert.ok(settings.includes('Open release'),method);
    }
  }
});

test('imported AWG offers an explicit VPN-only choice without silently changing active protection', async () => {
  const state = structuredClone(sample);
  state.profiles = [{kind: 'amneziawg', id: 'fixture', name: 'Local test', server: 'example.invalid', port: 51820, ping: null}];
  state.ui_prefs.language = 'en';
  Object.assign(state.capabilities, {amneziawg_found: true, singbox_found: true});
  for (const mode of ['zapret', 'combined']) {
    state.mode = mode;
    const html = await render('Vpn', 'en', state, {defaultExpanded: true});
    assert.ok(html.includes('VPN only (turn off Zapret)'));
  }
  state.mode = 'off';
  assert.ok(!(await render('Vpn', 'en', state, {defaultExpanded: true})).includes('VPN only (turn off Zapret)'));
  const {chooseVpnAction} = await vite.ssrLoadModule('/src/pages/VpnPage.tsx');
  assert.equal(chooseVpnAction('amneziawg','zapret',false), 'combined');
  assert.equal(chooseVpnAction('amneziawg','combined',true), 'vpn');
  assert.equal(chooseVpnAction('amneziawg','zapret',true), 'vpn');
  assert.equal(chooseVpnAction('amneziawg','off',false), 'vpn');
});

test('default VPN does not visually hide saved Direct application or domain exceptions', async () => {
  const state = structuredClone(sample);
  state.mode = 'off';
  state.combined_default_route = 'vpn';
  state.combined_rules = [{process:'saved-manual-fixture.exe',route:'direct'}];
  state.domain_rules = [{domain_suffix:'private-test.invalid', route:'direct',source:'manual'}];
  const html = await render('Apps','en',state);
  assert.match(html,/Saved Direct exceptions: 1 app, 1 domain/);
  assert.match(html,/saved-manual-fixture\.exe/);
  assert.match(html,/private-test\.invalid/);
  assert.ok(html.includes('aria-label="Set VPN for saved-manual-fixture.exe"'));
  assert.ok(html.includes('aria-label="Set VPN for private-test.invalid"'));
});

test('Home preserves the selected imported native AWG in combined view and explains actual compatibility', async () => {
  const state = structuredClone(sample);
  state.mode = 'off';
  state.combined_default_route = 'direct';
  state.profiles = [
    {id:'imported-fixture',name:'WARP imported fixture',kind:'amneziawg',native_only:true,server:'example.invalid',port:51820,ping:null},
    {id:'warp-generated-fixture',name:'Built in WARP fixture',kind:'wireguard',server:'example.invalid',port:51820,ping:null},
  ];
  state.combined_profile = 'imported-fixture';
  const init = store.getInitialState();
  const old = {homeTab:init.homeTab, combinedChoice:init.combinedChoice};
  try {
    Object.assign(init,{homeTab:'combined',combinedChoice:'imported-fixture'});
    const html = await render('Home','en',state);
    assert.match(html,/native VPN component support VPN-only/);
    assert.match(html,/Default route: Direct/);
    assert.match(html,/Set default route to VPN/);
  } finally { Object.assign(init,old); }
});

test('VPN page renders Favorites group at top and Home shows calm split-tunneling note when rules exist', async () => {
  const state = structuredClone(sample);
  state.mode = 'vpn';
  state.combined_default_route = 'direct';
  state.combined_rules = [{ process: 'firefox.exe', route: 'vpn' }];
  state.domain_rules = [{ domain_suffix: 'example.com', route: 'vpn', source: 'manual' }];
  state.profiles = [
    { id: 'fav-1', name: 'Germany Fast', kind: 'vless', server: '198.51.100.1', port: 443, ping: null },
    { id: 'other-2', name: 'Finland', kind: 'vless', server: '198.51.100.2', port: 443, ping: null },
  ];
  state.active_profile = 'fav-1';
  state.favorite_profiles = ['fav-1'];

  const vpnHtml = await render('Vpn', 'ru', state);
  assert.ok(vpnHtml.includes('Избранные'), 'Favorites group should appear on Vpn page');
  assert.ok(vpnHtml.includes('Germany Fast'), 'Favorited server should be expanded inside Favorites group');
  assert.ok(vpnHtml.includes('Убрать из избранного'), 'Star toggle should reflect favorited state');

  const homeHtml = await render('Home', 'ru', state);
  assert.ok(homeHtml.includes('Раздельная маршрутизация'), 'Home should render calm split-tunneling info');
  assert.ok(!homeHtml.includes('Направить трафик по умолчанию через VPN'), 'Home must not show one-click switch button when VPN rules exist');
});

test('AppsPage locks protected ZHub processes to Always direct without route selector', async () => {
  const state = structuredClone(sample);
  state.combined_rules = [{ process: 'zhub.exe', route: 'direct' }];
  const ruHtml = await render('Apps', 'ru', state);
  assert.ok(ruHtml.includes('Всегда напрямую'), 'RU locked badge should render for zhub.exe');
  assert.ok(!ruHtml.includes('role="radiogroup" aria-label="zhub.exe"'), 'zhub.exe must not render route selector');
  assert.ok(!ruHtml.includes('Set VPN for zhub.exe'), 'zhub.exe must not appear in Direct exceptions action list');

  const enHtml = await render('Apps', 'en', state);
  assert.ok(enHtml.includes('Always direct'), 'EN locked badge should render for zhub.exe');
  assert.ok(!enHtml.includes('role="radiogroup" aria-label="zhub.exe"'), 'zhub.exe must not render route selector in EN');
});

test('process exclusions need supported Windows Zapret 2, transfer checks are independent', async () => {
  const state = structuredClone(sample);
  state.platform = 'windows';
  state.zapret_engine = 'zapret2';
  state.zapret_install.v2_version = 'v1.0.9';
  state.game_settings.excluded_processes = ['example-game.exe'];
  const html = await render('Games', 'ru', state);
  assert.ok(html.includes('example-game.exe'));
  assert.ok(html.includes('Имя процесса'));
  assert.ok(html.includes('Тест обрыва 16–20 КБ'));
  assert.ok(!html.includes('Все функции выключены'));
  state.zapret_install.v2_version = 'v1.0.8';
  const old = await render('Games', 'ru', state);
  assert.ok(!old.includes('Имя процесса'));
  assert.ok(old.includes('Фильтр процессов недоступен'));
});

test('native picker handles cancel, Cyrillic filenames and binary data without text conversion', async () => {
  const { decodePickedFile } = await vite.ssrLoadModule('/src/utils/localFile.ts');
  assert.equal(decodePickedFile(new ArrayBuffer(0)), null);
  assert.throws(() => decodePickedFile(new Uint8Array([1, 2]).buffer));
  for (const [name, type] of [['Фон.GIF','image/gif'], ['Фото.jpg','image/jpeg'], ['копия.zhub','application/octet-stream'], ['тест.bat','application/octet-stream']]) {
    const data = new Uint8Array([...new TextEncoder().encode(name), 0, 0, 255, 13, 10]);
    const file = decodePickedFile(data.buffer);
    assert.equal(file.name, name);
    assert.equal(file.type, type);
    assert.deepEqual([...new Uint8Array(await file.arrayBuffer())], [0,255,13,10]);
  }
});
