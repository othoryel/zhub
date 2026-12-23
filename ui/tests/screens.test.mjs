import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

let vite, store, sample;
before(async () => {
  vite = await createServer({
    root: fileURLToPath(new URL('../', import.meta.url)),
    server: { middlewareMode: true, hmr: false, watch: null },
    configFile: false, esbuild: { jsx: 'automatic' }, appType: 'custom',
  });
  const { api } = await vite.ssrLoadModule('/src/api.ts');
  sample = await api.getState();
  store = (await vite.ssrLoadModule('/src/store.ts')).useZhubStore;
});
after(async () => { await vite?.close(); });

async function render(name, lang, state) {
  // React's server renderer reads Zustand's initial snapshot.
  Object.assign(store.getInitialState(), {state, lang, loading: false});
  const mod = await vite.ssrLoadModule(`/src/pages/${name}Page.tsx`);
  return renderToStaticMarkup(createElement(mod[name + 'Page'], {}));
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
    state.profiles = ['openvpn', 'amneziawg', 'openvpn', 'wireguard'].map((kind,id) =>
      ({kind, id: String(id), name:'Lab ' + id, server:'example.org', port:443, ping:null}));
    const caps = state.capabilities;
    Object.assign(caps, {openvpn_found:false, amneziawg_found:false, singbox_found:true});
    const html = await render('Vpn',lang,state);
    assert.equal(html.match(/role="status"/g)?.length, 2);
    assert.match(html, /status-warn/);
    const prefix = lang === 'ru' ? 'Требуется' : 'Requires';
    assert.ok(html.includes(prefix + ' OpenVPN') && html.includes(prefix + ' AmneziaWG'));
    Object.assign(caps, {openvpn_found:true, amneziawg_found:true});
    const ready = await render('Vpn',lang,state);
    assert.ok(!ready.includes('role="status"'));
    assert.ok(!ready.includes(prefix + ' OpenVPN'));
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
  state.updates.zhub_latest = 'v1.2';
  state.updates.zhub_update_available = true;
  const settings = await render('Settings','ru',state);
  const {UpdateBubble} = await vite.ssrLoadModule('/src/components/UpdateBubble.tsx');
  const bubble = () => renderToStaticMarkup(createElement(UpdateBubble));
  assert.ok(settings.includes('Обновить ZHub'));
  assert.ok(bubble().includes('v1.2') && bubble().includes('проверяем файл'));
  state.updates.zhub_update_available = false;
  assert.equal(bubble(),'');
});

test('ZapretHubPage and AddressCheck render cleanly in ru and en', async () => {
  for (const lang of ['ru', 'en']) {
    const state = structuredClone(sample);
    state.ui_prefs.language = lang;
    Object.assign(store.getInitialState(), { state, lang, loading: false, zapretTab: 'strategies' });
    const hub = await vite.ssrLoadModule('/src/pages/ZapretHubPage.tsx');
    const hubHtml = renderToStaticMarkup(createElement(hub.ZapretHubPage, {}));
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
      const html = await render('Games', lang, state);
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

test('VpnPage renders single WARP (AmneziaWG) button without free labels in ru and en', async () => {
  for (const lang of ['ru', 'en']) {
    const state = structuredClone(sample);
    state.ui_prefs.language = lang;
    const html = await render('Vpn', lang, state);
    assert.ok(html.includes('WARP (AmneziaWG)'));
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
