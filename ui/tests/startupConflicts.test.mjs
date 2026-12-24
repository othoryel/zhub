import test from 'node:test';
import assert from 'node:assert/strict';
import { createOfflineSsrServer } from './offlineSsr.mjs';

test('formatConflictItem formats dpi, vpn, and system proxy conflicts in ru and en', async () => {
  const vite = await createOfflineSsrServer();
  try {
    const { formatConflictItem } = await vite.ssrLoadModule('/src/components/StartupConflictsBanner.tsx');
    const dpi = { id: 'dpi_conflict', label: 'Conflicting DPI', ok: false, detail: 'Detected: GoodbyeDPI, Zapret / winws (1)', severity: 'warn' };
    const vpn = { id: 'vpn_conflict', label: 'Third-party VPN', ok: false, detail: 'Detected: AmneziaWG, Cloudflare WARP', severity: 'warn' };
    const proxy = { id: 'system_proxy_conflict', label: 'System proxy', ok: false, detail: 'Proxy: 127.0.0.1:2080', severity: 'warn' };

    const dpiRu = formatConflictItem(dpi, 'ru');
    assert.match(dpiRu.detail, /GoodbyeDPI/);
    const vpnRu = formatConflictItem(vpn, 'ru');
    assert.match(vpnRu.label, /VPN/);
    assert.match(vpnRu.detail, /AmneziaWG, Cloudflare WARP/);
    const proxyRu = formatConflictItem(proxy, 'ru');
    assert.match(proxyRu.detail, /127\.0\.0\.1:2080/);

    const vpnEn = formatConflictItem(vpn, 'en');
    assert.match(vpnEn.detail, /AmneziaWG, Cloudflare WARP/);
    const proxyEn = formatConflictItem(proxy, 'en');
    assert.match(proxyEn.detail, /127\.0\.0\.1:2080/);

    const accel = { id: 'network_accelerator_conflict', label: 'Network accelerator', ok: false, detail: 'Detected: Killer Network, cFosSpeed / LAN Manager', severity: 'warn' };
    const stuck = { id: 'stuck_zhub_conflict', label: 'Multiple ZHub', ok: false, detail: 'Detected: zhub (2 processes)', severity: 'warn' };
    const drv = {
      id: 'driver_conflict',
      label: 'WinDivert driver conflict',
      ok: false,
      detail: 'Detected: WinDivert14 (legacy driver)',
      severity: 'warn',
      targets: [{ name: 'WinDivert14 (legacy driver)', service: 'WinDivert14' }],
    };
    const bfe = { id: 'bfe_disabled', label: 'BFE disabled', ok: false, detail: 'Service BFE is not running', severity: 'error' };

    assert.match(formatConflictItem(accel, 'ru').detail, /Killer Network/);
    assert.match(formatConflictItem(accel, 'en').detail, /Killer Network/);
    assert.match(formatConflictItem(stuck, 'ru').detail, /2 processes/);
    assert.match(formatConflictItem(stuck, 'en').detail, /2 processes/);
    assert.match(formatConflictItem(drv, 'ru').detail, /WinDivert14/);
    assert.match(formatConflictItem(drv, 'en').detail, /WinDivert14/);
    assert.doesNotMatch(formatConflictItem(drv, 'ru').label, /античит/i);
    assert.doesNotMatch(formatConflictItem(drv, 'en').label, /anti-cheat/i);
    assert.match(formatConflictItem(bfe, 'ru').label, /BFE/);
    assert.match(formatConflictItem(bfe, 'en').label, /BFE/);
  } finally {
    await vite.close();
  }
});

test('unverified sing-box ownership remains a warning, not a third-party claim', async () => {
  const vite = await createOfflineSsrServer();
  try {
    const { formatConflictItem } = await vite.ssrLoadModule('/src/components/StartupConflictsBanner.tsx');
    const finding = { id: 'vpn_conflict', ok: false, detail: 'Detected: sing-box', targets: [{name:'sing-box',process:'sing-box.exe',pid:4480}] };
    const formatted = formatConflictItem(finding, 'en');
    assert.doesNotMatch(formatted.label, /third-party/i);
    assert.match(formatted.detail, /sing-box/);
    assert.match(formatted.detail, /ownership/i);
  } finally { await vite.close(); }
});

test('queued refresh discards a stale startup response and preserves confirmed warnings on failed scans', async () => {
  const vite = await createOfflineSsrServer();
  try {
    const { createConflictPoller } = await vite.ssrLoadModule('/src/components/StartupConflictsBanner.tsx');
    const requests = [], published = [], busy = [];
    const poller = createConflictPoller(
      () => new Promise((resolve,reject) => requests.push({resolve,reject})),
      items => published.push(items), value => busy.push(value),
    );
    const first = poller.refresh();
    void poller.refresh(); // New manager state while the original scan is in flight.
    assert.equal(requests.length, 1, 'scans must not overlap');
    requests[0].resolve(['stale']);
    await Promise.resolve();
    assert.deepEqual(published, []);
    assert.equal(requests.length, 2);
    requests[1].resolve(['owned-status-unknown']);
    await first;
    assert.deepEqual(published,[['owned-status-unknown']]);
    let next = poller.refresh();
    requests[2].reject(new Error('transient unavailable'));
    await next;
    assert.deepEqual(published,[['owned-status-unknown']]);
    next = poller.refresh();
    requests[3].resolve([]);
    await next;
    assert.deepEqual(published,[['owned-status-unknown'],[]]);
    assert.deepEqual(busy,[true,false,true,false,true,false]);
    next = poller.refresh();
    poller.invalidate();
    requests[4].resolve(['late after stop/unmount']);
    await next;
    assert.deepEqual(published,[['owned-status-unknown'],[]]);
  } finally { await vite.close(); }
});

test('ordinary timer ticks cannot starve a slow ongoing conflict scan', async () => {
  const vite = await createOfflineSsrServer();
  try {
    const { createConflictPoller } = await vite.ssrLoadModule('/src/components/StartupConflictsBanner.tsx');
    const requests = [], published = [];
    const poller = createConflictPoller(() => new Promise(resolve => requests.push(resolve)), r => published.push(r), () => {});
    const first = poller.refresh();
    for (let i=0;i<5;i++) void poller.refresh(false);
    requests[0](['foreign']);
    await Promise.resolve();
    assert.deepEqual(published,[['foreign']]);
    assert.equal(requests.length,1);
    await first;
  } finally { await vite.close(); }
});

test('dismissal signature distinguishes a new PID even when the displayed process label is unchanged', async () => {
  const vite = await createOfflineSsrServer();
  try {
    const { conflictSignature } = await vite.ssrLoadModule('/src/components/StartupConflictsBanner.tsx');
    const finding = { id:'vpn_conflict', detail:'Detected: sing-box', ok:false, targets:[{name:'sing-box',process:'sing-box.exe',pid:4480}] };
    const newFinding = {...finding, targets:[{...finding.targets[0], pid:4481}] };
    assert.notEqual(conflictSignature([finding]), conflictSignature([newFinding]));
    assert.equal(conflictSignature([finding]), conflictSignature([{...finding}]));
  } finally { await vite.close(); }
});
