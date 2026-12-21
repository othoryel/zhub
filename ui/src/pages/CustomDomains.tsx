import { useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { api } from '../api';
import { useZhubStore } from '../store';
import type { ProbeResult, SiteDoctorReport, ServiceCatalogItem } from '../types';
import { customHost, endpointLabel, endpointState } from '../utils/siteChecks';
import './CustomDomains.css';

export const siteRoot = (h: string) => h.replace(/^www\.(?=[^.]+\.)/, '');

export async function collectHosts(root: string, report: SiteDoctorReport) {
  const {state, updateSettings} = useZhubStore.getState();
  if (!state?.custom_domains.some(d => siteRoot(d) === root)) return;
  const previous = state.site_hosts?.[root] ?? [];
  const hosts = new Set(previous);
  for (const url of [report.url, ...(report.related ?? []).map(p => p.url)]) {
    const host = customHost(url);
    if (host?.endsWith('.' + root) && hosts.size < 12) hosts.add(host);
  }
  if (hosts.size !== previous.length)
    await updateSettings({site_hosts: {...state.site_hosts, [root]: [...hosts]}});
}

// Save first. A blocked site must still be addable without waiting for DNS or TLS.
export async function addSite(host: string, watch: boolean, report: SiteDoctorReport | null = null) {
  const {state, updateSettings} = useZhubStore.getState();
  if (!state) return;
  const root = siteRoot(host);
  const known = state.catalog.find(c => c.domains.includes(root));
  const id = known?.id ?? 'user-' + root;
  const exists = state.custom_domains.some(d => siteRoot(d) === root);
  const addDomain = !exists && (!watch || !known);
  const hosts = new Set(state.site_hosts?.[root] ?? []);
  if (host !== root) hosts.add(host);
  if (addDomain || !state.monitored_services.includes(id)) {
    await updateSettings({
      ...(addDomain ? {custom_domains: [...state.custom_domains, root], site_hosts:{...state.site_hosts, [root]: [...hosts]}} : {}),
      monitored_services: [...new Set([...state.monitored_services, id])],
    });
  }
  const current = useZhubStore.getState();
  const item = current.state?.catalog.find(c => c.id === id);
  if (!item || (addDomain && !current.state?.custom_domains.includes(root))) return;
  const entries = current.state?.watchlist ?? [];
  const existing = entries.find(e => e.catalog_id === id || (!e.catalog_id && siteRoot(customHost(e.url) ?? '') === root));
  const entry = existing ?? {id:'catalog:' + id, label:item.name, url:item.checks[0], catalog_id:id, pinned_route:null, excluded:false};
  if (watch && !existing && !(await current.saveWatchlist([...entries, entry]))) return;
  // Reuse a quick check. Discover hosts only once for a brand new custom site.
  if (item.source === 'user-site') {
    if (report) await collectHosts(root, report);
    else if (addDomain && !known) {
      void api.diagnoseSite('https://' + host + '/').then(r=>collectHosts(root,r)).catch(()=>{});
    }
  }
  return entry;
}

export type DomainSaved = (host: string, report: SiteDoctorReport | null) => void;

function probeText(p: ProbeResult, ru: boolean) {
  if (p.failure_stage === 'isp_redirect') return ru ? 'Перехват' : 'Intercepted';
  if (p.status != null) {
    const reason: Record<number, string> = ru
      ? { 401: 'Нужен вход', 403: 'Доступ ограничен', 404: 'Путь не найден', 429: 'Лимит запросов' }
      : { 401: 'Sign-in required', 403: 'Access restricted', 404: 'Path not found', 429: 'Rate limited' };
    return reason[p.status] ? reason[p.status] + ' · ' + p.status : 'HTTP ' + p.status;
  }
  const stage = p.failure_stage;
  if (stage === 'timeout') return ru ? 'Тайм-аут' : 'Timeout';
  if (['dns', 'tcp', 'tls', 'http'].includes(stage)) return (ru ? 'Сбой ' : 'Failed ') + stage.toUpperCase();
  return p.ok ? 'OK' : ru ? 'Нет ответа' : 'No response';
}

export function RelatedChecks({ report, ru }: { report: SiteDoctorReport; ru: boolean }) {
  const related = report.related ?? [];
  if (!related.length) return null;
  const ok = related.filter((p) => endpointState(p) === 'ok').length;
  return (
    <div className="related-checks">
      <div className="related-title">
        <strong>{report.service_name || (ru ? 'Ресурсы сайта' : 'Site resources')}</strong>
        <span data-tone={ok === related.length ? 'ok' : 'warn'}>
          {ru ? 'Доступно ' : 'Reachable '}
          {ok} / {related.length}
        </span>
      </div>
      <div className="related-grid">
        {related.map((p) => (
          <div key={p.url} className="related-part" data-tone={endpointState(p)}>
            <div>
              <strong>
                {' '}
                {p.service_id === 'redirect_target'
                  ? ru
                    ? 'После перехода'
                    : 'Redirect target'
                  : p.service_id === 'page_resource'
                    ? ru
                      ? 'Ресурс страницы'
                      : 'Page resource'
                    : endpointLabel(p.url, ru)}
              </strong>
              <span>{new URL(p.url).hostname}</span>
            </div>
            <div>
              <span className="part-state">{probeText(p, ru)}</span>
              <span>
                {p.ms} {ru ? 'мс' : 'ms'}
              </span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function CustomDomains({ onAdded }: { onAdded: (host:string)=>void }) {
  const ru = useZhubStore((s) => s.lang) === 'ru';
  const domains = useZhubStore((s) => s.state?.custom_domains) ?? [];
  const [value, setValue] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const tr = (r: string, e: string) => (ru ? r : e);
  const add = async () => {
    const domain = customHost(value);
    if (!domain) {
      setError(tr('Введите домен или ссылку на сайт.', 'Enter a domain or website URL.'));
      return;
    }
    if (domains.some(h => siteRoot(h) === siteRoot(domain))) {
      setError(tr('Этот домен уже добавлен.', 'Domain already in the list.'));
      return;
    }
    setSaving(true);
    try {
      if (!(await addSite(domain, false))) {
        setError(tr('Не удалось сохранить сайт.', 'Could not save this site.'));
        return;
      }
      const root = siteRoot(domain);
      setValue('');
      setError('');
      onAdded(root);
    } finally { setSaving(false); }
  };
  return (
    <section className="net-custom-domains">
      <form
        className="domain-tools"
        onSubmit={(e) => {
          e.preventDefault();
          if (!saving) void add();
        }}
      >
        <input
          type="text"
          className="input-field"
          value={value}
          onChange={(e) => {
            setValue(e.target.value);
            setError('');
          }}
          placeholder="example.com"
          spellCheck={false}
          aria-label={tr('Свой домен', 'Custom domain')}
        />
        <button type="submit" className="btn-secondary" disabled={!value.trim() || saving}>
          <Plus size={15} />
          {tr('Добавить', 'Add')}
        </button>
      </form>
      {error && <div role="alert" className="text-[var(--status-err)] text-xs mt-2">{error}</div>}
    </section>
  );
}

export function ServiceDetails({item, probes}: {item: ServiceCatalogItem; probes: ProbeResult[]}) {
  const state = useZhubStore(s=>s.state);
  const ru = useZhubStore(s=>s.lang) === 'ru';
  const [confirm, setConfirm] = useState(false);
  const [saving, setSaving] = useState(false);
  if (!state) return null;
  const tr = (r:string,e:string) => ru ? r : e;
  const own = item.source === 'user-site';
  const saved = state.custom_domains.filter(d=>own ? siteRoot(d) === item.domains[0] : item.domains.includes(siteRoot(d)));
  const matches = (entry: typeof state.watchlist[number]) => entry.catalog_id === item.id ||
    (!entry.catalog_id && siteRoot(customHost(entry.url) ?? '') === item.domains[0]);
  const watched = own && state.watchlist.some(matches);
  const remove = async () => {
    setSaving(true);
    try {
      const store = useZhubStore.getState();
      const entries = store.state?.watchlist;
      if (!entries) return;
      if (!await store.saveWatchlist(own ? entries.filter(e=>!matches(e)) : entries, saved)) return;
      setConfirm(false);
    } finally { setSaving(false); }
  };
  const endpoints = new Set([...item.checks, ...probes.map(p=>p.url)].filter(Boolean));
  const rows = new Map<string, ProbeResult | undefined>();
  const key = (url:string) => url.replace(/\/$/, '');
  endpoints.forEach(url=>rows.set(key(url), undefined));
  probes.forEach(p=>rows.set(key(p.url),p));
  const hosts = new Set<string>();
  for (const url of rows.keys()) {
    try { hosts.add(new URL(url).hostname); } catch { /* non-HTTP checks */ }
  }
  const other = item.domains.filter(h=>!hosts.has(h));
  return <div id={'details-'+item.id} className="service-details related-checks">
    <div className="related-title">
      <strong>{tr('Адреса и результаты проверки','Endpoints and results')}</strong>
      {(saved.length > 0 || own) && !confirm &&
        <button type="button" className="inline-flex items-center gap-1 hover:text-[var(--status-err)]" onClick={()=>setConfirm(true)}>
          <Trash2 size={14}/>{own ? tr('Удалить сайт','Remove site') : tr('Убрать из своих доменов','Remove from custom domains')}
        </button>}
    </div>
    {confirm && <div className="flex items-center flex-wrap gap-3 text-xs">
      <span>{watched ? tr('Удалить сайт и прекратить наблюдение?', 'Remove site and stop monitoring?') :
        own ? tr('Удалить сайт из списка и Zapret?', 'Remove site from the list and Zapret?') :
        tr('Убрать домен из Zapret? Сервис останется в каталоге.', 'Remove domain from Zapret? The service stays in the catalog.')}</span>
      <button type="button" disabled={saving} onClick={()=>setConfirm(false)}>{tr('Отмена','Cancel')}</button>
      <button type="button" className="text-[var(--status-err)]" disabled={saving} onClick={()=>void remove()}>{tr('Удалить','Remove')}</button>
    </div>}
    <div className="related-grid">
      {[...rows].map(([url,p])=>{
        let label = tr('Сервис','Service');
        let host = url;
        try {
          const u = new URL(url);
          label = own && u.hostname === item.domains[0] ? tr('Основной адрес','Primary address') : endpointLabel(url,ru);
          host = u.host + (u.pathname==='/'?'':u.pathname);
        } catch { /* non-HTTP checks */ }
        return <div className="related-part" key={url} data-tone={p ? endpointState(p) : undefined}>
          <div><strong>{label}</strong><span>{host}</span></div>
          <div><span className="part-state">{p ? probeText(p,ru) : tr('Ожидает проверки','Pending')}</span>
            {p && <span>{p.ms} {tr('мс','ms')}</span>}</div>
        </div>;
      })}
    </div>
    {!!other.length && <div className="text-xs [overflow-wrap:anywhere]">{tr('Другие домены','Other domains')} · {other.join(' · ')}</div>}
  </div>;
}
