import { useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { api } from '../api';
import { Button, SectionCard, StatusBadge } from '../components/ui';
import { useZhubStore } from '../store';
import type { ProbeResult, ServiceCatalogItem, SiteDoctorReport } from '../types';
import { customHost, endpointLabel, endpointState } from '../utils/siteChecks';

export const siteRoot = (h: string) => h.replace(/^www\.(?=[^.]+\.)/, '');

export async function collectHosts(root: string, report: SiteDoctorReport) {
  const { state, updateSettings } = useZhubStore.getState();
  if (!state?.custom_domains.some((d) => siteRoot(d) === root)) return;
  const previous = state.site_hosts?.[root] ?? [];
  const hosts = new Set(previous);
  for (const url of [report.url, ...(report.related ?? []).map((p) => p.url)]) {
    const host = customHost(url);
    if (host?.endsWith('.' + root) && hosts.size < 12) hosts.add(host);
  }
  if (hosts.size !== previous.length) {
    await updateSettings({ site_hosts: { ...state.site_hosts, [root]: [...hosts] } });
  }
}

export async function addSite(
  host: string,
  watch: boolean,
  report: SiteDoctorReport | null = null,
) {
  const { state, updateSettings } = useZhubStore.getState();
  if (!state) return;
  const root = siteRoot(host);
  const known = state.catalog.find((c) => c.domains.includes(root));
  const id = known?.id ?? 'user-' + root;
  const exists = state.custom_domains.some((d) => siteRoot(d) === root);
  const addDomain = !exists && !known;
  const hosts = new Set(state.site_hosts?.[root] ?? []);
  if (host !== root) hosts.add(host);
  if (addDomain || !state.monitored_services.includes(id)) {
    await updateSettings({
      ...(addDomain
        ? {
            custom_domains: [...state.custom_domains, root],
            site_hosts: { ...state.site_hosts, [root]: [...hosts] },
          }
        : {}),
      monitored_services: [...new Set([...state.monitored_services, id])],
    });
  }
  const current = useZhubStore.getState();
  const item = current.state?.catalog.find((c) => c.id === id);
  if (!item || (addDomain && !current.state?.custom_domains.includes(root))) return;
  const entries = current.state?.watchlist ?? [];
  const existing = entries.find(
    (e) =>
      e.catalog_id === id || (!e.catalog_id && siteRoot(customHost(e.url) ?? '') === root),
  );
  const entry = existing ?? {
    id: 'catalog:' + id,
    label: item.name,
    url: item.checks[0],
    catalog_id: id,
    pinned_route: null,
    excluded: false,
  };
  if (watch && !existing && !(await current.saveWatchlist([...entries, entry]))) return;
  if (item.source === 'user-site') {
    if (report) await collectHosts(root, report);
    else if (addDomain && !known) {
      void api
        .diagnoseSite('https://' + host + '/')
        .then((r) => collectHosts(root, r))
        .catch(() => {});
    }
  }
  return entry;
}

export type DomainSaved = (host: string, report: SiteDoctorReport | null) => void;

function probeText(p: ProbeResult, ru: boolean) {
  if (p.failure_stage === 'isp_redirect') return ru ? 'Перехват' : 'Intercepted';
  if (p.status != null) {
    const reason: Record<number, string> = ru
      ? {
          401: 'Нужен вход',
          403: 'Доступ ограничен',
          404: 'Путь не найден',
          429: 'Лимит запросов',
        }
      : {
          401: 'Sign-in required',
          403: 'Access restricted',
          404: 'Path not found',
          429: 'Rate limited',
        };
    return reason[p.status] ? `${reason[p.status]} · ${p.status}` : `HTTP ${p.status}`;
  }
  const stage = p.failure_stage;
  if (stage === 'timeout') return ru ? 'Тайм-аут' : 'Timeout';
  if (['dns', 'tcp', 'tls', 'http'].includes(stage)) {
    return `${ru ? 'Сбой ' : 'Failed '}${stage.toUpperCase()}`;
  }
  return p.ok ? 'OK' : ru ? 'Нет ответа' : 'No response';
}

export function RelatedChecks({ report, ru }: { report: SiteDoctorReport; ru: boolean }) {
  const related = report.related ?? [];
  if (!related.length) return null;
  const ok = related.filter((p) => endpointState(p) === 'ok').length;
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2 text-[12.5px]">
        <strong className="font-medium text-[var(--text-primary)]">
          {report.service_name || (ru ? 'Ресурсы сайта' : 'Site resources')}
        </strong>
        <StatusBadge
          tone={ok === related.length ? 'ok' : 'warn'}
          label={`${ru ? 'Доступно ' : 'Reachable '}${ok} / ${related.length}`}
        />
      </div>
      <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
        {related.map((p) => {
          const tone = endpointState(p);
          return (
            <div
              key={p.url}
              className="flex items-center justify-between gap-3 px-3 py-2 rounded-[var(--control-radius)] bg-[var(--bg-input)] border border-[var(--border-subtle)] text-[12px]"
            >
              <div className="min-w-0">
                <div className="font-medium text-[var(--text-primary)] truncate">
                  {p.service_id === 'redirect_target'
                    ? ru
                      ? 'После перехода'
                      : 'Redirect target'
                    : p.service_id === 'page_resource'
                      ? ru
                        ? 'Ресурс страницы'
                        : 'Page resource'
                      : endpointLabel(p.url, ru)}
                </div>
                <div className="text-[var(--text-tertiary)] truncate">
                  {(() => {
                    try {
                      return new URL(p.url).hostname;
                    } catch {
                      return p.url;
                    }
                  })()}
                </div>
              </div>
              <div className="text-right font-mono tabular-nums shrink-0">
                <div
                  className={
                    tone === 'ok'
                      ? 'text-[var(--status-ok)]'
                      : tone === 'err'
                        ? 'text-[var(--status-err)]'
                        : 'text-[var(--status-warn)]'
                  }
                >
                  {probeText(p, ru)}
                </div>
                <div className="text-[11px] text-[var(--text-tertiary)]">
                  {p.ms} {ru ? 'мс' : 'ms'}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function CustomDomains({ onAdded }: { onAdded: (host: string) => void }) {
  const ru = useZhubStore((s) => s.lang) === 'ru';
  const domains = useZhubStore((s) => s.state?.custom_domains) ?? [];
  const catalog = useZhubStore((s) => s.state?.catalog) ?? [];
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
    const root = siteRoot(domain);
    const existing = catalog.find((c) =>
      c.domains.some((d) => d === domain || siteRoot(d) === root),
    );
    if (existing) {
      setError(
        existing.source === 'user-site'
          ? tr('Этот сайт уже добавлен.', 'This site is already in the list.')
          : tr(
              `Этот сайт уже есть в каталоге («${existing.name}»).`,
              `This site is already in the catalog (“${existing.name}”).`,
            ),
      );
      return;
    }
    if (domains.some((h) => siteRoot(h) === root)) {
      setError(tr('Этот домен уже добавлен.', 'Domain already in the list.'));
      return;
    }
    setSaving(true);
    try {
      if (!(await addSite(domain, false))) {
        setError(tr('Не удалось сохранить сайт.', 'Could not save this site.'));
        return;
      }
      setValue('');
      setError('');
      onAdded(root);
    } finally {
      setSaving(false);
    }
  };

  return (
    <SectionCard
      padding="sm"
      title={tr('Добавить свой сайт', 'Add custom website')}
      subtitle={tr(
        'Сайт попадёт в общий каталог проверок и список доменов Zapret.',
        'The website will be added to the service catalog and Zapret domain list.',
      )}
    >
      <form
        className="flex flex-wrap items-center gap-2.5"
        onSubmit={(e) => {
          e.preventDefault();
          if (!saving) void add();
        }}
      >
        <input
          type="text"
          className="input-field flex-1 min-w-[200px]"
          value={value}
          onChange={(e) => {
            setValue(e.target.value);
            setError('');
          }}
          placeholder="example.com"
          spellCheck={false}
          aria-label={tr('Свой домен', 'Custom domain')}
        />
        <Button type="submit" variant="secondary" disabled={!value.trim() || saving} loading={saving}>
          <Plus className="w-4 h-4" strokeWidth={1.7} aria-hidden="true" />
          <span>{tr('Добавить', 'Add')}</span>
        </Button>
      </form>
      {error ? (
        <div role="alert" className="text-[var(--status-err)] text-[12px] mt-2">
          {error}
        </div>
      ) : null}
    </SectionCard>
  );
}

export function ServiceDetails({
  item,
  probes,
}: {
  item: ServiceCatalogItem;
  probes: ProbeResult[];
}) {
  const state = useZhubStore((s) => s.state);
  const ru = useZhubStore((s) => s.lang) === 'ru';
  const [confirm, setConfirm] = useState(false);
  const [saving, setSaving] = useState(false);
  if (!state) return null;
  const tr = (r: string, e: string) => (ru ? r : e);
  const own = item.source === 'user-site';
  const saved = state.custom_domains.filter((d) =>
    own ? siteRoot(d) === item.domains[0] : item.domains.includes(siteRoot(d)),
  );
  const matches = (entry: (typeof state.watchlist)[number]) =>
    entry.catalog_id === item.id ||
    (!entry.catalog_id && siteRoot(customHost(entry.url) ?? '') === item.domains[0]);
  const watched = own && state.watchlist.some(matches);

  const remove = async () => {
    setSaving(true);
    try {
      const store = useZhubStore.getState();
      const entries = store.state?.watchlist;
      if (!entries) return;
      if (!(await store.saveWatchlist(own ? entries.filter((e) => !matches(e)) : entries, saved))) {
        return;
      }
      setConfirm(false);
    } finally {
      setSaving(false);
    }
  };

  const endpoints = new Set([...item.checks, ...probes.map((p) => p.url)].filter(Boolean));
  const rows = new Map<string, ProbeResult | undefined>();
  const key = (url: string) => url.replace(/\/$/, '');
  endpoints.forEach((url) => rows.set(key(url), undefined));
  probes.forEach((p) => rows.set(key(p.url), p));

  const hosts = new Set<string>();
  for (const url of rows.keys()) {
    try {
      hosts.add(new URL(url).hostname);
    } catch {
      /* non-HTTP checks */
    }
  }
  const other = item.domains.filter((h) => !hosts.has(h));

  return (
    <div
      id={`details-${item.id}`}
      className="col-span-full pt-3 mt-1 border-t border-[var(--border-subtle)] space-y-2.5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
        <strong className="font-medium text-[var(--text-primary)]">
          {tr('Адреса и результаты проверки', 'Endpoints and results')}
        </strong>
        {(saved.length > 0 || own) && !confirm ? (
          <Button
            variant="ghost"
            size="sm"
            className="hover:!text-[var(--status-err)]"
            onClick={() => setConfirm(true)}
          >
            <Trash2 className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
            <span>
              {own
                ? tr('Удалить сайт', 'Remove site')
                : tr('Убрать из своих доменов', 'Remove from custom domains')}
            </span>
          </Button>
        ) : null}
      </div>

      {confirm ? (
        <div className="flex flex-wrap items-center justify-between gap-2.5 px-3 py-2 rounded-[var(--control-radius)] bg-[var(--status-err-soft)] border border-[var(--status-err)]/30 text-[12.5px]">
          <span className="text-[var(--text-primary)]">
            {watched
              ? tr('Удалить сайт и прекратить наблюдение?', 'Remove site and stop monitoring?')
              : own
                ? tr('Удалить сайт из списка и Zapret?', 'Remove site from the list and Zapret?')
                : tr(
                    'Убрать домен из Zapret? Сервис останется в каталоге.',
                    'Remove domain from Zapret? The service stays in the catalog.',
                  )}
          </span>
          <div className="flex items-center gap-2">
            <Button variant="ghost" size="sm" disabled={saving} onClick={() => setConfirm(false)}>
              {tr('Отмена', 'Cancel')}
            </Button>
            <Button variant="danger" size="sm" disabled={saving} loading={saving} onClick={() => void remove()}>
              {tr('Удалить', 'Remove')}
            </Button>
          </div>
        </div>
      ) : null}

      <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/45 divide-y divide-[var(--border-subtle)] overflow-hidden">
        {[...rows].map(([url, p]) => {
          let label = tr('Сервис', 'Service');
          let host = url;
          try {
            const u = new URL(url);
            label =
              own && u.hostname === item.domains[0]
                ? tr('Основной адрес', 'Primary address')
                : endpointLabel(url, ru);
            host = u.host + (u.pathname === '/' ? '' : u.pathname);
          } catch {
            /* non-HTTP checks */
          }
          const tone = p ? endpointState(p) : null;
          return (
            <div
              key={url}
              className="flex items-center justify-between gap-3 px-3.5 py-2 text-[12px]"
            >
              <div className="min-w-0 flex items-center gap-2">
                <span className="font-medium text-[var(--text-primary)] truncate">{label}</span>
                <span className="font-mono text-[11.5px] text-[var(--text-tertiary)] truncate">
                  {host}
                </span>
              </div>
              <div className="flex items-center gap-3 font-mono tabular-nums shrink-0">
                <span
                  className={
                    tone === 'ok'
                      ? 'text-[var(--status-ok)]'
                      : tone === 'err'
                        ? 'text-[var(--status-err)]'
                        : tone === 'warn'
                          ? 'text-[var(--status-warn)]'
                          : 'text-[var(--text-tertiary)]'
                  }
                >
                  {p ? probeText(p, ru) : tr('Ожидает проверки', 'Pending')}
                </span>
                {p ? (
                  <span className="text-[11px] text-[var(--text-tertiary)] w-[54px] text-right">
                    {p.ms} {tr('мс', 'ms')}
                  </span>
                ) : null}
              </div>
            </div>
          );
        })}
      </div>

      {other.length > 0 ? (
        <div className="text-[12px] text-[var(--text-tertiary)] break-words">
          {tr('Другие домены', 'Other domains')} · {other.join(' · ')}
        </div>
      ) : null}
    </div>
  );
}
