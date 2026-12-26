import { useState } from 'react';
import {
  Check,
  CircleAlert,
  CircleCheck,
  Eye,
  Globe,
  Loader2,
  Plus,
  Search,
  Wrench,
  X,
} from 'lucide-react';
import { api } from '../api';
import { IpFlag } from '../components/IpFlag';
import { Button, Disclosure } from '../components/ui';
import { useZhubStore } from '../store';
import type {
  CustomEndpointProbeResult,
  ServiceCatalogItem,
  SiteDoctorReport,
  WatchEntry,
} from '../types';
import { parseTarget, stageText } from '../utils/networkView';
import { reportState } from '../utils/siteChecks';
import { addSite, RelatedChecks, siteRoot, type DomainSaved } from './CustomDomains';

export function watchEntryDomain(entry: WatchEntry, catalog: ServiceCatalogItem[]): string {
  const item = entry.catalog_id ? catalog.find((c) => c.id === entry.catalog_id) : undefined;
  if (item?.domains[0]) return item.domains[0];
  try {
    return new URL(entry.url).hostname;
  } catch {
    return entry.url;
  }
}

type Result = SiteDoctorReport | CustomEndpointProbeResult;

function resultView(result: Result, ru: boolean) {
  const ms = (value: number) => `${value}${ru ? ' мс' : ' ms'}`;
  if ('verdict' in result) {
    const labels: Record<string, string> = ru
      ? {
          healthy: 'Сайт доступен',
          degraded: 'Соединение нестабильно',
          broken: 'Сайт недоступен',
          network_down: 'Нет связи с интернетом',
          inconclusive: 'Проверьте ещё раз',
        }
      : {
          healthy: 'Site is reachable',
          degraded: 'Unstable connection',
          broken: 'Site is unreachable',
          network_down: 'Network unavailable',
          inconclusive: 'Check again',
        };
    return {
      ok: result.verdict === 'healthy',
      warning: ['degraded', 'inconclusive'].includes(result.verdict),
      title: labels[result.verdict] ?? labels.inconclusive,
      status: result.probe?.status,
      elapsed: result.probe?.ms,
      host: result.domain,
      stage: result.failure_stage,
      steps: result.items.map((item) => ({
        name: item.id === 'control' ? (ru ? 'Интернет' : 'Internet') : item.label,
        ok: item.severity === 'info' ? null : item.ok,
        value: stageText(item, ru),
      })),
      detail: result.detail.replace(/^HTTP \d+\s*→\s*/, '→ '),
    };
  }
  const step = (name: string, ok: boolean | null, time: number | null) => ({
    name,
    ok,
    value: ok === false ? (ru ? 'Ошибка' : 'Failed') : time != null ? ms(time) : 'OK',
  });
  const steps = [];
  if (result.target_kind === 'domain') {
    steps.push(step('DNS', Boolean(result.resolved_ips.length), result.dns_ms));
  }
  if (result.failure_stage !== 'dns') steps.push(step('TCP', result.tcp_ok, result.tcp_ms));
  if (result.tls_ok != null) steps.push(step('TLS', result.tls_ok, result.tls_ms));
  if (result.http_status != null) {
    steps.push({ name: 'HTTP', ok: result.http_status < 400, value: String(result.http_status) });
  }
  if (result.udp_ok != null) steps.push(step('UDP', result.udp_ok, result.udp_ms));
  return {
    ok: result.ok,
    warning: false,
    title: result.ok
      ? ru
        ? 'Адрес доступен'
        : 'Address reachable'
      : ru
        ? 'Адрес недоступен'
        : 'Address unreachable',
    host: result.host,
    status: result.http_status,
    elapsed: result.total_ms,
    stage: result.failure_stage,
    detail: result.ok ? '' : result.summary,
    steps,
  };
}

export function AddressCheck({
  onWatch,
  onSaved,
}: {
  onWatch: () => void;
  onSaved: DomainSaved;
}) {
  const state = useZhubStore((s) => s.state);
  const ru = useZhubStore((s) => s.lang) === 'ru';
  const fix = useZhubStore((s) => s.fixSiteNow);
  const [value, setValue] = useState('');
  const [recent, setRecent] = useState<string[]>([]);
  const [result, setResult] = useState<Result | null>(null);
  const [busy, setBusy] = useState<'check' | 'watch' | 'fix' | null>(null);
  const [error, setError] = useState('');
  if (!state) return null;
  const text = (r: string, e: string) => (ru ? r : e);
  const target = parseTarget(value);
  const current = result && resultView(result, ru);
  const site = result && 'verdict' in result ? result : null;
  const entries = state.watchlist ?? [];
  const watched = entries.find(
    (e) => siteRoot(watchEntryDomain(e, state.catalog)) === siteRoot(target?.host ?? ''),
  );
  const editable = !watched?.excluded && !watched?.pinned_route;
  const canRepair = site && ['broken', 'degraded'].includes(site.verdict);
  const reset = (input: string) => {
    setValue(input);
    setError('');
    setResult(null);
  };

  async function check(input: string) {
    if (busy) return;
    reset(input);
    const parsed = parseTarget(input);
    if (!parsed) {
      setError(
        text(
          'Введите сайт, IP или адрес с портом от 1 до 65535.',
          'Enter a site, IP or address with a port from 1 to 65535.',
        ),
      );
      return;
    }
    setBusy('check');
    try {
      const report =
        parsed.kind === 'site'
          ? await api.diagnoseSite(parsed.url)
          : await api.probeCustomEndpoint(parsed.host, parsed.port);
      setResult(report);
      const label = parsed.kind === 'site' && /[?#]/.test(input) ? new URL(parsed.url).origin : input;
      setRecent((old) => [label, ...old.filter((x) => x !== label)].slice(0, 4));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function watch(repair: boolean) {
    if (busy || target?.kind !== 'site' || (repair && !editable)) return;
    if (watched && !repair) {
      onWatch();
      return;
    }
    setBusy(repair ? 'fix' : 'watch');
    try {
      const entry = watched ?? (await addSite(target.host, true, site));
      if (!entry) {
        setError(text('Не удалось добавить сайт.', 'Could not add this site.'));
        return;
      }
      if (!watched) onSaved(siteRoot(target.host), site);
      if (repair && !(await fix(entry.id))) return;
      if (repair) setResult(null);
      onWatch();
    } finally {
      setBusy(null);
    }
  }

  const partial = site?.verdict === 'healthy' && reportState(site) === 'warn';
  const tone = partial ? 'warn' : current?.ok ? 'ok' : current?.warning ? 'warn' : 'err';
  const redirect = current?.status != null && [301, 302, 303, 307, 308].includes(current.status);
  const host = current?.host;
  const watchText = watched ? text('В наблюдении', 'Watching') : text('Наблюдать', 'Watch');

  return (
    <div className="p-4 space-y-3.5">
      <form
        className="flex flex-wrap items-center gap-2.5"
        onSubmit={(e) => {
          e.preventDefault();
          void check(value.trim());
        }}
      >
        <div className="flex items-center gap-2 flex-1 min-w-[220px] h-10 px-3 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] focus-within:border-[var(--accent)] focus-within:shadow-[0_0_0_2px_var(--accent-soft)] transition-colors">
          <Globe className="w-4 h-4 shrink-0 text-[var(--text-tertiary)]" strokeWidth={1.6} aria-hidden="true" />
          <input
            aria-label={text('Адрес для проверки', 'Address to check')}
            placeholder={text('Сайт, ссылка или IP с портом', 'Website, URL or IP with port')}
            disabled={Boolean(busy)}
            value={value}
            onChange={(e) => reset(e.target.value)}
            autoComplete="off"
            spellCheck={false}
            className="flex-1 min-w-0 bg-transparent border-0 outline-none text-[13.5px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)]"
          />
          {value ? (
            <button
              type="button"
              aria-label={text('Очистить', 'Clear')}
              onClick={() => reset('')}
              disabled={Boolean(busy)}
              className="p-1 rounded-[5px] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors"
            >
              <X className="w-3.5 h-3.5" strokeWidth={1.7} aria-hidden="true" />
            </button>
          ) : null}
        </div>
        <Button type="submit" variant="primary" disabled={!value.trim() || Boolean(busy)}>
          {busy === 'check' ? (
            <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.7} aria-hidden="true" />
          ) : (
            <Search className="w-4 h-4" strokeWidth={1.7} aria-hidden="true" />
          )}
          <span>{busy === 'check' ? text('Проверяем…', 'Checking…') : text('Проверить', 'Check')}</span>
        </Button>
        {target?.kind === 'site' ? (
          <Button
            variant="secondary"
            disabled={Boolean(busy)}
            onClick={() => void watch(false)}
          >
            {watched ? (
              <Check className="w-4 h-4" strokeWidth={1.7} aria-hidden="true" />
            ) : (
              <Eye className="w-4 h-4" strokeWidth={1.7} aria-hidden="true" />
            )}
            <span>{watchText}</span>
          </Button>
        ) : null}
      </form>

      {error ? (
        <div role="alert" className="text-[12.5px] text-[var(--status-err)]">
          {error}
        </div>
      ) : null}

      {!result && !busy && !error ? (
        <div className="flex flex-wrap items-center gap-2 text-[12px] text-[var(--text-tertiary)]">
          <span>{recent.length ? text('Недавние:', 'Recent:') : text('Примеры:', 'Examples:')}</span>
          {(recent.length ? recent : ['youtube.com', '1.1.1.1:443', '8.8.8.8:53']).map((addr) => (
            <button
              key={addr}
              type="button"
              onClick={() => void check(addr)}
              className="px-2 py-0.5 rounded-[var(--tag-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] font-mono text-[11.5px] text-[var(--text-secondary)] hover:text-[var(--accent)] hover:border-[var(--border-strong)] transition-colors"
            >
              {addr}
            </button>
          ))}
        </div>
      ) : null}

      {current && result ? (
        <div className="pt-3.5 border-t border-[var(--border-subtle)] space-y-3" aria-live="polite">
          <div className="flex flex-wrap items-center gap-3">
            <span
              className="w-9 h-9 rounded-full grid place-items-center shrink-0"
              style={{
                color: `var(--status-${tone})`,
                backgroundColor: `var(--status-${tone}-soft)`,
              }}
            >
              {current.ok && !partial ? (
                <CircleCheck className="w-[18px] h-[18px]" strokeWidth={1.7} aria-hidden="true" />
              ) : (
                <CircleAlert className="w-[18px] h-[18px]" strokeWidth={1.7} aria-hidden="true" />
              )}
            </span>
            <div className="flex-1 min-w-0">
              <strong className="block text-[14.5px] font-semibold text-[var(--text-primary)] leading-snug">
                {partial ? text('Сайт доступен частично', 'Partial site access') : current.title}
              </strong>
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[12px] text-[var(--text-secondary)] font-mono tabular-nums">
                {'target_kind' in result ? (
                  <span>
                    {(result.resolved_ips.length
                      ? result.resolved_ips
                      : result.target_kind === 'ip'
                        ? [result.host]
                        : []
                    ).map((ip) => (
                      <span key={ip} className="mr-2">
                        {ip}
                        <IpFlag ip={ip} />
                      </span>
                    ))}
                  </span>
                ) : null}
                {current.elapsed != null ? (
                  <span>
                    {current.elapsed} {ru ? 'мс' : 'ms'}
                  </span>
                ) : null}
                {current.status != null ? <span>HTTP {current.status}</span> : null}
                {redirect ? <span>{text('Перенаправление', 'Redirect')}</span> : null}
                {!current.ok && ['dns', 'tcp', 'tls', 'http', 'udp'].includes(current.stage) ? (
                  <span className="text-[var(--status-err)]">
                    {text('Сбой на этапе ', 'Failed at ')}
                    {current.stage.toUpperCase()}
                  </span>
                ) : null}
              </div>
            </div>
            {canRepair && editable && state.mode !== 'off' ? (
              <Button
                variant="secondary"
                size="sm"
                disabled={Boolean(busy)}
                loading={busy === 'fix'}
                onClick={() => void watch(true)}
              >
                <Wrench className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
                <span>{text('Исправить', 'Fix')}</span>
              </Button>
            ) : null}
          </div>

          {canRepair ? (
            <p className="text-[12.5px] text-[var(--text-tertiary)] leading-relaxed">
              {!editable
                ? text(
                    'У сайта задан маршрут или отключена автоматика. Измените это в наблюдении.',
                    'Change the pinned route or exclusion under Monitoring first.',
                  )
                : state.mode === 'off'
                  ? text(
                      'Для исправления включите защиту на главной.',
                      'Enable protection on Home to run a fix.',
                    )
                  : text(
                      'При исправлении сайт попадёт в наблюдение. ZHub попробует стратегии Zapret, затем VPN только для этого домена.',
                      'Fixing adds the site to monitoring. ZHub tries Zapret first, then a VPN for this domain only.',
                    )}
            </p>
          ) : null}

          {host && (site || ('target_kind' in result && result.target_kind === 'domain')) ? (
            state.custom_domains.some((d) => siteRoot(d) === siteRoot(host)) ||
            state.catalog.some((c) => c.domains.some((d) => siteRoot(d) === siteRoot(host))) ? (
              <span className="text-[12px] text-[var(--text-tertiary)] block">
                {text('Уже в общем списке сервисов', 'Already in the service list')}
              </span>
            ) : (
              <Button
                variant="ghost"
                size="sm"
                disabled={Boolean(busy)}
                onClick={async () => {
                  setBusy('watch');
                  try {
                    if (await addSite(host, false, site)) onSaved(siteRoot(host), site);
                    else setError(text('Не удалось сохранить сайт.', 'Could not save this site.'));
                  } finally {
                    setBusy(null);
                  }
                }}
              >
                <Plus className="w-3.5 h-3.5" strokeWidth={1.7} aria-hidden="true" />
                <span>{text('Добавить в общий список', 'Add to service list')}</span>
              </Button>
            )
          ) : null}

          {site ? <RelatedChecks report={site} ru={ru} /> : null}

          <Disclosure variant="inline" title={text('Подробности проверки', 'Check details')}>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {current.steps.map((step) => (
                <div
                  key={step.name}
                  className="flex items-center justify-between gap-2 px-3 py-2 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] text-[12px]"
                >
                  <span className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
                    <span
                      className="w-1.5 h-1.5 rounded-full shrink-0"
                      style={{
                        backgroundColor:
                          step.ok == null
                            ? 'var(--text-muted)'
                            : step.ok
                              ? 'var(--status-ok)'
                              : 'var(--status-err)',
                      }}
                    />
                    <span>{step.name}</span>
                  </span>
                  <strong className="font-mono font-medium tabular-nums text-[var(--text-primary)]">
                    {step.value}
                  </strong>
                </div>
              ))}
            </div>
            {current.detail && !/^HTTP \d+( OK)?$/.test(current.detail) ? (
              <p className="text-[12px] text-[var(--text-tertiary)] mt-2 break-words">
                {current.detail}
              </p>
            ) : null}
          </Disclosure>
        </div>
      ) : null}
    </div>
  );
}
