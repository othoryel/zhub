import { IpFlag } from '../components/IpFlag';
import { reportState } from '../utils/siteChecks';
import { addSite, siteRoot, RelatedChecks, type DomainSaved } from './CustomDomains';
import { useState } from 'react';
import {
  ArrowRight,
  Check,
  ChevronDown,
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
import { useZhubStore } from '../store';
import type { CustomEndpointProbeResult, ServiceCatalogItem, SiteDoctorReport, WatchEntry } from '../types';
import { parseTarget, stageText } from '../utils/networkView';
import './NetworkTools.css';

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
  const ms = (value: number) => value + (ru ? ' мс' : ' ms');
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
  if (result.target_kind === 'domain') steps.push(step('DNS', !!result.resolved_ips.length, result.dns_ms));
  if (result.failure_stage !== 'dns') steps.push(step('TCP', result.tcp_ok, result.tcp_ms));
  if (result.tls_ok != null) steps.push(step('TLS', result.tls_ok, result.tls_ms));
  if (result.http_status != null)
    steps.push({ name: 'HTTP', ok: result.http_status < 400, value: String(result.http_status) });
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
  const watched = entries.find((e) => siteRoot(watchEntryDomain(e, state.catalog)) === siteRoot(target?.host ?? ''));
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
      const entry = watched ?? await addSite(target.host, true, site);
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
    <div className="net-pane">
      <form
        className="net-form"
        onSubmit={(e) => {
          e.preventDefault();
          void check(value.trim());
        }}
      >
        <div className="net-address">
          <Globe size={17} />
          <input
            aria-label={text('Адрес для проверки', 'Address to check')}
            placeholder={text('Сайт, ссылка или IP с портом', 'Website, URL or IP with port')}
            disabled={!!busy}
            value={value}
            onChange={(e) => reset(e.target.value)}
            autoComplete="off"
            spellCheck={false}
          />
          {value && (
            <button
              className="net-clear"
              type="button"
              aria-label={text('Очистить', 'Clear')}
              onClick={() => reset('')}
              disabled={!!busy}
            >
              <X size={15} />
            </button>
          )}
        </div>
        <button className="btn-primary" type="submit" disabled={!value.trim() || !!busy}>
          {busy === 'check' ? <Loader2 className="animate-spin" size={16} /> : <Search size={16} />}
          {busy === 'check' ? text('Проверяем…', 'Checking…') : text('Проверить', 'Check')}
        </button>
        {target?.kind === 'site' && (
          <button
            type="button"
            disabled={!!busy}
            className="btn-secondary"
            onClick={() => void watch(false)}
          >
            {watched ? <Check size={16} /> : <Eye size={16} />}
            {watchText}
          </button>
        )}
      </form>
      {error && (
        <div role="alert" style={{ color: 'var(--status-err)' }}>
          {error}
        </div>
      )}
      {!result && !busy && !error && (
        <div className="net-examples">
          {recent.length ? text('Недавние', 'Recent') : text('Примеры', 'Examples')}
          {(recent.length ? recent : ['youtube.com', '1.1.1.1:443', '8.8.8.8:53']).map((addr) => (
            <button key={addr} type="button" onClick={() => void check(addr)}>
              {addr}
            </button>
          ))}
        </div>
      )}
      {current && result && (
        <div className="net-result" aria-live="polite">
          <div className="net-verdict">
            <span
              className="net-status-icon"
              style={{ color: 'var(--status-' + tone + ')', background: 'var(--status-' + tone + '-soft)' }}
            >
              {current.ok && !partial ? <CircleCheck size={19} /> : <CircleAlert size={19} />}
            </span>
            <div className="net-result-copy">
              <strong>
                {partial ? text('Сайт доступен частично', 'Partial site access') : current.title}
              </strong>
              <div>
                {'target_kind' in result && (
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
                )}
                {current.elapsed != null && (
                  <span>
                    {current.elapsed} {ru ? 'мс' : 'ms'}
                  </span>
                )}
                {current.status != null && <span>HTTP {current.status}</span>}
                {redirect && <span>{text('Перенаправление', 'Redirect')}</span>}
                {!current.ok && ['dns', 'tcp', 'tls', 'http', 'udp'].includes(current.stage) && (
                  <span>
                    {text('Сбой на этапе ', 'Failed at ')}
                    {current.stage.toUpperCase()}
                  </span>
                )}
              </div>
            </div>
            {canRepair && editable && state.mode !== 'off' && (
              <button
                type="button"
                className="btn-secondary"
                disabled={!!busy}
                onClick={() => void watch(true)}
              >
                {busy === 'fix' ? <Loader2 className="animate-spin" size={15} /> : <Wrench size={15} />}
                {text('Исправить', 'Fix')}
              </button>
            )}
          </div>
          {canRepair && (
            <p className="net-hint">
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
          )}
          {host && (site || ('target_kind' in result && result.target_kind === 'domain')) && (
            state.custom_domains.some(d => siteRoot(d) === siteRoot(host))
              ? <span className="net-hint">{text('В общем списке', 'In the service list')}</span>
              : <button type="button" className="net-link" disabled={!!busy} onClick={async () => {
                  setBusy('watch');
                  try {
                    if (await addSite(host, false, site)) onSaved(siteRoot(host), site);
                    else setError(text('Не удалось сохранить сайт.', 'Could not save this site.'));
                  } finally { setBusy(null); }
                }}><Plus size={14}/>{text('Добавить в общий список', 'Add to service list')}<ArrowRight size={13}/></button>
          )}
          {site && <RelatedChecks report={site} ru={ru} />}
          <details className="net-details">
            <summary>
              <ChevronDown size={14} />
              {text('Подробности проверки', 'Check details')}
            </summary>
            <div className="net-steps">
              {current.steps.map((step) => (
                <div key={step.name}>
                  <span
                    className="net-dot"
                    style={{
                      background:
                        step.ok == null
                          ? 'var(--text-muted)'
                          : step.ok
                            ? 'var(--status-ok)'
                            : 'var(--status-err)',
                    }}
                  />
                  <span>{step.name}</span>
                  <b>{step.value}</b>
                </div>
              ))}
            </div>
            {current.detail && !/^HTTP \d+( OK)?$/.test(current.detail) && (
              <p className="net-hint">{current.detail}</p>
            )}
          </details>
        </div>
      )}
    </div>
  );
}
