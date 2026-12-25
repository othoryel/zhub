/// <reference types="vite/client" />
import { memo, useEffect, useState } from 'react';
import { api } from '../api';
import { addressBytes, lookupCountry } from '../utils/ipCountry';
import { Tooltip } from './ui';

const icons = import.meta.glob<string>('../../node_modules/country-flag-icons/3x2/*.svg', {
  eager: true,
  query: '?url&no-inline',
  import: 'default',
});

const dbs = new Map<number, Promise<Uint8Array>>();

export function CountryFlag({ code }: { code: string }) {
  const icon = icons['../../node_modules/country-flag-icons/3x2/' + code + '.svg'];
  return icon ? (
    <img alt={code} width={16} height={11}
      className="inline-block shrink-0 rounded-[2px] border border-white/10" src={icon} />
  ) : (
    <span className="font-mono text-[10.5px] text-[var(--text-tertiary)]">{code}</span>
  );
}

const resolvedHosts = new Map<string, Promise<string | null>>();
const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\.[a-z]{2,}$/i;

function resolveDomain(host: string): Promise<string | null> {
  const key = host.trim().toLowerCase().replace(/\.$/, '');
  const existing = resolvedHosts.get(key);
  if (existing) return existing;
  const p = api
    .resolveHostIp(key)
    .then((ip) => {
      if (!ip) resolvedHosts.delete(key);
      return ip;
    })
    .catch(() => {
      resolvedHosts.delete(key);
      return null;
    });
  resolvedHosts.set(key, p);
  return p;
}

export const IpFlag = memo(function IpFlag({ ip }: { ip: string }) {
  const [result, setResult] = useState<{ input: string; cc: string; resolvedIp: string | null }>({
    input: '',
    cc: '',
    resolvedIp: null,
  });

  useEffect(() => {
    const raw = ip.trim();
    if (!raw) return;
    let active = true;

    const lookupForAddr = async (targetIp: string, wasDomain: boolean) => {
      const addr = addressBytes(targetIp);
      if (!addr) return;
      const n = addr.length === 4 ? 4 : 6;
      if (!dbs.has(n)) {
        dbs.set(
          n,
          fetch('/country' + n + '.dat')
            .then((r) => {
              if (!r.ok) throw Error();
              return r.arrayBuffer();
            })
            .then((b) => new Uint8Array(b)),
        );
      }
      try {
        const db = await dbs.get(n)!;
        const cc = lookupCountry(addr, db);
        if (active && cc) {
          setResult({ input: raw, cc, resolvedIp: wasDomain ? targetIp : null });
        }
      } catch {
        dbs.delete(n);
      }
    };

    const directAddr = addressBytes(raw);
    if (directAddr) {
      void lookupForAddr(raw, false);
    } else if (HOSTNAME_RE.test(raw)) {
      void resolveDomain(raw).then((resolved) => {
        if (active && resolved) {
          void lookupForAddr(resolved, true);
        }
      });
    }

    return () => {
      active = false;
    };
  }, [ip]);

  if (!result.cc || result.input !== ip.trim()) return null;
  const cc = result.cc;
  const tip = result.resolvedIp ? `${cc} · ${result.resolvedIp}` : `${cc} · DB-IP`;

  return (
    <Tooltip content={tip}>
      <span className="ml-1.5 inline-flex items-center align-middle shrink-0">
        <CountryFlag code={cc} />
      </span>
    </Tooltip>
  );
});
