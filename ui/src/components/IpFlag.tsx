/// <reference types="vite/client" />
import { memo, useEffect, useState } from 'react';
import { addressBytes, lookupCountry } from '../utils/ipCountry';
const icons = import.meta.glob<string>('../../node_modules/country-flag-icons/3x2/*.svg', {
  eager: true,
  query: '?inline',
  import: 'default',
});
const dbs = new Map<number, Promise<Uint8Array>>();
export const IpFlag = memo(function IpFlag({ ip }: { ip: string }) {
  const [result, setResult] = useState({ ip: '', cc: '' });
  useEffect(() => {
    const addr = addressBytes(ip);
    if (!addr) return;
    const n = addr.length === 4 ? 4 : 6;
    let active = true;
    if (!dbs.has(n))
      dbs.set(
        n,
        fetch('/country' + n + '.dat')
          .then((r) => {
            if (!r.ok) throw Error();
            return r.arrayBuffer();
          })
          .then((b) => new Uint8Array(b)),
      );
    void dbs
      .get(n)!
      .then((db) => {
        if (active) setResult({ ip, cc: lookupCountry(addr, db) });
      })
      .catch(() => dbs.delete(n));
    return () => {
      active = false;
    };
  }, [ip]);
  if (!result.cc || result.ip !== ip) return null;
  const cc = result.cc;
  const icon = icons['../../node_modules/country-flag-icons/3x2/' + cc + '.svg'];
  return (
    <span title={cc + ' · IP geolocation by DB-IP'}>
      {' '}
      (
      {icon ? (
        <img
          alt={cc}
          width={17}
          height={12}
          style={{ display: 'inline-block', verticalAlign: 'middle', borderRadius: 2 }}
          src={icon}
        />
      ) : (
        cc
      )}
      )
    </span>
  );
});
