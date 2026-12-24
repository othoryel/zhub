// Build only the standard one-peer WireGuard format from explicit, provider-
// issued fields. This is never server provisioning or a network operation.
export interface LocalWireGuardFields {
  name: string;
  privateKey: string;
  publicKey: string;
  endpoint: string;
  address: string;
  allowedIps: string;
  dns: string;
  mtu: string;
  presharedKey: string;
  keepalive: string;
}

export const blankLocalWireGuardFields: LocalWireGuardFields = {
  name: '',
  privateKey: '', publicKey: '', endpoint: '', address: '', allowedIps: '',
  dns: '', mtu: '', presharedKey: '', keepalive: '',
};

export function buildLocalWireGuardConfig(fields: LocalWireGuardFields): string {
  const clean = (field: keyof LocalWireGuardFields, required = false): string => {
    const raw = fields[field];
    // The INI parser treats these as line or comment delimiters. Never allow
    // a scalar to introduce a directive, truncate a route or change sections.
    if (raw.length > 8192 || /[\p{Cc}#;]/u.test(raw)) throw new Error('Invalid profile field');
    const value = raw.trim();
    if (required && !value) throw new Error('Required profile field is empty');
    return value;
  };
  const optional = (key: string, field: keyof LocalWireGuardFields) => {
    const value = clean(field);
    return value ? [key + ' = ' + value] : [];
  };
  return [
    '[Interface]',
    'PrivateKey = ' + clean('privateKey', true),
    'Address = ' + clean('address', true),
    ...optional('DNS', 'dns'),
    ...optional('MTU', 'mtu'),
    '',
    '[Peer]',
    'PublicKey = ' + clean('publicKey', true),
    ...optional('PresharedKey', 'presharedKey'),
    'Endpoint = ' + clean('endpoint', true),
    'AllowedIPs = ' + clean('allowedIps', true),
    ...optional('PersistentKeepalive', 'keepalive'),
    '',
  ].join('\n');
}
