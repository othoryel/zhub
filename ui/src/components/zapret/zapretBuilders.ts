import type { ZapretConfig, ZapretRule } from '../../types';
import type { SelectOption } from '../Select';

export type PageTab = 'builder' | 'rules';
export type BuilderEngine = 'zapret2' | 'zapret1';
export type BuilderMethod = 'multisplit_seqovl' | 'fake_split' | 'hostfakesplit' | 'multidisorder';
export type BuilderFooling = 'none' | 'badseq' | 'ts' | 'autottl';
export type BuilderFakePacket = 'tls_google' | 'quic_4pda' | 'quic_google' | 'stun';

export interface BuilderTargets {
  youtube: boolean;
  discord: boolean;
  general: boolean;
  games: boolean;
  custom: boolean;
}

export interface BuilderState {
  name: string;
  engine: BuilderEngine;
  method: BuilderMethod;
  targets: BuilderTargets;
  customDomainsRaw: string;
  fooling: BuilderFooling;
  fakePacket: BuilderFakePacket;
}

export const FWTYPE_OPTIONS: SelectOption[] = [
  { value: 'nftables', label: 'nftables' },
  { value: 'iptables', label: 'iptables' },
];

export const PROTOCOL_OPTIONS: SelectOption[] = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'l7', label: 'L7' },
];

export const DPI_DESYNC_CHIPS = [
  'multisplit',
  'fake,multisplit',
  'hostfakesplit',
  'fake,multidisorder',
  'fake',
] as const;

export const FOOLING_CHIPS = ['ts', 'badseq', 'md5sig', 'badsum'] as const;

export const HOSTNAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;

export const CYRILLIC_MAP: Record<string, string> = {
  а: 'a',
  б: 'b',
  в: 'v',
  г: 'g',
  д: 'd',
  е: 'e',
  ё: 'e',
  ж: 'zh',
  з: 'z',
  и: 'i',
  й: 'y',
  к: 'k',
  л: 'l',
  м: 'm',
  н: 'n',
  о: 'o',
  п: 'p',
  р: 'r',
  с: 's',
  т: 't',
  у: 'u',
  ф: 'f',
  х: 'h',
  ц: 'ts',
  ч: 'ch',
  ш: 'sh',
  щ: 'sch',
  ъ: '',
  ы: 'y',
  ь: '',
  э: 'e',
  ю: 'yu',
  я: 'ya',
  є: 'ye',
  і: 'i',
  ї: 'yi',
  ґ: 'g',
  ä: 'ae',
  ö: 'oe',
  ü: 'ue',
  ß: 'ss',
  ñ: 'n',
  á: 'a',
  é: 'e',
  í: 'i',
  ó: 'o',
  ú: 'u',
};

export function transliterateToSlug(raw: string): string {
  const lower = raw.trim().toLowerCase();
  let mapped = '';
  for (const ch of lower) {
    if (ch in CYRILLIC_MAP) {
      mapped += CYRILLIC_MAP[ch];
    } else if (/[a-z0-9_-]/.test(ch)) {
      mapped += ch;
    } else {
      mapped += '-';
    }
  }
  const cleaned = mapped
    .replace(/-{2,}/g, '-')
    .replace(/^[-_]+|[-_]+$/g, '')
    .slice(0, 60)
    .replace(/[-_]+$/g, '');
  if (/^[a-z0-9][a-z0-9_-]{0,63}$/.test(cleaned)) {
    return cleaned;
  }
  return 'my-strategy';
}

export function sanitizeCustomDomains(raw: string): { valid: string[]; invalid: string[] } {
  const valid: string[] = [];
  const invalid: string[] = [];
  const seen = new Set<string>();
  const tokens = raw
    .split(/[\r\n,; ]+/)
    .map((x) => x.trim())
    .filter(Boolean);

  for (const token of tokens) {
    const cleaned = token
      .toLowerCase()
      .replace(/^https?:\/\//, '')
      .replace(/^www\./, '')
      .split('/')[0]
      .split(':')[0]
      .trim();
    if (!cleaned) continue;
    if (HOSTNAME_RE.test(cleaned)) {
      if (!seen.has(cleaned)) {
        seen.add(cleaned);
        valid.push(cleaned);
      }
    } else {
      invalid.push(token);
    }
  }
  return { valid, invalid };
}

export function createBlankRule(): ZapretRule {
  return {
    enabled: true,
    protocol: 'tcp',
    ports: '443',
    filter_l7: 'tls',
    hostlist_mode: 'user_hostlist',
    hostlist_domains: '',
    hostlist_file: 'list-general.txt',
    hostlist_exclude: '',
    ipset_file: '',
    dpi_desync: 'multisplit',
    split_pos: '2',
    split_seqovl: null,
    split_seqovl_pattern: '',
    fooling: 'ts',
    repeats: 6,
    ttl: null,
    autottl: '',
    fake_tls: '',
    fake_quic: '',
    fake_unknown_udp: '',
    fake_discord: '',
    fake_stun: '',
    ip_id: '',
    any_protocol: false,
    cutoff: '',
  };
}

export function parseLines(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
}


export function buildZapret2Preset(opts: BuilderState): string {
  // Exact blob aliases verified from assets/zapret2/lua/blobs.lua
  const blobMap: Record<
    BuilderFakePacket,
    { tls: string; seqovl: string; quic: string; discord: string; game: string }
  > = {
    tls_google: {
      tls: 'tls_google',
      seqovl: 'tls_google',
      quic: 'quic_google',
      discord: 'ACTIVE_DISCORD',
      game: 'ACTIVE_GAME',
    },
    quic_4pda: {
      tls: 'tls_4pda',
      seqovl: 'tls_4pda',
      quic: 'quic_4pda',
      discord: 'ACTIVE_DISCORD',
      game: 'quic_4pda',
    },
    quic_google: {
      tls: 'tls_google',
      seqovl: 'tls_google',
      quic: 'quic_google',
      discord: 'ACTIVE_DISCORD',
      game: 'quic_google',
    },
    stun: {
      tls: 'stun',
      seqovl: 'tls_google',
      quic: 'stun',
      discord: 'stun',
      game: 'stun',
    },
  };
  const blobs = blobMap[opts.fakePacket];

  const foolingToken = (required: boolean): string => {
    switch (opts.fooling) {
      case 'badseq':
        return ':tcp_seq=-10000:tcp_ack=-66000';
      case 'ts':
        return ':tcp_ts=-600000';
      case 'autottl':
        return ':ip_autottl=-2,3-20';
      case 'none':
      default:
        return required ? ':tcp_ts=-600000' : '';
    }
  };

  const tcpDesyncLines = (ipIdZero: boolean, payloadAll: boolean): string[] => {
    const ipId = ipIdZero ? ':ip_id=zero' : '';
    const pAll = payloadAll ? ':payload=all' : '';
    switch (opts.method) {
      case 'multisplit_seqovl': {
        const lines: string[] = [];
        if (opts.fooling !== 'none') {
          lines.push(
            `--lua-desync=fake:blob=${blobs.tls}${foolingToken(true)}${ipId}:repeats=6${pAll}`,
          );
        }
        lines.push(
          `--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=${blobs.seqovl}${ipId}${pAll}`,
        );
        return lines;
      }
      case 'fake_split':
        return [
          `--lua-desync=fake:blob=${blobs.tls}${foolingToken(true)}${ipId}:repeats=6${pAll}`,
          `--lua-desync=multisplit:pos=1,midsld${ipId}${pAll}`,
        ];
      case 'hostfakesplit':
        return [
          `--lua-desync=hostfakesplit:host=www.google.com${foolingToken(true)}${ipId}:repeats=4${pAll}`,
        ];
      case 'multidisorder': {
        const lines: string[] = [];
        if (opts.fooling !== 'none') {
          lines.push(
            `--lua-desync=fake:blob=${blobs.tls}${foolingToken(true)}${ipId}:repeats=6${pAll}`,
          );
        }
        lines.push(`--lua-desync=multidisorder:pos=1,midsld${ipId}${pAll}`);
        return lines;
      }
    }
  };

  const wfTcp = (opts.targets.discord ? '80,443,2053,2083,2087,2096,8443' : '80,443')
    + (opts.targets.games ? ',%GameFilterTCP%' : '');
  const wfUdp = (opts.targets.discord ? '443,19294-19344,50000-50100' : '443')
    + (opts.targets.games ? ',%GameFilterUDP%' : '');

  const header: string[] = [
    `--wf-tcp-out=${wfTcp} --wf-udp-out=${wfUdp} ^`,
    `--lua-init=@"%LUA%blobs.lua" ^`,
    `--lua-init=@"%LUA%zapret-lib.lua" ^`,
    `--lua-init=@"%LUA%zapret-antidpi.lua" ^`,
    '',
    '--template=i ^',
    '--ipset-exclude="%LISTS%ipset-exclude.txt" --ipset-exclude="%LISTS%ipset-exclude-user.txt" ^',
    '--new ^',
    '',
    '--template=h ^',
    '--hostlist-exclude="%LISTS%list-exclude.txt" --hostlist-exclude="%LISTS%list-exclude-user.txt" ^',
    '--import=i ^',
    '--new ^',
  ];

  const profiles: string[][] = [];

  if (opts.targets.general) {
    profiles.push([
      '--name="Domain Quic"',
      '--filter-udp=443',
      '--hostlist="%LISTS%list-general.txt" --hostlist="%LISTS%list-general-user.txt"',
      '--import=h',
      '--payload=quic_initial',
      `--lua-desync=fake:blob=${blobs.quic}:repeats=6`,
    ]);
  }

  if (opts.targets.discord) {
    profiles.push([
      '--name="Discord Voice"',
      '--filter-udp=19294-19344,50000-50100',
      '--filter-l7=discord,stun',
      '--payload=discord_ip_discovery,stun',
      `--lua-desync=fake:blob=${blobs.discord}:repeats=6`,
    ]);
    profiles.push([
      '--name="Discord Media"',
      '--filter-tcp=2053,2083,2087,2096,8443',
      '--hostlist-domains=discord.media',
      '--payload=tls_client_hello',
      ...tcpDesyncLines(false, false),
    ]);
  }

  if (opts.targets.youtube) {
    profiles.push([
      '--name="Youtube"',
      '--filter-tcp=443',
      '--hostlist="%LISTS%list-google.txt"',
      '--payload=tls_client_hello',
      ...tcpDesyncLines(true, false),
    ]);
  }

  if (opts.targets.general) {
    profiles.push([
      '--name="Domain TLS"',
      '--filter-tcp=80,443',
      '--hostlist="%LISTS%list-general.txt" --hostlist="%LISTS%list-general-user.txt"',
      '--import=h',
      '--payload=tls_client_hello,http_req',
      ...tcpDesyncLines(false, false),
    ]);
  }

  if (opts.targets.custom) {
    const { valid } = sanitizeCustomDomains(opts.customDomainsRaw);
    if (valid.length > 0) {
      profiles.push([
        '--name="Custom Domains"',
        '--filter-tcp=80,443',
        `--hostlist-domains=${valid.join(',')}`,
        '--payload=tls_client_hello,http_req',
        ...tcpDesyncLines(false, false),
      ]);
    }
  }

  if (opts.targets.games) {
    profiles.push([
      '--name="GameFilter TCP"',
      '--filter-tcp=%GameFilterTCP%',
      '--ipset="%LISTS%ipset-all.txt"',
      '--import=i',
      '--out-range=-n3',
      '--payload=all',
      ...tcpDesyncLines(false, true),
    ]);
    profiles.push([
      '--name="GameFilter UDP"',
      '--filter-udp=%GameFilterUDP%',
      '--ipset="%LISTS%ipset-all.txt"',
      '--import=i',
      '--out-range=-n2',
      '--payload=all',
      `--lua-desync=fake:blob=${blobs.game}:repeats=12:payload=all`,
    ]);
  }

  const bodyLines: string[] = [...header];
  profiles.forEach((profile, idx) => {
    const isLast = idx === profiles.length - 1;
    bodyLines.push('');
    profile.forEach((line, lineIdx) => {
      const isLastLineOverall = isLast && lineIdx === profile.length - 1;
      bodyLines.push(isLastLineOverall ? line : `${line} ^`);
    });
    if (!isLast) {
      bodyLines.push('--new ^');
    }
  });

  return bodyLines.join('\n');
}

export function buildZapret1Config(opts: BuilderState): ZapretConfig {
  const v1FakeMap: Record<BuilderFakePacket, { tls: string; quic: string; udp: string }> = {
    tls_google: {
      tls: 'tls_clienthello_www_google_com.bin',
      quic: 'quic_initial_www_google_com.bin',
      udp: 'stun.bin',
    },
    quic_4pda: {
      tls: 'tls_clienthello_4pda_to.bin',
      quic: 'quic_initial_www_google_com.bin',
      udp: 'quic_initial_www_google_com.bin',
    },
    quic_google: {
      tls: 'tls_clienthello_www_google_com.bin',
      quic: 'quic_initial_www_google_com.bin',
      udp: 'quic_initial_www_google_com.bin',
    },
    stun: {
      tls: 'tls_clienthello_www_google_com.bin',
      quic: 'stun.bin',
      udp: 'stun.bin',
    },
  };
  const fakes = v1FakeMap[opts.fakePacket];

  const foolingVal = (required: boolean): string => {
    if (opts.fooling === 'badseq') return 'badseq';
    if (opts.fooling === 'ts') return 'ts';
    if (opts.fooling === 'autottl') return '';
    return required ? 'ts' : '';
  };
  const autottlVal = opts.fooling === 'autottl' ? '2' : '';

  const makeTcpRule = (
    ports: string,
    filterL7: string,
    hostlistMode: string,
    hostlistDomains: string,
    ipIdZero: boolean,
  ): ZapretRule => {
    const base: ZapretRule = {
      enabled: true,
      protocol: 'tcp',
      ports,
      filter_l7: filterL7,
      hostlist_mode: hostlistMode,
      hostlist_domains: hostlistDomains,
      hostlist_file: '',
      hostlist_exclude: '',
      ipset_file: '',
      dpi_desync: 'multisplit',
      split_pos: '2',
      split_seqovl: null,
      split_seqovl_pattern: '',
      fooling: '',
      repeats: null,
      ttl: null,
      autottl: autottlVal,
      fake_tls: '',
      fake_quic: '',
      fake_unknown_udp: '',
      fake_discord: '',
      fake_stun: '',
      ip_id: ipIdZero ? 'zero' : '',
      any_protocol: false,
      cutoff: '',
    };

    switch (opts.method) {
      case 'multisplit_seqovl':
        return {
          ...base,
          dpi_desync: opts.fooling === 'none' ? 'multisplit' : 'fake,multisplit',
          split_pos: '2',
          split_seqovl: 681,
          split_seqovl_pattern: fakes.tls,
          fooling: foolingVal(false),
          fake_tls: opts.fooling === 'none' ? '' : fakes.tls,
          repeats: opts.fooling === 'none' ? null : 6,
        };
      case 'fake_split':
        return {
          ...base,
          dpi_desync: 'fake,multisplit',
          split_pos: '1,midsld',
          fooling: foolingVal(opts.fooling !== 'autottl'),
          fake_tls: fakes.tls,
          repeats: 6,
        };
      case 'hostfakesplit':
        return {
          ...base,
          dpi_desync: 'hostfakesplit',
          split_pos: '',
          fooling: foolingVal(opts.fooling !== 'autottl'),
          repeats: 4,
        };
      case 'multidisorder':
        return {
          ...base,
          dpi_desync: opts.fooling === 'none' ? 'multidisorder' : 'fake,multidisorder',
          split_pos: '1,midsld',
          fooling: foolingVal(false),
          fake_tls: opts.fooling === 'none' ? '' : fakes.tls,
          repeats: opts.fooling === 'none' ? null : 6,
        };
    }
  };

  const rules: ZapretRule[] = [];

  if (opts.targets.youtube) {
    rules.push(
      makeTcpRule(
        '443',
        'tls',
        'custom_domains',
        'youtube.com,googlevideo.com,ytimg.com,youtu.be,ggpht.com',
        true,
      ),
    );
  }

  if (opts.targets.discord) {
    rules.push({
      ...createBlankRule(),
      protocol: 'udp',
      ports: '50000-50100',
      filter_l7: 'discord,stun',
      hostlist_mode: 'none',
      hostlist_file: '',
      dpi_desync: 'fake',
      split_pos: '',
      fooling: '',
      repeats: 6,
      fake_stun: 'stun.bin',
    });
    rules.push(
      makeTcpRule(
        '443,2053,2083,2087,2096,8443',
        'tls',
        'custom_domains',
        'discord.com,discord.gg,discord.media,discordapp.com,discordapp.net',
        false,
      ),
    );
  }

  if (opts.targets.general) {
    rules.push({
      ...createBlankRule(),
      protocol: 'udp',
      ports: '443',
      filter_l7: 'quic',
      hostlist_mode: 'hostlist_placeholder',
      hostlist_file: '',
      dpi_desync: 'fake',
      split_pos: '',
      fooling: '',
      repeats: 6,
      fake_quic: fakes.quic,
      cutoff: 'n2',
    });
    rules.push(makeTcpRule('80,443', 'tls,http', 'hostlist_placeholder', '', false));
  }

  if (opts.targets.custom) {
    const { valid } = sanitizeCustomDomains(opts.customDomainsRaw);
    if (valid.length > 0) {
      rules.push(makeTcpRule('80,443', 'tls,http', 'custom_domains', valid.join(','), false));
    }
  }

  if (opts.targets.games) {
    rules.push({
      ...createBlankRule(),
      protocol: 'udp',
      ports: '1024-65535',
      filter_l7: '',
      hostlist_mode: 'none',
      hostlist_file: '',
      dpi_desync: 'fake',
      split_pos: '',
      fooling: '',
      repeats: 8,
      fake_unknown_udp: fakes.udp,
      any_protocol: true,
      cutoff: 'n2',
    });
  }

  const tcpPorts = opts.targets.discord ? '80,443,2053,2083,2087,2096,8443' : '80,443';
  const udpPortsParts = ['443'];
  if (opts.targets.discord) udpPortsParts.push('50000-50100');
  if (opts.targets.games) udpPortsParts.push('1024-65535');

  return {
    fwtype: 'nftables',
    mode_filter: 'hostlist',
    disable_ipv6: false,
    nfqws_enable: true,
    nfqws_ports_tcp: tcpPorts,
    nfqws_ports_udp: udpPortsParts.join(','),
    nfqws_tcp_pkt_out: 9,
    nfqws_tcp_pkt_in: 3,
    nfqws_udp_pkt_out: 9,
    nfqws_udp_pkt_in: 0,
    autohostlist_retrans_threshold: 3,
    autohostlist_fail_threshold: 3,
    autohostlist_fail_time: 60,
    rules,
  };
}

// The importer reads asset basenames. Keep machine-specific paths (including spaces)
// out of the strategy text and let the backend resolve them for the current OS.
export function buildZapret1Import(cfg: ZapretConfig): string {
  return generateLocalPreviews(cfg, '/opt/zapret').linux;
}

export function resolveZapretBaseDir(installDir?: string): string {
  const cleaned = installDir?.trim().replace(/[\\/]+$/, '');
  return cleaned || '/var/lib/zhub/zapret';
}

export function buildZapret2LinuxOptPreview(opts: BuilderState, installDir?: string): string {
  const baseDir = resolveZapretBaseDir(installDir);
  const preset = buildZapret2Preset(opts);
  const optLines = preset
    .split('\n')
    .map((line) => line.replace(/\s*\^$/, '').trim())
    .filter((line) => line.length > 0 && !line.startsWith('--wf-'))
    .map((line) =>
      line
        .replace(/%LUA%/g, `${baseDir}/lua/`)
        .replace(/%LISTS%/g, `${baseDir}/lists/`)
        .replace(/%BIN%/g, `${baseDir}/files/fake/`),
    );
  return `NFQWS2_OPT='\n--qnum=200 --fwmark=0x40000000\n${optLines.join('\n')}\n'`;
}

export function generateLocalPreviews(
  cfg: ZapretConfig,
  installDir?: string,
): { linux: string; winws: string } {
  const baseDir = resolveZapretBaseDir(installDir);
  const ruleArgs = (r: ZapretRule, expandPlaceholder: boolean, forWindows: boolean): string[] => {
    const listPath = (file: string) =>
      forWindows ? `lists\\${file}` : `${baseDir}/ipset/${file}`;
    const fakePath = (file: string) =>
      forWindows ? `bin\\${file}` : `${baseDir}/files/fake/${file}`;
    const args: string[] = [];
    if (r.protocol === 'udp') {
      if (r.ports) args.push(`--filter-udp=${r.ports}`);
    } else if (r.protocol === 'tcp') {
      if (r.ports) args.push(`--filter-tcp=${r.ports}`);
    }
    if (r.filter_l7) args.push(`--filter-l7=${r.filter_l7}`);
    if (r.hostlist_mode === 'hostlist_placeholder') {
      args.push(expandPlaceholder ? '--hostlist=zapret-hosts-user.txt' : '<HOSTLIST>');
    } else if (r.hostlist_mode === 'hostlist_noauto_placeholder') {
      args.push(expandPlaceholder ? '--hostlist=zapret-hosts-user.txt' : '<HOSTLIST_NOAUTO>');
    } else if (r.hostlist_mode === 'user_hostlist' && r.hostlist_file) {
      args.push(`--hostlist=${listPath(r.hostlist_file)}`);
    } else if (r.hostlist_mode === 'custom_domains' && r.hostlist_domains) {
      args.push(`--hostlist-domains=${r.hostlist_domains}`);
    } else if (r.hostlist_mode === 'auto_hostlist' && r.hostlist_file) {
      args.push(`--hostlist-auto=${listPath(r.hostlist_file)}`);
    } else if (r.hostlist_mode === 'ipset' && r.ipset_file) {
      args.push(`--ipset=${listPath(r.ipset_file)}`);
    }
    if (r.hostlist_exclude) args.push(`--hostlist-exclude=${listPath(r.hostlist_exclude)}`);
    if (r.ip_id) args.push(`--ip-id=${r.ip_id}`);
    if (r.dpi_desync) args.push(`--dpi-desync=${r.dpi_desync}`);
    if (r.split_pos) args.push(`--dpi-desync-split-pos=${r.split_pos}`);
    if (r.split_seqovl !== null) args.push(`--dpi-desync-split-seqovl=${r.split_seqovl}`);
    if (r.split_seqovl_pattern) {
      args.push(`--dpi-desync-split-seqovl-pattern=${fakePath(r.split_seqovl_pattern)}`);
    }
    if (r.fooling) args.push(`--dpi-desync-fooling=${r.fooling}`);
    if (r.autottl === 'auto') args.push('--dpi-desync-autottl');
    else if (r.autottl) args.push(`--dpi-desync-autottl=${r.autottl}`);
    if (r.ttl !== null) args.push(`--dpi-desync-ttl=${r.ttl}`);
    if (r.repeats !== null) args.push(`--dpi-desync-repeats=${r.repeats}`);
    if (r.any_protocol) args.push('--dpi-desync-any-protocol=1');
    if (r.fake_tls) args.push(`--dpi-desync-fake-tls=${fakePath(r.fake_tls)}`);
    if (r.fake_quic) args.push(`--dpi-desync-fake-quic=${fakePath(r.fake_quic)}`);
    if (r.fake_unknown_udp) {
      args.push(`--dpi-desync-fake-unknown-udp=${fakePath(r.fake_unknown_udp)}`);
    }
    if (r.fake_discord) {
      args.push(`--dpi-desync-fake-discord=${fakePath(r.fake_discord)}`);
    }
    if (r.fake_stun) args.push(`--dpi-desync-fake-stun=${fakePath(r.fake_stun)}`);
    if (r.cutoff) args.push(`--dpi-desync-cutoff=${r.cutoff}`);
    return args;
  };

  const enabledRules = cfg.rules.filter((r) => r.enabled);
  const optBlock = enabledRules.map((r) => ruleArgs(r, false, false).join(' ')).join(' --new\n');

  const linux = [
    `FWTYPE=${cfg.fwtype}`,
    `MODE_FILTER=${cfg.mode_filter}`,
    `DISABLE_IPV6=${cfg.disable_ipv6 ? 1 : 0}`,
    `NFQWS_ENABLE=${cfg.nfqws_enable ? 1 : 0}`,
    `NFQWS_PORTS_TCP=${cfg.nfqws_ports_tcp}`,
    `NFQWS_PORTS_UDP=${cfg.nfqws_ports_udp}`,
    `NFQWS_TCP_PKT_OUT=${cfg.nfqws_tcp_pkt_out}`,
    `NFQWS_TCP_PKT_IN=${cfg.nfqws_tcp_pkt_in}`,
    `NFQWS_UDP_PKT_OUT=${cfg.nfqws_udp_pkt_out}`,
    `NFQWS_UDP_PKT_IN=${cfg.nfqws_udp_pkt_in}`,
    `AUTOHOSTLIST_RETRANS_THRESHOLD=${cfg.autohostlist_retrans_threshold}`,
    `AUTOHOSTLIST_FAIL_THRESHOLD=${cfg.autohostlist_fail_threshold}`,
    `AUTOHOSTLIST_FAIL_TIME=${cfg.autohostlist_fail_time}`,
    `NFQWS_OPT='\n${optBlock}\n'`,
  ].join('\n');

  const winws = [
    'winws.exe',
    `--wf-tcp=${cfg.nfqws_ports_tcp || '80,443'}`,
    `--wf-udp=${cfg.nfqws_ports_udp || '443'}`,
    ...enabledRules.flatMap((r, idx) =>
      idx === enabledRules.length - 1
        ? ruleArgs(r, true, true)
        : [...ruleArgs(r, true, true), '--new'],
    ),
  ].join(' ');

  return { linux, winws };
}

