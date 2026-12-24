import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  Code2,
  Copy,
  Gamepad2,
  Info,
  Layers,
  Loader2,
  Play,
  Plus,
  Save,
  Sliders,
  Sparkles,
  Terminal,
  Trash2,
} from 'lucide-react';
import { api } from '../api';
import { Select, type SelectOption } from '../components/Select';
import { Tooltip } from '../components/ui';
import { t, type ResolvedLang } from '../i18n';
import { useZhubStore } from '../store';
import type { ZapretConfig, ZapretRule } from '../types';

export interface ZapretConfigPageProps {
  embedded?: boolean;
  initialStrategyId?: string | null;
  onConsumedInitialStrategy?: () => void;
}

type PageTab = 'builder' | 'rules';
type BuilderEngine = 'zapret2' | 'zapret1';
type BuilderMethod = 'multisplit_seqovl' | 'fake_split' | 'hostfakesplit' | 'multidisorder';
type BuilderFooling = 'none' | 'badseq' | 'ts' | 'autottl';
type BuilderFakePacket = 'tls_google' | 'quic_4pda' | 'quic_google' | 'stun';

interface BuilderTargets {
  youtube: boolean;
  discord: boolean;
  general: boolean;
  games: boolean;
  custom: boolean;
}

interface BuilderState {
  name: string;
  engine: BuilderEngine;
  method: BuilderMethod;
  targets: BuilderTargets;
  customDomainsRaw: string;
  fooling: BuilderFooling;
  fakePacket: BuilderFakePacket;
}

const FWTYPE_OPTIONS: SelectOption[] = [
  { value: 'nftables', label: 'nftables' },
  { value: 'iptables', label: 'iptables' },
];

const PROTOCOL_OPTIONS: SelectOption[] = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'l7', label: 'L7' },
];

const DPI_DESYNC_CHIPS = [
  'multisplit',
  'fake,multisplit',
  'hostfakesplit',
  'fake,multidisorder',
  'fake',
] as const;

const FOOLING_CHIPS = ['ts', 'badseq', 'md5sig', 'badsum'] as const;

const HOSTNAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;

const CYRILLIC_MAP: Record<string, string> = {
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

function transliterateToSlug(raw: string): string {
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

function sanitizeCustomDomains(raw: string): { valid: string[]; invalid: string[] } {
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

function createBlankRule(): ZapretRule {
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

function parseLines(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
}

function zapretUiCopy(lang: ResolvedLang, isLinux: boolean) {
  switch (lang) {
    case 'ru':
      return {
        tabBuilder: 'Конструктор стратегии',
        tabRules: 'Подробные правила',
        recommended: 'Рекомендуется',
        builderIntro:
          'Здесь можно собрать свою настройку обхода без знания команд. Если не разбираетесь — просто оставьте значения по умолчанию, отметьте нужные сайты в Шаге 2 и нажмите «Создать и применить».',
        quickGuideTitle: 'Не знаете, что выбирать? Вот простая шпаргалка:',
        quickGuideItems: [
          'Сначала ничего не меняйте в Шаге 1, 3 и 4 — просто отметьте сервисы в Шаге 2 (например, YouTube и Discord) и нажмите «Создать и применить».',
          'Если видео или сайт всё равно не грузятся — поменяйте Шаг 1 на «Fake TLS + Split» или «Multidisorder».',
          'Если сайты начали открываться хуже обычного — поставьте в Шаге 3 вариант «Без фейка / SeqOvl».',
        ],
        nameLabel: 'Название вашей настройки',
        namePlaceholder: 'Мой YouTube + Discord',
        slugPreview: 'ID в списке:',
        engineLabel: 'Какую версию Zapret использовать',
        engineV2: 'Zapret 2 (рекомендуется)',
        engineV2Hint: isLinux
          ? 'Более новая версия: лучше открывает YouTube, Discord и игры. Выбирайте её почти всегда.'
          : 'Более новая версия: лучше открывает YouTube, Discord и игры. Выбирайте её почти всегда.',
        engineV1: 'Zapret 1 (старая)',
        engineV1Hint: isLinux
          ? 'Классический nfqws. Нужна, только если ваша старая настройка не запускается в Zapret 2.'
          : 'Старая версия. Нужна, только если новая у вас работает хуже или нужен старый конфиг.',
        step1Title: 'Шаг 1 — Как обходить блокировку',
        step1Hint: 'Представьте, что фильтр провайдера читает название сайта на старте подключения. Этот пункт решает, как его запутать.',
        methods: {
          multisplit_seqovl: {
            title: 'Multisplit + SeqOvl',
            desc: 'Режет первый запрос к сайту на кусочки с небольшим наложением, чтобы фильтр не смог прочитать имя сайта. Когда выбирать: начинайте всегда с него — это самый безопасный и стабильный вариант для YouTube и Discord.',
          },
          fake_split: {
            title: 'Fake TLS + Split',
            desc: 'Сначала кидает фильтру поддельный запрос-пустышку, а следом режет настоящий. Когда выбирать: если первый вариант не пробивает YouTube или сайт продолжает зависать.',
          },
          hostfakesplit: {
            title: 'HostFakeSplit',
            desc: 'Подставляет в запрос-обманку имя www.google.com, чтобы фильтр подумал, что вы открываете обычный Google. Когда выбирать: при жёсткой блокировке конкретного сайта или провайдера.',
          },
          multidisorder: {
            title: 'Multidisorder',
            desc: 'Отправляет кусочки запроса не по порядку, а задом наперёд — обычный фильтр в них путается. Когда выбирать: когда ни один из вариантов выше не помог.',
          },
        },
        step2Title: 'Шаг 2 — Для чего включить обход',
        step2Hint: 'Отметьте только то, что у вас тормозит или не открывается. Обычные сайты (банки, маркетплейсы, поиск) программа трогать не будет.',
        targets: {
          youtube: 'YouTube (видео + картинки)',
          discord: 'Discord (чаты + голос и стрим)',
          general: 'Общий список заблокированных сайтов',
          games: 'Игры и голосовой трафик (GameFilter)',
          custom: 'Свои сайты (вписать вручную)',
        },
        targetDescs: {
          youtube: 'Нужно, если YouTube не открывается, бесконечно крутит загрузку или не ставит высокое качество.',
          discord: 'Чинит вход в Discord, сообщения, загрузку картинок и голосовые каналы (если висит «Подключение к RTC»).',
          general: 'Готовая база популярных заблокированных сайтов. Удобно, если нужно «просто чтобы всё открывалось».',
          games: 'Включайте, только если не пускает в онлайн-матч (FACEIT, Roblox и др.). Если всё и так работает — оставьте выключенным, чтобы не рос пинг.',
          custom: 'Отметьте, если не открывается какой-то конкретный сайт, и впишите его адрес ниже (например: x.com).',
        },
        customDomainsLabel: 'Адреса ваших сайтов (по одному в строке или через запятую, без https://)',
        customDomainsPlaceholder: 'instagram.com\nx.com\nntc.party',
        invalidDomainsHint: 'Пропущены некорректные адреса:',
        gamesDisabled: 'Игровые правила не будут работать. В настройках игр включите GameFilter и выберите активный режим IPSet.',
        noTargetsWarning: 'Отметьте хотя бы один пункт выше или впишите свой сайт.',
        step3Title: 'Шаг 3 — Как спрятать обманку от самого сайта',
        step3Hint: 'Обманка нужна только для фильтра провайдера. Настоящему сайту она может помешать — здесь выбирается способ, как сделать так, чтобы сайт её проигнорировал.',
        foolings: {
          none: {
            title: 'Без обманки (самый безопасный)',
            desc: 'Не шлёт фальшивых пакетов, только аккуратно режет запрос. Когда выбирать: если с обманками сайты начинают глючить или не грузятся.',
          },
          badseq: {
            title: 'badseq (сдвиг номера)',
            desc: 'Портит служебный номер у фальшивки — фильтр её читает, а сайт сразу выкидывает. Когда выбирать: если «ts» ниже не сработал.',
          },
          ts: {
            title: 'ts (метка времени)',
            desc: 'Прячет фальшивку через отметку времени. Когда выбирать: хороший универсальный вариант — часто работает лучше всех у большинства провайдеров.',
          },
          autottl: {
            title: 'AutoTTL (короткий срок жизни)',
            desc: 'Делает так, чтобы фальшивый пакет «доехал» только до фильтра провайдера и исчез раньше, чем дойдёт до сайта. Когда выбирать: при капризных сайтах и жёстком фильтре.',
          },
        },
        step4Title: 'Шаг 4 — Под какой сайт маскироваться',
        step4Hint: 'Программа берёт готовый образец безобидного запроса и притворяется им перед фильтром провайдера.',
        step4QuickPick: 'Подсказка: для YouTube и сайтов берите Google TLS или Google QUIC. Для игр и Discord чаще лучше работают 4PDA QUIC или STUN. Не знаете — оставьте Google TLS.',
        fakeOptions: {
          tls_google: {
            label: 'Google TLS',
            desc: 'Притворяется обычным открытием Google. Подходит в большинстве случаев — оставляйте, если не уверены.',
          },
          quic_4pda: {
            label: '4PDA QUIC',
            desc: 'Притворяется запросом к 4pda.to. Часто лучше пробивает игры (FACEIT, Roblox) и жёсткие блокировки.',
          },
          quic_google: {
            label: 'Google QUIC',
            desc: 'Быстрый видеопротокол Google. Попробуйте его, если тормозит видео в YouTube в браузере.',
          },
          stun: {
            label: 'STUN',
            desc: 'Короткий пакет голосовых звонков. Хорош для голоса в Discord и онлайн-игр по UDP.',
          },
        },
        previewTitle: 'Итог: что сделает ваша настройка',
        previewShowCode: 'Показать сгенерированный конфиг',
        previewHideCode: 'Скрыть сгенерированный конфиг',
        createApplyBtn: 'Создать и применить',
        saveListBtn: 'Сохранить в список',
        builderCreatedApplied: 'Стратегия создана и применена',
        builderSavedToList: 'Стратегия сохранена в список',
        previewEngine: 'Движок:',
        previewMethod: 'Метод:',
        previewTargets: 'Сервисы:',
        previewFooling: 'Маскировка:',
        previewFake: 'Фейк-пакет:',
        // Tab 2 (Detailed rules)
        z2ReadonlyTitle: 'Пресет Zapret 2 (Lua) открыт в режиме просмотра',
        z2ReadonlyDesc:
          'Встроенные стратегии Zapret 2 используют Lua-сценарии и защищены от прямой правки. Откройте его в конструкторе, чтобы быстро сделать настраиваемую копию.',
        z2OpenBuilderBtn: 'Открыть в конструкторе / Создать копию',
        globalSectionTitle: 'Общие параметры перехвата',
        globalSectionHint:
          'Задают, какие порты и сколько первых пакетов каждого соединения передаются в Zapret.',
        linuxStripTitle: 'Параметры Linux (nftables / nfqws)',
        linuxStripHint: 'На Windows эти настройки не используются — они нужны только для Linux-конфига.',
        fieldDesc: {
          fwtype: 'Движок файрвола в Linux: современный nftables или классический iptables.',
          nfqws_enable: 'Включает фоновый процесс nfqws в Linux для обработки перехваченных пакетов.',
          mode_filter:
            'Кого обрабатывать: только домены из списков (hostlist), автообучение (autohostlist), IP-список (ipset) или весь трафик (none).',
          ports_tcp: isLinux
            ? 'TCP-порты, перехватываемые nftables / iptables (обычно 80,443).'
            : 'TCP-порты, перехватываемые WinDivert / файрволом (обычно 80,443).',
          ports_udp: 'UDP-порты для QUIC, голоса Discord и игр (например, 443,50000-50100).',
          disable_ipv6: 'Отключает фильтрацию IPv6-трафика, если провайдер работает только по IPv4.',
          tcp_pkt_out: 'Сколько первых исходящих TCP-пакетов соединения анализировать (обычно 6–12).',
          tcp_pkt_in: 'Сколько входящих TCP-пакетов читать для автоопределения блокировок и AutoTTL.',
          udp_pkt_out: 'Сколько первых исходящих UDP-пакетов передавать в Zapret (обычно 6–12).',
          udp_pkt_in: 'Сколько входящих UDP-пакетов анализировать (0 — не перехватывать входящий UDP).',
          retrans_threshold: 'После скольких повторных отправок TCP считать сайт заблокированным.',
          fail_threshold: 'Сколько неудачных попыток подряд нужно для добавления домена в autohostlist.',
          fail_time: 'Окно времени в секундах, за которое считаются сбои autohostlist.',
        },
        hostlistModeLabels: {
          none: 'none — без списка (весь трафик на порту)',
          user_hostlist: 'user_hostlist — файл списка доменов',
          auto_hostlist: 'auto_hostlist — автосписок с обучением',
          custom_domains: 'custom_domains — домены прямо в правиле',
          ipset: 'ipset — список IP-адресов / подсетей',
          hostlist_placeholder: '<HOSTLIST> — стандартный список + авто',
          hostlist_noauto_placeholder: '<HOSTLIST_NOAUTO> — только ручной список',
        },
        modeFilterLabels: {
          none: 'none — весь трафик',
          hostlist: 'hostlist — по списку доменов',
          autohostlist: 'autohostlist — автопополнение списка',
          ipset: 'ipset — по списку IP',
        },
        ruleDesc: {
          protocol: 'Транспортный протокол правила: TCP (сайты/TLS), UDP (QUIC/голос/игры) или L7.',
          ports: 'Порты или диапазоны через запятую, к которым применяется правило (напр. 443 или 50000-50100).',
          filter_l7: 'Уточнение протокола прикладного уровня: tls, http, quic, discord, stun.',
          hostlist_mode: 'Определяет, к каким сайтам или IP применяется это правило.',
          dpi_desync: 'Способ обхода DPI: нарезка (multisplit), фейк (fake), подмена SNI (hostfakesplit) и др.',
          split_pos: 'Точка разреза пакета: номер байта (1, 2) или маркер домена (midsld, sniext+1).',
          split_seqovl: 'Длина перекрытия TCP-последовательности в байтах (например 681) для обмана ТСПУ.',
          fooling: 'Как испортить фейковый пакет, чтобы сервер его отбросил, а DPI принял.',
          repeats: 'Сколько раз продублировать фейковый пакет (обычно 4–12; выше — надёжнее для UDP).',
          ttl: 'Жёсткий TTL (количество узлов) для фейка. Оставьте пустым, если используете AutoTTL или fooling.',
          autottl: 'Автоподбор TTL по ответу сервера (например 2 или -2,3-20), чтобы фейк «умер» сразу за DPI.',
          ip_id: 'Управление полем IP ID: zero (обнулить, полезно для YouTube), rnd, seq или пусто.',
          cutoff: 'Останавливает обработку соединения после N пакетов (напр. n2 — только первые 2 пакета).',
          filesTitle: 'Файлы списков доменов, IP и фейк-пакетов',
          filesHint: 'Указывайте только имя файла (например list-general.txt или stun.bin) без папок и слешей.',
          hostlist_file: 'Имя файла со списком доменов (для режимов user_hostlist / auto_hostlist).',
          hostlist_domains: 'Домены через запятую для режима custom_domains (напр. youtube.com,discord.media).',
          hostlist_exclude: 'Файл с доменами-исключениями, которые правило не должно трогать.',
          ipset_file: 'Файл со списком IP-адресов / CIDR (для режима ipset).',
          split_seqovl_pattern: 'Бинарный .bin-шаблон для заполнения перекрытия seqovl (напр. tls_clienthello_www_google_com.bin).',
          fake_tls: 'Файл .bin (или 0x...) фейкового TLS ClientHello для HTTPS.',
          fake_quic: 'Файл .bin фейкового QUIC Initial для UDP :443.',
          fake_unknown_udp: 'Файл .bin фейкового пакета для прочего UDP-трафика и игр.',
          fake_discord_stun: 'Фейки .bin для обнаружения IP в Discord Voice и пакетов STUN.',
          any_protocol: 'Применять обход ко всем пакетам на порту, даже если протокол L7 не распознан (важно для игр).',
          customDomainsHint: 'Сайты, которые всегда попадают в пользовательский список обхода (по одному в строке).',
          excludeDomainsHint: 'Сайты и банки, которые Zapret никогда не должен трогать (по одному в строке).',
        },
        quickPresetsLabel: 'Быстрый выбор:',
        ruleSummary: {
          anyPort: 'все порты',
          splits: 'Режет запрос',
          fakeAndSplits: 'Отправляет фейк и режет запрос',
          fakeOnly: 'Отправляет фейк-пакеты',
          hostFake: 'Подменяет SNI в обманке',
          disorder: 'Отправляет фрагменты в обратном порядке',
          fakeDisorder: 'Фейк + фрагменты в обратном порядке',
          desync: 'Десинхронизация',
          atPos: 'на позиции',
          withSeqovl: 'с перекрытием',
          bytes: 'байт',
          fooling: 'маскировка',
          repeats: 'повторов',
          domains: 'домены',
          disabledTag: 'Отключено',
        },
      };
    default:
      return {
        tabBuilder: 'Strategy Builder',
        tabRules: 'Detailed Rules',
        recommended: 'Recommended',
        builderIntro:
          'Build a working custom strategy in 10 seconds without memorizing CLI flags — pick a method, targets, and fooling.',
        nameLabel: 'Strategy name',
        namePlaceholder: 'My YouTube + Discord',
        slugPreview: 'Strategy ID:',
        engineLabel: 'Bypass engine',
        engineV2: 'Zapret 2 (Lua — recommended)',
        engineV2Hint: isLinux
          ? 'Modern nfqws2 with Lua scripts, GameFilter support, and precise TLS splitting over nftables.'
          : 'Modern winws2.exe with Lua scripts, GameFilter support, and precise TLS splitting.',
        engineV1: 'Zapret 1',
        engineV1Hint: isLinux
          ? 'Classic nfqws — simple rule structure for nftables / iptables.'
          : 'Classic winws.exe / nfqws — simple rule structure for legacy compatibility.',
        step1Title: 'Step 1 — Base bypass method',
        step1Hint: 'Controls how Zapret disrupts DPI inspection of your connections.',
        methods: {
          multisplit_seqovl: {
            title: 'Multisplit + SeqOvl',
            desc: 'Splits TLS ClientHello with sequence overlap; most reliable for YouTube and Discord.',
          },
          fake_split: {
            title: 'Fake TLS + Split',
            desc: 'Sends a decoy packet to fool DPI first, then splits the real request.',
          },
          hostfakesplit: {
            title: 'HostFakeSplit',
            desc: 'Spoofs the decoy hostname (SNI) to www.google.com to bypass strict domain filters.',
          },
          multidisorder: {
            title: 'Multidisorder',
            desc: 'Sends request fragments in reverse order; helps when standard splitting fails.',
          },
        },
        step2Title: 'Step 2 — What to bypass',
        step2Hint: 'Pick only the services you need so regular websites stay untouched.',
        targets: {
          youtube: 'YouTube (video + CDN)',
          discord: 'Discord (chat + voice UDP)',
          general: 'General site list',
          games: 'Games & UDP (GameFilter)',
          custom: 'Custom domains',
        },
        targetDescs: {
          youtube: 'Pick if YouTube fails to load, buffers, or drops video quality.',
          discord: 'Fixes Discord chat, images, and stuck voice channels.',
          general: 'Built-in list of commonly restricted websites.',
          games: 'Turn on only if a match fails to connect, so normal game ping stays untouched.',
          custom: 'Enter specific websites manually (e.g. x.com).',
        },
        quickGuideTitle: 'Not sure what to pick? Start here:',
        quickGuideItems: [
          'Leave Steps 1, 3, and 4 as default, tick your apps in Step 2, and click “Create & apply”.',
          'If a site is still blocked, switch Step 1 to “Fake TLS + Split” or “Multidisorder”.',
          'If regular sites act weird, switch Step 3 to “No fake / SeqOvl only”.',
        ],
        step4QuickPick: 'Tip: Use Google TLS or Google QUIC for YouTube & websites; 4PDA QUIC or STUN for games & Discord.',
        customDomainsLabel: 'Extra domains (one per line or comma-separated)',
        customDomainsPlaceholder: 'instagram.com\nx.com',
        invalidDomainsHint: 'Skipped invalid domains:',
        gamesDisabled: 'Game rules are inactive. Enable GameFilter and select an active IPSet mode in game settings.',
        noTargetsWarning: 'Select at least one service or enter a valid custom domain.',
        step3Title: 'Step 3 — Decoy masking (Fooling)',
        step3Hint: 'Makes the destination server ignore the decoy packet while DPI accepts it.',
        foolings: {
          none: {
            title: 'No fake / SeqOvl only',
            desc: 'Safe mode without aggressive decoys — avoids breaking regular sites.',
          },
          badseq: {
            title: 'badseq',
            desc: 'Shifts TCP sequence number — server drops the fake, DPI is fooled.',
          },
          ts: {
            title: 'ts',
            desc: 'Uses TCP Timestamp — works reliably across many ISPs.',
          },
          autottl: {
            title: 'AutoTTL',
            desc: 'Limits packet hop count so the decoy expires right after the DPI box.',
          },
        },
        step4Title: 'Step 4 — Fake packet',
        step4Hint: 'Sample network packet used for decoys or SeqOvl padding.',
        fakeOptions: {
          tls_google: {
            label: 'Google TLS',
            desc: 'Classic www.google.com TLS ClientHello — universal default.',
          },
          quic_4pda: {
            label: '4PDA QUIC',
            desc: '4pda.to QUIC/TLS payload — strong against strict DPI and game UDP.',
          },
          quic_google: {
            label: 'Google QUIC',
            desc: 'Google QUIC Initial payload — great for YouTube and HTTP/3.',
          },
          stun: {
            label: 'STUN',
            desc: 'Compact STUN voice packet — great for Discord Voice and UDP games.',
          },
        },
        previewTitle: 'What your strategy will do',
        previewShowCode: 'Show generated config',
        previewHideCode: 'Hide generated config',
        createApplyBtn: 'Create & apply',
        saveListBtn: 'Save to list',
        builderCreatedApplied: 'Strategy created and applied',
        builderSavedToList: 'Strategy saved to list',
        previewEngine: 'Engine:',
        previewMethod: 'Method:',
        previewTargets: 'Targets:',
        previewFooling: 'Fooling:',
        previewFake: 'Fake packet:',
        z2ReadonlyTitle: 'Zapret 2 (Lua) preset is read-only',
        z2ReadonlyDesc:
          'Built-in Zapret 2 strategies use Lua scripts and cannot be edited inline. Open it in Strategy Builder to create a customizable copy.',
        z2OpenBuilderBtn: 'Open in Builder / Create copy',
        globalSectionTitle: 'Global interception parameters',
        globalSectionHint: 'Control which ports and how many initial packets per connection go through Zapret.',
        linuxStripTitle: 'Linux parameters (nftables / nfqws)',
        linuxStripHint: 'Not used on Windows — only applies when generating a Linux config.',
        fieldDesc: {
          fwtype: 'Linux firewall backend: modern nftables or legacy iptables.',
          nfqws_enable: 'Enables the Linux nfqws packet-processing daemon.',
          mode_filter: 'What to filter: domain list (hostlist), auto-learning, IP list (ipset), or all traffic (none).',
          ports_tcp: isLinux
            ? 'TCP ports intercepted by nftables / iptables (usually 80,443).'
            : 'TCP ports intercepted by WinDivert / firewall (usually 80,443).',
          ports_udp: 'UDP ports for QUIC, Discord voice, and games (e.g. 443,50000-50100).',
          disable_ipv6: 'Disables IPv6 filtering if your ISP only routes IPv4.',
          tcp_pkt_out: 'Number of initial outbound TCP packets inspected per connection (usually 6–12).',
          tcp_pkt_in: 'Number of inbound TCP packets read for AutoTTL and block detection.',
          udp_pkt_out: 'Number of initial outbound UDP packets passed to Zapret (usually 6–12).',
          udp_pkt_in: 'Number of inbound UDP packets inspected (0 = ignore inbound UDP).',
          retrans_threshold: 'TCP retransmission count before treating a host as blocked.',
          fail_threshold: 'Consecutive connection failures before adding a domain to autohostlist.',
          fail_time: 'Time window in seconds for counting autohostlist failures.',
        },
        hostlistModeLabels: {
          none: 'none — no list (all traffic on port)',
          user_hostlist: 'user_hostlist — domain list file',
          auto_hostlist: 'auto_hostlist — auto-learning list',
          custom_domains: 'custom_domains — inline domains',
          ipset: 'ipset — IP / subnet list',
          hostlist_placeholder: '<HOSTLIST> — standard list + auto',
          hostlist_noauto_placeholder: '<HOSTLIST_NOAUTO> — manual list only',
        },
        modeFilterLabels: {
          none: 'none — all traffic',
          hostlist: 'hostlist — by domain list',
          autohostlist: 'autohostlist — auto-learning list',
          ipset: 'ipset — by IP list',
        },
        ruleDesc: {
          protocol: 'Transport protocol for this rule: TCP (web/TLS), UDP (QUIC/voice/games), or L7.',
          ports: 'Comma-separated ports or ranges matched by this rule (e.g. 443 or 50000-50100).',
          filter_l7: 'Application-layer protocol match: tls, http, quic, discord, stun.',
          hostlist_mode: 'Determines which domains or IP sets this rule applies to.',
          dpi_desync: 'DPI bypass technique: multisplit, fake, hostfakesplit, multidisorder, etc.',
          split_pos: 'Where to split the payload: byte offset (1, 2) or marker (midsld, sniext+1).',
          split_seqovl: 'TCP sequence overlap size in bytes (e.g. 681) to confuse DPI reassembly.',
          fooling: 'Trick so the destination server drops the fake packet while DPI reads it.',
          repeats: 'How many times to send the fake packet (usually 4–12; higher helps UDP).',
          ttl: 'Fixed IP TTL for fake packets. Leave blank when using AutoTTL or fooling.',
          autottl: 'Auto-calculates fake TTL from server replies (e.g. 2) so it expires past DPI.',
          ip_id: 'IP ID field mode: zero (helps YouTube), rnd, seq, or empty.',
          cutoff: 'Stop processing a connection after N packets (e.g. n2 = first 2 packets only).',
          filesTitle: 'Domain lists, IP sets, and fake packet files',
          filesHint: 'Enter file basenames only without folders or slashes (e.g. list-general.txt, stun.bin).',
          hostlist_file: 'Domain list filename (used by user_hostlist / auto_hostlist).',
          hostlist_domains: 'Comma-separated domains for custom_domains mode (e.g. youtube.com,discord.media).',
          hostlist_exclude: 'Excluded domains filename that this rule will skip.',
          ipset_file: 'IP / CIDR list filename (used by ipset mode).',
          split_seqovl_pattern: 'Binary .bin pattern filling the seqovl overlap (e.g. tls_clienthello_www_google_com.bin).',
          fake_tls: 'Binary .bin file (or 0x...) for fake TLS ClientHello.',
          fake_quic: 'Binary .bin file for fake QUIC Initial on UDP :443.',
          fake_unknown_udp: 'Binary .bin fake payload for unknown UDP traffic and games.',
          fake_discord_stun: 'Binary .bin fake payloads for Discord Voice discovery and STUN.',
          any_protocol: 'Apply bypass to all packets on this port even if L7 protocol is unrecognized.',
          customDomainsHint: 'Domains always included in your user bypass list (one per line).',
          excludeDomainsHint: 'Domains and banking sites Zapret should never touch (one per line).',
        },
        quickPresetsLabel: 'Quick presets:',
        ruleSummary: {
          anyPort: 'any port',
          splits: 'Splits request',
          fakeAndSplits: 'Sends fake & splits request',
          fakeOnly: 'Sends fake packets',
          hostFake: 'Spoofs SNI in decoy',
          disorder: 'Sends fragments in reverse order',
          fakeDisorder: 'Fake + reverse fragments',
          desync: 'Desync',
          atPos: 'at pos',
          withSeqovl: 'with overlap',
          bytes: 'bytes',
          fooling: 'fooling',
          repeats: 'repeats',
          domains: 'domains',
          disabledTag: 'Disabled',
        },
      };
  }
}

function describeRuleHuman(lang: ResolvedLang, rule: ZapretRule, isLinux: boolean): string {
  const s = zapretUiCopy(lang, isLinux).ruleSummary;
  const proto = (rule.protocol || 'tcp').toUpperCase();
  const portPart = rule.ports ? `:${rule.ports}` : s.anyPort;
  const l7Part = rule.filter_l7 ? ` (${rule.filter_l7.toUpperCase()})` : '';
  const head = `${proto} ${portPart}${l7Part}`;

  const desync = (rule.dpi_desync || '').trim().toLowerCase();
  let action = '';
  if (desync === 'hostfakesplit') {
    action = `${s.hostFake} (hostfakesplit)`;
  } else if (desync === 'fake,multidisorder' || desync === 'fakeddisorder') {
    action = `${s.fakeDisorder} (${desync})`;
  } else if (desync === 'multidisorder' || desync === 'disorder' || desync === 'disorder2') {
    action = `${s.disorder} (${desync})`;
  } else if (desync === 'fake,multisplit' || desync === 'fake,split' || desync === 'fake,split2' || desync === 'fakedsplit') {
    action = `${s.fakeAndSplits} (${desync})`;
  } else if (desync === 'multisplit' || desync === 'split' || desync === 'split2') {
    action = `${s.splits} (${desync})`;
  } else if (desync === 'fake') {
    action = `${s.fakeOnly} (fake)`;
  } else if (desync) {
    action = `${s.desync} (${desync})`;
  }

  const details: string[] = [];
  if (action) details.push(action);
  if (rule.split_pos) details.push(`${s.atPos} ${rule.split_pos}`);
  if (rule.split_seqovl !== null && rule.split_seqovl > 0) {
    details.push(`${s.withSeqovl} ${rule.split_seqovl} ${s.bytes}`);
  }
  if (rule.fooling) details.push(`${s.fooling} ${rule.fooling}`);
  if (rule.autottl) details.push(`AutoTTL ${rule.autottl}`);
  else if (rule.ttl !== null) details.push(`TTL ${rule.ttl}`);
  if (rule.repeats !== null && desync.includes('fake')) {
    details.push(`${rule.repeats} ${s.repeats}`);
  }
  if (rule.hostlist_mode === 'custom_domains' && rule.hostlist_domains) {
    const shortDomains =
      rule.hostlist_domains.length > 42
        ? `${rule.hostlist_domains.slice(0, 40)}…`
        : rule.hostlist_domains;
    details.push(`${s.domains}: ${shortDomains}`);
  }

  const body = details.join(', ');
  const prefix = rule.enabled ? '' : `[${s.disabledTag}] `;
  return body ? `${prefix}${head} · ${body}` : `${prefix}${head}`;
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

function resolveZapretBaseDir(installDir?: string): string {
  const cleaned = installDir?.trim().replace(/[\\/]+$/, '');
  return cleaned || '/var/lib/zhub/zapret';
}

function buildZapret2LinuxOptPreview(opts: BuilderState, installDir?: string): string {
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

function generateLocalPreviews(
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

interface SwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  ariaLabel: string;
}

function Switch({ checked, onChange, ariaLabel }: SwitchProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-[20px] w-[34px] shrink-0 items-center rounded-full border transition-colors ${
        checked
          ? 'bg-[var(--accent)] border-transparent'
          : 'bg-[var(--bg-input)] border-[var(--border-strong)]'
      }`}
    >
      <span
        className={`inline-block h-[14px] w-[14px] rounded-full transition-transform ${
          checked
            ? 'translate-x-[16px] bg-[var(--accent-fg)]'
            : 'translate-x-[2px] bg-[var(--text-tertiary)]'
        }`}
      />
    </button>
  );
}

export function ZapretConfigPage({
  embedded = false,
  initialStrategyId = null,
  onConsumedInitialStrategy,
}: ZapretConfigPageProps = {}) {
  const fieldPrefix = useId();
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const applyState = useZhubStore((s) => s.applyState);
  const setPage = useZhubStore((s) => s.setPage);
  const showToast = useZhubStore((s) => s.showToast);

  const isLinux = state?.platform === 'linux';
  const ui = useMemo(() => zapretUiCopy(lang, isLinux), [lang, isLinux]);

  const [activeTab, setActiveTab] = useState<PageTab>(() => {
    try {
      if (sessionStorage.getItem('zhub:openStrategyBuilder') === '1') {
        sessionStorage.removeItem('zhub:openStrategyBuilder');
        return 'builder';
      }
    } catch {
      // ignore storage errors
    }
    return 'rules';
  });

  // --- Easy Builder State ---
  const [builder, setBuilder] = useState<BuilderState>(() => ({
    name: '',
    engine: state?.zapret_engine === 'zapret1' ? 'zapret1' : 'zapret2',
    method: 'multisplit_seqovl',
    targets: {
      youtube: true,
      discord: true,
      general: true,
      games: false,
      custom: false,
    },
    customDomainsRaw: '',
    fooling: 'none',
    fakePacket: 'tls_google',
  }));
  const [builderShowCode, setBuilderShowCode] = useState(false);
  const [builderSubmitting, setBuilderSubmitting] = useState<'apply' | 'save' | null>(null);
  const [copiedBuilderCode, setCopiedBuilderCode] = useState(false);

  // --- Detailed Rules State ---
  const [selectedPreset, setSelectedPreset] = useState<string>('__active__');
  const [config, setConfig] = useState<ZapretConfig | null>(null);
  const [customDomainsText, setCustomDomainsText] = useState('');
  const [excludeDomainsText, setExcludeDomainsText] = useState('');
  const [serverLinuxPreview, setServerLinuxPreview] = useState('');
  const [serverWinwsPreview, setServerWinwsPreview] = useState('');
  const [dirty, setDirty] = useState(false);
  const [rawWarning, setRawWarning] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  const previewTab = state?.platform === 'linux' ? 'linux' : 'windows';
  const [showPreview, setShowPreview] = useState(true);
  const [copiedPreview, setCopiedPreview] = useState(false);
  const [expandedRules, setExpandedRules] = useState<Record<number, boolean>>({ 0: true });

  const [showSaveAs, setShowSaveAs] = useState(false);
  const [strategyName, setStrategyName] = useState('');
  const [savingStrategy, setSavingStrategy] = useState(false);

  const loadSeqRef = useRef(0);
  const initialHandledRef = useRef(false);
  const langRef = useRef(lang);
  langRef.current = lang;
  const showToastRef = useRef(showToast);
  showToastRef.current = showToast;

  const loadConfig = useCallback(async (strategyId: string | null) => {
    const seq = ++loadSeqRef.current;
    setLoading(true);
    try {
      const res = await api.getZapretConfig(strategyId);
      if (seq !== loadSeqRef.current) return;
      setConfig(res.config);
      setCustomDomainsText(res.custom_domains.join('\n'));
      setExcludeDomainsText(res.exclude_domains.join('\n'));
      setServerLinuxPreview(res.linux_preview);
      setServerWinwsPreview(res.winws_preview);
      setRawWarning(res.raw_warning || '');
      setDirty(false);
      setExpandedRules({ 0: true });
    } catch (err) {
      if (seq !== loadSeqRef.current) return;
      const msg = err instanceof Error ? err.message : String(err);
      showToastRef.current(t(langRef.current, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      if (seq === loadSeqRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    try {
      if (sessionStorage.getItem('zhub:openStrategyBuilder') === '1') {
        sessionStorage.removeItem('zhub:openStrategyBuilder');
        setActiveTab('builder');
      }
    } catch {
      // ignore storage errors
    }

    let targetId = initialStrategyId;
    if (!targetId && !initialHandledRef.current) {
      try {
        const stored = sessionStorage.getItem('zhub:pendingConfigStrategyId');
        if (stored) {
          targetId = stored;
          sessionStorage.removeItem('zhub:pendingConfigStrategyId');
          setActiveTab('rules');
        }
      } catch {
        // ignore storage errors
      }
    }
    if (targetId) {
      initialHandledRef.current = true;
      setSelectedPreset(targetId);
      void loadConfig(targetId);
      if (initialStrategyId) onConsumedInitialStrategy?.();
    } else if (!initialHandledRef.current) {
      initialHandledRef.current = true;
      void loadConfig(null);
    }
  }, [initialStrategyId, loadConfig, onConsumedInitialStrategy]);

  const modeFilterOptions: SelectOption[] = useMemo(
    () => [
      { value: 'none', label: ui.modeFilterLabels.none },
      { value: 'hostlist', label: ui.modeFilterLabels.hostlist },
      { value: 'autohostlist', label: ui.modeFilterLabels.autohostlist },
      { value: 'ipset', label: ui.modeFilterLabels.ipset },
    ],
    [ui],
  );

  const hostlistModeOptions: SelectOption[] = useMemo(
    () => [
      { value: 'none', label: ui.hostlistModeLabels.none },
      { value: 'user_hostlist', label: ui.hostlistModeLabels.user_hostlist },
      { value: 'auto_hostlist', label: ui.hostlistModeLabels.auto_hostlist },
      { value: 'custom_domains', label: ui.hostlistModeLabels.custom_domains },
      { value: 'ipset', label: ui.hostlistModeLabels.ipset },
      { value: 'hostlist_placeholder', label: ui.hostlistModeLabels.hostlist_placeholder },
      {
        value: 'hostlist_noauto_placeholder',
        label: ui.hostlistModeLabels.hostlist_noauto_placeholder,
      },
    ],
    [ui],
  );

  const fakePacketOptions: SelectOption[] = useMemo(
    () => [
      {
        value: 'tls_google',
        label: ui.fakeOptions.tls_google.label,
        description: ui.fakeOptions.tls_google.desc,
      },
      {
        value: 'quic_4pda',
        label: ui.fakeOptions.quic_4pda.label,
        description: ui.fakeOptions.quic_4pda.desc,
      },
      {
        value: 'quic_google',
        label: ui.fakeOptions.quic_google.label,
        description: ui.fakeOptions.quic_google.desc,
      },
      {
        value: 'stun',
        label: ui.fakeOptions.stun.label,
        description: ui.fakeOptions.stun.desc,
      },
    ],
    [ui],
  );

  const presetOptions: SelectOption[] = useMemo(() => {
    const items: SelectOption[] = [
      {
        value: '__active__',
        label: `${t(lang, 'strategies.active')}${state?.active_strategy ? ` (${state.active_strategy})` : ''}`,
      },
    ];
    if (state) {
      for (const s of state.strategies) {
        items.push({
          value: s.id,
          label: s.name,
          description: s.custom ? t(lang, 'strategies.custom') : s.source,
        });
      }
    }
    return items;
  }, [lang, state]);

  const activePresetMeta = useMemo(() => {
    if (!state) return null;
    const id = selectedPreset === '__active__' ? state.active_strategy : selectedPreset;
    return state.strategies.find((s) => s.id === id) ?? null;
  }, [selectedPreset, state]);

  const isZapret2ReadOnly = useMemo(() => {
    const lower = rawWarning.toLowerCase();
    return (
      lower.includes('zapret 2') ||
      lower.includes('read-only') ||
      (activePresetMeta?.engine === 'zapret2' && !activePresetMeta.custom)
    );
  }, [rawWarning, activePresetMeta]);

  const livePreviews = useMemo(() => {
    if (!config) return { linux: '', winws: '' };
    if (!dirty && (serverLinuxPreview || serverWinwsPreview)) {
      return { linux: serverLinuxPreview, winws: serverWinwsPreview };
    }
    return generateLocalPreviews(config, state?.zapret_install.install_dir);
  }, [config, dirty, serverLinuxPreview, serverWinwsPreview, state?.zapret_install.install_dir]);

  // --- Builder Derived Data ---
  const builderCustomDomains = useMemo(
    () => sanitizeCustomDomains(builder.customDomainsRaw),
    [builder.customDomainsRaw],
  );

  const builderHasAnyTarget = useMemo(() => {
    const tgs = builder.targets;
    return (
      tgs.youtube ||
      tgs.discord ||
      tgs.general ||
      tgs.games ||
      (tgs.custom && builderCustomDomains.valid.length > 0)
    );
  }, [builder.targets, builderCustomDomains.valid.length]);

  const builderSlug = useMemo(
    () => transliterateToSlug(builder.name || ui.namePlaceholder),
    [builder.name, ui.namePlaceholder],
  );

  const builderGeneratedPreview = useMemo(() => {
    if (!builderHasAnyTarget) return '';
    const installDir = state?.zapret_install.install_dir;
    if (builder.engine === 'zapret2') {
      const preset = buildZapret2Preset(builder);
      if (isLinux) {
        const linuxOpt = buildZapret2LinuxOptPreview(builder, installDir);
        return `# Linux nfqws2\n${linuxOpt}\n\n# Preset (.z2)\n${preset}`;
      }
      return preset;
    }
    const cfg = buildZapret1Config(builder);
    return generateLocalPreviews(cfg, installDir).linux;
  }, [builder, builderHasAnyTarget, isLinux, state?.zapret_install.install_dir]);

  const builderTargetSummary = useMemo(() => {
    const items: string[] = [];
    if (builder.targets.youtube) items.push(ui.targets.youtube);
    if (builder.targets.discord) items.push(ui.targets.discord);
    if (builder.targets.general) items.push(ui.targets.general);
    if (builder.targets.games) items.push(ui.targets.games);
    if (builder.targets.custom && builderCustomDomains.valid.length > 0) {
      items.push(`${ui.targets.custom} (${builderCustomDomains.valid.length})`);
    }
    return items.join(' · ');
  }, [builder.targets, builderCustomDomains.valid.length, ui.targets]);

  const handleOpenInBuilderFromPreset = () => {
    const preview = `${serverWinwsPreview} ${serverLinuxPreview}`.toLowerCase();
    let inferredMethod: BuilderMethod = 'multisplit_seqovl';
    if (preview.includes('hostfakesplit')) {
      inferredMethod = 'hostfakesplit';
    } else if (preview.includes('multidisorder')) {
      inferredMethod = 'multidisorder';
    } else if (preview.includes('fake') && preview.includes('split') && !preview.includes('seqovl')) {
      inferredMethod = 'fake_split';
    }

    let inferredFooling: BuilderFooling = 'none';
    if (preview.includes('tcp_seq') || preview.includes('badseq')) {
      inferredFooling = 'badseq';
    } else if (preview.includes('tcp_ts') || preview.includes('fooling=ts')) {
      inferredFooling = 'ts';
    } else if (preview.includes('autottl')) {
      inferredFooling = 'autottl';
    }

    const baseName = activePresetMeta?.name
      ? `${activePresetMeta.name.replace(/^Flowseal:\s*/i, '')} custom`
      : ui.namePlaceholder;

    setBuilder((prev) => ({
      ...prev,
      name: baseName,
      engine: activePresetMeta?.engine === 'zapret1' ? 'zapret1' : 'zapret2',
      method: inferredMethod,
      fooling: inferredFooling,
    }));
    setActiveTab('builder');
  };

  const handleBuilderSave = async (applyNow: boolean) => {
    if (!builderHasAnyTarget) return;
    const rawName = builder.name.trim() || ui.namePlaceholder;
    const slug = transliterateToSlug(rawName);
    setBuilderSubmitting(applyNow ? 'apply' : 'save');

    try {
      let nextState;
      if (builder.engine === 'zapret2') {
        const z2Text = buildZapret2Preset(builder);
        nextState = await api.importStrategy(slug, z2Text, applyNow);
      } else {
        const cfg = buildZapret1Config(builder);
        nextState = await api.importStrategy(slug, buildZapret1Import(cfg), applyNow);
      }
      applyState(nextState);
      showToast(applyNow ? ui.builderCreatedApplied : ui.builderSavedToList, 'ok');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      setBuilderSubmitting(null);
    }
  };

  const handleCopyBuilderCode = async () => {
    if (!builderGeneratedPreview) return;
    try {
      await navigator.clipboard.writeText(builderGeneratedPreview);
      setCopiedBuilderCode(true);
      window.setTimeout(() => setCopiedBuilderCode(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  // --- Detailed Rules Mutations ---
  const updateField = <K extends keyof ZapretConfig>(key: K, value: ZapretConfig[K]) => {
    setConfig((prev) => (prev ? { ...prev, [key]: value } : prev));
    setDirty(true);
  };

  const updateRule = <K extends keyof ZapretRule>(
    idx: number,
    key: K,
    value: ZapretRule[K],
  ) => {
    setConfig((prev) => {
      if (!prev) return prev;
      const rules = prev.rules.map((r, i) => (i === idx ? { ...r, [key]: value } : r));
      return { ...prev, rules };
    });
    setDirty(true);
  };

  const toggleFoolingChip = (idx: number, currentVal: string, chip: string) => {
    const parts = currentVal
      .split(',')
      .map((x) => x.trim())
      .filter(Boolean);
    const exists = parts.includes(chip);
    const next = exists ? parts.filter((x) => x !== chip) : [...parts, chip];
    updateRule(idx, 'fooling', next.join(','));
  };

  const addRule = () => {
    setConfig((prev) => {
      if (!prev) return prev;
      const nextIdx = prev.rules.length;
      setExpandedRules((e) => ({ ...e, [nextIdx]: true }));
      return { ...prev, rules: [...prev.rules, createBlankRule()] };
    });
    setDirty(true);
  };

  const duplicateRule = (idx: number) => {
    setConfig((prev) => {
      if (!prev) return prev;
      const target = prev.rules[idx];
      if (!target) return prev;
      const nextRules = [
        ...prev.rules.slice(0, idx + 1),
        { ...target },
        ...prev.rules.slice(idx + 1),
      ];
      setExpandedRules((prevExp) => {
        const next: Record<number, boolean> = {};
        Object.entries(prevExp).forEach(([k, v]) => {
          const n = Number(k);
          next[n > idx ? n + 1 : n] = v;
        });
        next[idx + 1] = true;
        return next;
      });
      return { ...prev, rules: nextRules };
    });
    setDirty(true);
  };

  const moveRule = (idx: number, delta: -1 | 1) => {
    setConfig((prev) => {
      if (!prev) return prev;
      const targetIdx = idx + delta;
      if (targetIdx < 0 || targetIdx >= prev.rules.length) return prev;
      const nextRules = [...prev.rules];
      const [item] = nextRules.splice(idx, 1);
      nextRules.splice(targetIdx, 0, item);
      setExpandedRules((prevExp) => {
        const a = Boolean(prevExp[idx]);
        const b = Boolean(prevExp[targetIdx]);
        return { ...prevExp, [idx]: b, [targetIdx]: a };
      });
      return { ...prev, rules: nextRules };
    });
    setDirty(true);
  };

  const removeRule = (idx: number) => {
    setConfig((prev) => {
      if (!prev) return prev;
      setExpandedRules((prevExp) => {
        const next: Record<number, boolean> = {};
        Object.entries(prevExp).forEach(([k, v]) => {
          const n = Number(k);
          if (n < idx) next[n] = v;
          else if (n > idx) next[n - 1] = v;
        });
        return next;
      });
      return { ...prev, rules: prev.rules.filter((_, i) => i !== idx) };
    });
    setDirty(true);
  };

  const handleSave = async (applyNow: boolean) => {
    if (!config) return;
    setSaving(true);
    try {
      const res = await api.saveZapretConfig({
        config,
        custom_domains: parseLines(customDomainsText),
        exclude_domains: parseLines(excludeDomainsText),
        apply_now: applyNow,
      });
      setConfig(res.config);
      setServerLinuxPreview(res.linux_preview);
      setServerWinwsPreview(res.winws_preview);
      setRawWarning(res.raw_warning || '');
      setDirty(false);
      showToast(t(lang, 'toast.saved'), 'ok');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleSaveAsStrategy = async () => {
    if (!config || !strategyName.trim()) return;
    setSavingStrategy(true);
    try {
      const slug = transliterateToSlug(strategyName.trim());
      const next = await api.saveCustomStrategy(slug, config);
      applyState(next);
      setStrategyName('');
      setShowSaveAs(false);
      showToast(t(lang, 'toast.saved'), 'ok');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      setSavingStrategy(false);
    }
  };

  const handleCopyPreview = async () => {
    const text = previewTab === 'linux' ? livePreviews.linux : livePreviews.winws;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedPreview(true);
      window.setTimeout(() => setCopiedPreview(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  if (!state) return null;



  return (
    <div className="space-y-4">
      {/* Header + Top 2-Tab Mode Switch */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5 min-w-0">
            {embedded ? (
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-[13px] text-[var(--text-secondary)] leading-snug">
                  {isLinux ? t(lang, 'zapret.subtitleLinux') : t(lang, 'zapret.title')}
                </span>
                {activeTab === 'rules' && dirty ? (
                  <span className="inline-flex items-center px-1.5 py-0.5 rounded-[var(--tag-radius)] font-mono text-[11px] bg-[var(--status-warn-soft)] text-[var(--status-warn)] shrink-0">
                    *
                  </span>
                ) : null}
              </div>
            ) : (
              <>
                <div className="flex items-center gap-2 min-w-0">
                  <h1 className="text-[20px] font-medium tracking-[-0.02em] text-[var(--text-primary)] leading-tight truncate">
                    {t(lang, 'zapret.title')}
                  </h1>
                  {activeTab === 'rules' && dirty ? (
                    <span className="inline-flex items-center px-1.5 py-0.5 rounded-[var(--tag-radius)] font-mono text-[11px] bg-[var(--status-warn-soft)] text-[var(--status-warn)] shrink-0">
                      *
                    </span>
                  ) : null}
                </div>
                {isLinux ? (
                  <p className="text-[12.5px] text-[var(--text-tertiary)] leading-snug m-0">
                    {t(lang, 'zapret.subtitleLinux')}
                  </p>
                ) : null}
              </>
            )}
          </div>

          <div
            role="tablist"
            aria-label={t(lang, 'zapret.title')}
            className="inline-flex items-center p-0.5 rounded-[var(--control-radius)] bg-[var(--bg-input)] border border-[var(--border-subtle)] gap-0.5 shrink-0"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'builder'}
              onClick={() => setActiveTab('builder')}
              className={`px-3.5 min-h-[32px] inline-flex items-center gap-1.5 rounded-[6px] text-[12.5px] font-medium leading-none whitespace-nowrap transition-colors ${
                activeTab === 'builder'
                  ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Sparkles
                className={`w-3.5 h-3.5 ${
                  activeTab === 'builder' ? 'text-[var(--accent)]' : 'text-[var(--text-tertiary)]'
                }`}
                strokeWidth={1.7}
              />
              <span>{ui.tabBuilder}</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'rules'}
              onClick={() => setActiveTab('rules')}
              className={`px-3.5 min-h-[32px] inline-flex items-center gap-1.5 rounded-[6px] text-[12.5px] font-medium leading-none whitespace-nowrap transition-colors ${
                activeTab === 'rules'
                  ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Sliders
                className={`w-3.5 h-3.5 ${
                  activeTab === 'rules' ? 'text-[var(--accent)]' : 'text-[var(--text-tertiary)]'
                }`}
                strokeWidth={1.7}
              />
              <span>{ui.tabRules}</span>
            </button>
          </div>
        </div>

        {/* Rules Workbench Action Toolbar (shown only on Detailed Rules tab) */}
        {activeTab === 'rules' && (
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="w-[240px] sm:w-[280px]">
              <Select
                value={selectedPreset}
                onChange={(val) => {
                  setSelectedPreset(val);
                  void loadConfig(val === '__active__' ? null : val);
                }}
                options={presetOptions}
                ariaLabel={t(lang, 'nav.strategies')}
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={loading || saving || !config || isZapret2ReadOnly}
                onClick={() => handleSave(true)}
                className="btn-primary whitespace-nowrap"
              >
                {saving ? (
                  <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} />
                ) : (
                  <Save className="w-4 h-4" strokeWidth={1.6} />
                )}
                <span>{t(lang, 'zapret.saveApply')}</span>
              </button>

              <button
                type="button"
                disabled={loading || saving || !config || isZapret2ReadOnly}
                onClick={() => handleSave(false)}
                className="btn-secondary whitespace-nowrap"
              >
                <span>{t(lang, 'zapret.saveOnly')}</span>
              </button>

              <button
                type="button"
                disabled={loading || !config || isZapret2ReadOnly}
                onClick={() => setShowSaveAs((v) => !v)}
                aria-expanded={showSaveAs}
                className="btn-secondary whitespace-nowrap"
              >
                <Plus className="w-4 h-4 text-[var(--text-secondary)]" strokeWidth={1.6} />
                <span>{t(lang, 'zapret.saveAsStrategy')}</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {/* ================================================================= */}
      {/* TAB 1: EASY STRATEGY BUILDER                                      */}
      {/* ================================================================= */}
      {activeTab === 'builder' && (
        <div className="space-y-4">
          {/* Intro + Beginner Cheat Sheet + Name + Engine */}
          <section data-snow-surface="true" className="surface-card p-5 space-y-4">
            <p className="text-[13px] text-[var(--text-secondary)] leading-relaxed m-0">
              {ui.builderIntro}
            </p>

            <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/45 px-4 py-3 space-y-1.5">
              <div className="flex items-center gap-2 text-[12.5px] font-medium text-[var(--text-primary)]">
                <Info className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" strokeWidth={1.7} />
                <span>{ui.quickGuideTitle}</span>
              </div>
              <ol className="list-decimal list-inside space-y-1 text-[12px] text-[var(--text-secondary)] leading-relaxed m-0 pl-0.5">
                {ui.quickGuideItems.map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ol>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {/* Name input */}
              <div>
                <label
                  htmlFor="builder-strategy-name"
                  className="block text-[12.5px] font-medium text-[var(--text-primary)] mb-1.5"
                >
                  {ui.nameLabel}
                </label>
                <input
                  id="builder-strategy-name"
                  type="text"
                  value={builder.name}
                  onChange={(e) => setBuilder((prev) => ({ ...prev, name: e.target.value }))}
                  placeholder={ui.namePlaceholder}
                  spellCheck={false}
                  autoComplete="off"
                  className="input-field"
                />
                <p className="mt-1.5 text-[11.5px] text-[var(--text-tertiary)] font-mono">
                  {ui.slugPreview} custom-{builderSlug}
                </p>
              </div>

              {/* Engine switch */}
              <div>
                <span className="block text-[12.5px] font-medium text-[var(--text-primary)] mb-1.5">
                  {ui.engineLabel}
                </span>
                <div
                  role="radiogroup"
                  aria-label={ui.engineLabel}
                  className="grid grid-cols-1 sm:grid-cols-2 gap-2"
                >
                  {(
                    [
                      ['zapret2', ui.engineV2, ui.engineV2Hint],
                      ['zapret1', ui.engineV1, ui.engineV1Hint],
                    ] as const
                  ).map(([eng, title, hint]) => {
                    const active = builder.engine === eng;
                    return (
                      <button
                        key={eng}
                        type="button"
                        role="radio"
                        aria-checked={active}
                        onClick={() => setBuilder((prev) => ({ ...prev, engine: eng }))}
                        className={`text-left p-3 rounded-[var(--control-radius)] border transition-colors ${
                          active
                            ? 'border-[var(--accent)] bg-[var(--accent-soft)]/50'
                            : 'border-[var(--border-subtle)] bg-[var(--bg-input)]/50 hover:border-[var(--border-strong)]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                            {title}
                          </span>
                          {active && (
                            <Check className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" strokeWidth={2} />
                          )}
                        </div>
                        <p className="mt-1 text-[11.5px] text-[var(--text-tertiary)] leading-snug m-0">
                          {hint}
                        </p>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          </section>

          {/* Step 1: Base Bypass Method (4 Visual Cards) */}
          <section data-snow-surface="true" className="surface-card p-5 space-y-3">
            <div>
              <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
                {ui.step1Title}
              </h2>
              <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 m-0">
                {ui.step1Hint}
              </p>
            </div>

            <div
              role="radiogroup"
              aria-label={ui.step1Title}
              className="grid grid-cols-1 sm:grid-cols-2 gap-3"
            >
              {(
                ['multisplit_seqovl', 'fake_split', 'hostfakesplit', 'multidisorder'] as const
              ).map((methodKey) => {
                const active = builder.method === methodKey;
                const info = ui.methods[methodKey];
                return (
                  <button
                    key={methodKey}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    onClick={() => setBuilder((prev) => ({ ...prev, method: methodKey }))}
                    className={`text-left p-4 rounded-[var(--control-radius)] border transition-colors flex flex-col justify-between gap-2 ${
                      active
                        ? 'border-[var(--accent)] bg-[var(--accent-soft)]/50'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-input)]/45 hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="text-[13.5px] font-medium text-[var(--text-primary)]">
                          {info.title}
                        </span>
                        {methodKey === 'multisplit_seqovl' && (
                          <span className="inline-flex items-center px-1.5 py-0.5 rounded-[var(--tag-radius)] text-[10.5px] font-medium bg-[var(--accent-soft)] text-[var(--accent)] shrink-0">
                            {ui.recommended}
                          </span>
                        )}
                      </div>
                      <span
                        className={`w-4 h-4 rounded-full border flex items-center justify-center shrink-0 ${
                          active
                            ? 'border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-fg)]'
                            : 'border-[var(--border-strong)]'
                        }`}
                      >
                        {active && <Check className="w-2.5 h-2.5" strokeWidth={2.5} />}
                      </span>
                    </div>
                    <p className="text-[12.5px] text-[var(--text-secondary)] leading-relaxed m-0">
                      {info.desc}
                    </p>
                  </button>
                );
              })}
            </div>
          </section>

          {/* Step 2: What to Bypass (Toggle Chips) */}
          <section data-snow-surface="true" className="surface-card p-5 space-y-3.5">
            <div>
              <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
                {ui.step2Title}
              </h2>
              <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 m-0">
                {ui.step2Hint}
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {(['youtube', 'discord', 'general', 'games', 'custom'] as const).map((key) => {
                const selected = builder.targets[key];
                return (
                  <button
                    key={key}
                    type="button"
                    aria-pressed={selected}
                    onClick={() =>
                      setBuilder((prev) => ({
                        ...prev,
                        targets: { ...prev.targets, [key]: !prev.targets[key] },
                      }))
                    }
                    className={`text-left px-3.5 py-3 rounded-[var(--control-radius)] border transition-colors flex items-start gap-3 ${
                      key === 'custom' ? 'sm:col-span-2' : ''
                    } ${
                      selected
                        ? 'border-[var(--accent)] bg-[var(--accent-soft)]/50'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-input)]/45 hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)]'
                    }`}
                  >
                    <span
                      className={`mt-0.5 w-4 h-4 rounded-[4px] border inline-flex items-center justify-center shrink-0 transition-colors ${
                        selected
                          ? 'border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-fg)]'
                          : 'border-[var(--border-strong)]'
                      }`}
                    >
                      {selected && <Check className="w-3 h-3" strokeWidth={2.4} />}
                    </span>
                    <div className="min-w-0 space-y-0.5">
                      <div className="text-[13px] font-medium text-[var(--text-primary)] leading-snug">
                        {ui.targets[key]}
                      </div>
                      <div className="text-[12px] text-[var(--text-secondary)] leading-snug">
                        {ui.targetDescs[key]}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>

            {builder.targets.custom && (
              <div className="pt-2 space-y-1.5">
                <label
                  htmlFor="builder-custom-domains"
                  className="block text-[12px] font-medium text-[var(--text-secondary)]"
                >
                  {ui.customDomainsLabel}
                </label>
                <textarea
                  id="builder-custom-domains"
                  rows={3}
                  value={builder.customDomainsRaw}
                  onChange={(e) =>
                    setBuilder((prev) => ({ ...prev, customDomainsRaw: e.target.value }))
                  }
                  placeholder={ui.customDomainsPlaceholder}
                  spellCheck={false}
                  autoComplete="off"
                  className="input-field font-mono text-[12.5px] resize-y"
                />
                {builderCustomDomains.invalid.length > 0 && (
                  <p className="text-[11.5px] text-[var(--status-warn)] m-0">
                    {ui.invalidDomainsHint} {builderCustomDomains.invalid.join(', ')}
                  </p>
                )}
              </div>
            )}

            {builder.engine === 'zapret2' && builder.targets.games &&
              (state?.game_settings?.game_filter_mode === 'disabled' || state?.game_settings?.ipset_mode === 'none') && (
                <div role="status" className="text-[12.5px] text-[var(--status-warn)] flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" strokeWidth={1.6} />
                  <span>{ui.gamesDisabled}</span>
                </div>
              )}
            {!builderHasAnyTarget && (
              <div className="text-[12.5px] text-[var(--status-warn)] flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" strokeWidth={1.6} />
                <span>{ui.noTargetsWarning}</span>
              </div>
            )}
          </section>

          {/* Step 3 (Fooling) + Step 4 (Fake Packet) */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <section
              data-snow-surface="true"
              className="surface-card p-5 space-y-3 lg:col-span-7"
            >
              <div>
                <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
                  {ui.step3Title}
                </h2>
                <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 m-0">
                  {ui.step3Hint}
                </p>
              </div>

              <div role="radiogroup" aria-label={ui.step3Title} className="space-y-2">
                {(['none', 'badseq', 'ts', 'autottl'] as const).map((fkey) => {
                  const active = builder.fooling === fkey;
                  const info = ui.foolings[fkey];
                  return (
                    <button
                      key={fkey}
                      type="button"
                      role="radio"
                      aria-checked={active}
                      onClick={() => setBuilder((prev) => ({ ...prev, fooling: fkey }))}
                      className={`w-full text-left px-3.5 py-2.5 rounded-[var(--control-radius)] border transition-colors flex items-start gap-3 ${
                        active
                          ? 'border-[var(--accent)] bg-[var(--accent-soft)]/50'
                          : 'border-[var(--border-subtle)] bg-[var(--bg-input)]/45 hover:border-[var(--border-strong)]'
                      }`}
                    >
                      <span
                        className={`mt-0.5 w-4 h-4 rounded-full border flex items-center justify-center shrink-0 ${
                          active
                            ? 'border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-fg)]'
                            : 'border-[var(--border-strong)]'
                        }`}
                      >
                        {active && <Check className="w-2.5 h-2.5" strokeWidth={2.5} />}
                      </span>
                      <div className="min-w-0">
                        <div className="text-[13px] font-medium text-[var(--text-primary)]">
                          {info.title}
                        </div>
                        <div className="text-[12px] text-[var(--text-secondary)] leading-snug mt-0.5">
                          {info.desc}
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </section>

            <section
              data-snow-surface="true"
              className="surface-card p-5 space-y-3 lg:col-span-5 flex flex-col justify-between"
            >
              <div className="space-y-3">
                <div>
                  <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
                    {ui.step4Title}
                  </h2>
                  <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 m-0">
                    {ui.step4Hint}
                  </p>
                </div>

                <Select
                  value={builder.fakePacket}
                  onChange={(v) =>
                    setBuilder((prev) => ({ ...prev, fakePacket: v as BuilderFakePacket }))
                  }
                  options={fakePacketOptions}
                  ariaLabel={ui.step4Title}
                />

                <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/55 p-3 text-[12px] text-[var(--text-secondary)] leading-relaxed space-y-2">
                  <p className="m-0">{ui.fakeOptions[builder.fakePacket].desc}</p>
                  <p className="m-0 pt-2 border-t border-[var(--border-subtle)] text-[11.5px] text-[var(--text-tertiary)]">
                    {ui.step4QuickPick}
                  </p>
                </div>
              </div>
            </section>
          </div>

          {/* Live Human-Readable Summary + Action Buttons */}
          <section data-snow-surface="true" className="surface-card overflow-hidden">
            <div className="p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
                  {ui.previewTitle}
                </h2>
                <button
                  type="button"
                  onClick={() => setBuilderShowCode((v) => !v)}
                  aria-expanded={builderShowCode}
                  className="btn-ghost !min-h-[30px] !px-2.5 !text-[12px]"
                >
                  <Code2 className="w-3.5 h-3.5" strokeWidth={1.6} />
                  <span>{builderShowCode ? ui.previewHideCode : ui.previewShowCode}</span>
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 text-[12.5px]">
                <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/45 px-3 py-2">
                  <div className="text-[11px] text-[var(--text-tertiary)]">{ui.previewEngine}</div>
                  <div className="font-medium text-[var(--text-primary)] mt-0.5">
                    {builder.engine === 'zapret2' ? ui.engineV2 : ui.engineV1}
                  </div>
                </div>
                <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/45 px-3 py-2">
                  <div className="text-[11px] text-[var(--text-tertiary)]">{ui.previewMethod}</div>
                  <div className="font-medium text-[var(--text-primary)] mt-0.5">
                    {ui.methods[builder.method].title}
                  </div>
                </div>
                <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/45 px-3 py-2">
                  <div className="text-[11px] text-[var(--text-tertiary)]">
                    {ui.previewFooling} / {ui.previewFake}
                  </div>
                  <div className="font-medium text-[var(--text-primary)] mt-0.5">
                    {ui.foolings[builder.fooling].title} · {ui.fakeOptions[builder.fakePacket].label}
                  </div>
                </div>
              </div>

              <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/35 px-3.5 py-2.5 text-[12.5px] text-[var(--text-secondary)] leading-relaxed">
                <span className="font-medium text-[var(--text-primary)]">{ui.previewTargets}</span>{' '}
                {builderTargetSummary || '—'}
                <div className="mt-1 text-[12px] text-[var(--text-tertiary)]">
                  {ui.methods[builder.method].desc} {ui.foolings[builder.fooling].desc}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2.5 pt-1">
                <button
                  type="button"
                  disabled={!builderHasAnyTarget || builderSubmitting !== null}
                  onClick={() => void handleBuilderSave(true)}
                  className="btn-primary whitespace-nowrap"
                >
                  {builderSubmitting === 'apply' ? (
                    <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} />
                  ) : (
                    <Play className="w-4 h-4" strokeWidth={1.6} />
                  )}
                  <span>{ui.createApplyBtn}</span>
                </button>

                <button
                  type="button"
                  disabled={!builderHasAnyTarget || builderSubmitting !== null}
                  onClick={() => void handleBuilderSave(false)}
                  className="btn-secondary whitespace-nowrap"
                >
                  {builderSubmitting === 'save' ? (
                    <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} />
                  ) : (
                    <Save className="w-4 h-4 text-[var(--text-secondary)]" strokeWidth={1.6} />
                  )}
                  <span>{ui.saveListBtn}</span>
                </button>
              </div>
            </div>

            {builderShowCode && builderGeneratedPreview && (
              <div className="border-t border-[var(--border-subtle)]">
                <div className="px-4 py-2 bg-[var(--bg-input)]/70 flex items-center justify-between gap-2 border-b border-[var(--border-subtle)]">
                  <span className="text-[11.5px] font-mono text-[var(--text-tertiary)]">
                    custom-{builderSlug}.{builder.engine === 'zapret2' ? 'z2' : 'config'}
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopyBuilderCode()}
                    className="btn-ghost !min-h-[28px] !px-2 !text-[12px]"
                  >
                    {copiedBuilderCode ? (
                      <Check className="w-3.5 h-3.5 text-[var(--status-ok)]" strokeWidth={1.6} />
                    ) : (
                      <Copy className="w-3.5 h-3.5" strokeWidth={1.6} />
                    )}
                    <span>
                      {copiedBuilderCode ? t(lang, 'common.copied') : t(lang, 'common.copy')}
                    </span>
                  </button>
                </div>
                <pre className="p-4 text-[11.5px] font-mono leading-[1.6] text-[var(--text-secondary)] bg-[var(--bg-input)] overflow-x-auto custom-scrollbar whitespace-pre-wrap break-all m-0">
                  {builderGeneratedPreview}
                </pre>
              </div>
            )}
          </section>
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB 2: DETAILED RULE WORKBENCH                                    */}
      {/* ================================================================= */}
      {activeTab === 'rules' && (
        <div className="space-y-4">
          {/* Moved Games Section Banner */}
          <div
            data-snow-surface="true"
            className="surface-card px-4 py-3 flex flex-wrap items-center justify-between gap-3"
          >
            <div className="flex items-center gap-2.5 min-w-0">
              <Gamepad2
                className="w-4 h-4 shrink-0 text-[var(--accent)]"
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <span className="text-[13px] text-[var(--text-secondary)]">
                {t(lang, 'zapret.gamesMovedHint')}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setPage('games')}
              className="btn-secondary !min-h-[32px] !px-3 !text-[12.5px] shrink-0"
            >
              <span>{t(lang, 'zapret.openGamesBtn')}</span>
            </button>
          </div>

          {/* Inline Save-as-Custom Expandable Form */}
          {showSaveAs && (
            <section
              data-snow-surface="true"
              className="surface-card px-4 py-3 flex flex-wrap items-center gap-2.5"
            >
              <input
                type="text"
                value={strategyName}
                onChange={(e) => setStrategyName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void handleSaveAsStrategy();
                  if (e.key === 'Escape') setShowSaveAs(false);
                }}
                placeholder={t(lang, 'zapret.strategyNamePlaceholder')}
                aria-label={t(lang, 'zapret.strategyNamePlaceholder')}
                spellCheck={false}
                autoComplete="off"
                className="input-field max-w-[320px]"
              />
              <button
                type="button"
                disabled={!strategyName.trim() || savingStrategy}
                onClick={handleSaveAsStrategy}
                className="btn-primary"
              >
                {savingStrategy && <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} />}
                <span>{t(lang, 'common.save')}</span>
              </button>
              <button type="button" onClick={() => setShowSaveAs(false)} className="btn-ghost">
                {t(lang, 'common.cancel')}
              </button>
            </section>
          )}

          {/* Read-Only Zapret 2 Helpful Banner + One-Click Copy into Builder */}
          {isZapret2ReadOnly ? (
            <div className="rounded-[var(--card-radius)] border border-[var(--accent)]/35 bg-[var(--accent-soft)]/35 px-4 py-3.5 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-2.5 min-w-0 flex-1">
                <Info
                  className="w-4 h-4 shrink-0 text-[var(--accent)] mt-0.5"
                  strokeWidth={1.7}
                />
                <div className="min-w-0">
                  <div className="text-[13px] font-medium text-[var(--text-primary)]">
                    {ui.z2ReadonlyTitle}
                  </div>
                  <p className="text-[12px] text-[var(--text-secondary)] mt-0.5 leading-snug m-0">
                    {ui.z2ReadonlyDesc}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={handleOpenInBuilderFromPreset}
                className="btn-primary !min-h-[34px] !px-3.5 !text-[12.5px] whitespace-nowrap shrink-0"
              >
                <Sparkles className="w-3.5 h-3.5" strokeWidth={1.7} />
                <span>{ui.z2OpenBuilderBtn}</span>
              </button>
            </div>
          ) : (
            rawWarning && (
              <div className="rounded-[var(--control-radius)] border border-[var(--status-warn)]/30 bg-[var(--status-warn-soft)] px-3.5 py-2.5 flex items-center gap-2.5 text-[12.5px] text-[var(--status-warn)]">
                <AlertTriangle className="w-4 h-4 shrink-0" strokeWidth={1.6} />
                <span>{rawWarning}</span>
              </div>
            )
          )}

          {loading || !config ? (
            <div className="surface-card p-10 flex items-center justify-center gap-2.5 text-[13px] text-[var(--text-secondary)]">
              <Loader2
                className="w-4 h-4 animate-spin text-[var(--text-secondary)]"
                strokeWidth={1.6}
              />
              <span>{t(lang, 'common.loading')}</span>
            </div>
          ) : (
            <>
              {/* Global Parameters Section */}
              <section data-snow-surface="true" className="surface-card p-5 space-y-4">
                <div>
                  <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
                    {ui.globalSectionTitle}
                  </h2>
                  <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 m-0">
                    {ui.globalSectionHint}
                  </p>
                </div>

                {/* Primary cross-platform fields: Ports TCP, Ports UDP, Mode Filter */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
                  <div>
                    <label htmlFor={`${fieldPrefix}-tcp`} className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                      {t(lang, 'zapret.portsTcp')}
                    </label>
                    <input id={`${fieldPrefix}-tcp`}
                      type="text"
                      value={config.nfqws_ports_tcp}
                      onChange={(e) => updateField('nfqws_ports_tcp', e.target.value)}
                      spellCheck={false}
                      autoComplete="off"
                      className="input-field font-mono"
                    />
                    <p className="mt-1 text-[11.5px] text-[var(--text-tertiary)] leading-snug m-0">
                      {ui.fieldDesc.ports_tcp}
                    </p>
                  </div>

                  <div>
                    <label htmlFor={`${fieldPrefix}-udp`} className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                      {t(lang, 'zapret.portsUdp')}
                    </label>
                    <input id={`${fieldPrefix}-udp`}
                      type="text"
                      value={config.nfqws_ports_udp}
                      onChange={(e) => updateField('nfqws_ports_udp', e.target.value)}
                      spellCheck={false}
                      autoComplete="off"
                      className="input-field font-mono"
                    />
                    <p className="mt-1 text-[11.5px] text-[var(--text-tertiary)] leading-snug m-0">
                      {ui.fieldDesc.ports_udp}
                    </p>
                  </div>

                  <div>
                    <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                      {t(lang, 'zapret.modeFilter')}
                    </label>
                    <Select
                      value={config.mode_filter}
                      onChange={(v) => updateField('mode_filter', v)}
                      options={modeFilterOptions}
                      ariaLabel={t(lang, 'zapret.modeFilter')}
                    />
                    <p className="mt-1 text-[11.5px] text-[var(--text-tertiary)] leading-snug m-0">
                      {ui.fieldDesc.mode_filter}
                    </p>
                  </div>
                </div>

                {/* Packet Limits & Autohostlist Thresholds (each with 1-line explanation) */}
                <div className="pt-4 border-t border-[var(--border-subtle)] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
                  {(
                    [
                      ['nfqws_tcp_pkt_out', 'zapret.tcpPktOut', ui.fieldDesc.tcp_pkt_out],
                      ['nfqws_tcp_pkt_in', 'zapret.tcpPktIn', ui.fieldDesc.tcp_pkt_in],
                      ['nfqws_udp_pkt_out', 'zapret.udpPktOut', ui.fieldDesc.udp_pkt_out],
                      ['nfqws_udp_pkt_in', 'zapret.udpPktIn', ui.fieldDesc.udp_pkt_in],
                      [
                        'autohostlist_retrans_threshold',
                        'zapret.retransThreshold',
                        ui.fieldDesc.retrans_threshold,
                      ],
                      [
                        'autohostlist_fail_threshold',
                        'zapret.failThreshold',
                        ui.fieldDesc.fail_threshold,
                      ],
                      ['autohostlist_fail_time', 'zapret.failTime', ui.fieldDesc.fail_time],
                    ] as const
                  ).map(([field, labelKey, desc]) => (
                    <div key={field}>
                      <label htmlFor={`${fieldPrefix}-${field}`} className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                        {t(lang, labelKey)}
                      </label>
                      <input id={`${fieldPrefix}-${field}`}
                        type="number"
                        min={0}
                        value={config[field]}
                        onChange={(e) =>
                          updateField(field, Math.max(0, parseInt(e.target.value, 10) || 0))
                        }
                        spellCheck={false}
                        className="input-field font-mono tabular-nums"
                      />
                      <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                        {desc}
                      </p>
                    </div>
                  ))}
                </div>

                {/* IPv6 Toggle */}
                <div className="pt-4 border-t border-[var(--border-subtle)] flex items-start gap-3">
                  <div className="pt-0.5">
                    <Switch
                      checked={config.disable_ipv6}
                      onChange={(v) => updateField('disable_ipv6', v)}
                      ariaLabel={t(lang, 'zapret.disableIpv6')}
                    />
                  </div>
                  <div className="min-w-0">
                    <div className="text-[13px] font-medium text-[var(--text-primary)]">
                      {t(lang, 'zapret.disableIpv6')}
                    </div>
                    <p className="text-[11.5px] text-[var(--text-tertiary)] leading-snug mt-0.5 m-0">
                      {ui.fieldDesc.disable_ipv6}
                    </p>
                  </div>
                </div>

              </section>

              {/* First-class Firewall & nfqws Section on Linux (always open) */}
              {isLinux && (
                <section data-snow-surface="true" className="surface-card p-5 space-y-4">
                  <div className="flex items-center gap-2.5">
                    <Terminal
                      className="w-4 h-4 text-[var(--text-secondary)] shrink-0"
                      strokeWidth={1.6}
                    />
                    <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
                      {ui.linuxStripTitle}
                    </h2>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-start">
                    <div>
                      <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                        {t(lang, 'zapret.fwtype')}
                      </label>
                      <Select
                        value={config.fwtype}
                        onChange={(v) => updateField('fwtype', v)}
                        options={FWTYPE_OPTIONS}
                        ariaLabel={t(lang, 'zapret.fwtype')}
                      />
                      <p className="mt-1 text-[11.5px] text-[var(--text-tertiary)] leading-snug m-0">
                        {ui.fieldDesc.fwtype}
                      </p>
                    </div>

                    <div className="flex items-start gap-3 pt-1 sm:pt-6">
                      <div className="pt-0.5">
                        <Switch
                          checked={config.nfqws_enable}
                          onChange={(v) => updateField('nfqws_enable', v)}
                          ariaLabel={t(lang, 'zapret.nfqwsEnable')}
                        />
                      </div>
                      <div className="min-w-0">
                        <div className="text-[13px] font-medium text-[var(--text-primary)]">
                          {t(lang, 'zapret.nfqwsEnable')}
                        </div>
                        <p className="text-[11.5px] text-[var(--text-tertiary)] leading-snug mt-0.5 m-0">
                          {ui.fieldDesc.nfqws_enable}
                        </p>
                      </div>
                    </div>
                  </div>
                </section>
              )}

              {/* Filter Rules (NFQWS_OPT / winws) Section */}
              <section data-snow-surface="true" className="surface-card overflow-hidden">
                <div className="px-5 py-3.5 flex items-center justify-between gap-3 border-b border-[var(--border-subtle)]">
                  <div className="flex items-center gap-2.5">
                    <Layers className="w-4 h-4 text-[var(--text-secondary)]" strokeWidth={1.6} />
                    <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
                      {t(lang, 'zapret.rules')}
                    </h2>
                    <span className="tag-mono">{config.rules.length}</span>
                  </div>

                  <button
                    type="button"
                    onClick={addRule}
                    className="btn-secondary !min-h-[32px] !px-3 !text-[12.5px]"
                  >
                    <Plus className="w-3.5 h-3.5" strokeWidth={1.6} />
                    <span>{t(lang, 'zapret.addRule')}</span>
                  </button>
                </div>

                {config.rules.length === 0 ? (
                  <div className="px-5 py-8 text-center text-[13px] text-[var(--text-tertiary)]">
                    {t(lang, 'common.none')}
                  </div>
                ) : (
                  <div className="divide-y divide-[var(--border-subtle)]">
                    {config.rules.map((rule, idx) => {
                      const expanded = Boolean(expandedRules[idx]);
                      const humanSummary = describeRuleHuman(lang, rule, isLinux);
                      const activeFoolings = new Set(
                        rule.fooling
                          .split(',')
                          .map((x) => x.trim().toLowerCase())
                          .filter(Boolean),
                      );

                      return (
                        <div
                          key={idx}
                          className={`transition-opacity ${rule.enabled ? '' : 'opacity-60'}`}
                        >
                          {/* Rule Summary Row with Plain-Language Explanation */}
                          <div className="px-5 py-3 flex items-start justify-between gap-3 transition-colors hover:bg-[var(--bg-hover)]">
                            <div className="flex items-start gap-3 min-w-0 flex-1">
                              <div className="pt-0.5">
                                <Switch
                                  checked={rule.enabled}
                                  onChange={(v) => updateRule(idx, 'enabled', v)}
                                  ariaLabel={t(lang, 'zapret.ruleEnabled')}
                                />
                              </div>

                              <button
                                type="button"
                                onClick={() =>
                                  setExpandedRules((e) => ({ ...e, [idx]: !e[idx] }))
                                }
                                aria-expanded={expanded}
                                className="min-w-0 flex-1 text-left rounded-[var(--control-radius)] space-y-1"
                              >
                                <div className="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[12px]">
                                  <span className="tag-mono shrink-0">
                                    #{idx + 1} · {rule.protocol}
                                  </span>
                                  <span className="text-[var(--text-primary)]">
                                    {rule.ports || '*'}
                                  </span>
                                  {rule.filter_l7 && (
                                    <span className="text-[var(--text-secondary)]">
                                      {rule.filter_l7}
                                    </span>
                                  )}
                                  {rule.dpi_desync && (
                                    <span className="text-[var(--accent)]">
                                      {rule.dpi_desync}
                                    </span>
                                  )}
                                  {rule.fooling && (
                                    <span className="text-[var(--text-tertiary)]">
                                      {rule.fooling}
                                    </span>
                                  )}
                                </div>
                                <p className="text-[12.5px] font-sans text-[var(--text-secondary)] leading-snug m-0">
                                  {humanSummary}
                                </p>
                              </button>
                            </div>

                            <div className="flex items-center gap-1 shrink-0 pt-0.5">
                              <Tooltip content="Move rule up">
                              <button
                                type="button"
                                disabled={idx === 0}
                                onClick={() => moveRule(idx, -1)}
                                aria-label="Move rule up"
                                className="p-1.5 rounded-[var(--control-radius)] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)] transition-colors"
                              >
                                <ArrowUp className="w-3.5 h-3.5" strokeWidth={1.6} />
                              </button>
                              </Tooltip>
                              <Tooltip content="Move rule down">
                              <button
                                type="button"
                                disabled={idx === config.rules.length - 1}
                                onClick={() => moveRule(idx, 1)}
                                aria-label="Move rule down"
                                className="p-1.5 rounded-[var(--control-radius)] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)] transition-colors"
                              >
                                <ArrowDown className="w-3.5 h-3.5" strokeWidth={1.6} />
                              </button>
                              </Tooltip>
                              <Tooltip content="Duplicate rule">
                              <button
                                type="button"
                                onClick={() => duplicateRule(idx)}
                                aria-label="Duplicate rule"
                                className="p-1.5 rounded-[var(--control-radius)] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)] transition-colors"
                              >
                                <Copy className="w-3.5 h-3.5" strokeWidth={1.6} />
                              </button>
                              </Tooltip>
                              <Tooltip content={t(lang, 'common.delete')}>
                              <button
                                type="button"
                                onClick={() => removeRule(idx)}
                                aria-label={t(lang, 'common.delete')}
                                className="p-1.5 rounded-[var(--control-radius)] text-[var(--text-tertiary)] hover:text-[var(--status-err)] hover:bg-[var(--status-err-soft)] transition-colors"
                              >
                                <Trash2 className="w-3.5 h-3.5" strokeWidth={1.6} />
                              </button>
                              </Tooltip>
                              <button
                                type="button"
                                onClick={() =>
                                  setExpandedRules((e) => ({ ...e, [idx]: !e[idx] }))
                                }
                                aria-label="Toggle rule details"
                                aria-expanded={expanded}
                                className="p-1.5 rounded-[var(--control-radius)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)] transition-colors"
                              >
                                <ChevronDown
                                  className={`w-4 h-4 transition-transform duration-[160ms] ${
                                    expanded ? 'rotate-180' : ''
                                  }`}
                                  strokeWidth={1.6}
                                />
                              </button>
                            </div>
                          </div>

                          {/* Expanded Rule Editor with 1-Line Descriptions & Quick Preset Chips */}
                          {expanded && (
                            <div className="px-5 py-4 border-t border-[var(--border-subtle)] bg-[var(--bg-canvas)]/45 space-y-5">
                              {/* Row 1: Protocol, Ports, L7 Filter, Hostlist Mode */}
                              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.protocol')}
                                  </label>
                                  <Select
                                    value={rule.protocol}
                                    onChange={(v) => updateRule(idx, 'protocol', v)}
                                    options={PROTOCOL_OPTIONS}
                                    ariaLabel={t(lang, 'zapret.protocol')}
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.protocol}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.ports')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.ports}
                                    onChange={(e) => updateRule(idx, 'ports', e.target.value)}
                                    placeholder="443"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.ports}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.filterL7')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.filter_l7}
                                    onChange={(e) => updateRule(idx, 'filter_l7', e.target.value)}
                                    placeholder="tls, quic, http, discord"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.filter_l7}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.hostlistMode')}
                                  </label>
                                  <Select
                                    value={rule.hostlist_mode}
                                    onChange={(v) => updateRule(idx, 'hostlist_mode', v)}
                                    options={hostlistModeOptions}
                                    ariaLabel={t(lang, 'zapret.hostlistMode')}
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.hostlist_mode}
                                  </p>
                                </div>
                              </div>

                              {/* Row 2: Desync method (+ chips), Split pos, SeqOvl, Fooling (+ chips) */}
                              <div className="pt-3.5 border-t border-[var(--border-subtle)] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.dpiDesync')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.dpi_desync}
                                    onChange={(e) => updateRule(idx, 'dpi_desync', e.target.value)}
                                    placeholder="fake,multisplit"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <div className="mt-1.5 flex flex-wrap gap-1">
                                    {DPI_DESYNC_CHIPS.map((chip) => {
                                      const isSelected = rule.dpi_desync.trim() === chip;
                                      return (
                                        <button
                                          key={chip}
                                          type="button"
                                          onClick={() => updateRule(idx, 'dpi_desync', chip)}
                                          className={`px-1.5 py-0.5 rounded-[5px] border font-mono text-[10.5px] transition-colors ${
                                            isSelected
                                              ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
                                              : 'border-[var(--border-subtle)] bg-[var(--bg-input)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--border-strong)]'
                                          }`}
                                        >
                                          {chip}
                                        </button>
                                      );
                                    })}
                                  </div>
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.dpi_desync}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.splitPos')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.split_pos}
                                    onChange={(e) => updateRule(idx, 'split_pos', e.target.value)}
                                    placeholder="2, sniext+1"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.split_pos}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.splitSeqovl')}
                                  </label>
                                  <input
                                    type="number"
                                    value={rule.split_seqovl ?? ''}
                                    onChange={(e) =>
                                      updateRule(
                                        idx,
                                        'split_seqovl',
                                        e.target.value === ''
                                          ? null
                                          : parseInt(e.target.value, 10) || 0,
                                      )
                                    }
                                    placeholder="681"
                                    spellCheck={false}
                                    className="input-field font-mono tabular-nums"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.split_seqovl}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.fooling')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.fooling}
                                    onChange={(e) => updateRule(idx, 'fooling', e.target.value)}
                                    placeholder="ts, badseq, md5sig"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <div className="mt-1.5 flex flex-wrap gap-1">
                                    {FOOLING_CHIPS.map((chip) => {
                                      const isSelected = activeFoolings.has(chip);
                                      return (
                                        <button
                                          key={chip}
                                          type="button"
                                          onClick={() =>
                                            toggleFoolingChip(idx, rule.fooling, chip)
                                          }
                                          className={`px-1.5 py-0.5 rounded-[5px] border font-mono text-[10.5px] transition-colors ${
                                            isSelected
                                              ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
                                              : 'border-[var(--border-subtle)] bg-[var(--bg-input)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--border-strong)]'
                                          }`}
                                        >
                                          {chip}
                                        </button>
                                      );
                                    })}
                                  </div>
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.fooling}
                                  </p>
                                </div>
                              </div>

                              {/* Row 3: Repeats, TTL, AutoTTL, IP ID, Cutoff */}
                              <div className="pt-3.5 border-t border-[var(--border-subtle)] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3.5">
                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.repeats')}
                                  </label>
                                  <input
                                    type="number"
                                    value={rule.repeats ?? ''}
                                    onChange={(e) =>
                                      updateRule(
                                        idx,
                                        'repeats',
                                        e.target.value === ''
                                          ? null
                                          : parseInt(e.target.value, 10) || 0,
                                      )
                                    }
                                    placeholder="6"
                                    spellCheck={false}
                                    className="input-field font-mono tabular-nums"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.repeats}
                                  </p>
                                </div>

                                <div>
                                  <label htmlFor={`${fieldPrefix}-rule-${idx}-ttl`} className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.ttl')}
                                  </label>
                                  <input id={`${fieldPrefix}-rule-${idx}-ttl`}
                                    type="number"
                                    value={rule.ttl ?? ''}
                                    onChange={(e) =>
                                      updateRule(
                                        idx,
                                        'ttl',
                                        e.target.value === ''
                                          ? null
                                          : parseInt(e.target.value, 10) || 0,
                                      )
                                    }
                                    spellCheck={false}
                                    className="input-field font-mono tabular-nums"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.ttl}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.autottl')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.autottl}
                                    onChange={(e) => updateRule(idx, 'autottl', e.target.value)}
                                    placeholder="2"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.autottl}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.ipId')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.ip_id}
                                    onChange={(e) => updateRule(idx, 'ip_id', e.target.value)}
                                    placeholder="zero"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.ip_id}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.cutoff')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.cutoff}
                                    onChange={(e) => updateRule(idx, 'cutoff', e.target.value)}
                                    placeholder="n2"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.cutoff}
                                  </p>
                                </div>
                              </div>

                              {/* Row 4: Lists & Fake Packet Files */}
                              <div className="pt-3.5 border-t border-[var(--border-subtle)] space-y-3">
                                <div>
                                  <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
                                    {ui.ruleDesc.filesTitle}
                                  </div>
                                  <p className="text-[11.5px] text-[var(--text-tertiary)] mt-0.5 m-0">
                                    {ui.ruleDesc.filesHint}
                                  </p>
                                </div>

                                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5">
                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.hostlistFile')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.hostlist_file}
                                      onChange={(e) =>
                                        updateRule(idx, 'hostlist_file', e.target.value)
                                      }
                                      placeholder="list-general.txt"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.hostlist_file}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.hostlistDomains')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.hostlist_domains}
                                      onChange={(e) =>
                                        updateRule(idx, 'hostlist_domains', e.target.value)
                                      }
                                      placeholder="youtube.com,discord.media"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.hostlist_domains}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.hostlistExclude')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.hostlist_exclude}
                                      onChange={(e) =>
                                        updateRule(idx, 'hostlist_exclude', e.target.value)
                                      }
                                      placeholder="list-exclude.txt"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.hostlist_exclude}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.ipsetFile')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.ipset_file}
                                      onChange={(e) =>
                                        updateRule(idx, 'ipset_file', e.target.value)
                                      }
                                      placeholder="ipset-all.txt"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.ipset_file}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.splitSeqovlPattern')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.split_seqovl_pattern}
                                      onChange={(e) =>
                                        updateRule(idx, 'split_seqovl_pattern', e.target.value)
                                      }
                                      placeholder="tls_clienthello_www_google_com.bin"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.split_seqovl_pattern}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.fakeTls')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.fake_tls}
                                      onChange={(e) => updateRule(idx, 'fake_tls', e.target.value)}
                                      placeholder="tls_clienthello_www_google_com.bin"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.fake_tls}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.fakeQuic')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.fake_quic}
                                      onChange={(e) => updateRule(idx, 'fake_quic', e.target.value)}
                                      placeholder="quic_initial_www_google_com.bin"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.fake_quic}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.fakeUnknownUdp')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.fake_unknown_udp}
                                      onChange={(e) =>
                                        updateRule(idx, 'fake_unknown_udp', e.target.value)
                                      }
                                      placeholder="stun.bin"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.fake_unknown_udp}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.fakeDiscord')} / {t(lang, 'zapret.fakeStun')}
                                    </label>
                                    <div className="grid grid-cols-2 gap-2">
                                      <input
                                        type="text"
                                        value={rule.fake_discord}
                                        onChange={(e) =>
                                          updateRule(idx, 'fake_discord', e.target.value)
                                        }
                                        placeholder="discord.bin"
                                        aria-label={t(lang, 'zapret.fakeDiscord')}
                                        spellCheck={false}
                                        className="input-field font-mono"
                                      />
                                      <input
                                        type="text"
                                        value={rule.fake_stun}
                                        onChange={(e) =>
                                          updateRule(idx, 'fake_stun', e.target.value)
                                        }
                                        placeholder="stun.bin"
                                        aria-label={t(lang, 'zapret.fakeStun')}
                                        spellCheck={false}
                                        className="input-field font-mono"
                                      />
                                    </div>
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.fake_discord_stun}
                                    </p>
                                  </div>
                                </div>
                              </div>

                              {/* Row 5: Any Protocol toggle */}
                              <div className="pt-3 border-t border-[var(--border-subtle)] flex items-start gap-3">
                                <div className="pt-0.5">
                                  <Switch
                                    checked={rule.any_protocol}
                                    onChange={(v) => updateRule(idx, 'any_protocol', v)}
                                    ariaLabel={t(lang, 'zapret.anyProtocol')}
                                  />
                                </div>
                                <div className="min-w-0">
                                  <div className="text-[13px] font-medium text-[var(--text-primary)]">
                                    {t(lang, 'zapret.anyProtocol')}
                                  </div>
                                  <p className="text-[11.5px] text-[var(--text-tertiary)] leading-snug mt-0.5 m-0">
                                    {ui.ruleDesc.any_protocol}
                                  </p>
                                </div>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>

              {/* Custom Domains & Exclusions Section */}
              <section
                data-snow-surface="true"
                className="surface-card p-5 grid grid-cols-1 md:grid-cols-2 gap-5"
              >
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="text-[13px] font-medium text-[var(--text-primary)]">
                      {t(lang, 'zapret.customDomains')}
                    </label>
                    <span className="tag-mono tabular-nums">
                      {parseLines(customDomainsText).length}
                    </span>
                  </div>
                  <p className="text-[11.5px] text-[var(--text-tertiary)] mb-2 m-0">
                    {ui.ruleDesc.customDomainsHint}
                  </p>
                  <textarea
                    rows={5}
                    value={customDomainsText}
                    onChange={(e) => {
                      setCustomDomainsText(e.target.value);
                      setDirty(true);
                    }}
                    placeholder="example.com"
                    spellCheck={false}
                    autoComplete="off"
                    className="input-field font-mono text-[12.5px] resize-y custom-scrollbar"
                  />
                </div>

                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="text-[13px] font-medium text-[var(--text-primary)]">
                      {t(lang, 'zapret.excludeDomains')}
                    </label>
                    <span className="tag-mono tabular-nums">
                      {parseLines(excludeDomainsText).length}
                    </span>
                  </div>
                  <p className="text-[11.5px] text-[var(--text-tertiary)] mb-2 m-0">
                    {ui.ruleDesc.excludeDomainsHint}
                  </p>
                  <textarea
                    rows={5}
                    value={excludeDomainsText}
                    onChange={(e) => {
                      setExcludeDomainsText(e.target.value);
                      setDirty(true);
                    }}
                    placeholder="localhost"
                    spellCheck={false}
                    autoComplete="off"
                    className="input-field font-mono text-[12.5px] resize-y custom-scrollbar"
                  />
                </div>
              </section>

              {/* Generated Command Preview */}
              <section data-snow-surface="true" className="surface-card overflow-hidden">
                <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)]">
                  <div className="flex items-center gap-2.5">
                    <Terminal
                      className="w-4 h-4 text-[var(--text-secondary)]"
                      strokeWidth={1.6}
                    />
                    <span className="tag-mono">{t(lang, isLinux ? 'zapret.previewLinux' : 'zapret.previewWindows')}</span>
                  </div>

                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={handleCopyPreview}
                      className="btn-ghost !min-h-[30px] !py-1 !px-2.5 !text-[12.5px]"
                    >
                      {copiedPreview ? (
                        <Check
                          className="w-3.5 h-3.5 text-[var(--status-ok)]"
                          strokeWidth={1.6}
                        />
                      ) : (
                        <Copy className="w-3.5 h-3.5" strokeWidth={1.6} />
                      )}
                      <span>
                        {copiedPreview ? t(lang, 'common.copied') : t(lang, 'common.copy')}
                      </span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setShowPreview((v) => !v)}
                      aria-label="Toggle preview"
                      aria-expanded={showPreview}
                      className="btn-ghost !min-h-[30px] !py-1 !px-2"
                    >
                      <ChevronDown
                        className={`w-4 h-4 transition-transform duration-[160ms] ${
                          showPreview ? 'rotate-180' : ''
                        }`}
                        strokeWidth={1.6}
                      />
                    </button>
                  </div>
                </div>

                {showPreview && (
                  <pre className="p-4 text-[12px] font-mono leading-[1.6] text-[var(--text-secondary)] bg-[var(--bg-input)] overflow-x-auto custom-scrollbar whitespace-pre-wrap break-all m-0">
                    {previewTab === 'linux' ? livePreviews.linux : livePreviews.winws}
                  </pre>
                )}
              </section>
            </>
          )}
        </div>
      )}
    </div>
  );
}
