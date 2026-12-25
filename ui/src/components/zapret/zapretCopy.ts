import type { ResolvedLang } from '../../i18n';
import type { ZapretRule } from '../../types';

export function zapretUiCopy(lang: ResolvedLang, isLinux: boolean) {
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

export function describeRuleHuman(lang: ResolvedLang, rule: ZapretRule, isLinux: boolean): string {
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

