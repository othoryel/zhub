# zhub v2 — Arch Linux & Windows Network Controller

Нативное десктопное приложение (PySide6) для управления обходом DPI (**Zapret**: `nfqws` на Linux / `winws.exe` + WinDivert на Windows) и выборочной маршрутизацией приложений через **VPN (sing-box / WireGuard / OpenVPN)**.

Интерфейс переработан по принципам `unslop`: нейтральная графитовая (тёмная) и светлая палитры без визуального шума, строгая 4px-сетка, векторные линейные иконки и **автоматический подбор акцентного цвета из системы** (Arch Linux, **Ryoku**, **Omarchy**, Hyprland, Matugen, Pywal, Wallust, KDE Plasma, GTK/GNOME и **Windows 10/11 DWM**).

---

## Что нового в v2.0

- **Новый дизайн и системный акцент**: нейтральный инструментальный интерфейс в тёмной, светлой и системной (`Auto`) темах. Автоматическое считывание акцента из `Ryoku` (`~/.config/ryoku/current/theme/colors.toml`), `Omarchy`, `Matugen`, `Wallust`, `Pywal`, `Hyprland`, `KDE Plasma`, `GTK` и `Windows DWM`, автоматический подбор контраста текста (WCAG ≥ 4.5:1) и ручной выбор цвета / готовых пресетов.
- **Мультиязычность (5 языков)**: живое переключение без перезапуска приложения — **Русский (`ru`)**, **English (`en`)**, **Українська (`uk`)**, **Deutsch (`de`)**, **Español (`es`)** и автоопределение языка ОС (`Auto`).
- **Гибкое расписание автопроверок**: включение и выключение автоматических проверок + настраиваемый интервал от **5 минут до 24 часов** (быстрые пресеты 15 мин / 30 мин / 1 ч / 2 ч / 6 ч / 12 ч / 24 ч и точный ввод в минутах), немедленный пересчёт расписания и сохранение в зашифрованных резервных копиях.
- **Улучшенный движок проверок и подбора стратегий**:
  - Детальная диагностика каждого адреса (`DNS`, `TCP Reset`, `TLS/DPI`, `Timeout`, `ISP Block Redirect`, `HTTP 403/429`) с разбивкой таймингов (`dns_ms`, `connect_ms`, `tls_ms`, `ttfb_ms`).
  - Детектор подмены/редиректов провайдера на страницы-заглушки без ложных срабатываний на обычные редиректы.
  - Параллельная проверка контрольных сайтов (ускоряет проверку наличия интернета).
  - Корректная маршрутизация проверок через локальный SOCKS VPN (`127.0.0.1:19876`) в режиме VPN.
  - Измерение реальной скорости загрузки видеопотока YouTube CDN (`KB/s`) с определением троттлинга.
  - Умная сортировка кандидатов (избранные → ранее рабочие по наименьшей задержке → остальные), fail-fast отсев во 2-м раунде и режим **Быстрый подбор** (`quick=True`).
- **GUI-конфигуратор Zapret**:
  - Полноценная вкладка **«Конфигурация Zapret»** с визуальным конструктором правил `NFQWS_OPT` / `winws` (добавление, дублирование, включение/отключение, порядок правил, протоколы, порты, L7-фильтры, режимы hostlist, `--dpi-desync`, `split-pos`, `seqovl`, `fooling`, `repeats`, `ttl`/`autottl`, выбор фейковых `.bin`-файлов).
  - Редактор общих параметров (`FWTYPE`, `MODE_FILTER`, `DISABLE_IPV6`, порты TCP/UDP, пороги autohostlist).
  - Редактор пользовательских доменов (сохраняются независимо от переключения сервисов) и списка исключений.
  - Живое превью сгенерированного `/opt/zapret/config` (Linux) и команды `winws.exe` (Windows).
  - Сохранение пользовательских стратегий (`custom-*`) и транзакционное применение с автоматическим откатом при ошибке.
  - Жёсткая allowlist-валидация всех полей и сериализация `NFQWS_OPT` в одинарных кавычках (защита от shell/eval-инъекций при загрузке init-скриптами).
- **Версия для Windows 10/11**:
  - Кроссплатформенный слой (`platform_compat.py`, `win_zapret.py`), защищённый локальный RPC (`127.0.0.1:19877` с `SO_EXCLUSIVEADDRUSE`, mutual HMAC-SHA256 и SID-ACL через `icacls`).
  - Автоматическая компиляция Linux-стратегий и GUI-правил в аргументы `winws.exe` (с `--wf-tcp` / `--wf-udp`, путями `files\fake\` и `lists\`), управление службой `zhub-zapret` или процессом в Windows Job Object.
  - Нативная диагностика сети/DNS (`netdiag.py`) и сканирование установленных приложений из реестра (`app_inventory.py`, только чтение).
  - Установщик `install-windows.ps1`, лаунчер `run-windows.bat` и сборка standalone `.exe` через `windows/build-exe.ps1` (`PyInstaller`).

---

## Установка и запуск

### Arch Linux

Установка из папки репозитория:

```bash
./install.sh
```

Или одной командой:

```bash
curl -fsSL https://raw.githubusercontent.com/othoryel/zhub/main/install-one-command.sh | bash
```

Обновление уже установленного приложения до API v8:

```bash
./update.sh
```

Предпросмотр интерфейса без установки службы:

```bash
./run-preview.sh
```

### Windows 10 / 11

1. Установи Python 3.11+ и запусти PowerShell (от имени администратора для установки службы и WinDivert):

```powershell
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1
```

Если у тебя уже скачан официальный `bol-van/zapret-win-bundle` (`winws.exe`, `WinDivert.dll`, `WinDivert64.sys`), укажи папку параметром `-WinwsDir`:

```powershell
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -WinwsDir "C:\path\to\zapret-winws"
```

2. Запуск интерфейса: двойной клик по **`run-windows.bat`** (или ярлыку **zhub** на рабочем столе / в меню Пуск).
3. Сборка автономного `zhub.exe` (PyInstaller):

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\build-exe.ps1
```

---

## Архитектура и безопасность

- **API v8**: обратная совместимость со старыми клиентами и резервными копиями v1 (AES-GCM + scrypt, пароль от 12 символов).
- **Linux**: служба `zapret-hub` работает через Unix-сокет `/run/zapret-hub/control.sock` с проверкой `SO_PEERCRED`.
- **Windows**: служба `zhub-service` слушает строго `127.0.0.1:19877` (`SO_EXCLUSIVEADDRUSE`), аутентифицирует обе стороны через mutual HMAC-SHA256 по токену с правами доступа на основе независимых от локали SID (`*S-1-5-18`, `*S-1-5-32-544`, текущий пользователь). Путь к `winws.exe` закреплён за защищённой папкой установки и доступен в интерфейсе только для чтения.
- **Конфигурация Zapret**: принимаются только структурированные данные, все поля проходят позитивную allowlist-валидацию, произвольные shell-команды и hook-переменные не допускаются.

## Тестирование

```bash
python -m unittest discover -s tests -v
python scripts/check-python-syntax.py zapret_hub
```

## Восстановление (Linux)

Снимок исходной конфигурации хранится в `/var/lib/zapret-hub/original/`. Чтобы отключить службу:

```bash
sudo systemctl disable --now zapret-hub
```
