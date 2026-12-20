# История изменений

## 1.0 (native desktop release)

- Replaced the Python desktop shell with Rust, Tauri, and React for Arch Linux and Windows.
- Added per-app route controls, grouped VPN servers with latency checks, and connection diagnostics by stage.
- Split backup creation and restoration into separate screens. Existing password-protected backup files remain supported.
- Updated component installation to accept official archive checksums published in either release metadata or the checksum list.


## v2.0.0

- **Новый дизайн (`unslop`)**: нейтральные тёмная и светлая палитры (графит / бумага), строгая 4px-сетка, векторные иконки, обновлённый плоский `assets/zhub.svg`, инструментальный `PowerDial` без фиолетовой засветки и свечения.
- **Системный акцентный цвет**: автоматическое определение цвета акцента и темы из Arch Linux / **Ryoku** / **Omarchy** / Hyprland / Matugen / Pywal / Wallust / KDE Plasma / GTK и **Windows 10/11 DWM**, автоматический расчёт контраста текста (WCAG ≥ 4.5:1), ручные пресеты и выбор цвета.
- **Языки интерфейса**: поддержка 5 языков (`Русский`, `English`, `Українська`, `Deutsch`, `Español`) + `Auto` (язык ОС) с мгновенным переключением без перезапуска.
- **Настраиваемые интервалы проверок**: включение/выключение автопроверки + выбор интервала от 5 минут до 24 часов (включая ежечасный режим 60 мин), немедленный пересчёт `next_check` и поддержка в зашифрованных резервных копиях.
- **Улучшенные проверки и сканер**:
  - Подробная классификация ошибок (`DNS`, `TCP Reset`, `TLS/DPI`, `Timeout`, `ISP Redirect`, `HTTP Denied`) и разбивка сетевых таймингов.
  - Параллельная проверка контрольных сайтов и корректная маршрутизация проверок через VPN-прокси в режиме VPN.
  - Оценка скорости загрузки YouTube video CDN (`KB/s`) с детектором троттлинга.
  - Умная сортировка кандидатов (избранные → ранее рабочие), fail-fast отсев 2-го раунда и режим «Быстрый подбор».
- **GUI-конфигуратор Zapret (API v8)**: визуальный редактор правил `NFQWS_OPT` / `winws`, общих параметров, пользовательских доменов и исключений, превью Linux `config` и Windows `winws.exe`, сохранение собственных стратегий (`custom-*`), allowlist-валидация и транзакционный откат.
- **Версия для Windows 10/11**: `win_zapret.py` (`winws.exe` + WinDivert + Job Object), защищённый Windows IPC (`SO_EXCLUSIVEADDRUSE` + mutual HMAC-SHA256 + SID ACL), Windows `netdiag` и `app_inventory`, установщик `install-windows.ps1`, лаунчер `run-windows.bat` и сборка `windows/build-exe.ps1` (PyInstaller).

## v1.1.0

- Ежечасную автопроверку сервисов и автоматический выбор стратегии при сбое теперь можно настраивать по отдельности.
- На странице VPN-серверов появилась проверка ICMP-пинга выбранного профиля с отображением задержки.
- Установщик и обновление теперь обеспечивают наличие `iputils`.

## v1.0.2

- Волнистый рельеф снега сохраняется и при максимальном накоплении.
- При касании курсором снег разлетается частицами и постепенно исчезает.
- У частиц рассыпания есть ограничение количества чтобы эффект не перегружал интерфейс.
