[← ZapretHub](../README.md) · **Русский** · [English](build.en.md)

# Сборка ZHub

Чтобы установить готовую версию, откройте [релиз 1.0](https://github.com/othoryel/zhub/releases/tag/v1.0). Для работы с кодом потребуется Git, стабильный Rust с Cargo и Node.js с npm. Все команды после клонирования выполняйте из корня проекта.

```bash
git clone https://github.com/othoryel/zhub.git
cd zhub
```

По умолчанию Git скачивает ветку `main`. Если нужны исходники именно версии 1.0, выполните `git switch --detach v1.0` или скачайте [ZIP](https://github.com/othoryel/zhub/archive/refs/tags/v1.0.zip) либо [tar.gz](https://github.com/othoryel/zhub/archive/refs/tags/v1.0.tar.gz). В теге остались файлы прежней реализации. Ветка `main` содержит обновлённую документацию и скрипты сборки установщика Windows.

## Windows x64

Понадобятся инструменты C++ из Visual Studio Build Tools, Windows SDK, Rust MSVC и Microsoft Edge WebView2. Запустите сборку в PowerShell.

```powershell
npm.cmd --prefix ui ci
.\windows\build-rust.ps1
```

Скрипт собирает интерфейс, запускает тесты Rust и копирует `zhub.exe` и `zhub-daemon.exe` в папку `dist`. Приложение запускается через `dist\zhub.exe`. Инструкция по [сборке установщика NSIS](../packaging/windows/README.md) относится к ветке `main`.

## Arch Linux x86_64

```bash
bash scripts/install-arch-rust.sh
```

Запускайте скрипт от обычного пользователя. Он установит зависимости, соберёт интерфейс и Rust, затем запросит права для установки файлов и службы systemd. Программы устанавливаются в `/usr/local/bin`, конфигурация хранится в `/etc/zhub`, данные в `/var/lib/zhub`.

Для проверки службы выполните `systemctl status zhub-daemon.service`. Флаг `--skip-deps` пропускает установку зависимостей. Сборка из исходников всё равно выполняется.

## Разработка и тесты

| Путь | Что здесь находится |
| --- | --- |
| [ui](../ui/) | Интерфейс React и TypeScript, демонстрационные данные |
| [src-tauri](../src-tauri/) | Окно приложения, трей и команды Tauri |
| [crates/zhub-core](../crates/zhub-core/) | Профили, стратегии, сетевые проверки и маршрутизация |
| [crates/zhub-daemon](../crates/zhub-daemon/) | Фоновая служба и обработка команд |
| [packaging](../packaging/) | Установщики и системные файлы |

```bash
npm --prefix ui ci
npm --prefix ui test
npm --prefix ui run build
cargo test --locked -p zhub-core -p zhub-daemon
```

Для просмотра интерфейса в браузере выполните `npm --prefix ui run dev` и откройте адрес из терминала. В этом режиме приложение использует тестовые данные. Для проверки реальных маршрутов нужна нативная сборка.

В [отчёте об ошибке](https://github.com/othoryel/zhub/issues/new/choose) укажите систему, версию, выбранный режим и шаги для воспроизведения. Удалите из журнала адреса подписок, ключи и секреты прокси. Файлы профилей и резервные копии оставьте у себя.
