# ZHub 1.0

Русский · [English](README.en.md)

ZHub управляет VPN-профилями и маршрутами приложений на **Arch Linux** и **Windows 10/11**. Например, можно направить Firefox через VPN, оставить Steam на прямом подключении и проверить, на каком этапе возникает ошибка.

[Скачать ZHub 1.0](https://github.com/othoryel/zhub/releases/tag/v1.0) · [История изменений](CHANGELOG.md)

![Главный экран ZHub с демонстрационными данными](docs/screenshots/overview.png)

## Скачать и установить

| Платформа | Файл | Как запустить |
| --- | --- | --- |
| Windows x64 | [ZHub-1.0-Setup-x64.exe](https://github.com/othoryel/zhub/releases/download/v1.0/ZHub-1.0-Setup-x64.exe) | Запустите установщик; распаковывать ничего не нужно. |
| Arch Linux x86_64 | [zhub-1.0-arch-linux.sh](https://github.com/othoryel/zhub/releases/download/v1.0/zhub-1.0-arch-linux.sh) | Выполните в терминале `bash zhub-1.0-arch-linux.sh`. |
| Исходный код | [ZIP](https://github.com/othoryel/zhub/archive/refs/tags/v1.0.zip) · [tar.gz](https://github.com/othoryel/zhub/archive/refs/tags/v1.0.tar.gz) | См. [сборку из исходников](#сборка-из-исходников). |

Установщик Windows добавляет ZHub в меню «Пуск». Если на компьютере нет Microsoft Edge WebView2, установка компонента потребует интернет. Установщик ZHub не подписан. [SHA-256 установщика](https://github.com/othoryel/zhub/releases/download/v1.0/ZHub-1.0-Setup-x64.exe.sha256) · [Портативный ZIP для Windows](https://github.com/othoryel/zhub/releases/download/v1.0/zhub-1.0-windows-x64.zip) (по желанию).

Для установщика Arch и портативного ZIP сверьте контрольные суммы с [SHA256SUMS.txt](https://github.com/othoryel/zhub/releases/download/v1.0/SHA256SUMS.txt) перед запуском. В Windows для изменения маршрутов могут понадобиться права администратора. Установщик Arch собирает приложение на вашем компьютере и запрашивает повышение прав, когда нужно установить системные файлы или настроить службу. При установке поверх предыдущей копии настройки сохраняются; перед обновлением всё равно стоит сделать резервную копию.

## Что умеет ZHub

- Импортирует VPN-профили и подписки, группирует серверы и проверяет задержку, не переключая подключение.
- Назначает маршрут отдельным приложениям: через VPN, Zapret или напрямую. Доступные варианты зависят от активных компонентов.
- Показывает, на каком этапе возник сбой: DNS, TCP, TLS или HTTP.
- Сохраняет настройки, правила маршрутизации и VPN-профили в защищённый паролем файл `.zhub`. Для восстановления понадобится тот же пароль.

Сетевые компоненты настраиваются в разделе **Настройки**, профили добавляются в разделе **VPN**, а маршруты задаются в разделе **Приложения**. Чтобы применить новые правила к текущему подключению, нажмите **Применить и переподключить**.

ZHub управляет VPN-клиентами, но не предоставляет VPN-серверы. В приложении нет строгой блокировки трафика при обрыве VPN (kill switch): при отключении компонента приложение может выйти в сеть по другому маршруту.

<details>
<summary>Правила маршрутизации на примере</summary>

![Маршруты приложений на демонстрационных данных](docs/screenshots/routing.png)

</details>

## Сборка из исходников

Ядро написано на Rust, оконная оболочка использует Tauri. Интерфейс на React и TypeScript находится в каталоге `ui/`.

### Windows

Понадобятся Node.js, npm, Rust с инструментами MSVC и системные зависимости Tauri для Windows. Из корня репозитория запустите:

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\build-rust.ps1
```

Сборка создаст `dist\zhub.exe` и `dist\zhub-daemon.exe`.

### Arch Linux

Чтобы собрать и установить приложение из репозитория:

```bash
bash scripts/install-arch-rust.sh
```

Сборка и тесты только для интерфейса:

```bash
npm --prefix ui ci
npm --prefix ui run build
npm --prefix ui test
```

### Переход со старой версии

Если прежнее приложение на Python не предлагает обновление, скачайте [ZHub 1.0](https://github.com/othoryel/zhub/releases/tag/v1.0) вручную.
