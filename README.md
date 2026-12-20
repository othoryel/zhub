**Русский** · [English](README.en.md)

![ZHub 1.0. Схема двух маршрутов: Firefox через VPN, Steam напрямую.](docs/zhub-banner.svg)

# Свой маршрут для каждого приложения

**Скачать:** **[Windows x64 (.exe)](https://github.com/othoryel/zhub/releases/download/v1.0/ZHub-1.0-Setup-x64.exe)** · **[Arch Linux (.sh)](https://github.com/othoryel/zhub/releases/download/v1.0/zhub-1.0-arch-linux.sh)**

ZHub управляет VPN-профилями и соединениями на Windows 10/11 и Arch Linux. Например, браузер может работать через VPN, а Steam в это же время подключаться напрямую.

[Портативная версия Windows](https://github.com/othoryel/zhub/releases/download/v1.0/zhub-1.0-windows-x64.zip) · [Контрольные суммы](https://github.com/othoryel/zhub/releases/download/v1.0/SHA256SUMS.txt) · [Релиз 1.0](https://github.com/othoryel/zhub/releases/tag/v1.0)

![Экран «Приложения»: Firefox использует VPN, для Steam выбран прямой маршрут. Демонстрационные данные.](docs/screenshots/routing.png)

## Установка

**Windows 10/11 x64.** Установщик не подписан. Сверьте хеш скачанного EXE с [SHA256SUMS.txt](https://github.com/othoryel/zhub/releases/download/v1.0/SHA256SUMS.txt), затем запустите файл. ZHub появится в меню «Пуск». Если Microsoft Edge WebView2 ещё не установлен, для его загрузки понадобится интернет. Изменение сетевых маршрутов может потребовать прав администратора.

**Arch Linux x86_64.** Откройте терминал в папке со скачанным файлом, проверьте его [контрольную сумму](https://github.com/othoryel/zhub/releases/download/v1.0/SHA256SUMS.txt) и запустите:

```bash
bash zhub-1.0-arch-linux.sh
```

Скрипт собирает приложение локально и запрашивает повышение прав для установки системных файлов и настройки фоновой службы.

## Первое подключение

1. **Настройки.** Настройте сетевые компоненты. ZHub управляет клиентами, но не предоставляет VPN-серверы.
2. **VPN.** Импортируйте профиль или подписку. Проверить задержку сервера можно без переключения подключения.
3. **Приложения.** Выберите маршрут для нужного приложения. Если соединение уже открыто, нажмите **«Применить и переподключить»**.

**Если соединение не работает:** диагностика показывает, на каком этапе произошла ошибка: DNS, TCP, TLS или HTTP. Строгого kill switch нет: если выбранный компонент отключится, трафик может пойти по другому маршруту.

<details>
<summary>Посмотреть главный экран</summary>

![Главная страница ZHub с информацией о подключении и демонстрационными данными.](docs/screenshots/overview.png)

</details>

## Обновление и резервная копия

Перед обновлением экспортируйте профили VPN, правила маршрутизации и настройки в файл `.zhub`. Для восстановления понадобится пароль, заданный при экспорте. Если встроенное обновление недоступно, скачайте [релиз вручную](https://github.com/othoryel/zhub/releases/tag/v1.0).

<details>
<summary><strong>Разработчикам: исходный код и сборка</strong></summary>

Ядро написано на Rust, оконная оболочка использует Tauri. Интерфейс на React и TypeScript находится в [`ui/`](ui/). Исходники релиза 1.0: [ZIP](https://github.com/othoryel/zhub/archive/refs/tags/v1.0.zip) или [tar.gz](https://github.com/othoryel/zhub/archive/refs/tags/v1.0.tar.gz).

**Windows.** Понадобятся Node.js, npm, Rust с инструментами MSVC и системные зависимости Tauri для Windows. Из корня репозитория запустите:

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\build-rust.ps1
```

Сборка создаст `dist\zhub.exe` и `dist\zhub-daemon.exe`.

**Arch Linux.** Чтобы собрать и установить приложение из репозитория:

```bash
bash scripts/install-arch-rust.sh
```

**Только интерфейс.** Сборка и тесты:

```bash
npm --prefix ui ci
npm --prefix ui run build
npm --prefix ui test
```

</details>

[История изменений](CHANGELOG.md) · [Сторонние компоненты](THIRD_PARTY_NOTICES.md)
