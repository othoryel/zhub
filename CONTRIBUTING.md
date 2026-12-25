# Как работать над ZHub

## Ветки и проверка

Общая ветка одна — `main`. Постоянных веток `windows` и `linux` нет. Для каждой задачи создавайте короткую ветку от свежей `main`.

```bash
git switch main
git pull --ff-only
git switch -c fix/tray-focus
```

Перед коммитом проверьте `git diff --staged`. Отправьте ветку командой `git push -u origin HEAD` и откройте Pull Request в `main`. Опишите, что изменилось и как это проверить. Укажите, на какой ОС запускали приложение. Дождитесь ревью и зелёных проверок `ubuntu-latest`, `windows-latest`, `check-window` и `profiles`. Не прикладывайте ключи, URL подписок или резервные копии.

## Код

- Новые файлы и каталоги называйте строчными буквами. Сохраняйте регистр обязательных имён вроде `Cargo.toml` и точно повторяйте регистр в импортах.
- Текст сохраняйте в UTF-8. Переносы задаёт `.gitattributes`. Для новых сценариев `.sh` после `git add` выполните `git update-index --chmod=+x -- путь/скрипт.sh`.
- Собирайте пути через `Path`, `PathBuf::join` или платформенный API Tauri. Не склеивайте пути строками.
- Общую логику держите в `crates/zhub-core`. Системные функции изолируйте за единым интерфейсом и `#[cfg(...)]`. Если работаете только на Linux, реализуйте свою часть и оставьте для Windows заглушку той же сигнатуры с `TODO(windows)` и явной ошибкой «Функция пока недоступна». Обработайте её в интерфейсе. Избегайте `todo!()` в рабочем коде, поскольку оно вызывает панику.
- Меняйте только файлы задачи. Массовое форматирование и нормализацию строк выносите в отдельный согласованный PR.

## Локальная проверка

Установите Node.js 24 с npm и стабильный Rust через rustup. Для Windows нужен MSVC с Windows SDK и WebView2. Для Linux нужны библиотеки разработки GTK 3, WebKitGTK 4.1 и AppIndicator. Список для Ubuntu есть в [CI](.github/workflows/ci.yml). Запускайте из корня проекта.

```bash
npm --prefix ui ci
npm --prefix ui test
npm --prefix ui run build
cargo test --workspace --locked
cargo build --release --locked -p zhub-tauri -p zhub-daemon --features zhub-tauri/custom-protocol
```

В PowerShell при ограничениях на запуск сценариев используйте `npm.cmd`. Сначала соберите интерфейс, чтобы Tauri мог встроить `ui/dist`. Подробности собраны в [инструкции по сборке](docs/build.md).

## Публикация релиза

[Проверьте SHA-256 в черновике перед публикацией](docs/release-checksums.md): порядок загрузки Setup, Portable, Linux и манифеста через GitHub CLI или интерфейс GitHub.
