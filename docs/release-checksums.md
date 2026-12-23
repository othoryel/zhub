# Публикация релиза с SHA-256

Сначала загрузите готовые пакеты **в черновик**, проверьте файлы на GitHub и только затем публикуйте. У опубликованного релиза сразу должны быть четыре вложения: Setup, Portable, Linux и `SHA256SUMS.txt`. Автоматические архивы GitHub «Source code» не являются вложениями и не входят в манифест.

## Предварительная проверка Windows

В интерактивном сеансе Windows с установленным NSIS запустите в PowerShell из корня проверяемого исходного дерева:

```powershell
./packaging/windows/Test-PortableUpdateHandoff.ps1
./packaging/windows/Test-FinishOptions.ps1
```

Оба теста должны пройти до формирования черновика: первый проверяет передачу управления установщику при обновлении Portable, второй — действия на последней странице Setup.

## Через командную строку

Нужны Bash, Python 3.11+ и авторизованный GitHub CLI с правом записи в репозиторий. Пример для `v1.2.2`: тег уже проверен и отправлен на GitHub. В отдельном каталоге `dist/release-v1.2.2` лежат только три окончательных пакета. Файл описания релиза лежит **вне** этого каталога.

```bash
set -euo pipefail
export GH_REPO=othoryel/zhub
tag=v1.2.2
v=${tag#v}
assets="dist/release-$tag"
notes="release-notes-$tag.md"

python3 scripts/release_checksums.py "$tag" "$assets"
gh release create "$tag" --verify-tag --draft --title "ZHub $v" --notes-file "$notes" \
  "$assets/ZHub-$v-Setup-x64.exe" "$assets/ZHub-$v-Portable-x64.zip" \
  "$assets/ZHub-$v-Linux-x86_64.tar.gz" "$assets/SHA256SUMS.txt"

# Независимая проверка загруженных байтов и контрольных сумм GitHub.
check="$(mktemp -d)"
mkdir "$check/assets"
id="$(gh release view "$tag" --json databaseId --jq '.databaseId')"
gh release download "$tag" --dir "$check/assets"
gh api "repos/$GH_REPO/releases/$id" > "$check/release.json"
python3 scripts/release_checksums.py "$tag" "$check/assets" \
  --github-release "$check/release.json" --verify-only
```

Если любая команда завершилась ошибкой, **не публикуйте**. Сверьте тег, имена и состав файлов в черновике. Не заменяйте опубликованные пакеты или старый манифест через `--clobber`. После успешной проверки не меняйте вложения; проверьте описание и нажмите **Publish release** в том же черновике. Из командной строки для этого используется `gh release edit "$tag" --draft=false`.

## Через интерфейс GitHub

1. Создайте черновик на проверенном теге, загрузите три готовых пакета и сохраните через **Save draft**, не **Publish release**.
2. Откройте **Actions → Release checksums → Run workflow**, выберите ветку `main` и укажите точный тег черновика. Эквивалент: `gh workflow run release-checksums.yml --ref main -f tag=v1.2.2`. Workflow должен уже находиться в ветке по умолчанию.
3. Дождитесь зелёного запуска **Release checksums for v1.2.2** для своего тега. Он скачает три пакета, вычислит SHA-256, загрузит отсутствующий манифест и сверит все четыре вложения с данными GitHub. Правильный существующий манифест не перезаписывается; несовпадение останавливает запуск.
4. Убедитесь, что в этом черновике видны все четыре вложения. Не меняя их, нажмите **Publish release**.

**Почему проверка выполняется до публикации:** событие [`release.published`](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#release) не повторяется при последующей загрузке вложения. Кроме того, публикация из другого workflow с `GITHUB_TOKEN` [не запускает цепочку обычных событий](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow). Для такого издателя выполняйте команды генерации и строгой проверки в самом процессе публикации, а не ждите второго workflow. Если событие публикации всё же приходит, автоматическая повторная проверка не меняет корректный манифест.
