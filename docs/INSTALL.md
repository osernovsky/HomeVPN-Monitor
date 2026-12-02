# Установка и эксплуатация HomeVPN Monitor

## Системные требования

Целевая среда — Ubuntu 24.04 LTS с systemd в роли PID 1, архитектура amd64
или arm64. Выбирай архив той же архитектуры. На целевой машине нужны
`python3` для команд обслуживания, `ca-certificates`, `tar`, `gzip` и
стандартные команды Ubuntu. Для отдельной загрузки Xray нужны также `curl`
и `unzip`. Go и Node.js нужны только для разработки и проверок исходников.
Для установки и управления службами нужны административные права.

| Путь | Назначение |
| --- | --- |
| `/opt/homevpn-monitor/releases/` | Версионные бинарники, systemd unit-файлы, документация и лицензии |
| `/opt/homevpn-monitor/current` | Ссылка на выбранную версию |
| `/etc/homevpn-monitor/homevpn.env` | Параметры запуска обоих сервисов |
| `/var/lib/homevpn-monitor/` | SQLite, настройки из панели и опциональные файлы HTTPS-целей |
| `/var/backups/homevpn-monitor/` | Приватные проверенные копии SQLite и настроек |

Установщик создаёт системного пользователя и группу `homevpn`. Сервисы
запускаются от этой учётной записи, используют общий каталог состояния
с правами `0700` и создают приватные файлы с правами `0600`.

## Установка Xray-core

Совместимая версия — [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9).
Ядро устанавливается отдельно. Приведённые суммы относятся к upstream
архивам этой версии. На машине с уже проверенным Xray укажи действующий путь
в `HOMEVPN_XRAY`.

```bash
case "$(uname -m)" in
  x86_64)
    asset=Xray-linux-64.zip
    digest=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
  aarch64)
    asset=Xray-linux-arm64-v8a.zip
    digest=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
  *) exit 2 ;;
esac
xray_work=$(mktemp -d)
(
  set -e
  cd "$xray_work"
  curl --disable --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' \
    --output "$asset" "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/$asset"
  printf '%s  %s\n' "$digest" "$asset" | sha256sum --check --strict
  unzip -q "$asset" -d unpacked
  chmod 0755 unpacked/xray
  unpacked/xray version
  xray_destination=/opt/xray-core/v26.11.9
  # Создание одного нового версионного каталога. Если он существует,
  # проверь установленный бинарник и используй его существующий путь.
  sudo install -d -m 0755 /opt/xray-core
  sudo mkdir -m 0755 "$xray_destination"
  sudo install -m 0755 unpacked/xray "$xray_destination/xray"
  sudo install -m 0644 "$asset" "$xray_destination/$asset"
)
```

Контрольную сумму сверяй до распаковки. Сохранённый оригинальный архив
содержит документы upstream. Лицензия Xray-core — [MPL-2.0](https://github.com/XTLS/Xray-core/blob/v26.11.9/LICENSE).
Исходный код закреплён в [теге Xray-core v26.11.9](https://github.com/XTLS/Xray-core/tree/v26.11.9).
Для отдельного распространения Xray сохраняй документы и уведомления
upstream и предоставляй получателям доступ к соответствующим исходникам
согласно лицензии. В архив HomeVPN Monitor входят Apache-2.0, лицензии и
уведомления скомпилированных зависимостей.

## Первичная установка и запуск

В одном каталоге размести архив и соответствующий файл `.sha256`.
Пример для amd64. Для arm64 замени суффикс архитектуры.

```bash
sha256sum --check --strict homevpn-monitor-v0.4.0-linux-amd64.tar.gz.sha256 &&
tar -xzf homevpn-monitor-v0.4.0-linux-amd64.tar.gz &&
cd homevpn-monitor-v0.4.0-linux-amd64 &&
sudo ./homevpn-admin install
```

`install` размещает выбранную сборку и unit-файлы. Повторный запуск для
той же сборки сохраняет настройки, SQLite и уже установленный комплект.
В `/etc/homevpn-monitor/homevpn.env` настрой
`HOMEVPN_XRAY`, имя подписки, интервал, число параллельных проверок,
тайм-аут и HTTPS-цели. По умолчанию используется `127.0.0.1:8080`.
Для доверенной сети задай конкретный адрес LXC, например
`HOMEVPN_LISTEN=192.168.50.10:8080`. Используй этот же числовой адрес
в браузере из LAN и через существующий маршрут Tailscale.

Приватную HTTPS-цель с query помести в один из файлов `control.url` и
`vpn.url` в каталоге состояния. Установи владельца `homevpn:homevpn` и
права `0600`. Укажи абсолютный путь в соответствующей переменной
`HOMEVPN_CONTROL_FILE` или `HOMEVPN_VPN_FILE` и оставь парную переменную
`*_URL` пустой. После сохранения параметров через панель
`monitor-settings.json` имеет приоритет над стартовыми параметрами
интервала, параллелизма, тайм-аута и целей.

### Первая подписка через веб-панель

После ручной установки или пропуска URL в [быстром установщике](https://github.com/osernovsky/HomeVPN-Monitor/releases/tag/v0.4.0)
можно добавить первую подписку в браузере.

1. Запусти только веб-панель.

   ```bash
   sudo systemctl enable --now homevpn-web.service
   ```

2. Открой панель по настроенному HTTP-адресу из `HOMEVPN_LISTEN`. В
   настройках (кнопка с шестерёнкой) выбери **Заменить URL**, вставь
   HTTPS-ссылку подписки и нажми **Заменить и импортировать**. До первого импорта
   панель может сообщать «Данные пока недоступны».
3. После успешного импорта включи планировщик.

   ```bash
   sudo systemctl enable --now homevpn-watch.service
   ```

### Первая подписка из консоли

Для первой синтетической подписки подставь адрес действующего HTTPS-стенда
и путь к установленному Xray. Стандартный режим принимает URL через stdin.
Введи ссылку в интерактивном запросе, заверши ввод Ctrl+D. Для другой
подписки передай её имя через `-subscription` и `HOMEVPN_SUBSCRIPTION`.

```bash
sudo -u homevpn /opt/homevpn-monitor/current/bin/homevpn-import \
  -state-dir /var/lib/homevpn-monitor \
  -subscription default -xray /opt/xray-core/v26.11.9/xray -url-file -
sudo systemctl enable --now homevpn-watch.service homevpn-web.service
```

В рабочей среде URL подписки предоставляет оператор. После первичного
импорта его можно обновлять вручную в настройках панели. Веб-панель
доступна по `http://127.0.0.1:8080/` на самом сервере либо по настроенному
приватному адресу. Панель предоставляет все функции клиентам, которые
могут обратиться по этому адресу.

```bash
systemctl status homevpn-watch.service homevpn-web.service
sudo journalctl -u homevpn-watch.service -u homevpn-web.service -n 50 --no-pager
sudo journalctl -f -u homevpn-watch.service -u homevpn-web.service
sudo systemctl stop homevpn-web.service homevpn-watch.service
sudo systemctl start homevpn-watch.service homevpn-web.service
sudo systemctl restart homevpn-watch.service homevpn-web.service
```

Сервисы включаются на загрузку через `enable`, перезапускаются systemd при
аварии и обрабатывают SIGTERM при штатной остановке. Планировщик удерживает
блокировку в каталоге состояния. В журнале он сообщает итог цикла и
счётчики. Подтверждение применённых настроек видно в панели.

## Обновление, резервная копия и откат

Пользуйся SHA256-файлом каждой сборки. Из проверенного нового архива вызови
`sudo ./homevpn-admin update`. Команда сохраняет ранее активные службы,
останавливает их, создаёт проверенную копию, переключает `current` и
восстанавливает прежнее состояние запуска служб. При немедленном сбое
запуска возвращается прежняя сборка. Схема 2 проверяется, подписка из сети
не перечитывается. Прежняя версия остаётся в `releases`.

Для отдельной резервной копии и восстановления:

```bash
sudo /opt/homevpn-monitor/current/homevpn-admin backup
sudo ls /var/backups/homevpn-monitor/
sudo /opt/homevpn-monitor/current/homevpn-admin restore \
  /var/backups/homevpn-monitor/20261201T120000Z-example
```

Каждая копия хранит SQLite, параметры сервиса и файлы настроек или целей,
если они есть в штатных путях. Команды обслуживания работают в коротком
окне остановки служб, чтобы копия базы и настроек соответствовала одному
моменту. SQLite копируется через Backup API. Проверяются идентификатор
приложения, схема 2, целостность и внешние ключи. Для восстановления
используй копию с собственным именем, которое вывела команда `backup`.
Перед восстановлением создаётся копия текущего состояния. Если файлы
целей размещены вне штатных путей или есть собственные systemd drop-in,
сохраняй их отдельной приватной копией. Проверяй работоспособность копии
на отдельном стенде.

Для отката только бинарников и unit-файлов используй полный идентификатор
предыдущей установочной сборки. Данные при таком откате остаются текущими.

```bash
ls /opt/homevpn-monitor/releases/
sudo /opt/homevpn-monitor/current/homevpn-admin rollback \
  v0.4.0-0000000000000000000000000000000000000000
```

После обновления, восстановления или отката проверь подтверждение настроек
в панели и появление новых измерений после очередного цикла. Если требуется
откат данных, выбери подходящую резервную копию. В ней будет состояние
на момент её создания.

## Удаление приложения

```bash
sudo /opt/homevpn-monitor/current/homevpn-admin uninstall
```

Удаляются сервисы и установленные сборки. Каталоги конфигурации,
SQLite и резервных копий, пользователь `homevpn` и отдельно установленный
Xray сохраняются. Повторная установка использует сохранённое состояние.
