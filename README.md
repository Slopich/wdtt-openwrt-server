# oWDTT — сервер WDTT/qWDTT для OpenWrt

Версия: **1.0.0**

Серверная часть проекта [qWDTT](https://github.com/SpaceNeuroX/proxy-turn-vk-android) (WireGuard-over-TURN с маскировкой под медиа-трафик VK-звонков), адаптированная для установки на роутеры **OpenWrt 24.10+ (aarch64)**, в частности Routerich AX3000 (MediaTek MT7981BA).

Клиент (телефон) подключается через TURN-релеи VK — на сервере source IP будет IP релеев VK, это нормально. Аутентификация end-to-end телефон↔сервер.

## Что внутри

| Путь | Описание |
|---|---|
| `server/` | Исходники сервера (Go): DTLS + WireGuard + raw-режим, NAT, admin API |
| `openwrt/install.sh` | Установщик для OpenWrt (busybox ash) |
| `go.mod`, `go.sum` | Зависимости сервера |

Бинарники в репозиторий не входят — публикуйте их как GitHub Release (`wdtt-server-aarch64`) или собирайте сами.

Отличия сервера от апстрима (см. `server/`):

- **WG-патч коллизий deviceID** — при совпадении deviceID у двух живых сессий второй клиент получает временную личность (свежий keypair + резервный IP) вместо общего keypair, из-за которого userspace-WG «ронял» первую сессию.
- **sh вместо bash** в `getDefaultInterface()` и проверке BBR — на OpenWrt (busybox) bash отсутствует, из-за чего MASQUERADE правилo ломалось после рестарта.
- Fallback внешнего интерфейса ищет интерфейс с глобальным IPv4 (eth0 на OpenWrt часто LAN-порт в мосту br-lan без IP).

## Сборка сервера

Требуется Go 1.25+ (или `GOTOOLCHAIN=auto`).

```sh
# статический бинарник под OpenWrt aarch64 (роутеры типа AX3000)
CGO_ENABLED=0 GOTOOLCHAIN=auto GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o wdtt-server-arm64 ./server

# amd64 (x86-роутеры, VPS, тесты в netns)
CGO_ENABLED=0 GOTOOLCHAIN=auto GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o wdtt-server-amd64 ./server
```

Бинарник статический — копируется на роутер целиком (scp), ничего доустанавливать не нужно.

## Установка на OpenWrt

### Вариант 1 — одной командой (рекомендуется)

На роутере (нужен curl или wget; бинарник должен лежать в GitHub Releases репозитория как `wdtt-server-aarch64`):

```sh
wget -qO- https://raw.githubusercontent.com/Slopich/wdtt-openwrt-server/main/openwrt/install.sh | sh -s -- ВАШ_ПАРОЛЬ
```

или с curl:

```sh
curl -fsSL https://raw.githubusercontent.com/Slopich/wdtt-openwrt-server/main/openwrt/install.sh | sh -s -- ВАШ_ПАРОЛЬ
```

Установщик сам: скачает бинарник из Releases, создаст `/etc/wdtt/wdtt.env`, зоны и правила firewall (fw4/nftables), MSS-clamp, procd-службу `/etc/init.d/wdtt` с autostart.

Опции: `--dns`, `--dtls-port`, `--wg-port`, `--direct-port`, `--raw-port`, `--nat-iface ИМЯ`, `--binary /путь` (локальный бинарник без скачивания), `--yes`. Действия: `sh install.sh status`, `sh install.sh uninstall`.

Ключ `--yes` отключает интерактивный ввод: если пароль не передан аргументом, он генерируется автоматически (16 hex-символов) и выводится в конце установщика — сохраните его. Без `--yes` скрипт спросит пароль в терминале дважды (ввод + повтор); при установке через трубу (`wget | sh`) спрашивать нечего, поэтому используйте либо аргумент-пароль, либо `--yes`.

### Вариант 2 — вручную

```sh
# 1. бинарник
scp wdtt-server-arm64 root@192.168.1.1:/usr/bin/wdtt-server
chmod +x /usr/bin/wdtt-server   # на роутере

# 2. конфиг
mkdir -p /etc/wdtt
cat > /etc/wdtt/wdtt.env <<'EOF'
WDTT_ARGS="-listen 0.0.0.0:56000 -listen-direct 0.0.0.0:56002 -listen-raw 0.0.0.0:56003 -wg-port 56001 -config-dir /etc/wdtt -password ВАШ_ПАРОЛЬ -dns 77.88.8.8"
EOF

# 3. procd-служба /etc/init.d/wdtt (пример — см. также установщик)
# 4. firewall: зона wdtt (wdtt0+wdttraw0), вход UDP 56000-56003 из wan,
#    masquerade + forward wdtt->wan, MSS clamp 1200 в /etc/nftables.d/
# 5. sysctl net.ipv4.ip_forward=1
/etc/init.d/wdtt enable && /etc/init.d/wdtt start
```

## Настройка после установки (важно)

### 1. DNS для клиентов — `-dns` в `/etc/wdtt/wdtt.env`

Сервер выдаёт DNS клиентам в `RAWCONF`/WG-конфиге. **Не оставляйте 8.8.8.8 по умолчанию, не проверив его с роутера**: на некоторых провайдерах/маршрутах Google DNS режет домены (наблюдался NXDOMAIN на youtube.com при рабочем google.com).

Проверка с роутера:

```sh
nslookup youtube.com 8.8.8.8     # должно быть имя+IP, а не NXDOMAIN
nslookup youtube.com 77.88.8.8   # сравнение
```

Если 8.8.8.8 не работает — поставьте рабочий (например `77.88.8.8`, `1.1.1.1` или DNS вашего провайдера) и перезапустите: `/etc/init.d/wdtt restart`.

### 2. Внешний интерфейс NAT

Сервер определяет его автоматически (`ip route show default`). Если у вас нестандартная схема — жёстко: `--nat-iface eth1` у установщика. На OpenWrt **не доверяйте `eth0`** — часто это LAN-порт в мосту br-lan без IP.

### 3. Пароль

Пароль из `-password` — главный (MainPassword). Клиенты подключаются именно им. Дополнительные пароли генерируются через admin API (`POST /admin/passwords`, Bearer-токен) и хранятся в `/etc/wdtt/passwords.json`.

⚠️ `passwords.json` правьте только при **остановленном** сервере — живой сервер периодически сохраняет БД и затрёт ручную правку.

### 4. Пароль WG-профиля на телефоне

Профиль WG в приложении qWDTT должен использовать **тот же пароль**, что знает сервер (`-password` или один из сгенерированных). Если пароли не совпадают, сервер не сможет расшифровать RTP-obfs и клиент получит `dtls read interrupted by close()` через 20 секунд — это не баг протокола, а рассогласование паролей. В `logread` видно `[WRAP] OK` (совпал) или `[WRAP] Отказ` (не совпал).

### 5. Проброс портов на основном роутере

Если сервер стоит за NAT (тестовый роутер за основным), на основном роутере нужен DNAT на UDP 56000 (и 56001/56003 по желанию) на адрес сервера. Без этого клиент из интернета не подключится.

### 6. Проверка

С любой машины в сети:

```sh
# DIAG-проба (порт 56000 = DTLS, 56003 = RAW)
# ожидаете "QWDTT-DIAG-OK/1" + JSON со статусом ok
```

Или с телефона: клиент qWDTT → профиль с паролем сервера → Подключить; на роутере `logread -e wdtt`.

## Лицензия

GPL v3 — как у оригинального проекта. Исходники получены из [SpaceNeuroX/proxy-turn-vk-android](https://github.com/SpaceNeuroX/proxy-turn-vk-android) (GPL-3.0) и основаны на архивном [amurcanov/proxy-turn-vk-android](https://github.com/amurcanov/proxy-turn-vk-android) (GPL-3.0). При публичном распространении модифицированных исходников обязательны: сохранение лицензии и копирайтов, указание факта изменений, предоставление исходников (этот репозиторий и есть).
