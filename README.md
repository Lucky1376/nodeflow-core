# Nodeflow Core

Nodeflow Core — самостоятельный агент управления сетевым узлом с HTTPS API. Он применяет конфигурацию, полученную от внешнего контроллера, управляет сервисами и возвращает метрики и результаты диагностики.

Версия: **1.0.0**.

## Возможности

- WireGuard и AmneziaWG 3.1: применение конфигурации через `syncconf` без пересоздания работающего интерфейса.
- SOCKS5 на базе 3proxy: перечитывание конфигурации по `SIGUSR1`.
- MTProxy на базе telemt: обновление пользователей через file-watcher, перезапуск при смене параметров прослушивания или TLS-маскировки.
- Сбор метрик через Netlink, `/proc` и локальный API telemt.
- Структурная диагностика интерфейсов, процессов, портов, NAT и TLS.
- Изоляция клиентов и ограничение внешних портов через nftables.
- Автоматический перезапуск дочерних процессов и восстановление сервисов после перезапуска контейнера.
- Bearer-аутентификация всех endpoint'ов и HTTPS с сохраняемым сертификатом.

Агент не содержит пользовательской базы данных и не назначает права доступа самостоятельно. Контроллер передаёт полное желаемое состояние сервиса в каждом запросе синхронизации. Агент проверяет данные, записывает конфигурацию и применяет её к системе.

## Требования

Для запуска контейнера нужны:

- Linux с Docker;
- `/dev/net/tun`;
- возможность выдать контейнеру `NET_ADMIN`;
- открытые внешние порты API и используемых сервисов.

## Установка

Получите репозиторий и запустите установочный скрипт от `root`:

```bash
git clone https://github.com/Lucky1376/nodeflow-core.git
cd nodeflow-core
bash deploy/install-node.sh "ваш_секретный_токен" "vpn.example.com"
```

Второй аргумент задаёт домен для клиентских конфигураций и необязателен. Скрипт устанавливает Docker при его отсутствии, выбирает свободные порты, скачивает образ `ghcr.io/lucky1376/nodeflow-core:1.0.0` и запускает контейнер `nodeflow-core`.

TLS-сертификат сохраняется в volume `nodeflow-core-tls`. После установки скрипт выводит строку подключения для внешнего контроллера и SHA-256-отпечаток сертификата в её составе.

Для обновления на опубликованную версию:

```bash
AGENT_TAG=1.0.0 bash deploy/update-node.sh "ваш_секретный_токен"
```

Внешние порты при обновлении задаются переменными `API_PORT`, `WG_PORT`, `AWG_PORT`, `SOCKS_PORT` и `MTPROXY_PORT`. Значения по умолчанию: `9090`, `51820`, `51821`, `1080`, `443`.

### Строка подключения

```text
nodeflow://HOST|API_PORT|WG_PORT|AWG_PORT|SOCKS_PORT|MTPROXY_PORT|FINGERPRINT[|DOMAIN]
```

| Поле | Назначение |
| --- | --- |
| `HOST` | Публичный IPv4-адрес узла |
| `API_PORT` | Внешний порт HTTPS API |
| `WG_PORT` | Внешний UDP-порт WireGuard |
| `AWG_PORT` | Внешний UDP-порт AmneziaWG |
| `SOCKS_PORT` | Внешний TCP-порт SOCKS5 |
| `MTPROXY_PORT` | Внешний TCP-порт MTProxy |
| `FINGERPRINT` | SHA-256-отпечаток DER-сертификата в нижнем регистре |
| `DOMAIN` | Необязательный домен для клиентских конфигураций |

Контроллер должен проверять отпечаток сертификата при HTTPS-подключении. Изменение `instance_id` в ответе `/health` означает новый запуск агента; после него контроллеру следует повторно передать актуальную конфигурацию сервисов.

## Ручной запуск Docker

```bash
docker volume create nodeflow-core-tls

docker run -d --name nodeflow-core --restart=always \
  --cap-add=NET_ADMIN \
  --sysctl net.ipv4.ip_forward=1 \
  --device /dev/net/tun:/dev/net/tun \
  -v /lib/modules:/lib/modules:ro \
  -v nodeflow-core-tls:/etc/agent-tls \
  --ulimit nofile=65536:65536 \
  -p 9090:9090 \
  -p 51820:51820/udp \
  -p 51821:51821/udp \
  -p 1080:1080/tcp \
  -p 443:443/tcp \
  -e AGENT_TOKEN="ваш_секретный_токен" \
  ghcr.io/lucky1376/nodeflow-core:1.0.0
```

`--restart=always` необходим для endpoint'а перезапуска: агент завершает процесс с кодом `0`, после чего Docker создаёт контейнер заново. Volume с TLS-сертификатом сохраняет отпечаток между пересозданиями контейнера.

## HTTPS API

По умолчанию API слушает порт `9090`. Каждый запрос требует заголовок:

```text
Authorization: Bearer <AGENT_TOKEN>
```

Публичных endpoint'ов нет. Ответы, включая ошибки, имеют тип `application/json`.

| Endpoint | Метод | Назначение |
| --- | --- | --- |
| `/health` | `GET` | Версия, время и идентификатор запуска, список деградировавших сервисов |
| `/api/v1/system/info` | `GET` | Uptime, CPU, память и диск |
| `/api/v1/system/restart` | `POST` | Перезапуск контейнера через Docker restart policy |
| `/api/v1/services/start?name=socks5` | `POST` | Запуск `socks5` или `mtproxy` |
| `/api/v1/services/stop?name=socks5` | `POST` | Остановка `socks5` или `mtproxy` до перезапуска контейнера |
| `/api/v1/services/disable?name=wireguard` | `POST` | Остановка сервиса, очистка конфигурации и закрытие внешнего порта |
| `/api/v1/metrics` | `GET` | Метрики всех работающих сервисов |
| `/api/v1/diagnose?service=socks5` | `GET` | Структурные проверки `wireguard`, `amnezia_wg`, `socks5` или `mtproxy` |
| `/api/v1/wireguard/sync` | `POST` | Полная синхронизация WireGuard или AmneziaWG |
| `/api/v1/socks5/sync` | `POST` | Полная синхронизация пользователей SOCKS5 |
| `/api/v1/mtproxy/sync` | `POST` | Полная синхронизация MTProxy |

`disable` поддерживает все четыре сервиса и идемпотентен. Повторный `sync` соответствующего сервиса включает его снова.

### WireGuard

```json
{
  "service": "wireguard",
  "interface": "wg0",
  "address": "10.10.0.1/24",
  "listen_port": 51820,
  "private_key": "base64-encoded-32-byte-key",
  "peers": [
    {
      "public_key": "base64-encoded-32-byte-key",
      "allowed_ips": "10.10.0.2/32"
    }
  ]
}
```

Для AmneziaWG используются `"service": "amnezia_wg"`, `"interface": "awg0"` и обязательный объект `awg_params`:

```json
{
  "s1": 12,
  "s2": 12,
  "s3": 12,
  "s4": 12,
  "h1": "5-100",
  "h2": "101-200",
  "h3": "201-300",
  "h4": "301-400",
  "header_protection_key": "base64-encoded-32-byte-key",
  "random_trailers": true,
  "disable_cookies": false,
  "content_padding": "0-64"
}
```

Поддерживается серверная часть профиля AmneziaWG 3.1. Диапазоны `H1`–`H4` не должны пересекаться. Смена `address` на уже работающем интерфейсе отклоняется с HTTP `409`, поскольку `syncconf` не изменяет адрес интерфейса.

### SOCKS5

```json
{
  "port": 1080,
  "users": [
    {"username": "user_1", "password": "secret"}
  ]
}
```

Список `users` задаёт полный актуальный набор пользователей. Имена должны быть уникальными. Доступ к приватным, loopback, link-local и служебным сетям через прокси запрещён конфигурацией.

### MTProxy

```json
{
  "port": 443,
  "tls_domain": "www.example.com",
  "tls_domains": ["www.example.org"],
  "ad_tag": "00112233445566778899aabbccddeeff",
  "users": [
    {"id": "user_1", "secret": "00112233445566778899aabbccddeeff"}
  ]
}
```

`tls_domains` и `ad_tag` необязательны. Изменение `port`, `tls_domain` или `tls_domains` перезапускает telemt. Изменения `users` и `ad_tag` применяются file-watcher без перезапуска процесса.

### Диагностика

```json
{
  "service": "socks5",
  "checks": [
    {"id": "process", "status": "ok"},
    {"id": "listen", "status": "ok", "detail": "1080"},
    {"id": "auth", "status": "ok", "latency_ms": 2}
  ]
}
```

Статусы проверок: `ok`, `fail`, `warn`, `skip`. `warn` означает, что проверку не удалось завершить или внешнее условие нестабильно; `fail` означает подтверждённую ошибку.

### Валидация

Все запросы синхронизации проверяются до записи конфигурации:

- неизвестные JSON-поля отклоняются с HTTP `400`;
- размер тела ограничен 1 МиБ;
- проверяются ключи, CIDR, порты, домены, учётные данные и уникальность пользователей;
- `wireguard` соответствует только `wg0`, `amnezia_wg` — только `awg0`;
- для `awg0` обязателен профиль AmneziaWG 3.1, для `wg0` он запрещён.

Конфигурационные файлы записываются атомарно с правами `0600`, их каталоги — с правами `0700`.

## Сборка и проверка

Требуется Go, указанный в `go.mod`.

```bash
go mod download
go build -o nodeflow-core ./cmd
go test -race ./...
go vet ./...
```

Сборка контейнера:

```bash
docker build --build-arg AGENT_VERSION=1.0.0 -t nodeflow-core:1.0.0 .
```

CI запускает форматирование, `go vet`, тесты с race detector, ShellCheck, сборку образа и smoke-проверку HTTPS API.

## Структура

```text
cmd/                    Точка входа и жизненный цикл процесса
internal/api/           HTTPS API, синхронизация и диагностика
internal/configurator/  Модели запросов, валидация и шаблоны конфигураций
internal/crypto/        Создание и загрузка TLS-сертификата
internal/firewall/      Правила nftables и внешние порты
internal/metrics/       Сбор метрик сервисов и системы
internal/netutils/      Сетевые интерфейсы и маршруты
internal/supervisor/    Управление дочерними процессами
deploy/                 Установка и обновление контейнера
Dockerfile              Сборка агента и закреплённых зависимостей
entrypoint.sh           Инициализация контейнера
```

## Лицензия

Проект распространяется по лицензии GNU GPL v3. Полный текст находится в `LICENSE`.
