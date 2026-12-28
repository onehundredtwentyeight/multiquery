# multiquery

Кроссплатформенная CLI-утилита на Go для диагностики DNS-ограничений, подмены DNS и DPI-блокировок в подцензурных сетях.

В отличие от классического `nslookup`/`dig`, **`multiquery`**:
- автоматически опрашивает **системный DNS**, **DNS из DHCP**, а также набор популярных публичных DNS (**Google, Cloudflare, Quad9, OpenDNS, AdGuard, DNS.SB, Control D**) одновременно по **Plain (UDP/TCP)**, **DoT (TLS 853)** и **DoH (RFC 8484)** (с встроенными bootstrap IP-адресами);
- проверяет работоспособность самих DNS-серверов через контрольные домены (*canary checks*);
- умеет принимать как домен (`example.com`), так и полный путь/URL (`example.com/linkfile`, `https://example.com/api/v1`) — DNS резолвится для хоста, а HTTP/TLS-проверка выполняется по точному пути `/linkfile`;
- тестирует доступность каждого уникального IP поэтапно (**TCP → TLS/SNI + проверка сертификата → HTTP**), различая легитимные CDN-пулы (как у Google/Cloudflare) и реальную DNS-подмену;
- если в системе активен прокси (переменные окружения, `scutil --proxy` на macOS, настройки ОС на Linux/Windows или `--proxy`), автоматически сравнивает доступ **напрямую** и **через прокси**;
- выдаёт структурированный **вердикт** и детерминированный код возврата.

---

## Установка

### Из GitHub Releases (Linux / macOS / Windows)
Скачайте готовый архив для вашей платформы со страницы [Releases](https://github.com/onehundredtwentyeight/multiquery/releases), распакуйте бинарник `multiquery` и поместите его в каталог из `$PATH` (например, `/usr/local/bin`).

### Сборка из исходников (Go)
```bash
git clone git@github.com:onehundredtwentyeight/multiquery.git
cd multiquery
make build
./bin/multiquery version
```

Или напрямую через `go install`:
```bash
go install github.com/onehundredtwentyeight/multiquery/cmd/multiquery@latest
```

---

## Быстрый старт

```bash
# Полная проверка домена (System + DHCP + Plain/DoT/DoH + Direct/Proxy probes + DPI-анализ)
multiquery example.com

# Проверка конкретного файла/пути (DNS для example.com, HTTP-запрос на /linkfile)
multiquery example.com/linkfile

# Подробный вывод (TLS-сертификаты, заголовки, список резолверов по каждому IP)
multiquery https://example.com/robots.txt -v

# Только сбор DNS без HTTP/TLS-зондирования
multiquery google.com --dns-only

# Фильтр по провайдерам и протоколам
multiquery example.com --providers google,cloudflare,quad9 --proto plain,doh

# Добавить разовый свой DNS-сервер
multiquery example.com -s 9.9.9.10 -s tls://dns.quad9.net -s https://dns.google/dns-query

# Принудительно игнорировать системный прокси или задать свой
multiquery example.com --no-proxy
multiquery example.com --proxy socks5://127.0.0.1:1080

# Машиночитаемый вывод и сохранение полного JSON-отчёта
multiquery example.com -o json
multiquery example.com --save report.json
```

---

## Конфигурация

Утилита работает «из коробки» со встроенным конфигом (`default.yaml`). Для кастомизации создайте локальный файл `~/.config/multiquery/config.yaml`:

```bash
multiquery config init
```

Посмотреть активный конфиг вместе с обнаруженными системным DNS, DHCP DNS и прокси:
```bash
multiquery config show
```

Список всех подключённых провайдеров и их Plain/DoT/DoH адресов:
```bash
multiquery providers
```

### Провайдеры по умолчанию
Каждый провайдер в стандартной конфигурации включает **Plain (UDP/TCP)**, **DoT**, **DoH** и **bootstrap IP-адреса** (чтобы DoH/DoT работал даже при сломанном системном DNS):
- **Google** (`8.8.8.8`, `dns.google:853`, `https://dns.google/dns-query`)
- **Cloudflare** (`1.1.1.1`, `one.one.one.one:853`, `https://cloudflare-dns.com/dns-query`)
- **Quad9** (`9.9.9.9`, `dns.quad9.net:853`, `https://dns.quad9.net/dns-query`)
- **OpenDNS** (`208.67.222.222`, `dns.opendns.com:853`, `https://doh.opendns.com/dns-query`)
- **AdGuard** (`94.140.14.14`, `dns.adguard-dns.com:853`, `https://dns.adguard-dns.com/dns-query`)
- **DNS.SB** (`185.222.222.222`, `dot.sb:853`, `https://doh.dns.sb/dns-query`)
- **Control D** (`76.76.2.0`, `p0.freedns.controld.com:853`, `https://freedns.controld.com/p0`)

---

## Основные CLI-флаги

### DNS и резолверы
| Флаг | По умолчанию | Описание |
| :--- | :--- | :--- |
| `-c, --config <path>` | `~/.config/multiquery/config.yaml` | Путь к пользовательскому YAML-конфигу |
| `--proto <list>` | `all` | Транспорты DNS: `all`, `plain`, `dot`, `doh` (через запятую) |
| `--providers <list>` | все активные | Фильтр провайдеров (например, `google,cloudflare`) |
| `-s, --server <spec>` | — | Добавить кастомный DNS (`1.1.1.1`, `tls://...`, `https://...`), можно повторять |
| `--no-system-dns` | `false` | Не опрашивать системный DNS |
| `--no-dhcp-dns` | `false` | Не пытаться получать и опрашивать DHCP DNS |
| `--only-local` | `false` | Опросить только системный и DHCP DNS |
| `-t, --type <rr>` | `A` | Тип DNS-записи (`A`, `AAAA`, `BOTH`, `CNAME`) |
| `-4` / `-6` | `-4` | Только IPv4 (`A`) или IPv6 (`AAAA`) |
| `--tcp` | `false` | Использовать TCP вместо UDP для plain DNS |
| `--skip-canary` | `false` | Пропустить canary-проверку здоровья DNS-серверов |

### Сетевые пробы и DPI
| Флаг | По умолчанию | Описание |
| :--- | :--- | :--- |
| `--dns-only` | `false` | Только DNS-запросы, без TCP/TLS/HTTP-проверок |
| `--method <verb>` | `GET` | HTTP-метод (`GET` или `HEAD`) |
| `--scheme <mode>` | авто (`https`) | Протокол проверки: `https`, `http`, `both` |
| `--sni-check` | `true` | Контрольный TLS-хендшейк с нейтральным SNI при TLS RST/timeout |
| `-H, --header <k:v>` | — | Кастомный HTTP-заголовок (можно повторять) |
| `-A, --user-agent <ua>` | встроенный | Кастомный User-Agent |
| `-L, --follow-redirects` | `false` | Следовать за HTTP-редиректами в proxy-пробе |
| `-k, --insecure` | `false` | Продолжать HTTP-проверку при невалидном TLS-сертификате (ошибка всё равно фиксируется) |
| `--max-ips <n>` | `8` | Максимум уникальных IP для direct-проб (`0` = без лимита) |

### Прокси, таймауты и вывод
| Флаг | По умолчанию | Описание |
| :--- | :--- | :--- |
| `--proxy <url>` | авто (env + OS) | Явно задать прокси (`http://...`, `socks5://...`) |
| `--no-proxy` | `false` | Игнорировать системный прокси, проверять только напрямую |
| `--proxy-only` | `false` | Проверять только через прокси |
| `--doh-via-proxy <mode>` | `auto` | Запрос DoH через прокси: `never`, `auto` (ретрай упавших direct DoH), `always` |
| `--dns-timeout <dur>` | `3s` | Таймаут DNS-запроса |
| `--probe-timeout <dur>` | `5s` | Таймаут TCP/TLS/HTTP-пробы |
| `-j, --concurrency <n>` | `16` | Максимум одновременных запросов |
| `-o, --output <fmt>` | `table` | Формат вывода: `table`, `compact`, `json`, `yaml` |
| `-v, --verbose` | `false` | Подробная диагностика (сертификаты, заголовки, резолверы) |
| `-q, --quiet` | `false` | Вывести только итоговый вердикт |
| `--no-color` | авто (TTY) | Отключить ANSI-цвета |
| `--save <file>` | — | Дополнительно сохранить полный JSON-отчёт в файл |

---

## Вердикты и коды возврата (Exit Codes)

| Код вердикта | Exit Code | Значение |
| :--- | :---: | :--- |
| `FREE` | `0` | Сайт доступен свободно |
| `DNS_ONLY` | `0` | Выполнен только сбор DNS (`--dns-only`) |
| `DNS_SPOOFED_DOH_WORKS` | `2` | Чистый/локальный DNS подменяется, но через DoH/DoT сайт работает напрямую |
| `DNS_SPOOFED_AND_BLOCKED` | `3` | DNS подменяется и прямой доступ к легитимным IP заблокирован |
| `DIRECT_BLOCKED_PROXY_OK` | `3` | Прямой доступ заблокирован (IP / TLS SNI DPI / HTTP), но работает через прокси |
| `DNS_OK_UNREACHABLE` | `3` | Записи DNS есть, но сайт не открывается |
| `PARTIAL_ACCESS` | `3` | Часть легитимных IP открывается, часть заблокирована |
| `NO_DNS_RECORDS` | `4` | Никаких DNS-записей нет ни на одном рабочем резолвере (`NXDOMAIN`) |
| `DIRECT_OK_PROXY_FAIL` | `5` | Сайт открывается напрямую, но не открывается через прокси |
| *(CLI / Runtime Error)* | `1` | Ошибка аргументов, конфигурации или запуска |

---

## Разработка и вклад в проект

Подробное руководство по архитектуре, правилам для PR и инструкциям для ИИ-агентов см. в [CONTRIBUTING.md](CONTRIBUTING.md).
