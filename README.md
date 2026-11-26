# proxykit (Rust)

Rust-порт Go-библиотеки [`github.com/n1s01/proxykit`](https://github.com/n1s01/proxykit):
разбор прокси, определение протокола, TCP-туннели, HTTP-клиент, проверки доступности
и скорости, обход VPN/WARP и локальный relay для браузера. HTTP CONNECT, HTTPS CONNECT, SOCKS5.
Async на tokio, TLS на rustls (ring), HTTP на hyper. Без OpenSSL.

> **Обход VPN включён по умолчанию.** `DialOptions::default()` и все функции, которые
> создают диалер сами (`check`, `speed_test`, `inspect`, `detect`, `check_all`), подключаются
> к прокси мимо VPN/WARP/TUN. Выключить можно только явно, через `DialOptions::advanced`.

```text
строка → proxykit::new → Dialer → TCP-туннель / HTTP-клиент / browser relay
             │             └── check → результат + типизированная ошибка
             └── parse → detect (только при неизвестном протоколе)
```

## Подключение

```toml
[dependencies]
proxykit = { git = "https://github.com/n1s01/proxykit-rs" }
# или локально: proxykit = { path = "../proxykit-rs" }
tokio = { version = "1", features = ["full"] }
```

## Быстрый старт

```rust
use proxykit::{CheckOptions, Options};

#[tokio::main]
async fn main() -> proxykit::Result<()> {
    let proxy = proxykit::new("user:pass:proxy.example@1080", Options {
        target: "web.telegram.org:443".into(),
        ..Default::default()
    }).await?;

    let result = proxy.check(CheckOptions::url("https://web.telegram.org/")).await?;
    println!("{}: tunnel={:?}, total={:?}", proxy.spec(), result.tunnel_latency, result.duration);
    Ok(())
}
```

## Соответствие Go → Rust

| Go | Rust |
|---|---|
| `proxykit.New(ctx, s, Options{...})` | `proxykit::new(s, Options { .. }).await` |
| `proxykit.Parse`, `ParseWithOptions` | `proxykit::parse`, `parse_with(s, &ParseOptions)` |
| `ParseJSON`, `ParseLines` | `parse_json`, `parse_lines` |
| `NewDialer(spec, DialOptions{})` | `Dialer::new(spec, DialOptions::default())` |
| `DialOptions{Advanced: AdvancedDialOptions{...}}` | `DialOptions { advanced: AdvancedDialOptions { .. }, .. }` |
| `d.Route()`, `RouteBypass/System/Custom` | `d.route()`, `Route::Bypass/System/Custom` |
| `CurrentPlatform()`, `BypassSupported()` | `current_platform()`, `bypass_supported()` |
| `d.DialContext(ctx, "tcp", target)` | `d.connect(target).await` → `Tunnel` (`AsyncRead + AsyncWrite`) |
| `d.Transport()` + `http.Client` | `d.http_client()` (hyper, HTTP/1.1 + HTTP/2) |
| `d.Check`, `Check`, `CheckAll` | `d.check`, `check`, `check_all` / `check_stream` (возвращают `Result`) |
| `Detect`, `Resolve` | `detect`, `resolve` |
| `SpeedTest`, `Inspect` | `speed_test`, `inspect` (+ методы `Dialer`) |
| `BypassOptions`, `BypassDialContext` | `BypassOptions` (не `Option`), `bypass_forward` |
| `relay.Start(d, relay.Options{})` | `proxykit::relay::start(d, Default::default())` |
| `gateway.Nova.Split/Apply/New` | `gateway::NOVA.split/apply/dialer` |
| `errors.Is(err, ErrAuth)`, `*OpError` | `err.kind() == ErrorKind::Auth`, `err.is(..)`, `err.stage()`, `err.status_code()` |
| `IsTimeout(err)` | `err.is_timeout()` |
| `context.Context` | отмена — drop future или `tokio::time::timeout`; таймауты в опциях |
| нулевое значение `time.Duration` = default | `Option<Duration>`: `None` = default |

`Spec` — обычная структура (`protocol`, `host`, `port: u16`, `username`, `password`),
`Display`/`Debug` скрывают credentials, `spec.url()` и serde их содержат намеренно.
`Spec` реализует `FromStr`: `"socks5://u:p@host:1080".parse::<Spec>()`.

## Форматы

Те же правила, что и в Go-версии, включая все 44 варианта `Layout` (24 перестановки
с `:`, 12 с `@` между host и port, 8 с `@` между парой credentials и endpoint):

| Вход | Значение |
|---|---|
| `host:port`, `host@port`, `port@host` | endpoint без авторизации |
| `host:port:login:pass`, `login:pass:host:port` | стандартные порядки |
| `login:pass@host:port`, `host:port@login:pass` | `@` между парами |
| `[2001:db8::1]@1080` | IPv6 |
| JSON: строка, объект (порт числом или строкой), кортеж Telethon | `parse_json` |
| `http://`, `https://`, `socks5://` (`socks`, `socks5h`) | URL с percent-escaping |

```rust
use proxykit::{parse_with, ParseOptions, Protocol};

let spec = parse_with("host.example@1080:secret:alice", &ParseOptions {
    default_protocol: Protocol::Socks5,
    layout: "host@port:pass:login".into(),
})?;
assert_eq!((spec.username.as_str(), spec.password.as_str()), ("alice", "secret"));
```

`Layout::HOST_PORT_USER_PASS` и `Layout::USER_PASS_HOST_PORT` — готовые layout.
`host:123:user:456` без layout возвращает `ErrorKind::Ambiguous`.
`parse` не угадывает протокол по порту: без схемы протокол остаётся `Auto`,
и для `proxykit::new` нужен `Options::target`.

## TCP и HTTP

```rust
use proxykit::{Dialer, DialOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

let d = Dialer::new(proxykit::parse("socks5://user:pass@host:1080")?, DialOptions::default())?;
let mut tunnel = d.connect("149.154.167.50:443").await?;
tunnel.write_all(b"...").await?;

let client = d.http_client();
let resp = client.get("https://example.com/".parse()?).await?;
```

`Dialer` дёшево клонируется и безопасен для параллельного использования.
Таймаут установки (по умолчанию 10 с) охватывает TCP, TLS к прокси, авторизацию и CONNECT;
после возврата туннель принадлежит вызывающему коду, дедлайнов нет.
Байты, пришедшие от прокси сразу после ответа на CONNECT, сохраняются в туннеле.

`ProxyConnector` (`d.connector()`) — hyper-коннектор для своего клиента;
трейт `Connect` позволяет подставить любую реализацию туннеля.
Клиентам, которые принимают только URL прокси (например `reqwest`), удобно отдать
`relay::start(d, ..)?.url()`.

## Маршрут и TLS

| Настройка | Маршрут до прокси | `d.route()` |
|---|---|---|
| `DialOptions::default()` | физический интерфейс, мимо VPN | `Route::Bypass` |
| `DialOptions { bypass: BypassOptions { interface: "en0".into(), .. }, .. }` | то же, с ручным интерфейсом/DNS | `Route::Bypass` |
| `advanced: AdvancedDialOptions { disable_bypass: true, .. }` | таблица маршрутов ОС (через VPN) | `Route::System` |
| `advanced: AdvancedDialOptions { forward: Some(f), .. }` | ваш `f` целиком | `Route::Custom` |

`bypass` вместе с `advanced.disable_bypass` или `advanced.forward` даёт `ErrorKind::Invalid`:
ни одна настройка не перекрывает другую молча.

```rust
use std::time::Duration;
use proxykit::{AdvancedDialOptions, DialOptions, Forward};

let opts = DialOptions {
    timeout: Some(Duration::from_secs(8)),
    tls: Some(my_rustls_config), // TLS к HTTPS-прокси
    advanced: AdvancedDialOptions {
        forward: Some(Forward::new(|addr| tokio::net::TcpStream::connect(addr))),
        ..Default::default()
    },
    ..Default::default()
};
```

`advanced.forward` открывает только TCP-соединение с прокси: собственный DNS, трассировка,
тестовый транспорт. Для SOCKS5 имя цели разрешает прокси; имя самого прокси — выбранный маршрут.

`CheckOptions::tls` / `ProxyConnector::with_tls` относятся к целевому серверу.
По умолчанию сертификаты проверяются по встроенным корням Mozilla (`webpki-roots`),
TLS-сессии к HTTPS-прокси переиспользуются (resumption);
для своих CA — `proxykit::tls::client_config_with_roots`.

### Как работает обход VPN

Сокет до прокси привязывается к физическому интерфейсу (Wi-Fi или Ethernet).
Тем же маршрутом идут `check`, `detect`, `inspect`, `speed_test`, `http_client` и relay.

- Запасного пути через туннель нет: без физического интерфейса — `ErrorKind::NoInterface`.
- Имя прокси разрешается через публичные DNS по тому же интерфейсу (системный DNS под VPN
  может отдавать fake-ip). По умолчанию 1.1.1.1, 8.8.8.8, 77.88.8.8, все опрашиваются
  одновременно, побеждает первый ответ. Имя всегда абсолютное — search-домены VPN не
  подставляются. Запрашиваются A и AAAA, IPv4 пробуется первым. Имена, известные только
  локальному DNS, так не разрешатся: укажите IP или выключите обход. `localhost` — без привязки.
- Если порт 53 мимо туннеля заблокирован (strict route в sing-box, xray, Clash), те же
  серверы опрашиваются по DNS over TLS (853); сработавший способ запоминается.
- Ответы DNS кэшируются на минуту, одновременные запросы одного имени склеиваются в один
  и не отменяются, если один из ждущих бросил future. Кэш и выбор интерфейса общие для всех
  диалеров одной операции: `check_all` разрешает каждый хост один раз за пакет,
  `detect`/`new`/`inspect`/`gateway` — один раз на всех кандидатов.
- Несколько адресов пробуются параллельно со сдвигом 250 мс.
- Интерфейс перепроверяется не чаще раза в 2 с. `BypassOptions::interface` закрепляет его
  по имени (должен быть `up` и `running`). Loopback не привязывается.
- Туннели отсеиваются по отсутствию MAC и broadcast, TAP и виртуальные коммутаторы — по имени;
  из оставшихся берётся интерфейс с маршрутом по умолчанию из таблицы маршрутов ОС.
- Проверка на своей машине: `cargo run --example bypass` при включённом VPN.
- Для соединений, не связанных с прокси, тот же диалер отдаёт `bypass_forward`.

### Платформы

Вся разница между ОС — в `src/platform/<os>.rs`; что собрано, возвращает `proxykit::current_platform()`.

| ОС | Обход | Привязка сокета | Ранжирование интерфейсов | Особенности |
|---|---|---|---|---|
| macOS | да | `IP_BOUND_IF` / `IPV6_BOUND_IF` | `sysctl NET_RT_DUMP` | физические — `en*`, туннели — `utun*` |
| Linux | да | `SO_BINDTODEVICE` | `/proc/net/route` | нужен Linux 5.7+ или `CAP_NET_RAW`, иначе `EPERM` |
| Windows | да | `IP_UNICAST_IF` | `GetIpForwardTable` | host-only адаптеры VirtualBox/Hyper-V отсеиваются по маршруту |
| остальные | нет | — | — | `Dialer::new` → `ErrorKind::BypassUnsupported`, пока не задан `advanced.disable_bypass` |

Целевые платформы — настольные Windows, macOS и Linux; ios/android компилируются, но не
поддерживаются. На неподдерживаемой ОС библиотека не переходит молча на маршрут через VPN.

## Проверки, скорость, информация

```rust
use proxykit::{BatchOptions, CheckOptions, InspectOptions, SpeedTestOptions};

let r = d.check(CheckOptions::target("target.example:443")).await?;
let r = d.check(CheckOptions::url("https://host/health")).await?; // 2xx, без редиректов

let outcomes = proxykit::check_all(&specs, BatchOptions {
    check: CheckOptions::target("target.example:443"),
    concurrency: 16,
    ..Default::default()
}).await?; // Err — только неверный маршрут; порядок сохраняется, у каждого свой error

let speed = proxykit::speed_test(&spec, SpeedTestOptions::url("https://speed.example/10mb")).await?;
// speed.health.ok, speed.speed.megabits_per_second, speed.speed.complete

let info = proxykit::inspect(&spec, InspectOptions {
    target: "web.telegram.org:443".into(),
    ..Default::default()
}).await?;
// info.proxy.protocol, info.latency, info.geo.country, info.geo.ip, info.geo_error
```

Геолокация по умолчанию — `https://ipwho.is/` через сам прокси (единственный внешний
запрос библиотеки); свой сервис — `InspectOptions::geo` (`GeoLookup::new`), отключить — `skip_geo`.

```rust
use proxykit::{ErrorKind, Stage};

match d.connect(target).await {
    Err(e) if e.kind() == ErrorKind::Auth => { /* credentials rejected */ }
    Err(e) if e.is_timeout() => { /* deadline */ }
    Err(e) => eprintln!("stage={:?} status={:?}: {e}", e.stage(), e.status_code()),
    Ok(tunnel) => { /* ... */ }
}
```

`Display` ошибок не содержит credentials, URL и текста удалённой стороны;
исходная причина доступна через `source()` и `Debug`.

## Ротационные прокси

```rust
use std::time::Duration;
use proxykit::gateway::{self, Params, NOVA};

let spec = proxykit::parse("http://acct1-country-RU-session-ab12cd34ef-time-1440:secret@gw.example:6969")?;
let (base, params) = NOVA.split(&spec)?;          // base.username == "acct1"
let sticky = NOVA.apply(&base, &Params {
    country: "DE".into(), session: gateway::new_session(), ttl: Duration::from_secs(1800),
})?;

let d = NOVA.dialer("gw.example:6969:acct1:secret",
    Params { country: "RU".into(), ttl: Duration::from_secs(86400), ..Default::default() },
    proxykit::Options { target: "web.telegram.org:443".into(), ..Default::default() }).await?;
```

Свой провайдер — значение `gateway::Format { separator, country, session, ttl, ttl_unit, in_password }`.

## Браузерный relay

```rust
let relay = proxykit::relay::start(d, Default::default())?;
// Chromium: --proxy-server=<relay.url()>
relay.close().await;
```

Только `127.0.0.1`, случайный порт, без локальной авторизации, максимум 128 активных
операций, таймаут заголовков 5 с. Ответы отдаются по мере прихода (SSE, long polling),
half-close от браузера в CONNECT передаётся дальше. `close` закрывает слушатель, запросы и активные туннели.

## Примеры и тесты

```sh
cargo test                     # parse/layout, gateway, сетевые тесты на локальных фикстурах
cargo clippy --all-targets
PROXY_URL=... TARGET_ADDR=... cargo run --example tcp
PROXY_URL=... TARGET_URL=...  cargo run --example http
PROXY_URL=... TARGET_URL=...  cargo run --example speed
PROXY_URL=...                 cargo run --example browser
cargo run --example bypass -- [--iface en0] [proxy]
```

Тесты используют реальные локальные сокеты: SOCKS5 с авторизацией и без, HTTP CONNECT,
HTTPS-прокси с самоподписанным сертификатом, remote DNS, отказ цели, 407, таймауты,
байты после CONNECT, payload > 64 KiB, статусы и редиректы, speed test, batch, relay
(потоковая отдача, half-close), inspect, маршруты по умолчанию и `advanced`, кэш DNS.
Loopback-прокси не привязываются, поэтому обход по умолчанию не мешает тестам.
