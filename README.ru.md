<div align="center">

# IP Lattice

Переносимые кодеки IPv4 и IPv6 без копирования

[![crates.io](https://img.shields.io/crates/v/ip-lattice.svg)](https://crates.io/crates/ip-lattice)
[![docs.rs](https://docs.rs/ip-lattice/badge.svg)](https://docs.rs/ip-lattice)
[![Downloads](https://img.shields.io/crates/d/ip-lattice.svg)](https://crates.io/crates/ip-lattice)
[![CI](https://github.com/F000NKKK/ip-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/F000NKKK/ip-lattice/actions/workflows/ci.yml)
[![Rust 1.100+](https://img.shields.io/badge/Rust-1.100%2B-orange.svg)](Cargo.toml)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)

[English](README.md) · **Русский**

</div>

## Обзор

В IP Lattice находятся канонические IP-адреса и представления IP-пакетов.
Библиотека принимает байты IP-пакета без Ethernet-заголовка или туннельной
обёртки и не подключает сокеты, нативные провайдеры или асинхронный рантайм.

| Крейт | Назначение |
| --- | --- |
| [`ip-lattice`](crates/ip-lattice/) | Выбор семейства IP и работа с произвольным владельцем буфера |
| [`ip-lattice-model`](crates/ip-lattice-model/) | Адреса, префиксы, пары адреса и префикса и примитивы контрольной суммы |
| [`ip-lattice-ipv4`](crates/ip-lattice-ipv4/) | Разбор IPv4 без копирования и сведения о фрагментации |
| [`ip-lattice-ipv6`](crates/ip-lattice-ipv6/) | Разбор IPv6 без копирования и обход поддерживаемых расширений |

ICMPv4 и ICMPv6 разбираются без копирования; Echo кодируется в буфер вызывающего кода.

`path_mtu::PathMtu` хранит оценку для одного пути и снижает её после проверки
контрольной суммы ICMP и сверки с недавно отправленным TCP/UDP-пакетом.
Пока поддерживаются базовые заголовки. Библиотека не отправляет пробы,
не читает сокеты и не меняет состояние сетевых интерфейсов ОС.
`TrackedPathMtu<N>` хранит ограниченную историю заголовков, поэтому буфер
отправки можно сразу использовать повторно.

В ветке разработки добавлена ограниченная сборка фрагментов IPv4/IPv6
в память вызывающего кода. Полезная нагрузка копируется один раз в конечную
позицию, восстановленный заголовок и данные возвращаются отдельными срезами.
IPv6-джамбограммы и сетевые политики остаются вне области проекта.

Доступны три взаимозаменяемых алгоритма: `Assembly<N>` хранит диапазоны
фрагментов, `CompactAssembly<N>` объединяет смежные диапазоны, а
`BitmapAssembly` использует битовую карту в памяти вызывающего кода.
Сборки с таймерами и ограниченные таблицы сохраняют идентификаторы
датаграмм и контролируют фиксированные сроки их жизни.
Разбор проверяет структуру пакета, но не проверяет контрольную сумму
автоматически. Обход расширений IPv6 не интерпретирует протокол верхнего уровня.

В userspace можно обновлять и отзывать IPv6-маршруты по разрешённым Router
Advertisement и запоминать Ethernet-адрес соседа по ожидаемому ответу.
Вызывающий код отвечает за доверие к входящему интерфейсу, рассылку запросов
и хранение отдельных записей для каждого интерфейса. Это не таблица маршрутов
ОС и не полный автомат проверки достижимости соседей.

## Быстрый старт

Нужен Rust 1.100 или новее (редакция 2024). Для работы с веткой разработки:

```sh
cargo add ip-lattice --git https://github.com/F000NKKK/ip-lattice.git
```

Для релиза 0.1.0 используйте `cargo add ip-lattice@0.1.0`.

Сохраните пример в `src/main.rs` и выполните `cargo run`:

```rust
use ip_lattice::{IpPacket, IpPacketRef, model::{IpAddress, Ipv4Address}};

fn main() {
    let bytes = [
        0x45, 0, 0, 24, 0, 0, 0, 0, 64, 253, 0x8d, 0xb2,
        192, 0, 2, 1, 198, 51, 100, 2, 1, 2, 3, 4,
    ];
    let packet = IpPacketRef::parse(&bytes).unwrap();
    assert_eq!(packet.source(), IpAddress::V4(Ipv4Address::new(192, 0, 2, 1)));
    assert_eq!(packet.payload(), &[1, 2, 3, 4]);

    let owned = IpPacket::from_owner(bytes).unwrap();
    assert_eq!(owned.view().unwrap().payload(), &[1, 2, 3, 4]);
    assert_eq!(owned.into_owner(), bytes);
}
```

В примере используются IPv4-адреса, зарезервированные для документации.
Он ничего не отправляет в сеть. `IpPacketRef` заимствует байты, а `IpPacket`
принимает владельца буфера и возвращает его без копирования. Код не обращается
к API Linux, macOS или Windows. Пустые Cargo-фичи `linux`, `macos` и `windows`
нужны для композиции SDK.

## Владение буфером и проверка пакетов

Интеграционные тесты Link/IP используют собственные и заимствованные
аренды пула Mem Materia 0.5.0, Link Lattice 0.3.0, VLAN/QinQ, IPv4/IPv6
и ICMP. Проверяются адрес памяти, сохранность заполнения за пределами
пакета, отклонение неверных контрольных сумм и число аллокаций.
Гарантии относятся к проверяемым сценариям, а не произвольному коду приложения.

Для проверки контрольной суммы ICMP используйте `icmp_verified()` в IPv4
и `icmp_verified(source, destination)` в IPv6. Для IPv6 необходимы
эффективные адреса псевдозаголовка. Структурный разбор сам по себе
не проверяет контрольную сумму.

Запуск интеграционных тестов и измерений производительности:

```sh
cargo test --release --locked --manifest-path integration/link-ip/Cargo.toml
cargo test --release --locked --manifest-path integration/link-materia/Cargo.toml
cargo bench --manifest-path integration/link-materia/Cargo.toml --bench reassembly
cargo run --release --locked --manifest-path benchmarks/reassembly-comparison/Cargo.toml
cargo bench -p ip-lattice --bench packet_throughput
cargo bench --manifest-path integration/link-ip/Cargo.toml --bench pipeline
```

Измеряется обработка в памяти, а не скорость физического сетевого интерфейса.
Сравнивайте алгоритмы на одном раннере при одинаковой конфигурации.

## Разработка

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
python3 scripts/check_architecture.py
```

[Архитектура](ARCHITECTURE.ru.md) · [Список изменений](CHANGELOG.md) · [Вклад в проект](CONTRIBUTING.md)
