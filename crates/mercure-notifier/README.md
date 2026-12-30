<a href="https://php2rust.io"><img src="https://raw.githubusercontent.com/php2rust/.github/main/php2rust.svg" alt="php2rust — PHP to Rust" width="360" height="88"></a>

[Website](https://php2rust.io) · [All projects](https://github.com/php2rust)

_php2rust is an independent project. It is not affiliated with, or endorsed by, the authors of the original PHP software._

# php2rs-rustfony-mercure-notifier

Port of [symfony/mercure-notifier](https://github.com/symfony/mercure-notifier)
(pin in `parity/packages.tsv`): the Mercure transport of
`php2rs-rustfony-notifier`. It is in this repository, not in
`symfony--symfony-rs`, because it needs the port of symfony/mercure.

```text
mercure://HUB_ID?topic=TOPIC
```

`HUB_ID` is the name of a hub in the `HubRegistry`. `TOPIC` is optional; its
default is `https://symfony.com/notifier`. For more than one topic, write
`topic[]=/foo/1&topic[]=https://bar`.

- `MercureTransport` publishes a `ChatMessage` as an ActivityStreams update.
- `MercureOptions` holds the topics, the settings of the update and the
  content.
- `MercureTransportFactory` creates the transport from a `mercure` DSN and a
  `HubRegistry`.

The constructors do not take an HTTP client. In PHP, they give it to the parent
class, and the bridge does not use it.

Tests: `cargo test -p php2rs-rustfony-mercure-notifier`.
