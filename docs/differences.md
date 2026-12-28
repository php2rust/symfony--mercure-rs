# Differences from PHP

Approved by the owner on 2026-12-28. Each row has an open issue. A new
difference needs a row, an issue and the owner's approval.

| PHP | This port | Issue |
| --- | --- | --- |
| OpenSSL gives the reason when a key does not load | The text comes from the Rust library | [5](https://github.com/php2rust/symfony--mercure-rs/issues/5) |
| ECDSA signatures use a random number | They use a number from the message (RFC 6979). Both types are verified in the same way | [6](https://github.com/php2rust/symfony--mercure-rs/issues/6) |
