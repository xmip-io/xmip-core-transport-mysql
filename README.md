# xmip-core-transport-mysql

MySQL transport: one row of a query is one Stream, a send is one INSERT. A
technology of
[xmip-core-transport](https://github.com/IlleNilsson/xmip-core-transport). A
transport only: MySQL is never a Xmip Storage server.

MySQL and MariaDB speak one client/server protocol, and it is
[xmip-core-library-mariadb](https://github.com/IlleNilsson/xmip-core-library-mariadb)'s.
What is MySQL's own lands here and in its logins' modules, so that whatever
Oracle changes in MySQL lands nowhere else.

The transport is every SQL technology's, `transport::sql::SqlTransport`, over
this crate's `MySql` wire (2026-11-13): its name and scheme, its settings, the
dialect in the mode the session reads, the login, and the far end its
loopback serves (`accept_one`, `taken`).

## The login

A login is a plugin's, and a plugin is a mechanism, in its own module
(ADR-0068, amendment 2026-12-04); this crate computes none:

- `caching_sha2_password`, MySQL's default since 8.0 and, since 9.0 removed
  `mysql_native_password` (8.4 had it off unless the server was started with
  it), its only password plugin:
  [xmip-core-authenticate-caching-sha2-password](https://github.com/IlleNilsson/xmip-core-authenticate-caching-sha2-password),
  its fast and full authentication, the password in full under TLS or sealed
  to the server's RSA key in the clear;
- `mysql_native_password`, which a server may still switch an account to:
  [xmip-core-authenticate-mysql-native-password](https://github.com/IlleNilsson/xmip-core-authenticate-mysql-native-password).

A Location's secret goes out in the plugin the server names, through the
presenter the composition root hands in for it (`transport::sql::plugins`,
`Configured::OWN`, MySQL's own first); a Location presenting nothing logs in
with no secret, and a password presented in no plugin is refused in words.
The far end checks a login by what it is handed (`MySql::admitting`, an
`Admit`), and refuses every login where it is handed nothing; its tests hand
the capability's stand-in, and a login with a secret is its plugin's
module's to test. Until 2026-12-04 `caching_sha2_password` was this crate's
(`caching_sha2_password.rs`).

## Settings

As the MariaDB transport's: `database`, `user` (the password the secret
the Location names), `query`, `accept`, `column`, `encoding`, `timeout`,
`tls` and `tls_name`; it presents what MariaDB's does (`Configured::FRAMES`:
a password in a plugin, and a client certificate in the TLS `tls = true` asks
for). The SQL is `xmip-core-library-sql`'s MariaDB dialect,
which MySQL reads the same: backtick identifiers, backslash escapes, the
`X'…'` literal — `sql::MARIADB_NO_BACKSLASH_ESCAPES` where the server's
status flags carry `NO_BACKSLASH_ESCAPES` (`0x0200`), as the session reads it
(`mariadb::Client::dialect`). A binary column's receive query spells a BLOB out:
`SELECT id, CONCAT('0x', HEX(payload)) FROM inbox`.

The origin URI is `mysql://server/<database>?row=<name>`; a send target is
`mysql://host:3306/<database>/<table>/<column>`,
`host:3306/<database>/<table>/<column>` or `<table>/<column>`. A row is
consumed by the `accept` statement after its cycle, as for every SQL
transport (`transport::sql::accept`).

## The declaration

What a Location of this technology is configured with is two `const`s in its `declaration` module, `src/declaration.rs`, beside the code, which its wire hands `transport::sql`'s `Configured` (ADR-0064, amendment 2026-11-26): `declaration::SETTINGS`, the settings above, each but `tls` what every SQL Location declares (`transport::sql`), and `SCHEMES`, `mysql`. Built with its `declaration` feature alone (`--no-default-features --features declaration`), the crate is those and nothing more: its code and every crate the code is built on — the protocol, the dialect, and TLS, the capability's with it — are behind the default feature. So the library the surfaces load carries it without the code, through the gathering crate xmip-core-declaration (open problem 48), and the language server and the desktop suggest and check a MySQL Location's settings though no node in their process loaded the technology. `test/Declaration.Test.ps1` in the estate holds that the declaration builds nothing the transport capability does not.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`IlleNilsson/.github@v1`.
