#![forbid(unsafe_code)]

//! Streams that arrive as rows of a MySQL server. One row is one Stream:
//! the last column of a configured query is what Xmip carries, the first
//! column is where it came from. A transport only: MySQL is never a Xmip
//! Storage server, and nothing that starts a node names it.
//!
//! MySQL and `MariaDB` speak one protocol, and it is
//! `xmip-core-library-mariadb`'s: the packets, the greeting, the result set,
//! the client and the far end. What is MySQL's own lands here and in its
//! logins' modules, so that whatever Oracle changes in MySQL lands nowhere
//! else (the owner, 2026-10-14: *One never knows what Oracle does or do
//! not*). A login is a plugin's, and each plugin a mechanism in its own
//! module (ADR-0068, amendment 2026-12-04): `caching_sha2_password`, MySQL's
//! default since 8.0 and its only password plugin since 9.0, and
//! `mysql_native_password`, which a server may still switch an account to
//! (8.0, or 8.4 started with it). This crate logs in by the plugin the
//! server names among those the Location's identity is presented in
//! (`transport::sql::plugins`), MySQL's own first, and its far end checks a
//! login by what it is handed ([`MySql::admitting`]); it computes none.
//!
//! **The transport is every SQL technology's**, `transport::sql`'s
//! `SqlTransport` over this crate's [`MySql`] wire (2026-11-13): a Receive
//! Location runs its query and hands each row up; the `accept` statement
//! consumes a row after its cycle; a Send Location inserts the Stream as
//! one column of one row; what the column holds is the Location's to
//! declare (ADR-0038). The SQL is the `MariaDB` dialect of
//! `xmip-core-library-sql`, which MySQL reads the same: backtick
//! identifiers, backslash escapes, the `X'…'` literal, in the mode the
//! session reads.
//!
//! The origin URI carries what the row knew: `mysql://server/orders?row=41`.
//! A send target is `mysql://host:3306/<database>/<table>/<column>`,
//! `host:3306/<database>/<table>/<column>`, or `<table>/<column>` on the
//! configured server and database.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "declaration")]
pub mod declaration;

#[cfg(feature = "default")]
use std::net::TcpListener;
#[cfg(feature = "default")]
use std::sync::Arc;
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
use mariadb::{Client, Expecting, Insert, Session};
#[cfg(feature = "default")]
use sql::Dialect;
#[cfg(feature = "default")]
use tls::ClientSettings;
#[cfg(feature = "default")]
use transport::admit::Admit;
#[cfg(feature = "default")]
use transport::error::{Result, protocol_error};
#[cfg(feature = "default")]
use transport::sql::plugins::{self, CACHING_SHA2_PASSWORD, NATIVE_PASSWORD};
#[cfg(feature = "default")]
use transport::sql::{Probe, Rows, SqlTransport, Wire};
#[cfg(feature = "default")]
use transport::{Login, Presenting, Taken, pool::alive, socket};
#[cfg(feature = "default")]
use xcore::settings::{Read, Settings};

/// A Location over a MySQL server.
#[cfg(feature = "default")]
pub type MySqlTransport = SqlTransport<MySql>;

/// MySQL's wire: `xmip-core-library-mariadb`'s client, logging in by the
/// plugins its identity is presented in, TLS before the login where asked
/// for; and what its far end checks a login by, handed in.
#[cfg(feature = "default")]
#[derive(Clone, Default)]
pub struct MySql {
    /// TLS before the login, where asked for.
    guard: Option<ClientSettings>,
    /// What its far end checks a login by; every login refused where
    /// nothing is handed in.
    admit: Option<Arc<dyn Admit>>,
}

#[cfg(feature = "default")]
impl std::fmt::Debug for MySql {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MySql")
            .field("guard", &self.guard)
            .field(
                "admit",
                &self.admit.as_ref().map(|admit| admit.mechanisms()),
            )
            .finish()
    }
}

#[cfg(feature = "default")]
impl MySql {
    /// Logging in under TLS, as `guard` says.
    #[must_use]
    pub const fn guarded(guard: ClientSettings) -> Self {
        Self {
            guard: Some(guard),
            admit: None,
        }
    }

    /// Its far end checking a login by `admit`: the mechanisms' inward
    /// sides, handed in where they are linked.
    #[must_use]
    pub fn admitting(mut self, admit: Arc<dyn Admit>) -> Self {
        self.admit = Some(admit);
        self
    }

    /// The TLS a login is guarded by, where one is.
    #[must_use]
    pub const fn guard(&self) -> Option<&ClientSettings> {
        self.guard.as_ref()
    }

    /// What its far end checks a login by, where something is handed in.
    #[must_use]
    pub const fn admit(&self) -> Option<&Arc<dyn Admit>> {
        self.admit.as_ref()
    }
}

#[cfg(feature = "default")]
impl Wire for MySql {
    type Client = Client;

    const NAME: &'static str = "mysql";
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    /// A user with no password, which the far end demands and the near end
    /// gives: a login with a secret is its plugin's module's to test.
    const PROBE: Probe = Probe {
        database: "probe",
        user: "xmip",
        password: "",
        target: "probe/payload",
    };
    /// A password, in the login plugin the server names, and a client
    /// certificate, presented in the TLS a login is guarded by where
    /// `tls = true` and the server asks for one ([`Wire::presenting`]).
    const FRAMES: &'static [transport::Frame] =
        &[transport::Frame::Plugin, transport::Frame::Certificate];
    /// The Location's own secret in either plugin, MySQL's own first.
    const OWN: &'static [transport::Form] = &[CACHING_SHA2_PASSWORD, NATIVE_PASSWORD];

    fn dialect() -> &'static Dialect {
        &sql::MARIADB
    }

    /// The session's mode: a backslash escaped, or itself where the
    /// server's status flags carry `NO_BACKSLASH_ESCAPES`.
    fn session_dialect(client: &Client) -> Option<&'static Dialect> {
        Some(client.dialect())
    }

    fn configured(self, settings: &Read) -> Result<Self> {
        Ok(Self {
            guard: transport::sql::client_tls(settings),
            ..self
        })
    }

    /// Its TLS presenting the certificate `certificate_pem` holds; in the
    /// clear, itself.
    fn presenting(&self, certificate_pem: &[u8]) -> Result<Self> {
        let guard = self.guard.as_ref();
        Ok(Self {
            guard: guard
                .map(|guard| guard.presenting(certificate_pem))
                .transpose()?,
            admit: self.admit.clone(),
        })
    }

    /// Protected where `tls = true`, clear otherwise.
    fn channel(&self) -> transport::Channel {
        transport::Channel::protected_if(self.guard.is_some())
    }

    /// Logged in by the plugin the server names among those its identity
    /// is presented in (`transport::sql::plugins`).
    fn connect(
        &self,
        server: &str,
        database: &str,
        login: &Login,
        presenting: Option<&Presenting>,
        timeout: Option<Duration>,
    ) -> Result<Client> {
        let guard = self.guard.as_ref();
        plugins::connect(
            server,
            database,
            login,
            presenting,
            guard,
            timeout,
            Self::NAME,
        )
    }

    /// While the server has not closed the connection — its `wait_timeout`
    /// closes an idle one. Each `COM_QUERY` is read to its end, so nothing
    /// of one is left for the next.
    fn usable(client: &mut Client) -> bool {
        alive(client.socket())
    }

    fn query(client: &mut Client, sql: &str) -> Result<Rows<String>> {
        Ok(client.query(sql)?.rows)
    }

    fn execute(client: &mut Client, sql: &str) -> Result<()> {
        client.execute(sql)?;
        Ok(())
    }

    /// The client keeps its connection for the next insert.
    fn take_one(transport: &MySqlTransport, listener: &TcpListener) -> Result<Taken> {
        let mut session = accept_one(transport, listener)?;
        let insert = session
            .next_insert()?
            .ok_or_else(|| protocol_error("the client closed without inserting"))?;
        Ok(taken(transport, &session, insert))
    }
}

/// Accept one client on a listener `transport` bound, its login checked by
/// what its wire's far end is handed ([`MySql::admitting`]).
///
/// # Errors
/// Where nothing is handed in to check a login by, the connection could
/// not be accepted or the login failed.
#[cfg(feature = "default")]
pub fn accept_one(transport: &MySqlTransport, listener: &TcpListener) -> Result<Session> {
    let verification = plugins::admitted(transport.wire().admit())?;
    let (stream, _) = socket::accept_tcp(listener, transport.timeout())?;
    Ok(Session::accept(stream, &Expecting::new(&verification))?)
}

/// The Stream `insert` carries, as `transport`'s column holds it, its
/// origin where `session` received it.
#[cfg(feature = "default")]
#[must_use]
pub fn taken(transport: &MySqlTransport, session: &Session, insert: Insert) -> Taken {
    MySqlTransport::inserted(
        session.peer(),
        session.database(),
        &insert.table,
        &insert.column,
        transport.column().stored(insert.literal),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use transport::error::TransportError;
    use transport::payload::edge_payloads;
    use transport::secured::Kept;
    use transport::sql::DEFAULT_QUERY;
    use transport::sql::plugins::StandInAdmit;
    use transport::{Configured, Frame, Loopback, Transport};
    use xcore::SecretKind;
    use xcore::settings::Applies;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// A far end on a fresh port admitting `xmip` by `secret`, empty for
    /// an account without one, through the stand-in far end.
    fn far(secret: &str) -> MySqlTransport {
        MySqlTransport::new("127.0.0.1:0", "orders", "xmip")
            .with_wire(MySql::default().admitting(StandInAdmit::of("xmip", secret)))
            .timing_out_after(secs(5))
    }

    /// A near end on `address` logging in as `xmip` by `secret`, its own
    /// secret presented by the stand-in's plugin.
    fn near(address: &str, secret: &str) -> MySqlTransport {
        let kept = Arc::new(Kept::default());
        kept.set("own.mysql", SecretKind::Password, secret);
        MySqlTransport::new(address, "orders", "xmip")
            .timing_out_after(secs(5))
            .presenting(kept.presenting_in("own.mysql", Frame::Plugin))
            .expect("presented")
    }

    /// The loopback pair, its far end admitting the probe's user, who has
    /// no password.
    fn loopback() -> MySqlTransport {
        let admit = StandInAdmit::of(MySql::PROBE.user, MySql::PROBE.password);
        MySqlTransport::loopback().with_wire(MySql::default().admitting(admit))
    }

    #[test]
    fn mysql_declares_its_settings_and_reads_through_them() {
        use xcore::settings::Given;
        assert_eq!(MySqlTransport::SETTINGS.problems(), Vec::<String>::new());
        let text = |name: &str, value: &str| (name.to_string(), Given::Text(value.to_string()));
        let given = [
            text("database", "orders"),
            text("user", "xmip"),
            ("tls".to_string(), Given::Boolean(true)),
        ];
        let built = MySqlTransport::open("db:3306", Applies::Receive, &given).expect("built");
        assert_eq!((built.server(), built.database()), ("db:3306", "orders"));
        assert_eq!(built.query(), DEFAULT_QUERY);
        assert!(
            built.wire().guard().expect("guarded").name().is_none(),
            "the host's name"
        );
        assert_eq!(built.name(), "mysql");
        assert_eq!(
            MySqlTransport::OWN,
            [CACHING_SHA2_PASSWORD, NATIVE_PASSWORD],
            "MySQL's own plugin first"
        );
    }

    #[test]
    fn a_login_is_its_plugins_and_a_wrong_secret_is_refused_on_both_ends() {
        let far_end = far("secret");
        let (listener, address) = far_end.bind().expect("binding");
        let sender = std::thread::spawn(move || {
            near(&address, "secret").send("inbox/payload", b"first")?;
            Ok::<_, TransportError>(near(&address, "wrong").send("inbox/payload", b"x"))
        });
        let mut session = accept_one(&far_end, &listener).expect("admitted");
        assert_eq!(session.user(), "xmip");
        let insert = session.next_insert().expect("insert").expect("one");
        assert_eq!(taken(&far_end, &session, insert).bytes, b"first");
        let error = accept_one(&far_end, &listener).err().expect("refused");
        assert!(error.message.contains("Access denied for user 'xmip'"));
        assert!(error.message.contains("the stand-in refuses"), "{error}");
        let refused = sender.join().expect("thread").expect("sending");
        let refused = refused.expect_err("refused");
        assert!(!refused.retryable);
        assert!(
            refused.message.contains("1045 (28000)"),
            "{}",
            refused.message
        );
    }

    /// A password is said by its plugin's presenter alone: one given with
    /// none to say it is refused before anything is sent, and a far end
    /// handed nothing to check a login by refuses every login.
    #[test]
    fn a_password_no_plugin_says_and_a_far_end_checking_nothing_are_refused() {
        let unsaid = MySqlTransport::new("127.0.0.1:9", "orders", "xmip")
            .with_password("secret")
            .connect()
            .err()
            .expect("refused");
        assert!(!unsaid.retryable);
        assert!(unsaid.message.contains("presented in none"), "{unsaid}");
        assert!(!unsaid.message.contains("secret"), "{unsaid}");
        let unchecking = MySqlTransport::new("127.0.0.1:0", "orders", "xmip");
        let (listener, _) = unchecking.bind().expect("binding");
        let refused = accept_one(&unchecking, &listener).err().expect("refused");
        assert!(refused.message.contains("handed nothing"), "{refused}");
    }

    #[test]
    fn a_receive_runs_the_query_and_accept_consumes_the_accepted_row() {
        let far_end = far("secret");
        let (listener, address) = far_end.bind().expect("binding");
        let receiver = std::thread::spawn(move || {
            let near = near(&address, "secret").with_accept("DELETE FROM inbox WHERE id = ?");
            let mut arrived = near.receive()?;
            assert_eq!(arrived.len(), 2);
            assert!(arrived[0].origin_uri.starts_with("mysql://"));
            arrived.remove(0).taken()?;
            arrived.remove(0).failed()?;
            Ok::<_, TransportError>(())
        });
        let rows: [&[Option<&str>]; 2] = [&[Some("41"), Some("X'61'")], &[Some("42"), None]];
        let session = accept_one(&far_end, &listener)
            .expect("accepting")
            .with_table(&["id", "payload"], &rows);
        let events = session.serve().expect("served");
        receiver.join().expect("thread").expect("receiving");
        assert_eq!(
            events,
            [
                mariadb::Event::Selected(DEFAULT_QUERY.into()),
                mariadb::Event::Executed("DELETE FROM inbox WHERE id = '41'".into()),
            ]
        );
    }

    #[test]
    fn the_loopback_returns_the_edge_payloads_whole() {
        let pair = loopback();
        for (name, payload) in edge_payloads() {
            assert!(pair.refuses(&payload).is_none(), "{name}");
            let arrived = pair.round(&payload).expect(name);
            assert_eq!(arrived.bytes, payload, "{name}");
            assert!(arrived.origin_uri.starts_with("mysql://127.0.0.1:"));
        }
    }

    /// The System Tests run one pair's rounds from their workers at once: each
    /// round its own far end, every near end the pair's pool and the far
    /// ends the one check handed in.
    #[test]
    fn rounds_of_one_pair_at_once_each_return_their_payload() {
        const ROUNDS: usize = 16;
        let pair = loopback();
        std::thread::scope(|scope| {
            let rounds: Vec<_> = (0..ROUNDS)
                .map(|n| {
                    let pair = &pair;
                    scope.spawn(move || pair.round(format!("round {n}").as_bytes()))
                })
                .collect();
            for (n, round) in rounds.into_iter().enumerate() {
                let arrived = round.join().expect("thread").expect("round");
                assert_eq!(arrived.bytes, format!("round {n}").as_bytes());
            }
        });
    }

    /// A client certificate is presented in the TLS a login is guarded by,
    /// read as each login starts, and a secret holding none is refused
    /// without its value said; in the clear there is no handshake to
    /// present it in (ADR-0019, clause 3, amendment 2026-12-03).
    #[test]
    fn a_certificate_rides_the_tls_alone_and_one_that_reads_not_is_never_said() {
        assert!(MySqlTransport::FRAMES.contains(&transport::Frame::Certificate));
        assert!(
            MySql::guarded(ClientSettings::native())
                .channel()
                .is_protected()
        );
        assert!(!MySql::default().channel().is_protected());
        let drawn = transport::secured::Kept::drawn();
        let clear = MySql::default().presenting(drawn.as_bytes());
        assert!(clear.expect("nothing to present it in").guard().is_none());
        let guarded = MySql::guarded(ClientSettings::native());
        let refused = guarded
            .presenting(drawn.as_bytes())
            .expect_err("no certificate");
        assert!(!refused.message.contains(&drawn), "{refused}");
    }
}
