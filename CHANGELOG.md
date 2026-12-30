# Changes

## Unreleased

- BREAKING: `ColumnFlag` values now match the protocol. Identity columns were
  reported as `UpdateableUnknown`, computed columns as `Identity`, and ordinary
  table columns as `Updateable`; SQL Server reports ordinary columns as
  `UpdateableUnknown`. Code that tests for `ColumnFlag::Updateable` to find
  writable columns must use the new `Column::is_updateable` instead.
- A result set whose column flags include read/write (`0x0004`), a fixed-length
  CLR type (`0x0100`) or a reserved bit is no longer rejected.
- BREAKING: `money` and `smallmoney` values, including those inside
  `sql_variant`, decode to `ColumnData::Numeric` with scale 4 instead of
  `ColumnData::F64`, which lost the last digits of large values. Formatting
  these values as `Numeric` keeps all four decimal places, so `12` and `12.5`
  now print as `12.0000` and `12.5000`. `f64` still reads both money types,
  and now also reads `numeric` and `decimal`, with rounding.
- Bulk insert into a table with a nullable `money` or `smallmoney` column no
  longer panics.
- `char`, `varchar` and `text` values with a CP437 or CP850 collation, such as
  `SQL_Latin1_General_CP850_CI_AS`, can be read and written. Reading one used to
  fail and leave the connection unusable. `Collation::encoding` still fails for
  these collations, because `encoding_rs` does not have the code pages.
- A corrupt length from the server no longer panics or reserves gigabytes of
  memory, which could end the process. This covers MAX, `text`, `ntext`,
  `image`, `sql_variant`, `datetime2` and `datetimeoffset` values, and the
  ORDER, FEDAUTHINFO, FEATUREEXTACK and SESSIONSTATE tokens. Memory is now taken
  as the data arrives, and a length that cannot be valid is an error.
- Server: a malformed LOGIN7 message is an error. Before logging in, a client
  could make the server panic, or reserve up to 4 GB of memory. Reserved login
  flags are now ignored.
- Server: a request of several packets no longer hangs the connection when some
  of them arrive together.
- Bulk insert into a `char` or `varchar` column whose code page is not the
  database's default no longer stores the wrong characters.
- Server: data sent ahead of the TLS handshake is an error. It used to be handled
  as if it had arrived encrypted, so anyone on the network could add a login.
- BREAKING: values passed to `sp_executesql`, `sp_prepexec` and `sp_execute`
  (`Client::execute_declared_until_error`, `Client::prep_exec`,
  `Client::prep_exec_until_error` and every `PreparedStatement` execution)
  bind to the declarations by position instead of as `@P1`, `@P2`, ... by
  name. Pass values in declaration order: with `"@P2 int, @P1 int"` the first
  value now goes to `@P2`. Declarations may use any names. Cursor calls
  (`Client::open_cursor`, `Client::cursor_prep_exec`,
  `PreparedCursor::execute`) still bind by name, so their declarations must be
  `@P1` onward.
- BREAKING: `Error` has a new variant, `Error::CleanupFailed { error, cleanup }`,
  and `RpcProcId` a new variant, `CursorExecute`, so exhaustive matches on
  either no longer compile. `CleanupFailed` holds a request's error with the
  error that followed it, and `Error::code` reports the first one's code.
  Existing calls can return it where they returned `Error::Server` before:
  when a cancellation, transport or protocol failure cuts a response short
  after a server error, or a fatal server error follows a non-fatal one.
- Text that does not decode no longer fails the request. Unpaired UTF-16
  surrogates in nvarchar, nchar, ntext and sql_variant values, and in the
  strings of tokens such as ERROR and INFO, become U+FFFD. Bytes that a char,
  varchar, text or sql_variant value's code page cannot map become U+FFFD,
  with a warning logged, instead of returning `Error::Encoding`.
- A token that fails to decode is reported as `Error::Protocol` (transport
  errors are unchanged). After such a failure, a response stopped part-way
  through a token, or a fatal server error, the connection is unusable and
  every later request on it fails with a protocol error. The unread rest of an
  earlier response counts too: when it does not decode or holds a fatal server
  error, the next request, `commit_transaction` and `rollback_transaction`
  included, fails instead of running.
- A cancellation whose drain reads a fatal server error returns that error
  instead of `Error::Canceled`.
- `PreparedCursor::unprepare` and `close_and_unprepare` release the prepared
  handle even when closing the cursor fails, as long as the connection is
  still usable.
- New: `Error::leaves_connection_usable` tells whether a connection can carry
  another request after an error.
- New: `Client::execute_declared_until_error`, `Client::prep_exec_until_error`
  and `PreparedStatement::execute_until_error` return the row counts reported
  before the first error, with that error.
- New: `PreparedStatement::execute_and_unprepare` executes the statement a
  last time, then releases it. The release goes in its own request after the
  execution's response is read, since an attention aborts the whole request it
  interrupts, so it costs one more round trip than the execution alone.
- New: `Client::commit_transaction` and `Client::rollback_transaction` end the
  transaction with a TDS transaction manager request and report what happened
  as a `TransactionEnd`. They send nothing when the server has reported no
  open transaction. `Client::transaction_open` tells whether one is open.
- New: `PreparedCursor::execute` opens another cursor from a prepared cursor
  statement with `sp_cursorexecute` and returns a `CursorExecuteOutcome`;
  `PreparedCursor::replace_cursor` restores a previous cursor.
- New: `Client::spid`, `Client::server_version` and `Client::database` report
  the server session ID, the server version (`major.minor.build`) and the
  current database as last reported by the server.
- Tracing events have names for filtering: `tiberius.error`, `tiberius.info`,
  `tiberius.tls_off`, `tiberius.attention_flush` and `tiberius.handle_leaked`.
  Server error events carry `number`, `class`, `state`, `line`, `procedure`
  and `message` fields, replacing `code` and `message`; info events carry
  `number`, `class`, `state` and `message`.
- perf: fewer copies when reading responses.
- With the `rustls` feature, connecting no longer fails with "tls handshake
  eof". The client sent each TLS record of a handshake step as a PRELOGIN
  message of its own, which SQL Server rejects; each step now goes out as one
  message again.
- Add native TLS-first TDS 8.0 via `Config::strict_encryption`, with no fallback and no certificate-validation bypass.
- Add certificate hostname overrides and exact leaf-certificate file pinning; validate conflicting/unsupported security settings once at connection entry, before protocol I/O.
- **Breaking (native TLS):** CA and pin files must contain exactly one PEM or DER certificate; bundles and text around the certificate are rejected. Unreadable CA files now return `Error::Tls` instead of `Error::Io`. Adding a custom CA preserves OS roots.
- Reject required-encryption downgrades and malformed TLS handshake packets with an error instead of panicking.
- Server: an `EncryptionLevel::Off` policy now answers `ENCRYPT_ON` to clients that request `On`/`Required`, as MS-TDS specifies, instead of `ENCRYPT_OFF`, which those clients reject.
- **Breaking (Optional encryption):** `EncryptionLevel::Off` returns `Error::Tls` before sending `LOGIN7` when the server replies `ENCRYPT_NOT_SUP`. This deliberately deviates from MS-TDS, SqlClient, Microsoft's JDBC driver, and go-mssqldb, which allow a plaintext login in this case, and follows ODBC Driver 18's documented guarantee that login credentials are always encrypted. Set `EncryptionLevel::NotSupported` to allow a plaintext login.
- **Breaking (plaintext encryption):** `EncryptionLevel::NotSupported` returns `Error::Tls` before sending `LOGIN7` when the server's PRELOGIN response asks for encryption, instead of switching to TLS. Use `Off`, `On` or `Required` to connect to a server that requires encryption. Builds without a TLS backend reject every level except `NotSupported` before protocol I/O, instead of silently falling back to a plaintext session.
- **Breaking:** `PreloginMessage::negotiated_encryption` returns `Result<EncryptionLevel>` and reports an unacceptable server response as `Error::Tls` instead of panicking.
- Expose actual post-login TLS state through `Client::is_encrypted`.
- Allow `trust_cert()` without a TLS backend when encryption is explicitly `NotSupported`; the bypass is inert, and conflicting security settings remain errors.

## Version 0.12.3
- feat: improve column type accuracy (#347)
- fix: encoding of zero-length values for large varlen columns (#315)
- update tokio_rustls (#306)
- Allow iterating over the cells in a row. (#303)
- Send ReadOnlyIntent when ApplicationIntent=ReadOnly specified (#297)
- Replace encoding with encoding_rs (#285)
- Disable chrono's oldtime feature (#284)

## Version 0.12.2

- Update connection-string crate to 0.2 (#286)

## Version 0.12.1

- fix: bigdecimal conversion overflow (#271)
- Reduce futures crate dependency footprint (#270)

## Version 0.12.0

- BREAKING: Correctly convert DateTimeOffset to/from database (#269)
  Please read the [issue](https://github.com/prisma/tiberius/issues/260)
  carefully before upgrading.

## Version 0.11.8

- feat: improve column type info (#347)

## Version 0.11.7

- chore: Update connection string to 0.2 (#286)

## Version 0.11.6

- fix: bigdecimal conversion overflow (#271)

## Version 0.11.5

- Close connection explicitly (#268)

## Version 0.11.4

- Fix buffer overrun on finalize (#266)
- Correctly parse (local) server name (#259)

## Version 0.11.3

- Cleanup TokenRow public API (#255)
- Fix null values in NBC rows (#253)

## Version 0.11.2

- Fix error ordering (#248)

## Version 0.11.1

- Don't load native roots for trust-all config (#243)
- Propagate errors correctly (#247)

## Version 0.11.0

- BREAKING: bigdecimal crate upgraded to 0.3 major and has to be of
  the same major in other crates using Tiberius.
- Handle negative scale from a BigDecimal (#240)

## Version 0.10.0

- BREAKING: uuid crate upgraded to 1.0 major and has to be of the same
  major in other crates using Tiberius.

## Version 0.9.5

- Add fractional seconds precision for datetime2 (#235)

## Version 0.9.4

- Fix SQL Browser response parsing error (#229)
- Bulk uploads (#227)

## Version 0.9.3

- Enable SSL if using vendored-openssl feature (#225)

## Version 0.9.2

- Allow statically linking against OpenSSL (#222)

## Version 0.9.1

- Support AAD token authentication (#215)

## Version 0.9.0

- (BREAKING) support rustls, switch between native-tls and rustls.
  the feature flag vendored-openssl is gone. instead if needing vendored TLS,
  use feature flag rustls

## Version 0.8.0

- (BREAKING) fix: correctly decode null integers (#209)

## Version 0.7.3

- Fixing an accidentally renamed time module, that would've been a breaking change.

## Version 0.7.2

- Dynamic query interface (#196)
- Support for `time` 0.3.x (#201)
- Additional option to add custom-ca to root certificates (#203, thx @lostiniceland)

## Version 0.7.1

- Support all pre-login tokens

## Version 0.7.0

- Remove async-std from deps if using tokio
- show TokioAsyncWriteCompatExt in Client docs (#183)
- Upgrade to Rust edition 2021 (#180)

## Version 0.6.5

- Constrain UUID features and optionalize winauth dependency (smaller binaries)

## Version 0.6.4

- Use bundled bigint from bigdecimal

## Version 0.6.3

- Bignum/bigint compilation problems fixed.

## Version 0.6.2

- Improvement on waker calls. We used to wake the runtime too often, this should improve performance.

## Version 0.6.1

- SQL Browser for the smol runtime.

## Version 0.6.0

- Refactor stream handling to something more rusty (#166). This is a breaking
  change, if relying on the asynchronous stream handling of QueryResult. Please
  refer to the updated documentation.

## Version 0.5.16

- Allow setting application name per connection (#161)

## Version 0.5.15

- Split column decoding into modules (speeding up TEXT/NTEXT/IMAGE decoding a lot) (#153)

## Version 0.5.14

- Handle collations for CHAR and TEXT values (#153)

## Version 0.5.13

- Add Config parsing for "Integrated Security" (two words)
- Unified bitflag setup
- Correct default ports
- Update to enumflags2 0.7

## Version 0.5.12

- Warnings should not affect metadata fetching (#139)

## Version 0.5.11

- Fixing of all clippy warnings. This might have some performance benefits and
might also fix some weird bugs in environments where we can't guarantee the
evaluation order. (#136)
- Add info of LCID and sort id to colation errors (#138)

## Version 0.5.10

- Remove a rogue `dbg!`

## Version 0.5.9

- Set the `app_name` in LOGIN7 to `tiberius`. This allows connecting to servers
  that expect the value to not be empty (see issue #127).

## Version 0.5.8

- Try out all resolved IP addresses (#124)

## Version 0.5.7

- Set server name in the login packet (#122)

## Version 0.5.6

-  Fix for handling nullable values (#119 #121)

## Version 0.5.5 and 0.4.21

Catastropichal build failures with feature flags fixed.

## Version 0.5.4 and 0.4.20

Removed the tls feature flag to simplify dependencies. This means you will
always get a TLS-enabled build, and can disable it on runtime. This also means
we don't always compile async-std if wanting to use tokio, and so forth.

Fixes certain issues with vendored OpenSSL on macOS platforms too.

## Version 0.5.3

Changed futures-codec2 to asynchronous-codec, due to former was yanked.

## Versions 0.5.2 and 0.4.19

Introducing working TLS support on macOS platforms.

Please read the issue:

https://github.com/prisma/tiberius/issues/65

## Version 0.5.1

Internally upgrade bytes to 1.0. Should have no visible change to the apis.

## Version 0.5.0

If using Tiberius with Tokio and SQL Browser, this PR will upgrade Tokio to 1.0.

0.4 branch will be updated for a short while if needed and until the ecosystem
has completely settled on Tokio 1.0.

## Version 0.4.18

- Allow `databaseName` in connection string to define the database (#108)
- Implement reader functions for standard string data (#107)
- Fix a time conversion error (#106)

## Version 0.4.17

- Fixing error swallowing with `simple_query` and MARS (#105)
- Fixing transaction descriptor reading (#105)
- Fixing envchange token reads (#105)

## Version 0.4.16

- Handle all MARS results properly (#102)

## Version 0.4.14

- Support alternatively `BigNumber` when dealing with numeric values.
- Document feature flags

## Version 0.4.13

- Realizing UTF-16 works just fine with SQL Server. Reverting the UCS2, but
  still keeping the faster writes.

## Version 0.4.12

*SKIP this, go directly to 0.4.13*

- A typo fix in README (#94)
- Faster string writes with better length handling. UCS2 for writes (#95).

## Version 0.4.11

- Allow disabling TLS in connection string (#89)
- Use connection-string for ado.net parsing (#91)
- Handle JDBC connection strings (#92)

## Version 0.4.10

- Handling nullable int values, fix for #78 (#80)
- Reflect tweaks to upstream libgssapi crate (#81)
- Skip default features in libgssapi (for macOS support)
- Handle env change Routing request (#87)

## Version 0.4.9

- BREAKING: `AuthMethod::WindowsIntegrated` renamed to `AuthMethod::Integrated`.
- Use GSSAPI for IntegratedSecurity on Unix platforms
- Fix module docs for examples
- Make `packet_id` wrapping explicit
- Add DNS feature to Tokio

## Version 0.4.8

- BREAKING: `ColumnData::I8(i8)` is now `ColumnData::U8(u8)` due to misunderstanding how `tinyint` works. (#71)
- Skip any received `done_rows` amounts and avoid creating extra resultsets (#67)
- Actually run the chrono tests (#72)
- Fix GUID byte ordering (#69)
- Fix null time/datetime2/datetimeoffset handling (#73)
- Null image data should be `Binary`, not `String`

## Version 0.4.7

- Pass hostname to TLS handshake, allowing usage with AzureSQL using
  `TrustServerCertificate=no`
  ([#62](https://github.com/prisma/tiberius/pull/62))

## Version 0.4.5

- Documenting type conversions and re-exporting chrono types
  ([#60](https://github.com/prisma/tiberius/pull/60))

## Version 0.4.4

- Fixing multi-part table names in `IMAGE`, `TEXT` and `NTEXT` column metadata
  ([#58](https://github.com/prisma/tiberius/pull/58))

## Version 0.4.3

- Starting transactions with `simple_query` now works without crashing
  ([#55](https://github.com/prisma/tiberius/pull/55))

## Version 0.4.2

- Fixing old and wrong `ExecuteResult` docs
- Adding `rows_affected` method to `ExecuteResult`

## Version 0.4.1

- Add all feature flags for docs.rs build

## Version 0.4.0

- A complete rewrite from 0.3.0
- Not bound to Tokio anymore, independent of the runtime
- Support for many more types
- Async/await, futures 0.3
