use futures_util::io::{AsyncRead, AsyncWrite};
use names::{Generator, Name};
use once_cell::sync::Lazy;
use std::cell::RefCell;
use std::env;
use std::sync::Once;
use tiberius::{numeric::Numeric, IntoSql, Result, TokenRow};

#[cfg(all(feature = "tds73", feature = "chrono"))]
use chrono::DateTime;
#[cfg(all(feature = "tds73", feature = "chrono"))]
use chrono::NaiveDateTime;

use runtimes_macro::test_on_runtimes;

// This is used in the testing macro :)
#[allow(dead_code)]
static LOGGER_SETUP: Once = Once::new();

static CONN_STR: Lazy<String> = Lazy::new(|| {
    env::var("TIBERIUS_TEST_CONNECTION_STRING").unwrap_or_else(|_| {
        "server=tcp:localhost,1433;IntegratedSecurity=true;TrustServerCertificate=true".to_owned()
    })
});

thread_local! {
    static NAMES: RefCell<Option<Generator<'static>>> =
    RefCell::new(None);
}

async fn random_table() -> String {
    NAMES.with(|maybe_generator| {
        maybe_generator
            .borrow_mut()
            .get_or_insert_with(|| Generator::with_naming(Name::Plain))
            .next()
            .unwrap()
            .replace('-', "")
    })
}

macro_rules! test_bulk_type {
    ($name:ident($sql_type:literal, $total_generated:expr, $generator:expr)) => {
        paste::item! {
            #[test_on_runtimes]
            async fn [< bulk_load_optional_ $name >]<S>(mut conn: tiberius::Client<S>) -> Result<()>
            where
                S: AsyncRead + AsyncWrite + Unpin + Send,
            {
                let table = format!("##{}", random_table().await);

                conn.execute(
                    &format!(
                        "CREATE TABLE {} (id INT IDENTITY PRIMARY KEY, content {} NULL)",
                        table,
                        $sql_type,
                    ),
                    &[],
                )
                    .await?;

                let mut req = conn.bulk_insert(&table).await?;

                for i in $generator {
                    let mut row = TokenRow::new();
                    row.push(i.into_sql());
                    req.send(row).await?;
                }

                let res = req.finalize().await?;

                assert_eq!($total_generated, res.total());

                Ok(())
            }

            #[test_on_runtimes]
            async fn [< bulk_load_required_ $name >]<S>(mut conn: tiberius::Client<S>) -> Result<()>
            where
                S: AsyncRead + AsyncWrite + Unpin + Send,
            {
                let table = format!("##{}", random_table().await);

                conn.execute(
                    &format!(
                        "CREATE TABLE {} (id INT IDENTITY PRIMARY KEY, content {} NOT NULL)",
                        table,
                        $sql_type
                    ),
                    &[],
                )
                    .await?;

                let mut req = conn.bulk_insert(&table).await?;

                for i in $generator {
                    let mut row = TokenRow::new();
                    row.push(i.into_sql());
                    req.send(row).await?;
                }

                let res = req.finalize().await?;

                assert_eq!($total_generated, res.total());

                Ok(())
            }
        }
    };
}

test_bulk_type!(tinyint("TINYINT", 256, 0..=255u8));
test_bulk_type!(smallint("SMALLINT", 2000, 0..2000i16));
test_bulk_type!(int("INT", 2000, 0..2000i32));
test_bulk_type!(bigint("BIGINT", 2000, 0..2000i64));

test_bulk_type!(empty_varchar(
    "VARCHAR(MAX)",
    100,
    vec![""; 100].into_iter()
));
test_bulk_type!(empty_nvarchar(
    "NVARCHAR(MAX)",
    100,
    vec![""; 100].into_iter()
));
test_bulk_type!(empty_varbinary(
    "VARBINARY(MAX)",
    100,
    vec![b""; 100].into_iter()
));

test_bulk_type!(real(
    "REAL",
    1000,
    vec![std::f32::consts::PI; 1000].into_iter()
));

test_bulk_type!(float(
    "FLOAT",
    1000,
    vec![std::f64::consts::PI; 1000].into_iter()
));

test_bulk_type!(varchar_limited(
    "VARCHAR(255)",
    1000,
    vec!["aaaaaaaaaaaaaaaaaaaaaaa"; 1000].into_iter()
));

test_bulk_type!(money_f64("MONEY", 100, (0..100).map(|i| i as f64 / 4.0)));

test_bulk_type!(money_numeric(
    "MONEY",
    100,
    (0..100).map(|i| Numeric::new_with_scale(i128::from(i64::MAX - i), 4))
));

test_bulk_type!(smallmoney_numeric(
    "SMALLMONEY",
    100,
    (0..100).map(|i| Numeric::new_with_scale(i128::from(i32::MIN + i), 4))
));

// Values below one fill a numeric(s,s) column, whose declared size leaves no
// room for an integer digit. Run from the largest value each column holds.
test_bulk_type!(numeric_9_9(
    "NUMERIC(9,9)",
    100,
    (0..100).map(|i| Numeric::new_with_scale(10i128.pow(9) - 1 - i, 9))
));

test_bulk_type!(numeric_19_19(
    "NUMERIC(19,19)",
    100,
    (0..100).map(|i| Numeric::new_with_scale(10i128.pow(19) - 1 - i, 19))
));

test_bulk_type!(numeric_28_28(
    "NUMERIC(28,28)",
    100,
    (0..100).map(|i| Numeric::new_with_scale(10i128.pow(28) - 1 - i, 28))
));

#[test_on_runtimes]
async fn bulk_load_discards_only_the_rejected_row<S>(mut conn: tiberius::Client<S>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let table = format!("##{}", random_table().await);
    conn.execute(
        format!("CREATE TABLE {table} (id INT NOT NULL, n DECIMAL(4,2) NOT NULL)"),
        &[],
    )
    .await?;

    let row = |id: i32, value| {
        let mut row = TokenRow::new();
        row.push(id.into_sql());
        row.push(Numeric::new_with_scale(value, 2).into_sql());
        row
    };
    let mut bulk = conn.bulk_insert(&table).await?;
    bulk.send(row(1, 1)).await?;
    let err = bulk.send(row(2, 10_000)).await.unwrap_err();
    assert!(
        matches!(err, tiberius::error::Error::BulkInput(_)),
        "{err:?}"
    );
    bulk.send(row(3, 3)).await?;
    assert_eq!(bulk.finalize().await?.total(), 2);

    let rows = conn
        .query(format!("SELECT id, n FROM {table} ORDER BY id"), &[])
        .await?
        .into_first_result()
        .await?;
    assert_eq!(rows.len(), 2);
    for (row, id) in rows.iter().zip([1i32, 3]) {
        assert_eq!(row.get(0), Some(id));
        assert_eq!(row.get(1), Some(Numeric::new_with_scale(id.into(), 2)));
    }
    Ok(())
}

#[cfg(all(feature = "tds73", feature = "chrono"))]
test_bulk_type!(datetime2(
    "DATETIME2",
    100,
    vec![DateTime::from_timestamp(1658524194, 123456789); 100].into_iter()
));

#[cfg(all(feature = "tds73", feature = "chrono"))]
test_bulk_type!(datetime2_naive("DATETIME2", 100, {
    #[allow(deprecated)]
    let dt = NaiveDateTime::from_timestamp_opt(1658524194, 123456789).unwrap();

    vec![dt; 100].into_iter()
}));

#[cfg(all(feature = "tds73", feature = "chrono"))]
test_bulk_type!(datetime2_0(
    "DATETIME2(0)",
    100,
    vec![DateTime::from_timestamp(1658524194, 123456789); 100].into_iter()
));

#[cfg(all(feature = "tds73", feature = "chrono"))]
test_bulk_type!(datetime2_1(
    "DATETIME2(1)",
    100,
    vec![DateTime::from_timestamp(1658524194, 123456789); 100].into_iter()
));

#[cfg(all(feature = "tds73", feature = "chrono"))]
test_bulk_type!(datetime2_2(
    "DATETIME2(2)",
    100,
    vec![DateTime::from_timestamp(1658524194, 123456789); 100].into_iter()
));

#[cfg(all(feature = "tds73", feature = "chrono"))]
test_bulk_type!(datetime2_3(
    "DATETIME2(3)",
    100,
    vec![DateTime::from_timestamp(1658524194, 123456789); 100].into_iter()
));

#[cfg(all(feature = "tds73", feature = "chrono"))]
test_bulk_type!(datetime2_4(
    "DATETIME2(4)",
    100,
    vec![DateTime::from_timestamp(1658524194, 123456789); 100].into_iter()
));

#[cfg(all(feature = "tds73", feature = "chrono"))]
test_bulk_type!(datetime2_5(
    "DATETIME2(5)",
    100,
    vec![DateTime::from_timestamp(1658524194, 123456789); 100].into_iter()
));

#[cfg(all(feature = "tds73", feature = "chrono"))]
test_bulk_type!(datetime2_6(
    "DATETIME2(6)",
    100,
    vec![DateTime::from_timestamp(1658524194, 123456789); 100].into_iter()
));

#[cfg(all(feature = "tds73", feature = "chrono"))]
test_bulk_type!(datetime2_7(
    "DATETIME2(7)",
    100,
    vec![DateTime::from_timestamp(1658524194, 123456789); 100].into_iter()
));

#[test_on_runtimes]
async fn bulk_load_copies_fetched_money_exactly<S>(mut conn: tiberius::Client<S>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let table = format!("##{}", random_table().await);
    let columns = "a, b, c, d, e";
    conn.execute(
        format!(
            "CREATE TABLE {table} (id INT IDENTITY PRIMARY KEY, a MONEY NOT NULL, b MONEY NULL, \
             c SMALLMONEY NOT NULL, d SMALLMONEY NULL, e SQL_VARIANT NULL)"
        ),
        &[],
    )
    .await?;
    conn.execute(
        format!(
            "INSERT INTO {table} ({columns}) VALUES \
             (922337203685477.5807, -922337203685477.5808, 214748.3647, -214748.3648, \
              CAST(900719925474.0993 AS money)), \
             (0.5, NULL, -0.5, NULL, NULL)"
        ),
        &[],
    )
    .await?;

    let rows = conn
        .query(format!("SELECT {columns} FROM {table} ORDER BY id"), &[])
        .await?
        .into_first_result()
        .await?;

    let mut req = conn.bulk_insert(&table).await?;
    for row in rows {
        let mut copy = TokenRow::new();
        for value in row {
            copy.push(value);
        }
        req.send(copy).await?;
    }
    assert_eq!(2, req.finalize().await?.total());

    let row = conn
        .query(
            format!(
                "SELECT COUNT(*) FROM {table} a JOIN {table} b ON b.id = a.id + 2 \
                 WHERE EXISTS (SELECT a.a, a.b, a.c, a.d, a.e INTERSECT SELECT b.a, b.b, b.c, b.d, b.e)"
            ),
            &[],
        )
        .await?
        .into_row()
        .await?
        .unwrap();
    assert_eq!(Some(2), row.get(0));

    Ok(())
}

#[test_on_runtimes]
async fn bulk_load_keeps_text_of_every_code_page<S>(mut conn: tiberius::Client<S>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    for (collation, text) in [
        ("SQL_Latin1_General_CP437_CI_AS", "Çα▒"),
        ("SQL_Latin1_General_CP850_CI_AS", "éØ▒"),
        ("Thai_CI_AS", "กข"),
        ("Japanese_CI_AS", "日本"),
        ("Chinese_PRC_CI_AS", "汉字€"),
        ("Korean_Wansung_CI_AS", "한글"),
        ("Chinese_Taiwan_Stroke_CI_AS", "漢字"),
        ("Polish_CI_AS", "Łódź"),
        ("Cyrillic_General_CI_AS", "Привет"),
        ("Latin1_General_CI_AS", "é€"),
        ("Greek_CI_AS", "Ωμέγα"),
        ("Turkish_CI_AS", "ğış"),
        ("Hebrew_CI_AS", "שלום"),
        ("Arabic_CI_AS", "سلام"),
        ("Lithuanian_CI_AS", "ėžuolas"),
        ("Vietnamese_CI_AS", "ơưđ"),
        ("Latin1_General_100_CI_AS_SC_UTF8", "日本Łé"),
    ] {
        let known = conn
            .query(
                "SELECT 1 FROM sys.fn_helpcollations() WHERE name = @P1",
                &[&collation],
            )
            .await?
            .into_row()
            .await?;
        if known.is_none() {
            // UTF-8 collations are new in SQL Server 2019.
            assert!(collation.ends_with("UTF8"), "{collation}");
            continue;
        }

        let table = format!("##{}", random_table().await);
        conn.simple_query(format!(
            "CREATE TABLE {table} (
                a varchar(30) COLLATE {collation} NULL,
                b varchar(max) COLLATE {collation} NULL,
                c char(30) COLLATE {collation} NULL
            )"
        ))
        .await?
        .into_results()
        .await?;

        let mut req = conn.bulk_insert(&table).await?;
        for value in [Some(text), Some(""), None] {
            let mut row = TokenRow::new();
            for _ in 0..3 {
                row.push(value.into_sql());
            }
            req.send(row).await?;
        }
        assert_eq!(3, req.finalize().await?.total(), "{collation}");

        // The server converts, so this shows the characters it stored.
        let rows = conn
            .simple_query(format!(
                "SELECT CAST(a AS nvarchar(30)), CAST(b AS nvarchar(30)),
                        CAST(RTRIM(c) AS nvarchar(30))
                 FROM {table} ORDER BY LEN(a) DESC"
            ))
            .await?
            .into_first_result()
            .await?;
        for (row, expected) in rows.iter().zip([Some(text), Some(""), None]) {
            for column in 0..3 {
                assert_eq!(expected, row.get::<&str, _>(column), "{collation} {column}");
            }
        }
    }

    Ok(())
}
