use crate::{error::Error, sql_read_bytes::SqlReadBytes, tds::Numeric, ColumnData};

pub(crate) const SCALE: u8 = 4;

pub(crate) async fn decode<R>(src: &mut R, len: u8) -> crate::Result<ColumnData<'static>>
where
    R: SqlReadBytes + Unpin,
{
    let raw = match len {
        0 => None,
        4 => Some(i64::from(src.read_i32_le().await?)),
        8 => Some({
            let high = i64::from(src.read_i32_le().await?);
            let low = i64::from(src.read_u32_le().await?);

            (high << 32) | low
        }),
        _ => {
            return Err(Error::Protocol(
                format!("money: length of {} is invalid", len).into(),
            ))
        }
    };

    Ok(ColumnData::Numeric(
        raw.map(|raw| Numeric::new_with_scale(raw.into(), SCALE)),
    ))
}
