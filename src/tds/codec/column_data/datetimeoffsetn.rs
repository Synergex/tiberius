use crate::{sql_read_bytes::SqlReadBytes, time::DateTimeOffset, ColumnData, Error};

pub(crate) async fn decode<R>(src: &mut R, len: usize) -> crate::Result<ColumnData<'static>>
where
    R: SqlReadBytes + Unpin,
{
    let rlen = src.read_u8().await?;

    let dto = match rlen {
        0 => ColumnData::DateTimeOffset(None),
        _ => {
            let time_len = rlen.checked_sub(5).ok_or_else(|| {
                Error::Protocol(format!("datetimeoffset: invalid length {}", rlen).into())
            })?;
            let dto = DateTimeOffset::decode(src, len, time_len).await?;
            ColumnData::DateTimeOffset(Some(dto))
        }
    };

    Ok(dto)
}
