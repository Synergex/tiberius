use crate::{sql_read_bytes::SqlReadBytes, time::DateTime2, ColumnData, Error};

pub(crate) async fn decode<R>(src: &mut R, len: usize) -> crate::Result<ColumnData<'static>>
where
    R: SqlReadBytes + Unpin,
{
    let rlen = src.read_u8().await?;

    let date = match rlen {
        0 => ColumnData::DateTime2(None),
        rlen => {
            let time_len = rlen.checked_sub(3).ok_or_else(|| {
                Error::Protocol(format!("datetime2: invalid length {}", rlen).into())
            })?;
            let dt = DateTime2::decode(src, len, time_len as usize).await?;
            ColumnData::DateTime2(Some(dt))
        }
    };

    Ok(date)
}
