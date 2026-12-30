use crate::{sql_read_bytes::read_bytes, Error, SqlReadBytes, TokenType};
use bytes::{BufMut, BytesMut};
use byteorder::{LittleEndian, ReadBytesExt};
use std::io::{Cursor, Read};

#[derive(Debug, Clone)]
pub struct SessionStateEntry {
    pub id: u8,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct TokenSessionState {
    pub sequence_number: u32,
    pub status: u8,
    pub entries: Vec<SessionStateEntry>,
}

impl TokenSessionState {
    pub(crate) async fn decode<R>(src: &mut R) -> crate::Result<Self>
    where
        R: SqlReadBytes + Unpin,
    {
        let len = src.read_u32_le().await? as usize;
        let bytes = read_bytes(src, len).await?;

        if len < 5 {
            return Err(Error::Protocol("sessionstate payload too short".into()));
        }

        let mut cursor = Cursor::new(bytes);
        let sequence_number = cursor.read_u32::<LittleEndian>()?;
        let status = cursor.read_u8()?;

        let mut entries = Vec::new();
        while (cursor.position() as usize) < len {
            let id = cursor.read_u8()?;
            let mut entry_len = cursor.read_u8()? as usize;
            if entry_len == 0xFF {
                entry_len = cursor.read_u32::<LittleEndian>()? as usize;
            }
            if entry_len > len - cursor.position() as usize {
                return Err(Error::Protocol("sessionstate entry too long".into()));
            }
            let mut data = vec![0u8; entry_len];
            cursor.read_exact(&mut data)?;
            entries.push(SessionStateEntry { id, data });
        }

        Ok(TokenSessionState {
            sequence_number,
            status,
            entries,
        })
    }
}

impl crate::tds::codec::Encode<BytesMut> for TokenSessionState {
    fn encode(self, dst: &mut BytesMut) -> crate::Result<()> {
        let mut payload = BytesMut::new();

        payload.put_u32_le(self.sequence_number);
        payload.put_u8(self.status);

        for entry in self.entries {
            payload.put_u8(entry.id);
            if entry.data.len() >= 0xFF {
                payload.put_u8(0xFF);
                payload.put_u32_le(entry.data.len() as u32);
            } else {
                payload.put_u8(entry.data.len() as u8);
            }
            payload.extend_from_slice(&entry.data);
        }

        dst.put_u8(TokenType::SessionState as u8);
        dst.put_u32_le(payload.len() as u32);
        dst.extend(payload);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sql_read_bytes::test_utils::IntoSqlReadBytes, tds::codec::Encode};

    #[tokio::test]
    async fn entry_lengths_are_checked_against_the_payload() {
        let mut wire = BytesMut::new();
        TokenSessionState {
            sequence_number: 1,
            status: 1,
            entries: vec![
                SessionStateEntry {
                    id: 1,
                    data: vec![7; 3],
                },
                SessionStateEntry {
                    id: 2,
                    data: vec![8; 300],
                },
            ],
        }
        .encode(&mut wire)
        .unwrap();
        let body = wire.split_off(1);
        let state = TokenSessionState::decode(&mut body.into_sql_read_bytes())
            .await
            .unwrap();
        assert_eq!(state.entries[0].data, [7; 3]);
        assert_eq!(state.entries[1].data, [8; 300]);

        let mut wire = BytesMut::new();
        wire.put_u32_le(11);
        wire.extend_from_slice(&[0; 5]);
        wire.extend_from_slice(&[1, 0xff]);
        wire.put_u32_le(u32::MAX);
        assert!(matches!(
            TokenSessionState::decode(&mut wire.into_sql_read_bytes()).await,
            Err(Error::Protocol(_))
        ));
    }
}
