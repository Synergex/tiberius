use crate::{sql_read_bytes::read_bytes, Error, SqlReadBytes, TokenType};
use bytes::{BufMut, BytesMut};
use byteorder::{LittleEndian, ReadBytesExt};
use std::io::Cursor;

const FEDAUTH_INFO_ID_STSURL: u8 = 0x01;
const FEDAUTH_INFO_ID_SPN: u8 = 0x02;

/// The size of an option's id, length and offset.
const OPTION_BYTES: usize = 9;

#[derive(Debug, Clone)]
pub enum FedAuthInfoOption {
    StsUrl(String),
    Spn(String),
    Unknown { id: u8, data: Vec<u8> },
}

#[derive(Debug, Clone)]
pub struct TokenFedAuthInfo {
    pub options: Vec<FedAuthInfoOption>,
}

impl TokenFedAuthInfo {
    pub(crate) async fn decode<R>(src: &mut R) -> crate::Result<Self>
    where
        R: SqlReadBytes + Unpin,
    {
        let len = src.read_u32_le().await? as usize;
        if len < 4 {
            return Err(Error::Protocol("fedauthinfo payload too short".into()));
        }

        let count = src.read_u32_le().await? as usize;
        let remaining = len - 4;
        if count > remaining / OPTION_BYTES {
            return Err(Error::Protocol("fedauthinfo option count too large".into()));
        }
        let bytes = read_bytes(src, remaining).await?;

        let mut cursor = Cursor::new(bytes);
        let mut option_defs = Vec::with_capacity(count);
        for _ in 0..count {
            let id = cursor.read_u8()?;
            let data_len = cursor.read_u32::<LittleEndian>()? as usize;
            let data_offset = cursor.read_u32::<LittleEndian>()? as usize;
            option_defs.push((id, data_len, data_offset));
        }

        let option_bytes = count * OPTION_BYTES;
        let mut options = Vec::with_capacity(count);
        let raw = cursor.into_inner();

        for (id, data_len, data_offset) in option_defs {
            if data_offset < 4 {
                return Err(Error::Protocol("fedauthinfo offset before payload".into()));
            }
            let offset = data_offset - 4;
            let data = raw
                .get(offset..)
                .filter(|_| offset >= option_bytes)
                .and_then(|rest| rest.get(..data_len))
                .ok_or_else(|| Error::Protocol("fedauthinfo invalid offset".into()))?;
            match id {
                FEDAUTH_INFO_ID_STSURL => {
                    let text = decode_utf16(data)?;
                    options.push(FedAuthInfoOption::StsUrl(text));
                }
                FEDAUTH_INFO_ID_SPN => {
                    let text = decode_utf16(data)?;
                    options.push(FedAuthInfoOption::Spn(text));
                }
                _ => options.push(FedAuthInfoOption::Unknown {
                    id,
                    data: data.to_vec(),
                }),
            }
        }

        Ok(TokenFedAuthInfo { options })
    }
}

impl crate::tds::codec::Encode<BytesMut> for TokenFedAuthInfo {
    fn encode(self, dst: &mut BytesMut) -> crate::Result<()> {
        let mut payload = BytesMut::new();
        payload.put_u32_le(self.options.len() as u32);

        let option_bytes = self.options.len() * OPTION_BYTES;
        let mut data_offset = 4 + option_bytes as u32;
        let mut data_blobs = Vec::with_capacity(self.options.len());

        for option in &self.options {
            let (id, data) = match option {
                FedAuthInfoOption::StsUrl(value) => (FEDAUTH_INFO_ID_STSURL, encode_utf16(value)),
                FedAuthInfoOption::Spn(value) => (FEDAUTH_INFO_ID_SPN, encode_utf16(value)),
                FedAuthInfoOption::Unknown { id, data } => (*id, data.clone()),
            };

            payload.put_u8(id);
            payload.put_u32_le(data.len() as u32);
            payload.put_u32_le(data_offset);
            data_offset += data.len() as u32;
            data_blobs.push(data);
        }

        for data in data_blobs {
            payload.extend_from_slice(&data);
        }

        dst.put_u8(TokenType::FedAuthInfo as u8);
        dst.put_u32_le(payload.len() as u32);
        dst.extend(payload);
        Ok(())
    }
}

fn decode_utf16(data: &[u8]) -> crate::Result<String> {
    if data.len() % 2 != 0 {
        return Err(Error::Protocol("fedauthinfo utf16 length invalid".into()));
    }
    let mut units = Vec::with_capacity(data.len() / 2);
    for chunk in data.chunks_exact(2) {
        units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    String::from_utf16(&units).map_err(|_| Error::Utf16)
}

fn encode_utf16(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sql_read_bytes::test_utils::IntoSqlReadBytes, tds::codec::Encode};

    async fn decode(payload: &[u8]) -> crate::Result<TokenFedAuthInfo> {
        let mut wire = BytesMut::new();
        wire.put_u32_le(payload.len() as u32);
        wire.extend_from_slice(payload);
        TokenFedAuthInfo::decode(&mut wire.into_sql_read_bytes()).await
    }

    #[tokio::test]
    async fn options_survive_a_round_trip() {
        let mut wire = BytesMut::new();
        TokenFedAuthInfo {
            options: vec![
                FedAuthInfoOption::StsUrl("https://sts".into()),
                FedAuthInfoOption::Spn("spn".into()),
                FedAuthInfoOption::Unknown {
                    id: 9,
                    data: vec![],
                },
            ],
        }
        .encode(&mut wire)
        .unwrap();

        let info = decode(&wire[5..]).await.unwrap();
        assert!(matches!(
            &info.options[..],
            [
                FedAuthInfoOption::StsUrl(url),
                FedAuthInfoOption::Spn(spn),
                FedAuthInfoOption::Unknown { id: 9, data },
            ] if url == "https://sts" && spn == "spn" && data.is_empty()
        ));
    }

    #[tokio::test]
    async fn counts_and_offsets_outside_the_payload_are_errors() {
        assert!(decode(&u32::MAX.to_le_bytes()).await.is_err());

        for (data_len, offset) in [
            (1, 13),
            (u32::MAX, 13),
            (0, 14),
            (0, u32::MAX),
            (0, 3),
            (0, 4),
        ] {
            let mut payload = BytesMut::new();
            payload.put_u32_le(1);
            payload.put_u8(9);
            payload.put_u32_le(data_len);
            payload.put_u32_le(offset);
            assert!(
                matches!(decode(&payload).await, Err(Error::Protocol(_))),
                "length {data_len} offset {offset}"
            );
        }
    }
}
