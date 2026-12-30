use std::{
    borrow::{BorrowMut, Cow},
    fmt::Display,
};

use crate::{
    error::Error,
    tds::codec::{Encode, FixedLenType, TokenType, TypeInfo, VarLenType},
    Column, ColumnData, SqlReadBytes,
};
use asynchronous_codec::BytesMut;
use bytes::BufMut;
use enumflags2::{bitflags, BitFlags};

#[derive(Debug, Clone)]
pub struct TokenColMetaData<'a> {
    pub columns: Vec<MetaDataColumn<'a>>,
}

#[derive(Debug, Clone)]
pub struct MetaDataColumn<'a> {
    pub base: BaseMetaDataColumn,
    pub col_name: Cow<'a, str>,
}

impl<'a> Display for MetaDataColumn<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ", self.col_name)?;

        match &self.base.ty {
            TypeInfo::FixedLen(fixed) => match fixed {
                FixedLenType::Int1 => write!(f, "tinyint")?,
                FixedLenType::Bit => write!(f, "bit")?,
                FixedLenType::Int2 => write!(f, "smallint")?,
                FixedLenType::Int4 => write!(f, "int")?,
                FixedLenType::Datetime4 => write!(f, "smalldatetime")?,
                FixedLenType::Float4 => write!(f, "real")?,
                FixedLenType::Money => write!(f, "money")?,
                FixedLenType::Datetime => write!(f, "datetime")?,
                FixedLenType::Float8 => write!(f, "float")?,
                FixedLenType::Money4 => write!(f, "smallmoney")?,
                FixedLenType::Int8 => write!(f, "bigint")?,
                FixedLenType::Null => unreachable!(),
            },
            TypeInfo::VarLenSized(ctx) => match ctx.r#type() {
                VarLenType::Bitn => write!(f, "bit")?,
                VarLenType::Guid => write!(f, "uniqueidentifier")?,
                VarLenType::Daten => write!(f, "date")?,
                VarLenType::Timen => write!(f, "time")?,
                VarLenType::Datetime2 => write!(f, "datetime2({})", ctx.len())?,
                VarLenType::Datetimen => write!(f, "datetime")?,
                VarLenType::Money => match ctx.len() {
                    4 => write!(f, "smallmoney")?,
                    _ => write!(f, "money")?,
                },
                VarLenType::DatetimeOffsetn => write!(f, "datetimeoffset")?,
                VarLenType::BigVarBin => {
                    if ctx.len() <= 8000 {
                        write!(f, "varbinary({})", ctx.len())?
                    } else {
                        write!(f, "varbinary(max)")?
                    }
                }
                VarLenType::VarBinary => write!(f, "varbinary({})", ctx.len())?,
                VarLenType::BigVarChar => {
                    if ctx.len() <= 8000 {
                        write!(f, "varchar({})", ctx.len())?
                    } else {
                        write!(f, "varchar(max)")?
                    }
                }
                VarLenType::VarChar => write!(f, "varchar({})", ctx.len())?,
                VarLenType::BigBinary => write!(f, "binary({})", ctx.len())?,
                VarLenType::BigChar => write!(f, "char({})", ctx.len())?,
                VarLenType::Binary => write!(f, "binary({})", ctx.len())?,
                VarLenType::Char => write!(f, "char({})", ctx.len())?,
                VarLenType::NVarchar => {
                    if ctx.len() <= 4000 {
                        write!(f, "nvarchar({})", ctx.len())?
                    } else {
                        write!(f, "nvarchar(max)")?
                    }
                }
                VarLenType::NChar => write!(f, "nchar({})", ctx.len())?,
                VarLenType::Text => write!(f, "text")?,
                VarLenType::Image => write!(f, "image")?,
                VarLenType::NText => write!(f, "ntext")?,
                VarLenType::Intn => match ctx.len() {
                    1 => write!(f, "tinyint")?,
                    2 => write!(f, "smallint")?,
                    4 => write!(f, "int")?,
                    8 => write!(f, "bigint")?,
                    _ => unreachable!(),
                },
                VarLenType::Floatn => match ctx.len() {
                    4 => write!(f, "real")?,
                    8 => write!(f, "float")?,
                    _ => unreachable!(),
                },
                _ => unreachable!(),
            },
            TypeInfo::VarLenSizedPrecision {
                ty,
                size: _,
                precision,
                scale,
            } => match ty {
                VarLenType::Decimal => write!(f, "decimal({},{})", precision, scale)?,
                VarLenType::Decimaln => write!(f, "decimal({},{})", precision, scale)?,
                VarLenType::Numeric => write!(f, "numeric({},{})", precision, scale)?,
                VarLenType::Numericn => write!(f, "numeric({},{})", precision, scale)?,
                _ => unreachable!(),
            },
            TypeInfo::Xml { .. } => write!(f, "xml")?,
            TypeInfo::Udt(_) => write!(f, "udt")?,
            TypeInfo::SsVariant(_) => write!(f, "sql_variant")?,
            TypeInfo::Tvp(_) => write!(f, "tvp")?,
        }

        // Without a collation, the server reads bulk text in the code page of
        // the database, whatever the column uses.
        if let TypeInfo::VarLenSized(ctx) = &self.base.ty {
            let name = match ctx.r#type() {
                VarLenType::BigVarChar
                | VarLenType::VarChar
                | VarLenType::BigChar
                | VarLenType::Char
                | VarLenType::Text => ctx
                    .collation()
                    .and_then(|collation| collation.code_page().ok())
                    .and_then(|code_page| code_page.collation_name()),
                _ => None,
            };
            if let Some(name) = name {
                write!(f, " COLLATE {name}")?;
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct BaseMetaDataColumn {
    pub user_type: u32,
    pub flags: BitFlags<ColumnFlag>,
    pub ty: TypeInfo,
    pub table_name: Option<Vec<String>>,
}

impl BaseMetaDataColumn {
    /// Whether a column can be written: true unless the server reported it as
    /// read-only, as it does for identity, computed and `rowversion` columns.
    pub(crate) fn is_updateable(flags: BitFlags<ColumnFlag>) -> bool {
        flags.intersects(ColumnFlag::Updateable | ColumnFlag::UpdateableUnknown)
    }

    pub(crate) fn null_value(&self) -> ColumnData<'static> {
        match &self.ty {
            TypeInfo::FixedLen(ty) => match ty {
                FixedLenType::Null => ColumnData::I32(None),
                FixedLenType::Int1 => ColumnData::U8(None),
                FixedLenType::Bit => ColumnData::Bit(None),
                FixedLenType::Int2 => ColumnData::I16(None),
                FixedLenType::Int4 => ColumnData::I32(None),
                FixedLenType::Datetime4 => ColumnData::SmallDateTime(None),
                FixedLenType::Float4 => ColumnData::F32(None),
                FixedLenType::Money => ColumnData::Numeric(None),
                FixedLenType::Datetime => ColumnData::DateTime(None),
                FixedLenType::Float8 => ColumnData::F64(None),
                FixedLenType::Money4 => ColumnData::Numeric(None),
                FixedLenType::Int8 => ColumnData::I64(None),
            },
            TypeInfo::VarLenSized(cx) => match cx.r#type() {
                VarLenType::Guid => ColumnData::Guid(None),
                VarLenType::Intn => match cx.len() {
                    1 => ColumnData::U8(None),
                    2 => ColumnData::I16(None),
                    4 => ColumnData::I32(None),
                    _ => ColumnData::I64(None),
                },
                VarLenType::Bitn => ColumnData::Bit(None),
                VarLenType::Decimal => ColumnData::Numeric(None),
                VarLenType::Decimaln => ColumnData::Numeric(None),
                VarLenType::Numeric => ColumnData::Numeric(None),
                VarLenType::Numericn => ColumnData::Numeric(None),
                VarLenType::Floatn => match cx.len() {
                    4 => ColumnData::F32(None),
                    _ => ColumnData::F64(None),
                },
                VarLenType::Money => ColumnData::Numeric(None),
                VarLenType::Datetimen => ColumnData::DateTime(None),
                VarLenType::Daten => ColumnData::Date(None),
                VarLenType::Timen => ColumnData::Time(None),
                VarLenType::Datetime2 => ColumnData::DateTime2(None),
                VarLenType::DatetimeOffsetn => ColumnData::DateTimeOffset(None),
                VarLenType::BigVarBin => ColumnData::Binary(None),
                VarLenType::BigVarChar => ColumnData::String(None),
                VarLenType::VarBinary => ColumnData::Binary(None),
                VarLenType::VarChar => ColumnData::String(None),
                VarLenType::BigBinary => ColumnData::Binary(None),
                VarLenType::BigChar => ColumnData::String(None),
                VarLenType::Binary => ColumnData::Binary(None),
                VarLenType::Char => ColumnData::String(None),
                VarLenType::NVarchar => ColumnData::String(None),
                VarLenType::NChar => ColumnData::String(None),
                VarLenType::Xml => ColumnData::Xml(None),
                VarLenType::Udt => ColumnData::Udt(None),
                VarLenType::Text => ColumnData::String(None),
                VarLenType::Image => ColumnData::Binary(None),
                VarLenType::NText => ColumnData::String(None),
                VarLenType::SSVariant => ColumnData::Variant(None),
                VarLenType::Tvp => ColumnData::Tvp(None),
            },
            TypeInfo::VarLenSizedPrecision { ty, .. } => match ty {
                VarLenType::Guid => ColumnData::Guid(None),
                VarLenType::Intn => ColumnData::I32(None),
                VarLenType::Bitn => ColumnData::Bit(None),
                VarLenType::Decimal => ColumnData::Numeric(None),
                VarLenType::Decimaln => ColumnData::Numeric(None),
                VarLenType::Numeric => ColumnData::Numeric(None),
                VarLenType::Numericn => ColumnData::Numeric(None),
                VarLenType::Floatn => ColumnData::F32(None),
                VarLenType::Money => ColumnData::Numeric(None),
                VarLenType::Datetimen => ColumnData::DateTime(None),
                VarLenType::Daten => ColumnData::Date(None),
                VarLenType::Timen => ColumnData::Time(None),
                VarLenType::Datetime2 => ColumnData::DateTime2(None),
                VarLenType::DatetimeOffsetn => ColumnData::DateTimeOffset(None),
                VarLenType::BigVarBin => ColumnData::Binary(None),
                VarLenType::BigVarChar => ColumnData::String(None),
                VarLenType::BigBinary => ColumnData::Binary(None),
                VarLenType::BigChar => ColumnData::String(None),
                VarLenType::NVarchar => ColumnData::String(None),
                VarLenType::NChar => ColumnData::String(None),
                VarLenType::Xml => ColumnData::Xml(None),
                VarLenType::Udt => ColumnData::Udt(None),
                VarLenType::Text => ColumnData::String(None),
                VarLenType::Image => ColumnData::Binary(None),
                VarLenType::NText => ColumnData::String(None),
                VarLenType::SSVariant => ColumnData::Variant(None),
                VarLenType::Tvp => ColumnData::Tvp(None),
                VarLenType::VarBinary => ColumnData::Binary(None),
                VarLenType::VarChar => ColumnData::String(None),
                VarLenType::Binary => ColumnData::Binary(None),
                VarLenType::Char => ColumnData::String(None),
            },
            TypeInfo::Xml { .. } => ColumnData::Xml(None),
            TypeInfo::Udt(_) => ColumnData::Udt(None),
            TypeInfo::SsVariant(_) => ColumnData::Variant(None),
            TypeInfo::Tvp(_) => ColumnData::Tvp(None),
        }
    }
}

impl<'a> Encode<BytesMut> for TokenColMetaData<'a> {
    fn encode(self, dst: &mut BytesMut) -> crate::Result<()> {
        dst.put_u8(TokenType::ColMetaData as u8);
        dst.put_u16_le(self.columns.len() as u16);

        for col in self.columns.into_iter() {
            col.encode(dst)?;
        }

        Ok(())
    }
}

impl<'a> Encode<BytesMut> for MetaDataColumn<'a> {
    fn encode(self, dst: &mut BytesMut) -> crate::Result<()> {
        self.base.encode(dst)?;

        let len_pos = dst.len();
        let mut length = 0u8;

        dst.put_u8(length);

        for chr in self.col_name.encode_utf16() {
            length += 1;
            dst.put_u16_le(chr);
        }

        let dst: &mut [u8] = dst.borrow_mut();
        dst[len_pos] = length;

        Ok(())
    }
}

impl Encode<BytesMut> for BaseMetaDataColumn {
    fn encode(self, dst: &mut BytesMut) -> crate::Result<()> {
        dst.put_u32_le(self.user_type);
        dst.put_u16_le(BitFlags::bits(self.flags));
        let table_parts = match &self.ty {
            TypeInfo::VarLenSized(cx)
                if matches!(cx.r#type(), VarLenType::Text | VarLenType::NText | VarLenType::Image) =>
            {
                Some(self.table_name.as_deref().unwrap_or(&[]))
            }
            _ => None,
        };

        self.ty.encode(dst)?;

        if let Some(parts) = table_parts {
            if parts.len() > u8::MAX as usize {
                return Err(Error::Protocol("table name has too many components".into()));
            }
            dst.put_u8(parts.len() as u8);
            for part in parts {
                crate::tds::codec::write_us_varchar(dst, part)?;
            }
        }

        Ok(())
    }
}

/// A setting a column can hold.
#[bitflags]
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnFlag {
    /// The column can be null.
    Nullable = 1 << 0,
    /// Set for string columns with binary collation and always for the XML data
    /// type.
    CaseSensitive = 1 << 1,
    /// The column is read/write. SQL Server reports an ordinary table column as
    /// [`UpdateableUnknown`](Self::UpdateableUnknown) instead. A column with
    /// neither flag is read-only.
    Updateable = 1 << 2,
    /// It is unknown whether the column is updateable.
    UpdateableUnknown = 1 << 3,
    /// Column is an identity.
    Identity = 1 << 4,
    /// Column is computed.
    Computed = 1 << 5,
    /// Column is a fixed-length common language runtime user-defined type (CLR
    /// UDT).
    FixedLenClrType = 1 << 8,
    /// Column is the special XML column for the sparse column set.
    SparseColumnSet = 1 << 10,
    /// Column is encrypted transparently and has to be decrypted to view the
    /// plaintext value. This flag is valid when the column encryption feature
    /// is negotiated between client and server and is turned on.
    Encrypted = 1 << 11,
    /// Column is part of a hidden primary key created to support a T-SQL SELECT
    /// statement containing FOR BROWSE.
    Hidden = 1 << 13,
    /// Column is part of a primary key for the row and the T-SQL SELECT
    /// statement contains FOR BROWSE.
    Key = 1 << 14,
    /// It is unknown whether the column might be nullable.
    NullableUnknown = 1 << 15,
}

impl TokenColMetaData<'static> {
    pub(crate) async fn decode<R>(src: &mut R) -> crate::Result<Self>
    where
        R: SqlReadBytes + Unpin,
    {
        let column_count = src.read_u16_le().await?;
        let mut columns = Vec::with_capacity(column_count as usize);

        if column_count > 0 && column_count < 0xffff {
            for _ in 0..column_count {
                let base = BaseMetaDataColumn::decode(src).await?;
                let col_name = Cow::from(src.read_b_varchar().await?);

                columns.push(MetaDataColumn { base, col_name });
            }
        }

        Ok(TokenColMetaData { columns })
    }
}

impl<'a> TokenColMetaData<'a> {
    pub(crate) fn columns(&self) -> impl Iterator<Item = Column> + '_ {
        self.columns
            .iter()
            .enumerate()
            .map(|(ordinal, column)| Column::from_metadata(ordinal, column))
    }
}

impl BaseMetaDataColumn {
    pub(crate) async fn decode<R>(src: &mut R) -> crate::Result<Self>
    where
        R: SqlReadBytes + Unpin,
    {
        use VarLenType::*;

        let user_type = src.read_u32_le().await?;

        // The rest are reserved, including two bits set aside for ODBC.
        let flags = BitFlags::from_bits_truncate(src.read_u16_le().await?);

        let ty = TypeInfo::decode(src).await?;
        let mut table_name = None;

        if let TypeInfo::VarLenSized(cx) = &ty {
            if let Text | NText | Image = cx.r#type() {
                let num_of_parts = src.read_u8().await?;
                if num_of_parts > 0 {
                    let mut parts = Vec::with_capacity(num_of_parts as usize);
                    for _ in 0..num_of_parts {
                        parts.push(src.read_us_varchar().await?);
                    }
                    table_name = Some(parts);
                } else {
                    table_name = Some(Vec::new());
                }
            };
        };

        Ok(BaseMetaDataColumn {
            user_type,
            flags,
            ty,
            table_name,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql_read_bytes::test_utils::IntoSqlReadBytes;

    async fn decode_flags(bits: u16) -> BitFlags<ColumnFlag> {
        let mut wire = BytesMut::new();
        wire.put_u32_le(0);
        wire.put_u16_le(bits);
        wire.put_u8(FixedLenType::Int4 as u8);
        BaseMetaDataColumn::decode(&mut wire.into_sql_read_bytes())
            .await
            .unwrap()
            .flags
    }

    // MS-TDS 2.2.7.4
    #[tokio::test]
    async fn flags_decode_from_their_wire_positions() {
        for (bits, flag) in [
            (0x0001, ColumnFlag::Nullable),
            (0x0002, ColumnFlag::CaseSensitive),
            (0x0004, ColumnFlag::Updateable),
            (0x0008, ColumnFlag::UpdateableUnknown),
            (0x0010, ColumnFlag::Identity),
            (0x0020, ColumnFlag::Computed),
            (0x0100, ColumnFlag::FixedLenClrType),
            (0x0400, ColumnFlag::SparseColumnSet),
            (0x0800, ColumnFlag::Encrypted),
            (0x2000, ColumnFlag::Hidden),
            (0x4000, ColumnFlag::Key),
            (0x8000, ColumnFlag::NullableUnknown),
        ] {
            assert_eq!(
                decode_flags(bits).await,
                BitFlags::from(flag),
                "{bits:#06x}"
            );
        }
    }

    #[tokio::test]
    async fn reserved_flag_bits_are_ignored() {
        assert_eq!(
            decode_flags(0x12c0 | 0x0009).await,
            ColumnFlag::Nullable | ColumnFlag::UpdateableUnknown
        );
    }

    #[tokio::test]
    async fn only_columns_reported_read_only_are_not_updateable() {
        for (bits, updateable) in [
            (0x0000, false),
            (0x0010, false),
            (0x0021, false),
            (0x0004, true),
            (0x0008, true),
            (0x0009, true),
        ] {
            let flags = decode_flags(bits).await;
            assert_eq!(
                BaseMetaDataColumn::is_updateable(flags),
                updateable,
                "{bits:#06x}"
            );
        }
    }
}
