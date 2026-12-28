//! Representations of numeric types.

use super::codec::Encode;
use crate::{sql_read_bytes::SqlReadBytes, Error};
#[cfg(feature = "bigdecimal")]
#[cfg_attr(feature = "docs", doc(cfg(feature = "bigdecimal")))]
pub use bigdecimal::{num_bigint::BigInt, BigDecimal};
use bytes::{BufMut, BytesMut};
#[cfg(feature = "rust_decimal")]
#[cfg_attr(feature = "docs", doc(cfg(feature = "rust_decimal")))]
pub use rust_decimal::Decimal;
use std::cmp::{Ordering, PartialEq};
use std::fmt::{self, Debug, Display, Formatter};

/// The most digits SQL Server stores in a decimal / numeric.
pub(crate) const MAX_NUMERIC_PRECISION: u8 = 38;

/// Represent a sql Decimal / Numeric type. It is stored in a i128 and has a
/// maximum precision of 38 decimals.
///
/// A recommended way of dealing with numeric values is by enabling the
/// `rust_decimal` feature and using its `Decimal` type instead.
#[derive(Copy, Clone)]
pub struct Numeric {
    value: i128,
    scale: u8,
}

impl Numeric {
    /// Creates a new Numeric value.
    ///
    /// # Panic
    ///
    /// Panics if `scale` exceeds 38.
    pub fn new_with_scale(value: i128, scale: u8) -> Self {
        assert!(scale <= MAX_NUMERIC_PRECISION);

        Numeric { value, scale }
    }

    /// Extract the decimal part.
    pub fn dec_part(self) -> i128 {
        let scale = self.pow_scale();
        self.value - (self.value / scale) * scale
    }

    /// Extract the integer part.
    pub fn int_part(self) -> i128 {
        self.value / self.pow_scale()
    }

    #[inline]
    fn pow_scale(self) -> i128 {
        10i128.pow(self.scale as u32)
    }

    /// The scale (where is the decimal point) of the value.
    #[inline]
    pub fn scale(self) -> u8 {
        self.scale
    }

    /// The internal integer value
    #[inline]
    pub fn value(self) -> i128 {
        self.value
    }

    /// The precision of the `Number` as a number of digits.
    pub fn precision(self) -> u8 {
        let mut result = 0;
        let mut n = self.int_part();

        while n != 0 {
            n /= 10;
            result += 1;
        }

        // A value below one needs no integer digit: numeric(s,s) holds it, and
        // counting one would push the encoded length past that declaration's.
        if result == 0 {
            self.scale().max(1)
        } else {
            result + self.scale()
        }
    }

    pub(crate) fn len(self) -> u8 {
        match self.precision() {
            1..=9 => 5,
            10..=19 => 9,
            20..=28 => 13,
            _ => 17,
        }
    }

    pub(crate) async fn decode<R>(
        src: &mut R,
        precision: u8,
        scale: u8,
    ) -> crate::Result<Option<Self>>
    where
        R: SqlReadBytes + Unpin,
    {
        let len = src.read_u8().await?;

        if len == 0 {
            Ok(None)
        } else {
            let sign = match src.read_u8().await? {
                0 => -1i128,
                1 => 1i128,
                _ => return Err(Error::Protocol("decimal: invalid sign".into())),
            };

            let data_len = (len as usize).saturating_sub(1);
            if data_len > 16 {
                return Err(Error::Protocol(
                    format!("decimal/numeric: invalid length of {} received", len).into(),
                ));
            }

            let mut raw = 0u128;
            for idx in 0..data_len {
                let byte = src.read_u8().await?;
                raw |= (byte as u128) << (8 * idx);
            }
            // Check the unsigned magnitude before converting it to a signed value.
            if raw >= 10u128.pow(precision.into()) {
                return Err(Error::Protocol(
                    format!("decimal/numeric value exceeds declared precision {precision}").into(),
                ));
            }
            let value = raw as i128 * sign;

            Ok(Some(Numeric::new_with_scale(value, scale)))
        }
    }
}

impl Encode<BytesMut> for Numeric {
    fn encode(self, dst: &mut BytesMut) -> crate::Result<()> {
        // An i128 can hold 39 digits, one more than SQL Server accepts.
        let precision = self.precision();
        if precision > MAX_NUMERIC_PRECISION {
            return Err(Error::Conversion(
                format!(
                    "numeric value needs {precision} digits, SQL Server allows {MAX_NUMERIC_PRECISION}"
                )
                .into(),
            ));
        }

        dst.put_u8(self.len());

        if self.value < 0 {
            dst.put_u8(0);
        } else {
            dst.put_u8(1);
        }

        let value = self.value().abs();

        match self.len() {
            5 => dst.put_u32_le(value as u32),
            9 => dst.put_u64_le(value as u64),
            13 => {
                dst.put_u64_le(value as u64);
                dst.put_u32_le((value >> 64) as u32)
            }
            _ => dst.put_u128_le(value as u128),
        }

        Ok(())
    }
}

impl Debug for Numeric {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), fmt::Error> {
        Display::fmt(self, f)
    }
}

impl Display for Numeric {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), fmt::Error> {
        if self.scale == 0 {
            return write!(f, "{}", self.value);
        }

        let magnitude = self.value.unsigned_abs();
        let scale = 10u128.pow(self.scale as u32);
        let sign = if self.value < 0 { "-" } else { "" };

        write!(
            f,
            "{sign}{}.{:0width$}",
            magnitude / scale,
            magnitude % scale,
            width = self.scale as usize
        )
    }
}

impl Eq for Numeric {}

impl From<Numeric> for f64 {
    fn from(n: Numeric) -> f64 {
        if n.scale == 0 {
            return n.value as f64;
        }

        const EXACT_LIMIT: u128 = 1 << f64::MANTISSA_DIGITS;
        let divisor = n.pow_scale();
        if n.value.unsigned_abs() <= EXACT_LIMIT && divisor as u128 <= EXACT_LIMIT {
            n.value as f64 / divisor as f64
        } else {
            n.to_string()
                .parse()
                .expect("Numeric displays as a decimal")
        }
    }
}

impl From<Numeric> for i128 {
    fn from(n: Numeric) -> i128 {
        n.int_part()
    }
}

impl From<Numeric> for u128 {
    fn from(n: Numeric) -> u128 {
        n.int_part() as u128
    }
}

impl PartialEq for Numeric {
    fn eq(&self, other: &Self) -> bool {
        let (lower_scale, higher_scale) = match self.scale.cmp(&other.scale) {
            Ordering::Greater => (other, self),
            Ordering::Less => (self, other),
            Ordering::Equal => return self.value == other.value,
        };
        let factor = 10i128.pow((higher_scale.scale - lower_scale.scale) as u32);
        lower_scale.value.checked_mul(factor) == Some(higher_scale.value)
    }
}

#[cfg(feature = "rust_decimal")]
mod decimal {
    use super::{Decimal, Numeric};
    use crate::{ColumnData, Error};

    from_sql!(Decimal: ColumnData::Numeric(ref num) => num
        .map(|num| Decimal::try_from_i128_with_scale(num.value(), num.scale().into()))
        .transpose()
        .map_err(|err| Error::Conversion(err.to_string().into()))?
    );

    to_sql!(self_,
            Decimal: (ColumnData::Numeric, {
                let unpacked = self_.unpack();

                let mut value = (((unpacked.hi as u128) << 64)
                                 + ((unpacked.mid as u128) << 32)
                                 + unpacked.lo as u128) as i128;

                if self_.is_sign_negative() {
                    value = -value;
                }

                Numeric::new_with_scale(value, self_.scale() as u8)
            });
    );
}

#[cfg(feature = "bigdecimal")]
mod bigdecimal_ {
    use super::{BigDecimal, BigInt, Numeric};
    use crate::ColumnData;
    use num_traits::ToPrimitive;
    use std::convert::TryFrom;

    from_sql!(BigDecimal: ColumnData::Numeric(ref num) => num.map(|num| {
        let int = BigInt::from(num.value());

        BigDecimal::new(int, num.scale() as i64)
    }));

    to_sql!(self_,
            BigDecimal: (ColumnData::Numeric, {
                let (int, exp) = self_.as_bigint_and_exponent();
                // SQL Server cannot store negative scales, so we have
                // to convert the number to the correct exponent
                // before storing.
                //
                // E.g. `Decimal(9, -3)` would be stored as
                // `Decimal(9000, 0)`.
                let (int, exp) = if exp < 0 {
                    self_.with_scale(0).into_bigint_and_exponent()
                } else {
                    (int, exp)
                };

                let value = int.to_i128().expect("Given BigDecimal overflowing the maximum accepted value.");

                let scale = u8::try_from(std::cmp::max(exp, 0))
                    .expect("Given BigDecimal exponent overflowing the maximum accepted scale (255).");

                Numeric::new_with_scale(value, scale)
            });
    );

    into_sql!(self_,
            BigDecimal: (ColumnData::Numeric, {
                let (int, exp) = self_.as_bigint_and_exponent();
                // SQL Server cannot store negative scales, so we have
                // to convert the number to the correct exponent
                // before storing.
                //
                // E.g. `Decimal(9, -3)` would be stored as
                // `Decimal(9000, 0)`.
                let (int, exp) = if exp < 0 {
                    self_.with_scale(0).into_bigint_and_exponent()
                } else {
                    (int, exp)
                };
                let value = int.to_i128().expect("Given BigDecimal overflowing the maximum accepted value.");

                let scale = u8::try_from(std::cmp::max(exp, 0))
                    .expect("Given BigDecimal exponent overflowing the maximum accepted scale (255).");

                Numeric::new_with_scale(value, scale)
            });
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_eq() {
        assert_eq!(
            Numeric {
                value: 100501,
                scale: 2
            },
            Numeric {
                value: 1005010,
                scale: 3
            }
        );
        assert!(
            Numeric {
                value: 100501,
                scale: 2
            } != Numeric {
                value: 10050,
                scale: 1
            }
        );
    }

    #[test]
    fn encoding_more_than_38_digits_is_a_conversion_error() {
        let limit = 10i128.pow(38);

        for (value, scale) in [
            (limit, 0),
            (limit, 37),
            (limit, 38),
            (-limit, 38),
            (i128::MAX, 0),
            (i128::MIN, 0),
        ] {
            let mut buf = BytesMut::new();
            let err = Numeric::new_with_scale(value, scale)
                .encode(&mut buf)
                .expect_err("39 digits must fail");

            assert!(matches!(err, Error::Conversion(_)), "{err:?}");
            assert!(buf.is_empty());
        }

        for (value, scale) in [(limit - 1, 0), (1 - limit, 37), (limit - 1, 38)] {
            Numeric::new_with_scale(value, scale)
                .encode(&mut BytesMut::new())
                .unwrap_or_else(|e| panic!("{value} at scale {scale}: {e}"));
        }
    }

    #[test]
    fn numeric_eq_does_not_wrap_at_scale_38() {
        let integer = Numeric::new_with_scale(3, 0);
        let wrapped = Numeric::new_with_scale(3i128.wrapping_mul(10i128.pow(38)), 38);
        assert_ne!(integer, wrapped);
        assert_ne!(wrapped, integer);
    }

    #[cfg(feature = "rust_decimal")]
    #[test]
    fn decimal_out_of_range_returns_conversion_error() {
        use crate::{ColumnData, FromSql, FromSqlOwned};

        for num in [
            Numeric::new_with_scale(1, 38),
            Numeric::new_with_scale(1 << 96, 0),
        ] {
            let data = ColumnData::Numeric(Some(num));
            assert!(matches!(
                Decimal::from_sql(&data),
                Err(Error::Conversion(_))
            ));
            assert!(matches!(
                Decimal::from_sql_owned(data),
                Err(Error::Conversion(_))
            ));
        }
    }

    #[test]
    fn numeric_to_f64() {
        assert_eq!(f64::from(Numeric::new_with_scale(57705, 2)), 577.05);
        assert_eq!(f64::from(Numeric::new_with_scale(100827, 4)), 10.0827);
        assert_eq!(
            f64::from(Numeric::new_with_scale(36_028_797_018_964_100, 2)),
            360_287_970_189_641.0
        );
    }

    #[test]
    fn numeric_to_int_dec_part() {
        let n = Numeric::new_with_scale(57705, 2);
        assert_eq!(n.int_part(), 577);
        assert_eq!(n.dec_part(), 5);
    }

    #[test]
    fn numeric_formatting() {
        let cases = [
            (Numeric::new_with_scale(123, 0), "123"),
            (Numeric::new_with_scale(12345, 2), "123.45"),
            (Numeric::new_with_scale(5, 2), "0.05"),
            (Numeric::new_with_scale(-12345, 2), "-123.45"),
            (Numeric::new_with_scale(-5, 2), "-0.05"),
            (Numeric::new_with_scale(0, 0), "0"),
            (Numeric::new_with_scale(0, 2), "0.00"),
        ];

        for (numeric, expected) in cases {
            assert_eq!(numeric.to_string(), expected);
            assert_eq!(format!("{numeric:?}"), expected);
        }
    }

    #[test]
    fn calculates_precision_correctly() {
        let n = Numeric::new_with_scale(57705, 2);
        assert_eq!(5, n.precision());
    }

    #[test]
    fn values_below_one_need_no_integer_digit() {
        let cases = [
            (Numeric::new_with_scale(0, 0), 1, 5),
            (Numeric::new_with_scale(5, 1), 1, 5),
            (Numeric::new_with_scale(-5, 2), 2, 5),
            (Numeric::new_with_scale(1, 9), 9, 5),
            (Numeric::new_with_scale(1, 19), 19, 9),
            (Numeric::new_with_scale(1, 28), 28, 13),
            (Numeric::new_with_scale(1, 37), 37, 17),
            (Numeric::new_with_scale(1, 38), 38, 17),
        ];

        for (numeric, precision, len) in cases {
            assert_eq!(numeric.precision(), precision, "{numeric:?}");
            assert_eq!(numeric.len(), len, "{numeric:?}");
        }
    }

    #[test]
    #[cfg(feature = "bigdecimal")]
    fn no_overflowing_pow() {
        use crate::{ColumnData, ToSql};
        use bigdecimal::FromPrimitive;

        let dec = BigDecimal::new(BigInt::from_i8(1).unwrap(), -20);
        let res = dec.to_sql();

        assert_eq!(
            ColumnData::Numeric(Some(Numeric::new_with_scale(100000000000000000000i128, 0))),
            res
        );
    }
}
