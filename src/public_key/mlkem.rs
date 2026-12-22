//! Raw ML-KEM encapsulation keys (`ek`), with lengths from FIPS 203, Table 3.

use crate::{
    algorithm::{MLKEM512_ALG_ID, MLKEM768_ALG_ID, MLKEM1024_ALG_ID},
    error::Error,
};

pub(super) const MLKEM512_PUBKEY_SIZE: usize = 800;
pub(super) const MLKEM768_PUBKEY_SIZE: usize = 1184;
pub(super) const MLKEM1024_PUBKEY_SIZE: usize = 1568;

/// ML-KEM-512 encapsulation key bytes, pending the FIPS 203 Section 7.2 check.
pub struct MlKem512PublicKey(Box<[u8; MLKEM512_PUBKEY_SIZE]>);

/// ML-KEM-768 encapsulation key bytes, pending the FIPS 203 Section 7.2 check.
pub struct MlKem768PublicKey(Box<[u8; MLKEM768_PUBKEY_SIZE]>);

/// ML-KEM-1024 encapsulation key bytes, pending the FIPS 203 Section 7.2 check.
pub struct MlKem1024PublicKey(Box<[u8; MLKEM1024_PUBKEY_SIZE]>);

macro_rules! impl_mlkem_public_key {
    ($name:ident, $size:expr, $alg:expr) => {
        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                self.0.as_slice()
            }
        }

        impl TryFrom<&[u8]> for $name {
            type Error = Error;

            fn try_from(slice: &[u8]) -> Result<Self, Error> {
                let key: &[u8; $size] = slice.try_into().map_err(|_| Error::Length {
                    actual: slice.len(),
                    expected: $size,
                })?;
                Ok(Self(Box::new(*key)))
            }
        }

        impl_encodable!(public_key_scheme, $name, $alg);
    };
}

impl_mlkem_public_key!(MlKem512PublicKey, MLKEM512_PUBKEY_SIZE, MLKEM512_ALG_ID);
impl_mlkem_public_key!(MlKem768PublicKey, MLKEM768_PUBKEY_SIZE, MLKEM768_ALG_ID);
impl_mlkem_public_key!(MlKem1024PublicKey, MLKEM1024_PUBKEY_SIZE, MLKEM1024_ALG_ID);
