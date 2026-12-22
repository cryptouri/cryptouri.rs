//! ML-KEM seeds in the input order of FIPS 203, Algorithm 16.

use crate::{
    algorithm::{MLKEM512_ALG_ID, MLKEM768_ALG_ID, MLKEM1024_ALG_ID},
    error::Error,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// All three parameter sets use two consecutive 32-byte inputs, `d` and `z`.
pub(super) const MLKEM_SEED_SIZE: usize = 64;

/// ML-KEM-512 key generation seed (`d || z`).
#[derive(Clone)]
pub struct MlKem512Seed(Box<[u8; MLKEM_SEED_SIZE]>);

/// ML-KEM-768 key generation seed (`d || z`).
#[derive(Clone)]
pub struct MlKem768Seed(Box<[u8; MLKEM_SEED_SIZE]>);

/// ML-KEM-1024 key generation seed (`d || z`).
#[derive(Clone)]
pub struct MlKem1024Seed(Box<[u8; MLKEM_SEED_SIZE]>);

macro_rules! impl_mlkem_seed {
    ($name:ident, $alg:expr) => {
        impl AsRef<[u8; MLKEM_SEED_SIZE]> for $name {
            fn as_ref(&self) -> &[u8; MLKEM_SEED_SIZE] {
                &self.0
            }
        }

        impl TryFrom<&[u8]> for $name {
            type Error = Error;

            fn try_from(slice: &[u8]) -> Result<Self, Error> {
                super::boxed_key(slice).map(Self)
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                self.0.zeroize();
            }
        }

        impl ZeroizeOnDrop for $name {}

        impl_encodable!(secret_key_scheme, $name, $alg);
    };
}

impl_mlkem_seed!(MlKem512Seed, MLKEM512_ALG_ID);
impl_mlkem_seed!(MlKem768Seed, MLKEM768_ALG_ID);
impl_mlkem_seed!(MlKem1024Seed, MLKEM1024_ALG_ID);
