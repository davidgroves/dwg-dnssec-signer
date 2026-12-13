use anyhow::Result;

pub trait Signer: Send + Sync {
    fn algorithm(&self) -> u8;
    fn key_tag(&self) -> u16;
    fn flags(&self) -> u16;
    fn public_key_bytes(&self) -> &[u8];
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;
    fn is_sep(&self) -> bool {
        self.flags() & 0x0001 != 0
    }
}

pub trait Verifier: Send + Sync {
    fn algorithm(&self) -> u8;
    fn key_tag(&self) -> u16;
    fn public_key_bytes(&self) -> &[u8];
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()>;
}
