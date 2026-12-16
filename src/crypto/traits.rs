use anyhow::Result;

pub trait Signer: Send + Sync {
    fn algorithm(&self) -> u8;
    fn key_tag(&self) -> u16;
    fn flags(&self) -> u16;
    fn public_key_bytes(&self) -> &[u8];
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;
    /// Sign many messages. Default: one `sign` per message.
    /// MTL overrides this to share one underlying signature across the batch.
    fn sign_batch(&self, messages: &[&[u8]]) -> Result<Vec<Vec<u8>>> {
        messages.iter().map(|m| self.sign(m)).collect()
    }
    fn is_sep(&self) -> bool {
        self.flags() & 0x0001 != 0
    }
    /// Air-gapped KSK stub (`Engine: offline`): never holds private material
    /// and cannot produce signatures on this host.
    fn is_offline(&self) -> bool {
        false
    }
}

pub trait Verifier: Send + Sync {
    fn algorithm(&self) -> u8;
    fn key_tag(&self) -> u16;
    fn public_key_bytes(&self) -> &[u8];
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()>;
}
