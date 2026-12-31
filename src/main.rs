use anyhow::Result;
use clap::Parser;
use dwg_dnssec_signer::cli::{Cli, Commands};

// Many threads allocate owner blocks that other threads free (prefetch ->
// merge -> segment workers). glibc's per-thread arenas bloat RSS badly under
// that pattern; jemalloc keeps it bounded.
#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Sign(args) => dwg_dnssec_signer::cli::sign::run(args),
        Commands::Verify(args) => dwg_dnssec_signer::cli::verify::run(args),
        Commands::Checkzone(args) => dwg_dnssec_signer::cli::checkzone::run(args),
        Commands::Keygen(args) => dwg_dnssec_signer::cli::keygen::run(args),
        Commands::Ds(args) => dwg_dnssec_signer::cli::ds::run(args),
        Commands::Settime(args) => dwg_dnssec_signer::cli::settime::run(args),
        Commands::Revoke(args) => dwg_dnssec_signer::cli::revoke::run(args),
        Commands::Nsec3Hash(args) => dwg_dnssec_signer::cli::nsec3_hash::run(args),
        Commands::TsigKeygen(args) => dwg_dnssec_signer::cli::tsig_keygen::run(args),
        Commands::Rollover(args) => dwg_dnssec_signer::cli::rollover::run(args),
        Commands::Ksk(args) => dwg_dnssec_signer::cli::ksk::run(args),
        Commands::Keys(args) => dwg_dnssec_signer::cli::keys::run(args),
        Commands::Genzone(args) => dwg_dnssec_signer::cli::genzone::run(args),
        Commands::Completion => dwg_dnssec_signer::cli::complete::setup(),
    }
}
