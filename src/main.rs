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
    if cli.setup_autocomplete {
        if cli.command.is_some() {
            anyhow::bail!("--setup-autocomplete cannot be combined with a subcommand");
        }
        return dwg_dnssec_signer::cli::complete::setup();
    }
    match cli.command {
        Some(Commands::Sign(args)) => dwg_dnssec_signer::cli::sign::run(args),
        Some(Commands::Verify(args)) => dwg_dnssec_signer::cli::verify::run(args),
        Some(Commands::Keygen(args)) => dwg_dnssec_signer::cli::keygen::run(args),
        Some(Commands::Ds(args)) => dwg_dnssec_signer::cli::ds::run(args),
        Some(Commands::Settime(args)) => dwg_dnssec_signer::cli::settime::run(args),
        Some(Commands::Rollover(args)) => dwg_dnssec_signer::cli::rollover::run(args),
        Some(Commands::Ksk(args)) => dwg_dnssec_signer::cli::ksk::run(args),
        Some(Commands::Genzone(args)) => dwg_dnssec_signer::cli::genzone::run(args),
        None => unreachable!("clap requires a subcommand or --setup-autocomplete"),
    }
}
