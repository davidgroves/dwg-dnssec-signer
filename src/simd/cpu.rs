use std::sync::LazyLock;

/// Detected CPU features. AWS-LC handles its own crypto dispatch.
#[derive(Debug, Clone, Copy, Default)]
pub struct CpuFeatures {
    pub neon: bool,
    pub avx2: bool,
    pub avx512f: bool,
    pub avx512bw: bool,
    pub sha_ni: bool,
    pub pclmulqdq: bool,
    pub gfni: bool,
}

impl CpuFeatures {
    pub fn detect() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            Self {
                neon: false,
                avx2: is_x86_feature_detected!("avx2"),
                avx512f: is_x86_feature_detected!("avx512f"),
                avx512bw: is_x86_feature_detected!("avx512bw"),
                sha_ni: is_x86_feature_detected!("sha"),
                pclmulqdq: is_x86_feature_detected!("pclmulqdq"),
                gfni: is_x86_feature_detected!("gfni"),
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            Self {
                #[cfg(target_arch = "aarch64")]
                neon: std::arch::is_aarch64_feature_detected!("neon"),
                ..Self::default()
            }
        }
    }
}

pub static CPU: LazyLock<CpuFeatures> = LazyLock::new(CpuFeatures::detect);
