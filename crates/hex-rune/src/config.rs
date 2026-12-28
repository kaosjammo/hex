use crate::runtime::peb;
use alloc::{string::String, vec::Vec};

#[derive(Clone, Copy)]
pub struct Config {
    pub hot: bool,
    pub v2: bool,
    pub chain: bool,
    pub ibc: bool,
    pub cache: bool,
    pub profile: bool,
    pub host_arm64_features: crate::cpu::HostArm64Features,
    pub charm: hex_charm::CharmConfig,
    pub mb: usize,
}

impl Config {
    pub fn spell(self) -> bool {
        !self.v2
            && !self.chain
            && !self.charm.dead_flags
            && !self.charm.reg_pinning
            && !self.charm.trace_fusion
    }
    pub fn legacy(self) -> bool {
        self.spell() && !self.ibc && self.mb == 0
    }
}

// ProcessInit precedes all guest threads. Immutable from that point.
use core::sync::atomic::{AtomicPtr, Ordering};
static CONFIG: AtomicPtr<Config> = AtomicPtr::new(core::ptr::null_mut());
pub fn get() -> Config {
    unsafe { *CONFIG.load(Ordering::Acquire) }
}

pub fn init() {
    let mut cfg = Config {
        hot: false,
        v2: false,
        chain: true,
        ibc: true,
        cache: true,
        profile: false,
        host_arm64_features: crate::cpu::probe_host(),
        charm: Default::default(),
        mb: 64,
    };
    let mut v2 = cfg;
    let mut engine = String::new();
    let mut path = Vec::new();
    let mut cache_dir = Vec::new();
    let mut explicit_cache = false;
    let mut explicit_budget = false;
    unsafe {
        let params = *((peb() + 0x20) as *const usize);
        let mut p = *((params + 0x80) as *const *const u16);
        while !p.is_null() && *p != 0 {
            let start = p;
            while *p != 0 {
                p = p.add(1);
            }
            let line = core::slice::from_raw_parts(start, p.offset_from(start) as usize);
            p = p.add(1);
            let Some(eq) = line.iter().position(|&c| c == 61) else {
                continue;
            };
            let key = String::from_utf16_lossy(&line[..eq]);
            let val = &line[eq + 1..];
            let flag = val == [49];
            match key.as_str() {
                "HEX_ENGINE" => engine = String::from_utf16_lossy(val),
                "HEX_GRIMOIRE" => path.extend_from_slice(val),
                "HEX_CACHE_DIR" => {
                    cache_dir.clear();
                    cache_dir.extend_from_slice(val);
                }
                "HEX_CODE_CACHE_MB" => {
                    if let Ok(mb) = String::from_utf16_lossy(val).parse::<usize>() {
                        explicit_budget = true;
                        cfg.mb = mb.min(usize::MAX >> 20);
                    }
                }
                _ if !flag && val != [48] => continue,
                "HEX_CACHE" => {
                    v2.cache = flag;
                    cfg.cache = flag;
                    explicit_cache = flag;
                }
                "HEX_V2_HOT" => v2.hot = flag,
                "HEX_V2_DIAG_UNSAFE_NO_BARRIERS" => v2.charm.v2_diag_no_barriers = flag,
                "HEX_V2_CHAIN" => v2.chain = flag,
                "HEX_V2_INLINE_IBC" => v2.ibc = flag,
                "HEX_V2_DEADFLAGS" => v2.charm.dead_flags = flag,
                "HEX_V2_TRACE" => v2.charm.trace_fusion = flag,
                "HEX_CHARM_CHAIN" => cfg.chain = flag,
                "HEX_CHARM_IBC" => cfg.ibc = flag,
                "HEX_CHARM_REGPIN" => cfg.charm.reg_pinning = flag,
                "HEX_CHARM_DEADFLAGS" => cfg.charm.dead_flags = flag,
                "HEX_CHARM_TRACE" => cfg.charm.trace_fusion = flag,
                "HEX_PROFILE" => cfg.profile = flag,
                _ => {}
            }
        }
    }
    match engine.as_str() {
        "v2" => {
            v2.charm.has_lrcpc = cfg.host_arm64_features.has_lrcpc();
            v2.charm.has_lrcpc2 = cfg.host_arm64_features.has_lrcpc2();
            v2.charm.has_lse = cfg.host_arm64_features.has_lse();
            v2.charm.has_lse2 = cfg.host_arm64_features.has_lse2();
            v2.charm.has_crc32 = cfg.host_arm64_features.has_crc32();
            v2.charm.gs_is_x18 = cfg!(target_arch = "arm64ec");
            v2.charm.escape_tso = true;
            v2.charm.max_trace_blocks = 8;
            v2.charm.max_trace_insns = 96;
            let img_base = unsafe { *((peb() + 0x10) as *const u64) };
            v2.charm.img_anchor = if img_base >= 0x1_0000 {
                img_base.wrapping_add(0x00a0_0000) & !0xfff
            } else {
                0
            };
            cfg = Config {
                v2: true,
                mb: cfg.mb,
                profile: cfg.profile,
                ..v2
            };
            if cfg.charm.v2_diag_no_barriers && (cfg.profile || cfg!(feature = "trace")) {
                crate::runtime::log(format_args!(
                    "WARNING: HEX_V2_DIAG_UNSAFE_NO_BARRIERS=1 (diagnostic only, not TSO-safe)"
                ));
            }
            path.clear();
        }
        "stage2" => {
            cfg.chain = false;
            cfg.ibc = false;
            cfg.charm.dead_flags = false;
            cfg.charm.reg_pinning = false;
            cfg.charm.trace_fusion = false;
            cfg.mb = 0;
            path.clear();
        }
        "stage3a" | "" => {}
        _ => crate::runtime::fatal(format_args!("unknown HEX_ENGINE {engine}")),
    }
    if cfg.spell() && !cfg.ibc && path.is_empty() && !explicit_budget {
        cfg.mb = 0;
    }
    if !cfg.legacy() {
        if cfg.mb == 0 {
            cfg.mb = 64;
        }
        hex_ward::on_epoch_reset(hex_curse::reclaim_before_epoch);
        hex_ward::set_budget_bytes(cfg.mb.max(1) << 20);
    }
    CONFIG.store(
        alloc::boxed::Box::into_raw(alloc::boxed::Box::new(cfg)),
        Ordering::Release,
    );
    if !path.is_empty() {
        crate::pack::init(&path);
    }
    if cfg.v2 && cfg.cache && !cfg.hot {
        crate::grimoire_v2::init(cfg, &cache_dir, explicit_cache);
    }
}
