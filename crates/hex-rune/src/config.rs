#[cfg(target_arch = "arm64ec")]
use crate::runtime::peb;
#[cfg(target_arch = "arm64ec")]
use alloc::{string::String, vec::Vec};

#[derive(Clone, Copy)]
pub struct Config {
    pub hot: bool,
    pub v2: bool,
    pub chain: bool,
    pub ibc: bool,
    pub indirect_pic: bool,
    pub cache: bool,
    #[cfg_attr(not(target_arch = "arm64ec"), allow(dead_code))]
    pub single_thread: bool,
    pub profile: bool,
    #[allow(dead_code)]
    pub strict_tso: bool,
    pub strict_fp_nan: bool,
    #[cfg_attr(not(target_arch = "arm64ec"), allow(dead_code))]
    pub crt_intrinsics: bool,
    /// Opt-in Two-Tier JIT mode (`HEX_TIERED=1`): Tier-1 fast baseline compile + hot promotion to Tier-2.
    #[cfg_attr(not(target_arch = "arm64ec"), allow(dead_code))]
    pub tiered: bool,
    /// Tier-1 -> Tier-2 visit promotion threshold (`HEX_TIER2_THRESHOLD=<N>`, default 128).
    #[cfg_attr(not(target_arch = "arm64ec"), allow(dead_code))]
    pub tier2_threshold: i32,
    pub host_arm64_features: crate::cpu::HostArm64Features,
    pub charm: hex_charm::CharmConfig,
    pub mb: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EngineMode {
    V2,
    Stage3a,
    Spell,
}

impl Config {
    pub(crate) fn base(host_arm64_features: crate::cpu::HostArm64Features) -> Self {
        Self {
            hot: false,
            v2: false,
            chain: true,
            ibc: true,
            indirect_pic: true,
            cache: true,
            single_thread: true,
            profile: false,
            strict_tso: false,
            strict_fp_nan: false,
            crt_intrinsics: true,
            tiered: false,
            tier2_threshold: 128,
            host_arm64_features,
            charm: Default::default(),
            mb: 64,
        }
    }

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

pub(crate) fn parse_engine(raw: &str) -> Result<EngineMode, &str> {
    match raw {
        "" | "v2" => Ok(EngineMode::V2),
        "stage3a" => Ok(EngineMode::Stage3a),
        "stage2" | "spell" => Ok(EngineMode::Spell),
        _ => Err(raw),
    }
}

pub(crate) fn parse_loop_align(raw: &str) -> Result<u8, &str> {
    match raw {
        "" | "0" => Ok(0),
        "16" => Ok(16),
        "32" => Ok(32),
        _ => Err(raw),
    }
}

pub(crate) fn apply_engine<'a>(
    mut cfg: Config,
    mut v2: Config,
    raw: &'a str,
    img_base: u64,
    gs_is_x18: bool,
) -> Result<(Config, bool), &'a str> {
    match parse_engine(raw)? {
        EngineMode::V2 => {
            v2.charm.has_lrcpc = cfg.host_arm64_features.has_lrcpc();
            v2.charm.has_lrcpc2 = cfg.host_arm64_features.has_lrcpc2();
            v2.charm.has_lse = cfg.host_arm64_features.has_lse();
            v2.charm.has_lse2 = cfg.host_arm64_features.has_lse2();
            v2.charm.has_crc32 = cfg.host_arm64_features.has_crc32();
            v2.charm.has_crypto = cfg.host_arm64_features.has_crypto();
            v2.charm.strict_fp_nan = cfg.strict_fp_nan;
            v2.charm.gs_is_x18 = gs_is_x18;
            v2.charm.escape_tso = true;
            v2.charm.indirect_pic = v2.indirect_pic && v2.ibc && v2.chain && !v2.hot;
            v2.charm.max_trace_blocks = 8;
            v2.charm.max_trace_insns = 96;
            v2.charm.img_anchor = if img_base >= 0x1_0000 {
                img_base.wrapping_add(0x00a0_0000) & !0xfff
            } else {
                0
            };
            Ok((
                Config {
                    v2: true,
                    mb: cfg.mb,
                    profile: cfg.profile,
                    ..v2
                },
                true,
            ))
        }
        EngineMode::Spell => {
            cfg.chain = false;
            cfg.ibc = false;
            cfg.charm.dead_flags = false;
            cfg.charm.reg_pinning = false;
            cfg.charm.trace_fusion = false;
            cfg.mb = 0;
            Ok((cfg, true))
        }
        EngineMode::Stage3a => Ok((cfg, false)),
    }
}

#[cfg(target_arch = "arm64ec")]
use core::sync::atomic::{AtomicPtr, Ordering};
#[cfg(target_arch = "arm64ec")]
static CONFIG: AtomicPtr<Config> = AtomicPtr::new(core::ptr::null_mut());
#[cfg(target_arch = "arm64ec")]
pub fn get() -> Config {
    unsafe { *CONFIG.load(Ordering::Acquire) }
}

#[cfg(target_arch = "arm64ec")]
pub fn init() {
    let mut cfg = Config::base(crate::cpu::probe_host());
    let mut v2 = cfg;
    let mut engine = String::new();
    let mut path = Vec::new();
    let mut cache_dir = Vec::new();
    let mut jit_map_path = Vec::new();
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
                "HEX_JIT_MAP" => {
                    jit_map_path.clear();
                    jit_map_path.extend_from_slice(val);
                }
                "HEX_CODE_CACHE_MB" => {
                    if let Ok(mb) = String::from_utf16_lossy(val).parse::<usize>() {
                        explicit_budget = true;
                        cfg.mb = mb.min(usize::MAX >> 20);
                    }
                }
                "HEX_LOOP_ALIGN" => {
                    let s = String::from_utf16_lossy(val);
                    if let Ok(align) = parse_loop_align(s.as_str()) {
                        v2.charm.loop_align = align;
                        cfg.charm.loop_align = align;
                    }
                }
                "HEX_TIER2_THRESHOLD" => {
                    if let Ok(n) = String::from_utf16_lossy(val).parse::<i32>() {
                        let clamped = n.clamp(1, 1_000_000);
                        v2.tier2_threshold = clamped;
                        cfg.tier2_threshold = clamped;
                    }
                }
                _ if !flag && val != [48] => continue,
                "HEX_CACHE" => {
                    v2.cache = flag;
                    cfg.cache = flag;
                    explicit_cache = flag;
                }
                "HEX_V2_HOT" => v2.hot = flag,
                "HEX_STRICT_TSO" => {
                    v2.strict_tso = flag;
                    cfg.strict_tso = flag;
                }
                "HEX_STRICT_NAN" => {
                    v2.strict_fp_nan = flag;
                    cfg.strict_fp_nan = flag;
                }
                "HEX_FP_WIDEN" => {
                    v2.charm.fp_widen = flag;
                    cfg.charm.fp_widen = flag;
                }
                "HEX_TIERED" => {
                    v2.tiered = flag;
                    cfg.tiered = flag;
                }
                "HEX_SINGLE_THREAD" => v2.single_thread = flag,
                "HEX_CRT_INTRINSICS" => {
                    v2.crt_intrinsics = flag;
                    cfg.crt_intrinsics = flag;
                }
                "HEX_V2_DIAG_UNSAFE_NO_BARRIERS" => v2.charm.v2_diag_no_barriers = flag,
                "HEX_V2_CHAIN" => v2.chain = flag,
                "HEX_V2_INLINE_IBC" => v2.ibc = flag,
                "HEX_INDIRECT_PIC" => {
                    v2.indirect_pic = flag;
                    cfg.indirect_pic = flag;
                }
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
    let img_base = unsafe { *((peb() + 0x10) as *const u64) };
    let clear_pack = match apply_engine(cfg, v2, engine.as_str(), img_base, cfg!(target_arch = "arm64ec")) {
        Ok((resolved, clear)) => {
            cfg = resolved;
            clear
        }
        Err(bad) => crate::runtime::fatal(format_args!("unknown HEX_ENGINE {bad}")),
    };
    if clear_pack {
        path.clear();
    }
    if cfg.v2 && cfg.charm.v2_diag_no_barriers && (cfg.profile || cfg!(feature = "trace")) {
        crate::runtime::log(format_args!(
            "WARNING: HEX_V2_DIAG_UNSAFE_NO_BARRIERS=1 (diagnostic only, not TSO-safe)"
        ));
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
    if !jit_map_path.is_empty() {
        crate::jit_map::init(&jit_map_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_engine_defaults_to_v2() {
        let base = Config::base(crate::cpu::HostArm64Features::default());
        let (cfg, clear_pack) = apply_engine(base, base, "", 0x1_4000_0000, true).unwrap();
        assert_eq!(parse_engine(""), Ok(EngineMode::V2));
        assert!(!cfg.hot);
        assert!(cfg.v2);
        assert!(cfg.cache);
        assert!(cfg.indirect_pic);
        assert!(cfg.charm.indirect_pic);
        assert!(cfg.charm.escape_tso);
        assert_eq!(cfg.charm.max_trace_blocks, 8);
        assert_eq!(cfg.charm.max_trace_insns, 96);
        assert_eq!(cfg.mb, 64);
        assert!(clear_pack);
    }

    #[test]
    fn explicit_engine_modes_and_rejection() {
        let base = Config::base(crate::cpu::HostArm64Features::default());

        let (v2, clear_v2) = apply_engine(base, base, "v2", 0x1_4000_0000, true).unwrap();
        assert!(v2.v2 && clear_v2);

        let (s3, clear_s3) = apply_engine(base, base, "stage3a", 0x1_4000_0000, true).unwrap();
        assert!(!s3.v2 && !s3.spell() && !clear_s3);

        for name in ["spell", "stage2"] {
            let (sp, clear_sp) = apply_engine(base, base, name, 0x1_4000_0000, true).unwrap();
            assert!(!sp.v2 && sp.spell() && sp.legacy() && clear_sp);
        }

        assert_eq!(parse_engine("bogus"), Err("bogus"));
        assert!(apply_engine(base, base, "bogus", 0, true).is_err());

        let mut no_pic = base;
        no_pic.indirect_pic = false;
        let (v2_off, _) = apply_engine(base, no_pic, "v2", 0x1_4000_0000, true).unwrap();
        assert!(!v2_off.charm.indirect_pic);

        let mut no_chain = base;
        no_chain.chain = false;
        let (v2_nc, _) = apply_engine(base, no_chain, "v2", 0x1_4000_0000, true).unwrap();
        assert!(!v2_nc.charm.indirect_pic);

        let mut hot = base;
        hot.hot = true;
        let (v2_hot, _) = apply_engine(base, hot, "v2", 0x1_4000_0000, true).unwrap();
        assert!(!v2_hot.charm.indirect_pic);
    }

    #[test]
    fn loop_align_parsing_accepts_valid_and_rejects_invalid() {
        assert_eq!(parse_loop_align(""), Ok(0));
        assert_eq!(parse_loop_align("0"), Ok(0));
        assert_eq!(parse_loop_align("16"), Ok(16));
        assert_eq!(parse_loop_align("32"), Ok(32));
        assert_eq!(parse_loop_align("64"), Err("64"));
        assert_eq!(parse_loop_align("8"), Err("8"));
        assert_eq!(parse_loop_align("abc"), Err("abc"));
        let base = Config::base(crate::cpu::HostArm64Features::default());
        assert_eq!(base.charm.loop_align, 0);
    }
}
