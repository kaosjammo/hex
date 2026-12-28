//! Fixed pins for a whole trace, including joins, helper exits and back edges.
use crate::trace::{Trace, conditional};
use iced_x86::{InstructionInfoFactory, OpAccess};

pub const HOST_REGS: [u8; 6] = [20, 21, 22, 25, 26, 27];

pub(crate) fn allocate(trace: &Trace) -> [u8; 16] {
    let mut score = [0usize; 16];
    let mut info = InstructionInfoFactory::new();
    for (k, i) in trace.insns.iter().enumerate() {
        for r in info.info(i).used_registers() {
            if r.register().is_gpr() {
                let rw = matches!(r.access(), OpAccess::ReadWrite | OpAccess::ReadCondWrite);
                score[r.register().full_register().number()] += 1 + usize::from(rw);
            }
        }
        // The back edge's counter can be the loop's only GPR access.
        if conditional(i) && trace.target(i).is_some_and(|t| t <= k) {
            for body in &trace.insns[trace.target(i).unwrap()..=k] {
                for r in info.info(body).used_registers() {
                    if r.register().is_gpr() {
                        score[r.register().full_register().number()] += 3;
                    }
                }
            }
        }
    }
    let mut pins = [0; 16];
    let mut order: [usize; 16] = core::array::from_fn(|i| i);
    order.sort_unstable_by_key(|&g| (core::cmp::Reverse(score[g]), g));
    for (g, h) in order.into_iter().zip(HOST_REGS) {
        if score[g] < 3 {
            break;
        }
        pins[g] = h;
    }
    pins
}
