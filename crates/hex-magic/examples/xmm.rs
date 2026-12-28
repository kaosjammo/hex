//! Static operand census over the executable's .text section.
use iced_x86::{Decoder, DecoderOptions, OpKind, Register};
use object::{Object, ObjectSection};

fn main() {
    let bytes = std::fs::read(std::env::args_os().nth(1).expect("PE path")).unwrap();
    let pe = object::File::parse(bytes.as_slice()).unwrap();
    let section = pe.section_by_name(".text").unwrap();
    let mut counts = [0u64; 16];
    for i in Decoder::new(64, section.data().unwrap(), DecoderOptions::NONE) {
        for op in 0..i.op_count() {
            if i.op_kind(op) == OpKind::Register {
                let reg = i.op_register(op);
                if (Register::XMM0..=Register::XMM15).contains(&reg) {
                    counts[reg as usize - Register::XMM0 as usize] += 1;
                }
            }
        }
    }
    println!("{counts:?} total {}", counts.iter().sum::<u64>());
}
