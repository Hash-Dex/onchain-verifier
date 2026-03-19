use sequora_prover_circuits::executor::{order_book::OrderBook, record::ExecutionTrace};
use std::{cell::RefCell, rc::Rc};
use alloy_primitives::keccak256;

fn main() {
    let record = Rc::new(RefCell::new(ExecutionTrace::new()));
    let order_book = OrderBook::new(Rc::clone(&record));
    let state = order_book.state();
    let felts = state.to_felts();
    
    // Convert M31 felts to u32 and pack into bytes
    let mut packed = Vec::with_capacity(felts.len() * 4);
    for felt in felts {
        // Note: felt.0 is the underlying u32 value of the M31 field element
        packed.extend_from_slice(&felt.0.to_be_bytes()); // uint32 in Solidity is BE 4 bytes
    }
    
    let hash = keccak256(&packed);
    println!("0x{}", hex::encode(hash));
}
