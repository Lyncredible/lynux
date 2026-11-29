//! Pipes and FIFOs (implemented with the scheduler in task 06).
use crate::errno::*;
use crate::fs::{Node, tmpfs::TmpNode};
use alloc::sync::Arc;

pub fn open_fifo(_n: &Arc<TmpNode>, _flags: u32) -> KResult<Arc<dyn Node>> {
    Err(ENXIO)
}
