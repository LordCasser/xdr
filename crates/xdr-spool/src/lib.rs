//! 跨防护面共享的事件优先级双通道、85%/15% 高危预留本地磁盘缓存（Spool）与防时钟回拨幂等回执簿（Receipts）。
//!
//! 纯存储与内存队列底座，不依赖具体 gRPC 传输或操作系统采集实现，供主机层、应用层、网络层与云原生探针共同复用。

pub mod priority;
pub mod receipts;
pub mod spool;

pub use priority::{
    CRITICAL_CHANNEL_CAPACITY, LOW_PRIORITY_RESERVE_SLOTS, NORMAL_CHANNEL_CAPACITY, Priority,
    PriorityReceiver, PrioritySender,
};
pub use receipts::{ReceiptHealth, Receipts};
pub use spool::{Batch, Spool};
