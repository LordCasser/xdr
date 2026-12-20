//! 声明式内核 BPF-LSM 安全策略纯计算底座：领域模型、防自锁静态编译器、C/Rust 对齐二进制 ABI 与 1:1 有状态仿真器。
//!
//! 零内核加载与网络运行时副作用，供主机探针（`planes/host/agent`）与控制面（`master/`）在编译期与下发前共同复用。

pub mod abi;
pub mod compiler;
pub mod evaluator;
pub mod model;

pub use compiler::CompiledPolicy;
pub use model::{LsmPolicy, ProtectionMode};
