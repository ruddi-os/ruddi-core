//! RuDDI DHCPv4 server (plan section 5.2).
//!
//! * [`packet`], [`frame`]: messages and headers as bytes. No I/O.
//! * [`engine`]: decides what to answer; owns the leases. No I/O.
//! * [`leases`]: the lease table and its file.
//! * [`guard`]: per interface, when to serve: address present, cable in, no
//!   other DHCP server. No I/O.
//! * [`names`]: device names for the local domain.
//! * [`iface`]: which interface a scope means, and its state.
//! * [`net`]: the sockets; [`ntp`]: does this device serve good time?
//! * [`control`]: the status socket; [`diag`]: problems for `ruddi-sysd`.
//! * [`daemon`]: the main loop around all that.

pub mod control;
pub mod daemon;
pub mod diag;
pub mod engine;
pub mod frame;
pub mod guard;
pub mod iface;
pub mod leases;
pub mod names;
pub mod net;
pub mod ntp;
pub mod packet;
