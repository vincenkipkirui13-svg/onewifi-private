//! Isolated compile/API probe for the candidate netstack.
//! This crate is not linked into the Android app or production gateway.

pub fn build_tcp_udp_stack() -> std::io::Result<()> {
    let (_stack, runner, udp, tcp) = netstack_smoltcp::StackBuilder::default()
        .stack_buffer_size(64)
        .udp_buffer_size(8)
        .tcp_buffer_size(8)
        .tcp_recv_buffer_size(16 * 1024)
        .tcp_send_buffer_size(16 * 1024)
        .enable_udp(true)
        .enable_tcp(true)
        .enable_icmp(false)
        .mtu(1280)
        .build()?;

    if runner.is_none() || udp.is_none() || tcp.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            "candidate did not create the requested TCP/UDP interfaces",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_builds_bounded_tcp_udp_stack() {
        build_tcp_udp_stack().expect("candidate TCP/UDP stack should initialize");
    }

    #[test]
    fn candidate_rejects_icmp_without_tcp_runner() {
        let result = netstack_smoltcp::StackBuilder::default()
            .enable_icmp(true)
            .enable_tcp(false)
            .build();
        assert!(result.is_err(), "ICMP without TCP runner must be rejected");
    }
}
