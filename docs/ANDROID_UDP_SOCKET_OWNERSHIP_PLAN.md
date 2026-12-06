# ONEWIFI Android UDP socket ownership plan

Status: implementation plan only. No socket handoff or forwarding is enabled.

## Findings confirmed against Android API documentation

- `Network.bindSocket(FileDescriptor)` is available from API 23. This app has minSdk 26, so the API is available on every supported Android version. It must be called while the socket is not connected.
- `ParcelFileDescriptor.fromDatagramSocket(DatagramSocket)` is available from API 14. On API 26–28 it does not reliably duplicate the underlying descriptor. Android documents the compatibility pattern of calling `.dup()` on the returned descriptor before the original socket can be closed or collected.
- `ParcelFileDescriptor.getFd()` returns a borrowed descriptor; callers must not close it or pass it to code that assumes ownership. `detachFd()` is the explicit ownership-transfer operation: native code becomes responsible for closing that descriptor.
- `VpnService.protect(DatagramSocket)` / `protect(int)` returns a boolean. A false result must abort startup before the socket is used.
- Android documents that only one VPN connection can be active at a time. Starting ONEWIFI's home-side VPN service must not silently compete with ONEWIFI's WireGuard GoBackend remote-client tunnel or another VPN app.

## Proposed socket handoff

1. The Android home-side service obtains the currently validated Wi-Fi `Network` from `HomeWifiNetworkSelector`.
2. It creates one unconnected `DatagramSocket(null)`.
3. The owning, prepared `VpnService` protects that socket. If protection returns false, close it and fail startup.
4. While still unconnected, bind the socket to the selected Wi-Fi `Network`; any exception closes the socket and fails startup.
5. Bind the configured UDP port on the Android-created socket.
6. Create a `ParcelFileDescriptor` from the datagram socket and duplicate it. The duplicate is bound to the same socket description. On API 26–28 this explicit duplicate avoids the documented descriptor lifetime issue.
7. Transfer the duplicate's descriptor with `detachFd()` to JNI. From that point, native code owns exactly one descriptor and must close it exactly once after the Tokio listener has stopped. Kotlin must not close the detached descriptor.
8. Rust validates the descriptor, marks it nonblocking, wraps it as `std::net::UdpSocket`, then converts it with `tokio::net::UdpSocket::from_std`. The listener must no longer call `UdpSocket::bind`.
9. On every failure before transfer, Kotlin closes all resources it still owns. On every failure after transfer, Rust closes the descriptor. Stop must unblock the listener and complete before native destruction.

## Mandatory design gates before implementation

- Verify on supported Android versions that the prepared ONEWIFI `VpnService` can protect the home gateway socket without establishing a competing TUN interface. Do not assume this lifecycle works merely because the API exists.
- Keep Home Gateway and Remote Client roles mutually exclusive on a device. Android permits only one active VPN connection; do not start the home service while the GoBackend client tunnel is active.
- If the platform cannot provide a prepared service instance that safely protects this socket without a conflicting VPN interface, do not bypass the restriction. Revisit the home-gateway transport architecture instead.
- Monitor Wi-Fi loss, validation loss, and network replacement. Close the native listener and fail closed; do not silently fall back to cellular or an arbitrary default network.
- Add host tests for invalid descriptors, startup failure, shutdown, and exactly-once ownership. Add Android instrumentation tests for protect/bind ordering and API 26–28 descriptor lifetime. A real-device test is required before any forwarding claim.

## Explicitly out of scope

This handoff only supplies the existing WireGuard UDP listener with an Android-created, protected, Wi-Fi-bound socket. It does not implement IP forwarding, NAT, DNS, TCP/UDP proxying, return-flow routing, or a working remote internet connection.
