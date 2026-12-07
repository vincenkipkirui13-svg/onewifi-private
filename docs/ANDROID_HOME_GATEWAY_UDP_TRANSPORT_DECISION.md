# ONEWIFI home-gateway UDP transport decision

Status: decision for the next implementation stage. The listener remains experimental and no forwarding is enabled.

## Decision

The home-gateway UDP listener will be created by Android, bound to the explicitly selected validated Wi-Fi `Network`, and transferred to Rust as an owned file descriptor.

For the Home Gateway role, ONEWIFI will not start an Android VPN interface merely to protect its inbound WireGuard UDP listener. The home gateway is not itself routing its own tunnel transport through a local VPN. The app must instead enforce that Home Gateway and Remote Client roles cannot run simultaneously on the same phone, and must refuse to start Home Gateway while the active default network advertises `TRANSPORT_VPN`.

This avoids trying to call `VpnService.protect()` from the existing ordinary `GatewayForegroundService`, which is not a `VpnService`. It also avoids creating a second VPN service that could displace another VPN. Android documents that only one VPN connection can be active at a time, and that `protect()` fails if the app is not prepared or its VPN right has been revoked.

If future architecture requires an outbound socket to bypass an active VPN, that must be designed as part of the VPN service that owns the VPN connection. Do not add a detached protect call or start another VPN service as a workaround.

## Required implementation contract

1. Read the port from the already validated gateway configuration (currently default 51820).
2. Select a validated physical Wi-Fi network using `HomeWifiNetworkSelector`.
3. Re-check that the selected network still has Wi-Fi, INTERNET, and VALIDATED capabilities immediately before opening the socket.
4. Refuse Home Gateway startup if the active network has `TRANSPORT_VPN`; do not silently route the gateway listener through another VPN.
5. Create an unconnected `DatagramSocket(null)`.
6. Call `Network.bindSocket(DatagramSocket)` before binding or connecting the socket.
7. Bind the socket to `0.0.0.0:<configured-port>`.
8. Create a `ParcelFileDescriptor` using `fromDatagramSocket(socket)`, then call `dup()` before closing the original socket. Android explicitly documents this extra duplication for API levels below 29.
9. Transfer ownership using `detachFd()`. Kotlin must not close the detached descriptor; Rust must close it exactly once on every success and failure path.
10. Rust must set the adopted socket nonblocking and wrap it with Tokio's `UdpSocket::from_std`. The listener must not bind a second socket.
11. On Wi-Fi loss, validation loss, or network replacement, stop the listener and fail closed. No cellular/default-network fallback.
12. Keep Home Gateway and Remote Client mutually exclusive in the app state machine. The GoBackend remote client remains the only VPN tunnel path for Remote mode.

## Evidence and platform constraints

- Android `Network.bindSocket(DatagramSocket)` binds an unconnected socket to the chosen network.
- Android `ParcelFileDescriptor.fromDatagramSocket` holds a descriptor for the same socket. Before API 29 Android documents that an additional `dup()` is needed to avoid descriptor lifetime problems.
- `detachFd()` transfers responsibility for closing the descriptor to native code.
- Android documents that only one VPN connection can be active at a time. `VpnService.protect()` fails if the app is not prepared or its VPN permission has been revoked.

References:
- https://developer.android.com/reference/android/net/Network#bindSocket(java.net.DatagramSocket)
- https://developer.android.com/reference/android/os/ParcelFileDescriptor#fromDatagramSocket(java.net.DatagramSocket)
- https://developer.android.com/reference/android/os/ParcelFileDescriptor#detachFd()
- https://developer.android.com/reference/android/net/VpnService#protect(int)
- https://developer.android.com/reference/android/net/VpnService

## Verification gate

Automated Android compilation and native tests are necessary but insufficient. Before claiming this transport works, test on a physical Android device:
- bound UDP socket reports the expected local port;
- remote WireGuard handshake replies leave through the selected Wi-Fi;
- no active VPN is allowed in Home Gateway mode;
- Wi-Fi loss stops the listener and closes the native descriptor;
- stop/restart does not leak descriptors or leave the port occupied;
- Android API 26–28 descriptor lifetime behaves as documented.

This stage supplies only the existing encrypted UDP listener transport. It does not implement user IP forwarding, NAT, DNS, TCP/UDP proxying, or internet return-flow routing.
