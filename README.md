# DNS VPN

Android VPN-style DNS forwarder for the resolver configured in this project.

- Resolver: `105.73.34.105`
- Port: `53`
- Device-side DNS transport: IPv4 UDP
- Upstream: UDP, with TCP retry when UDP fails or the reply is truncated
- Android `VpnService` with START / STOP controls
- GitHub Actions workflow: `.github/workflows/build.yml`

## Build

Push this repository to GitHub. The workflow builds a debug APK on pushes to `main`,
pull requests targeting `main`, and manual runs (`Actions` -> `Build DNS VPN APK`).

Download `app-debug.apk` from the workflow run's Artifacts section.

## Important limitations

This is an initial implementation, not a production-hardened VPN:
- It handles IPv4 UDP DNS packets addressed to the virtual DNS address.
- It does not implement device-originated DNS-over-TCP packet forwarding.
- It does not tunnel general internet traffic; only DNS queries are routed to the virtual DNS address.
- Android apps that use hard-coded DNS-over-HTTPS, private DNS, their own VPN, or non-standard DNS paths may bypass it.
- Resolver availability and behavior can vary by network. The resolver is not controlled by this app's author.
- The upstream socket is protected from the VPN to prevent routing loops.

Test on a spare device/network first. Android VPN consent is required.
