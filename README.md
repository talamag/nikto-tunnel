# Nikto Tunnel

**An experimental TCP-over-HTTPS tunnel prototype with a local SOCKS5 proxy, a Go relay, and Android and iOS clients.**

Nikto Tunnel is intended to help people maintain access to the open internet in countries where authorities restrict information and violate fundamental human rights. It explores carrying selected TCP connections through an HTTPS relay when direct access is blocked or unreliable. The client exposes a local SOCKS5 endpoint. The project includes two transport modes, diagnostic commands, and tests for connection handling and retries.

## Project goal

I started this project to build and share a transparent, reproducible tool that people can inspect, improve, and adapt. My goal is to support the free flow of information and help people exercise their basic rights to access and share information.

## Current status

This is an experimental prototype. It requires a reachable HTTPS relay and does not provide a full-device VPN. The current implementation carries TCP traffic from applications configured to use its SOCKS5 proxy. It does not currently tunnel UDP, HTTP/3, or arbitrary device traffic. Performance and availability depend on the network and relay.

The Android client targets 64-bit ARM devices running Android 10 or later. Treat pilot builds and relay credentials as private. This repository contains source code only and does not include pilot keys, signing credentials, or prebuilt binaries.

## Components

- Go client and HTTPS relay
- Local SOCKS5 proxy
- Stream and packet transport modes
- Diagnostics for DNS, TCP, TLS, and relay reachability
- Android client with QR-based key entry
- iOS client source

## Development

Run the Go checks from the repository root:

    go test ./...
    go test -race ./...
    go vet ./...
    go build ./...

See PROTOCOL.md for wire behavior. Android build requirements and instructions are in android/README-fa.md.

## Security

Do not commit relay keys, TLS private keys, Android signing files, production endpoints, or pilot artifacts. Use a fresh relay key for each deployment and distribute it privately. Review the threat model and deployment configuration before using the software.

## License

The project source is dedicated to the public domain under CC0 1.0 Universal. See LICENSE.



