# Nikto Tunnel 1

The client transports each SOCKS5 CONNECT as an authenticated HTTPS session. The relay opens one TCP connection and resolves destination names itself. TLS 1.3 is mandatory for the bundled client and server. A standard certificate or an explicitly trusted private CA authenticates the relay. Client authentication uses a 32-byte secret encoded as 64 hexadecimal characters and sent as a bearer credential inside TLS.

The default streaming endpoint is `POST /v1/session`. The bounded-request endpoint adds `/packet` to the same route. Both require `Content-Type: application/nikto-tunnel; version=1`. All integer fields use big endian byte order.

## Stream frames

Each frame consists of a 1-byte kind, a 2-byte payload length, and the payload.

| Kind | Number | Payload |
| --- | --- | --- |
| Open | 1 | ASCII DNS or literal IP destination and port, up to 320 bytes |
| Accept | 2 | Empty |
| Reject | 3 | Empty |
| Data | 4 | Between 1 and 16,384 bytes |
| Finish | 5 | Empty, closes the corresponding TCP write half |

The client sends Open first. A valid HTTP 200 response begins with Accept or Reject. After Accept, each side sends Data and one Finish independently. Both directions may make progress concurrently. The client ends the HTTP request body after sending Finish and can continue to read the response. An EOF before Finish is a failed transfer. The server accepts SOCKS DNS names in the normal ASCII IDNA form and bracketed IPv6 literals. The relay validates resolved IPs before dialing the literal address and checks public address policy for each candidate.

## Bounded requests

Each request body is one operation byte, a 16-byte random session ID, an 8-byte sequence number, and an operation-specific payload. It fits in 16,412 bytes. Responses are complete HTTP messages. Sequence numbers start at 0 independently for upload and download.

| Operation | Number | Request payload | Success response |
| --- | --- | --- | --- |
| Open | 1 | Destination, sequence 0 | 200 with empty body |
| Upload | 2 | One Data or Finish frame | 200 with empty body |
| Download | 3 | Empty | 200 with one Data or Finish frame, or 204 if no data is ready |
| Close | 4 | Empty | 200 with empty body |

Repeated Open with the same ID and destination reuses that session while it exists. The relay acknowledges a repeated Upload of the last sequence only if its payload digest equals that of the last complete write. A conflicting or out-of-order sequence receives 409. The relay discards the session when a destination write fails, since a partial write has an ambiguous outcome.

For Download, the next sequence acknowledges the previous frame. A repeated request for the latest delivered sequence returns the cached frame. A 204 leaves the sequence unchanged. Each empty read waits up to 1.2 seconds on the destination. At most one frame of download history is retained per session.

This replay window covers lost HTTP replies while relay session state survives. If the relay restarts or the destination TCP connection fails, the client reports an interrupted connection. An application begins a new connection in that case. There is no persistent replay of application data.

## Operational limits

Both modes share the same concurrent-session limit. The relay binds only on loopback by default. Client-side SOCKS is required to bind on loopback. Delayed handshakes and idle connections are closed. In packet mode, empty download polls do not keep an idle session alive.

Automatic mode switches only during establishment, before the SOCKS client is told the destination is connected. A reverse proxy for streaming must support an unbuffered request and response. Bounded requests also work on ordinary buffering intermediaries if the service path and TLS trust remain intact. A public reverse proxy that terminates TLS can see the authenticated HTTP request.

The program does not modify routes, DNS settings, firewall rules, or the host IP stack.
