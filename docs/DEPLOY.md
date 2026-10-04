# ZMT Deployment notes

- `zmtd` listens on UDP 4242 by default.
- For NAT traversal, open UDP port or use relay (not yet implemented in full relay mode).
- Use systemd unit to run `zmtd` as a service on Linux.
