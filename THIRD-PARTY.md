# Third-party notices

The Docker images and OpenWrt installation packages include an RDGWLite binary built with Go and the dependencies listed under [licenses/](licenses/). License and notice files are copied from the checked module versions recorded in `go.mod` and `go.sum`. The distribution includes the Go runtime license and patent grant. RDGWLite's own code is licensed under [GPL-3.0-only](LICENSE).

The Go standard library and the `golang.org/x` modules carry BSD-style terms. The other runtime dependencies are Google UUID, Gorilla WebSocket, Pion DTLS, Pion Transport, Pion Logging, go-humanize, bigfft, and the modernc SQLite engine and support libraries. The SQLite database engine is in the public domain. The modernc Go driver and packaging carry their own license terms.

The gateway protocol implementation follows Microsoft MS-TSGU and MS-NLMP.
