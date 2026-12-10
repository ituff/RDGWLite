FROM --platform=$BUILDPLATFORM golang:1.26.11-alpine@sha256:f496f8c537ed506626ee1a6913afb32c45068a48697163c088f604cc775a0c38 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
ARG TARGETOS
ARG TARGETARCH
ARG VERSION
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -mod=readonly -trimpath -buildvcs=false \
        -ldflags="-s -w${VERSION:+ -X main.release=$VERSION}" -o /out/rdgwlite ./cmd/rdgwlite

FROM scratch
COPY --from=build /out/rdgwlite /usr/local/bin/rdgwlite
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY LICENSE THIRD-PARTY.md /licenses/
COPY licenses/ /licenses/dependencies/
COPY --chown=1001:1001 LICENSE /var/lib/rdgwlite/data/.volume-initialized
USER 1001:1001
EXPOSE 8443/tcp 8080/tcp 9443/tcp 3391/udp
ENTRYPOINT ["/usr/local/bin/rdgwlite"]
CMD ["serve"]
