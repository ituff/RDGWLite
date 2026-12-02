FROM golang:1.26.11-alpine@sha256:f496f8c537ed506626ee1a6913afb32c45068a48697163c088f604cc775a0c38 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o /out/rdgwlite ./cmd/rdgwlite

FROM scratch
COPY --from=build /out/rdgwlite /usr/local/bin/rdgwlite
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY THIRD-PARTY.md /licenses/THIRD-PARTY.md
COPY licenses/ /licenses/dependencies/
USER 1001:1001
EXPOSE 8443/tcp 8080/tcp
ENTRYPOINT ["/usr/local/bin/rdgwlite"]
CMD ["serve"]
