FROM scratch
COPY rdgwlite /usr/local/bin/rdgwlite
COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY LICENSE THIRD-PARTY.md /licenses/
COPY licenses/ /licenses/dependencies/
USER 1001:1001
EXPOSE 8443/tcp 8080/tcp 3391/udp
ENTRYPOINT ["/usr/local/bin/rdgwlite"]
CMD ["serve"]
