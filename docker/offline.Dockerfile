FROM scratch
COPY rdgwlite /usr/local/bin/rdgwlite
COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY THIRD-PARTY.md /licenses/THIRD-PARTY.md
COPY licenses/ /licenses/dependencies/
USER 1001:1001
EXPOSE 8443/tcp 8080/tcp
ENTRYPOINT ["/usr/local/bin/rdgwlite"]
CMD ["serve"]
