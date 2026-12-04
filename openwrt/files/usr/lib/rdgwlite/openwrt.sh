rdgw_config() {
	uci -q get "rdgwlite.main.$1" || :
}

rdgw_prepare() {
	local directory
	umask 022
	mkdir -p /etc/rdgwlite || return 1
	for directory in /etc/rdgwlite/data /etc/rdgwlite/tls /var/run/rdgwlite; do
		[ ! -L "$directory" ] || return 1
		(umask 077; mkdir -p "$directory") || return 1
		chown rdgwlite:rdgwlite "$directory" && chmod 700 "$directory" || return 1
	done
}

rdgw_settings() {
	local address port challenge_port
	address="$(rdgw_config listen_address)"
	port="$(rdgw_config listen_port)"
	challenge_port="$(rdgw_config acme_http_port)"
	case "$address" in *:*) address="[$address]" ;; esac

	export RDGWLITE_STATE_DIR=/etc/rdgwlite/data
	export RDGWLITE_KEY_FILE=/etc/rdgwlite/data/credential.key
	export RDGWLITE_CONTROL_SOCKET=/var/run/rdgwlite/control.sock
	export RDGWLITE_OPENWRT_TLS_DIR=/etc/rdgwlite/tls
	export RDGWLITE_CERT_FILE="$RDGWLITE_OPENWRT_TLS_DIR/current/fullchain.pem"
	export RDGWLITE_CERT_KEY_FILE="$RDGWLITE_OPENWRT_TLS_DIR/current/privkey.pem"
	export RDGWLITE_GW_CA="$RDGWLITE_OPENWRT_TLS_DIR/current/ca.pem"
	export RDGWLITE_GATEWAY="$(rdgw_config gateway)"
	export RDGWLITE_LISTEN="$address:${port:-8443}"
	export RDGWLITE_HTTPS_PORT="$(rdgw_config public_port)"
	RDGWLITE_HTTPS_PORT="${RDGWLITE_HTTPS_PORT:-${port:-8443}}"
	export RDGWLITE_HTTP_LISTEN=":${challenge_port:-8080}"
	export RDGWLITE_TLS="$(rdgw_config tls)"
	RDGWLITE_TLS="${RDGWLITE_TLS:-files}"
	export RDGWLITE_CA_FILE=""
	if [ "$RDGWLITE_TLS" = files ] && [ -s "$RDGWLITE_GW_CA" ]; then
		RDGWLITE_CA_FILE="$RDGWLITE_GW_CA"
	fi
	export RDGWLITE_ACME_DIRECTORY="$(rdgw_config acme_directory)"
	export RDGWLITE_ACME_EMAIL="$(rdgw_config acme_email)"
	export RDGWLITE_ACME_DNS_ZONE_ID="$(rdgw_config acme_dns_zone_id)"
	export RDGWLITE_ACME_DNS_TOKEN_FILE=/etc/rdgwlite/data/cloudflare.token
	export RDGWLITE_ACME_ACCEPT_TERMS=false
	if [ "$(rdgw_config acme_accept_terms)" = 1 ]; then
		RDGWLITE_ACME_ACCEPT_TERMS=true
	fi

	RDGW_ENV="RDGWLITE_STATE_DIR RDGWLITE_KEY_FILE RDGWLITE_CONTROL_SOCKET RDGWLITE_GATEWAY
		RDGWLITE_LISTEN RDGWLITE_HTTPS_PORT RDGWLITE_HTTP_LISTEN RDGWLITE_TLS
		RDGWLITE_CERT_FILE RDGWLITE_CERT_KEY_FILE RDGWLITE_CA_FILE
		RDGWLITE_ACME_DIRECTORY RDGWLITE_ACME_EMAIL RDGWLITE_ACME_ACCEPT_TERMS
		RDGWLITE_ACME_DNS_ZONE_ID RDGWLITE_ACME_DNS_TOKEN_FILE"
}
