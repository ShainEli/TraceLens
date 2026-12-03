#!/bin/sh
# nginx start for the `web` image: resolve the container's own DNS resolver into the template
# (Docker embedded DNS, podman aardvark-dns, or any other), then run nginx in the foreground.
set -eu

: "${TL_DNS_RESOLVER:=$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf)}"
export TL_DNS_RESOLVER
if [ -z "${TL_DNS_RESOLVER}" ]; then
    echo "web: no nameserver found in /etc/resolv.conf and TL_DNS_RESOLVER is unset" >&2
    exit 1
fi

envsubst '${TL_DNS_RESOLVER}' < /etc/nginx/nginx.conf.template > /etc/nginx/nginx.conf
nginx -t -q
exec nginx -g 'daemon off;'
