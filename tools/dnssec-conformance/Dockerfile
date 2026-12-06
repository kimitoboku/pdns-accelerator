FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

# Disposable validator/signing image for tools/dnssec_conformance.sh.
# The digest pin makes the fixture toolchain reproducible; update it together
# with the documented BIND/Unbound/ldns/Knot versions.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        bind9-utils \
        bind9-dnsutils \
        ca-certificates \
        knot-dnsutils \
        ldnsutils \
        unbound-host \
    && rm -rf /var/lib/apt/lists/*
