FROM alpine:3.21

RUN apk add --no-cache nftables \
    && mkdir -p /etc/netguard

COPY images/netguard/egress.nft /etc/netguard/egress.nft
COPY images/netguard/entrypoint.sh /usr/local/bin/entrypoint.sh

RUN chmod 0444 /etc/netguard/egress.nft \
    && chmod 0555 /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
