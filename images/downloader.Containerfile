FROM alpine:3.21

RUN apk add --no-cache aria2 ca-certificates \
    && mkdir -p /quarantine /meta \
    && chown 10001:10001 /quarantine /meta

USER 10001:10001

ENTRYPOINT ["/usr/bin/aria2c"]
