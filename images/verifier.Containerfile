FROM alpine:3.21

RUN apk add --no-cache python3 ffmpeg

COPY --chown=0:0 src/torrent_quarantine /opt/tq/torrent_quarantine
COPY --chown=0:0 images/verifier_entrypoint.py /opt/tq/verifier_entrypoint.py

RUN chmod -R a+rX /opt/tq

USER 10001:10001
