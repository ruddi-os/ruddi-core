# Test image of ruddi-dnsd for the ruddi-conformance suite (not a product
# image). Build it from prebuilt static binaries, see build.sh next to this.
FROM docker.io/library/alpine:3.21
COPY ruddi-dnsd ruddi-listc /usr/bin/
COPY entrypoint.sh /entrypoint.sh
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
