# Whole-system test of ruddi-core (not a product image): the real static
# binaries, unit files and tmpfiles.d in a throwaway Alpine container, with
# small stand-ins for systemctl and networkctl. Build and run it with
# tools/system-test.sh.
FROM docker.io/library/alpine:3.21
RUN addgroup -S ruddi-dns && adduser -S -D -H -G ruddi-dns -s /sbin/nologin ruddi-dns \
 && addgroup -S ruddi-dhcp && adduser -S -D -H -G ruddi-dhcp -s /sbin/nologin ruddi-dhcp \
 && addgroup -S ruddi-sysd \
 && addgroup -S ruddi-api && adduser -S -D -H -G ruddi-api -s /sbin/nologin ruddi-api \
 && addgroup ruddi-api ruddi-sysd \
 && mkdir -p /usr/lib/systemd/system /usr/lib/tmpfiles.d /test/www
COPY ruddi-sysd ruddictl ruddi-listc ruddi-dnsd ruddi-dhcpd ruddi-apid /usr/bin/
COPY *.service *.socket *.timer /usr/lib/systemd/system/
COPY ruddi-core.conf /usr/lib/tmpfiles.d/
COPY systemctl networkctl /usr/bin/
COPY run.sh list-server.sh /test/
RUN chmod 0755 /usr/bin/ruddi-* /usr/bin/ruddictl /usr/bin/systemctl /usr/bin/networkctl /test/*.sh
ENTRYPOINT ["/bin/sh", "/test/run.sh"]
