# The test image of Rocky Linux 10 (see ubuntu.Dockerfile).
ARG BASE
FROM ${BASE}
# Three tries, because a mirror of the distribution fails now and then; not quiet, so that a failure says why.
RUN for try in 1 2 3; do \
        dnf -y install systemd dbus-daemon ca-certificates procps-ng python3 pcsc-lite pcsc-lite-libs pcsc-lite-ccid polkit && break; \
        [ "$try" -lt 3 ] || exit 1; \
        dnf clean all -q; sleep 10; \
    done \
    && dnf clean all -q && rm -rf /var/cache/dnf
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/lib/systemd/systemd"]
