# The test image of Amazon Linux 2023 (see ubuntu.Dockerfile). The container image of Amazon Linux is minimal: it has neither tar
# nor find, which the boards' deploy script needs and a package does not. The test itself uses find, so findutils is baked in; no
# package of the release may depend on it, and none does. The card service is there for the package of the card driver.
ARG BASE
FROM ${BASE}
# Three tries, because a mirror of the distribution fails now and then; not quiet, so that a failure says why.
RUN for try in 1 2 3; do \
        dnf -y install systemd dbus-daemon ca-certificates procps-ng python3 findutils pcsc-lite pcsc-lite-libs pcsc-lite-ccid polkit && break; \
        [ "$try" -lt 3 ] || exit 1; \
        dnf clean all -q; sleep 10; \
    done \
    && dnf clean all -q && rm -rf /var/cache/dnf
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/lib/systemd/systemd"]
