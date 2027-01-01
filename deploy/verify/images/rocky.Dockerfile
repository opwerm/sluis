# The test image of Rocky Linux 10 (see ubuntu.Dockerfile).
ARG BASE
FROM ${BASE}
# Tried again, because a mirror of the distribution fails now and then (tools/ci/retry.sh, which also goes to the download host
# where the mirror list of Rocky Linux gives nothing); not quiet, so that a failure says why.
RUN --mount=type=bind,from=ci,source=retry.sh,target=/tmp/retry.sh \
    bash /tmp/retry.sh dnf_try dnf -y install systemd dbus-daemon ca-certificates procps-ng python3 pcsc-lite pcsc-lite-libs pcsc-lite-ccid polkit \
    && dnf clean all -q && rm -rf /var/cache/dnf
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/lib/systemd/systemd"]
