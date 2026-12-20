# A clean Debian, Ubuntu or Arch Linux with systemd as PID 1, for
# install-test.sh. Arch's image already has systemd.
ARG IMAGE=debian:12
FROM ${IMAGE}
RUN if command -v apt-get >/dev/null; then \
        apt-get update -qq \
        && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus >/dev/null \
        && rm -rf /var/lib/apt/lists/*; \
    fi
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
