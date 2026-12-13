FROM ubuntu:22.04 AS build

WORKDIR /app

# linux-libc-dev only provides the BPF ring buffer constants (linux/bpf.h)
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    make \
    libc6-dev \
    linux-libc-dev \
    && rm -rf /var/lib/apt/lists/*

COPY Makefile .
COPY src ./src
RUN make

FROM ubuntu:22.04

COPY --from=build /app/build/syscall_collector /app/syscall_collector

# The log volume (emptyDir) is mounted here, so 'kubectl exec -c proxy ... syscall_log.txt'
# with a relative path keeps working.
WORKDIR /var/log/monitor

USER 65534:65534

CMD ["/app/syscall_collector"]
