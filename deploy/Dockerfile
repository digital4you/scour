# Multi-stage production build -> ~13 MiB FROM scratch image (zero shell, zero coreutils, non-root)
FROM rust:1.95-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --no-default-features --bin scour

# Gather only the 4 minimal glibc runtime libraries needed by scour
RUN mkdir -p /rootfs/usr/local/bin /rootfs/lib64 /rootfs/lib/x86_64-linux-gnu && \
    cp /src/target/release/scour /rootfs/usr/local/bin/scour && \
    cp -L /lib64/ld-linux-x86-64.so.2 /rootfs/lib64/ && \
    cp -L /lib/x86_64-linux-gnu/libc.so.6 /rootfs/lib/x86_64-linux-gnu/ && \
    cp -L /lib/x86_64-linux-gnu/libm.so.6 /rootfs/lib/x86_64-linux-gnu/ && \
    cp -L /lib/x86_64-linux-gnu/libgcc_s.so.1 /rootfs/lib/x86_64-linux-gnu/ && \
    install -d -o 65532 -g 65532 -m 0700 /rootfs/var/spool/scour && \
    install -d -o 65532 -g 65532 /rootfs/run/scour

FROM scratch
COPY --from=builder /rootfs/ /
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/scour"]
CMD ["serve", "--db", "/db/sigs.scdb", "--http", "0.0.0.0:8080", "--tmpdir", "/tmp", "--sandbox", "strict"]
