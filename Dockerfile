FROM rust:1.96.0-slim-bookworm AS builder
ARG TARGETARCH
WORKDIR /work
COPY eclipse ./eclipse
COPY graymatter ./graymatter
WORKDIR /work/graymatter
ENV CARGO_TARGET_DIR=/work/target
RUN case "${TARGETARCH:-amd64}" in \
        amd64) target="x86_64-unknown-linux-musl" ;; \
        arm64) target="aarch64-unknown-linux-musl" ;; \
        *) echo "unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && rustup target add "${target}" \
    && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked --target "${target}" \
    && cp "/work/target/${target}/release/graymatter" /work/graymatter-bin

FROM scratch
COPY --from=builder /work/graymatter-bin /graymatter
COPY graymatter/LICENSE graymatter/THIRD_PARTY_NOTICES.md /licenses/
USER 65532:65532
EXPOSE 8765 8766
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/graymatter", "healthcheck"]
ENTRYPOINT ["/graymatter"]
