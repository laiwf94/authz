# syntax=docker/dockerfile:1
# The release image: the binary from a release archive, unchanged, on the
# same distroless base as the Dockerfile at the root, so the image runs
# exactly the bytes SHA256SUMS lists and the provenance attestation covers.
# The release workflow (.github/workflows/release.yml) builds it for
# linux/amd64 and linux/arm64 with dist/, which cmd/authz-release wrote, as
# the build context:
#
#   go run ./cmd/authz-release -version v1.2.3 -targets linux/amd64,linux/arm64
#   docker buildx build -f deploy/release.Dockerfile --build-arg VERSION=v1.2.3 \
#     --platform linux/amd64,linux/arm64 dist
#
# Like the root image it has /wicket -> /authz and /data owned by nonroot,
# and scripts/image-check.sh and the size limit are run against it.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS unpack
ARG VERSION
ARG TARGETOS
ARG TARGETARCH
COPY authz_${VERSION}_${TARGETOS}_${TARGETARCH}.tar.gz /release.tar.gz
RUN test -n "$VERSION" \
 && mkdir -p /out/root /out/data \
 && tar -xzf /release.tar.gz -C / \
 && cp -p "/authz_${VERSION}_${TARGETOS}_${TARGETARCH}/authz" /out/root/authz \
 && ln -s authz /out/root/wicket

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=unpack /out/root/ /
COPY --from=unpack --chown=nonroot:nonroot /out/data /data
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/authz"]
CMD ["serve"]
