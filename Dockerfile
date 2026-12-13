# Reproducible build for the KMIP gateway confidential container-app.
#
# Self-contained: builds on upstream Go (RA-TLS v2 needs no patched TLS stack);
# the two sibling modules behind the go.mod `replace` directives (ra-tls-clients,
# enclave-vaults-client) are cloned + pinned, so the image builds from this repo
# alone (build context = repo root). Pin the refs for reproducibility; bump the
# ARGs when the siblings move.
ARG RA_TLS_CLIENTS_REF=e8d5041fa00d5aed5de5b535fdd73190c66a56ba
ARG ENCLAVE_VAULTS_CLIENT_REF=ef6a5cf3ab82cdc577031ec3be52c60bb08bf728

FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder
ARG RA_TLS_CLIENTS_REF
ARG ENCLAVE_VAULTS_CLIENT_REF
RUN apk add --no-cache git musl-dev ca-certificates
ENV GOPROXY=https://proxy.golang.org,direct

# Sibling modules (the replace-directive targets), cloned + pinned.
RUN git clone https://github.com/Privasys/ra-tls-clients /siblings/ra-tls-clients && \
    git -C /siblings/ra-tls-clients checkout "${RA_TLS_CLIENTS_REF}"
RUN git clone https://github.com/Privasys/enclave-vaults-client /siblings/enclave-vaults-client && \
    git -C /siblings/enclave-vaults-client checkout "${ENCLAVE_VAULTS_CLIENT_REF}"

WORKDIR /src
# Repoint the local replace paths at the cloned siblings. Run once to download
# dependencies, then again after COPY . . (which restores the original go.mod).
COPY go.mod go.sum ./
RUN sed -i \
      -e 's|\.\./ra-tls-clients/go|/siblings/ra-tls-clients/go|' \
      -e 's|\.\./enclave-vaults-client/go|/siblings/enclave-vaults-client/go|' \
      go.mod && \
    go mod download

COPY . .
RUN sed -i \
      -e 's|\.\./ra-tls-clients/go|/siblings/ra-tls-clients/go|' \
      -e 's|\.\./enclave-vaults-client/go|/siblings/enclave-vaults-client/go|' \
      go.mod && \
    CGO_ENABLED=0 go build -o /kmip-gateway .

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache ca-certificates
COPY --from=builder /kmip-gateway /usr/local/bin/kmip-gateway
# The gateway serves one HTTP surface on the manager-injected $PORT (no own TLS).
ENTRYPOINT ["kmip-gateway"]
