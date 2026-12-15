# syntax=docker/dockerfile:1

# ---- Build stage -------------------------------------------------------
FROM golang:1.27-alpine AS build

WORKDIR /src

# Cache module downloads
COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
RUN go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/mot .

# ---- Runtime stage -------------------------------------------------------
FROM alpine:3.22

# nft is required at runtime to manage the netfilter ruleset.
RUN apk add --no-cache nftables

WORKDIR /usr/local/bin
COPY --from=build /out/mot /usr/local/bin/mot

# State (machines + rules) lives here; mount a volume over it.
ENV MOT_DATA_DIR=/data
VOLUME /data

# Web UI
EXPOSE 8080

ENTRYPOINT ["mot"]