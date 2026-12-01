# Hub image: the multi-site LANLens hub plus a built-in agent for the network it runs on.
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/lanlens ./cmd/lanlens

FROM alpine:3.20
RUN apk add --no-cache ca-certificates iputils tzdata
COPY --from=build /out/lanlens /usr/local/bin/lanlens
ENV DATA_DIR=/data PORT=8484
VOLUME /data
EXPOSE 8484
HEALTHCHECK --interval=60s --timeout=5s CMD wget -qO- http://127.0.0.1:${PORT}/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/lanlens"]
CMD ["hub"]
