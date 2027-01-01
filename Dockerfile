# syntax=docker/dockerfile:1
FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nhi-census ./cmd/nhi-census

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /census
COPY --from=build /out/nhi-census /usr/local/bin/nhi-census
COPY fixtures /census/fixtures
USER nonroot
ENTRYPOINT ["/usr/local/bin/nhi-census"]
CMD ["scan", "--demo", "--out-dir", "/tmp/out", "--db", "/tmp/out/census.db"]
