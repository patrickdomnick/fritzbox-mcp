FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /app ./cmd/fritzbox-mcp

FROM gcr.io/distroless/static-debian13:nonroot
USER nonroot:nonroot
COPY --from=build /app /app
ENV LISTEN_ADDR=0.0.0.0:8080 SECRETS_DIR=/run/secrets
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s CMD ["/app", "healthcheck"]
ENTRYPOINT ["/app"]
