FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download github.com/hirochachacha/go-smb2/v2
COPY cmd ./cmd
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/remote-camera-vault ./cmd/server

FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata && addgroup -S -g 1000 app && adduser -S -u 1000 -G app app
WORKDIR /app
COPY --from=build /out/remote-camera-vault /app/remote-camera-vault
COPY web /app/web
RUN mkdir -p /data /recordings && chown -R app:app /data /recordings /app
USER app
ENV ADDR=:8080 CONFIG_PATH=/data/settings.json
EXPOSE 8080
VOLUME ["/data", "/recordings"]
ENTRYPOINT ["/app/remote-camera-vault"]
