# One image for both roles. HAProxy runs inside it, supervised by hadeck.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /hadeck .

FROM alpine:3
RUN apk add --no-cache haproxy keepalived ca-certificates
COPY --from=build /hadeck /usr/local/bin/hadeck
ENV HADECK_DATA=/data HADECK_CONFIG=/data/haproxy.cfg HADECK_MODE=supervise
VOLUME /data
ENTRYPOINT ["hadeck"]
CMD ["controller"]
