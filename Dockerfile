FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/sms-relay .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/sms-relay /sms-relay
USER nonroot:nonroot
ENTRYPOINT ["/sms-relay"]
