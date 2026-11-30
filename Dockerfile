FROM golang:1.25-alpine AS build
WORKDIR /src
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=$GOPROXY
COPY go.mod ./
RUN go mod download
COPY *.go ./
RUN go mod tidy && go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /exporter .
FROM alpine:3.23
RUN apk add --no-cache ca-certificates
COPY --from=build /exporter /exporter
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/exporter"]
