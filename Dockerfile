# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM golang:1.26-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.cliVersion=${VERSION} -X main.gitCommit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
    -o /out/laststate-relay ./cmd/laststate-relay

FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN addgroup -S laststate && adduser -S -G laststate laststate \
    && mkdir -p /var/lib/laststate /etc/laststate \
    && chown -R laststate:laststate /var/lib/laststate /etc/laststate
COPY --from=build /out/laststate-relay /usr/local/bin/laststate-relay
USER laststate
VOLUME ["/var/lib/laststate"]
EXPOSE 8383 8384 9467
ENTRYPOINT ["laststate-relay"]
CMD ["run", "--config", "/etc/laststate/relay.yaml"]
