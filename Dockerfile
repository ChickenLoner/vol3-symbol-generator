# Build dwarf2json from source as a static binary
FROM golang:1.22-alpine AS builder

RUN apk add --no-cache git
RUN git clone https://github.com/volatilityfoundation/dwarf2json.git /build/dwarf2json
WORKDIR /build/dwarf2json
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /dwarf2json .

# Minimal image with just the binary
FROM alpine:3.20 AS tool
COPY --from=builder /dwarf2json /usr/local/bin/dwarf2json
ENTRYPOINT ["dwarf2json"]
