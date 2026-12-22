FROM golang:1.23-alpine AS build
RUN apk add --no-cache ca-certificates
WORKDIR /src
COPY go.mod *.go ui.html login.html favicon.svg LICENSE THIRD_PARTY_NOTICES.md ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /modelrouter . && \
    mkdir -p /out/data && chown 65532:65532 /out/data

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build --chown=65532:65532 /out/data/ /data/
COPY --from=build /modelrouter /modelrouter
COPY --from=build /src/LICENSE /licenses/LICENSE
COPY --from=build /src/THIRD_PARTY_NOTICES.md /licenses/THIRD_PARTY_NOTICES.md
VOLUME ["/data"]
ENV DATA_DIR=/data HOST=0.0.0.0 PORT=8471
EXPOSE 8471
USER 65532:65532
ENTRYPOINT ["/modelrouter"]
