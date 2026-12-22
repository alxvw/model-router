FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod *.go ui.html login.html favicon.svg LICENSE THIRD_PARTY_NOTICES.md ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /modelrouter .

FROM scratch
COPY --from=build /modelrouter /modelrouter
COPY --from=build /src/LICENSE /licenses/LICENSE
COPY --from=build /src/THIRD_PARTY_NOTICES.md /licenses/THIRD_PARTY_NOTICES.md
VOLUME ["/data"]
ENV DATA_DIR=/data HOST=0.0.0.0 PORT=8471
EXPOSE 8471
ENTRYPOINT ["/modelrouter"]
