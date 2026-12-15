FROM node:24-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
COPY --from=web /web/dist ./web/dist
RUN CGO_ENABLED=0 go build -trimpath -o /drop .

FROM alpine:3.24
# uid 1000 matches the host user, so the ./data bind mount needs no chown.
RUN adduser -D -u 1000 drop && mkdir /data /public && chown drop /data
USER drop
COPY --from=build /drop /drop
EXPOSE 8080
ENTRYPOINT ["/drop"]
