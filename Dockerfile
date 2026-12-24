# Build a static cinc-server-ng binary and ship it on distroless.
# Base images are pinned by digest; Dependabot keeps them current.
FROM golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE} -s -w" -o /cinc-server-ng ./cmd/cinc-server-ng
# An empty /data for --storage sqlite; a named volume mounted there inherits
# its ownership, so the unprivileged user below can write to it.
RUN mkdir /data

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /cinc-server-ng /cinc-server-ng
COPY --from=build --chown=65532:65532 /data /data
USER 65532:65532
EXPOSE 8889
# distroless has no shell or curl, so the binary asks itself whether it is alive.
# Not whether it is ready: a restart does not end a wait for the database.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/cinc-server-ng", "healthcheck", "--live", "--addr", "127.0.0.1:8889"]
ENTRYPOINT ["/cinc-server-ng"]
CMD ["--addr", "0.0.0.0:8889"]
