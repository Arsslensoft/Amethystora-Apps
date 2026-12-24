# The Amethystora apps (apps/), built and tested on the base they run on (build_files/build-apps.sh). Two halves that
# need nothing of each other, so that they run at the same time: tests leaves /contract, and programs the rest of the
# layer. scripts/layer.sh puts the two together, once both have passed.
ARG BASE_IMAGE="ghcr.io/ublue-os/silverblue-main"
ARG FEDORA_MAJOR_VERSION="45"
ARG BASE_IMAGE_SHA=""

FROM scratch AS ctx
COPY /apps /apps
COPY /build_files /build_files
COPY /layers /layers
# The model, and the files of Amethystora's that the tests read (scripts/inputs.sh)
COPY /inputs /inputs

FROM ${BASE_IMAGE}:${FEDORA_MAJOR_VERSION}@${BASE_IMAGE_SHA} AS base

FROM base AS test
RUN --mount=type=cache,dst=/var/cache/libdnf5 \
    --mount=type=bind,from=ctx,source=/,target=/ctx \
    /ctx/build_files/build-apps.sh test

FROM base AS build
RUN --mount=type=cache,dst=/var/cache/libdnf5 \
    --mount=type=bind,from=ctx,source=/,target=/ctx \
    /ctx/build_files/build-apps.sh programs

FROM scratch AS tests
COPY --from=test /contract /contract

FROM scratch AS programs
COPY --from=build /stage/ /
