# ClusterFuzzLite build image for the atheris fuzz targets in fuzz/ (see .clusterfuzzlite/build.sh).
# Base images are pinned by digest (Dependabot keeps them current). The OSS-Fuzz Python base ships Python 3.11, the
# project needs >= 3.12 – build.sh therefore installs Python 3.12 and the locked dependencies (incl. atheris and
# PyInstaller from the "fuzz" group, with hashes from uv.lock) with uv.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:305dcef4d002898941a92580ab0014cacecf6a6ea368abc9a9707cbf979e1c9d
COPY --from=uv /uv /usr/local/bin/uv
COPY . $SRC/fritzos8-mcp
WORKDIR $SRC/fritzos8-mcp
COPY .clusterfuzzlite/build.sh $SRC/
