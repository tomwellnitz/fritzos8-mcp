# ClusterFuzzLite build image for the atheris fuzz targets in fuzz/ (see .clusterfuzzlite/build.sh).
# Base images are pinned by digest (Dependabot keeps them current). The OSS-Fuzz Python base ships Python 3.11, the
# project needs >= 3.12 – build.sh therefore installs Python 3.12 and the locked dependencies (incl. atheris and
# PyInstaller from the "fuzz" group, with hashes from uv.lock) with uv.
FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv

FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:555fd42d9373f7ca4b3dcc1f2f7c7e38b77c614ebe34a127967e08d83d7f6fae
COPY --from=uv /uv /usr/local/bin/uv
COPY . $SRC/fritzos8-mcp
WORKDIR $SRC/fritzos8-mcp
COPY .clusterfuzzlite/build.sh $SRC/
