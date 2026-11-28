FROM gcr.io/oss-fuzz-base/base-builder-rust

COPY . $SRC/scour
COPY .clusterfuzzlite/build.sh $SRC/build.sh
RUN chmod +x $SRC/build.sh

WORKDIR $SRC/scour
