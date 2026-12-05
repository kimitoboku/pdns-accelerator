ARG MYSQL_VERSION=8.4.13

FROM mysql:${MYSQL_VERSION} AS builder
ARG MYSQL_VERSION=8.4.13

RUN microdnf install -y \
        bison \
        cmake \
        diffutils \
        findutils \
        gcc \
        gcc-c++ \
        gzip \
        make \
        ncurses-devel \
        openssl-devel \
        tar \
    && microdnf --enablerepo=ol9_codeready_builder install -y libtirpc-devel \
    && microdnf clean all \
    && rm -rf /var/cache/dnf /var/cache/yum

ADD --checksum=sha256:f6ddc7f7fb6462bab8b533b13c06af3fff57fa9ca12259b81ab13cd9930b9d58 \
    https://cdn.mysql.com/Downloads/MySQL-8.4/mysql-8.4.13.tar.gz /tmp/mysql.tar.gz
RUN mkdir -p /work \
    && tar -xzf /tmp/mysql.tar.gz -C /work \
    && rm /tmp/mysql.tar.gz

COPY mysql-plugin/adapter /src/adapter
COPY deploy/mysql/init /src/mysql-init

RUN g++ -std=c++20 -O2 -Wall -Wextra -Werror -I/src/adapter/src \
        /src/adapter/tests/golden_test.cc \
        /src/adapter/src/protocol.cc \
        /src/adapter/src/wire.cc \
        /src/adapter/src/resolver.cc \
        -lcrypto \
        -o /tmp/pdns_handler_golden \
    && /tmp/pdns_handler_golden \
    && g++ -std=c++20 -O1 -g -fsanitize=address,undefined \
        -fno-omit-frame-pointer -I/src/adapter/src \
        /src/adapter/tests/golden_test.cc \
        /src/adapter/src/protocol.cc \
        /src/adapter/src/wire.cc \
        /src/adapter/src/resolver.cc \
        -lcrypto \
        -o /tmp/pdns_handler_golden_san \
    && ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
        UBSAN_OPTIONS=halt_on_error=1 /tmp/pdns_handler_golden_san

RUN mkdir -p /work/mysql-${MYSQL_VERSION}/plugin/pdns_handler \
    && cp /src/adapter/CMakeLists.txt /src/adapter/src/* \
        /work/mysql-${MYSQL_VERSION}/plugin/pdns_handler/ \
    && cmake -S /work/mysql-${MYSQL_VERSION} -B /work/build \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DCMAKE_C_COMPILER=/usr/bin/gcc \
        -DCMAKE_CXX_COMPILER=/usr/bin/g++ \
        -DWITH_UNIT_TESTS=OFF \
        -DWITH_ROUTER=OFF \
        -DWITH_NDB=OFF \
        -DWITH_NDBCLUSTER=OFF \
        -DWITH_SSL=system \
        -DWITH_ZLIB=bundled \
        -DWITH_ZSTD=bundled \
        -DWITH_LZ4=bundled \
        -DWITH_ICU=bundled \
        -DWITH_EDITLINE=bundled \
        -DWITH_FIDO=bundled \
        -DWITH_CURL=none \
        -DWITHOUT_GROUP_REPLICATION=1 \
    && cmake --build /work/build --target pdns_handler -j"$(nproc)"

FROM mysql:${MYSQL_VERSION}
ARG MYSQL_VERSION=8.4.13

RUN mkdir -p /run/pdns \
    && chown mysql:mysql /run/pdns

COPY --from=builder \
    /work/build/plugin_output_directory/pdns_handler.so \
    /usr/lib64/mysql/plugin/pdns_handler.so
COPY --from=builder /src/mysql-init/ /docker-entrypoint-initdb.d/
COPY mysql-plugin/adapter/install.sql \
    /docker-entrypoint-initdb.d/99-install-pdns-handler.sql

ENV PDNS_HANDLER_SOCKET=/run/pdns/handler.sock
ENV PDNS_HANDLER_DB=pdns
