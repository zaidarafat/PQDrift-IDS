#!/bin/bash
# Build the exact TLS stack used in the paper (Ubuntu/Debian, run as root).
set -e
apt-get install -y build-essential perl libpcre2-dev zlib1g-dev tcpdump iproute2 ethtool
cd /tmp
git clone --depth 1 --branch openssl-3.5.4 https://github.com/openssl/openssl.git ossl
(cd ossl && ./Configure --prefix=/opt/ossl35 --libdir=lib no-docs no-tests && make -j"$(nproc)" && make install_sw)
mkdir -p /opt/ossl35/ssl && cp ossl/apps/openssl.cnf /opt/ossl35/ssl/
git clone --depth 1 --branch release-1.29.3 https://github.com/nginx/nginx.git nginx
(cd nginx && auto/configure --prefix=/opt/nginx --with-http_ssl_module \
   --with-cc-opt="-I/opt/ossl35/include" --with-ld-opt="-L/opt/ossl35/lib -Wl,-rpath,/opt/ossl35/lib" \
   && make -j"$(nproc)" && make install)
curl -sSL -o curl.tgz https://github.com/curl/curl/releases/download/curl-8_17_0/curl-8.17.0.tar.gz
tar xzf curl.tgz
(cd curl-8.17.0 && ./configure --prefix=/opt/curl35 --with-openssl=/opt/ossl35 --without-libpsl --disable-ldap \
   --without-libidn2 --without-nghttp2 --without-brotli --without-zstd --enable-ssls-export \
   LDFLAGS="-Wl,-rpath,/opt/ossl35/lib" && make -j"$(nproc)" && make install)
pip install -r "$(dirname "$0")/../requirements.txt"
