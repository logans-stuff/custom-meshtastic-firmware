/*
  WiFiClientSecure.cpp - TLS client for Portduino builds, backed by OpenSSL.

  This library is free software; you can redistribute it and/or
  modify it under the terms of the GNU Lesser General Public
  License as published by the Free Software Foundation; either
  version 2.1 of the License, or (at your option) any later version.
*/

#include "WiFiClientSecure.h"
#include "logging.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

namespace {
typedef int (*get_name_f)(int, sockaddr *, socklen_t *);

uint16_t getPort(int fd, const get_name_f getter)
{
    if (!fd)
        return 0;
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    if (getter(fd, reinterpret_cast<struct sockaddr *>(&addr), &len) != 0)
        return 0;
    return ntohs(addr.sin_port);
}

IPAddress getAddr(int fd, const get_name_f getter)
{
    if (!fd)
        return INADDR_NONE;
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    if (getter(fd, reinterpret_cast<struct sockaddr *>(&addr), &len) != 0)
        return INADDR_NONE;
    return IPAddress(addr.sin_addr.s_addr);
}

// Load a PEM certificate (or chain) supplied as an in-memory string into the
// trust store of an SSL_CTX.
bool loadCAFromString(SSL_CTX *ctx, const char *pem)
{
    bool ok = false;
    BIO *bio = BIO_new_mem_buf(pem, -1);
    if (!bio)
        return false;
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    X509 *cert = nullptr;
    while ((cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) != nullptr) {
        if (X509_STORE_add_cert(store, cert) == 1)
            ok = true;
        X509_free(cert);
    }
    BIO_free(bio);
    return ok;
}
} // namespace

WiFiClientSecure::WiFiClientSecure()
{
    // A disconnect mid-write would otherwise raise SIGPIPE and kill us.
    signal(SIGPIPE, SIG_IGN);
}

WiFiClientSecure::~WiFiClientSecure()
{
    stop();
}

void WiFiClientSecure::setInsecure()
{
    insecure = true;
}

void WiFiClientSecure::setCACert(const char *rootCA)
{
    caCert = rootCA;
    insecure = false;
}

void WiFiClientSecure::setCertificate(const char *cert)
{
    clientCert = cert;
}

void WiFiClientSecure::setPrivateKey(const char *key)
{
    privateKey = key;
}

int WiFiClientSecure::connect(IPAddress ip, uint16_t port)
{
    char host[16];
    snprintf(host, sizeof(host), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    return connect(host, port);
}

int WiFiClientSecure::connect(const char *host, uint16_t port)
{
    // The firmware reuses a single persistent instance across reconnects;
    // tear down any prior session so we never leak the SSL/SSL_CTX.
    stop();

    struct hostent *dns = gethostbyname(host);
    if (!dns) {
        log_e("WiFiClientSecure: hostname lookup failed %s", host);
        return false;
    }

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == -1) {
        log_e("WiFiClientSecure: could not create socket");
        return false;
    }

    struct sockaddr_in server;
    server.sin_addr = *((struct in_addr *)dns->h_addr);
    server.sin_family = AF_INET;
    server.sin_port = htons(port);

    if (::connect(sock, (struct sockaddr *)&server, sizeof(server)) < 0) {
        log_e("WiFiClientSecure: TCP connect error");
        ::close(sock);
        return false;
    }

    tlsSock = sock;

    if (!connectSSL(host)) {
        stop();
        return false;
    }

    errorCode = 0;
    ready = -1;

    // Match WiFiClient: non-blocking reads after the (blocking) handshake.
    int flags = fcntl(tlsSock, F_GETFL, 0);
    fcntl(tlsSock, F_SETFL, flags | O_NONBLOCK);

    return true;
}

int WiFiClientSecure::connectSSL(const char *hostForSNI)
{
    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        log_e("WiFiClientSecure: SSL_CTX_new failed");
        return false;
    }

    // Require a reasonably modern TLS version.
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    if (insecure) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
        if (caCert) {
            if (!loadCAFromString(ctx, caCert))
                log_w("WiFiClientSecure: failed to parse provided CA cert");
        } else if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            log_w("WiFiClientSecure: no system CA store available");
        }
    }

    if (clientCert && privateKey) {
        BIO *cbio = BIO_new_mem_buf(clientCert, -1);
        X509 *cx = cbio ? PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr) : nullptr;
        if (cx) {
            SSL_CTX_use_certificate(ctx, cx);
            X509_free(cx);
        }
        if (cbio)
            BIO_free(cbio);

        BIO *kbio = BIO_new_mem_buf(privateKey, -1);
        EVP_PKEY *pk = kbio ? PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr) : nullptr;
        if (pk) {
            SSL_CTX_use_PrivateKey(ctx, pk);
            EVP_PKEY_free(pk);
        }
        if (kbio)
            BIO_free(kbio);
    }

    ssl = SSL_new(ctx);
    if (!ssl) {
        log_e("WiFiClientSecure: SSL_new failed");
        return false;
    }

    SSL_set_fd(ssl, tlsSock);
    // SNI + (when verifying) hostname check against the certificate.
    SSL_set_tlsext_host_name(ssl, hostForSNI);
    if (!insecure) {
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        X509_VERIFY_PARAM_set1_host(param, hostForSNI, 0);
    }

    if (SSL_connect(ssl) != 1) {
        long verifyResult = SSL_get_verify_result(ssl);
        if (verifyResult != X509_V_OK) {
            // Certificate verification rejected the peer (most common cause).
            log_e("WiFiClientSecure: TLS handshake failed: certificate verify error: %s",
                  X509_verify_cert_error_string(verifyResult));
        } else {
            unsigned long e = ERR_get_error();
            char buf[160];
            ERR_error_string_n(e, buf, sizeof(buf));
            log_e("WiFiClientSecure: TLS handshake failed: %s", buf);
        }
        return false;
    }

    log_i("WiFiClientSecure: TLS session established (%s)", SSL_get_version(ssl));
    return true;
}

size_t WiFiClientSecure::write(uint8_t b)
{
    return write(&b, 1);
}

size_t WiFiClientSecure::write(const uint8_t *buf, size_t size)
{
    if (!ssl || !tlsSock || size == 0) {
        setWriteError();
        return 0;
    }
    int ret = SSL_write(ssl, buf, (int)size);
    if (ret <= 0) {
        int err = SSL_get_error(ssl, ret);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
            return 0; // would block; nothing written this call
        errorCode = ECONNRESET;
        setWriteError();
        return 0;
    }
    return (size_t)ret;
}

int WiFiClientSecure::available()
{
    if (!ssl || !tlsSock)
        return 0;

    if (ready == -1) { // nothing buffered, ask OpenSSL for one byte
        uint8_t b;
        int n = SSL_read(ssl, &b, 1);
        if (n == 1) {
            ready = b;
        } else {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
                errorCode = 0; // simply no data right now
            else
                errorCode = ECONNRESET; // closed / fatal
            ready = -1;
        }
    }

    return (ready == -1) ? 0 : 1;
}

int WiFiClientSecure::read()
{
    if (!available())
        return -1;
    int b = ready;
    ready = -1;
    return (uint8_t)b;
}

int WiFiClientSecure::read(uint8_t *buf, size_t size)
{
    if (!ssl || !tlsSock || size == 0)
        return -1;

    size_t off = 0;
    // Drain the one-byte read-ahead buffer first.
    if (ready != -1) {
        buf[off++] = (uint8_t)ready;
        ready = -1;
        if (off == size)
            return (int)off;
    }

    int n = SSL_read(ssl, buf + off, (int)(size - off));
    if (n <= 0) {
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
            return off > 0 ? (int)off : 0;
        errorCode = ECONNRESET;
        return off > 0 ? (int)off : -1;
    }
    return (int)(off + n);
}

int WiFiClientSecure::peek()
{
    if (!available())
        return -1;
    return ready;
}

void WiFiClientSecure::flush() {}

void WiFiClientSecure::stop()
{
    freeSSL();
    if (tlsSock) {
        ::close(tlsSock);
        tlsSock = 0;
    }
    ready = -1;
}

void WiFiClientSecure::freeSSL()
{
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        ssl = nullptr;
    }
    if (ctx) {
        SSL_CTX_free(ctx);
        ctx = nullptr;
    }
}

uint8_t WiFiClientSecure::connected()
{
    if (!ssl || !tlsSock)
        return 0;
    // available() refreshes errorCode and may detect a remote close.
    if (errorCode != 0)
        return 0;
    available();
    return errorCode == 0;
}

uint8_t WiFiClientSecure::status()
{
    return (ssl && tlsSock) ? 4 /* ESTABLISHED */ : 0 /* CLOSED */;
}

WiFiClientSecure::operator bool()
{
    return connected();
}

IPAddress WiFiClientSecure::remoteIP() const
{
    return getAddr(tlsSock, &getpeername);
}

uint16_t WiFiClientSecure::remotePort() const
{
    return getPort(tlsSock, &getpeername);
}

IPAddress WiFiClientSecure::localIP() const
{
    return getAddr(tlsSock, &getsockname);
}

uint16_t WiFiClientSecure::localPort() const
{
    return getPort(tlsSock, &getsockname);
}
