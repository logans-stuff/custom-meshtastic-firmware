/*
  WiFiClientSecure.h - TLS client for Portduino (native/Linux & macOS) builds.

  Mirrors the Arduino/ESP32 WiFiClientSecure API closely enough for the
  Meshtastic firmware's MQTT module (and PubSubClient) to negotiate a TLS
  session over the POSIX-socket WiFiClient. Backed by OpenSSL, which the
  native PlatformIO environments already link against.

  This library is free software; you can redistribute it and/or
  modify it under the terms of the GNU Lesser General Public
  License as published by the Free Software Foundation; either
  version 2.1 of the License, or (at your option) any later version.
*/

#ifndef wificlientsecure_h
#define wificlientsecure_h

#include "WiFiClient.h"

// Opaque OpenSSL types so consumers don't need the OpenSSL headers.
typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;

class WiFiClientSecure : public WiFiClient {

public:
  WiFiClientSecure();
  ~WiFiClientSecure();

  // Disable certificate verification (accept any server certificate).
  void setInsecure();
  // Provide a PEM-encoded root CA bundle used to verify the server.
  void setCACert(const char *rootCA);
  // Optional client certificate / key (PEM). Stored for mutual TLS.
  void setCertificate(const char *clientCert);
  void setPrivateKey(const char *privateKey);

  // Client interface (all routed through the TLS session once connected).
  int connect(IPAddress ip, uint16_t port) override;
  int connect(const char *host, uint16_t port) override;
  size_t write(uint8_t) override;
  size_t write(const uint8_t *buf, size_t size) override;
  int available() override;
  int read() override;
  int read(uint8_t *buf, size_t size) override;
  int peek() override;
  void flush() override;
  void stop() override;
  uint8_t connected() override;
  operator bool() override;

  uint8_t status();

  IPAddress remoteIP() const override;
  uint16_t remotePort() const override;
  IPAddress localIP() const override;
  uint16_t localPort() const override;

  using Print::write;

private:
  int connectSSL(const char *hostForSNI);
  void freeSSL();

  int tlsSock = 0; // owned socket fd (0 == not connected)
  SSL *ssl = nullptr;
  SSL_CTX *ctx = nullptr;

  bool insecure = false;
  const char *caCert = nullptr;
  const char *clientCert = nullptr;
  const char *privateKey = nullptr;

  int ready = -1;   // one-byte read-ahead buffer, mirrors WiFiClient
  int errorCode = -1;
};

#endif
