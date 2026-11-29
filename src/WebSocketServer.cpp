#include "WebSocketServer.h"

// https://developer.mozilla.org/en-US/docs/Web/API/WebSockets_API/Writing_WebSocket_servers

namespace net {

WebSocketServer::WebSocketServer(uint16_t port, uint8_t maxConnections) 
  : m_server{port},
    m_sockets{new WebSocket*[maxConnections]{}},
    m_maxConnections{maxConnections} {}  

WebSocketServer::~WebSocketServer() { 
  shutdown(); 
  delete[] m_sockets;
}

void WebSocketServer::begin(const verifyClientCallback &verifyClient,
  const protocolHandlerCallback &protocolHandler) {
  _verifyClient = verifyClient;
  _protocolHandler = protocolHandler;
  m_server.begin();
}
void WebSocketServer::shutdown() {
  for (uint8_t i = 0; i < m_maxConnections; ++i) {
    auto ws = m_sockets[i];
    if (ws) {
      ws->close(WebSocket::CloseCode::GOING_AWAY, true);
      SAFE_DELETE(ws);
    }
  }

  // Here I should call something like m_server.close() but unfortunately
  // EthernetServer does not implement anything like that
  // #TODO server state enum?
}

void WebSocketServer::broadcast(
  const WebSocket::DataType dataType, const char *message, uint16_t length) {
  for (uint8_t i = 0; i < m_maxConnections; ++i) {
    auto ws = m_sockets[i];
    if (ws && ws->getReadyState() == WebSocket::ReadyState::OPEN)
      ws->send(dataType, message, length);
  }
}

void WebSocketServer::listen() {
  _cleanDeadConnections();

  if (countClients() < m_maxConnections){
    auto client = m_server.available();
    if (client) {
      auto ws = _getWebSocket(client);
      if (!ws) {
        // A new client
        bool clientRequestFailed = false;
        for (uint8_t i = 0; i < m_maxConnections; ++i) {
          auto &it = m_sockets[i];
          if (!it) {
            char selectedProtocol[MAX_PROTOCOL_LEN]{};
            if (_handleRequest(client, selectedProtocol)) {
              ws = new WebSocket{client, *selectedProtocol ? selectedProtocol : nullptr};
              if (!clientRequestFailed && !ws) {
                // Heap exhausted: reject cleanly and release the TCP socket
                if (client.connected()) {
                  // Server is full: only send 503 if the client is still connected
                  _rejectRequest(client, WebSocketError::SERVICE_UNAVAILABLE);
                  client.stop();
                }
                clientRequestFailed = true;
                break;
              }

              it = ws;
              if (_onConnection) _onConnection(*ws);
            } else {
              clientRequestFailed = true;
            }
            break;
          }
        }

        if (!clientRequestFailed && !ws) {
          // Server is full: send 503 and ensure TCP connection is closed
          _rejectRequest(client, WebSocketError::SERVICE_UNAVAILABLE);
          client.stop();
        }
      }
    }
  }
  for (uint8_t i = 0; i < m_maxConnections; ++i) {
    auto it = m_sockets[i];
    if (it && it->m_client.connected() && it->m_client.available()) {
      it->_readFrame();
    }
  }
}

uint8_t WebSocketServer::countClients() const {
  uint8_t count{0};
  for (uint8_t i = 0; i < m_maxConnections; ++i) {
    auto ws = m_sockets[i];
    if (ws && ws->isAlive()) ++count;
  } 
  return count;
}

void WebSocketServer::onConnection(const onConnectionCallback &callback) {
  _onConnection = callback;
}

WebSocket *WebSocketServer::_getWebSocket(NetClient &client) const {
  for (uint8_t i = 0; i < m_maxConnections; ++i) {
    auto ws = m_sockets[i];
    if (ws && ws->m_client == client) return ws;
  }
  return nullptr;
}

//
// Read client request:
//
// [1] GET /chat HTTP/1.1
// [2] Host: example.com:8000
// [3] Upgrade: websocket
// [4] Connection: Upgrade
// [5] Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
// [6] Sec-WebSocket-Version: 13
// [7]
//
bool WebSocketServer::_handleRequest(
  NetClient &client, char selectedProtocol[]) {
#if NETWORK_CONTROLLER == NETWORK_CONTROLLER_WIFI
  uint32_t kHandshakeTimeoutMs = 2000; // 2-second timeout limit
  uint32_t startTime = millis();

  while (!client.available()) {
    // Exit if the client disconnects or the timeout expires
    if (!client.connected() || (millis() - startTime >= kHandshakeTimeoutMs)) {
      __debugOutput(F("Timeout or client disconnected"));
      client.stop(); // Release the socket
      return false;
    }
    delay(10);
    __debugOutput(F("."));
  }
#endif

  // Large enough to hold the longest header field
  //  Chrome: 'User-Agent' = ~126 characters
  //  Edge: 'User-Agent' = ~141 characters
  //  Firefox: 'User-Agent' = ~90 characters
  //  Opera: 'User-Agent' = ~145 characters
  char buffer[160]{};

  char secKey[32]{}; // Holds client Sec-WebSocket-Key
  uint8_t flags{0};
  char protocols[32]{};

  int32_t bite{-1};
  byte currentLine{0};
  byte counter{0};

  while ((bite = client.read()) != -1) {
    // Reject oversized header lines immediately (Fail-Fast)
    if (counter >= sizeof(buffer) - 1) {
      _rejectRequest(client, WebSocketError::BAD_REQUEST);
      return false;
    }

    buffer[counter++] = static_cast<char>(bite);

    if (bite == '\n') {
      // Guarantee null-termination before calling C-string functions
      buffer[counter] = '\0';

      const size_t lineBreakPos = strcspn(buffer, "\r\n");
      buffer[lineBreakPos] = '\0';
#ifdef _DUMP_HANDSHAKE
      printf(F("[Line #%u] %s\n"), currentLine, buffer);
#endif

      char *rest{buffer};

      //
      // [1] GET method:
      //

      if (currentLine == 0) {
        if (!_isValidGET(rest)) {
          _rejectRequest(client, WebSocketError::BAD_REQUEST);
          return false;
        }
      } else {
        if (lineBreakPos > 0) {
          auto header = strtok_r(rest, ":", &rest);
          if (!header || !rest) {
            _rejectRequest(client, WebSocketError::BAD_REQUEST);
            return false;
          }
          char *value{nullptr};

          //
          // [2] Host header:
          //

          if (strcasecmp_P(header, (PGM_P)F("Host")) == 0) {
            // #TODO ... or not
          }

          //
          // [3] Upgrade header:
          //

          else if (strcasecmp_P(header, (PGM_P)F("Upgrade")) == 0) {
            value = strtok_r(rest, " ", &rest);
            if (!value || !_isValidUpgrade(value)) {
              _rejectRequest(client, WebSocketError::BAD_REQUEST);
              return false;
            }
            flags |= kValidUpgradeHeader;
          }

          //
          // [4] Connection header:
          //

          else if (strcasecmp_P(header, (PGM_P)F("Connection")) == 0) {
            if (rest && _isValidConnection(rest))
              flags |= kValidConnectionHeader;
          }

          //
          // [5] Sec-WebSocket-Key header:
          //

          else if (strcasecmp_P(header, (PGM_P)F("Sec-WebSocket-Key")) == 0) {
            value = strtok_r(rest, " ", &rest);
            if (!value) {
              _rejectRequest(client, WebSocketError::BAD_REQUEST);
              return false;
            }
            const size_t valueLen = strlen(value);
            if (valueLen == 0 || valueLen >= sizeof(secKey)) {
              _rejectRequest(client, WebSocketError::BAD_REQUEST);
              return false;
            }
            // Safe copy: value is guaranteed non-null and within bounds
            memcpy(secKey, value, valueLen + 1);
          }

          //
          // [6] Sec-WebSocket-Version header:
          //

          else if (strcasecmp_P(header, (PGM_P)F("Sec-WebSocket-Version")) ==
                   0) {
            value = strtok_r(rest, " ", &rest);
            if (!value || !_isValidVersion(atoi(value))) {
              _rejectRequest(client, WebSocketError::BAD_REQUEST);
              return false;
            }
            flags |= kValidVersion;
          }

          //
          // Sec-WebSocket-Protocol (optional):
          //

          else if (strcasecmp_P(header, (PGM_P)F("Sec-WebSocket-Protocol")) ==
                   0) {
            size_t protoLen = strlen(protocols);

            while (rest != nullptr) {
              const char *pch = strtok_r(rest, ",", &rest);
              if (!pch) {
                break; // No more tokens available
              }

              // Safely skip any leading whitespace (0 or more spaces/tabs)
              while (*pch == ' ' || *pch == '\t') {
                ++pch;
              }

              const size_t tokenLen = strlen(pch);
              if (tokenLen == 0) {
                continue; // Skip empty protocol entries
              }

              // Calculate required space: comma separator (if not first) + token + '\0'
              const size_t sepLen = (protoLen > 0) ? 1 : 0;
              if (protoLen + sepLen + tokenLen >= sizeof(protocols)) {
                _rejectRequest(client, WebSocketError::BAD_REQUEST);
                return false;
              }

              if (sepLen > 0) {
                protocols[protoLen++] = ',';
              }

              memcpy(protocols + protoLen, pch, tokenLen + 1);
              protoLen += tokenLen;
            }
          }

          //
          // [ ] Other headers
          //

          else {
            if (_verifyClient) {
              value = strtok_r(rest, " ", &rest);
              if (!_verifyClient(fetchRemoteIp(client), header, value)) {
                _rejectRequest(client, WebSocketError::CONNECTION_REFUSED);
                return false;
              }
            }
          }
        }

        //
        // [7] Empty line (end of request)
        //

        else {
          const auto errorCode = _validateHandshake(flags, secKey);
          if (errorCode != WebSocketError::NO_ERROR) {
            _rejectRequest(client, errorCode);
            return false;
          }

          selectedProtocol[0] = '\0';
          if (*protocols) {
            char *protocolRest = nullptr;
            const char *chosen = _protocolHandler
                                  ? _protocolHandler(protocols)
                                  : strtok_r(protocols, ",", &protocolRest);

            if (chosen) {
              const size_t chosenLen = strlen(chosen);
              if (chosenLen >= MAX_PROTOCOL_LEN) {
                _rejectRequest(client, WebSocketError::BAD_REQUEST);
                return false;
              }

              // Safe copy: pointer is non-null and length fits within destination buffer
              memcpy(selectedProtocol, chosen, chosenLen + 1);
            }
          }
          _acceptRequest(client, secKey, selectedProtocol);
          return true;
        }
      }

      memset(buffer, '\0', sizeof(buffer));
      counter = 0;

      // Prevent uint8_t wrap-around (Header Smuggling via empty lines)
      if (currentLine == UINT8_MAX) {
        _rejectRequest(client, WebSocketError::BAD_REQUEST);
        return false;
      }

      ++currentLine;
    }
  }

  _rejectRequest(client, WebSocketError::BAD_REQUEST);
  return false;
}
bool WebSocketServer::_isValidGET(char *line) {
  char *rest{line};
  byte tokenCount{0};

  while (rest != nullptr) {
    const char *pch = strtok_r(rest, " ", &rest);
    if (!pch) {
      break; // Ignore trailing spaces safely without passing nullptr to strcmp_P
    }

    switch (tokenCount) {
    case 0:
      if (strcmp_P(pch, (PGM_P)F("GET")) != 0) {
        return false;
      }
      break;
    case 1:
      // Path doesn't matter, as long as it is non-empty (guaranteed by strtok_r)
      break;
    case 2:
      if (strcmp_P(pch, (PGM_P)F("HTTP/1.1")) != 0) {
        return false;
      }
      break;
    default:
      // Reject extra unexpected tokens
      return false;
    }

    ++tokenCount;
  }

  // Must contain exactly 3 tokens: "GET", "<path>", "HTTP/1.1"
  return tokenCount == 3;
}
bool WebSocketServer::_isValidUpgrade(const char *value) {
  return strcasecmp_P(value, (PGM_P)F("websocket")) == 0;
}
bool WebSocketServer::_isValidConnection(char *value) {
  char *rest{value};
  char *item{nullptr};

  // Firefox sends: "Connection: keep-alive, Upgrade"
  // simple "includes" check:
  while ((item = strtok_r(rest, ",", &rest))) {
    if (strstr_P(item, (PGM_P)F("Upgrade")) != nullptr) {
      return true;
    }
  }

  return false;
}
bool WebSocketServer::_isValidVersion(uint8_t version) {
  switch (version) {
  case 8:
  case 13:
    return true;
  }
  return false;
}
WebSocketError WebSocketServer::_validateHandshake(
  uint8_t flags, const char *secKey) {
  if ((flags & (kValidConnectionHeader | kValidUpgradeHeader)) !=
      (kValidConnectionHeader | kValidUpgradeHeader)) {
    return WebSocketError::UPGRADE_REQUIRED;
  }

  if (!(flags & kValidVersion) || strlen(secKey) == 0)
    return WebSocketError::BAD_REQUEST;

  return WebSocketError::NO_ERROR;
}
void WebSocketServer::_rejectRequest(
  NetClient &client, const WebSocketError code) {
  switch (code) {
  case WebSocketError::CONNECTION_REFUSED: {
    client.println(F("HTTP/1.1 111 Connection refused"));
    break;
  }
  case WebSocketError::BAD_REQUEST: {
    client.println(F("HTTP/1.1 400 Bad Request"));
    break;
  }
  case WebSocketError::UPGRADE_REQUIRED: {
    client.println(F("HTTP/1.1 426 Upgrade Required"));
    break;
  }
  case WebSocketError::SERVICE_UNAVAILABLE: {
    client.println(F("HTTP/1.1 503 Service Unavailable"));
    break;
  }
  default: {
    client.println(F("HTTP/1.1 501 Not Implemented"));
    break;
  }
  }

  client.stop();
}

//
// Send response:
//
// [1] HTTP/1.1 101 Switching Protocols
// [2] Upgrade: websocket
// [3] Connection: Upgrade
// [4] Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
// [5]
//
void WebSocketServer::_acceptRequest(
  NetClient &client, const char *secKey, const char *protocol) {
  client.println(F("HTTP/1.1 101 Switching Protocols"));
  // client.println(F("Server: Arduino"));
  client.println(F("X-Powered-By: mWebSockets"));
  client.println(F("Upgrade: websocket"));
  client.println(F("Connection: Upgrade"));

  // 22 characters for header + 28 for accept key + 1 for NULL
  char buffer[51]{};
  strcpy_P(buffer, (PGM_P)F("Sec-WebSocket-Accept: ")); // 22
  encodeSecKey(secKey, buffer + 22);
  client.println(buffer);

  if (protocol[0] != '\0') {
    // NOTE: Up to 26 characters for protocol value
    snprintf_P(
      buffer, sizeof(buffer), (PGM_P)F("Sec-WebSocket-Protocol: %s"), protocol);
    client.println(buffer);
  }

  client.println();
}

void WebSocketServer::_cleanDeadConnections() {
  for (uint8_t i = 0; i < m_maxConnections; ++i) {
    auto &it = m_sockets[i];
    if (it && !it->isAlive()) {
      // Detach pointer first to prevent re-entrancy or double-free inside callback
      WebSocket *deadSocket = it;
      it = nullptr;

      // Notify application before destroying the object so metadata remains readable
      if (deadSocket->_onClose) {
        deadSocket->_onClose(*deadSocket, WebSocket::CloseCode::ABNORMAL_CLOSURE, nullptr, 0);
      }

      // Destroy object (triggers destructor to release underlying TCP socket)
      delete deadSocket;
    }
  }
}

} // namespace net
