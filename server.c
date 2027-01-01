#include "../host/services.h"
#include "../json/host.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define SERVER_LISTENERS 4
#define SERVER_CLIENTS 16
#define SERVER_HEADER_MAX 32768
#define SERVER_BODY_MAX 1048576
#define SERVER_MESSAGE_MAX 8388608
#define SERVER_QUEUE_MAX 4194304
#define SERVER_HEADERS_MAX 32
#define SERVER_EVENTS_MAX 64
#define SERVER_PATH_MAX 2048
#define SERVER_REFUSED_MAX 64

/* One connected socket. HTTP clients keep a parsed request until respond;
   accepted websocket clients keep an assembling frame. */
typedef struct {
  int id, fd;
  int websocket, upgrade, closing, dead, reported;
  int request_reported;
  char *in;
  size_t in_length, in_capacity;
  char *out;
  size_t out_length, out_capacity, out_sent;
  int has_request;
  char *method, *path, *body;
  size_t body_length;
  char *names[SERVER_HEADERS_MAX], *values[SERVER_HEADERS_MAX];
  size_t header_count;
  char *key;
  int frame_opcode;
  char *frame;
  size_t frame_length, frame_capacity;
} Client;

/* lan holds the bound address of a lanOnly listener, or zero. An inherited
   listener can hold every address, so each connection names its own. */
typedef struct {
  int id, fd, inherited;
  struct in_addr lan;
  Client clients[SERVER_CLIENTS];
} Listener;

/* One private address on an active local network interface. */
typedef struct {
  char name[IFNAMSIZ];
  struct in_addr address, mask;
} LanAddress;

typedef struct {
  Listener listeners[SERVER_LISTENERS];
  int next_id, next_client, inherited;
} Server;

static void server_flush_client(Client *client);
static void server_queue_frame(Client *client, int opcode, const char *data,
                               size_t length);
static void server_close_socket(Client *client);
static int server_utf8_valid(const char *s, size_t length);

/* Replies are raw JSON data. A value with no RFC 8259 form is a defect in
 * this provider: fail with its name instead of dropping it. */
static ZxValue server_wire(ZxRuntime *r, ZxValue data) {
  ZiranJsonHostResult written = ziran_json_host_write(r, data);
  if (written.error) {
    zx_error("server JSON data: %s", written.error);
  }
  return written.value;
}

static ZxValue server_error(ZxRuntime *r, const char *error) {
  ZxValue keys[] = {zx_utf8(r, "state"), zx_utf8(r, "error")};
  ZxValue values[] = {zx_utf8(r, "error"), zx_utf8(r, error)};
  return server_wire(r, zx_object(r, keys, values, 2));
}

/* RFC 3174 SHA-1 over a single block stream, for websocket accept keys. */
static void server_sha1(const unsigned char *data, size_t length,
                        unsigned char digest[20]) {
  unsigned int state[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
  size_t total = length + 1;
  while (total % 64 != 56) {
    total++;
  }
  total += 8;
  unsigned char *message = calloc(total, 1);
  if (!message) {
    zx_error("out of memory");
  }
  memcpy(message, data, length);
  message[length] = 0x80;
  unsigned long long bits = (unsigned long long)length * 8;
  for (int i = 0; i < 8; i++) {
    message[total - 1 - i] = (unsigned char)(bits >> (8 * i));
  }
  for (size_t block = 0; block < total / 64; block++) {
    unsigned int w[80];
    for (int i = 0; i < 16; i++) {
      w[i] = ((unsigned int)message[block * 64 + i * 4] << 24) |
             ((unsigned int)message[block * 64 + i * 4 + 1] << 16) |
             ((unsigned int)message[block * 64 + i * 4 + 2] << 8) |
             (unsigned int)message[block * 64 + i * 4 + 3];
    }
    for (int i = 16; i < 80; i++) {
      unsigned int value = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = (value << 1) | (value >> 31);
    }
    unsigned int a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (int i = 0; i < 80; i++) {
      unsigned int f, k;
      if (i < 20) {
        f = (b & c) | ((~b) & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }
      unsigned int temp = ((a << 5) | (a >> 27)) + f + e + k + w[i];
      e = d;
      d = c;
      c = (b << 30) | (b >> 2);
      b = a;
      a = temp;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
  }
  free(message);
  for (int i = 0; i < 5; i++) {
    digest[i * 4] = (unsigned char)(state[i] >> 24);
    digest[i * 4 + 1] = (unsigned char)(state[i] >> 16);
    digest[i * 4 + 2] = (unsigned char)(state[i] >> 8);
    digest[i * 4 + 3] = (unsigned char)state[i];
  }
}

static void server_base64(const unsigned char *data, size_t length, char *out) {
  static const char table[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t o = 0;
  for (size_t i = 0; i < length; i += 3) {
    unsigned int value = (unsigned int)data[i] << 16;
    if (i + 1 < length) {
      value |= (unsigned int)data[i + 1] << 8;
    }
    if (i + 2 < length) {
      value |= (unsigned int)data[i + 2];
    }
    out[o++] = table[(value >> 18) & 63];
    out[o++] = table[(value >> 12) & 63];
    out[o++] = i + 1 < length ? table[(value >> 6) & 63] : '=';
    out[o++] = i + 2 < length ? table[value & 63] : '=';
  }
  out[o] = 0;
}

static ZxValue server_field(ZxRuntime *r, ZxValue value, const char *name) {
  return value.type == ZX_OBJECT ? zx_get(r, value, zx_utf8(r, name)) : zx_void();
}

static char *server_text(ZxRuntime *r, ZxValue value, size_t max) {
  if (value.type != ZX_STRING || value.heap->length > max) {
    return NULL;
  }
  size_t length;
  char *s = zx_to_utf8_bytes(r, value, &length);
  if (length > max || memchr(s, 0, length)) {
    free(s);
    return NULL;
  }
  return s;
}

static int server_integer(ZxValue value, double min, double max) {
  return value.type == ZX_NUMBER && value.number >= min && value.number <= max &&
         value.number == (double)(size_t)value.number;
}

/* Copy bytes, replacing invalid UTF-8 with U+FFFD so wire data can become a
   guest string. Returns a malloc'd NUL-terminated buffer. */
static char *server_sanitized(const char *s, size_t length, size_t *out_length) {
  char *copy = malloc(length * 3 + 1);
  if (!copy) {
    zx_error("out of memory");
  }
  size_t o = 0;
  for (size_t i = 0; i < length;) {
    unsigned char c = (unsigned char)s[i];
    if (c < 128) {
      copy[o++] = (char)c;
      i++;
      continue;
    }
    size_t follow = c >= 240 ? 3 : c >= 224 ? 2 : c >= 194 ? 1 : 0;
    int valid = follow && i + follow < length + 1 && i + follow <= length;
    for (size_t k = 1; valid && k <= follow; k++) {
      if (((unsigned char)s[i + k] & 192) != 128) {
        valid = 0;
      }
    }
    if (!valid) {
      copy[o++] = (char)239;
      copy[o++] = (char)191;
      copy[o++] = (char)189;
      i++;
      continue;
    }
    for (size_t k = 0; k <= follow; k++) {
      copy[o++] = s[i + k];
    }
    i += follow + 1;
  }
  copy[o] = 0;
  *out_length = o;
  return copy;
}

static int server_hex_value(unsigned char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

static unsigned char *server_hex_bytes(const char *s, size_t length, size_t *out) {
  if (length % 2) {
    return NULL;
  }
  unsigned char *bytes = malloc(length / 2 ? length / 2 : 1);
  if (!bytes) {
    zx_error("out of memory");
  }
  for (size_t i = 0; i < length; i += 2) {
    int high = server_hex_value((unsigned char)s[i]);
    int low = server_hex_value((unsigned char)s[i + 1]);
    if (high < 0 || low < 0) {
      free(bytes);
      return NULL;
    }
    bytes[i / 2] = (unsigned char)(high * 16 + low);
  }
  *out = length / 2;
  return bytes;
}

static void server_buffer_reserve(char **buffer, size_t *capacity, size_t needed) {
  if (needed <= *capacity) {
    return;
  }
  size_t grown = *capacity ? *capacity : 4096;
  while (grown < needed) {
    grown *= 2;
  }
  char *space = realloc(*buffer, grown);
  if (!space) {
    zx_error("out of memory");
  }
  *buffer = space;
  *capacity = grown;
}

static void server_queue_frame(Client *client, int opcode, const char *data,
                               size_t length) {
  if (length > SERVER_MESSAGE_MAX ||
      client->out_length - client->out_sent + length + 10 > SERVER_QUEUE_MAX) {
    client->dead = 1;
    return;
  }
  unsigned char header[10];
  size_t header_length = 0;
  header[header_length++] = (unsigned char)(0x80 | opcode);
  if (length < 126) {
    header[header_length++] = (unsigned char)length;
  } else if (length < 65536) {
    header[header_length++] = 126;
    header[header_length++] = (unsigned char)(length >> 8);
    header[header_length++] = (unsigned char)length;
  } else {
    header[header_length++] = 127;
    for (int i = 7; i >= 0; i--) {
      header[header_length++] = (unsigned char)((unsigned long long)length >> (8 * i));
    }
  }
  server_buffer_reserve(&client->out, &client->out_capacity,
                        client->out_length + header_length + length);
  memcpy(client->out + client->out_length, header, header_length);
  client->out_length += header_length;
  if (length) {
    memcpy(client->out + client->out_length, data, length);
    client->out_length += length;
  }
}

static void server_request_clear(Client *client) {
  free(client->method);
  free(client->path);
  free(client->body);
  free(client->key);
  for (size_t i = 0; i < SERVER_HEADERS_MAX; i++) {
    free(client->names[i]);
    free(client->values[i]);
    client->names[i] = NULL;
    client->values[i] = NULL;
  }
  client->method = client->path = client->body = client->key = NULL;
  client->body_length = client->header_count = 0;
  client->has_request = client->upgrade = 0;
}

static void server_close_socket(Client *client) {
  if (client->fd >= 0) {
    close(client->fd);
    client->fd = -1;
  }
  client->dead = 1;
}

static void server_client_clear(Client *client) {
  server_close_socket(client);
  server_request_clear(client);
  free(client->in);
  free(client->out);
  free(client->frame);
  memset(client, 0, sizeof *client);
  client->fd = -1;
}

static int server_token_char(unsigned char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

static int server_contains_ci(const char *value, const char *token) {
  size_t n = strlen(token);
  for (; *value; value++) {
    size_t i = 0;
    while (i < n && value[i] && (value[i] | 32) == (token[i] | 32)) {
      i++;
    }
    if (i == n) {
      return 1;
    }
  }
  return 0;
}

static int server_header_find(Client *client, const char *name) {
  for (size_t i = 0; i < client->header_count; i++) {
    size_t j = 0;
    const char *a = client->names[i], *b = name;
    while (a[j] && b[j] && (a[j] | 32) == (b[j] | 32)) {
      j++;
    }
    if (!a[j] && !b[j]) {
      return (int)i;
    }
  }
  return -1;
}

/* Parse one buffered HTTP request. Returns 1 when a request is complete,
   0 while more bytes are needed, and -1 on a protocol violation. */
static int server_parse_request(Client *client) {
  size_t header_end = 0;
  while (header_end + 3 < client->in_length) {
    if (client->in[header_end] == '\r' && client->in[header_end + 1] == '\n' &&
        client->in[header_end + 2] == '\r' && client->in[header_end + 3] == '\n') {
      break;
    }
    header_end++;
  }
  if (header_end + 3 >= client->in_length) {
    return client->in_length > SERVER_HEADER_MAX ? -1 : 0;
  }
  header_end += 4;
  char *text = malloc(header_end + 1);
  if (!text) {
    zx_error("out of memory");
  }
  memcpy(text, client->in, header_end);
  text[header_end] = 0;
  char *cursor = text, *line = NULL;
  size_t line_length = 0;
  while ((line = cursor, line_length = strcspn(cursor, "\n")),
         *(cursor += line_length)) {
    cursor++;
    if (line_length && line[line_length - 1] == '\r') {
      line_length--;
    }
    line[line_length] = 0;
    if (!client->method) {
      char *space = strchr(line, ' ');
      if (!space) {
        goto failed;
      }
      *space = 0;
      size_t method_length = (size_t)(space - line);
      if (!method_length || method_length > 16) {
        goto failed;
      }
      for (size_t i = 0; i < method_length; i++) {
        if (!server_token_char((unsigned char)line[i])) {
          goto failed;
        }
      }
      client->method = strdup(line);
      char *path = space + 1;
      char *end = strchr(path, ' ');
      if (!end || !*path || *path == ' ') {
        goto failed;
      }
      *end = 0;
      size_t path_length = strlen(path);
      if (path_length > SERVER_PATH_MAX) {
        goto failed;
      }
      for (size_t i = 0; i < path_length; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c <= 32 || c >= 127) {
          goto failed;
        }
      }
      client->path = strdup(path);
      if (strncmp(end + 1, "HTTP/1.", 7)) {
        goto failed;
      }
      continue;
    }
    if (!line_length) {
      continue;
    }
    char *colon = strchr(line, ':');
    if (!colon || colon == line) {
      goto failed;
    }
    *colon = 0;
    char *value = colon + 1;
    while (*value == ' ' || *value == '\t') {
      value++;
    }
    size_t name_length = strlen(line), value_length = strlen(value);
    if (!name_length || name_length > 128 || value_length > 8192 ||
        client->header_count >= SERVER_HEADERS_MAX) {
      goto failed;
    }
    for (size_t i = 0; i < name_length; i++) {
      if (!server_token_char((unsigned char)line[i])) {
        goto failed;
      }
    }
    for (size_t i = 0; i < value_length; i++) {
      unsigned char c = (unsigned char)value[i];
      if (c != 9 && (c < 32 || c > 126)) {
        goto failed;
      }
    }
    client->names[client->header_count] = strdup(line);
    client->values[client->header_count] = strdup(value);
    client->header_count++;
  }
  free(text);
  long length = 0;
  int content = server_header_find(client, "content-length");
  if (content >= 0) {
    length = strtol(client->values[content], NULL, 10);
    if (length < 0 || (unsigned long)length > SERVER_BODY_MAX) {
      return -1;
    }
  }
  if (client->in_length < header_end + (size_t)length) {
    return 0;
  }
  client->body_length = (size_t)length;
  if (client->body_length) {
    client->body = malloc(client->body_length);
    if (!client->body) {
      zx_error("out of memory");
    }
    memcpy(client->body, client->in + header_end, client->body_length);
  }
  int connection = server_header_find(client, "connection"),
      upgrade = server_header_find(client, "upgrade"),
      key = server_header_find(client, "sec-websocket-key");
  client->upgrade = connection >= 0 && upgrade >= 0 && key >= 0 &&
                    server_contains_ci(client->values[connection], "upgrade") &&
                    server_contains_ci(client->values[upgrade], "websocket") &&
                    strlen(client->values[key]) >= 16 &&
                    strlen(client->values[key]) <= 128;
  if (client->upgrade) {
    client->key = strdup(client->values[key]);
  }
  size_t left = client->in_length - header_end - client->body_length;
  if (left) {
    memmove(client->in, client->in + header_end + client->body_length, left);
  }
  client->in_length = left;
  client->has_request = 1;
  return 1;
failed:
  free(text);
  return -1;
}

static const char server_hex[] = "0123456789abcdef";

static void server_push_message(ZxRuntime *r, Client *client, int binary,
                                const char *data, size_t length, ZxValue messages[],
                                int *count) {
  ZxValue keys[3], values[3];
  size_t pairs = 0;
  keys[pairs] = zx_utf8(r, "clientId");
  values[pairs++] = zx_number(client->id);
  if (binary) {
    char *hex = malloc(length * 2 + 1);
    if (!hex) {
      zx_error("out of memory");
    }
    for (size_t i = 0; i < length; i++) {
      unsigned char byte = (unsigned char)data[i];
      hex[i * 2] = server_hex[byte >> 4];
      hex[i * 2 + 1] = server_hex[byte & 15];
    }
    hex[length * 2] = 0;
    keys[pairs] = zx_utf8(r, "bytes");
    values[pairs++] = zx_utf8(r, hex);
    free(hex);
  } else {
    size_t clean_length;
    char *clean = server_sanitized(data, length, &clean_length);
    keys[pairs] = zx_utf8(r, "text");
    values[pairs++] = zx_utf8_bytes(r, clean, clean_length);
    free(clean);
  }
  messages[(*count)++] = zx_object(r, keys, values, pairs);
}

static int server_utf8_valid(const char *s, size_t length) {
  for (size_t i = 0; i < length;) {
    unsigned char c = (unsigned char)s[i];
    if (c < 128) {
      i++;
      continue;
    }
    size_t follow = c >= 240 ? 3 : c >= 224 ? 2 : c >= 194 ? 1 : 0;
    if (!follow || i + follow >= length + 1) {
      return 0;
    }
    for (size_t k = 1; k <= follow; k++) {
      if (((unsigned char)s[i + k] & 192) != 128) {
        return 0;
      }
    }
    i += follow + 1;
  }
  return 1;
}

/* Parse buffered websocket frames, pushing message events. Returns the number
   of bytes consumed; the caller compacts the buffer. */
static size_t server_parse_frames(ZxRuntime *r, Listener *listener, Client *client,
                                  ZxValue messages[], int *count, int max,
                                  ZxValue closed[], int *closed_count, int closed_max) {
  size_t offset = 0;
  (void)listener;
  while (*count < max) {
    if (client->in_length - offset < 2) {
      break;
    }
    unsigned char first = (unsigned char)client->in[offset];
    unsigned char second = (unsigned char)client->in[offset + 1];
    int fin = (first & 0x80) != 0, opcode = first & 0x0f;
    int masked = (second & 0x80) != 0, len7 = second & 0x7f;
    if ((first & 0x70) || !masked || (opcode >= 8 && (!fin || len7 > 125))) {
      server_close_socket(client);
      break;
    }
    size_t header = 2;
    unsigned long long length = len7;
    if (len7 == 126) {
      if (client->in_length - offset < 4) {
        break;
      }
      length = ((unsigned long long)(unsigned char)client->in[offset + 2] << 8) |
               (unsigned char)client->in[offset + 3];
      header = 4;
    } else if (len7 == 127) {
      if (client->in_length - offset < 10) {
        break;
      }
      length = 0;
      for (int i = 2; i < 10; i++) {
        length = (length << 8) | (unsigned char)client->in[offset + i];
      }
      header = 10;
    }
    if (length > SERVER_MESSAGE_MAX) {
      server_close_socket(client);
      break;
    }
    if (client->in_length - offset < header + 4 + length) {
      break;
    }
    unsigned char mask[4];
    memcpy(mask, client->in + offset + header, 4);
    char *payload = malloc(length ? length : 1);
    if (!payload) {
      zx_error("out of memory");
    }
    for (unsigned long long i = 0; i < length; i++) {
      payload[i] =
          (char)((unsigned char)client->in[offset + header + 4 + i] ^ mask[i % 4]);
    }
    offset += header + 4 + length;
    if (opcode == 8) {
      server_queue_frame(client, 8, payload, length > 125 ? 125 : length);
      server_flush_client(client);
      server_close_socket(client);
      free(payload);
      if (*closed_count < closed_max) {
        client->reported = 1;
        closed[(*closed_count)++] = zx_number(client->id);
      }
      break;
    }
    if (opcode == 9) {
      server_queue_frame(client, 10, payload, length);
      free(payload);
      continue;
    }
    if (opcode == 10) {
      free(payload);
      continue;
    }
    int deliver = 0;
    if (opcode == 0) {
      if (client->frame_opcode < 0) {
        server_close_socket(client);
        free(payload);
        break;
      }
      server_buffer_reserve(&client->frame, &client->frame_capacity,
                            client->frame_length + length);
      memcpy(client->frame + client->frame_length, payload, length);
      client->frame_length += length;
      free(payload);
      if (fin) {
        deliver = 1;
      }
    } else if (opcode == 1 || opcode == 2) {
      if (client->frame_opcode >= 0) {
        server_close_socket(client);
        free(payload);
        break;
      }
      if (fin) {
        client->frame_opcode = opcode;
        deliver = 1;
      } else {
        server_buffer_reserve(&client->frame, &client->frame_capacity, length);
        memcpy(client->frame, payload, length);
        client->frame_length = length;
        client->frame_opcode = opcode;
        free(payload);
      }
    } else {
      server_close_socket(client);
      free(payload);
      break;
    }
    if (deliver) {
      const char *data = client->frame_length ? client->frame : payload;
      size_t data_length = client->frame_length ? client->frame_length : length;
      char *owned = client->frame_length ? NULL : payload;
      if (client->frame_opcode == 2) {
        server_push_message(r, client, 1, data, data_length, messages, count);
      } else {
        if (server_utf8_valid(data, data_length)) {
          server_push_message(r, client, 0, data, data_length, messages, count);
        } else {
          static const char reject[] = {(char)3, (char)231};
          server_queue_frame(client, 8, reject, 2);
          server_flush_client(client);
          server_close_socket(client);
          if (*closed_count < closed_max) {
            client->reported = 1;
            closed[(*closed_count)++] = zx_number(client->id);
          }
        }
      }
      free(owned);
      client->frame_opcode = -1;
      client->frame_length = 0;
    }
  }
  return offset;
}

static void server_flush_client(Client *client) {
  while (!client->dead && client->fd >= 0 && client->out_sent < client->out_length) {
    ssize_t sent = send(client->fd, client->out + client->out_sent,
                        client->out_length - client->out_sent, MSG_NOSIGNAL);
    if (sent > 0) {
      client->out_sent += (size_t)sent;
      continue;
    }
    if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      break;
    }
    if (sent < 0 && errno == EINTR) {
      continue;
    }
    server_close_socket(client);
  }
  if (client->out_sent >= client->out_length) {
    client->out_sent = client->out_length = 0;
    if (client->closing) {
      server_close_socket(client);
    }
  }
}

static void server_read_client(Client *client) {
  for (;;) {
    if (client->dead || client->fd < 0) {
      return;
    }
    size_t cap = SERVER_MESSAGE_MAX + SERVER_HEADER_MAX + 16;
    if (client->in_length >= cap) {
      server_close_socket(client);
      break;
    }
    server_buffer_reserve(&client->in, &client->in_capacity, client->in_length + 65536);
    ssize_t got = recv(client->fd, client->in + client->in_length,
                       client->in_capacity - client->in_length < 65536
                           ? client->in_capacity - client->in_length
                           : 65536,
                       0);
    if (got > 0) {
      client->in_length += (size_t)got;
      continue;
    }
    if (got == 0 ||
        (got < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
      server_close_socket(client);
      break;
    }
    if (got < 0 && errno == EINTR) {
      continue;
    }
    break;
  }
}

static void server_push_request(ZxRuntime *r, Client *client, ZxValue requests[],
                                int *count) {
  ZxValue *items =
      malloc((client->header_count ? client->header_count : 1) * sizeof *items);
  if (!items) {
    zx_error("out of memory");
  }
  for (size_t i = 0; i < client->header_count; i++) {
    ZxValue pair_keys[] = {zx_utf8(r, "name"), zx_utf8(r, "value")};
    ZxValue pair_values[] = {zx_utf8(r, client->names[i]),
                             zx_utf8(r, client->values[i])};
    items[i] = zx_object(r, pair_keys, pair_values, 2);
  }
  size_t body_length;
  char *body = server_sanitized(client->body ? client->body : "", client->body_length,
                                &body_length);
  ZxValue keys[] = {zx_utf8(r, "clientId"), zx_utf8(r, "method"), zx_utf8(r, "path"),
                    zx_utf8(r, "headers"), zx_utf8(r, "body")};
  ZxValue values[] = {
      zx_number(client->id), zx_utf8(r, client->method), zx_utf8(r, client->path),
      zx_array(r, items, client->header_count), zx_utf8_bytes(r, body, body_length)};
  free(body);
  free(items);
  requests[(*count)++] = zx_object(r, keys, values, 5);
}

static int server_private_address(struct in_addr address) {
  uint32_t value = ntohl(address.s_addr);
  return value >> 24 == 10 || value >> 20 == 0xac1 || value >> 16 == 0xc0a8;
}

/* List the private IPv4 addresses that neighbors can reach directly: the
   interface is up, has a link and resolves neighbors on a shared network.
   Loopback, tunnels and cellular links do not. getifaddrs needs Android 7, so
   this asks the socket layer. Returns -1 when the list cannot be read. */
static int server_lan_list(LanAddress **out) {
  *out = NULL;
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return -1;
  }
  struct ifconf conf;
  memset(&conf, 0, sizeof conf);
  if (ioctl(fd, SIOCGIFCONF, &conf) < 0) {
    close(fd);
    return -1;
  }
  struct ifreq *requests = calloc(1, (size_t)conf.ifc_len + 1);
  if (!requests) {
    zx_error("out of memory");
  }
  conf.ifc_req = requests;
  if (ioctl(fd, SIOCGIFCONF, &conf) < 0) {
    free(requests);
    close(fd);
    return -1;
  }
  size_t total = (size_t)conf.ifc_len / sizeof *requests;
  LanAddress *list = calloc(total ? total : 1, sizeof *list);
  if (!list) {
    zx_error("out of memory");
  }
  const int active = IFF_UP | IFF_RUNNING | IFF_BROADCAST;
  const int remote = IFF_LOOPBACK | IFF_POINTOPOINT | IFF_NOARP;
  int count = 0;
  for (size_t i = 0; i < total; i++) {
    struct ifreq query = requests[i];
    struct sockaddr_in address, mask;
    memcpy(&address, &query.ifr_addr, sizeof address);
    if (address.sin_family != AF_INET || !server_private_address(address.sin_addr) ||
        ioctl(fd, SIOCGIFFLAGS, &query) < 0 ||
        (query.ifr_flags & (active | remote)) != active) {
      continue;
    }
    /* The address selects its own mask when an interface has several. */
    query = requests[i];
    if (ioctl(fd, SIOCGIFNETMASK, &query) < 0) {
      continue;
    }
    memcpy(&mask, &query.ifr_netmask, sizeof mask);
    if (mask.sin_addr.s_addr == INADDR_NONE) {
      continue;
    }
    LanAddress *entry = &list[count++];
    memcpy(entry->name, requests[i].ifr_name, sizeof entry->name);
    entry->name[sizeof entry->name - 1] = 0;
    entry->name[strcspn(entry->name, ":")] = 0;
    entry->address = address.sin_addr;
    entry->mask = mask.sin_addr;
  }
  free(requests);
  close(fd);
  *out = list;
  return count;
}

/* Wi-Fi and Ethernet hardware, or a bridge, bond or VLAN that carries it.
   Android hides the device folders from apps and keeps the kernel names. */
static int server_lan_hardware(const char *name) {
  if (!strncmp(name, "wlan", 4) || !strncmp(name, "eth", 3)) {
    return 1;
  }
  char path[sizeof "/sys/class/net///device" + IFNAMSIZ + 256];
  snprintf(path, sizeof path, "/sys/class/net/%s/device", name);
  if (!access(path, F_OK)) {
    return 1;
  }
  snprintf(path, sizeof path, "/sys/class/net/%s", name);
  DIR *folder = opendir(path);
  int found = 0;
  for (struct dirent *entry; !found && folder && (entry = readdir(folder));) {
    if (!strncmp(entry->d_name, "lower_", 6)) {
      snprintf(path, sizeof path, "/sys/class/net/%s/%s/device", name, entry->d_name);
      found = !access(path, F_OK);
    }
  }
  if (folder) {
    closedir(folder);
  }
  return found;
}

static ZxValue server_lan_addresses(ZxRuntime *r) {
  LanAddress *list;
  int count = server_lan_list(&list);
  if (count < 0) {
    return server_error(r, "network");
  }
  static const char head[] = "{\"state\":\"addresses\",\"addresses\":[";
  char *reply = malloc(sizeof head + (size_t)count * (INET_ADDRSTRLEN + 3) + 2);
  if (!reply) {
    zx_error("out of memory");
  }
  size_t length = sizeof head - 1;
  memcpy(reply, head, length);
  int written = 0;
  for (int hardware = 1; hardware >= 0; hardware--) {
    for (int i = 0; i < count; i++) {
      char text[INET_ADDRSTRLEN];
      if (server_lan_hardware(list[i].name) == hardware &&
          inet_ntop(AF_INET, &list[i].address, text, sizeof text)) {
        length +=
            (size_t)sprintf(reply + length, "%s\"%s\"", written++ ? "," : "", text);
      }
    }
  }
  memcpy(reply + length, "]}", 3);
  free(list);
  ZxValue result = zx_utf8(r, reply);
  free(reply);
  return result;
}

/* Whether a peer shares the subnet that an active interface gives this address
   now. A NULL peer only asks for the address itself. */
static int server_lan_reaches(struct in_addr address, const struct in_addr *peer) {
  LanAddress *list;
  int count = server_lan_list(&list), found = 0;
  for (int i = 0; i < count && !found; i++) {
    found = list[i].address.s_addr == address.s_addr &&
            (!peer || (server_private_address(*peer) &&
                       !((peer->s_addr ^ address.s_addr) & list[i].mask.s_addr)));
  }
  free(list);
  return found;
}

/* Wait only after draining buffered frames. Watching writable sockets without
   queued bytes would keep the service awake even on a silent connection. */
static int server_wait(Listener *listener, int milliseconds) {
  struct pollfd sockets[1 + SERVER_CLIENTS] = {{listener->fd, POLLIN, 0}};
  int count = 1;
  for (int i = 0; i < SERVER_CLIENTS; i++) {
    Client *client = &listener->clients[i];
    if (client->fd < 0) continue;
    sockets[count].fd = client->fd;
    sockets[count].events = POLLIN;
    if (client->out_sent < client->out_length) sockets[count].events |= POLLOUT;
    count++;
  }
  return poll(sockets, count, milliseconds);
}

static ZxValue server_poll(ZxRuntime *r, Server *server, Listener *listener, int milliseconds) {
  enum {
    OPENED = 0,
    REQUESTS = SERVER_EVENTS_MAX,
    MESSAGES = 2 * SERVER_EVENTS_MAX,
    CLOSED = 3 * SERVER_EVENTS_MAX
  };

  ZxValue held[4 * SERVER_EVENTS_MAX] = {{0}};
  ZxRoots guard = {r->roots, held, 4 * SERVER_EVENTS_MAX};
  r->roots = &guard;
  int opened_count = 0, requests_count = 0, messages_count = 0, closed_count = 0;
  int refused_count = 0;
drain:
  for (;;) {
    struct sockaddr_storage peer;
    socklen_t peer_size = sizeof peer;
    memset(&peer, 0, sizeof peer);
    int fd = accept(listener->fd, (struct sockaddr *)&peer, &peer_size);
    if (fd < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    struct in_addr lan = listener->lan;
    if (listener->inherited) {
      struct sockaddr_in own;
      socklen_t own_size = sizeof own;
      memset(&own, 0, sizeof own);
      getsockname(fd, (struct sockaddr *)&own, &own_size);
      lan = own.sin_addr;
    }
    if ((listener->inherited || lan.s_addr) &&
        (peer.ss_family != AF_INET ||
         !server_lan_reaches(lan, &((struct sockaddr_in *)&peer)->sin_addr))) {
      close(fd);
      if (++refused_count == SERVER_REFUSED_MAX) {
        break;
      }
      continue;
    }
    Client *slot = NULL;
    for (int i = 0; i < SERVER_CLIENTS && !slot; i++) {
      if (listener->clients[i].fd < 0) {
        slot = &listener->clients[i];
      }
    }
    if (!slot || opened_count >= SERVER_EVENTS_MAX) {
      close(fd);
      break;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#ifdef IPPROTO_TCP
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#endif
    memset(slot, 0, sizeof *slot);
    slot->fd = fd;
    slot->id = ++server->next_client;
    slot->frame_opcode = -1;
    held[OPENED + opened_count++] = zx_number(slot->id);
  }
  for (int i = 0; i < SERVER_CLIENTS; i++) {
    Client *client = &listener->clients[i];
    if (client->fd < 0) {
      continue;
    }
    server_read_client(client);
    if (!client->dead && !client->websocket && !client->has_request) {
      int parsed = server_parse_request(client);
      if (parsed < 0) {
        server_close_socket(client);
      } else if (parsed && !client->request_reported &&
                 requests_count < SERVER_EVENTS_MAX) {
        server_push_request(r, client, held + REQUESTS, &requests_count);
        client->request_reported = 1;
      }
    }
    if (!client->dead && client->websocket) {
      size_t consumed = server_parse_frames(
          r, listener, client, held + MESSAGES, &messages_count, SERVER_EVENTS_MAX,
          held + CLOSED, &closed_count, SERVER_EVENTS_MAX);
      if (consumed) {
        memmove(client->in, client->in + consumed, client->in_length - consumed);
        client->in_length -= consumed;
      }
    }
    if (!client->dead) {
      server_flush_client(client);
    }
    if (client->dead) {
      if (!client->reported) {
        client->reported = 1;
        if (closed_count < SERVER_EVENTS_MAX) {
          held[CLOSED + closed_count++] = zx_number(client->id);
        }
      }
      server_client_clear(client);
    }
  }
  if (milliseconds && !opened_count && !requests_count && !messages_count &&
      !closed_count && !refused_count) {
    int ready = server_wait(listener, milliseconds);
    if (ready < 0 && errno != EINTR) {
      r->roots = guard.parent;
      return server_error(r, "network");
    }
    milliseconds = 0;
    if (ready > 0) goto drain;
  }
  ZxValue keys[] = {zx_utf8(r, "state"), zx_utf8(r, "opened"), zx_utf8(r, "requests"),
                    zx_utf8(r, "messages"), zx_utf8(r, "closed")};
  ZxValue values[] = {zx_utf8(r, "events"),
                      zx_array(r, held + OPENED, (size_t)opened_count),
                      zx_array(r, held + REQUESTS, (size_t)requests_count),
                      zx_array(r, held + MESSAGES, (size_t)messages_count),
                      zx_array(r, held + CLOSED, (size_t)closed_count)};
  ZxValue reply = server_wire(r, zx_object(r, keys, values, 5));
  r->roots = guard.parent;
  return reply;
}

static Listener *server_listener(Server *server, long id) {
  for (int i = 0; i < SERVER_LISTENERS; i++) {
    if (server->listeners[i].fd >= 0 && server->listeners[i].id == id) {
      return &server->listeners[i];
    }
  }
  return NULL;
}

static Client *server_client(Listener *listener, long id) {
  for (int i = 0; i < SERVER_CLIENTS; i++) {
    if (listener->clients[i].fd >= 0 && listener->clients[i].id == id) {
      return &listener->clients[i];
    }
  }
  return NULL;
}

static long server_id(ZxRuntime *r, ZxValue request, const char *name, int *ok) {
  ZxValue value = server_field(r, request, name);
  *ok = server_integer(value, 1, 2147483647);
  return *ok ? (long)value.number : 0;
}

/* Adds a listening socket to a free slot and answers with its port. */
static ZxValue server_listening(ZxRuntime *r, Server *server, Listener *slot, int fd,
                                struct in_addr lan, int inherited) {
  int flags = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  memset(slot, 0, sizeof *slot);
  slot->fd = fd;
  slot->lan = lan;
  slot->inherited = inherited;
  slot->id = ++server->next_id;
  for (int i = 0; i < SERVER_CLIENTS; i++) {
    slot->clients[i].fd = -1;
  }
  long bound = 0;
  struct sockaddr_storage address;
  socklen_t size = sizeof address;
  if (getsockname(fd, (struct sockaddr *)&address, &size) == 0) {
    if (address.ss_family == AF_INET) {
      bound = ntohs(((struct sockaddr_in *)&address)->sin_port);
    } else if (address.ss_family == AF_INET6) {
      bound = ntohs(((struct sockaddr_in6 *)&address)->sin6_port);
    }
  }
  char reply[96];
  snprintf(reply, sizeof reply, "{\"state\":\"listening\",\"id\":%d,\"port\":%ld}",
           slot->id, bound);
  return zx_utf8(r, reply);
}

/* The next socket of a service manager that starts this program on demand, by
   the protocol of sd_listen_fds(3), or -1. Each one is handed out once. */
static int server_inherited(Server *server) {
  enum { FIRST = 3, MOST = 64 };

  const char *pid = getenv("LISTEN_PID"), *count = getenv("LISTEN_FDS");
  if (!pid || !count || strtol(pid, NULL, 10) != (long)getpid()) {
    return -1;
  }
  long sockets = strtol(count, NULL, 10);
  while (server->inherited < sockets && server->inherited < MOST) {
    int fd = FIRST + server->inherited++, listening = 0;
    struct sockaddr_storage address;
    socklen_t size = sizeof listening, address_size = sizeof address;
    if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &size) == 0 &&
        listening && getsockname(fd, (struct sockaddr *)&address, &address_size) == 0 &&
        address.ss_family == AF_INET) {
      fcntl(fd, F_SETFD, FD_CLOEXEC);
      return fd;
    }
  }
  return -1;
}

static ZxValue server_listen(ZxRuntime *r, Server *server, ZxValue request) {
  ZxValue port_value = server_field(r, request, "port"),
          host_value = server_field(r, request, "host"),
          lan_value = server_field(r, request, "lanOnly"),
          inherited_value = server_field(r, request, "inherited");
  int inherited = inherited_value.type == ZX_BOOLEAN && inherited_value.number;
  if (inherited && (lan_value.type != ZX_BOOLEAN || !lan_value.number ||
                    host_value.type != ZX_VOID)) {
    return server_error(r, "request");
  }
  if (!server_integer(port_value, 0, 65535) ||
      (inherited_value.type != ZX_VOID && inherited_value.type != ZX_BOOLEAN) ||
      (lan_value.type != ZX_VOID && lan_value.type != ZX_BOOLEAN)) {
    return server_error(r, "request");
  }
  char *host = host_value.type == ZX_VOID ? strdup("127.0.0.1")
                                          : server_text(r, host_value, 255);
  if (!host || !*host) {
    free(host);
    return server_error(r, "request");
  }
  struct in_addr lan = {0};
  if (!inherited && lan_value.type == ZX_BOOLEAN && lan_value.number) {
    if (inet_pton(AF_INET, host, &lan) != 1 || !server_private_address(lan)) {
      free(host);
      return server_error(r, "request");
    }
    if (!server_lan_reaches(lan, NULL)) {
      free(host);
      return server_error(r, "network");
    }
  }
  Listener *slot = NULL;
  for (int i = 0; i < SERVER_LISTENERS && !slot; i++) {
    if (server->listeners[i].fd < 0) {
      slot = &server->listeners[i];
    }
  }
  if (!slot) {
    free(host);
    return server_error(r, "busy");
  }
  if (inherited) {
    free(host);
    int fd = server_inherited(server);
    return fd < 0 ? server_error(r, "unavailable")
                  : server_listening(r, server, slot, fd, lan, 1);
  }
  char port_text[16];
  snprintf(port_text, sizeof port_text, "%ld", (long)port_value.number);
  struct addrinfo hints, *results = NULL;
  memset(&hints, 0, sizeof hints);
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_NUMERICHOST;
  int failure = getaddrinfo(host, port_text, &hints, &results) != 0 || !results;
  free(host);
  int fd = -1;
  if (!failure) {
    for (struct addrinfo *ai = results; ai; ai = ai->ai_next) {
      fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
      if (fd < 0) {
        continue;
      }
      int one = 1;
      setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
      if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 64) == 0) {
        break;
      }
      close(fd);
      fd = -1;
    }
    freeaddrinfo(results);
  }
  if (fd < 0) {
    return server_error(r, errno == EADDRINUSE ? "address" : "network");
  }
  return server_listening(r, server, slot, fd, lan, 0);
}

static ZxValue server_accept(ZxRuntime *r, Server *server, ZxValue request) {
  int ok_id, ok_client;
  long id = server_id(r, request, "id", &ok_id);
  long clientId = server_id(r, request, "clientId", &ok_client);
  if (!ok_id || !ok_client) {
    return server_error(r, "request");
  }
  Listener *listener = server_listener(server, id);
  Client *client = listener ? server_client(listener, clientId) : NULL;
  if (!client) {
    return server_error(r, "unknown");
  }
  if (!client->upgrade || client->websocket) {
    return server_error(r, "upgrade");
  }
  static const char magic[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  size_t key_length = strlen(client->key);
  char *salted = malloc(key_length + sizeof magic - 1);
  if (!salted) {
    zx_error("out of memory");
  }
  memcpy(salted, client->key, key_length);
  memcpy(salted + key_length, magic, sizeof magic - 1);
  unsigned char digest[20];
  server_sha1((const unsigned char *)salted, key_length + sizeof magic - 1, digest);
  free(salted);
  char accept_value[32];
  server_base64(digest, 20, accept_value);
  char response[192];
  int length = snprintf(response, sizeof response,
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        "Sec-WebSocket-Accept: %s\r\n\r\n",
                        accept_value);
  server_buffer_reserve(&client->out, &client->out_capacity,
                        client->out_length + (size_t)length);
  memcpy(client->out + client->out_length, response, (size_t)length);
  client->out_length += (size_t)length;
  client->websocket = 1;
  client->upgrade = 0;
  server_request_clear(client);
  server_flush_client(client);
  if (client->dead) {
    return server_error(r, "network");
  }
  return zx_utf8(r, "{\"state\":\"accepted\"}");
}

static const char *server_phrase(int status) {
  static const struct {
    int code;
    const char *phrase;
  } phrases[] = {{200, "OK"},
                 {201, "Created"},
                 {202, "Accepted"},
                 {204, "No Content"},
                 {301, "Moved Permanently"},
                 {302, "Found"},
                 {304, "Not Modified"},
                 {400, "Bad Request"},
                 {401, "Unauthorized"},
                 {403, "Forbidden"},
                 {404, "Not Found"},
                 {405, "Method Not Allowed"},
                 {408, "Request Timeout"},
                 {409, "Conflict"},
                 {410, "Gone"},
                 {413, "Content Too Large"},
                 {415, "Unsupported Media Type"},
                 {418, "I'm a teapot"},
                 {422, "Unprocessable Content"},
                 {429, "Too Many Requests"},
                 {500, "Internal Server Error"},
                 {501, "Not Implemented"},
                 {502, "Bad Gateway"},
                 {503, "Service Unavailable"},
                 {504, "Gateway Timeout"}};

  for (size_t i = 0; i < sizeof phrases / sizeof phrases[0]; i++) {
    if (phrases[i].code == status) {
      return phrases[i].phrase;
    }
  }
  return "Unknown";
}

static ZxValue server_respond(ZxRuntime *r, Server *server, ZxValue request) {
  int ok_id, ok_client;
  long id = server_id(r, request, "id", &ok_id);
  long clientId = server_id(r, request, "clientId", &ok_client);
  if (!ok_id || !ok_client) {
    return server_error(r, "request");
  }
  Listener *listener = server_listener(server, id);
  Client *client = listener ? server_client(listener, clientId) : NULL;
  if (!client) {
    return server_error(r, "unknown");
  }
  ZxValue status_value = server_field(r, request, "status"),
          headers = server_field(r, request, "headers"),
          body_value = server_field(r, request, "body");
  if (!server_integer(status_value, 200, 599) || !client->has_request ||
      client->websocket ||
      (headers.type != ZX_VOID &&
       (headers.type != ZX_ARRAY || headers.heap->length > SERVER_HEADERS_MAX)) ||
      body_value.type != ZX_STRING) {
    return server_error(r, "request");
  }
  size_t body_length;
  char *body = server_text(r, body_value, SERVER_BODY_MAX);
  if (!body) {
    return server_error(r, "request");
  }
  body_length = strlen(body);
  ZxValue names[SERVER_HEADERS_MAX], values[SERVER_HEADERS_MAX];
  size_t header_count = headers.type == ZX_ARRAY ? headers.heap->length : 0;
  for (size_t i = 0; i < header_count; i++) {
    ZxValue header = headers.heap->items[i];
    names[i] = server_field(r, header, "name");
    values[i] = server_field(r, header, "value");
    char *name = server_text(r, names[i], 128),
         *value = server_text(r, values[i], 8192);
    int valid = name && *name && value;
    if (valid) {
      for (size_t j = 0; valid && name[j]; j++) {
        valid = server_token_char((unsigned char)name[j]);
      }
      for (size_t j = 0; valid && value[j]; j++) {
        unsigned char c = (unsigned char)value[j];
        valid = c != 0 && (c == 9 || (c >= 32 && c <= 126));
      }
    }
    free(name);
    free(value);
    if (!valid) {
      free(body);
      return server_error(r, "request");
    }
  }
  char line[256];
  int length =
      snprintf(line, sizeof line, "HTTP/1.1 %d %s\r\n", (int)status_value.number,
               server_phrase((int)status_value.number));
  server_buffer_reserve(&client->out, &client->out_capacity,
                        client->out_length + 65536 + body_length);
  memcpy(client->out + client->out_length, line, (size_t)length);
  client->out_length += (size_t)length;
  int head = snprintf(line, sizeof line, "Content-Length: %zu\r\nConnection: close\r\n",
                      body_length);
  memcpy(client->out + client->out_length, line, (size_t)head);
  client->out_length += (size_t)head;
  for (size_t i = 0; i < header_count; i++) {
    char *name = zx_to_utf8(r, names[i]), *value = zx_to_utf8(r, values[i]);
    int written = snprintf(line, sizeof line, "%s: %s\r\n", name, value);
    free(name);
    free(value);
    if (written < 0 || (size_t)written >= sizeof line) {
      continue;
    }
    server_buffer_reserve(&client->out, &client->out_capacity,
                          client->out_length + (size_t)written);
    memcpy(client->out + client->out_length, line, (size_t)written);
    client->out_length += (size_t)written;
  }
  server_buffer_reserve(&client->out, &client->out_capacity,
                        client->out_length + 2 + body_length);
  client->out[client->out_length++] = '\r';
  client->out[client->out_length++] = '\n';
  if (body_length) {
    memcpy(client->out + client->out_length, body, body_length);
    client->out_length += body_length;
  }
  free(body);
  client->closing = 1;
  server_flush_client(client);
  server_request_clear(client);
  return zx_utf8(r, "{\"state\":\"responded\"}");
}

static ZxValue server_send(ZxRuntime *r, Server *server, ZxValue request) {
  int ok_id, ok_client;
  long id = server_id(r, request, "id", &ok_id);
  long clientId = server_id(r, request, "clientId", &ok_client);
  if (!ok_id || !ok_client) {
    return server_error(r, "request");
  }
  Listener *listener = server_listener(server, id);
  Client *client = listener ? server_client(listener, clientId) : NULL;
  if (!client || client->closing || !client->websocket) {
    return server_error(r, client && client->websocket ? "closed" : "request");
  }
  ZxValue text = server_field(r, request, "text"),
          bytes = server_field(r, request, "bytes");
  if (text.type == ZX_STRING) {
    size_t length;
    char *message = zx_to_utf8_bytes(r, text, &length);
    if (!server_utf8_valid(message, length)) {
      free(message);
      return server_error(r, "utf8");
    }
    server_queue_frame(client, 1, message, length);
    free(message);
  } else if (bytes.type == ZX_STRING) {
    size_t hex_length;
    char *hex = server_text(r, bytes, SERVER_MESSAGE_MAX * 2 + 1);
    if (!hex) {
      return server_error(r, "request");
    }
    hex_length = strlen(hex);
    size_t length;
    unsigned char *message = server_hex_bytes(hex, hex_length, &length);
    free(hex);
    if (!message) {
      return server_error(r, "request");
    }
    server_queue_frame(client, 2, (const char *)message, length);
    free(message);
  } else {
    return server_error(r, "request");
  }
  server_flush_client(client);
  if (client->dead) {
    return server_error(r, "closed");
  }
  return zx_utf8(r, "{\"state\":\"sent\"}");
}

static ZxValue server_close_client(ZxRuntime *r, Server *server, ZxValue request) {
  int ok_id, ok_client;
  long id = server_id(r, request, "id", &ok_id);
  long clientId = server_id(r, request, "clientId", &ok_client);
  if (!ok_id || !ok_client) {
    return server_error(r, "request");
  }
  Listener *listener = server_listener(server, id);
  Client *client = listener ? server_client(listener, clientId) : NULL;
  if (!client) {
    return server_error(r, "unknown");
  }
  if (client->websocket && !client->closing && !client->dead) {
    static const char close_frame[] = {(char)3, (char)232};
    server_queue_frame(client, 8, close_frame, 2);
    client->closing = 1;
    server_flush_client(client);
  } else if (!client->dead) {
    server_close_socket(client);
  }
  (void)r;
  return zx_utf8(r, "{\"state\":\"closed\"}");
}

static ZxValue server_close(ZxRuntime *r, Server *server, ZxValue request) {
  int ok_id;
  long id = server_id(r, request, "id", &ok_id);
  if (!ok_id) {
    return server_error(r, "request");
  }
  Listener *listener = server_listener(server, id);
  if (!listener) {
    return server_error(r, "unknown");
  }
  for (int i = 0; i < SERVER_CLIENTS; i++) {
    server_client_clear(&listener->clients[i]);
  }
  if (listener->fd >= 0) {
    close(listener->fd);
  }
  memset(listener, 0, sizeof *listener);
  listener->fd = -1;
  (void)r;
  return zx_utf8(r, "{\"state\":\"closed\"}");
}

static void dispose(void *state) {
  Server *server = state;
  for (int i = 0; i < SERVER_LISTENERS; i++) {
    Listener *listener = &server->listeners[i];
    for (int j = 0; j < SERVER_CLIENTS; j++) {
      server_client_clear(&listener->clients[j]);
    }
    if (listener->fd >= 0) {
      close(listener->fd);
    }
  }
  free(server);
}

static ZxValue call(ZxRuntime *r, void *state, ZxValue request) {
  Server *server = state;
  if (request.type != ZX_STRING || request.heap->length > 8388608) {
    return server_error(r, "request");
  }
  ZiranJsonHostResult parsed = ziran_json_host_read(r, request);
  if (parsed.error) {
    return server_error(r, "request");
  }
  ZxValue value = parsed.value;
  char *op = server_text(r, server_field(r, value, "op"), 16);
  if (!op) {
    return server_error(r, "request");
  }
  ZxValue reply;
  if (!strcmp(op, "listen")) {
    reply = server_listen(r, server, value);
  } else if (!strcmp(op, "lanAddresses")) {
    reply = server_lan_addresses(r);
  } else if (!strcmp(op, "poll")) {
    int ok_id;
    long id = server_id(r, value, "id", &ok_id);
    Listener *listener = ok_id ? server_listener(server, id) : NULL;
    ZxValue wait = server_field(r, value, "waitMs");
    if (wait.type != ZX_VOID && !server_integer(wait, 0, 60000))
      reply = server_error(r, "request");
    else if (!listener) reply = server_error(r, "unknown");
    else reply = server_poll(r, server, listener, wait.type == ZX_VOID ? 0 : (int)wait.number);
  } else if (!strcmp(op, "accept")) {
    reply = server_accept(r, server, value);
  } else if (!strcmp(op, "respond")) {
    reply = server_respond(r, server, value);
  } else if (!strcmp(op, "send")) {
    reply = server_send(r, server, value);
  } else if (!strcmp(op, "closeClient")) {
    reply = server_close_client(r, server, value);
  } else if (!strcmp(op, "close")) {
    reply = server_close(r, server, value);
  } else {
    reply = server_error(r, "request");
  }
  free(op);
  return reply;
}

void zx_server_prepare(ZxRuntime *r, void *platform) {
  (void)platform;
  Server *server = calloc(1, sizeof *server);
  if (!server) {
    zx_error("cannot initialize server");
  }
  for (int i = 0; i < SERVER_LISTENERS; i++) {
    server->listeners[i].fd = -1;
    for (int j = 0; j < SERVER_CLIENTS; j++) {
      server->listeners[i].clients[j].fd = -1;
    }
  }
  zx_register_service(r, "server", call, server, dispose);
}
