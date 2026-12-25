#include "../host/services.h"

/* Windows has no listener yet. Apps that import this module still build. */
static ZxValue unavailable(ZxRuntime *runtime, void *state, ZxValue request) {
  (void)state;
  (void)request;
  return zx_utf8(runtime, "{\"state\":\"error\",\"error\":\"unavailable\"}");
}

void zx_server_prepare(ZxRuntime *runtime, void *platform) {
  (void)platform;
  zx_register_service(runtime, "server", unavailable, NULL, NULL);
}
