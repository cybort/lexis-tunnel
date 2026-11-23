#pragma once
#ifdef _WIN32
#include "wintun-loader.h"
#include "wintun-session.h"
struct lexis_wintun_native_ctx {
  struct lexis_wintun_api *api;
};
void lexis_wintun_native_ops_install(struct lexis_wintun_native_ctx *ctx, struct lexis_wintun_api *api,
                                     struct lexis_wintun_ops *ops);
#endif
