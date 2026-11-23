#pragma once

/* Official Wintun 0.14.1 Permitted API names from the verified official wintun.h.
 * DLL hashes were computed from the official zip after that zip's SHA-256 matched
 * the hash published on https://www.wintun.net/ on 2026-11-15 (Asia/Shanghai).
 */

#define LEXIS_WINTUN_VERSION "0.14.1"
#define LEXIS_WINTUN_ZIP_SHA256 "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
#define LEXIS_WINTUN_HEADER_SHA256 "510a5984fbf73efd21a61ada60edfe05e1a38a77c8c47f6d62e0ab1cdbdd460f"
#define LEXIS_WINTUN_DLL_SHA256_AMD64 "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
#define LEXIS_WINTUN_DLL_SHA256_ARM64 "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80"
#define LEXIS_WINTUN_DLL_SHA256_ARM "daad267411ecdc70a0535e274d2c3e9da3d0084bdac7662cb8424dd4a031b4d9"
#define LEXIS_WINTUN_DLL_SHA256_X86 "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931"

#define LEXIS_WINTUN_API_COUNT 14

static const char *const lexis_wintun_api_names[LEXIS_WINTUN_API_COUNT] = {
    "WintunCreateAdapter",
    "WintunOpenAdapter",
    "WintunCloseAdapter",
    "WintunDeleteDriver",
    "WintunGetAdapterLUID",
    "WintunGetRunningDriverVersion",
    "WintunSetLogger",
    "WintunStartSession",
    "WintunEndSession",
    "WintunGetReadWaitEvent",
    "WintunReceivePacket",
    "WintunReleaseReceivePacket",
    "WintunAllocateSendPacket",
    "WintunSendPacket",
};

/* Symbols required to start a session and read/write packets. WintunDeleteDriver
 * is never required and this code never calls it. */
#define LEXIS_WINTUN_REQUIRED_COUNT 9
static const char *const lexis_wintun_required_names[LEXIS_WINTUN_REQUIRED_COUNT] = {
    "WintunOpenAdapter",
    "WintunCloseAdapter",
    "WintunStartSession",
    "WintunEndSession",
    "WintunGetReadWaitEvent",
    "WintunReceivePacket",
    "WintunReleaseReceivePacket",
    "WintunAllocateSendPacket",
    "WintunSendPacket",
};

enum {
  LEXIS_WINTUN_OK = 0,
  LEXIS_WINTUN_ERR_PATH = 1,
  LEXIS_WINTUN_ERR_IO = 2,
  LEXIS_WINTUN_ERR_HASH = 3,
  LEXIS_WINTUN_ERR_ARCH = 4,
  LEXIS_WINTUN_VERIFIED_NOT_LOADED = 5,
  LEXIS_WINTUN_ERR_LOAD = 6,
  LEXIS_WINTUN_ERR_SYMBOL = 7,
  LEXIS_WINTUN_ERR_STATE = 8,
  LEXIS_WINTUN_ERR_AUTHENTICODE = 9,
  LEXIS_WINTUN_ERR_AUTHENTICODE_UNAVAILABLE = 10,
  LEXIS_WINTUN_ERR_IPC = 11,
  LEXIS_WINTUN_ERR_CAPACITY = 12,
  LEXIS_WINTUN_ERR_IDENTITY = 13,
  LEXIS_WINTUN_ERR_REPARSE = 14,
  LEXIS_WINTUN_ERR_PIN = 15,
  LEXIS_WINTUN_ERR_PID = 16,
  LEXIS_WINTUN_ERR_UNSUPPORTED = 17,
};
#define LEXIS_WINTUN_MIN_RING 0x20000u
#define LEXIS_WINTUN_MAX_RING 0x4000000u
