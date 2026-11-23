#pragma once
#include "wintun-api.h"

#ifdef _WIN32
#include "wintun.h"
#endif

struct lexis_wintun_api {
#ifdef _WIN32
  HMODULE module;
  WINTUN_CREATE_ADAPTER_FUNC *CreateAdapter;
  WINTUN_OPEN_ADAPTER_FUNC *OpenAdapter;
  WINTUN_CLOSE_ADAPTER_FUNC *CloseAdapter;
  WINTUN_DELETE_DRIVER_FUNC *DeleteDriver;
  WINTUN_GET_ADAPTER_LUID_FUNC *GetAdapterLUID;
  WINTUN_GET_RUNNING_DRIVER_VERSION_FUNC *GetRunningDriverVersion;
  WINTUN_SET_LOGGER_FUNC *SetLogger;
  WINTUN_START_SESSION_FUNC *StartSession;
  WINTUN_END_SESSION_FUNC *EndSession;
  WINTUN_GET_READ_WAIT_EVENT_FUNC *GetReadWaitEvent;
  WINTUN_RECEIVE_PACKET_FUNC *ReceivePacket;
  WINTUN_RELEASE_RECEIVE_PACKET_FUNC *ReleaseReceivePacket;
  WINTUN_ALLOCATE_SEND_PACKET_FUNC *AllocateSendPacket;
  WINTUN_SEND_PACKET_FUNC *SendPacket;
#else
  void *module;
  void *unused[14];
#endif
  int native_loaded;
#ifdef _WIN32
  wchar_t *staging_dir;
  wchar_t *staging_dll;
  HANDLE staging_file;
  HANDLE staging_dir_handle;
#endif
};


#ifdef _WIN32
int lexis_wintun_bind(const char *dll_path, const char *arch, int allow_native, struct lexis_wintun_api *api,
                      char *err, size_t errlen);
void lexis_wintun_unbind(struct lexis_wintun_api *api);
#endif
