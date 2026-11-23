#include "wintun-signature.h"
#include "wintun-api.h"
#include "wintun-verify.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>

static int path_to_wide(const char *path, wchar_t **out) {
  int wlen = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
  if (wlen <= 1) return -1;
  wchar_t *wpath = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, (size_t)wlen * sizeof(wchar_t));
  if (!wpath) return -1;
  MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, wlen);
  *out = wpath;
  return 0;
}

static int wide_to_utf8(const wchar_t *in, char *out, size_t outlen) {
  if (!out || outlen == 0) return -1;
  out[0] = 0;
  if (!in || !in[0]) return 0;
  int n = WideCharToMultiByte(CP_UTF8, 0, in, -1, out, (int)outlen, NULL, NULL);
  return n > 0 ? 0 : -1;
}

static void hex_lower(const BYTE *raw, DWORD n, char *out, size_t outlen) {
  static const char *hex = "0123456789abcdef";
  if (!out || outlen < (size_t)n * 2 + 1) return;
  for (DWORD i = 0; i < n; i++) {
    out[i * 2] = hex[(raw[i] >> 4) & 0xf];
    out[i * 2 + 1] = hex[raw[i] & 0xf];
  }
  out[n * 2] = 0;
}

int lexis_wintun_verify_authenticode(const char *path, char *err, size_t errlen) {
  if (!lexis_wintun_path_is_safe(path)) {
    if (err && errlen) snprintf(err, errlen, "unsafe DLL path, refusing Authenticode check");
    return LEXIS_WINTUN_ERR_PATH;
  }
  wchar_t *wpath = NULL;
  if (path_to_wide(path, &wpath) != 0) {
    if (err && errlen) snprintf(err, errlen, "DLL path is not valid UTF-8");
    return LEXIS_WINTUN_ERR_PATH;
  }
  WINTRUST_FILE_INFO file = {0};
  file.cbStruct = sizeof(file);
  file.pcwszFilePath = wpath;
  GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
  WINTRUST_DATA data = {0};
  data.cbStruct = sizeof(data);
  data.dwUIChoice = WTD_UI_NONE;
  data.fdwRevocationChecks = WTD_REVOKE_NONE;
  data.dwUnionChoice = WTD_CHOICE_FILE;
  data.pFile = &file;
  data.dwStateAction = WTD_STATEACTION_VERIFY;
  data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
  LONG status = WinVerifyTrust(NULL, &action, &data);
  data.dwStateAction = WTD_STATEACTION_CLOSE;
  WinVerifyTrust(NULL, &action, &data);
  HeapFree(GetProcessHeap(), 0, wpath);
  if (status != 0) {
    if (err && errlen) snprintf(err, errlen, "WinVerifyTrust failed, status=0x%08lx", (unsigned long)status);
    return LEXIS_WINTUN_ERR_AUTHENTICODE;
  }
  if (err && errlen) snprintf(err, errlen, "Authenticode signature accepted by WinVerifyTrust");
  return LEXIS_WINTUN_OK;
}

int lexis_wintun_extract_signer(const char *path, struct lexis_wintun_signer *out, char *err, size_t errlen) {
  if (out) memset(out, 0, sizeof(*out));
  if (!lexis_wintun_path_is_safe(path)) {
    if (err && errlen) snprintf(err, errlen, "unsafe DLL path, refusing signer extract");
    return LEXIS_WINTUN_ERR_PATH;
  }
  wchar_t *wpath = NULL;
  if (path_to_wide(path, &wpath) != 0) {
    if (err && errlen) snprintf(err, errlen, "DLL path is not valid UTF-8");
    return LEXIS_WINTUN_ERR_PATH;
  }
  HCERTSTORE store = NULL;
  HCRYPTMSG msg = NULL;
  if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, wpath, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                        CERT_QUERY_FORMAT_FLAG_BINARY, 0, NULL, NULL, NULL, &store, &msg, NULL)) {
    HeapFree(GetProcessHeap(), 0, wpath);
    if (err && errlen) snprintf(err, errlen, "CryptQueryObject failed, winerr=%lu", (unsigned long)GetLastError());
    return LEXIS_WINTUN_ERR_AUTHENTICODE;
  }
  HeapFree(GetProcessHeap(), 0, wpath);
  DWORD ninfo = 0;
  if (!CryptMsgGetParam(msg, CMSG_SIGNER_CERT_INFO_PARAM, 0, NULL, &ninfo) || ninfo == 0) {
    if (store) CertCloseStore(store, 0);
    if (msg) CryptMsgClose(msg);
    if (err && errlen) snprintf(err, errlen, "no signer CERT_INFO on the verified file");
    return LEXIS_WINTUN_ERR_AUTHENTICODE;
  }
  CERT_INFO *info = (CERT_INFO *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, ninfo);
  if (!info) {
    if (store) CertCloseStore(store, 0);
    if (msg) CryptMsgClose(msg);
    return LEXIS_WINTUN_ERR_IO;
  }
  if (!CryptMsgGetParam(msg, CMSG_SIGNER_CERT_INFO_PARAM, 0, info, &ninfo)) {
    HeapFree(GetProcessHeap(), 0, info);
    if (store) CertCloseStore(store, 0);
    if (msg) CryptMsgClose(msg);
    if (err && errlen) snprintf(err, errlen, "CryptMsgGetParam failed");
    return LEXIS_WINTUN_ERR_AUTHENTICODE;
  }
  PCCERT_CONTEXT cert = CertFindCertificateInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                                                   CERT_FIND_SUBJECT_CERT, info, NULL);
  HeapFree(GetProcessHeap(), 0, info);
  if (!cert) {
    if (store) CertCloseStore(store, 0);
    if (msg) CryptMsgClose(msg);
    if (err && errlen) snprintf(err, errlen, "signer certificate not found in the same file");
    return LEXIS_WINTUN_ERR_AUTHENTICODE;
  }
  wchar_t wcn[256];
  wcn[0] = 0;
  CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, szOID_COMMON_NAME, wcn, 256);
  if (out) wide_to_utf8(wcn, out->subject_cn, sizeof(out->subject_cn));
  wcn[0] = 0;
  CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, CERT_NAME_ISSUER_FLAG, szOID_COMMON_NAME, wcn, 256);
  if (out) wide_to_utf8(wcn, out->issuer_cn, sizeof(out->issuer_cn));
  BYTE hash[32];
  DWORD hashlen = sizeof(hash);
  if (!CryptHashCertificate(0, CALG_SHA_256, 0, cert->pbCertEncoded, cert->cbCertEncoded, hash, &hashlen) ||
      hashlen != 32) {
    CertFreeCertificateContext(cert);
    if (store) CertCloseStore(store, 0);
    if (msg) CryptMsgClose(msg);
    if (err && errlen) snprintf(err, errlen, "could not SHA-256 hash the signer certificate");
    return LEXIS_WINTUN_ERR_AUTHENTICODE;
  }
  if (out) hex_lower(hash, 32, out->sha256_thumbprint, sizeof(out->sha256_thumbprint));
  CertFreeCertificateContext(cert);
  if (store) CertCloseStore(store, 0);
  if (msg) CryptMsgClose(msg);
  if (err && errlen) snprintf(err, errlen, "signer extracted from the same file path");
  return LEXIS_WINTUN_OK;
}

int lexis_wintun_match_publisher_pin(const char *path, const char *subject_cn, const char *issuer_cn,
                                     const char *sha256_thumbprint, char *err, size_t errlen) {
  int have_cn = subject_cn && subject_cn[0];
  int have_thumb = sha256_thumbprint && sha256_thumbprint[0];
  if (!have_cn && !have_thumb) {
    if (err && errlen) snprintf(err, errlen, "publisher pin is unconfigured; refusing");
    return LEXIS_WINTUN_ERR_PIN;
  }
  int v = lexis_wintun_verify_authenticode(path, err, errlen);
  if (v != LEXIS_WINTUN_OK) return v;
  struct lexis_wintun_signer signer;
  int e = lexis_wintun_extract_signer(path, &signer, err, errlen);
  if (e != LEXIS_WINTUN_OK) return e;
  if (have_thumb) {
    char want[65];
    size_t i = 0;
    for (; sha256_thumbprint[i] && i < 64; i++) {
      char c = sha256_thumbprint[i];
      if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
        if (err && errlen) snprintf(err, errlen, "operator thumbprint is not 64 hex chars");
        return LEXIS_WINTUN_ERR_PIN;
      }
      want[i] = c;
    }
    want[i] = 0;
    if (i != 64 || strcmp(want, signer.sha256_thumbprint) != 0) {
      if (err && errlen) snprintf(err, errlen, "signer SHA-256 thumbprint does not match the operator pin");
      return LEXIS_WINTUN_ERR_PIN;
    }
  }
  if (have_cn && strcmp(subject_cn, signer.subject_cn) != 0) {
    if (err && errlen) snprintf(err, errlen, "signer subject CN does not match the operator pin");
    return LEXIS_WINTUN_ERR_PIN;
  }
  if (issuer_cn && issuer_cn[0] && strcmp(issuer_cn, signer.issuer_cn) != 0) {
    if (err && errlen) snprintf(err, errlen, "signer issuer CN does not match the operator pin");
    return LEXIS_WINTUN_ERR_PIN;
  }
  if (err && errlen) snprintf(err, errlen, "signer extracted from the verified file matches the operator pin");
  return LEXIS_WINTUN_OK;
}
#else
int lexis_wintun_verify_authenticode(const char *path, char *err, size_t errlen) {
  (void)path;
  if (err && errlen) {
    snprintf(err, errlen,
             "Authenticode (WinVerifyTrust) is Windows-only; this host cannot check the signature");
  }
  return LEXIS_WINTUN_ERR_AUTHENTICODE_UNAVAILABLE;
}

int lexis_wintun_extract_signer(const char *path, struct lexis_wintun_signer *out, char *err, size_t errlen) {
  (void)path;
  if (out) memset(out, 0, sizeof(*out));
  if (err && errlen) {
    snprintf(err, errlen, "signer extract is Windows-only; this host cannot read an Authenticode signer");
  }
  return LEXIS_WINTUN_ERR_AUTHENTICODE_UNAVAILABLE;
}

int lexis_wintun_match_publisher_pin(const char *path, const char *subject_cn, const char *issuer_cn,
                                     const char *sha256_thumbprint, char *err, size_t errlen) {
  (void)path;
  (void)subject_cn;
  (void)issuer_cn;
  (void)sha256_thumbprint;
  if (err && errlen) {
    snprintf(err, errlen, "publisher pin match is Windows-only; this host cannot verify a signature");
  }
  return LEXIS_WINTUN_ERR_AUTHENTICODE_UNAVAILABLE;
}
#endif
