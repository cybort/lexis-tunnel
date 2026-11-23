#pragma once
#include <stddef.h>
/* Authenticode check and publisher-pin match. On Windows, verify calls
 * WinVerifyTrust, then extract+match reads the signer from the same path.
 * Default agent startup must not invoke this. On non-Windows hosts the
 * functions exist and return UNAVAILABLE. Compilation is not evidence
 * that a signature was verified.
 */
int lexis_wintun_verify_authenticode(const char *path, char *err, size_t errlen);

struct lexis_wintun_signer {
  char subject_cn[256];
  char issuer_cn[256];
  char sha256_thumbprint[65];
};

int lexis_wintun_extract_signer(const char *path, struct lexis_wintun_signer *out, char *err, size_t errlen);
/* Fail-closed: unconfigured (no subject CN and no SHA-256 thumbprint),
 * unverified signature, extract failure, or mismatch all refuse. The path
 * must be the same already-hashed file that WinVerifyTrust accepted.
 */
int lexis_wintun_match_publisher_pin(const char *path, const char *subject_cn, const char *issuer_cn,
                                     const char *sha256_thumbprint, char *err, size_t errlen);
