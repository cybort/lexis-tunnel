/**
 * Pure helpers for PR007 batch3 E1: compare a preflight result with
 * normalizeProfile+profileIssues observations. No main/startup, no unlock.
 */
export function observeRuntime(profileApi, config) {
  const profile = profileApi.normalizeProfile(config);
  const issues = profileApi.profileIssues(profile);
  return {
    mode: profile.mode,
    udpMax: profile.link.udpMax,
    ip6FragMaxDatagrams: profile.tun.ip6FragMaxDatagrams,
    identityIsNull: profile.identity == null,
    tlsVerify: profile.outer.tlsVerify,
    issues,
  };
}

function codesOf(preflightResult) {
  return (preflightResult.findings || []).map((f) => f.code);
}

function issuesHave(issues, needle) {
  return issues.some((i) => String(i).includes(needle));
}

/**
 * Returns { ok, failures } so inverted/inconsistent expectations can be shown
 * to fail without wrapping them in always-true assertions.
 */
export function comparePreflightAndRuntime({ preflightResult, runtimeObs, declared, id = "" }) {
  const failures = [];
  const label = id || declared.id || "pair";
  const pf = declared.preflight;
  if (pf) {
    if (pf.exit != null && preflightResult.exit !== pf.exit) {
      failures.push(`${label}: preflight exit ${preflightResult.exit} != declared ${pf.exit}`);
    }
    if (pf.ok != null && preflightResult.ok !== pf.ok) {
      failures.push(`${label}: preflight ok ${preflightResult.ok} != declared ${pf.ok}`);
    }
    if (pf.ready != null && preflightResult.ready !== pf.ready) {
      failures.push(`${label}: preflight ready ${preflightResult.ready} != declared ${pf.ready}`);
    }
    const got = codesOf(preflightResult);
    if (Array.isArray(pf.codes)) {
      const missing = pf.codes.filter((c) => !got.includes(c));
      const extra = got.filter((c) => !pf.codes.includes(c));
      if (missing.length || extra.length) {
        failures.push(`${label}: preflight codes missing=${JSON.stringify(missing)} extra=${JSON.stringify(extra)} got=${JSON.stringify(got)}`);
      }
    }
    if (Array.isArray(pf.codesInclude)) {
      const missing = pf.codesInclude.filter((c) => !got.includes(c));
      if (missing.length) failures.push(`${label}: preflight missing included codes ${JSON.stringify(missing)}`);
      if (!Array.isArray(pf.codes)) {
        const extra = got.filter((c) => !pf.codesInclude.includes(c));
        if (extra.length) failures.push(`${label}: preflight unexpected codes ${JSON.stringify(extra)}`);
      }
    }
    if (Array.isArray(pf.classes)) {
      const gotC = [...new Set((preflightResult.findings || []).map((f) => f.class))].sort();
      const expC = [...pf.classes].sort();
      if (JSON.stringify(gotC) !== JSON.stringify(expC)) {
        failures.push(`${label}: preflight classes ${JSON.stringify(gotC)} != ${JSON.stringify(expC)}`);
      }
    }
  }

  const rt = declared.runtime || {};
  if (rt.identityIsNull != null && runtimeObs.identityIsNull !== rt.identityIsNull) {
    failures.push(`${label}: runtime identityIsNull ${runtimeObs.identityIsNull} != ${rt.identityIsNull}`);
  }
  if (rt.mode != null && runtimeObs.mode !== rt.mode) {
    failures.push(`${label}: runtime mode ${runtimeObs.mode} != ${rt.mode}`);
  }
  if (rt.udpMax != null && runtimeObs.udpMax !== rt.udpMax) {
    failures.push(`${label}: runtime udpMax ${runtimeObs.udpMax} != ${rt.udpMax}`);
  }
  if (rt.ip6FragMaxDatagrams != null && runtimeObs.ip6FragMaxDatagrams !== rt.ip6FragMaxDatagrams) {
    failures.push(`${label}: runtime ip6FragMaxDatagrams ${runtimeObs.ip6FragMaxDatagrams} != ${rt.ip6FragMaxDatagrams}`);
  }
  if (rt.tlsVerify != null && runtimeObs.tlsVerify !== rt.tlsVerify) {
    failures.push(`${label}: runtime tlsVerify ${runtimeObs.tlsVerify} != ${rt.tlsVerify}`);
  }
  if (Array.isArray(rt.issuesMatch)) {
    for (const needle of rt.issuesMatch) {
      if (!issuesHave(runtimeObs.issues, needle)) {
        failures.push(`${label}: runtime missing issue matching ${JSON.stringify(needle)}; got ${JSON.stringify(runtimeObs.issues)}`);
      }
    }
  }
  if (Array.isArray(rt.issuesForbid)) {
    for (const needle of rt.issuesForbid) {
      if (issuesHave(runtimeObs.issues, needle)) {
        failures.push(`${label}: runtime unexpectedly has issue matching ${JSON.stringify(needle)}; got ${JSON.stringify(runtimeObs.issues)}`);
      }
    }
  }
  if (rt.issuesExactEmpty === true && runtimeObs.issues.length !== 0) {
    failures.push(`${label}: runtime issues expected empty, got ${JSON.stringify(runtimeObs.issues)}`);
  }

  for (const diff of declared.allowedDiffs || []) {
    const did = diff.id || "allowedDiff";
    if (diff.preflightCode && !codesOf(preflightResult).includes(diff.preflightCode)) {
      failures.push(`${label}/${did}: declared preflight disagreement ${diff.preflightCode} was not observed`);
    }
    if (diff.runtimeIssuesMatch) {
      for (const needle of diff.runtimeIssuesMatch) {
        if (!issuesHave(runtimeObs.issues, needle)) {
          failures.push(`${label}/${did}: declared runtime disagreement ${JSON.stringify(needle)} was not observed`);
        }
      }
    }
    if (diff.runtimeUdpMax != null && runtimeObs.udpMax !== diff.runtimeUdpMax) {
      failures.push(`${label}/${did}: declared runtime udpMax ${diff.runtimeUdpMax} != observed ${runtimeObs.udpMax}`);
    }
    if (diff.runtimeMode != null && runtimeObs.mode !== diff.runtimeMode) {
      failures.push(`${label}/${did}: declared runtime mode ${diff.runtimeMode} != observed ${runtimeObs.mode}`);
    }
    if (diff.runtimeIssuesExactEmpty === true && runtimeObs.issues.length !== 0) {
      failures.push(`${label}/${did}: declared runtime issues empty, got ${JSON.stringify(runtimeObs.issues)}`);
    }
    if (diff.runtimeIdentityIsNull != null && runtimeObs.identityIsNull !== diff.runtimeIdentityIsNull) {
      failures.push(`${label}/${did}: declared runtime identityIsNull ${diff.runtimeIdentityIsNull} != observed ${runtimeObs.identityIsNull}`);
    }
  }

  return { ok: failures.length === 0, failures };
}

export function mergeDeclared(base, patch) {
  return {
    ...base,
    preflight: { ...(base.preflight || {}), ...(patch.preflight || {}) },
    runtime: { ...(base.runtime || {}), ...(patch.runtime || {}) },
    allowedDiffs: patch.allowedDiffs !== undefined ? patch.allowedDiffs : (base.allowedDiffs || []),
    id: patch.id || base.id,
  };
}
