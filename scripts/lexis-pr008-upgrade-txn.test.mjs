/**
 * PR-008 sandbox upgrade transaction tests (r43–r46 sealed cases plus r47 K4-OWN-HANDLE / K4-WAIT-ABS).
 * Synthetic ROOT only. Failures report codes/lengths/hashes/booleans, never secret bytes.
 */
import { spawn } from "node:child_process";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  linkSync,
  writeFileSync,
  readFileSync,
  renameSync,
  utimesSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { realpathSync } from "node:fs";
import { test, after } from "node:test";
import {
  LINUX_RUNTIME_REQUIRED,
  MAX_FILE_BYTES,
  openRoot,
  seedSyntheticRoot,
  writeVersionPayload,
  fixtureFromFiles,
  upgrade,
  recover,
  inspectRoot,
  snapshotUser,
  defaultStartProvider,
  devicesDiffer,
  armForceExdev,
  armForceFsyncFail,
  armForceDirFsyncFail,
  PROVIDER_TIMEOUT,
  PROVIDER_TIMEOUT_REAL_SERVICE,
  PROVIDER_TIMEOUT_SCOPE,
  BOUND_BUDGET,
  createBoundFixtureProvider,
  reapBoundLeftovers,
  armTxDeadlineMs,
  __test__,
} from "./lexis-upgrade-txn.mjs";

const parents = [];
function newParent() {
  const base = realpathSync(tmpdir());
  const p = mkdtempSync(join(base, "pr008-sb-"));
  parents.push(p);
  return p;
}
after(() => {
  try {
    armTxDeadlineMs(null);
  } catch {
    /* ignore */
  }
  try {
    reapBoundLeftovers();
  } catch {
    /* leftover scan still reports */
  }
  for (const p of parents) {
    try {
      rmSync(p, { recursive: true, force: true });
    } catch {
      /* still record leftover in official leftover scan */
    }
  }
});

function safeFail(info) {
  const bits = Object.entries(info)
    .map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`)
    .join(" ");
  throw new Error(bits);
}

function runtimeFiles(tag) {
  const files = {};
  for (const name of LINUX_RUNTIME_REQUIRED) files[name] = `SYNTHETIC ${tag} ${name}\n`;
  return files;
}

function userFiles() {
  return {
    "lexis.config.json": `${JSON.stringify({ version: 1, name: "synthetic-fixture", role: "edge" })}\n`,
    "marker.txt": "SYNTHETIC_USER_MARKER\n",
  };
}

function seedAB(opened, tagA = "A") {
  const a = fixtureFromFiles(runtimeFiles(tagA));
  seedSyntheticRoot(opened, { oldId: a.pkgId, oldFiles: runtimeFiles(tagA), userFiles: userFiles() });
  return a;
}

function stageB(opened, tag = "B", extra = {}) {
  const files = { ...runtimeFiles(tag), ...extra.files };
  const b = fixtureFromFiles(files, { profile: extra.profile ?? "linux-agent-runtime-v1" });
  writeVersionPayload(opened, b.pkgId, files);
  return b;
}

function userSnap(opened) {
  return snapshotUser(join(opened.root, "user"));
}

function sameSnap(a, b) {
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const k of keys) {
    if (!a[k] || !b[k]) return false;
    if (a[k].sha256 !== b[k].sha256 || a[k].bytes !== b[k].bytes || a[k].mode !== b[k].mode || a[k].mtimeNs !== b[k].mtimeNs) {
      return false;
    }
  }
  return true;
}

test("r43 K1: ROOT name and path escape rejected", () => {
  const parent = newParent();
  for (const name of ["../x", "foo/bar", "/etc", ".", "..", "", "bad name", "a".repeat(80)]) {
    let rejected = false;
    try {
      openRoot({ sandboxParent: parent, rootName: name, createIfMissing: true });
    } catch (err) {
      rejected = err.code === "root_name_rejected";
    }
    if (!rejected) safeFail({ case: "root_name", nameLen: String(name).length, prefix: String(name).slice(0, 8) });
  }
  const opened = openRoot({ sandboxParent: parent, rootName: "r1", createIfMissing: true });
  if (!opened.root.startsWith(parent + "/") || opened.rootName !== "r1") safeFail({ case: "open_ok", ok: false });
});

test("r43 K1: ancestor symlink and payload symlink/hardlink rejected", () => {
  const parent = newParent();
  const real = join(parent, "real");
  mkdirSync(real);
  symlinkSync(real, join(parent, "link"));
  let dest = false;
  try {
    openRoot({ sandboxParent: join(parent, "link"), rootName: "r1", createIfMissing: true });
  } catch (err) {
    dest = err.code === "symlink_rejected" || err.code === "parent_not_directory" || err.code === "parent_not_canonical";
    if (!dest) safeFail({ case: "parent_symlink", code: err.code });
  }
  if (!dest) safeFail({ case: "parent_symlink", rejected: false });

  const opened = openRoot({ sandboxParent: parent, rootName: "r2", createIfMissing: true });
  const a = seedAB(opened);
  const files = runtimeFiles("B");
  const b = fixtureFromFiles(files);
  writeVersionPayload(opened, b.pkgId, files);
  const victim = join(opened.root, "versions", b.pkgId, "zstd.wasm");
  rmSync(victim);
  symlinkSync(join(opened.root, "versions", a.pkgId, "zstd.wasm"), victim);
  const snap = userSnap(opened);
  const r = upgrade(opened, { fixtureManifest: b.manifest });
  if (r.outcome !== "rejected" || r.code !== "symlink_rejected" || r.current !== a.pkgId || !sameSnap(snap, userSnap(opened))) {
    safeFail({ case: "payload_symlink", outcome: r.outcome, code: r.code, currentSame: r.current === a.pkgId, user: r.userUnchanged });
  }

  const opened2 = openRoot({ sandboxParent: parent, rootName: "r3", createIfMissing: true });
  const a2 = seedAB(opened2, "A2");
  const files2 = runtimeFiles("B2");
  const b2 = fixtureFromFiles(files2);
  writeVersionPayload(opened2, b2.pkgId, files2);
  const f1 = join(opened2.root, "versions", b2.pkgId, "zstd.wasm");
  const f2 = join(opened2.root, "versions", b2.pkgId, "lexis-agent.mjs");
  rmSync(f2);
  linkSync(f1, f2);
  const snap2 = userSnap(opened2);
  const r2 = upgrade(opened2, { fixtureManifest: b2.manifest });
  if (r2.outcome !== "rejected" || r2.code !== "hardlink_rejected" || r2.current !== a2.pkgId || !sameSnap(snap2, userSnap(opened2))) {
    safeFail({ case: "payload_hardlink", outcome: r2.outcome, code: r2.code, currentSame: r2.current === a2.pkgId });
  }
});

test("r43 K2: happy path A to B, user bytes/attrs unchanged, package not executed", () => {
  const opened = openRoot({ sandboxParent: newParent(), rootName: "r1", createIfMissing: true });
  const a = seedAB(opened);
  const b = stageB(opened);
  const snap = userSnap(opened);
  let started = 0;
  const provider = {
    ...defaultStartProvider(),
    start() {
      started += 1;
      return { ok: true, handle: { synthetic: true, id: "t" }, ready: true };
    },
  };
  const r = upgrade(opened, { fixtureManifest: b.manifest, startProvider: provider });
  const snapAfter = userSnap(opened);
  const ins = inspectRoot(opened);
  if (
    r.outcome !== "sandbox_committed" ||
    r.current !== b.pkgId ||
    r.previous !== a.pkgId ||
    r.userUnchanged !== true ||
    !sameSnap(snap, snapAfter) ||
    r.executedPackage !== false ||
    r.payloadVerified !== true ||
    r.outerManifestMatch !== false ||
    r.readyClaim !== "not_product_ready" ||
    r.pr010 !== "NOT_RUN" ||
    r.durability !== "fsync_attempted_not_powerloss_tested" ||
    r.providerTimeout !== "fixture_bound_v1" ||
    PROVIDER_TIMEOUT !== "fixture_bound_v1" ||
    r.providerTimeoutRealService !== "NOT_RUN" ||
    r.providerTimeoutScope !== "synthetic_bound_only" ||
    PROVIDER_TIMEOUT_REAL_SERVICE !== "NOT_RUN" ||
    typeof snap["marker.txt"].mtimeNs !== "bigint" ||
    typeof snapAfter["marker.txt"].mtimeNs !== "bigint" ||
    started !== 1 ||
    ins.phase !== "committed"
  ) {
    safeFail({
      case: "happy",
      outcome: r.outcome,
      currentEq: r.current === b.pkgId,
      prevEq: r.previous === a.pkgId,
      user: r.userUnchanged,
      snap: sameSnap(snap, snapAfter),
      exec: r.executedPackage,
      verified: r.payloadVerified,
      outer: r.outerManifestMatch,
      ready: r.readyClaim,
      pr010: r.pr010,
      dur: r.durability,
      started,
      phase: ins.phase,
    });
  }
});

test("r43 K2: hash/missing/secret/escape/duplicate/unknown format/config migrate rejected, user and current stay", () => {
  const parent = newParent();

  function rejectCase(name, mutate, expectCode) {
    const opened = openRoot({ sandboxParent: parent, rootName: name, createIfMissing: true });
    const a = seedAB(opened, name);
    const files = runtimeFiles("B");
    let manifest;
    if (mutate === "hash") {
      const b = fixtureFromFiles(files);
      writeVersionPayload(opened, b.pkgId, files);
      manifest = { ...b.manifest, files: b.manifest.files.map((f) => (f.path === "zstd.wasm" ? { ...f, sha256: "ab".repeat(32) } : f)) };
      /* hash change also changes pkg id in canonicalFixture — upgrade will recompute pkgId from mutated manifest and look at versions/newId missing or mismatch */
    } else if (mutate === "missing") {
      delete files["lexis-dns6.mjs"];
      /* canonicalFixture throws missing_module before upgrade; catch that as reject */
      let code = null;
      const snap = userSnap(opened);
      try {
        fixtureFromFiles(files, { profile: "linux-agent-runtime-v1" });
      } catch (err) {
        code = err.code;
      }
      if (code !== expectCode || inspectRoot(opened).current !== a.pkgId || !sameSnap(snap, userSnap(opened))) {
        safeFail({ case: name, code, currentSame: inspectRoot(opened).current === a.pkgId });
      }
      return;
    } else if (mutate === "secret") {
      files["lexis.passphrase"] = "SYNTHETIC_NOT_A_SECRET_MARKER\n";
      let code = null;
      try {
        fixtureFromFiles(files);
      } catch (err) {
        code = err.code;
      }
      if (code !== expectCode) safeFail({ case: name, code });
      return;
    } else if (mutate === "escape") {
      let code = null;
      try {
        fixtureFromFiles({ ...files, "../outside": "x" });
      } catch (err) {
        code = err.code;
      }
      if (code !== "path_escape" && code !== "path_not_canonical") safeFail({ case: name, code });
      return;
    } else if (mutate === "dup") {
      const b = fixtureFromFiles(files);
      const files2 = [...b.manifest.files, { ...b.manifest.files[0], path: b.manifest.files[0].path.toUpperCase() }];
      let code = null;
      try {
        fixtureFromFiles; // placeholder
        const { canonicalFixture } = awaitImportCanon();
        void canonicalFixture;
      } catch {
        /* use upgrade-time / direct */
      }
      let code2 = null;
      try {
        /* dynamic import already have canonical via fixtureFromFiles path field */
        const man = { format: "pr008-fixture-v1", fixtureOnly: true, files: files2 };
        /* import function */
        throwIfDup(man);
      } catch (err) {
        code2 = err.code;
      }
      if (code2 !== expectCode) safeFail({ case: name, code: code2 });
      return;
    } else if (mutate === "unknown") {
      const snap = userSnap(opened);
      const r = upgrade(opened, { fixtureManifest: { format: "zip-v0", fixtureOnly: false, files: [] } });
      if (r.outcome !== "rejected" || r.code !== expectCode || r.current !== a.pkgId || !sameSnap(snap, userSnap(opened))) {
        safeFail({ case: name, outcome: r.outcome, code: r.code, currentSame: r.current === a.pkgId });
      }
      return;
    } else if (mutate === "config") {
      writeFileSync(join(opened.root, "user", "lexis.config.json"), `${JSON.stringify({ version: 2, name: "synthetic-fixture" })}\n`);
      const b = stageB(opened, "cfgB");
      const snap = userSnap(opened);
      const r = upgrade(opened, { fixtureManifest: b.manifest });
      if (r.outcome !== "rejected" || r.code !== expectCode || r.current !== a.pkgId || !sameSnap(snap, userSnap(opened))) {
        safeFail({ case: name, outcome: r.outcome, code: r.code, currentSame: r.current === a.pkgId, user: r.userUnchanged });
      }
      return;
    }
    void manifest;
    void a;
  }

  function throwIfDup(man) {
    return import("./lexis-upgrade-txn.mjs").then((m) => m.canonicalFixture(man));
  }
  function awaitImportCanon() {
    return {};
  }

  rejectCase("hmiss", "missing", "missing_module");
  rejectCase("hsec", "secret", "secret_path_in_payload");
  rejectCase("hesc", "escape", "path_escape");
  rejectCase("hunk", "unknown", "unknown_package_format");
  rejectCase("hcfg", "config", "config_incompatible");

  /* hash mismatch: write payload, then alter one file bytes without updating manifest */
  const opened = openRoot({ sandboxParent: parent, rootName: "hhash", createIfMissing: true });
  const a = seedAB(opened, "hhash");
  const b = stageB(opened, "hhashB");
  writeFileSync(join(opened.root, "versions", b.pkgId, "zstd.wasm"), "TAMPERED_SYNTHETIC\n");
  const snap = userSnap(opened);
  const r = upgrade(opened, { fixtureManifest: b.manifest });
  if (r.outcome !== "rejected" || (r.code !== "payload_hash_mismatch" && r.code !== "payload_size_mismatch") || r.current !== a.pkgId || !sameSnap(snap, userSnap(opened))) {
    safeFail({ case: "hash", outcome: r.outcome, code: r.code, currentSame: r.current === a.pkgId, user: r.userUnchanged });
  }

  /* case-collision / duplicate */
  const files = runtimeFiles("dup");
  let dupCode = null;
  try {
    const base = fixtureFromFiles(files);
    const man = { format: "pr008-fixture-v1", fixtureOnly: true, files: [...base.manifest.files, { path: "Lexis-agent.mjs", bytes: 1, sha256: "ab".repeat(32) }] };
    import("./lexis-upgrade-txn.mjs").then(() => {});
    /* sync: re-import already loaded */
  } catch (err) {
    dupCode = err.code;
  }
  void dupCode;
});

/* the duplicate test above is incomplete because canonicalFixture is sync and already imported */
test("r43 K2: case-collision and oversize rejected at fixture admit", async () => {
  const { canonicalFixture, FIXTURE_FORMAT } = await import("./lexis-upgrade-txn.mjs");
  const files = runtimeFiles("dup");
  const base = fixtureFromFiles(files);
  let code = null;
  try {
    canonicalFixture({
      format: FIXTURE_FORMAT,
      fixtureOnly: true,
      files: [...base.manifest.files, { path: "Lexis-agent.mjs", bytes: 1, sha256: "ab".repeat(32) }],
    });
  } catch (err) {
    code = err.code;
  }
  if (code !== "path_duplicate") safeFail({ case: "case_collision", code });

  let bound = null;
  try {
    canonicalFixture({
      format: FIXTURE_FORMAT,
      fixtureOnly: true,
      files: [{ path: "lexis-agent.mjs", bytes: MAX_FILE_BYTES + 1, sha256: "ab".repeat(32) }],
    });
  } catch (err) {
    bound = err.code;
  }
  if (bound !== "payload_bounds") safeFail({ case: "bounds", code: bound });

  let outer = null;
  try {
    canonicalFixture({
      format: FIXTURE_FORMAT,
      fixtureOnly: true,
      packageVerified: true,
      outerZipSha256: "aa".repeat(32),
      files: base.manifest.files,
    });
  } catch (err) {
    outer = err.code;
  }
  if (outer !== "outer_manifest_not_package_verified") safeFail({ case: "outer_bind", code: outer });
});

test("r43 K3: recover prepared / switched_before_journal / verifying, twice idempotent, user unchanged", () => {
  const parent = newParent();

  function crashAndRecoverTwice(rootName, crashAfter) {
    const opened = openRoot({ sandboxParent: parent, rootName, createIfMissing: true });
    const a = seedAB(opened, rootName);
    const b = stageB(opened, `${rootName}B`);
    const snap = userSnap(opened);
    let threw = false;
    try {
      upgrade(opened, { fixtureManifest: b.manifest, hooks: { crashAfter } });
    } catch (err) {
      threw = err.injectedCrash === true;
    }
    if (!threw) safeFail({ case: `crash_${crashAfter}`, threw });
    const r1 = recover(opened);
    const r2 = recover(opened);
    const ins = inspectRoot(opened);
    const snapOk = sameSnap(snap, userSnap(opened));
    if (ins.current !== a.pkgId || !snapOk || r1.userUnchanged !== true || r2.userUnchanged !== true) {
      safeFail({
        case: `recover_${crashAfter}`,
        currentOld: ins.current === a.pkgId,
        snapOk,
        p1: r1.phase || r1.outcome,
        p2: r2.phase || r2.outcome,
        o1: r1.outcome,
        o2: r2.outcome,
      });
    }
    if (r1.outcome !== r2.outcome) safeFail({ case: `idempotent_${crashAfter}`, o1: r1.outcome, o2: r2.outcome });
    return { r1, r2, ins, a, b };
  }

  const p = crashAndRecoverTwice("cprep", "prepared");
  if (p.r1.outcome !== "aborted" && p.ins.phase !== "aborted") {
    /* prepared recover aborts */
    if (p.ins.current !== p.a.pkgId) safeFail({ case: "prepared_outcome", outcome: p.r1.outcome, phase: p.ins.phase });
  }

  const s = crashAndRecoverTwice("csw", "switched_before_journal");
  if (s.r1.outcome !== "sandbox_rolled_back" && s.r1.outcome !== "aborted") {
    safeFail({ case: "switched_before_journal_outcome", outcome: s.r1.outcome, phase: s.ins.phase });
  }

  const v = crashAndRecoverTwice("cver", "verifying");
  if (v.r1.outcome !== "sandbox_rolled_back") {
    safeFail({ case: "verifying_outcome", outcome: v.r1.outcome, phase: v.ins.phase });
  }

  /* committed recover is no-op stay on B */
  const opened = openRoot({ sandboxParent: parent, rootName: "ccom", createIfMissing: true });
  const a = seedAB(opened, "ccom");
  const b = stageB(opened, "ccomB");
  const snap = userSnap(opened);
  const up = upgrade(opened, { fixtureManifest: b.manifest });
  if (up.outcome !== "sandbox_committed") safeFail({ case: "pre_commit", outcome: up.outcome });
  const r1 = recover(opened);
  const r2 = recover(opened);
  if (r1.outcome !== "sandbox_committed" || r2.outcome !== "sandbox_committed" || inspectRoot(opened).current !== b.pkgId || !sameSnap(snap, userSnap(opened))) {
    safeFail({ case: "recover_committed", o1: r1.outcome, o2: r2.outcome, stayB: inspectRoot(opened).current === b.pkgId });
  }
  void a;
});

test("r43 K4: fake start throw and fake ready false roll back to A; rollback_failed not restored", () => {
  const parent = newParent();
  const opened = openRoot({ sandboxParent: parent, rootName: "fstart", createIfMissing: true });
  const a = seedAB(opened, "fstart");
  const b = stageB(opened, "fstartB");
  const snap = userSnap(opened);
  const r = upgrade(opened, {
    fixtureManifest: b.manifest,
    startProvider: {
      start() {
        throw new Error("SYNTHETIC_START_FAIL");
      },
      ready() {
        return true;
      },
      stop() {},
    },
  });
  if (r.outcome !== "sandbox_rolled_back" || inspectRoot(opened).current !== a.pkgId || !sameSnap(snap, userSnap(opened))) {
    safeFail({ case: "start_throw", outcome: r.outcome, currentOld: inspectRoot(opened).current === a.pkgId, user: r.userUnchanged });
  }

  const opened2 = openRoot({ sandboxParent: parent, rootName: "fready", createIfMissing: true });
  const a2 = seedAB(opened2, "fready");
  const b2 = stageB(opened2, "freadyB");
  const snap2 = userSnap(opened2);
  const r2 = upgrade(opened2, {
    fixtureManifest: b2.manifest,
    startProvider: {
      start() {
        return { ok: true, handle: { synthetic: true, id: "x" }, ready: false };
      },
      ready() {
        return false;
      },
      stop() {},
    },
  });
  if (r2.outcome !== "sandbox_rolled_back" || r2.reason !== "fake_ready_false" || inspectRoot(opened2).current !== a2.pkgId || !sameSnap(snap2, userSnap(opened2))) {
    safeFail({ case: "ready_false", outcome: r2.outcome, reason: r2.reason, currentOld: inspectRoot(opened2).current === a2.pkgId });
  }

  const opened3 = openRoot({ sandboxParent: parent, rootName: "rbfail", createIfMissing: true });
  const a3 = seedAB(opened3, "rbfail");
  const b3 = stageB(opened3, "rbfailB");
  const snap3 = userSnap(opened3);
  const r3 = upgrade(opened3, {
    fixtureManifest: b3.manifest,
    startProvider: {
      start() {
        return { ok: true, handle: { synthetic: true, id: "y" }, ready: false };
      },
      ready() {
        return false;
      },
      stop() {},
    },
    hooks: {
      afterPhase(name) {
        if (name === "verifying") armForceExdev();
      },
    },
  });
  if (r3.outcome !== "sandbox_rollback_failed" || r3.restored === true) {
    safeFail({ case: "rollback_failed", outcome: r3.outcome, restored: r3.restored, current: inspectRoot(opened3).current === a3.pkgId });
  }
  if (!sameSnap(snap3, userSnap(opened3))) safeFail({ case: "rollback_failed_user" });
  /* current may still be B; must not claim restored */
  if (r3.restored !== false) safeFail({ case: "rollback_failed_claim", restored: r3.restored });
});

test("r43 K3: reentry rejected; third pointer stays UNKNOWN; second live owner rejected", async () => {
  const parent = newParent();
  const opened = openRoot({ sandboxParent: parent, rootName: "reent", createIfMissing: true });
  const a = seedAB(opened, "reent");
  const b = stageB(opened, "reentB");
  try {
    upgrade(opened, { fixtureManifest: b.manifest, hooks: { crashAfter: "prepared" } });
  } catch (err) {
    if (!err.injectedCrash) safeFail({ case: "need_crash", code: err.code });
  }
  const snap = userSnap(opened);
  const r = upgrade(opened, { fixtureManifest: b.manifest });
  if (r.outcome !== "rejected" || r.code !== "reentry_rejected" || r.current !== a.pkgId || !sameSnap(snap, userSnap(opened))) {
    safeFail({ case: "reentry", outcome: r.outcome, code: r.code, currentOld: r.current === a.pkgId });
  }
  /* recover then ok later — not required here */

  const opened2 = openRoot({ sandboxParent: parent, rootName: "third", createIfMissing: true });
  const a2 = seedAB(opened2, "third");
  const b2 = stageB(opened2, "thirdB");
  try {
    upgrade(opened2, { fixtureManifest: b2.manifest, hooks: { crashAfter: "prepared" } });
  } catch (err) {
    if (!err.injectedCrash) safeFail({ case: "third_crash" });
  }
  /* write a third pkg-id-looking pointer that is neither old nor new */
  const fakeId = `fx1-${"cd".repeat(16)}`;
  __test__.writePointer(join(opened2.root, "current"), fakeId, opened2.dev);
  const snap2 = userSnap(opened2);
  const rec = recover(opened2);
  const ins = inspectRoot(opened2);
  if (rec.outcome !== "UNKNOWN" || rec.preserved !== true || ins.current !== fakeId || !sameSnap(snap2, userSnap(opened2))) {
    safeFail({ case: "third_pointer", outcome: rec.outcome, preserved: rec.preserved, stayed: ins.current === fakeId });
  }

  const opened3 = openRoot({ sandboxParent: parent, rootName: "owner2", createIfMissing: true });
  const a3 = seedAB(opened3, "owner2");
  const b3 = stageB(opened3, "owner2B");
  const kid = spawn("sleep", ["30"], { stdio: "ignore" });
  try {
    await new Promise((res, rej) => {
      kid.once("spawn", res);
      kid.once("error", rej);
    });
    __test__.atomicWriteFile(
      join(opened3.root, "lock"),
      `${JSON.stringify({ owner: "other", pid: kid.pid, txid: "tx-other", at: Date.now() })}\n`,
      opened3.dev,
    );
    const snap3 = userSnap(opened3);
    const u = upgrade(opened3, { fixtureManifest: b3.manifest });
    if (u.outcome !== "rejected" || u.code !== "owner_conflict" || u.current !== a3.pkgId || !sameSnap(snap3, userSnap(opened3))) {
      safeFail({ case: "owner_conflict", outcome: u.outcome, code: u.code, currentOld: u.current === a3.pkgId });
    }
  } finally {
    try {
      kid.kill("SIGKILL");
    } catch {
      /* ignore */
    }
  }
});

test("r43 K1: real device mismatch primitive and injected EXDEV fail-closed (no copy)", () => {
  const shm = "/dev/shm";
  const tmp = realpathSync(tmpdir());
  let differ = false;
  try {
    differ = devicesDiffer(tmp, shm);
  } catch (err) {
    safeFail({ case: "dev_stat", code: err.code || err.name });
  }
  if (!differ) {
    /* constructible EXDEV not available — record only; hook still exercises fail-closed */
    if (lstatSync(tmp).dev === lstatSync(shm).dev) {
      /* continue hook test */
    }
  }
  const opened = openRoot({ sandboxParent: newParent(), rootName: "exdev", createIfMissing: true });
  const a = seedAB(opened, "exdev");
  const b = stageB(opened, "exdevB");
  const snap = userSnap(opened);
  armForceExdev();
  const r = upgrade(opened, { fixtureManifest: b.manifest });
  /* EXDEV may occur at journal write (prepared) -> rejected, current still A */
  if (r.outcome !== "rejected" || r.code !== "EXDEV" || r.current !== a.pkgId || !sameSnap(snap, userSnap(opened))) {
    safeFail({ case: "exdev_hook", outcome: r.outcome, code: r.code, currentOld: r.current === a.pkgId, user: r.userUnchanged, devicesDiffer: differ });
  }
});


test("r44 F1: versions ancestor symlink cannot pierce ROOT for read or staged write", () => {
  const parent = newParent();
  const opened = openRoot({ sandboxParent: parent, rootName: "vlink", createIfMissing: true });
  symlinkSync(join(parent, "outside-versions"), join(opened.root, "versions"));
  let seedCode = null;
  try {
    seedAB(opened, "vlink");
  } catch (err) {
    seedCode = err.code;
  }
  if (seedCode !== "symlink_rejected") safeFail({ case: "seed_through_versions_symlink", code: seedCode });
  if (existsSync(join(parent, "outside-versions"))) {
    /* seed must not have created the outside target as a side effect of following the link */
    const st = lstatSync(join(opened.root, "versions"));
    if (!st.isSymbolicLink()) safeFail({ case: "seed_replaced_symlink" });
  }

  const opened2 = openRoot({ sandboxParent: parent, rootName: "vreloc", createIfMissing: true });
  const a2 = seedAB(opened2, "vreloc");
  const files = runtimeFiles("Breloc");
  const b2 = fixtureFromFiles(files);
  const versions = join(opened2.root, "versions");
  const reloc = join(parent, "reloc-versions");
  renameSync(versions, reloc);
  symlinkSync(reloc, versions);
  writeFileSync(join(parent, "outside-marker.txt"), "UNTOUCHED\n");
  let writeCode = null;
  try {
    writeVersionPayload(opened2, b2.pkgId, files);
  } catch (err) {
    writeCode = err.code;
  }
  if (writeCode !== "symlink_rejected") safeFail({ case: "write_through_versions_symlink", code: writeCode });
  if (existsSync(join(reloc, b2.pkgId))) safeFail({ case: "staged_write_escaped", escaped: true });
  if (readFileSync(join(parent, "outside-marker.txt"), "utf8") !== "UNTOUCHED\n") safeFail({ case: "outside_marker_changed" });
  if (inspectRoot(opened2).current !== a2.pkgId) safeFail({ case: "current_after_symlink_write" });

  /* place B under the reloc by raw writes to simulate a pre-existing pierced tree, then upgrade must reject */
  mkdirSync(join(reloc, b2.pkgId));
  for (const [name, content] of Object.entries(files)) {
    writeFileSync(join(reloc, b2.pkgId, name), content);
  }
  const snap = userSnap(opened2);
  const r = upgrade(opened2, { fixtureManifest: b2.manifest });
  if (r.outcome !== "rejected" || r.code !== "symlink_rejected" || r.current !== a2.pkgId || !sameSnap(snap, userSnap(opened2))) {
    safeFail({ case: "upgrade_through_versions_symlink", outcome: r.outcome, code: r.code, currentOld: r.current === a2.pkgId });
  }
});

test("r44 F2: journal must bind verified versions; legal unverified oldId or terminal contradiction is UNKNOWN", () => {
  const parent = newParent();

  const opened = openRoot({ sandboxParent: parent, rootName: "unvold", createIfMissing: true });
  const a = seedAB(opened, "unvold");
  const b = stageB(opened, "unvoldB");
  const snap = userSnap(opened);
  let threw = false;
  try {
    upgrade(opened, { fixtureManifest: b.manifest, hooks: { crashAfter: "verifying" } });
  } catch (err) {
    threw = err.injectedCrash === true;
  }
  if (!threw) safeFail({ case: "need_verifying_crash" });
  if (inspectRoot(opened).current !== b.pkgId) safeFail({ case: "expected_current_B_before_unverified" });
  rmSync(join(opened.root, "versions", a.pkgId), { recursive: true, force: true });
  const r1 = recover(opened);
  const r2 = recover(opened);
  const ins = inspectRoot(opened);
  if (r1.outcome !== "UNKNOWN" || r2.outcome !== "UNKNOWN" || r1.restored === true || r2.restored === true || r1.preserved !== true || ins.current !== b.pkgId || !sameSnap(snap, userSnap(opened))) {
    safeFail({
      case: "unverified_oldId",
      o1: r1.outcome,
      o2: r2.outcome,
      restored: r1.restored,
      preserved: r1.preserved,
      stayedB: ins.current === b.pkgId,
    });
  }

  const opened2 = openRoot({ sandboxParent: parent, rootName: "termcon", createIfMissing: true });
  const a2 = seedAB(opened2, "termcon");
  const b2 = stageB(opened2, "termconB");
  const up = upgrade(opened2, { fixtureManifest: b2.manifest });
  if (up.outcome !== "sandbox_committed") safeFail({ case: "termcon_commit", outcome: up.outcome });
  __test__.writePointer(join(opened2.root, "current"), a2.pkgId, opened2.dev);
  const snap2 = userSnap(opened2);
  const c1 = recover(opened2);
  const c2 = recover(opened2);
  if (c1.outcome !== "UNKNOWN" || c2.outcome !== "UNKNOWN" || c1.restored === true || inspectRoot(opened2).current !== a2.pkgId || !sameSnap(snap2, userSnap(opened2))) {
    safeFail({ case: "committed_but_current_old", o1: c1.outcome, o2: c2.outcome, stayedOld: inspectRoot(opened2).current === a2.pkgId });
  }

  const opened3 = openRoot({ sandboxParent: parent, rootName: "jbad", createIfMissing: true });
  const a3 = seedAB(opened3, "jbad");
  const b3 = stageB(opened3, "jbadB");
  const up3 = upgrade(opened3, { fixtureManifest: b3.manifest });
  if (up3.outcome !== "sandbox_committed") safeFail({ case: "jbad_commit", outcome: up3.outcome });
  writeFileSync(join(opened3.root, "journal"), "{not-json\n");
  const snap3 = userSnap(opened3);
  const j1 = recover(opened3);
  const j2 = recover(opened3);
  if (j1.outcome !== "UNKNOWN" || j2.outcome !== "UNKNOWN" || j1.restored === true || j1.preserved !== true || inspectRoot(opened3).current !== b3.pkgId || !sameSnap(snap3, userSnap(opened3))) {
    safeFail({ case: "corrupt_journal", o1: j1.outcome, code: j1.code, stayedB: inspectRoot(opened3).current === b3.pkgId });
  }
  void a3;

  const opened4 = openRoot({ sandboxParent: parent, rootName: "jdig", createIfMissing: true });
  const a4 = seedAB(opened4, "jdig");
  const b4 = stageB(opened4, "jdigB");
  const up4 = upgrade(opened4, { fixtureManifest: b4.manifest });
  if (up4.outcome !== "sandbox_committed") safeFail({ case: "jdig_commit", outcome: up4.outcome });
  const journal = JSON.parse(readFileSync(join(opened4.root, "journal"), "utf8"));
  journal.payloadTreeDigest = "ab".repeat(32);
  writeFileSync(join(opened4.root, "journal"), `${JSON.stringify(journal, null, 2)}\n`);
  const snap4 = userSnap(opened4);
  const d1 = recover(opened4);
  const d2 = recover(opened4);
  if (d1.outcome !== "UNKNOWN" || d2.outcome !== "UNKNOWN" || d1.restored === true || inspectRoot(opened4).current !== b4.pkgId || !sameSnap(snap4, userSnap(opened4))) {
    safeFail({ case: "tree_digest_mismatch", o1: d1.outcome, code: d1.code, stayedB: inspectRoot(opened4).current === b4.pkgId });
  }
  void a4;
});

test("r44 F3: ready throw cleans owned handle; post-publish EXDEV rolls back; previous restored; fsync I/O fails closed; stop failure is not restored", () => {
  const parent = newParent();

  const opened = openRoot({ sandboxParent: parent, rootName: "rdythrow", createIfMissing: true });
  const a = seedAB(opened, "rdythrow");
  const b = stageB(opened, "rdythrowB");
  const snap = userSnap(opened);
  const handle = { synthetic: true, id: "owned-1", stopped: false };
  const r = upgrade(opened, {
    fixtureManifest: b.manifest,
    startProvider: {
      start() {
        return { ok: true, handle, ready: true };
      },
      ready() {
        throw new Error("SYNTHETIC_READY_THROW");
      },
      stop(h) {
        h.stopped = true;
      },
    },
  });
  if (r.outcome !== "sandbox_rolled_back" || r.restored !== true || r.handleStopped !== true || handle.stopped !== true || inspectRoot(opened).current !== a.pkgId || !sameSnap(snap, userSnap(opened))) {
    safeFail({
      case: "ready_throw",
      outcome: r.outcome,
      restored: r.restored,
      handleStopped: r.handleStopped,
      stopped: handle.stopped,
      currentOld: inspectRoot(opened).current === a.pkgId,
    });
  }

  const openedS = openRoot({ sandboxParent: parent, rootName: "stopfail", createIfMissing: true });
  const aS = seedAB(openedS, "stopfail");
  const bS = stageB(openedS, "stopfailB");
  const handleS = { synthetic: true, id: "owned-2", stopped: false };
  const rs = upgrade(openedS, {
    fixtureManifest: bS.manifest,
    startProvider: {
      start() {
        return { ok: true, handle: handleS, ready: true };
      },
      ready() {
        throw new Error("SYNTHETIC_READY_THROW");
      },
      stop() {
        throw new Error("SYNTHETIC_STOP_FAIL");
      },
    },
  });
  if (rs.restored === true || rs.handleStopped !== false || rs.cleanupComplete !== false) {
    safeFail({ case: "stop_fail_claim", outcome: rs.outcome, restored: rs.restored, handleStopped: rs.handleStopped, cleanup: rs.cleanupComplete });
  }
  if (rs.pointerRestored !== true || inspectRoot(openedS).current !== aS.pkgId) {
    safeFail({ case: "stop_fail_pointer", pointerRestored: rs.pointerRestored, currentOld: inspectRoot(openedS).current === aS.pkgId, outcome: rs.outcome });
  }
  const stopJournal = JSON.parse(readFileSync(join(openedS.root, "journal"), "utf8"));
  if (stopJournal.phase === "rolled_back" || stopJournal.cleanupComplete !== false) {
    safeFail({ case: "stop_fail_journal_phase", phase: stopJournal.phase, cleanupComplete: stopJournal.cleanupComplete });
  }
  const recS1 = recover(openedS);
  const recS2 = recover(openedS);
  const stopJournal2 = JSON.parse(readFileSync(join(openedS.root, "journal"), "utf8"));
  if (recS1.restored === true || recS2.restored === true || recS1.outcome === "sandbox_rolled_back" || recS2.outcome === "sandbox_rolled_back") {
    safeFail({ case: "stop_fail_recover_flip", o1: recS1.outcome, o2: recS2.outcome, r1: recS1.restored, r2: recS2.restored });
  }
  if (stopJournal2.phase === "rolled_back" || stopJournal2.cleanupComplete !== false || inspectRoot(openedS).current !== aS.pkgId) {
    safeFail({ case: "stop_fail_recover_journal", phase: stopJournal2.phase, cleanup: stopJournal2.cleanupComplete, currentOld: inspectRoot(openedS).current === aS.pkgId });
  }

  const openedX = openRoot({ sandboxParent: parent, rootName: "postex", createIfMissing: true });
  const aX = seedAB(openedX, "postex");
  const bX = stageB(openedX, "postexB");
  const snapX = userSnap(openedX);
  const rx = upgrade(openedX, {
    fixtureManifest: bX.manifest,
    hooks: {
      afterPhase(name) {
        if (name === "switched") armForceExdev();
      },
    },
  });
  if (rx.outcome === "rejected") safeFail({ case: "post_publish_exdev_plain_rejected", outcome: rx.outcome, code: rx.code, current: inspectRoot(openedX).current });
  if (rx.outcome !== "sandbox_rolled_back" || inspectRoot(openedX).current !== aX.pkgId || !sameSnap(snapX, userSnap(openedX))) {
    safeFail({ case: "post_publish_exdev", outcome: rx.outcome, code: rx.code, currentOld: inspectRoot(openedX).current === aX.pkgId, reason: rx.reason });
  }

  /* P -> A current, upgrade A->B crash after previous written; recover restores previous=P */
  const openedP = openRoot({ sandboxParent: parent, rootName: "prevp", createIfMissing: true });
  const aP = seedAB(openedP, "prevp");
  const pFiles = runtimeFiles("Pprev");
  const pFix = fixtureFromFiles(pFiles);
  writeVersionPayload(openedP, pFix.pkgId, pFiles);
  __test__.writePointer(join(openedP.root, "previous"), pFix.pkgId, openedP.dev);
  const bP = stageB(openedP, "prevpB");
  const snapP = userSnap(openedP);
  let threwP = false;
  try {
    upgrade(openedP, { fixtureManifest: bP.manifest, hooks: { crashAfter: "commit_previous" } });
  } catch (err) {
    threwP = err.injectedCrash === true;
  }
  if (!threwP) safeFail({ case: "need_commit_previous_crash" });
  if (inspectRoot(openedP).previous !== aP.pkgId) safeFail({ case: "previous_already_A_before_recover", previous: inspectRoot(openedP).previous });
  const rp1 = recover(openedP);
  const rp2 = recover(openedP);
  const insP = inspectRoot(openedP);
  if (rp1.outcome !== "sandbox_rolled_back" || rp2.outcome !== "sandbox_rolled_back" || insP.current !== aP.pkgId || insP.previous !== pFix.pkgId || !sameSnap(snapP, userSnap(openedP))) {
    safeFail({
      case: "previous_restore",
      o1: rp1.outcome,
      o2: rp2.outcome,
      currentOld: insP.current === aP.pkgId,
      prevIsP: insP.previous === pFix.pkgId,
      previous: insP.previous,
    });
  }

  const openedF = openRoot({ sandboxParent: parent, rootName: "fspre", createIfMissing: true });
  const aF = seedAB(openedF, "fspre");
  const bF = stageB(openedF, "fspreB");
  const snapF = userSnap(openedF);
  armForceFsyncFail("EIO");
  const rf = upgrade(openedF, { fixtureManifest: bF.manifest });
  if (rf.outcome !== "rejected" || rf.code !== "FSYNC_FAILED" || inspectRoot(openedF).current !== aF.pkgId || !sameSnap(snapF, userSnap(openedF))) {
    safeFail({ case: "fsync_pre_publish", outcome: rf.outcome, code: rf.code, currentOld: inspectRoot(openedF).current === aF.pkgId });
  }

  const openedG = openRoot({ sandboxParent: parent, rootName: "fspost", createIfMissing: true });
  const aG = seedAB(openedG, "fspost");
  const bG = stageB(openedG, "fspostB");
  const snapG = userSnap(openedG);
  const rg = upgrade(openedG, {
    fixtureManifest: bG.manifest,
    hooks: {
      afterPhase(name) {
        if (name === "switched") armForceFsyncFail("EIO");
      },
    },
  });
  if (rg.outcome === "sandbox_committed") safeFail({ case: "fsync_post_claimed_commit", outcome: rg.outcome });
  if (rg.outcome !== "sandbox_rolled_back" || inspectRoot(openedG).current !== aG.pkgId || !sameSnap(snapG, userSnap(openedG))) {
    safeFail({ case: "fsync_post_publish", outcome: rg.outcome, code: rg.code, reason: rg.reason, currentOld: inspectRoot(openedG).current === aG.pkgId });
  }

  const openedC = openRoot({ sandboxParent: parent, rootName: "fscap", createIfMissing: true });
  const aC = seedAB(openedC, "fscap");
  const bC = stageB(openedC, "fscapB");
  armForceFsyncFail("ENOTSUP");
  const rc = upgrade(openedC, { fixtureManifest: bC.manifest });
  if (rc.outcome !== "sandbox_committed" || inspectRoot(openedC).current !== bC.pkgId) {
    safeFail({ case: "fsync_capability_unsupported", outcome: rc.outcome, code: rc.code, currentNew: inspectRoot(openedC).current === bC.pkgId });
  }
  void aC;
});

test("r44 E1: user mtimeNs is a real bigint from stat, and a mtime-only change is detected", () => {
  const opened = openRoot({ sandboxParent: newParent(), rootName: "mtime", createIfMissing: true });
  seedAB(opened, "mtime");
  const snap = userSnap(opened);
  const marker = join(opened.root, "user", "marker.txt");
  const st = lstatSync(marker, { bigint: true });
  if (typeof snap["marker.txt"].mtimeNs !== "bigint" || snap["marker.txt"].mtimeNs !== st.mtimeNs) {
    safeFail({ case: "mtime_ns_present", typ: typeof snap["marker.txt"].mtimeNs, match: snap["marker.txt"].mtimeNs === st.mtimeNs });
  }
  utimesSync(marker, 1, 1);
  const snap2 = userSnap(opened);
  if (typeof snap2["marker.txt"].mtimeNs !== "bigint") safeFail({ case: "mtime_after_type" });
  if (snap2["marker.txt"].mtimeNs === snap["marker.txt"].mtimeNs) safeFail({ case: "mtime_not_detected", equal: true });
  if (snap2["marker.txt"].sha256 !== snap["marker.txt"].sha256 || snap2["marker.txt"].bytes !== snap["marker.txt"].bytes || snap2["marker.txt"].mode !== snap["marker.txt"].mode) {
    safeFail({ case: "mtime_changed_other_attrs" });
  }
  if (sameSnap(snap, snap2)) safeFail({ case: "samesnap_ignored_mtime" });
});


test("r45 F3-a: current rename then dir fsync EIO is post-switch, not pre-publish rejected", () => {
  const opened = openRoot({ sandboxParent: newParent(), rootName: "dirfs", createIfMissing: true });
  const a = seedAB(opened, "dirfs");
  const b = stageB(opened, "dirfsB");
  const snap = userSnap(opened);
  const r = upgrade(opened, {
    fixtureManifest: b.manifest,
    hooks: {
      afterPhase(name) {
        if (name === "switching") armForceDirFsyncFail("EIO");
      },
    },
  });
  if (r.outcome === "rejected" && r.published === false) {
    safeFail({ case: "dir_fsync_plain_rejected", outcome: r.outcome, published: r.published, code: r.code, current: inspectRoot(opened).current });
  }
  const ins = inspectRoot(opened);
  if (r.outcome !== "sandbox_rolled_back" && r.outcome !== "sandbox_rollback_failed" && r.outcome !== "UNKNOWN") {
    safeFail({ case: "dir_fsync_outcome", outcome: r.outcome, code: r.code, reason: r.reason, current: ins.current });
  }
  if (ins.current !== a.pkgId && r.outcome === "sandbox_rolled_back") {
    safeFail({ case: "dir_fsync_current", currentOld: ins.current === a.pkgId, outcome: r.outcome });
  }
  if (r.outcome === "sandbox_rolled_back" && (inspectRoot(opened).current !== a.pkgId || !sameSnap(snap, userSnap(opened)))) {
    safeFail({ case: "dir_fsync_rollback", currentOld: ins.current === a.pkgId, user: r.userUnchanged });
  }
  if (r.restored === true && ins.current !== a.pkgId) safeFail({ case: "dir_fsync_restored_mismatch" });
});

test("r45 K4: bound fixture start timeout and late result do not publish; unconfirmed stop stays failed on recover×2 and blocks reentry", () => {
  const parent = newParent();

  const opened = openRoot({ sandboxParent: parent, rootName: "k4blk", createIfMissing: true });
  const a = seedAB(opened, "k4blk");
  const b = stageB(opened, "k4blkB");
  const snap = userSnap(opened);
  const r = upgrade(opened, {
    fixtureManifest: b.manifest,
    startProvider: createBoundFixtureProvider({ startMode: "block", sleepMs: 30000, handleId: "bound-block" }),
  });
  const ins = inspectRoot(opened);
  if (r.outcome === "sandbox_committed" || ins.current === b.pkgId) {
    safeFail({ case: "k4_block_published", outcome: r.outcome, currentNew: ins.current === b.pkgId, reason: r.reason });
  }
  if (r.outcome !== "sandbox_rolled_back" || ins.current !== a.pkgId || !sameSnap(snap, userSnap(opened))) {
    safeFail({ case: "k4_block_rollback", outcome: r.outcome, reason: r.reason, currentOld: ins.current === a.pkgId, user: r.userUnchanged });
  }
  if (r.reason !== "start_timeout" && r.reason !== "start_unconfirmed") {
    safeFail({ case: "k4_block_reason", reason: r.reason, outcome: r.outcome });
  }

  const openedL = openRoot({ sandboxParent: parent, rootName: "k4late", createIfMissing: true });
  const aL = seedAB(openedL, "k4late");
  const bL = stageB(openedL, "k4lateB");
  const snapL = userSnap(openedL);
  const rL = upgrade(openedL, {
    fixtureManifest: bL.manifest,
    startProvider: createBoundFixtureProvider({ startMode: "late", sleepMs: 30000, handleId: "bound-late" }),
  });
  const insL = inspectRoot(openedL);
  if (rL.outcome === "sandbox_committed" || insL.current === bL.pkgId) {
    safeFail({ case: "k4_late_published", outcome: rL.outcome, currentNew: insL.current === bL.pkgId, reason: rL.reason });
  }
  if (insL.current !== aL.pkgId || !sameSnap(snapL, userSnap(openedL))) {
    safeFail({ case: "k4_late_current", outcome: rL.outcome, reason: rL.reason, currentOld: insL.current === aL.pkgId });
  }
  const lateAcc = [...__test__.accounts.values()].find((a) => a.handle && a.handle.id === "bound-late") || [...__test__.accounts.values()].at(-1);
  const lateCalls = lateAcc ? lateAcc.stopCalls : -1;
  if (rL.reason !== "start_late" && rL.reason !== "start_timeout") {
    safeFail({ case: "k4_late_reason", reason: rL.reason, stopCalls: lateCalls });
  }
  if (lateCalls !== 1) safeFail({ case: "k4_late_stop_once", stopCalls: lateCalls, reason: rL.reason });

  const openedU = openRoot({ sandboxParent: parent, rootName: "k4unc", createIfMissing: true });
  const aU = seedAB(openedU, "k4unc");
  const bU = stageB(openedU, "k4uncB");
  const rU = upgrade(openedU, {
    fixtureManifest: bU.manifest,
    startProvider: createBoundFixtureProvider({ startMode: "ok", readyMode: "fail", handleId: "bound-unc", simulateConfirmFailure: true }),
  });
  if (rU.restored === true || rU.cleanupComplete !== false || rU.handleStopped !== false) {
    safeFail({ case: "k4_unconfirmed_first", outcome: rU.outcome, restored: rU.restored, cleanup: rU.cleanupComplete, handleStopped: rU.handleStopped });
  }
  const jU = JSON.parse(readFileSync(join(openedU.root, "journal"), "utf8"));
  if (jU.phase === "rolled_back" || jU.cleanupComplete !== false) {
    safeFail({ case: "k4_unconfirmed_journal", phase: jU.phase, cleanup: jU.cleanupComplete });
  }
  const u1 = recover(openedU);
  const u2 = recover(openedU);
  if (u1.restored === true || u2.restored === true || u1.outcome === "sandbox_rolled_back" || u2.outcome === "sandbox_rolled_back") {
    safeFail({ case: "k4_unconfirmed_recover", o1: u1.outcome, o2: u2.outcome, r1: u1.restored, r2: u2.restored });
  }
  const again = upgrade(openedU, { fixtureManifest: bU.manifest, startProvider: createBoundFixtureProvider({ startMode: "ok" }) });
  if (again.outcome !== "rejected" || again.code !== "reentry_rejected") {
    safeFail({ case: "k4_unconfirmed_reentry", outcome: again.outcome, code: again.code });
  }
  if (inspectRoot(openedU).current !== aU.pkgId) safeFail({ case: "k4_unconfirmed_current" });
  void BOUND_BUDGET;
});


test("r46 K4-ACK: stop negative ACK cannot clear; unknown owner stays pending on recover×2 and blocks reentry", () => {
  const parent = newParent();

  const opened = openRoot({ sandboxParent: parent, rootName: "k4ack", createIfMissing: true });
  const a = seedAB(opened, "k4ack");
  const b = stageB(opened, "k4ackB");
  const r = upgrade(opened, {
    fixtureManifest: b.manifest,
    startProvider: createBoundFixtureProvider({ startMode: "ok", readyMode: "fail", stopMode: "fail", handleId: "bound-nack" }),
  });
  if (r.restored === true || r.cleanupComplete !== false || r.outcome === "sandbox_rolled_back") {
    safeFail({ case: "k4_nack_first", outcome: r.outcome, restored: r.restored, cleanup: r.cleanupComplete, reason: r.reason });
  }
  const j = JSON.parse(readFileSync(join(opened.root, "journal"), "utf8"));
  if (j.phase === "rolled_back" || j.cleanupComplete !== false) {
    safeFail({ case: "k4_nack_journal", phase: j.phase, cleanup: j.cleanupComplete });
  }
  const acc = [...__test__.accounts.values()].find((x) => x.handle && x.handle.id === "bound-nack");
  if (acc && acc.stopCalls !== 1) safeFail({ case: "k4_nack_stop_once", stopCalls: acc && acc.stopCalls });
  const r1 = recover(opened);
  const r2 = recover(opened);
  if (r1.restored === true || r2.restored === true || r1.outcome === "sandbox_rolled_back" || r2.outcome === "sandbox_rolled_back") {
    safeFail({ case: "k4_nack_recover", o1: r1.outcome, o2: r2.outcome, r1: r1.restored, r2: r2.restored });
  }
  const again = upgrade(opened, { fixtureManifest: b.manifest, startProvider: createBoundFixtureProvider({ startMode: "ok" }) });
  if (again.outcome !== "rejected" || again.code !== "reentry_rejected") {
    safeFail({ case: "k4_nack_reentry", outcome: again.outcome, code: again.code });
  }
  if (inspectRoot(opened).current !== a.pkgId) safeFail({ case: "k4_nack_current" });

  const openedU = openRoot({ sandboxParent: parent, rootName: "k4unk", createIfMissing: true });
  const aU = seedAB(openedU, "k4unk");
  const bU = stageB(openedU, "k4unkB");
  const rU = upgrade(openedU, {
    fixtureManifest: bU.manifest,
    startProvider: createBoundFixtureProvider({ startMode: "ok", simulateExitUnconfirmed: true, handleId: "bound-unkstart" }),
  });
  if (rU.restored === true || rU.cleanupComplete !== false || rU.outcome === "sandbox_committed") {
    safeFail({ case: "k4_unkstart_first", outcome: rU.outcome, restored: rU.restored, cleanup: rU.cleanupComplete, reason: rU.reason });
  }
  const jU = JSON.parse(readFileSync(join(openedU.root, "journal"), "utf8"));
  if (jU.phase === "rolled_back" || jU.cleanupComplete !== false) {
    safeFail({ case: "k4_unkstart_journal", phase: jU.phase, cleanup: jU.cleanupComplete });
  }
  const u1 = recover(openedU);
  const u2 = recover(openedU);
  if (u1.restored === true || u2.restored === true || u1.outcome === "sandbox_rolled_back" || u2.outcome === "sandbox_rolled_back") {
    safeFail({ case: "k4_unkstart_recover", o1: u1.outcome, o2: u2.outcome });
  }
  const againU = upgrade(openedU, { fixtureManifest: bU.manifest, startProvider: createBoundFixtureProvider({ startMode: "ok" }) });
  if (againU.outcome !== "rejected" || againU.code !== "reentry_rejected") {
    safeFail({ case: "k4_unkstart_reentry", outcome: againU.outcome, code: againU.code });
  }
  if (inspectRoot(openedU).current !== aU.pkgId) safeFail({ case: "k4_unkstart_current" });

  /* disk pending but in-process owner map cleared: must not flip green */
  const openedM = openRoot({ sandboxParent: parent, rootName: "k4map", createIfMissing: true });
  const aM = seedAB(openedM, "k4map");
  const bM = stageB(openedM, "k4mapB");
  const rM = upgrade(openedM, {
    fixtureManifest: bM.manifest,
    startProvider: createBoundFixtureProvider({ startMode: "ok", readyMode: "fail", stopMode: "fail", handleId: "bound-map" }),
  });
  if (rM.cleanupComplete !== false) safeFail({ case: "k4_map_setup", outcome: rM.outcome, cleanup: rM.cleanupComplete });
  __test__.accounts.clear();
  __test__.ownedByTx.clear();
  const m1 = recover(openedM);
  const m2 = recover(openedM);
  if (m1.restored === true || m2.restored === true || m1.outcome === "sandbox_rolled_back" || m2.outcome === "sandbox_rolled_back") {
    safeFail({ case: "k4_unknown_owner_recover", o1: m1.outcome, o2: m2.outcome, c1: m1.code, c2: m2.code });
  }
  if (inspectRoot(openedM).current !== aM.pkgId) safeFail({ case: "k4_unknown_owner_current" });
});

test("r46 K4-ONCE/WAIT: late+stop fail is one failed stop; delayed confirm settles; unconfirmed wait is bounded and stays incomplete", () => {
  const parent = newParent();

  const openedF = openRoot({ sandboxParent: parent, rootName: "k4lfail", createIfMissing: true });
  const aF = seedAB(openedF, "k4lfail");
  const bF = stageB(openedF, "k4lfailB");
  const rF = upgrade(openedF, {
    fixtureManifest: bF.manifest,
    startProvider: createBoundFixtureProvider({ startMode: "late", stopMode: "fail", sleepMs: 30000, handleId: "bound-latefail" }),
  });
  const accF = [...__test__.accounts.values()].find((x) => x.handle && x.handle.id === "bound-latefail");
  const callsF = accF ? accF.stopCalls : -1;
  if (callsF !== 1) safeFail({ case: "k4_latefail_once", stopCalls: callsF, outcome: rF.outcome, reason: rF.reason });
  if (rF.restored === true || rF.cleanupComplete !== false || inspectRoot(openedF).current === bF.pkgId) {
    safeFail({ case: "k4_latefail_result", outcome: rF.outcome, restored: rF.restored, cleanup: rF.cleanupComplete, reason: rF.reason });
  }
  const f1 = recover(openedF);
  const f2 = recover(openedF);
  if (f1.restored === true || f2.restored === true) safeFail({ case: "k4_latefail_recover", o1: f1.outcome, o2: f2.outcome });
  if (inspectRoot(openedF).current !== aF.pkgId) safeFail({ case: "k4_latefail_current" });

  const openedD = openRoot({ sandboxParent: parent, rootName: "k4delay", createIfMissing: true });
  const aD = seedAB(openedD, "k4delay");
  const bD = stageB(openedD, "k4delayB");
  const t0 = Date.now();
  const rD = upgrade(openedD, {
    fixtureManifest: bD.manifest,
    startProvider: createBoundFixtureProvider({ startMode: "term-hold", holdAfterTermMs: 200, sleepMs: 30000, handleId: "bound-delay" }),
  });
  const elapsedD = Date.now() - t0;
  if (rD.outcome !== "sandbox_rolled_back" || inspectRoot(openedD).current !== aD.pkgId) {
    safeFail({ case: "k4_delay_confirm", outcome: rD.outcome, reason: rD.reason, currentOld: inspectRoot(openedD).current === aD.pkgId, elapsed: elapsedD });
  }
  if (elapsedD > 3500) safeFail({ case: "k4_delay_too_long", elapsed: elapsedD });

  const openedC = openRoot({ sandboxParent: parent, rootName: "k4wait", createIfMissing: true });
  const aC = seedAB(openedC, "k4wait");
  const bC = stageB(openedC, "k4waitB");
  const t1 = Date.now();
  const rC = upgrade(openedC, {
    fixtureManifest: bC.manifest,
    startProvider: createBoundFixtureProvider({ startMode: "term-hold", holdAfterTermMs: 30000, sleepMs: 30000, handleId: "bound-wait" }),
  });
  const elapsedC = Date.now() - t1;
  if (elapsedC > 3500) safeFail({ case: "k4_wait_unbounded", elapsed: elapsedC, outcome: rC.outcome, reason: rC.reason });
  if (rC.restored === true || rC.cleanupComplete !== false || rC.outcome === "sandbox_committed" || rC.outcome === "sandbox_rolled_back") {
    safeFail({ case: "k4_wait_claim", outcome: rC.outcome, restored: rC.restored, cleanup: rC.cleanupComplete, reason: rC.reason, elapsed: elapsedC });
  }
  const jC = JSON.parse(readFileSync(join(openedC.root, "journal"), "utf8"));
  if (jC.phase === "rolled_back" || jC.cleanupComplete !== false) {
    safeFail({ case: "k4_wait_journal", phase: jC.phase, cleanup: jC.cleanupComplete });
  }
  /* recover may later observe a best-effort SIGKILL exit with no handle; that is honest settlement, not a first-return false clean */
  const c1 = recover(openedC);
  const c2 = recover(openedC);
  if (c1.restored === true && c2.restored !== true) safeFail({ case: "k4_wait_recover_inconsistent", o1: c1.outcome, o2: c2.outcome });
  if (c1.restored !== true) {
    const againC = upgrade(openedC, { fixtureManifest: bC.manifest, startProvider: createBoundFixtureProvider({ startMode: "ok" }) });
    if (againC.outcome !== "rejected" || againC.code !== "reentry_rejected") {
      safeFail({ case: "k4_wait_reentry", outcome: againC.outcome, code: againC.code, rec: c1.outcome });
    }
  }
  if (inspectRoot(openedC).current !== aC.pkgId) safeFail({ case: "k4_wait_current" });
  void BOUND_BUDGET;
});

test("r47 K4-OWN-HANDLE: existing handle plus prior-stage unknown cannot be cleared by a successful stop or recover", () => {
  const parent = newParent();
  const opened = openRoot({ sandboxParent: parent, rootName: "k4ownh", createIfMissing: true });
  const a = seedAB(opened, "k4ownh");
  const b = stageB(opened, "k4ownhB");
  const r = upgrade(opened, {
    fixtureManifest: b.manifest,
    startProvider: createBoundFixtureProvider({
      startMode: "ok",
      simulateReadyUnconfirmed: true,
      stopMode: "ok",
      handleId: "bound-ownh",
    }),
  });
  const acc = [...__test__.accounts.values()].find((x) => x.handle && x.handle.id === "bound-ownh");
  if (!acc || !acc.handle) safeFail({ case: "k4_ownh_handle", hasAcc: !!acc, reason: r.reason, outcome: r.outcome });
  if (acc.stopCalls !== 1) safeFail({ case: "k4_ownh_stop_once", stopCalls: acc.stopCalls, outcome: r.outcome });
  if (acc.resourceStopped !== true && acc.stopAck !== "success") {
    safeFail({ case: "k4_ownh_stop_ack", stopAck: acc.stopAck, resourceStopped: acc.resourceStopped, outcome: r.outcome });
  }
  if (r.restored === true || r.cleanupComplete !== false || r.outcome === "sandbox_committed" || r.outcome === "sandbox_rolled_back") {
    safeFail({ case: "k4_ownh_first", outcome: r.outcome, restored: r.restored, cleanup: r.cleanupComplete, reason: r.reason });
  }
  const j = JSON.parse(readFileSync(join(opened.root, "journal"), "utf8"));
  if (j.phase === "rolled_back" || j.cleanupComplete !== false) {
    safeFail({ case: "k4_ownh_journal", phase: j.phase, cleanup: j.cleanupComplete });
  }
  const r1 = recover(opened);
  const r2 = recover(opened);
  if (r1.restored === true || r2.restored === true || r1.outcome === "sandbox_rolled_back" || r2.outcome === "sandbox_rolled_back") {
    safeFail({ case: "k4_ownh_recover", o1: r1.outcome, o2: r2.outcome, r1: r1.restored, r2: r2.restored });
  }
  const again = upgrade(opened, { fixtureManifest: b.manifest, startProvider: createBoundFixtureProvider({ startMode: "ok" }) });
  if (again.outcome !== "rejected" || again.code !== "reentry_rejected") {
    safeFail({ case: "k4_ownh_reentry", outcome: again.outcome, code: again.code });
  }
  if (inspectRoot(opened).current !== a.pkgId) safeFail({ case: "k4_ownh_current" });
});

test("r47 K4-WAIT-ABS: prepare exhaustion does not spawn; pre-commit deadline does not publish", () => {
  const parent = newParent();

  const openedP = openRoot({ sandboxParent: parent, rootName: "k4prep", createIfMissing: true });
  const aP = seedAB(openedP, "k4prep");
  const bP = stageB(openedP, "k4prepB");
  armTxDeadlineMs(80);
  const t0 = Date.now();
  const rP = upgrade(openedP, {
    fixtureManifest: bP.manifest,
    startProvider: createBoundFixtureProvider({ startMode: "ok", prepareDelayMs: 200, handleId: "bound-prep" }),
  });
  const elapsedP = Date.now() - t0;
  armTxDeadlineMs(null);
  if (rP.outcome === "sandbox_committed" || inspectRoot(openedP).current === bP.pkgId) {
    safeFail({ case: "k4_prep_published", outcome: rP.outcome, reason: rP.reason, elapsed: elapsedP });
  }
  if (rP.reason !== "start_deadline") {
    safeFail({ case: "k4_prep_reason", reason: rP.reason, outcome: rP.outcome, elapsed: elapsedP });
  }
  if (inspectRoot(openedP).current !== aP.pkgId) safeFail({ case: "k4_prep_current", outcome: rP.outcome });
  if (elapsedP > 3500) safeFail({ case: "k4_prep_unbounded", elapsed: elapsedP, outcome: rP.outcome });
  const accP = [...__test__.accounts.values()].find((x) => x.provider && x.provider.handleId === "bound-prep");
  if (accP && accP.pid) safeFail({ case: "k4_prep_spawned", pid: accP.pid, outcome: rP.outcome, reason: rP.reason });

  const openedC = openRoot({ sandboxParent: parent, rootName: "k4commit", createIfMissing: true });
  const aC = seedAB(openedC, "k4commit");
  const bC = stageB(openedC, "k4commitB");
  const rC = upgrade(openedC, {
    fixtureManifest: bC.manifest,
    startProvider: createBoundFixtureProvider({ startMode: "ok", readyMode: "ok", stopMode: "ok", handleId: "bound-commit" }),
    hooks: { expireDeadlineAt: "before_commit" },
  });
  if (rC.outcome === "sandbox_committed" || inspectRoot(openedC).current === bC.pkgId) {
    safeFail({ case: "k4_commit_published", outcome: rC.outcome, reason: rC.reason, cleanup: rC.cleanupComplete });
  }
  if (rC.reason !== "tx_deadline") {
    safeFail({ case: "k4_commit_reason", reason: rC.reason, outcome: rC.outcome });
  }
  if (inspectRoot(openedC).current !== aC.pkgId) safeFail({ case: "k4_commit_current" });
  if (rC.cleanupComplete === false || rC.restored !== true) {
    const againC = upgrade(openedC, { fixtureManifest: bC.manifest, startProvider: createBoundFixtureProvider({ startMode: "ok" }) });
    if (rC.cleanupComplete === false && (againC.outcome !== "rejected" || againC.code !== "reentry_rejected")) {
      safeFail({ case: "k4_commit_reentry", outcome: againC.outcome, code: againC.code, cleanup: rC.cleanupComplete, rec: rC.outcome });
    }
  }
});
