#!/usr/bin/env python3
"""Build an unsigned test APK from compiled classes and resources.
Never reads, copies, or creates a keystore, and never invokes apksigner.
"""
import os
import sys
import zipfile
from pathlib import Path
import subprocess

def die(msg):
    print("BUILD_BLOCKED:", msg, file=sys.stderr)
    sys.exit(2)

def tool_env():
    env = os.environ.copy()
    java_home = env.get("JAVA_HOME", "")
    java_bin = str(Path(java_home) / "bin") if java_home else ""
    if java_bin and java_bin not in env.get("PATH", "").split(":"):
        env["PATH"] = java_bin + (":" + env["PATH"] if env.get("PATH") else "")
    if not java_home or not Path(java_bin, "java").is_file():
        die("JAVA_HOME is not set to a usable JDK (d8 needs java on PATH)")
    return env

def main():
    if len(sys.argv) != 4:
        die("usage: package-unsigned.py ANDROID_HOME PROJECT_DIR BUILD_DIR")
    android_home, project, build = map(Path, sys.argv[1:])
    aapt2 = android_home / "build-tools/34.0.0/aapt2"
    d8 = android_home / "build-tools/34.0.0/d8"
    android_jar = android_home / "platforms/android-34/android.jar"
    res = project / "res"
    if not aapt2.is_file() or not d8.is_file():
        die(f"build-tools 34.0.0 aapt2/d8 not present under {android_home}")
    if not android_jar.is_file():
        die(f"platforms/android-34/android.jar missing under {android_home}")
    # Use the AGP-processed manifest so the applicationId package is present.
    # The source manifest keeps namespace-only form for AGP.
    candidates = list((build / "intermediates").rglob("AndroidManifest.xml")) if (build / "intermediates").is_dir() else []
    # Prefer packaged/merged unsigned manifests over any other variant.
    preferred = [p for p in candidates if "unsigned" in str(p) and "packaged_manifests" in str(p)]
    if not preferred:
        preferred = [p for p in candidates if "unsigned" in str(p) and "merged_manifest" in str(p)]
    manifest = preferred[0] if preferred else None
    if manifest is None or not manifest.is_file():
        die("processed unsigned AndroidManifest.xml not found under the isolated build dir")
    class_roots = [
        build / "tmp/kotlin-classes/unsigned",
        build / "intermediates/javac/unsigned/classes",
        build / "tmp/kotlin-classes/debug",
        build / "intermediates/javac/debug/classes",
    ]
    classes = []
    for root in class_roots:
        if root.is_dir():
            classes.extend(p for p in root.rglob("*.class") if p.is_file())
    if not classes:
        die("compiled Kotlin/Java classes not found for unsigned packaging")
    env = tool_env()
    gradle_home = Path(env.get("GRADLE_USER_HOME") or "")
    modules = gradle_home / "caches/modules-2/files-2.1" if gradle_home.is_dir() else None
    runtime_jars = []
    if modules and modules.is_dir():
        for name in ("kotlin-stdlib-1.9.24.jar", "annotations-13.0.jar"):
            found = sorted(modules.rglob(name))
            if found:
                runtime_jars.append(found[0])
    if not runtime_jars:
        die("kotlin-stdlib 1.9.24 was not found in the isolated Gradle cache; not downloading a substitute")
    compiled_res = build / "unsigned-pack/res.flata"
    compiled_res.parent.mkdir(parents=True, exist_ok=True)
    subprocess.check_call([str(aapt2), "compile", "--dir", str(res), "-o", str(compiled_res)], env=env)
    linked = build / "unsigned-pack/linked.apk"
    if linked.exists():
        linked.unlink()
    subprocess.check_call([
        str(aapt2), "link",
        "-o", str(linked),
        "-I", str(android_jar),
        "--manifest", str(manifest),
        "-R", str(compiled_res),
        "--auto-add-overlay",
    ], env=env)
    dex_dir = build / "unsigned-pack/dex"
    dex_dir.mkdir(parents=True, exist_ok=True)
    cmd = [str(d8), "--output", str(dex_dir), "--min-api", "29", "--lib", str(android_jar)] + [str(p) for p in classes] + [str(j) for j in runtime_jars]
    subprocess.check_call(cmd, env=env)
    dex = dex_dir / "classes.dex"
    if not dex.is_file():
        die("d8 did not write classes.dex")
    out_dir = build / "outputs/apk/unsigned"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "lexis-vpn-test-unsigned.apk"
    if out.exists():
        out.unlink()
    with zipfile.ZipFile(linked) as src, zipfile.ZipFile(out, "w") as dst:
        for info in src.infolist():
            name = info.filename
            if name.endswith("/"):
                continue
            # Drop any signature if a prior tool added one; we never sign here.
            if name.startswith("META-INF/") and name.upper().endswith((".SF", ".RSA", ".DSA", ".EC")):
                continue
            dst.writestr(info, src.read(name))
        dst.write(dex, "classes.dex")
    print(f"UNSIGNED_TEST_APK {out} bytes={out.stat().st_size}")

if __name__ == "__main__":
    main()
