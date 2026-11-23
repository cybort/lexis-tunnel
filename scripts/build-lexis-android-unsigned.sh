#!/bin/sh
# Unsigned test APK path. Uses the already-present JDK 17, Gradle 8.7, and
# Android SDK platform 34 cache. Does not accept licenses, does not read or
# create ~/.android/debug.keystore, does not start an emulator, and does not
# install on a device.
set -eu
ROOT="${1:-$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)}"
AND="$ROOT/public/agent/android"
TOOLS="${LEXIS_TOOLS:-/workspace/lexis-test/tools}"
export JAVA_HOME="${JAVA_HOME:-$TOOLS/jdk}"
export PATH="$JAVA_HOME/bin:$PATH"
export ANDROID_HOME="${ANDROID_HOME:-$TOOLS/android-sdk}"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
# Isolate Gradle and Android user dirs so assemble never touches or creates
# the account debug.keystore.
export GRADLE_USER_HOME="${GRADLE_USER_HOME:-/workspace/lexis-test/production-readiness/cache/gradle-pr004}"
export ANDROID_USER_HOME="${ANDROID_USER_HOME:-/workspace/lexis-test/production-readiness/cache/android-user-pr004}"
# Optional isolated build output; default keeps the historical cache path.
# Callers that must not overwrite a previous APK should set LEXIS_ANDROID_BUILD_DIR.
export LEXIS_ANDROID_BUILD_DIR="${LEXIS_ANDROID_BUILD_DIR:-/workspace/lexis-test/production-readiness/cache/android-build-pr004}"
mkdir -p "$GRADLE_USER_HOME" "$ANDROID_USER_HOME" "$LEXIS_ANDROID_BUILD_DIR"
# Refuse to proceed if a new license prompt would be required: we only use
# already-present platform 34 / build-tools 34.0.0 and never run sdkmanager.
if [ ! -x "$JAVA_HOME/bin/java" ]; then
  echo "BUILD_BLOCKED: JAVA_HOME has no java at $JAVA_HOME" >&2
  exit 2
fi
if [ ! -f "$ANDROID_HOME/platforms/android-34/android.jar" ] || [ ! -x "$ANDROID_HOME/build-tools/34.0.0/aapt2" ]; then
  echo "BUILD_BLOCKED: required already-cached SDK components missing (platform 34 / build-tools 34.0.0)" >&2
  exit 2
fi
if [ ! -f "$ANDROID_HOME/licenses/android-sdk-license" ]; then
  echo "BUILD_BLOCKED: no pre-existing android-sdk-license record in the cached SDK; not accepting a new EULA" >&2
  exit 2
fi
if [ ! -x "$TOOLS/gradle-8.7/bin/gradle" ]; then
  echo "BUILD_BLOCKED: cached Gradle 8.7 is missing" >&2
  exit 2
fi
# Make sure the isolated Android user home does not contain a keystore we would use.
if [ -e "$ANDROID_USER_HOME/debug.keystore" ]; then
  echo "BUILD_BLOCKED: refusing to use a debug.keystore under ANDROID_USER_HOME" >&2
  exit 2
fi
cd "$AND"
# sdk.dir for AGP; generated, not a secret.
printf "sdk.dir=%s\n" "$ANDROID_HOME" > "$AND/local.properties"
exec "$TOOLS/gradle-8.7/bin/gradle" --no-daemon --max-workers=1 packageUnsignedTestApk
