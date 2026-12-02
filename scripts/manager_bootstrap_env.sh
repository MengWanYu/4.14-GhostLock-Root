#!/bin/bash
# scripts/manager_bootstrap_env.sh — 自建 KernelSU manager 的 Android 构建环境自举
# 幂等可重跑：JDK21 + Gradle 9.7.1 + cmdline-tools + platform-37 + build-tools 37 + NDK 29 + cmake
# 产物全部放 /g/y7s-build-env/（仓库外），日志进 build/logs/sdk-*.log
set -x
ENVROOT=/g/y7s-build-env
REPO='/g/Brands/vivo/Y系列/y7s-adapt'
DL=$ENVROOT/downloads
mkdir -p "$DL" "$REPO/build/logs"
cd "$DL" || exit 1

extract() { mkdir -p "$2"; unzip -q -o "$1" -d "$2" 2>/dev/null || /c/Windows/System32/tar.exe -xf "$1" -C "$2"; }

# 1. JDK 21 (Temurin 21.0.5+11 via gh-proxy)
if [ ! -x "$ENVROOT/jdk21/bin/java.exe" ]; then
  echo "[boot] JDK21 downloading..."
  curl -L -C - --retry 3 -o jdk21.zip 'https://gh-proxy.com/https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.5%2B11/OpenJDK21U-jdk_x64_windows_hotspot_21.0.5_11.zip' || exit 11
  rm -rf "$ENVROOT/jdk21-tmp"; extract jdk21.zip "$ENVROOT/jdk21-tmp" || exit 12
  mv "$ENVROOT/jdk21-tmp/jdk-21.0.5+11" "$ENVROOT/jdk21" 2>/dev/null || mv "$ENVROOT/jdk21-tmp"/jdk-21* "$ENVROOT/jdk21"
fi
"$ENVROOT/jdk21/bin/java.exe" -version 2>&1 || exit 13
echo "[boot] JDK21 OK"

# 2. Gradle 9.7.1 (腾讯镜像)
if [ ! -f "$ENVROOT/gradle-9.7.1/bin/gradle.bat" ]; then
  echo "[boot] Gradle 9.7.1 downloading..."
  curl -L -C - --retry 3 -o gradle971.zip https://mirrors.cloud.tencent.com/gradle/gradle-9.7.1-bin.zip || exit 21
  extract gradle971.zip "$ENVROOT" || exit 22
fi
echo "[boot] Gradle OK"

# 3. Android cmdline-tools
SDK=$ENVROOT/android-sdk
if [ ! -f "$SDK/cmdline-tools/latest/bin/sdkmanager.bat" ]; then
  echo "[boot] cmdline-tools downloading..."
  curl -L -C - --retry 3 -o cmdtools.zip https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip || exit 31
  mkdir -p "$SDK/cmdline-tools/tmp"
  extract cmdtools.zip "$SDK/cmdline-tools/tmp" || exit 32
  mv "$SDK/cmdline-tools/tmp/cmdline-tools" "$SDK/cmdline-tools/latest" || exit 33
fi

export JAVA_HOME='G:\y7s-build-env\jdk21'
export ANDROID_HOME='G:\y7s-build-env\android-sdk'
SDKMAN="$SDK/cmdline-tools/latest/bin/sdkmanager.bat"

# 4. 许可证
yes | "$SDKMAN" --licenses > "$REPO/build/logs/sdk-licenses.log" 2>&1
echo "[boot] licenses done (rc=$?)"

# 5. SDK 组件: platform-tools / platform-37.0 / build-tools 37 / NDK 29 / cmake
#    （2026 命名：platforms 用 major.minor = android-37.0，旧写法 android-37 已废）
"$SDKMAN" --install "platform-tools" "platforms;android-37.0" "build-tools;37.0.0" > "$REPO/build/logs/sdk-install1.log" 2>&1 || exit 41
echo "[boot] platform/build-tools OK"
"$SDKMAN" --install "ndk;29.0.14206865" > "$REPO/build/logs/sdk-install2.log" 2>&1 || exit 42
echo "[boot] NDK OK"

# 6. cmake 最新稳定版
CMAKE_VER=$("$SDKMAN" --list 2>/dev/null | grep -oE 'cmake;[0-9]+\.[0-9]+\.[0-9]+' | sort -u -V | tail -1)
echo "[boot] cmake pick: $CMAKE_VER"
[ -n "$CMAKE_VER" ] && "$SDKMAN" --install "$CMAKE_VER" > "$REPO/build/logs/sdk-install3.log" 2>&1
echo "[boot] cmake done"
echo BOOTSTRAP_ALL_DONE
