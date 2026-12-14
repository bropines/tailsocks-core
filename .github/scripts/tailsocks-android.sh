#!/usr/bin/env bash
# Source this in a Linux CI step after installing host tools. Keep these
# settings in sync with TailSocks' app/build.gradle.kts and appctr/build.sh.
ndk_version=28.2.13676358
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:?Android SDK not found}}
export ANDROID_NDK_HOME="$sdk/ndk/$ndk_version"
export CC="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android21-clang"
if [[ ! -x "$CC" ]]; then
    "$sdk/cmdline-tools/latest/bin/sdkmanager" --install "ndk;$ndk_version"
fi
export GOOS=android GOARCH=arm64 CGO_ENABLED=1
export TS_ANDROID_TAGS="ts_omit_systray,ts_omit_kube,ts_omit_aws,ts_omit_bird,ts_omit_qrcodes,ts_omit_desktop_sessions,ts_omit_dbus,ts_omit_networkmanager,ts_omit_resolved,ts_omit_sdnotify,ts_omit_tpm,ts_omit_logtail,ts_omit_synology,ts_omit_syspolicy,ts_omit_iptables,ts_omit_tap,ts_omit_linuxdnsfight,ts_omit_captiveportal,ts_omit_completion,ts_omit_completion_scripts,ts_omit_oauthkey,ts_omit_syslog,ts_omit_clientupdate,ts_omit_portlist,ts_omit_capture,ts_omit_debugportmapper,ts_omit_wakeonlan,ts_omit_serviceclientprefs,ts_omit_androidbin,ts_omit_androiddns,ts_omit_connreject,ts_include_cli"
