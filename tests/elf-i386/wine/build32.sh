#!/bin/bash
# Builds the unix side of voile-wine's 32-bit part: the i386 loader, preloader and *.so of an old-style Wow64 build
# (--with-wine64). The PE modules are not built: the 64-bit runtime already ships i386-windows.
#
# usage: build32.sh PROJECT
# PROJECT holds Voile/wine (the submodule), stage3/obj/tools (native Wine tools: configure --enable-win64 && make
# __tooldeps__), stage3/i386-root and stage3/sysroot32 (the verified Debian i386 packages, unpacked).
# Output: stage3/obj/wine32 and stage3/i386-unix; stage3/x86_64-unix/ntdll.so, the 64-bit ntdll with the same source
# changes (it holds the choice of the loader for 32-bit programs).
set -euo pipefail
TOP=$(cd "$1" && pwd)
S3="$TOP/stage3"
SRC="$TOP/Voile/wine"
ZIG="$TOP/voile-lkd/tools/venv/lib/python3.14/site-packages/ziglang/zig"
LLVM=/opt/homebrew/opt/llvm/bin
LLD=/opt/homebrew/bin/ld.lld
ROOT="$S3/i386-root"
SYS="$S3/sysroot32"
BIN="$S3/toolchain/bin"
JOBS=4
export PATH="/opt/homebrew/opt/bison/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"
export ZIG_GLOBAL_CACHE_DIR="$S3/zig-cache" ZIG_LOCAL_CACHE_DIR="$S3/zig-cache-local"

mkdir -p "$BIN" "$S3/obj/wine64" "$S3/obj/wine32" "$SYS/lib"
# Link names for configure and the modules: the libraries the guest loads, from the verified packages.
for lib in libfreetype.so.6 libgnutls.so.30 libgcc_s.so.1; do
  ln -sf "$ROOT/usr/lib/i386-linux-gnu/$lib" "$SYS/lib/${lib%.so.*}.so"
done

# zig cc as the cross compiler of both targets, as Voile/scripts/build-linux.sh does for x86-64.
wrappers() { # triple zig-target lld-emulation
  local t="$1" z="$2" m="$3" tool
  cat > "$BIN/$t-gcc" <<WRAPPER
#!/bin/sh
case " \$* " in
  *" -nostartfiles "*" -static-pie "*|*" -static-pie "*" -nostartfiles "*)
    out=; objs=
    while [ \$# -gt 0 ]; do
      case "\$1" in -o) out=\$2; shift;; -static-pie|-nostartfiles|-nodefaultlibs|-m32|-m64|-std=*) ;; *) objs="\$objs \$1";; esac
      shift
    done
    exec '$LLD' -m $m -pie --no-dynamic-linker -z norelro -o "\$out" \$objs;;
esac
# The i386 preloader instead is a static executable at a fixed address (-Ttext).
case " \$* " in
  *" -nostartfiles "*" -static "*)
    out=; rest=
    while [ \$# -gt 0 ]; do
      case "\$1" in -o) out=\$2; shift;; -Wl,-Ttext=*) rest="\$rest \${1#-Wl,}";; -static|-nostartfiles|-nodefaultlibs|-m32|-std=*) ;; *) rest="\$rest \$1";; esac
      shift
    done
    exec '$LLD' -m $m -static -z norelro -z max-page-size=16384 -o "\$out" \$rest;;
esac
case " \$* " in
  *" -shared "*) exec '$ZIG' cc -target $z "\$@" -L'$SYS/lib' -Wl,--as-needed -lgcc_s;;
esac
exec '$ZIG' cc -target $z "\$@"
WRAPPER
  printf '#!/bin/sh\nexec %q c++ -target %s "$@"\n' "$ZIG" "$z" > "$BIN/$t-g++"
  printf '#!/bin/sh\nexec %q cc -target %s -E "$@"\n' "$ZIG" "$z" > "$BIN/$t-cpp"
  printf '#!/bin/sh\nexec %q ar "$@"\n' "$ZIG" > "$BIN/$t-ar"
  printf '#!/bin/sh\nexec %q ranlib "$@"\n' "$ZIG" > "$BIN/$t-ranlib"
  printf '#!/bin/sh\nexec %q "$@"\n' "$LLD" > "$BIN/$t-ld"
  for tool in nm objdump readelf strip objcopy; do
    printf '#!/bin/sh\nexec %q "$@"\n' "$LLVM/llvm-$tool" > "$BIN/$t-$tool"
  done
  chmod +x "$BIN/$t"-*
}
wrappers i686-linux-gnu x86-linux-gnu.2.36 elf_i386
wrappers x86_64-linux-gnu x86_64-linux-gnu.2.36 elf_x86_64
export PATH="$BIN:$PATH"

# What Voile/scripts/build-linux.sh builds the guest Wine without; GStreamer too, its i386 libraries are not in the
# approved list.
WITHOUT=(--disable-tests --without-x --without-fontconfig --without-gstreamer --without-pulse --without-alsa
  --without-cups --without-sdl --without-vulkan --without-opengl --without-dbus --without-udev --without-usb
  --without-v4l2 --without-gphoto --without-sane --without-pcap --without-krb5 --without-oss --without-capi
  --without-netapi --without-unwind --without-wayland --without-inotify)

# The 64-bit tree: --with-wine64 reads its Makefile, and ntdll.so is built in it.
if [ ! -f "$S3/obj/wine64/Makefile" ]; then
  (cd "$S3/obj/wine64" && "$SRC/configure" --host=x86_64-linux-gnu --enable-win64 --enable-archs=i386,x86_64 \
    --with-wine-tools="$S3/obj/tools" --prefix=/opt/wine "${WITHOUT[@]}" --without-freetype --without-gnutls \
    LDFLAGS="-Wl,-z,max-page-size=16384" \
    > configure.log 2>&1)
fi
(cd "$S3/obj/wine64" && nice -n 10 make -j"$JOBS" dlls/ntdll/ntdll.so > make-ntdll.log 2>&1)
mkdir -p "$S3/x86_64-unix"
cp "$S3/obj/wine64/dlls/ntdll/ntdll.so" "$S3/x86_64-unix/ntdll.so"
cd "$S3/obj/wine32"
if [ ! -f Makefile ]; then
  "$SRC/configure" --host=i686-linux-gnu --with-wine64="$S3/obj/wine64" --with-wine-tools="$S3/obj/tools" \
    --prefix=/opt/wine "${WITHOUT[@]}" LDFLAGS="-Wl,-z,max-page-size=16384" \
    FREETYPE_CFLAGS="-I$SYS/usr/include/freetype2" FREETYPE_LIBS="-L$SYS/lib -lfreetype -Wl,--allow-shlib-undefined" \
    GNUTLS_CFLAGS="-I$SYS/usr/include" GNUTLS_LIBS="-L$SYS/lib -lgnutls -Wl,--allow-shlib-undefined" \
    > configure.log 2>&1
fi

# The unix targets only.
targets=$(sed -nE 's,^(dlls/[^ :]*\.so|loader/wine|loader/wine-preloader):.*,\1,p' Makefile | sort -u)
[ -n "$targets" ]
# shellcheck disable=SC2086
nice -n 10 make -j"$JOBS" $targets > make.log 2>&1

rm -rf "$S3/i386-unix"
mkdir -p "$S3/i386-unix"
for t in $targets; do cp "$t" "$S3/i386-unix/"; done
ls "$S3/i386-unix"
