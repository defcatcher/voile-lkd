# Stage 3: voile-wine with a 32-bit unix side

`PROJECT` is the folder that holds `voile-lkd`, `Voile` and `stage3`.

1. `Voile/wine`: the submodule at the commit of the tag (293c3c70), branch `i386-stage3`.
2. `stage3/i386-root`, `stage3/sysroot32`: the Debian i386 packages unpacked (`downloads/debs-verified.py` fetches them
   along the signed chain; versions and sha256 are in `PROJECT/MORNING.md`).
3. `stage3/obj/tools`: native Wine tools (`configure --enable-win64 --without-x --without-freetype --disable-tests &&
   make __tooldeps__`).
4. `build32.sh PROJECT` builds `stage3/i386-unix` and `stage3/x86_64-unix/ntdll.so`.
5. `stage3/root`, the test guest: a clone of the installed runtime's `linux/root`, its `linux/wine` in `/opt/wine`, its
   `linux/guest/steam-hostpid.so` in `/opt/obelisk`, the i386 libraries of step 2, and `stage3/i386-unix` as
   `/opt/wine/lib/wine/i386-unix`. The installed runtime is only read.
6. `all.sh PROJECT` runs the check.

## Stage 4: the list of 32-bit programs

With `i386-unix` present, only the programs named in `lib/wine/wine32-programs` (one exe name per line, case ignored,
`#` comments) get a real 32-bit process; with no file or an empty one, none does.

    stage4-payload.sh PROJECT   # stage3/stage4-payload: what a runtime copy needs, with an empty list
    stage4.sh PROJECT           # a clone of the installed runtime takes it; list cases, then the rollback commands
