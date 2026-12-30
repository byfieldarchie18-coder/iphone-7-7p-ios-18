#!/bin/zsh
# build.sh: build audiofix.dylib (arm64) into ../../artifacts/audiofix.dylib (and a copy here), ad hoc signed.
# On Linux (clang-18 + lld-18), the same source builds with:
#   clang-18 -target arm64-apple-ios15.0 -ffreestanding -nostdlib -nostdinc -isystem /usr/lib/llvm-18/lib/clang/18/include \
#     -dynamiclib -O1 -fno-stack-protector -fuse-ld=lld -Wl,-fixup_chains -compatibility_version 1.0 -current_version 1.0 \
#     -install_name /usr/lib/audiofix.dylib -o audiofix.dylib audiofix.c libSystem.tbd
# (unsigned: run.tool signs it when staging, or ldid -S on the phone)
cd ${0:A:h}
out=${OUT:-../../artifacts/audiofix.dylib}
clang -target arm64-apple-ios15.0 -isysroot $(xcrun --sdk macosx --show-sdk-path) -Wno-incompatible-sysroot -nostdlib \
	-dynamiclib -O1 -fno-stack-protector -Wl,-no_warn_inits -compatibility_version 1.0 -current_version 1.0 \
	-install_name /usr/lib/audiofix.dylib -o $out audiofix.c libSystem.tbd \
	&& codesign -f -s - $out && cp $out audiofix.dylib && echo "built $out"
