#!/bin/sh
# Linker wrapper for Linux musl release binaries built with panic = "abort".
#
# Precompiled libstd/liballoc bitcode on stable Rust carries panic=unwind
# personality and uwtable attributes that fat LTO propagates into Rust codegen
# units (*.rcgu.o) even under -C panic=abort -C force-unwind-tables=no.
# Stripping .eh_frame and .gcc_except_table* strictly from Rust *.rcgu.o
# objects before invoking cc removes dead Rust unwind metadata (~2.5 MB on
# x86_64) while leaving C++ unwind tables in libhs.a (Vectorscan) and
# libstdc++.a intact so Vectorscan compile errors continue to unwind and catch
# cleanly inside C++.
set -eu

strip_rust_obj() {
    case "$1" in
        *.rcgu.o)
            if [ -f "$1" ]; then
                objcopy -R .eh_frame -R ".gcc_except_table*" "$1"
            fi
            ;;
    esac
}

for arg in "$@"; do
    case "$arg" in
        @*)
            rsp="${arg#@}"
            if [ -f "$rsp" ]; then
                while IFS= read -r line || [ -n "$line" ]; do
                    case "$line" in
                        \"*\")
                            line="${line#\"}"
                            line="${line%\"}"
                            ;;
                    esac
                    strip_rust_obj "$line"
                done < "$rsp"
            fi
            ;;
        *)
            strip_rust_obj "$arg"
            ;;
    esac
done

exec cc "$@"
