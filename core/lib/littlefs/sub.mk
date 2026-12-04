global-incdirs-y += .
srcs-y += lfs.c
srcs-y += lfs_util.c
cflags-remove-y += -Wdeclaration-after-statement
cflags-y += -Wno-shadow
# Trace through the OP-TEE log macros instead of printf()
cppflags-y += -DLFS_DEFINES=lfs_optee.h
