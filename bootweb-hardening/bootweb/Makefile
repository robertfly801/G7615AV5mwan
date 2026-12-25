# SPDX-License-Identifier: GPL-2.0
# G7615AV5-only BootWeb build. No author-local toolchain fallbacks:
# set CROSS_COMPILE explicitly if aarch64-linux-gnu- is not on PATH.
#
# Two eth-backend candidates (eth_backend.h), both built by default:
#   bootweb-g7615av5-native.uImage     ZX279133 NPPT/PHY driver
#   bootweb-g7615av5-uboothook.uImage  U-Boot eth0 hook, no PINMUX/PHY
# ih_name is identical (board.h); the variant marker string inside
# each image distinguishes them for the artifact gate / info page.
# Build one only with e.g. `make bootweb-g7615av5-uboothook.uImage`.
CROSS_COMPILE ?= aarch64-linux-gnu-
CC := $(CROSS_COMPILE)gcc
OBJCOPY := $(CROSS_COMPILE)objcopy
HOSTCC ?= cc

# Deterministic: no build-id, no timestamps (mkimage writes ts=0),
# no absolute paths in diagnostics/debug info.
CFLAGS := -Os -ffreestanding -fno-builtin -fno-stack-protector \
	-fno-pic -fno-pie -mstrict-align -mgeneral-regs-only \
	-ffixed-x18 -Wall -Wextra -Werror -Wdate-time \
	-ffile-prefix-map=$(CURDIR)=. -fno-ident
LDFLAGS := -nostdlib -static -Wl,--no-warn-rwx-segments \
	-Wl,--build-id=none -T bootweb.ld

SRCS_C := hw.c ubi_flash.c eth_httpd.c main.c
HDRS := hw.h board.h webui.h http_parse.h gate.h image_check.h \
	fdt_patch.h eth_backend.h eth_zx279133_hw.h eth_uboot_hook.h \
	eth_hook_logic.h

NATIVE_OBJS := $(addprefix build-native/,start.o $(SRCS_C:.c=.o))
HOOK_OBJS := $(addprefix build-uboothook/,start.o $(SRCS_C:.c=.o))

all: bootweb-g7615av5-native.uImage bootweb-g7615av5-uboothook.uImage \
	ctl/zx_bootweb_ctl

build-native/%.o: %.c $(HDRS)
	@mkdir -p build-native
	$(CC) $(CFLAGS) -c $< -o $@

build-native/start.o: start.S
	@mkdir -p build-native
	$(CC) $(CFLAGS) -c $< -o $@

build-uboothook/%.o: %.c $(HDRS)
	@mkdir -p build-uboothook
	$(CC) $(CFLAGS) -DBOOTWEB_ETH_UBOOT_HOOK=1 -c $< -o $@

build-uboothook/start.o: start.S
	@mkdir -p build-uboothook
	$(CC) $(CFLAGS) -DBOOTWEB_ETH_UBOOT_HOOK=1 -c $< -o $@

bootweb-native.elf: $(NATIVE_OBJS) bootweb.ld
	$(CC) $(CFLAGS) $(NATIVE_OBJS) $(LDFLAGS) -o $@

bootweb-uboothook.elf: $(HOOK_OBJS) bootweb.ld
	$(CC) $(CFLAGS) $(HOOK_OBJS) $(LDFLAGS) -o $@

bootweb-native.bin: bootweb-native.elf
	$(OBJCOPY) -O binary $< $@

bootweb-uboothook.bin: bootweb-uboothook.elf
	$(OBJCOPY) -O binary $< $@

# ih_name and load/entry address are derived from board.h inside
# mkimage_standalone.py; they are intentionally not repeated here.
bootweb-g7615av5-native.uImage: bootweb-native.bin mkimage_standalone.py board.h
	python3 mkimage_standalone.py bootweb-native.bin $@

bootweb-g7615av5-uboothook.uImage: bootweb-uboothook.bin mkimage_standalone.py board.h
	python3 mkimage_standalone.py bootweb-uboothook.bin $@

ctl/zx_bootweb_ctl: ctl/zx_bootweb_ctl.c board.h
	$(CC) -Os -s -static -Wall -Wextra -Werror -Wdate-time \
		-ffile-prefix-map=$(CURDIR)=. $< -o $@

clean:
	rm -rf build-native build-uboothook
	rm -f *.o *.elf *.bin bootweb-g7615av5.uImage \
		bootweb-g7615av5-native.uImage \
		bootweb-g7615av5-uboothook.uImage ctl/zx_bootweb_ctl

.PHONY: all clean
