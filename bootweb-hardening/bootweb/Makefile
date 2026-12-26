# SPDX-License-Identifier: GPL-2.0
# BootWeb build: board (g7615av5|g7615v2) x eth (native|uboothook).
# Set CROSS_COMPILE explicitly if aarch64-linux-gnu- is not on PATH.
# ih_name differs per board (board_<board>.h); eth/board marker
# strings distinguish all four images for the artifact gate.
CROSS_COMPILE ?= aarch64-linux-gnu-
CC := $(CROSS_COMPILE)gcc
OBJCOPY := $(CROSS_COMPILE)objcopy
HOSTCC ?= cc

CFLAGS := -Os -ffreestanding -fno-builtin -fno-stack-protector \
	-fno-pic -fno-pie -mstrict-align -mgeneral-regs-only \
	-ffixed-x18 -Wall -Wextra -Werror -Wdate-time \
	-ffile-prefix-map=$(CURDIR)=. -fno-ident
LDFLAGS := -nostdlib -static -Wl,--no-warn-rwx-segments \
	-Wl,--build-id=none -T bootweb.ld

SRCS_C := hw.c ubi_flash.c eth_httpd.c main.c
HDRS := hw.h board.h board_g7615av5.h board_g7615v2.h webui.h \
	http_parse.h gate.h image_check.h fdt_patch.h eth_backend.h \
	eth_zx279133_hw.h eth_uboot_hook.h eth_hook_logic.h

BOARDS := g7615av5 g7615v2
VARIANTS := native uboothook
UIMAGES := $(foreach b,$(BOARDS),$(foreach v,$(VARIANTS),bootweb-$(b)-$(v).uImage))
CTLS := $(foreach b,$(BOARDS),ctl/zx_bootweb_ctl-$(b))

all: $(UIMAGES) $(CTLS)

# Per-combination defines via target-specific variables on the
# object pattern rules below (build dir encodes board+variant).
define combo_rules
build-$(1)-$(2)/%.o: %.c $$(HDRS)
	@mkdir -p build-$(1)-$(2)
	$$(CC) $$(CFLAGS) -DBOOTWEB_BOARD_$(shell echo $(1) | tr a-z A-Z)=1 \
		$(if $(filter uboothook,$(2)),-DBOOTWEB_ETH_UBOOT_HOOK=1) -c $$< -o $$@
build-$(1)-$(2)/start.o: start.S
	@mkdir -p build-$(1)-$(2)
	$$(CC) $$(CFLAGS) -DBOOTWEB_BOARD_$(shell echo $(1) | tr a-z A-Z)=1 \
		$(if $(filter uboothook,$(2)),-DBOOTWEB_ETH_UBOOT_HOOK=1) -c $$< -o $$@
bootweb-$(1)-$(2).elf: $(addprefix build-$(1)-$(2)/,start.o $(SRCS_C:.c=.o)) bootweb.ld
	$$(CC) $$(CFLAGS) $$(filter %.o,$$^) $$(LDFLAGS) -o $$@
bootweb-$(1)-$(2).bin: bootweb-$(1)-$(2).elf
	$$(OBJCOPY) -O binary $$< $$@
bootweb-$(1)-$(2).uImage: bootweb-$(1)-$(2).bin mkimage_standalone.py board_$(1).h
	python3 mkimage_standalone.py --board $(1) $$< $$@
endef
$(foreach b,$(BOARDS),$(foreach v,$(VARIANTS),$(eval $(call combo_rules,$(b),$(v)))))

ctl/zx_bootweb_ctl-%: ctl/zx_bootweb_ctl.c board.h board_%.h
	$(CC) -Os -s -static -Wall -Wextra -Werror -Wdate-time \
		-ffile-prefix-map=$(CURDIR)=. \
		-DBOOTWEB_BOARD_$(shell echo $* | tr a-z A-Z)=1 $< -o $@

clean:
	rm -rf build-*
	rm -f *.o *.elf *.bin bootweb-*.uImage ctl/zx_bootweb_ctl-*

.PHONY: all clean
