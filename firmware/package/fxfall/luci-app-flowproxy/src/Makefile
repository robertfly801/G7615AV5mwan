CFLAGS ?= -O2
COMMON_CFLAGS := $(CFLAGS) $(CPPFLAGS) -std=c11 -Wall -Wextra -Werror -ffunction-sections -fdata-sections
COMMON_LDFLAGS := $(LDFLAGS) -Wl,--gc-sections

BINS := flowproxy-dns flowproxy-health flowproxy-engine

all: compile
compile: $(BINS)

flowproxy-dns: flowproxy-dns.c flowproxy_npu.h
	$(CC) $(COMMON_CFLAGS) -o $@ flowproxy-dns.c $(COMMON_LDFLAGS)

flowproxy-health: flowproxy-health.c
	$(CC) $(COMMON_CFLAGS) -o $@ flowproxy-health.c $(COMMON_LDFLAGS)

flowproxy-engine: flowproxy-engine.c flowproxy_npu.h
	$(CC) $(COMMON_CFLAGS) -o $@ flowproxy-engine.c $(COMMON_LDFLAGS)

clean:
	rm -f $(BINS)

install: $(BINS)
	install -d $(DESTDIR)/usr/sbin
	install -m 0755 flowproxy-dns $(DESTDIR)/usr/sbin/flowproxy-dns
	install -m 0755 flowproxy-health $(DESTDIR)/usr/sbin/flowproxy-health
	install -m 0755 flowproxy-engine $(DESTDIR)/usr/sbin/flowproxy-engine

.PHONY: all compile clean install
