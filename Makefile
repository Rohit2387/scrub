CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -std=c11
LDFLAGS ?= -lm
PREFIX ?= /usr/local

.PHONY: all test install clean

all: scrub

scrub: src/scrub.c
	$(CC) $(CFLAGS) src/scrub.c -o scrub $(LDFLAGS)

test: scrub
	sh tests/test_scrub.sh

install: scrub
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 scrub $(DESTDIR)$(PREFIX)/bin/scrub

clean:
	rm -f scrub
