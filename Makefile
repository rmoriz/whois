# SPDX-License-Identifier: GPL-2.0-or-later
PREFIX ?= /usr
DESTDIR ?=
LOCALEDIR ?= $(PREFIX)/share/locale
BASHCOMPDIR ?= /etc/bash_completion.d
CONFIG_FILE ?= /etc/whois.conf
CARGO ?= cargo
INSTALL ?= install

LANGS := cs da de el es eu fi fr it ja ka pl pt_BR ru tr zh_CN

.PHONY: all build install install-whois install-mkpasswd install-pos install-bashcomp clean test

all: build

build:
	CONFIG_FILE="$(CONFIG_FILE)" $(CARGO) build --release

install: install-whois install-mkpasswd install-pos install-bashcomp

install-whois: build
	$(INSTALL) -d $(DESTDIR)$(PREFIX)/bin
	$(INSTALL) -d $(DESTDIR)$(PREFIX)/share/man/man1
	$(INSTALL) -d $(DESTDIR)$(PREFIX)/share/man/man5
	$(INSTALL) -m 0755 target/release/whois $(DESTDIR)$(PREFIX)/bin/whois
	$(INSTALL) -m 0644 man/whois.1 $(DESTDIR)$(PREFIX)/share/man/man1/whois.1
	$(INSTALL) -m 0644 man/whois.conf.5 $(DESTDIR)$(PREFIX)/share/man/man5/whois.conf.5

install-mkpasswd: build
	$(INSTALL) -d $(DESTDIR)$(PREFIX)/bin
	$(INSTALL) -d $(DESTDIR)$(PREFIX)/share/man/man1
	$(INSTALL) -m 0755 target/release/mkpasswd $(DESTDIR)$(PREFIX)/bin/mkpasswd
	$(INSTALL) -m 0644 man/mkpasswd.1 $(DESTDIR)$(PREFIX)/share/man/man1/mkpasswd.1

install-pos:
	for lang in $(LANGS); do \
		$(INSTALL) -d $(DESTDIR)$(LOCALEDIR)/$$lang/LC_MESSAGES; \
		msgfmt --check -o $(DESTDIR)$(LOCALEDIR)/$$lang/LC_MESSAGES/whois.mo po/$$lang.po; \
	done

install-bashcomp:
	$(INSTALL) -d $(DESTDIR)$(BASHCOMPDIR)
	$(INSTALL) -m 0644 completions/whois.bash $(DESTDIR)$(BASHCOMPDIR)/whois
	$(INSTALL) -m 0644 completions/mkpasswd.bash $(DESTDIR)$(BASHCOMPDIR)/mkpasswd

test:
	$(CARGO) test

clean:
	$(CARGO) clean
	rm -f po/*.mo
