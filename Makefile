CC ?= clang
CFLAGS ?= -Wall -Wextra -O2 -fobjc-arc
LDFLAGS ?= -framework CoreWLAN -framework Foundation -lpcap

.PHONY: all clean

all: wifisniff

wifisniff: wifisniff.m
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f wifisniff
