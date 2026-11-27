CC ?= gcc
PKG_CONFIG ?= pkg-config

TARGET = liblabtool-shim.so
SRCS = shim.c

NL_CFLAGS := $(shell $(PKG_CONFIG) --cflags libnl-3.0 libnl-genl-3.0)
NL_LIBS := $(shell $(PKG_CONFIG) --libs libnl-3.0 libnl-genl-3.0)

CFLAGS += -fPIC -Wall -Wextra $(NL_CFLAGS)
LDFLAGS += -shared
LDLIBS += -ldl $(NL_LIBS)

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRCS) $(LDLIBS)

clean:
	rm -f $(TARGET)
