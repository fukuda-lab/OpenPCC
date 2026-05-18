CC = gcc
CFLAGS = -Wall -Wextra -g -O2 -pthread
LDFLAGS = -pthread

SRCDIR = src
INCDIR = include
BUILDDIR = build

SOURCES = $(SRCDIR)/main.c \
          $(SRCDIR)/pcc/pcep_client.c \
          $(SRCDIR)/pcc/pcep_messages.c \
          $(SRCDIR)/pcc/srv6_capability.c \
          $(SRCDIR)/kernel/sysfs_interface.c \
          $(SRCDIR)/multicast/group_manager.c \
          $(SRCDIR)/multicast/join_leave.c

OBJECTS = $(SOURCES:$(SRCDIR)/%.c=$(BUILDDIR)/%.o)
TARGET = $(BUILDDIR)/srv6-pcc

.PHONY: all clean install

all: $(TARGET)

$(TARGET): $(OBJECTS)
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^
	@echo "Build complete: $(TARGET)"

$(BUILDDIR)/%.o: $(SRCDIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -I$(INCDIR) -c -o $@ $<

clean:
	rm -rf $(BUILDDIR)
	@echo "Clean complete"

install: $(TARGET)
	install -m 755 $(TARGET) /usr/local/bin/
	@echo "Installation complete"

run: $(TARGET)
	$(TARGET) -p fc00::1 -l fc00::2 -P 4189
