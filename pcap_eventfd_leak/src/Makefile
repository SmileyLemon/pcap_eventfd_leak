APP = pcap_eventfd_leak
BUILD_DIR = ./build
OBJSDIR = ./build/obj
ELF_FILE = $(BUILD_DIR)/$(APP)

DB_INCLUDE = -I./
DB_INCLUDE += -I$(STAGING_DIR)/usr/include

DB_CFLAGS += $(DB_INCLUDE) -g -Wall
LIB = -L$(STAGING_DIR)/usr/lib -lpcap

SOURCES := $(wildcard *.c)
OBJS = $(patsubst %.c, %.o,$(SOURCES))

build: make-dir $(OBJS)
	$(CC) -o $(ELF_FILE) $(OBJSDIR)/*.o $(LINKFLAGS) $(LIB)

$(OBJS): %.o: %.c
	$(CC) -c $(CFLAGS) $(DB_CFLAGS) $< -o $(OBJSDIR)/$@

.PHONY: make-dir
make-dir:
	@mkdir -p $(BUILD_DIR)
	@mkdir -p $(OBJSDIR)

.PHONY: clean
clean:
	rm -rf $(BUILD_DIR)