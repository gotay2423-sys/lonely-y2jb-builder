PS5_PAYLOAD_SDK ?= /home/gotay/Tools/ps5-payload-sdk
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

ELF := ../assets/lonely_y2jb_stub.elf
CFLAGS := -Wall -Wextra -Werror -O2

all: $(ELF)

$(ELF): main.c gzip_inflate.c
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -f $(ELF)
