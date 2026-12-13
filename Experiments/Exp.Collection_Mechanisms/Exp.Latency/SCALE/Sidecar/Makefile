# === CONFIG ===
# The monitor no longer builds or loads BPF: no clang -target bpf, vmlinux.h, libbpf.
CC := gcc
CFLAGS := -g -O2 -Wall

SRC_DIR := src
BUILD_DIR := build

# User-space Source
USER_SRC := $(SRC_DIR)/syscall_collector.c
USER_BIN := $(BUILD_DIR)/syscall_collector

.PHONY: all clean

# === RULES ===
all: $(USER_BIN)

$(USER_BIN): $(USER_SRC)
	@mkdir -p $(BUILD_DIR)
	@echo "[*] Compiling $< → $@"
	@$(CC) $(CFLAGS) -o $@ $<

clean:
	@echo "[*] Cleaning..."
	@rm -rf $(BUILD_DIR)
