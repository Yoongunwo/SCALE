# === CONFIG ===
BPF_CLANG=clang
BPF_CFLAGS=-g -O2 -Wall -target bpf -D__TARGET_ARCH_x86_64

SRC_DIR := src
OBJ_DIR := obj
BUILD_DIR := build

BPF_HEADERS := $(SRC_DIR)/vmlinux.h

# BPF Source & Target
# dispatcher: attached once on the host
# container_probe: Container-Specific Probe template, loaded per pod by the Manager
BPF_C_FILES := dispatcher.bpf.c container_probe.bpf.c
BPF_OBJ := $(addprefix $(OBJ_DIR)/,$(BPF_C_FILES:.bpf.c=.bpf.o))
BPF_SKEL := $(addprefix $(SRC_DIR)/,$(BPF_C_FILES:.bpf.c=.skel.h))

# User-space program
USER_SRC := main_controller.c
USER_BIN := main_controller
USER_FULL_SRC := $(SRC_DIR)/$(USER_SRC)
USER_TARGET := $(BUILD_DIR)/$(USER_BIN)

READ_COUNTER_SRC := $(SRC_DIR)/read_counter.c
READ_COUNTER_TARGET := $(BUILD_DIR)/read_counter

READ_TEST_COUNTER_SRC := $(SRC_DIR)/read_test_counter.c
READ_TEST_COUNTER_TARGET := $(BUILD_DIR)/read_test_counter

.PHONY: all clean

# === RULES ===
all: $(BPF_HEADERS) $(BPF_OBJ) $(BPF_SKEL) $(USER_TARGET) $(READ_COUNTER_TARGET) $(READ_TEST_COUNTER_TARGET)

$(BPF_HEADERS):
	@echo "[*] Generating vmlinux.h..."
	@bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

$(OBJ_DIR)/%.bpf.o: $(SRC_DIR)/%.bpf.c $(BPF_HEADERS)
	@mkdir -p $(OBJ_DIR)
	@echo "[*] Compiling $< → $@"
	@$(BPF_CLANG) $(BPF_CFLAGS) -I$(SRC_DIR) -c $< -o $@

$(SRC_DIR)/%.skel.h: $(OBJ_DIR)/%.bpf.o
	@echo "[*] Generating $@ from $<"
	@bpftool gen skeleton $< > $@

$(BUILD_DIR)/main_controller: $(SRC_DIR)/main_controller.c $(BPF_SKEL)
	@mkdir -p $(BUILD_DIR)
	@echo "[*] Compiling $< → $@"
	@clang -g -O2 -Wall -I$(SRC_DIR) -o $@ $< -lbpf -lelf -lz -ljansson

$(READ_COUNTER_TARGET): $(READ_COUNTER_SRC)
	@mkdir -p $(BUILD_DIR)
	@echo "[*] Compiling $< → $@"
	@clang -g -O2 -Wall -I$(SRC_DIR) -o $@ $< -lbpf -lelf -lz

$(READ_TEST_COUNTER_TARGET): $(READ_TEST_COUNTER_SRC)
	@mkdir -p $(BUILD_DIR)
	@echo "[*] Compiling $< → $@"
	@clang -g -O2 -Wall -I$(SRC_DIR) -o $@ $< -lbpf -lelf -lz

clean:
	@echo "[*] Cleaning..."
	@rm -rf $(OBJ_DIR) $(BUILD_DIR) $(SRC_DIR)/*.skel.h $(SRC_DIR)/vmlinux.h
