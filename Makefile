# Compiler and Flags
CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -g

# Directories
BIN_DIR = bin

# Target Name
TARGET = program

# Source Files
SRCS = main.c event_queue.c log_manager.c
OBJS = $(SRCS:.c=.o)

# Default Rule
all: $(TARGET)

# Link the program
$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJS)

# Compile object files
%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -rf $(OBJS) $(TARGET)

.PHONY: all clean