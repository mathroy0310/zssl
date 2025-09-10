NAME = zssl

# Build configuration
BUILD_DIR = zig-out
BUILD_MODE = ReleaseSafe

# Default target
all: $(NAME)

# Build the executable
$(NAME):
	@echo "Building $(NAME)..."
	@zig build -Doptimize=$(BUILD_MODE)
	@cp $(BUILD_DIR)/bin/$(NAME) ./$(NAME)
	@echo "$(NAME) built successfully!"

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	@rm -rf $(BUILD_DIR)
	@rm -rf zig-cache

# Remove executable
fclean: clean
	@echo "Removing $(NAME)..."
	@rm -f $(NAME)

# Rebuild everything
re: fclean all

# Run tests
test:
	@echo "Running tests..."
	@zig build test

# Install (copy to system path)
install: $(NAME)
	@echo "Installing $(NAME) to /usr/local/bin..."
	@sudo cp $(NAME) /usr/local/bin/

# Uninstall
uninstall:
	@echo "Removing $(NAME) from /usr/local/bin..."
	@sudo rm -f /usr/local/bin/$(NAME)

# Development build (debug mode)
debug:
	@echo "Building $(NAME) in debug mode..."
	@zig build -Doptimize=Debug
	@cp $(BUILD_DIR)/bin/$(NAME) ./$(NAME)

# Run with arguments (make run ARGS="md5 -s test")
run: $(NAME)
	@./$(NAME) $(ARGS)

# Help
help:
	@echo "Available targets:"
	@echo "  all      - Build the executable (default)"
	@echo "  clean    - Clean build artifacts"
	@echo "  fclean   - Clean everything including executable"
	@echo "  re       - Rebuild everything"
	@echo "  test     - Run unit tests"
	@echo "  debug    - Build in debug mode"
	@echo "  run      - Run with ARGS (e.g., make run ARGS='md5 -s test')"
	@echo "  install  - Install to system path"
	@echo "  uninstall- Remove from system path"
	@echo "  help     - Show this help"

.PHONY: all clean fclean re test install uninstall debug run help