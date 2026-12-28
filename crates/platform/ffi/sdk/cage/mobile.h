#pragma once
/* Include via cage.h. Returned char pointers belong to the caller. Use free_string once.
 * Error buffers are writable for capacity bytes. File descriptors are borrowed. */
void mobile_set_data_directory(const uint8_t *path, size_t length);
char *geo_import_fd(const uint8_t *name, size_t length, int fd);

char *mobile_app_link(const uint8_t *input, size_t length, uint8_t *error, size_t capacity);
char *mobile_scan_link(const uint8_t *input, size_t length, uint8_t *error, size_t capacity);
char *mobile_provider_discovery(const uint8_t *input, size_t length, uint8_t *error, size_t capacity);
char *mobile_profile_command(const uint8_t *input, size_t length, uint8_t *error, size_t capacity);
char *mobile_profile_sync(const uint8_t *input, size_t length, uint8_t *error, size_t capacity);
char *mobile_profile_routes(const uint8_t *input, size_t length, uint8_t *error, size_t capacity);
char *cloud_sync(const uint8_t *source, size_t source_len, const uint8_t *password, size_t password_len, const char *timestamp, uint8_t *error, size_t capacity);
